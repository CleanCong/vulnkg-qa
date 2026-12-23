"""M4 评测脚本：检索策略对比 / 端到端问答 / 生成方式消融（direct vs RAG vs 对比式 RAG+落证）。

用法:
  python scripts/run_eval.py --mode retrieval                 # 7 策略 × 100 可答题（无需 LLM，几秒）
  python scripts/run_eval.py --mode e2e --model qwen3:8b     # 115 题端到端（LLM，约 10 分钟，支持断点续跑）
  python scripts/run_eval.py --mode e2e --model qwen3:4b --tag 4b
  python scripts/run_eval.py --mode ablation --model qwen3:8b --per-type 6   # 3 种生成方式对比（约 10 分钟）
  python scripts/run_eval.py --mode calibrate                # 小样本置信度校准（读 e2e 结果）
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.config import load_config  # noqa: E402
from src.eval.scoring import (  # noqa: E402
    build_product_lexicon,
    extract_pred_ids,
    hallucination_stats,
    score_answer,
)
from src.kg.schema import NODE_CVE, NODE_CWE, NODE_PRODUCT  # noqa: E402
from src.kg.store import GraphStore  # noqa: E402
from src.llm.client import LLMError, OllamaClient, parse_json_object  # noqa: E402
from src.reasoning.answerer import (  # noqa: E402
    generate_with_llm,
    normalize_answer,
    validate_answer_dict,
)
from src.reasoning.evidence import render_evidence_text, render_negative_text  # noqa: E402
from src.reasoning.planner import check_cve_constraints  # noqa: E402
from src.reasoning.planner import valid_cve_candidates  # noqa: E402
from src.reasoning.query_parser import ParsedQuery  # noqa: E402
from src.reasoning.verifier import GroundingResult, verify_grounding  # noqa: E402
from src.search import (  # noqa: E402
    AStarGASearch,
    AStarSearch,
    BFSSearch,
    DFSSearch,
    GeneticSearch,
    MCTSSearch,
    QueryContext,
    SemanticHeuristic,
    ZeroHeuristic,
)

KG_PATH = ROOT / "data" / "processed" / "kg.json"
QA_PATH = ROOT / "data" / "eval" / "qa_v1.json"
RESULTS = ROOT / "results"


def load_qa() -> dict:
    return json.loads(QA_PATH.read_text(encoding="utf-8"))


def load_graph() -> GraphStore:
    return GraphStore.load(KG_PATH)


# --------------------------------------------------------------------------- 检索对比
def parsed_from_item(item: dict) -> ParsedQuery:
    """从题集元数据还原 ParsedQuery（仅用于检索实验，不调用 LLM 解析）。"""
    t, src = item["type"], item["source"]
    cons = item.get("constraints", {})
    if t == "affected_products":
        return ParsedQuery(intent="affected_products", cve=[src], hop_max=1, source="gold")
    if t == "cve_cwe":
        return ParsedQuery(intent="cwe_of_cve", cve=[src], hop_max=1, need_cwe=True, source="gold")
    if t == "product_kev":
        return ParsedQuery(intent="cves_by_product", in_kev=True, hop_max=1, source="gold")
    if t == "product_year":
        return ParsedQuery(intent="cves_by_product", year=cons.get("year", ""), hop_max=1, source="gold")
    if t == "cwe_products":
        return ParsedQuery(intent="cves_by_cwe", cwe=[src], hop_max=2, source="gold")
    if t == "vendor_kev_year":
        return ParsedQuery(intent="kev_priority", year=cons.get("year", ""), in_kev=True, hop_max=2, source="gold")
    if t == "product_cwe":
        return ParsedQuery(intent="cves_by_product", hop_max=2, source="gold")
    return ParsedQuery(intent="other", source="gold")


def retrieval_plan(item: dict, g: GraphStore) -> dict:
    kind = item["entity_kind"]
    cons = item.get("constraints", {})
    parsed = parsed_from_item(item)
    if kind == "product":
        target_type, candidates = NODE_PRODUCT, [n.id for n in g.nodes.values() if n.type == NODE_PRODUCT]
    elif kind == "cwe":
        target_type, candidates = NODE_CWE, [n.id for n in g.nodes.values() if n.type == NODE_CWE]
    else:
        target_type = NODE_CVE
        if item["type"] == "product_kev":
            parsed_p = ParsedQuery(intent="cves_by_product", in_kev=True)
            candidates = valid_cve_candidates(g, parsed_p)
        elif item["type"] == "product_year":
            parsed_p = ParsedQuery(intent="cves_by_product", year=cons.get("year", ""))
            candidates = valid_cve_candidates(g, parsed_p)
        elif item["type"] == "vendor_kev_year":
            parsed_p = ParsedQuery(intent="kev_priority", year=cons.get("year", ""), in_kev=True)
            candidates = valid_cve_candidates(g, parsed_p)
        else:
            candidates = valid_cve_candidates(g, parsed)
    ctx = QueryContext(
        text=item["question"],
        target_type=target_type,
        entities=[item["source"]],
        keywords=[],
        intent=item["type"],
    )
    return {
        "source": item["source"],
        "target_type": target_type,
        "candidates": candidates,
        "max_hops": item["max_hops"],
        "context": ctx,
    }


def run_retrieval(args: argparse.Namespace) -> int:
    g = load_graph()
    qa = load_qa()
    h = SemanticHeuristic()
    cfg = load_config()
    strategies = {
        "bfs": BFSSearch(),
        "dfs": DFSSearch(),
        "ucs": AStarSearch(heuristic=ZeroHeuristic(), weight=0.0),
        "astar": AStarSearch(heuristic=h, weight=1.0),
        "astar_w2": AStarSearch(heuristic=h, weight=2.0),
        "mcts": MCTSSearch(simulations=cfg.search.mcts_simulations, heuristic=h, seed=0),
        "ga": GeneticSearch(population=cfg.search.ga_population, generations=cfg.search.ga_generations, heuristic=h, seed=0),
        "astar+ga": AStarGASearch(
            heuristic=h, weight=1.0, ga_population=cfg.search.ga_population, ga_generations=cfg.search.ga_generations, seed=0
        ),
    }
    items = [x for x in qa["items"] if x["answerable"]]
    records: list[dict] = []
    t0 = time.time()
    for idx, it in enumerate(items, 1):
        plan = retrieval_plan(it, g)
        gold = set(it["gold_ids"])
        row = {"id": it["id"], "type": it["type"], "n_gold": len(gold), "source": it["source"]}
        for name, strat in strategies.items():
            res = strat.search(
                g, plan["source"], plan["candidates"],
                max_hops=plan["max_hops"], max_expansions=2000, max_paths=12,
                context=plan["context"],
            )
            eps = [p.nodes[-1] for p in res.paths]
            uniq = list(dict.fromkeys(eps))
            hit = [e for e in uniq if e in gold]
            k12 = uniq[:12]
            hit12 = [e for e in k12 if e in gold]
            row[name] = {
                "hit@1": bool(eps and eps[0] in gold),
                "hit@3": any(e in gold for e in eps[:3]),
                "recall@12": round(len(hit12) / len(gold), 4) if gold else 0.0,
                "precision@12": round(len(hit12) / len(k12), 4) if k12 else 0.0,
                "expanded": res.expanded,
                "elapsed_ms": round(res.elapsed_ms, 3),
                "n_paths": len(res.paths),
            }
        records.append(row)
        if idx % 25 == 0:
            print(f"  进度 {idx}/{len(items)}", flush=True)

    summary: dict[str, dict] = {}
    for name in strategies:
        rs = [r[name] for r in records]
        summary[name] = {
            "hit@1": round(sum(x["hit@1"] for x in rs) / len(rs), 4),
            "hit@3": round(sum(x["hit@3"] for x in rs) / len(rs), 4),
            "recall@12": round(sum(x["recall@12"] for x in rs) / len(rs), 4),
            "precision@12": round(sum(x["precision@12"] for x in rs) / len(rs), 4),
            "mean_expanded": round(sum(x["expanded"] for x in rs) / len(rs), 1),
            "mean_ms": round(sum(x["elapsed_ms"] for x in rs) / len(rs), 3),
        }
    by_type: dict[str, dict[str, dict]] = defaultdict(dict)
    for t in sorted({r["type"] for r in records}):
        rows = [r for r in records if r["type"] == t]
        for name in strategies:
            rs = [r[name] for r in rows]
            by_type[t][name] = {
                "hit@1": round(sum(x["hit@1"] for x in rs) / len(rs), 3),
                "recall@12": round(sum(x["recall@12"] for x in rs) / len(rs), 3),
                "mean_expanded": round(sum(x["expanded"] for x in rs) / len(rs), 1),
            }
    payload = {
        "mode": "retrieval",
        "config": {"n_items": len(items), "max_paths": 12, "max_expansions": 2000},
        "summary": summary,
        "by_type": by_type,
        "records": records,
        "wall_seconds": round(time.time() - t0, 2),
    }
    RESULTS.mkdir(parents=True, exist_ok=True)
    out = RESULTS / "eval_retrieval.json"
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n{'strategy':<10}{'hit@1':>8}{'hit@3':>8}{'recall@12':>11}{'prec@12':>9}{'expanded':>10}{'ms':>8}")
    for name, s in summary.items():
        print(f"{name:<10}{s['hit@1']*100:>7.1f}%{s['hit@3']*100:>7.1f}%{s['recall@12']*100:>10.1f}%{s['precision@12']*100:>8.1f}%{s['mean_expanded']:>10.1f}{s['mean_ms']:>8.2f}")
    print(f"\nwritten -> {out} | {payload['wall_seconds']}s")
    return 0


# --------------------------------------------------------------------------- 端到端
def summarize_e2e(records: list[dict]) -> dict:
    ans = [r for r in records if r["answerable"]]
    unans = [r for r in records if not r["answerable"]]
    summary: dict[str, Any] = {
        "n_answerable": len(ans),
        "n_unanswerable": len(unans),
        "answerable_refusal_rate": round(sum(r["refused"] for r in ans) / max(1, len(ans)), 4),
        "mean_f1": round(sum(r["score"]["f1"] for r in ans) / max(1, len(ans)), 4),
        "mean_precision": round(sum(r["score"]["precision"] for r in ans) / max(1, len(ans)), 4),
        "mean_recall": round(sum(r["score"]["recall"] for r in ans) / max(1, len(ans)), 4),
        "full_match_rate": round(sum(r["score"]["full_match"] for r in ans) / max(1, len(ans)), 4),
        "hit_rate": round(sum(r["score"]["hit"] for r in ans) / max(1, len(ans)), 4),
        "unanswerable_correct_refusal_rate": round(sum(r["correct_refusal"] for r in unans) / max(1, len(unans)), 4),
        "overall_correct_rate": round(
            (sum(r["score"]["full_match"] for r in ans) + sum(r["correct_refusal"] for r in unans)) / max(1, len(records)), 4
        ),
        "grounding_rejected": sum(1 for r in records if "grounding_rejected" in r["flags"]),
        "parse_fallback": sum(1 for r in records if "parse_fallback_to_rules" in r["flags"]),
    }
    by_type: dict[str, dict] = {}
    for t in sorted({r["type"] for r in ans}):
        rows = [r for r in ans if r["type"] == t]
        by_type[t] = {
            "n": len(rows),
            "mean_f1": round(sum(r["score"]["f1"] for r in rows) / len(rows), 4),
            "full_match_rate": round(sum(r["score"]["full_match"] for r in rows) / len(rows), 4),
            "hit_rate": round(sum(r["score"]["hit"] for r in rows) / len(rows), 4),
            "mean_recall": round(sum(r["score"]["recall"] for r in rows) / len(rows), 4),
        }
    summary["by_type"] = by_type
    # 置信度/时延统计
    times = [r.get("total_ms", 0) for r in records]
    if times:
        ts = sorted(times)
        summary["mean_ms"] = round(sum(times) / len(times), 1)
        summary["p95_ms"] = round(ts[int(0.95 * (len(ts) - 1))], 1)
    return summary


def run_e2e(args: argparse.Namespace) -> int:
    cfg = load_config()
    g = load_graph()
    qa = load_qa()
    lexicon = build_product_lexicon(g)
    client = OllamaClient(cfg.llm)
    if not client.is_available():
        print("Ollama 不可用，退出")
        return 1
    from src.pipeline import PipelineConfig, VulnKGPipeline

    pcfg = PipelineConfig(
        default_strategy=args.strategy,
        max_expansions=cfg.search.max_expansions,
        mcts_simulations=cfg.search.mcts_simulations,
        ga_population=cfg.search.ga_population,
        ga_generations=cfg.search.ga_generations,
    )
    pipeline = VulnKGPipeline(g, client, pcfg)

    tag = f"_{args.tag}" if args.tag else ""
    out = RESULTS / f"eval_e2e{tag}.json"
    results_dir = RESULTS / f"e2e_cache{tag}"
    results_dir.mkdir(parents=True, exist_ok=True)

    items = qa["items"]
    if args.limit:
        items = items[: args.limit]

    records: list[dict] = []
    t0 = time.time()
    for i, it in enumerate(items, 1):
        cache = results_dir / f"{it['id']}.json"
        if cache.exists() and not args.no_cache:
            rec = json.loads(cache.read_text(encoding="utf-8"))
            records.append(rec)
            continue
        res = pipeline.answer(it["question"], use_llm=True, model=args.model)
        pred = extract_pred_ids(res["answer"], it["entity_kind"], g, lexicon)
        sc = score_answer(pred, it["gold_ids"], res["refused"], it["answerable"])
        rec = {
            "id": it["id"],
            "type": it["type"],
            "question": it["question"],
            "answerable": it["answerable"],
            "entity_kind": it["entity_kind"],
            "gold_ids": it["gold_ids"],
            "gold_names": it["gold_names"],
            "pred_ids": sorted(pred)[:40],
            "answer": res["answer"],
            "refused": res["refused"],
            "reason": res["reason"],
            "confidence": res["confidence"],
            "cited_paths": res["cited_paths"],
            "flags": res["flags"],
            "grounding": res["grounding"],
            "parsed_intent": res["parsed"]["intent"],
            "parse_source": res.get("parse_source"),
            "plan_source": res["plan"]["source"],
            "answer_source": res["diagnostics"].get("answer_source"),
            "n_evidence": res["diagnostics"].get("n_evidence", 0),
            "n_negatives": res["diagnostics"].get("n_negatives", 0),
            "search_expanded": res["diagnostics"].get("search_expanded", 0),
            "total_ms": res["timings"].get("total_ms", 0.0),
            "parse_ms": res["timings"].get("parse_ms", 0.0),
            "search_ms": res["timings"].get("search_ms", 0.0),
            "answer_ms": res["timings"].get("answer_ms", 0.0),
            "llm": res["diagnostics"].get("llm"),
            "pred_ids_full": sorted(pred),
            "score": sc,
            "correct_refusal": bool(res["refused"]) if not it["answerable"] else None,
        }
        cache.write_text(json.dumps(rec, ensure_ascii=False), encoding="utf-8")
        records.append(rec)
        if i % 10 == 0 or i == len(items):
            print(f"  [{i}/{len(items)}] {it['id']} {it['type']} refused={rec['refused']} f1={sc.get('f1')} ({time.time()-t0:.0f}s)", flush=True)

    summary = summarize_e2e(records)
    payload = {
        "mode": "e2e",
        "config": {"model": args.model, "strategy": args.strategy, "n_items": len(records)},
        "summary": summary,
        "records": [{k: v for k, v in r.items() if k != "pred_ids_full"} for r in records],
        "wall_seconds": round(time.time() - t0, 2),
    }
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print("\n== 端到端汇总 ==")
    for k in ("n_answerable", "mean_f1", "mean_precision", "mean_recall", "full_match_rate", "hit_rate",
              "answerable_refusal_rate", "unanswerable_correct_refusal_rate", "overall_correct_rate",
              "grounding_rejected", "parse_fallback", "mean_ms", "p95_ms"):
        print(f"  {k}: {summary[k]}")
    print("  by_type:", json.dumps(summary["by_type"], ensure_ascii=False))
    print(f"written -> {out} | {payload['wall_seconds']}s")
    return 0


# --------------------------------------------------------------------------- 生成方式消融
DIRECT_SYSTEM = """你是漏洞知识库助手。请直接回答用户关于 CVE 漏洞、受影响产品、CWE 弱点类型、CISA KEV 的问题。
你没有检索工具，只能凭已有知识回答。
只输出一个 JSON 对象：
- answer: 中文答案；如果不知道或不确定，可为空字符串
- confidence: 0 到 1 的小数
- refused: 布尔值；不知道时 true
- reason: 一句话理由"""


def direct_answer(client: OllamaClient, question: str, model: str | None) -> dict:
    messages = [{"role": "system", "content": DIRECT_SYSTEM}, {"role": "user", "content": f"问题：{question}"}]
    try:
        res = client.chat(messages, model=model, fmt="json", num_predict=300)
        obj = parse_json_object(res.content)
        errs = validate_answer_dict(obj)
        if errs:
            raise ValueError("; ".join(errs))
        d = normalize_answer(obj, set(), source="direct")
        return {"answer": d.answer, "refused": d.refused, "confidence": d.confidence, "reason": d.reason, "source": "direct", "llm": {"latency_s": round(res.latency_s, 3), "eval_tokens": res.eval_tokens, "tokens_per_s": round(res.tokens_per_s, 2)}}
    except Exception as exc:  # noqa: BLE001
        return {"answer": "", "refused": True, "confidence": 0.0, "reason": f"direct 输出异常: {exc}", "source": "direct", "llm": None}


def run_ablation(args: argparse.Namespace) -> int:
    cfg = load_config()
    g = load_graph()
    qa = load_qa()
    lexicon = build_product_lexicon(g)
    client = OllamaClient(cfg.llm)
    if not client.is_available():
        print("Ollama 不可用，退出")
        return 1
    from src.pipeline import PipelineConfig, VulnKGPipeline

    pcfg = PipelineConfig(default_strategy="astar", max_expansions=cfg.search.max_expansions)
    pipeline = VulnKGPipeline(g, client, pcfg)

    items = qa["items"]
    ans_items = [x for x in items if x["answerable"]]
    unans_items = [x for x in items if not x["answerable"]]
    rng = random.Random(2024)
    by_t: dict[str, list[dict]] = defaultdict(list)
    for it in ans_items:
        by_t[it["type"]].append(it)
    chosen: list[dict] = []
    for t in sorted(by_t):
        pool = list(by_t[t])
        rng.shuffle(pool)
        chosen.extend(pool[: args.per_type])
    chosen.extend(unans_items)
    chosen.sort(key=lambda x: x["id"])
    print(f"消融样本: {len(chosen)} 题（可答 {len(chosen)-len(unans_items)} + 不可答 {len(unans_items)}）")

    cache_dir = RESULTS / "ablation_cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    records: list[dict] = []
    t0 = time.time()
    for i, it in enumerate(chosen, 1):
        cfile = cache_dir / f"{it['id']}.json"
        if cfile.exists() and not args.no_cache:
            records.append(json.loads(cfile.read_text(encoding="utf-8")))
            continue
        # 检索分析（LLM 解析 + 搜索 + 证据/反例）
        ctx = pipeline.analyze(it["question"], use_llm=True, model=args.model)
        rec: dict[str, Any] = {"id": it["id"], "type": it["type"], "question": it["question"], "answerable": it["answerable"],
                               "gold_ids": it["gold_ids"], "entity_kind": it["entity_kind"], "modes": {}}
        early = ctx["early_refusal"]
        items_ev = ctx["items"]
        negs = ctx["negatives"]
        pos_text = render_evidence_text(items_ev) if items_ev else ""
        neg_text = render_negative_text(negs) if negs else ""
        pids = {it2.pid for it2 in items_ev}

        # 1) direct：不看证据，直接作答
        d = direct_answer(client, it["question"], args.model)
        rec["modes"]["direct"] = d

        # 2) rag：只给正证据，不给反例，不做落证拒答
        if early is not None:
            rag = {"answer": "", "refused": True, "confidence": 0.0, "reason": f"检索阶段拒答：{early[0]}", "source": "rag", "llm": None}
        else:
            try:
                draft, chat = generate_with_llm(client, it["question"], pos_text, "", valid_pids=pids, model=args.model)
                rag = {"answer": draft.answer, "refused": draft.refused, "confidence": draft.confidence, "reason": draft.reason, "source": "rag",
                       "llm": {"latency_s": round(chat.latency_s, 3), "eval_tokens": chat.eval_tokens, "tokens_per_s": round(chat.tokens_per_s, 2)}}
            except LLMError as exc:
                rag = {"answer": "", "refused": True, "confidence": 0.0, "reason": f"LLMError: {exc}", "source": "rag", "llm": None}
        rec["modes"]["rag"] = rag

        # 3) contrastive：正证据 + 反例 + 落证拒答（= 完整管线逻辑）
        if early is not None:
            con = {"answer": "", "refused": True, "confidence": 0.0, "reason": f"检索阶段拒答：{early[0]}", "source": "contrastive", "llm": None}
        else:
            try:
                draft, chat = generate_with_llm(client, it["question"], pos_text, neg_text, valid_pids=pids, model=args.model)
                ans, refused, conf, reason = draft.answer, draft.refused, draft.confidence, draft.reason
                g_res = verify_grounding(ans, pos_text) if ans else GroundingResult(True, [], [])
                flags: list[str] = []
                if not refused and not g_res.supported:
                    refused = True
                    ans = ""
                    conf = 0.0
                    reason = f"落证拒答：模型输出含证据未支持实体 {', '.join(g_res.unsupported)}"
                    flags.append("grounding_rejected")
                con = {"answer": ans, "refused": refused, "confidence": conf, "reason": reason, "source": "contrastive",
                       "grounding_supported": g_res.supported, "unsupported_entities": g_res.unsupported, "flags": flags,
                       "llm": {"latency_s": round(chat.latency_s, 3), "eval_tokens": chat.eval_tokens, "tokens_per_s": round(chat.tokens_per_s, 2)}}
            except LLMError as exc:
                con = {"answer": "", "refused": True, "confidence": 0.0, "reason": f"LLMError: {exc}", "source": "contrastive", "llm": None}
        rec["modes"]["contrastive"] = con

        # 打分 + 幻觉统计（direct 以空证据评估落证；rag/contrastive 以正证据评估）
        for mode, ev_text in (("direct", ""), ("rag", pos_text), ("contrastive", pos_text)):
            m = rec["modes"][mode]
            pred = extract_pred_ids(m["answer"], it["entity_kind"], g, lexicon)
            sc = score_answer(pred, it["gold_ids"], m["refused"], it["answerable"])
            hs = hallucination_stats(m["answer"], ev_text, g, it["gold_ids"], it["entity_kind"], lexicon)
            m["pred_ids"] = sorted(pred)
            m["score"] = sc
            m["halluc"] = hs
            m["correct_refusal"] = bool(m["refused"]) if not it["answerable"] else None

        cfile.write_text(json.dumps(rec, ensure_ascii=False), encoding="utf-8")
        records.append(rec)
        if i % 5 == 0 or i == len(chosen):
            print(f"  [{i}/{len(chosen)}] {it['id']} ({time.time()-t0:.0f}s)", flush=True)

    modes = ["direct", "rag", "contrastive"]
    summary: dict[str, Any] = {}
    ans = [r for r in records if r["answerable"]]
    unans = [r for r in records if not r["answerable"]]
    for mode in modes:
        ms = [r["modes"][mode] for r in ans]
        mu = [r["modes"][mode] for r in unans]
        tot_ent = sum(m["halluc"]["n_entities"] for r in ans + unans for m in [r["modes"][mode]])
        tot_uns = sum(m["halluc"]["n_unsupported"] for r in ans + unans for m in [r["modes"][mode]])
        tot_ids = sum(m["halluc"]["n_ids"] for r in ans + unans for m in [r["modes"][mode]])
        tot_non = sum(len(m["halluc"]["nonexistent_ids"]) for r in ans + unans for m in [r["modes"][mode]])
        summary[mode] = {
            "answerable_mean_f1": round(sum(m["score"]["f1"] for m in ms) / max(1, len(ms)), 4),
            "answerable_precision": round(sum(m["score"]["precision"] for m in ms) / max(1, len(ms)), 4),
            "answerable_recall": round(sum(m["score"]["recall"] for m in ms) / max(1, len(ms)), 4),
            "answerable_full_match": round(sum(m["score"]["full_match"] for m in ms) / max(1, len(ms)), 4),
            "answerable_hit": round(sum(m["score"]["hit"] for m in ms) / max(1, len(ms)), 4),
            "answerable_refusal_rate": round(sum(m["refused"] for m in ms) / max(1, len(ms)), 4),
            "unanswerable_refusal_rate": round(sum(m["refused"] for m in mu) / max(1, len(mu)), 4),
            "unanswerable_false_answer_rate": round(sum(not m["refused"] for m in mu) / max(1, len(mu)), 4),
            "entity_count": tot_ent,
            "unsupported_entity_count": tot_uns,
            "unsupported_entity_rate": round(tot_uns / tot_ent, 4) if tot_ent else 0.0,
            "nonexistent_id_count": tot_non,
            "nonexistent_id_rate": round(tot_non / tot_ids, 4) if tot_ids else 0.0,
            "mean_wrong_pred": round(sum(m["halluc"].get("n_wrong_pred", 0) for m in ms) / max(1, len(ms)), 2),
        }
    payload = {
        "mode": "ablation",
        "config": {"model": args.model, "per_type": args.per_type, "n_items": len(chosen), "n_answerable": len(ans), "n_unanswerable": len(unans)},
        "summary": summary,
        "records": records,
        "wall_seconds": round(time.time() - t0, 2),
    }
    out = RESULTS / "eval_ablation.json"
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print("\n== 生成方式消融 ==")
    for mode in modes:
        s = summary[mode]
        print(f"  {mode:<12} F1={s['answerable_mean_f1']:.3f} 全对={s['answerable_full_match']*100:.1f}% 命中={s['answerable_hit']*100:.1f}% "
              f"不可答拒答={s['unanswerable_refusal_rate']*100:.1f}% 未落证实体率={s['unsupported_entity_rate']*100:.1f}% "
              f"不存在ID率={s['nonexistent_id_rate']*100:.1f}%")
    print(f"written -> {out} | {payload['wall_seconds']}s")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["retrieval", "e2e", "ablation"], required=True)
    parser.add_argument("--model", default="qwen3:8b")
    parser.add_argument("--strategy", default="astar")
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--tag", default="")
    parser.add_argument("--per-type", type=int, default=6)
    parser.add_argument("--no-cache", action="store_true")
    args = parser.parse_args()
    if args.mode == "retrieval":
        return run_retrieval(args)
    if args.mode == "e2e":
        return run_e2e(args)
    return run_ablation(args)


if __name__ == "__main__":
    sys.exit(main())
