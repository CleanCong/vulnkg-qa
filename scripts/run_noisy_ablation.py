"""M4 补充实验：干扰证据压力测试（noisy RAG vs 对比式标注反例）。

动机：在常规题上，约束规划已经把不合格候选过滤干净，普通 RAG 与对比式 RAG 差异很小。
本实验对带硬约束的题型（product_kev / product_year / vendor_kev_year）构造"混入未标注干扰候选"的证据集合：
  - noisy_rag   ：把与起点相关但违反约束的候选（N1..Nm）以普通证据（未标注已排除）形式混入正证据；
  - contrastive ：正证据照旧，干扰候选以"反例证据（已排除）"的标签单独给出。
比较：集合 F1、全对率、干扰候选污染率（答案中出现了被排除候选的 CVE 编号的比例）、落证拒答率。

用法：python scripts/run_noisy_ablation.py --model qwen3:8b --per-type 8
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import time
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.config import load_config  # noqa: E402
from src.eval.scoring import build_product_lexicon, extract_pred_ids, score_answer  # noqa: E402
from src.kg.store import GraphStore  # noqa: E402
from src.llm.client import OllamaClient  # noqa: E402
from src.pipeline import PipelineConfig, VulnKGPipeline  # noqa: E402
from src.reasoning.answerer import generate_with_llm  # noqa: E402
from src.reasoning.evidence import render_evidence_text, render_negative_text  # noqa: E402
from src.reasoning.verifier import CVE_RE, GroundingResult, verify_grounding  # noqa: E402

KG_PATH = ROOT / "data" / "processed" / "kg.json"
QA_PATH = ROOT / "data" / "eval" / "qa_v1.json"
TYPES = ("product_kev", "product_year", "vendor_kev_year")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default="qwen3:8b")
    parser.add_argument("--per-type", type=int, default=8)
    args = parser.parse_args()

    cfg = load_config()
    g = GraphStore.load(KG_PATH)
    qa = json.loads(QA_PATH.read_text(encoding="utf-8"))["items"]
    lexicon = build_product_lexicon(g)
    client = OllamaClient(cfg.llm)
    if not client.is_available():
        print("Ollama 不可用")
        return 1
    pipeline = VulnKGPipeline(g, client, PipelineConfig(max_evidence=12, max_negative=4))

    rng = random.Random(2024)
    by_t: dict[str, list[dict]] = defaultdict(list)
    for it in qa:
        if it["type"] in TYPES:
            by_t[it["type"]].append(it)
    chosen: list[dict] = []
    for t in TYPES:
        pool = list(by_t[t])
        rng.shuffle(pool)
        chosen.extend(pool[: args.per_type])
    print(f"压力测试样本: {len(chosen)} 题（{', '.join(f'{k}:{min(len(v), args.per_type)}' for k, v in by_t.items())}）", flush=True)

    recs: list[dict] = []
    t0 = time.time()
    for i, it in enumerate(chosen, 1):
        ctx = pipeline.analyze(it["question"], use_llm=True, model=args.model)
        if ctx["early_refusal"] is not None or not ctx["items"]:
            print(f"  skip {it['id']}（检索阶段拒答）", flush=True)
            continue
        items = ctx["items"]
        negs = ctx["negatives"]
        if not negs:
            continue
        pos_text = render_evidence_text(items)
        neg_text = render_negative_text(negs)
        # noisy_rag：把反例改写成未标注的普通证据（P 编号顺延），并隐去会暴露违规的元数据
        # （发布时间、KEV 状态），只保留编号与 CVSS，模拟"检索后未做约束校验"的证据
        noise_lines = []
        for k, n in enumerate(negs, 1):
            cvss = g.nodes[n.node_id].attrs.get("cvss")
            noise_lines.append(f"P{len(items) + k}: 候选漏洞: {n.node_id}（CVSS {cvss if cvss is not None else '未知'}）")
        noisy_text = pos_text + "\n" + "\n".join(noise_lines)
        noisy_pids = {itm.pid for itm in items} | {f"P{len(items) + k}" for k in range(1, len(negs) + 1)}

        rec: dict = {
            "id": it["id"], "type": it["type"], "question": it["question"], "gold_ids": it["gold_ids"],
            "entity_kind": it["entity_kind"], "negative_ids": [n.node_id for n in negs],
            "modes": {},
        }
        # 条件 A：noisy_rag（无标注干扰证据，无落证拒答）
        try:
            draft_a, _ = generate_with_llm(client, it["question"], noisy_text, "", valid_pids=noisy_pids, model=args.model)
            ans_a, ref_a, conf_a = draft_a.answer, draft_a.refused, draft_a.confidence
        except Exception as exc:  # noqa: BLE001
            ans_a, ref_a, conf_a = "", True, 0.0
            rec["error_a"] = str(exc)
        pred_a = extract_pred_ids(ans_a, it["entity_kind"], g, lexicon)
        neg_set = set(rec["negative_ids"])
        cve_in_a = {m.upper() for m in CVE_RE.findall(ans_a)}
        rec["modes"]["noisy_rag"] = {
            "answer": ans_a, "refused": ref_a, "confidence": conf_a,
            "pred_ids": sorted(pred_a),
            "score": score_answer(pred_a, it["gold_ids"], ref_a, True),
            "contaminated": bool(cve_in_a & neg_set),
            "contaminated_ids": sorted(cve_in_a & neg_set),
        }
        # 条件 B：contrastive（反例单独标注 + 落证拒答）
        try:
            draft_b, _ = generate_with_llm(client, it["question"], pos_text, neg_text, valid_pids={itm.pid for itm in items}, model=args.model)
            ans_b, ref_b, conf_b = draft_b.answer, draft_b.refused, draft_b.confidence
            gr = verify_grounding(ans_b, pos_text) if ans_b else GroundingResult(True, [], [])
            if not ref_b and not gr.supported:
                ans_b, ref_b, conf_b = "", True, 0.0
        except Exception as exc:  # noqa: BLE001
            ans_b, ref_b, conf_b = "", True, 0.0
            rec["error_b"] = str(exc)
        pred_b = extract_pred_ids(ans_b, it["entity_kind"], g, lexicon)
        cve_in_b = {m.upper() for m in CVE_RE.findall(ans_b)}
        rec["modes"]["contrastive"] = {
            "answer": ans_b, "refused": ref_b, "confidence": conf_b,
            "pred_ids": sorted(pred_b),
            "score": score_answer(pred_b, it["gold_ids"], ref_b, True),
            "contaminated": bool(cve_in_b & neg_set),
            "contaminated_ids": sorted(cve_in_b & neg_set),
        }
        recs.append(rec)
        if i % 4 == 0 or i == len(chosen):
            print(f"  [{i}/{len(chosen)}] {it['id']} ({time.time()-t0:.0f}s)", flush=True)

    summary: dict = {}
    for mode in ("noisy_rag", "contrastive"):
        ms = [r["modes"][mode] for r in recs]
        summary[mode] = {
            "n": len(ms),
            "mean_f1": round(sum(m["score"]["f1"] for m in ms) / max(1, len(ms)), 4),
            "precision": round(sum(m["score"]["precision"] for m in ms) / max(1, len(ms)), 4),
            "recall": round(sum(m["score"]["recall"] for m in ms) / max(1, len(ms)), 4),
            "full_match": round(sum(m["score"]["full_match"] for m in ms) / max(1, len(ms)), 4),
            "contamination_rate": round(sum(m["contaminated"] for m in ms) / max(1, len(ms)), 4),
            "contamination_total": sum(len(m["contaminated_ids"]) for m in ms),
            "refusal_rate": round(sum(m["refused"] for m in ms) / max(1, len(ms)), 4),
        }
    payload = {"mode": "noisy_ablation", "config": {"model": args.model, "per_type": args.per_type, "n_items": len(recs)},
               "summary": summary, "records": recs, "wall_seconds": round(time.time() - t0, 2)}
    out = ROOT / "results" / "eval_noisy_ablation.json"
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print("\n== 干扰证据压力测试 ==")
    for mode, s in summary.items():
        print(f"  {mode:<12} F1={s['mean_f1']:.3f} 全对={s['full_match']*100:.1f}% 污染率={s['contamination_rate']*100:.1f}% "
              f"被污染候选数={s['contamination_total']} 拒答率={s['refusal_rate']*100:.1f}%")
    print(f"written -> {out} | {payload['wall_seconds']}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
