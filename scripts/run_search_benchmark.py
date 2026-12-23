"""M2 基准：在真实图谱上采样多跳任务，比较 BFS / DFS / UCS(A*,w=0) / A* / MCTS / GA / A*+GA。

任务由脚本从图谱自动构造（答案由图查询得到，类似 M4 评测题的生成方式）：
  cve_products           CVE -> 受影响产品            1 跳
  cve_vendor             CVE -> 产品 -> 厂商           2 跳
  cve_cwe_parent         CVE -> CWE -> 父 CWE          2 跳
  product_cves           产品 <- CVE（反向）            1 跳
  product_cwe            产品 <- CVE -> CWE           2 跳
  cwe_products           CWE <- CVE -> 产品           2 跳
  cve_same_cwe_products  CVE -> CWE <- CVE -> 产品     3 跳
  reach_3hop             随机 (起点, 目标) 对，最短距离恰为 3 跳；目标描述来自目标节点名称/描述

用法:
  python scripts/run_search_benchmark.py            # 默认 10 题/类，seed=42
  python scripts/run_search_benchmark.py --per-type 5 --max-expansions 1000
"""

from __future__ import annotations

import argparse
import csv
import json
import random
import sys
import time
from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.kg.schema import (  # noqa: E402
    NODE_CVE,
    NODE_CWE,
    NODE_PRODUCT,
    NODE_VENDOR,
    REL_AFFECTS,
    REL_CWE_CHILD_OF,
    REL_HAS_CWE,
    REL_PART_OF,
)
from src.kg.store import GraphStore  # noqa: E402
from src.search.base import iter_neighbors  # noqa: E402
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
RESULTS = ROOT / "results"


@dataclass
class Task:
    id: str
    type: str
    source: str
    targets: list[str]
    max_hops: int
    context: dict
    question: str = ""
    meta: dict = field(default_factory=dict)


# --------------------------------------------------------------------------- 构图工具
def products_of(g: GraphStore, cve: str) -> set[str]:
    return {t for t, _ in g.out_neighbors(cve, REL_AFFECTS)}


def cwes_of(g: GraphStore, cve: str) -> set[str]:
    return {t for t, _ in g.out_neighbors(cve, REL_HAS_CWE)}


def vendors_of(g: GraphStore, product: str) -> set[str]:
    return {t for t, _ in g.out_neighbors(product, REL_PART_OF)}


def cves_of(g: GraphStore, product: str) -> set[str]:
    return {s for s, _ in g.in_neighbors(product, REL_AFFECTS)}


def cves_with_cwe(g: GraphStore, cwe: str) -> set[str]:
    return {s for s, _ in g.in_neighbors(cwe, REL_HAS_CWE)}


def parent_cwes(g: GraphStore, cwe: str) -> set[str]:
    return {t for t, _ in g.out_neighbors(cwe, REL_CWE_CHILD_OF)}


def cve_ids(g: GraphStore) -> list[str]:
    return [n.id for n in g.nodes.values() if n.type == NODE_CVE]


def product_ids(g: GraphStore) -> list[str]:
    return [n.id for n in g.nodes.values() if n.type == NODE_PRODUCT]


def cwe_ids(g: GraphStore) -> list[str]:
    return [n.id for n in g.nodes.values() if n.type == NODE_CWE]


def product_alias(g: GraphStore, pid: str) -> str:
    a = g.nodes[pid].attrs
    alias = (a.get("aliases") or [a.get("product", "")])[0]
    return alias or a.get("product", pid)



def shortest_distance(g: GraphStore, source: str, target: str, max_hops: int = 3) -> int:
    """无向 BFS 最短距离；不可达返回 -1。"""
    if source == target:
        return 0
    seen = {source}
    q: deque[tuple[str, int]] = deque([(source, 0)])
    while q:
        node, d = q.popleft()
        if d >= max_hops:
            continue
        for nxt, _rel, _dir, _e in iter_neighbors(graph=g, node_id=node):
            if nxt == target:
                return d + 1
            if nxt not in seen:
                seen.add(nxt)
                q.append((nxt, d + 1))
    return -1


def target_description(g: GraphStore, node_id: str) -> str:
    """给目标节点生成"问题式描述"（不含节点 ID，避免实体匹配泄露）。"""
    node = g.nodes[node_id]
    a = node.attrs
    if node.type == NODE_PRODUCT:
        return " ".join([a.get("vendor", ""), a.get("product", "")] + (a.get("aliases") or []))
    if node.type == NODE_CWE:
        return a.get("name", "")
    if node.type == NODE_CVE:
        return (a.get("desc") or "")[:200]
    return a.get("name", "")

# --------------------------------------------------------------------------- 任务生成
def build_tasks(g: GraphStore, per_type: int = 10, seed: int = 42) -> list[Task]:
    rng = random.Random(seed)
    tasks: list[Task] = []

    def sample(items: list[str], k: int) -> list[str]:
        items = list(items)
        rng.shuffle(items)
        return items[:k]

    def add(tid: str, ttype: str, source: str, targets: set[str], max_hops: int, ctx: dict, question: str, **meta) -> None:
        tasks.append(
            Task(id=tid, type=ttype, source=source, targets=sorted(targets), max_hops=max_hops, context=ctx, question=question, meta=meta)
        )

    all_cves = cve_ids(g)

    # 1) cve_products：1 跳，产品数 1..3（缩小答案集，让任务不平凡）
    cands = [c for c in all_cves if 1 <= len(products_of(g, c)) <= 3]
    for i, c in enumerate(sample(cands, per_type), 1):
        tg = products_of(g, c)
        add(
            f"cp{i:02d}", "cve_products", c, tg, 1,
            {"text": f"{c} 影响了哪些产品？", "target_type": NODE_PRODUCT, "entities": [c]},
            f"{c} 影响了哪些产品？",
        )

    # 2) cve_vendor：2 跳，CVE -> PRODUCT -> VENDOR（1..3 个产品、答案不超过 2 个厂商）
    cands = [c for c in all_cves if 1 <= len(products_of(g, c)) <= 3 and any(vendors_of(g, p) for p in products_of(g, c))]
    cands = [c for c in cands if len({v for p in products_of(g, c) for v in vendors_of(g, p)}) <= 2]
    for i, c in enumerate(sample(cands, per_type), 1):
        tg = {v for p in products_of(g, c) for v in vendors_of(g, p)}
        add(
            f"cv{i:02d}", "cve_vendor", c, tg, 2,
            {"text": f"{c} 影响的产品的厂商是什么？", "target_type": NODE_VENDOR, "entities": [c]},
            f"{c} 影响的产品的厂商是什么？",
        )

    # 3) cve_cwe_parent：2 跳，CVE -> CWE -> 父 CWE（只取有父节点的，且答案 1..2 个）
    cands = [c for c in all_cves if any(parent_cwes(g, w) for w in cwes_of(g, c))]
    cands = [c for c in cands if len({p for w in cwes_of(g, c) for p in parent_cwes(g, w)}) <= 2]
    for i, c in enumerate(sample(cands, per_type), 1):
        tg = {p for w in cwes_of(g, c) for p in parent_cwes(g, w)}
        add(
            f"cw{i:02d}", "cve_cwe_parent", c, tg, 2,
            {"text": f"{c} 所属 CWE 的父类是什么？", "target_type": NODE_CWE, "entities": [c]},
            f"{c} 所属 CWE 的父类是什么？",
        )

    # 4) product_cves：1 跳（反向 AFFECTS），CVE 数 3..8
    cands = [p for p in product_ids(g) if 3 <= len(cves_of(g, p)) <= 8]
    for i, p in enumerate(sample(cands, per_type), 1):
        tg = cves_of(g, p)
        name = product_alias(g, p)
        add(
            f"pc{i:02d}", "product_cves", p, tg, 1,
            {"text": f"{name} 有哪些漏洞？", "target_type": NODE_CVE, "entities": [name, p]},
            f"{name} 有哪些漏洞？",
        )

    # 5) product_cwe：2 跳（反向 AFFECTS 再正向 HAS_CWE），答案 2..6 个
    cands = [p for p in product_ids(g) if 3 <= len(cves_of(g, p)) <= 8]
    cands = [p for p in cands if 2 <= len({w for c in cves_of(g, p) for w in cwes_of(g, c)}) <= 6]
    for i, p in enumerate(sample(cands, per_type), 1):
        tg = {w for c in cves_of(g, p) for w in cwes_of(g, c)}
        if not tg:
            continue
        name = product_alias(g, p)
        add(
            f"pw{i:02d}", "product_cwe", p, tg, 2,
            {"text": f"{name} 的漏洞分别属于哪些 CWE 类型？", "target_type": NODE_CWE, "entities": [name, p]},
            f"{name} 的漏洞分别属于哪些 CWE 类型？",
        )

    # 6) cwe_products：2 跳（反向 HAS_CWE 再正向 AFFECTS）
    cands = []
    for w in cwe_ids(g):
        if not g.in_neighbors(w, REL_HAS_CWE):
            continue
        prods = {p for c in cves_with_cwe(g, w) for p in products_of(g, c)}
        if 3 <= len(prods) <= 15:
            cands.append(w)
    for i, w in enumerate(sample(cands, per_type), 1):
        tg = {p for c in cves_with_cwe(g, w) for p in products_of(g, c)}
        add(
            f"wp{i:02d}", "cwe_products", w, tg, 2,
            {"text": f"{w} 这类漏洞影响哪些产品？", "target_type": NODE_PRODUCT, "entities": [w]},
            f"{w} 这类漏洞影响哪些产品？",
        )

    # 7) cve_same_cwe_products：3 跳（CVE -> CWE <- CVE -> PRODUCT），排除源 CVE 直接影响的产品
    cands = [c for c in all_cves if cwes_of(g, c)]
    rng.shuffle(cands)
    count = 0
    for c in cands:
        if count >= per_type:
            break
        if not (1 <= len(products_of(g, c)) <= 3):
            continue
        own = products_of(g, c)
        tg = set()
        for w in cwes_of(g, c):
            for c2 in cves_with_cwe(g, w):
                if c2 != c:
                    tg |= products_of(g, c2) - own
        if not (3 <= len(tg) <= 15):
            continue
        count += 1
        add(
            f"sp{count:02d}", "cve_same_cwe_products", c, tg, 3,
            {"text": f"与 {c} 属于同一 CWE 的其他漏洞影响了哪些产品？", "target_type": NODE_PRODUCT, "entities": [c]},
            f"与 {c} 属于同一 CWE 的其他漏洞影响了哪些产品？",
        )


    # 8) reach_3hop：随机 (起点, 目标) 对，最短距离恰为 3；目标由问题文本描述，需要语义启发才能快速定位
    src_pool = [c for c in all_cves if 3 <= len(products_of(g, c)) <= 6]
    rng.shuffle(src_pool)
    count = 0
    for src in src_pool:
        if count >= per_type:
            break
        # 枚举 3 跳内节点，找最短距离恰为 3 的目标
        dist: dict[str, int] = {src: 0}
        dq: deque[str] = deque([src])
        while dq:
            node = dq.popleft()
            d = dist[node]
            if d == 3:
                continue
            for nxt, _rel, _dir, _e in iter_neighbors(graph=g, node_id=node):
                if nxt not in dist:
                    dist[nxt] = d + 1
                    dq.append(nxt)
        far = [
            nid
            for nid, d in dist.items()
            if d == 3 and g.nodes[nid].type in (NODE_PRODUCT, NODE_CWE, NODE_CVE) and nid != src
        ]
        if not far:
            continue
        targets = rng.sample(far, min(2, len(far)))
        t0 = targets[0]
        ttype = g.nodes[t0].type
        desc = target_description(g, t0)
        question = f"从 {src} 出发，在 3 跳内找到与之相关的实体：{desc}"
        count += 1
        add(
            f"r3{count:02d}", "reach_3hop", src, set(targets), 3,
            {"text": question, "target_type": ttype, "entities": [src]},
            question,
        )

    return tasks


# --------------------------------------------------------------------------- 运行
def build_strategies(args, heuristic: SemanticHeuristic) -> dict:
    return {
        "bfs": BFSSearch(),
        "dfs": DFSSearch(),
        "ucs": AStarSearch(heuristic=ZeroHeuristic(), weight=0.0),
        "astar": AStarSearch(heuristic=heuristic, weight=1.0),
        "astar_w2": AStarSearch(heuristic=heuristic, weight=2.0),
        "mcts": MCTSSearch(simulations=args.mcts_simulations, heuristic=heuristic, seed=0),
        "ga": GeneticSearch(population=args.ga_population, generations=args.ga_generations, heuristic=heuristic, seed=0),
        "astar+ga": AStarGASearch(
            heuristic=heuristic,
            weight=1.0,
            ga_population=args.ga_population,
            ga_generations=args.ga_generations,
            seed=0,
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--per-type", type=int, default=10)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--max-expansions", type=int, default=2000)
    parser.add_argument("--max-paths", type=int, default=3)
    parser.add_argument("--mcts-simulations", type=int, default=200)
    parser.add_argument("--ga-population", type=int, default=32)
    parser.add_argument("--ga-generations", type=int, default=30)
    parser.add_argument("--tag", default="")
    args = parser.parse_args()

    t0 = time.time()
    g = GraphStore.load(KG_PATH)
    tasks = build_tasks(g, per_type=args.per_type, seed=args.seed)
    heuristic = SemanticHeuristic()
    strategies = build_strategies(args, heuristic)
    print(f"图: {g.num_nodes} 节点 / {g.num_edges} 边；任务 {len(tasks)} 道；策略 {len(strategies)} 种；预算 {args.max_expansions}", flush=True)

    records: list[dict] = []
    for i, task in enumerate(tasks, 1):
        ctx = QueryContext(**task.context)
        # 预热：对全图节点打分一次，使后续各策略共享同一份打分缓存（打分耗时单列，不计入检索耗时）
        tw = time.perf_counter()
        for nid in g.nodes:
            heuristic.score(g, nid, ctx)
        warm_ms = round((time.perf_counter() - tw) * 1000.0, 3)
        row = {
            "task_id": task.id,
            "task_type": task.type,
            "source": task.source,
            "n_targets": len(task.targets),
            "max_hops": task.max_hops,
            "heuristic_warm_ms": warm_ms,
        }
        for name, strat in strategies.items():
            res = strat.search(
                g,
                task.source,
                task.targets,
                max_hops=task.max_hops,
                max_expansions=args.max_expansions,
                max_paths=args.max_paths,
                context=ctx,
            )
            hit = any(p.nodes[-1] in set(task.targets) for p in res.paths)
            first_hops = res.paths[0].hops if res.paths else -1
            row[name] = {
                "hit": hit,
                "n_paths": len(res.paths),
                "expanded": res.expanded,
                "elapsed_ms": round(res.elapsed_ms, 3),
                "first_hops": first_hops,
            }
        records.append(row)
        if i % 10 == 0 or i == len(tasks):
            print(f"  进度 {i}/{len(tasks)}", flush=True)

    # 汇总
    names = list(strategies.keys())
    summary: dict[str, dict] = {}
    for name in names:
        hits = [r[name]["hit"] for r in records]
        exps = [r[name]["expanded"] for r in records]
        times = [r[name]["elapsed_ms"] for r in records]
        hops = [r[name]["first_hops"] for r in records if r[name]["hit"]]
        times_sorted = sorted(times)
        p95 = times_sorted[int(0.95 * (len(times_sorted) - 1))]
        summary[name] = {
            "hit_rate": round(sum(hits) / len(hits), 4),
            "mean_expanded": round(sum(exps) / len(exps), 1),
            "median_expanded": sorted(exps)[len(exps) // 2],
            "mean_ms": round(sum(times) / len(times), 2),
            "p95_ms": round(p95, 2),
            "mean_first_hops": round(sum(hops) / len(hops), 2) if hops else None,
        }

    # 分题型命中率
    by_type: dict[str, dict[str, float]] = defaultdict(dict)
    for ttype in sorted({r["task_type"] for r in records}):
        rows = [r for r in records if r["task_type"] == ttype]
        for name in names:
            by_type[ttype][name] = round(sum(r[name]["hit"] for r in rows) / len(rows), 3)

    payload = {
        "config": {
            "per_type": args.per_type,
            "seed": args.seed,
            "max_expansions": args.max_expansions,
            "max_paths": args.max_paths,
            "mcts_simulations": args.mcts_simulations,
            "ga_population": args.ga_population,
            "ga_generations": args.ga_generations,
            "n_tasks": len(tasks),
        },
        "graph": g.stats(),
        "summary": summary,
        "heuristic_mean_warm_ms": round(sum(r["heuristic_warm_ms"] for r in records) / len(records), 2),
        "by_type_hit_rate": by_type,
        "tasks": [{k: v for k, v in t.__dict__.items()} for t in tasks],
        "records": records,
        "wall_seconds": round(time.time() - t0, 2),
    }
    RESULTS.mkdir(parents=True, exist_ok=True)
    tag = f"_{args.tag}" if args.tag else ""
    out_json = RESULTS / f"search_benchmark{tag}.json"
    out_json.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    out_csv = RESULTS / f"search_benchmark{tag}.csv"
    with out_csv.open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["strategy", "hit_rate", "mean_expanded", "median_expanded", "mean_ms", "p95_ms", "mean_first_hops"])
        for name in names:
            s = summary[name]
            w.writerow([name, s["hit_rate"], s["mean_expanded"], s["median_expanded"], s["mean_ms"], s["p95_ms"], s["mean_first_hops"]])

    # 控制台表
    header = f"{'strategy':<10}{'hit':>7}{'exp_mean':>10}{'exp_med':>9}{'ms_mean':>9}{'ms_p95':>8}{'hops':>6}"
    print("\n" + header)
    for name in names:
        s = summary[name]
        print(f"{name:<10}{s['hit_rate']*100:>6.1f}%{s['mean_expanded']:>10.1f}{s['median_expanded']:>9}{s['mean_ms']:>9.2f}{s['p95_ms']:>8.2f}{str(s['mean_first_hops']):>6}")
    print("\n分题型命中率：")
    print(f"{'task_type':<24}" + "".join(f"{n:>10}" for n in names))
    for ttype in sorted(by_type):
        print(f"{ttype:<24}" + "".join(f"{by_type[ttype][n]*100:>9.0f}%" for n in names))
    print(f"\n语义打分预热（全图 1 次/题）均值: {payload['heuristic_mean_warm_ms']} ms")
    print(f"输出: {out_json.name} / {out_csv.name} | 用时 {payload['wall_seconds']}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
