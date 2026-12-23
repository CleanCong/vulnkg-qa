"""M3 管线冒烟：用本地 Qwen3 跑几道真实问题，检查解析 → 搜索 → 作答 → 落证全链路。

用法:
  python scripts/smoke_pipeline.py                 # 默认 5 题，qwen3:8b
  python scripts/smoke_pipeline.py --model qwen3:4b --limit 3
  python scripts/smoke_pipeline.py --no-llm        # 只用规则解析 + 模板作答（离线检查）
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.config import load_config  # noqa: E402
from src.kg.store import GraphStore  # noqa: E402
from src.llm.client import OllamaClient  # noqa: E402
from src.pipeline import PipelineConfig, VulnKGPipeline  # noqa: E402

QUESTIONS = [
    "CVE-2023-27524 影响了哪些产品？",
    "CVE-2023-44487 相关的 CWE 是什么？",
    "Apache Tomcat 有哪些已列入 CISA KEV 的漏洞？",
    "2024 年有哪些影响 apache 的、已列入 CISA KEV 的漏洞？",
    "给 CVE-2023-46604 的修复建议是什么？",
]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default=None)
    parser.add_argument("--limit", type=int, default=len(QUESTIONS))
    parser.add_argument("--no-llm", action="store_true")
    parser.add_argument("--strategy", default="astar")
    args = parser.parse_args()

    cfg = load_config()
    graph = GraphStore.load(cfg.paths.processed / "kg.json")
    client = OllamaClient(cfg.llm)
    if not args.no_llm and not client.is_available():
        print("Ollama 不可用，改用 --no-llm 模式")
        args.no_llm = True
    pcfg = PipelineConfig(
        max_expansions=cfg.search.max_expansions,
        mcts_simulations=cfg.search.mcts_simulations,
        ga_population=cfg.search.ga_population,
        ga_generations=cfg.search.ga_generations,
    )
    pipeline = VulnKGPipeline(graph, None if args.no_llm else client, pcfg)

    for i, q in enumerate(QUESTIONS[: args.limit], 1):
        t0 = time.perf_counter()
        res = pipeline.answer(q, strategy=args.strategy, use_llm=not args.no_llm, model=args.model)
        dt = time.perf_counter() - t0
        print(f"\n[{i}/{min(args.limit, len(QUESTIONS))}] {q}  ({dt:.1f}s)")
        print(f"  intent={res['parsed']['intent']} source={res['plan']['source']} target={res['plan']['target_type']} hops={res['plan']['max_hops']}")
        print(f"  证据 {len(res['evidence'])} 条，反例 {len(res['negatives'])} 条，展开 {res['diagnostics'].get('search_expanded')}，flags={res['flags']}")
        if res["refused"]:
            print(f"  [拒答] {res['reason']}")
        else:
            print(f"  回答（conf={res['confidence']}）：{res['answer']}")
            print(f"  引用：{res['cited_paths']}；说明：{res['reason']}")
            g = res["grounding"]
            print(f"  落证：supported={g['supported']} cited={g['cited']} unsupported={g['unsupported']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
