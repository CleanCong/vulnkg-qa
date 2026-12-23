#!/usr/bin/env python
"""本地 Ollama 冒烟测试：检查服务、列出模型，并用查询解析任务测试 qwen3。

用法（在仓库根目录下）：
    python scripts/smoke_llm.py                # 只测主模型 qwen3:8b
    python scripts/smoke_llm.py --both         # 同时测 8b 与 4b
    python scripts/smoke_llm.py --model qwen3:8b
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.config import load_config  # noqa: E402
from src.llm.client import OllamaClient  # noqa: E402
from src.reasoning.query_parser import parse_query, parse_with_rules  # noqa: E402

SAMPLES = [
    "2024 年有哪些影响 Log4j 的、已列入 CISA KEV 的漏洞，它们分别属于什么 CWE？",
    "CVE-2021-44228 影响哪些产品和版本？",
    "哪些 Java 组件在 2023 年出现了 CWE-502 反序列化漏洞？",
]


def main() -> int:
    parser = argparse.ArgumentParser(description="Ollama qwen3 冒烟测试")
    parser.add_argument("--model", default=None, help="指定模型，默认用 config.toml 的 main_model")
    parser.add_argument("--both", action="store_true", help="主模型与辅模型都测")
    args = parser.parse_args()

    cfg = load_config()
    client = OllamaClient(cfg.llm)
    if not client.is_available():
        print(f"无法连接 Ollama: {cfg.llm.base_url}（请确认已启动 Ollama）")
        return 1

    print(f"Ollama 可用: {cfg.llm.base_url}")
    print("已安装模型:", ", ".join(client.list_models()))
    models = [args.model] if args.model else ([cfg.llm.main_model, cfg.llm.aux_model] if args.both else [cfg.llm.main_model])

    for model in models:
        print(f"\n== 模型: {model} ==")
        for q in SAMPLES:
            t0 = time.perf_counter()
            parsed = parse_query(q, client=client, use_llm=True, model=model)
            dt = time.perf_counter() - t0
            print(f"[{dt:5.1f}s] {q}")
            print(
                f"  source={parsed.source} intent={parsed.intent} cve={parsed.cve} product={parsed.product} "
                f"cwe={parsed.cwe} year={parsed.year!r} in_kev={parsed.in_kev} "
                f"hop_max={parsed.hop_max} need_cwe={parsed.need_cwe}"
            )

    print("\n规则基线示例:")
    print(" ", parse_with_rules(SAMPLES[0]).to_dict())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
