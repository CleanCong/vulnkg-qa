"""读取 config.toml 并提供类型化的配置对象（仅依赖标准库）。"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class LLMConfig:
    base_url: str = "http://127.0.0.1:11434"
    main_model: str = "qwen3:8b"
    aux_model: str = "qwen3:4b"
    temperature: float = 0.0
    num_ctx: int = 4096
    num_predict: int = 256
    think: bool = False
    timeout_s: int = 180
    max_retries: int = 2


@dataclass(frozen=True)
class PathsConfig:
    raw: Path
    processed: Path
    eval: Path
    results: Path

    def ensure_dirs(self) -> None:
        for path in (self.raw, self.processed, self.eval, self.results):
            path.mkdir(parents=True, exist_ok=True)


@dataclass(frozen=True)
class SearchConfig:
    max_hops: int = 3
    max_expansions: int = 2000
    beam_width: int = 8
    mcts_simulations: int = 200
    ga_population: int = 32
    ga_generations: int = 30


@dataclass(frozen=True)
class AppConfig:
    root: Path
    project_name: str
    version: str
    llm: LLMConfig
    paths: PathsConfig
    search: SearchConfig


def load_config(path: str | os.PathLike[str] | None = None) -> AppConfig:
    """加载配置；默认读取项目根目录下的 config.toml。"""
    cfg_path = Path(path) if path else Path(os.environ.get("VULNKG_CONFIG", ROOT / "config.toml"))
    with cfg_path.open("rb") as f:
        data = tomllib.load(f)

    project = data.get("project", {})
    llm = LLMConfig(**data.get("llm", {}))
    paths_raw = data.get("paths", {})
    paths = PathsConfig(
        raw=ROOT / paths_raw.get("raw", "data/raw"),
        processed=ROOT / paths_raw.get("processed", "data/processed"),
        eval=ROOT / paths_raw.get("eval", "data/eval"),
        results=ROOT / paths_raw.get("results", "results"),
    )
    search = SearchConfig(**data.get("search", {}))
    return AppConfig(
        root=ROOT,
        project_name=project.get("name", "vulnkg-qa"),
        version=project.get("version", "0.1.0"),
        llm=llm,
        paths=paths,
        search=search,
    )
