"""路径搜索统一接口与结果对象（M2 的 A*/MCTS/GA 都实现 SearchStrategy）。"""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable

from src.kg.store import GraphStore


@dataclass
class Path:
    nodes: list[str]
    relations: list[str]
    score: float = 0.0

    @property
    def hops(self) -> int:
        return len(self.relations)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SearchResult:
    strategy: str
    paths: list[Path] = field(default_factory=list)
    expanded: int = 0
    elapsed_ms: float = 0.0

    @property
    def found(self) -> bool:
        return bool(self.paths)

    def to_dict(self) -> dict[str, Any]:
        return {
            "strategy": self.strategy,
            "found": self.found,
            "expanded": self.expanded,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "paths": [p.to_dict() for p in self.paths],
        }


class SearchStrategy(ABC):
    name: str = "base"

    def search(
        self,
        graph: GraphStore,
        source: str,
        targets: Iterable[str],
        *,
        max_hops: int = 3,
        max_expansions: int = 2000,
        max_paths: int = 5,
    ) -> SearchResult:
        target_set = set(targets)
        t0 = time.perf_counter()
        paths, expanded = self._search(
            graph, source, target_set, max_hops=max_hops, max_expansions=max_expansions, max_paths=max_paths
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return SearchResult(strategy=self.name, paths=paths, expanded=expanded, elapsed_ms=elapsed_ms)

    @abstractmethod
    def _search(
        self,
        graph: GraphStore,
        source: str,
        targets: set[str],
        *,
        max_hops: int,
        max_expansions: int,
        max_paths: int,
    ) -> tuple[list[Path], int]:
        raise NotImplementedError
