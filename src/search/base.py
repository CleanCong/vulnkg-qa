"""路径搜索统一接口与结果对象（M2 的 A*/MCTS/GA/混合策略都实现 SearchStrategy）。"""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable, Iterator

from src.kg.store import Edge, GraphStore

DIR_FWD = "fwd"
DIR_REV = "rev"
DIR_BOTH = "both"


@dataclass
class Path:
    nodes: list[str]
    relations: list[str]
    score: float = 0.0
    directions: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.directions and self.relations:
            self.directions = [DIR_FWD] * len(self.relations)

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


def iter_neighbors(
    graph: GraphStore,
    node_id: str,
    direction: str = DIR_BOTH,
) -> Iterator[tuple[str, str, str, Edge]]:
    """产出 (邻接节点, 关系, 方向, 边)。direction: fwd 仅正向、rev 仅反向、both 双向。

    反向遍历用于 PRODUCT←AFFECTS←CVE 这类"从产品找漏洞"的查询；
    反向步的 relations 仍记录边本身的 relation，方向记在 Path.directions 中。
    """
    if direction != DIR_REV:
        for e in graph.out_edges(node_id):
            yield e.target, e.relation, DIR_FWD, e
    if direction != DIR_FWD:
        for e in graph.in_edges(node_id):
            yield e.source, e.relation, DIR_REV, e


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
        direction: str = DIR_BOTH,
        context: Any = None,
    ) -> SearchResult:
        target_set = set(targets)
        t0 = time.perf_counter()
        paths, expanded = self._search(
            graph,
            source,
            target_set,
            max_hops=max_hops,
            max_expansions=max_expansions,
            max_paths=max_paths,
            direction=direction,
            context=context,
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
        direction: str = DIR_BOTH,
        context: Any = None,
    ) -> tuple[list[Path], int]:
        raise NotImplementedError
