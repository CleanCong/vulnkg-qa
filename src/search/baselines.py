"""基线搜索：BFS（M0 可用）与 DFS 占位。"""

from __future__ import annotations

from collections import deque

from src.kg.store import GraphStore
from src.search.base import Path, SearchStrategy


class BFSSearch(SearchStrategy):
    """按跳数逐层扩展，返回不超过 max_paths 条可达路径；用于对照的朴素基线。"""

    name = "bfs"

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
        if not graph.has_node(source):
            return [], 0
        if source in targets:
            return [Path(nodes=[source], relations=[])], 0

        frontier: deque[Path] = deque([Path(nodes=[source], relations=[])])
        visited: set[str] = {source}
        results: list[Path] = []
        expanded = 0

        while frontier and expanded < max_expansions and len(results) < max_paths:
            path = frontier.popleft()
            if path.hops >= max_hops:
                continue
            expanded += 1
            for nxt, edge in graph.out_neighbors(path.nodes[-1]):
                if nxt in visited:
                    continue
                visited.add(nxt)
                new_path = Path(nodes=[*path.nodes, nxt], relations=[*path.relations, edge.relation])
                if nxt in targets:
                    results.append(new_path)
                    if len(results) >= max_paths:
                        break
                else:
                    frontier.append(new_path)
        return results, expanded


class DFSSearch(SearchStrategy):
    name = "dfs"

    def _search(self, graph, source, targets, *, max_hops, max_expansions, max_paths):  # type: ignore[override]
        raise NotImplementedError("M2 实现：DFS 基线（带深度限制与 visited 去环）")
