"""基线搜索：BFS 与带深度限制的 DFS（均为双向可走，用于对照）。"""

from __future__ import annotations

from collections import deque

from src.kg.store import GraphStore
from src.search.base import DIR_BOTH, Path, SearchStrategy, iter_neighbors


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
        direction: str = DIR_BOTH,
        context=None,
    ) -> tuple[list[Path], int]:
        if not graph.has_node(source):
            return [], 0
        if source in targets:
            return [Path(nodes=[source], relations=[], score=1.0)], 0

        frontier: deque[Path] = deque([Path(nodes=[source], relations=[], directions=[])])
        visited: set[str] = {source}
        results: list[Path] = []
        expanded = 0

        while frontier and expanded < max_expansions and len(results) < max_paths:
            path = frontier.popleft()
            if path.hops >= max_hops:
                continue
            expanded += 1
            for nxt, rel, d, _edge in iter_neighbors(graph, path.nodes[-1], direction):
                if nxt in visited:
                    continue
                visited.add(nxt)
                new_path = Path(
                    nodes=[*path.nodes, nxt],
                    relations=[*path.relations, rel],
                    directions=[*path.directions, d],
                )
                if nxt in targets:
                    new_path.score = 1.0
                    results.append(new_path)
                    if len(results) >= max_paths:
                        break
                else:
                    frontier.append(new_path)
        return results, expanded


class DFSSearch(SearchStrategy):
    """深度优先 + 深度上限 + 路径级去环；会得到更长、更"偏"的路径，用作对照。"""

    name = "dfs"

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
        context=None,
    ) -> tuple[list[Path], int]:
        if not graph.has_node(source):
            return [], 0
        if source in targets:
            return [Path(nodes=[source], relations=[], score=1.0)], 0

        results: list[Path] = []
        expanded = 0
        stack: list[Path] = [Path(nodes=[source], relations=[], directions=[])]
        seen_paths: set[tuple[str, ...]] = set()

        while stack and expanded < max_expansions and len(results) < max_paths:
            path = stack.pop()
            if path.hops >= max_hops:
                continue
            expanded += 1
            # 逆序压栈，保证按邻接顺序深入
            neighbors = list(iter_neighbors(graph, path.nodes[-1], direction))
            for nxt, rel, d, _edge in reversed(neighbors):
                if nxt in path.nodes:  # 路径级去环
                    continue
                new_path = Path(
                    nodes=[*path.nodes, nxt],
                    relations=[*path.relations, rel],
                    directions=[*path.directions, d],
                )
                key = tuple(new_path.nodes)
                if key in seen_paths:
                    continue
                seen_paths.add(key)
                if nxt in targets:
                    new_path.score = 1.0
                    results.append(new_path)
                    if len(results) >= max_paths:
                        break
                else:
                    stack.append(new_path)
        return results, expanded
