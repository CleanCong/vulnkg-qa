"""A* 路径搜索（M2）。

- 代价 g(n) = 已走跳数
- 启发 h(n) ∈ [0,1] 为"当前节点与问题语义的接近度"（越大越接近目标），故预估剩余代价取 1-h
- f(n) = g(n) + w * (1 - h(n))
- w=0 退化为一致代价搜索（UCS/BFS 等价），w 较大时更贪心；用于 M4 消融"去语义引导"
- 目标（targets）只用于判定是否到达，不参与启发计算，避免答案泄露
"""

from __future__ import annotations

import heapq
import itertools

from src.kg.store import GraphStore
from src.search.base import DIR_BOTH, Path, SearchStrategy, iter_neighbors
from src.search.heuristics import Heuristic, QueryContext, ZeroHeuristic, as_context


class AStarSearch(SearchStrategy):
    name = "astar"

    def __init__(self, heuristic: Heuristic | None = None, weight: float = 1.0) -> None:
        self.heuristic = heuristic
        self.weight = weight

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

        ctx: QueryContext = as_context(context)
        h = self.heuristic or ZeroHeuristic()
        w = self.weight
        counter = itertools.count()
        h0 = h.score(graph, source, ctx)
        # 堆元素 (f, -g, 序号, path)：f 相同时优先展开 g 更大（更深、更接近目标）的节点
        heap: list[tuple[float, int, int, Path]] = [
            (w * (1.0 - h0), 0, next(counter), Path(nodes=[source], relations=[], directions=[]))
        ]
        best_expanded_hops: dict[str, int] = {}
        seen_result_paths: set[tuple[str, ...]] = set()
        results: list[Path] = []
        expanded = 0

        while heap and expanded < max_expansions and len(results) < max_paths:
            _f, neg_g, _tie, path = heapq.heappop(heap)
            g = -neg_g
            last = path.nodes[-1]

            if last in targets:
                key = tuple(path.nodes)
                if key not in seen_result_paths:
                    seen_result_paths.add(key)
                    path.score = round(h.score(graph, last, ctx), 4)
                    results.append(path)
                continue

            # 同一节点若已以更少跳数展开过，则跳过（保持最优性，避免重复扩展）
            prev = best_expanded_hops.get(last)
            if prev is not None and g >= prev:
                continue
            best_expanded_hops[last] = g

            if path.hops >= max_hops:
                continue

            expanded += 1
            for nxt, rel, d, _edge in iter_neighbors(graph, last, direction):
                if nxt in path.nodes:  # 简单路径，避免环
                    continue
                new_path = Path(
                    nodes=[*path.nodes, nxt],
                    relations=[*path.relations, rel],
                    directions=[*path.directions, d],
                )
                g2 = g + 1
                if nxt in targets:
                    h2 = 1.0
                else:
                    h2 = h.score(graph, nxt, ctx)
                f2 = g2 + w * (1.0 - h2)
                heapq.heappush(heap, (f2, -g2, next(counter), new_path))

        return results, expanded
