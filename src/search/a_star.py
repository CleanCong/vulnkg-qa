"""A* 路径搜索（M2 实现）。

规划：
- f(n) = g(n) + w * h(n)
- g(n) = 已走跳数（或负对数跳转概率）
- h(n) = LLM/嵌入模型给出的"当前节点到目标问题"的语义接近度（0-1，越大越接近目标）
- 启发项权重 w 可配置，并用于 M4 的消融实验（去语义引导 / w=0 退化为 UCS）
"""

from __future__ import annotations

from src.search.base import SearchStrategy


class AStarSearch(SearchStrategy):
    name = "astar"

    def __init__(self, heuristic=None, weight: float = 1.0) -> None:
        self.heuristic = heuristic
        self.weight = weight

    def _search(self, graph, source, targets, *, max_hops, max_expansions, max_paths):  # type: ignore[override]
        raise NotImplementedError("M2 实现：带启发式 h(n) 的优先队列 A* 搜索")
