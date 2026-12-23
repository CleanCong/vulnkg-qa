"""MCTS 路径搜索（M2 实现）。

规划：
- 选择：UCT = Q/N + c * sqrt(ln(N_parent) / N_child)
- 扩展：从当前路径末端扩展一个或多个可行关系
- 模拟：用启发式（语义相似度）快速 rollout 到目标或 max_hops
- 回传：按"是否命中目标 + 路径置信度"回传价值
- 重点对比 A*：在长路径/分支多时是否更稳，以及扩展节点数与时延的权衡
"""

from __future__ import annotations

from src.search.base import SearchStrategy


class MCTSSearch(SearchStrategy):
    name = "mcts"

    def __init__(self, simulations: int = 200, c_uct: float = 1.4, rollout_horizon: int | None = None) -> None:
        self.simulations = simulations
        self.c_uct = c_uct
        self.rollout_horizon = rollout_horizon

    def _search(self, graph, source, targets, *, max_hops, max_expansions, max_paths):  # type: ignore[override]
        raise NotImplementedError("M2 实现：UCT 选择 + 启发式 rollout 的 MCTS 路径搜索")
