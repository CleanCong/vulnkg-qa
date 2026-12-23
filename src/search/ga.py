"""遗传算法路径优化（M2 实现）。

规划：
- 个体：节点/关系序列编码的候选路径（可由 A*/MCTS 的候选集合初始化）
- 适应度：路径与问题的语义匹配度 + 目标命中 + 证据可信度（KEV/CVSS）- 跳数惩罚
- 交叉：合并两条路径的公共前缀/后缀，或保留高适应度片段
- 变异：替换某个关系的候选、插入/删除一步（控制跳数上限）
- 输出：最优若干条路径，用于和 A*、MCTS 对比，以及做 GA 消融
"""

from __future__ import annotations

from src.search.base import SearchStrategy


class GeneticSearch(SearchStrategy):
    name = "ga"

    def __init__(self, population: int = 32, generations: int = 30, mutation_rate: float = 0.2) -> None:
        self.population = population
        self.generations = generations
        self.mutation_rate = mutation_rate

    def _search(self, graph, source, targets, *, max_hops, max_expansions, max_paths):  # type: ignore[override]
        raise NotImplementedError("M2 实现：路径编码 + 交叉/变异 + 适应度选择的遗传算法")
