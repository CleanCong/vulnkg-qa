"""A* + GA 混合搜索（M2）。

流程：
1) A*（带语义启发）先用部分预算找到一批候选目标路径（最多 max_paths*4 条）；
2) 把候选路径作为 GA 的初始种群种子（不足部分随机游走补齐），
   GA 通过"公共节点交叉 + 变异"组合出新的候选路径，试图找到更多/更优路径；
3) 若 GA 未产出任何命中路径，退回 A* 的候选结果。
返回的 expanded = A* 节点展开数 + GA 适应度评估次数。
"""

from __future__ import annotations

from src.kg.store import GraphStore
from src.search.a_star import AStarSearch
from src.search.base import DIR_BOTH, Path, SearchStrategy
from src.search.ga import GeneticSearch
from src.search.heuristics import Heuristic


class AStarGASearch(SearchStrategy):
    name = "astar+ga"

    def __init__(
        self,
        heuristic: Heuristic | None = None,
        weight: float = 1.0,
        ga_population: int = 32,
        ga_generations: int = 30,
        ga_mutation_rate: float = 0.2,
        seed: int = 0,
        astar_budget_ratio: float = 0.6,
    ) -> None:
        self.heuristic = heuristic
        self.weight = weight
        self.ga_population = ga_population
        self.ga_generations = ga_generations
        self.ga_mutation_rate = ga_mutation_rate
        self.seed = seed
        self.astar_budget_ratio = astar_budget_ratio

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
        astar_budget = max(1, int(max_expansions * self.astar_budget_ratio))
        astar = AStarSearch(heuristic=self.heuristic, weight=self.weight)
        res = astar.search(
            graph,
            source,
            targets,
            max_hops=max_hops,
            max_expansions=astar_budget,
            max_paths=max(max_paths * 4, 8),
            direction=direction,
            context=context,
        )
        ga_budget = max(1, max_expansions - res.expanded)
        ga = GeneticSearch(
            population=self.ga_population,
            generations=self.ga_generations,
            mutation_rate=self.ga_mutation_rate,
            heuristic=self.heuristic,
            seed=self.seed,
        )
        paths, evaluations = ga._run(
            graph,
            source,
            targets,
            max_hops=max_hops,
            max_expansions=ga_budget,
            max_paths=max_paths,
            direction=direction,
            context=context,
            seeds=res.paths,
        )
        if not paths:
            paths = res.paths[:max_paths]
        return paths, res.expanded + evaluations
