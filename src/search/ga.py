"""遗传算法路径搜索（M2）。

- 个体：从起点出发的简单路径（节点 + 关系 + 方向编码），长度 1..max_hops
- 适应度：2.0*[到达目标] + 0.6*h(终点) + 0.15*mean(h(路径节点)) - 0.04*跳数
  （"到达目标"是目标测试，与 A* 的 goal test 同义；启发式 h 本身不接触 targets）
- 选择：锦标赛（默认 3 选 1）+ 精英保留
- 交叉：在两条路径的公共节点处拼接"p1 前缀 + p2 后缀"
- 变异：延长一步 / 替换最后一步 / 缩短一步 / 重新随机游走，按 mutation_rate 触发
- 固定随机种子；expanded 以"适应度评估次数"计（与 BFS/A* 的节点展开数不同，比较时需注明）
"""

from __future__ import annotations

import random

from src.kg.store import GraphStore
from src.search.base import DIR_BOTH, Path, SearchStrategy, iter_neighbors
from src.search.heuristics import Heuristic, QueryContext, ZeroHeuristic, as_context


class GeneticSearch(SearchStrategy):
    name = "ga"

    def __init__(
        self,
        population: int = 32,
        generations: int = 30,
        mutation_rate: float = 0.2,
        tournament_size: int = 3,
        elitism: int = 2,
        heuristic: Heuristic | None = None,
        seed: int = 0,
    ) -> None:
        self.population = population
        self.generations = generations
        self.mutation_rate = mutation_rate
        self.tournament_size = tournament_size
        self.elitism = elitism
        self.heuristic = heuristic
        self.seed = seed

    # ------------------------------------------------------------------ 个体操作
    def _neighbors(self, graph: GraphStore, path: Path, direction: str) -> list[tuple[str, str, str]]:
        return [
            (nxt, rel, d)
            for nxt, rel, d, _e in iter_neighbors(graph, path.nodes[-1], direction)
            if nxt not in path.nodes
        ]

    def _append(self, path: Path, step: tuple[str, str, str]) -> Path:
        nxt, rel, d = step
        return Path(
            nodes=[*path.nodes, nxt],
            relations=[*path.relations, rel],
            directions=[*path.directions, d],
        )

    def _random_walk(
        self,
        graph: GraphStore,
        source: str,
        targets: set[str],
        h: Heuristic,
        ctx: QueryContext,
        rng: random.Random,
        max_hops: int,
        direction: str,
    ) -> Path:
        path = Path(nodes=[source], relations=[], directions=[])
        target_len = rng.randint(1, max_hops)
        while path.hops < target_len:
            cands = self._neighbors(graph, path, direction)
            if not cands:
                break
            hit = next((c for c in cands if c[0] in targets), None)
            if hit is not None:
                path = self._append(path, hit)
                break
            # 启发式引导（带随机平局扰动）+ 偶尔纯随机
            if rng.random() < 0.7:
                c = max(cands, key=lambda x: h.score(graph, x[0], ctx) + rng.random() * 1e-6)
            else:
                c = cands[rng.randrange(len(cands))]
            path = self._append(path, c)
        return path

    def _fitness(
        self,
        graph: GraphStore,
        path: Path,
        targets: set[str],
        h: Heuristic,
        ctx: QueryContext,
    ) -> float:
        if not path.nodes:
            return -1e9
        end = path.nodes[-1]
        hit = 1.0 if end in targets else 0.0
        h_end = 1.0 if hit else h.score(graph, end, ctx)
        inner = [h.score(graph, n, ctx) for n in path.nodes[1:-1]]
        mean_h = (sum(inner) / len(inner)) if inner else 0.0
        return 2.0 * hit + 0.6 * h_end + 0.15 * mean_h - 0.04 * path.hops

    def _crossover(self, p1: Path, p2: Path, rng: random.Random, max_hops: int) -> Path:
        shared = [n for n in p1.nodes[1:] if n in p2.nodes[1:]]
        if not shared:
            return Path(nodes=list(p1.nodes), relations=list(p1.relations), directions=list(p1.directions))
        pivot = rng.choice(shared)
        i, j = p1.nodes.index(pivot), p2.nodes.index(pivot)
        prefix_nodes = p1.nodes[: i + 1]
        suffix_nodes = p2.nodes[j + 1 :]
        if any(n in prefix_nodes for n in suffix_nodes):
            return Path(nodes=list(p1.nodes), relations=list(p1.relations), directions=list(p1.directions))
        nodes = prefix_nodes + suffix_nodes
        if len(nodes) - 1 > max_hops:
            return Path(nodes=list(p1.nodes), relations=list(p1.relations), directions=list(p1.directions))
        return Path(
            nodes=nodes,
            relations=[*p1.relations[:i], *p2.relations[j:]],
            directions=[*p1.directions[:i], *p2.directions[j:]],
        )

    def _mutate(
        self,
        graph: GraphStore,
        path: Path,
        source: str,
        targets: set[str],
        h: Heuristic,
        ctx: QueryContext,
        rng: random.Random,
        max_hops: int,
        direction: str,
    ) -> Path:
        r = rng.random()
        if r < 0.35 and path.hops < max_hops:
            cands = self._neighbors(graph, path, direction)
            if cands:
                c = cands[rng.randrange(len(cands))]
                return self._append(path, c)
            return path
        if r < 0.70 and path.hops >= 1:
            # 替换最后一步：从倒数第二个节点的另一条邻接走
            if path.hops == 1:
                cands = [
                    (nxt, rel, d)
                    for nxt, rel, d, _e in iter_neighbors(graph, source, direction)
                    if nxt not in path.nodes
                ]
            else:
                prev = Path(nodes=path.nodes[:-2], relations=path.relations[:-2], directions=path.directions[:-2])
                cands = [
                    c for c in self._neighbors(graph, prev, direction) if c[0] != path.nodes[-1] and c[0] not in path.nodes
                ]
            if cands:
                c = max(cands, key=lambda x: h.score(graph, x[0], ctx) + rng.random() * 1e-6)
                base = Path(nodes=path.nodes[:-1], relations=path.relations[:-1], directions=path.directions[:-1])
                return self._append(base, c)
            return path
        if r < 0.85 and path.hops >= 2:
            return Path(nodes=path.nodes[:-1], relations=path.relations[:-1], directions=path.directions[:-1])
        # 重启：重新随机游走（保持与 source 对齐）
        if path.nodes and path.nodes[0] != source:
            path = Path(nodes=list(path.nodes), relations=list(path.relations), directions=list(path.directions))
        return self._random_walk(graph, source, targets, h, ctx, rng, max_hops, direction)

    # ------------------------------------------------------------------ 主流程
    def _run(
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
        seeds: list[Path] | None = None,
    ) -> tuple[list[Path], int]:
        if not graph.has_node(source):
            return [], 0
        if source in targets:
            return [Path(nodes=[source], relations=[], score=1.0)], 0

        ctx = as_context(context)
        h = self.heuristic or ZeroHeuristic()
        rng = random.Random(self.seed)

        pop: list[Path] = []
        for s in seeds or []:
            if s.nodes and s.nodes[0] == source:
                pop.append(Path(nodes=list(s.nodes), relations=list(s.relations), directions=list(s.directions)))
        while len(pop) < self.population:
            pop.append(self._random_walk(graph, source, targets, h, ctx, rng, max_hops, direction))

        found: dict[tuple[str, ...], tuple[float, Path]] = {}
        evaluations = 0

        for gen in range(self.generations):
            scored: list[tuple[float, Path]] = []
            for p in pop:
                fit = self._fitness(graph, p, targets, h, ctx)
                evaluations += 1
                scored.append((fit, p))
                if p.nodes and p.nodes[-1] in targets:
                    key = tuple(p.nodes)
                    prev = found.get(key)
                    if prev is None or fit > prev[0]:
                        found[key] = (fit, p)
            if evaluations >= max_expansions or gen == self.generations - 1:
                break

            scored.sort(key=lambda x: (-x[0], x[1].hops, x[1].nodes))
            next_pop: list[Path] = [
                Path(nodes=list(p.nodes), relations=list(p.relations), directions=list(p.directions))
                for _f, p in scored[: self.elitism]
            ]
            while len(next_pop) < self.population:
                # 锦标赛选择
                def pick() -> Path:
                    k = min(self.tournament_size, len(scored))
                    group = [scored[rng.randrange(len(scored))] for _ in range(k)]
                    return max(group, key=lambda x: x[0])[1]

                child = self._crossover(pick(), pick(), rng, max_hops)
                if rng.random() < self.mutation_rate:
                    child = self._mutate(graph, child, source, targets, h, ctx, rng, max_hops, direction)
                next_pop.append(child)
            pop = next_pop

        results = [
            p for _f, p in sorted(found.values(), key=lambda x: (-x[0], x[1].hops, x[1].nodes))
        ][:max_paths]
        for p in results:
            p.score = round(h.score(graph, p.nodes[-1], ctx), 4)
        return results, evaluations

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
        return self._run(
            graph,
            source,
            targets,
            max_hops=max_hops,
            max_expansions=max_expansions,
            max_paths=max_paths,
            direction=direction,
            context=context,
            seeds=None,
        )
