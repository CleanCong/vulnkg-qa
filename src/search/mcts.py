"""MCTS 路径搜索（M2）。

- 选择：UCT = value/visits + c * sqrt(ln(parent.visits) / visits)
- 扩展：每次模拟扩展一个未尝试的邻接（路径上不重复节点，受 max_hops 限制）
- 模拟（rollout）：从新叶节点出发，贪心选择启发值最高的邻接（小概率随机探索）直至命中目标或达到跳数上限
- 回传：命中得分为 (max_hops - hops + 1) / max_hops（越短越高），未命中 0
- 结果：汇总所有 rollout 命中的目标路径，按奖励/跳数排序去重后返回
- 固定随机种子，保证可复现；max_expansions 以树扩展次数计
"""

from __future__ import annotations

import math
import random

from src.kg.store import GraphStore
from src.search.base import DIR_BOTH, Path, SearchStrategy, iter_neighbors
from src.search.heuristics import Heuristic, QueryContext, ZeroHeuristic, as_context


class _Node:
    __slots__ = ("path", "parent", "children", "untried", "visits", "value")

    def __init__(self, path: Path, parent: "_Node | None" = None) -> None:
        self.path = path
        self.parent = parent
        self.children: list[_Node] = []
        self.untried: list[tuple[str, str, str]] | None = None
        self.visits = 0
        self.value = 0.0


class MCTSSearch(SearchStrategy):
    name = "mcts"

    def __init__(
        self,
        simulations: int = 200,
        c_uct: float = 1.4,
        rollout_horizon: int | None = None,
        heuristic: Heuristic | None = None,
        seed: int = 0,
        explore_eps: float = 0.1,
    ) -> None:
        self.simulations = simulations
        self.c_uct = c_uct
        self.rollout_horizon = rollout_horizon
        self.heuristic = heuristic
        self.seed = seed
        self.explore_eps = explore_eps

    # ------------------------------------------------------------------ 内部
    def _expandable(self, graph: GraphStore, path: Path, direction: str) -> list[tuple[str, str, str]]:
        return [
            (nxt, rel, d)
            for nxt, rel, d, _e in iter_neighbors(graph, path.nodes[-1], direction)
            if nxt not in path.nodes
        ]

    def _rollout(
        self,
        graph: GraphStore,
        start: Path,
        targets: set[str],
        h: Heuristic,
        ctx: QueryContext,
        *,
        max_hops: int,
        direction: str,
        rng: random.Random,
    ) -> tuple[float, Path | None]:
        """贪心 + 小概率随机的 rollout；返回 (reward, 命中路径)。"""
        horizon = min(self.rollout_horizon or max_hops, max_hops)
        cur = start
        if cur.nodes[-1] in targets:
            return (max_hops - cur.hops + 1) / max_hops, cur
        while cur.hops < horizon:
            cands = self._expandable(graph, cur, direction)
            if not cands:
                break
            hit = next((c for c in cands if c[0] in targets), None)
            if hit is not None:
                nxt, rel, d = hit
                path = Path(
                    nodes=[*cur.nodes, nxt],
                    relations=[*cur.relations, rel],
                    directions=[*cur.directions, d],
                )
                reward = (max_hops - path.hops + 1) / max_hops
                return reward, path
            if rng.random() < self.explore_eps:
                nxt, rel, d = cands[rng.randrange(len(cands))]
            else:
                # 启发值最高的邻接；同分用 rng 微扰打破平局（确定性）
                nxt, rel, d = max(cands, key=lambda c: h.score(graph, c[0], ctx) + rng.random() * 1e-6)
            cur = Path(
                nodes=[*cur.nodes, nxt],
                relations=[*cur.relations, rel],
                directions=[*cur.directions, d],
            )
        return 0.0, None

    # ------------------------------------------------------------------ 主流程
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

        ctx = as_context(context)
        h = self.heuristic or ZeroHeuristic()
        rng = random.Random(self.seed)
        root = _Node(Path(nodes=[source], relations=[], directions=[]))
        root.untried = self._expandable(graph, root.path, direction)

        budget = min(self.simulations, max_expansions)
        expanded = 0
        found: dict[tuple[str, ...], tuple[float, Path]] = {}

        for _ in range(budget):
            if expanded >= max_expansions:
                break
            node = root

            # 1) 选择
            while node.untried is not None and not node.untried and node.children:
                node = max(
                    node.children,
                    key=lambda c: (c.value / c.visits if c.visits else 0.0)
                    + self.c_uct * math.sqrt(max(1.0, math.log(node.visits + 1)) / (c.visits or 1e-9)),
                )

            # 2) 扩展
            hit_now: Path | None = None
            if node.untried and node.path.hops < max_hops:
                nxt, rel, d = node.untried.pop(rng.randrange(len(node.untried)))
                child_path = Path(
                    nodes=[*node.path.nodes, nxt],
                    relations=[*node.path.relations, rel],
                    directions=[*node.path.directions, d],
                )
                child = _Node(child_path, parent=node)
                child.untried = (
                    self._expandable(graph, child_path, direction) if child_path.hops < max_hops else []
                )
                node.children.append(child)
                node = child
                expanded += 1
                if nxt in targets:
                    hit_now = child_path

            # 3) 模拟（扩展出的节点自身命中目标时直接给奖励，不再 rollout）
            if hit_now is not None:
                reward = (max_hops - hit_now.hops + 1) / max_hops
                hit_path = hit_now
            else:
                reward, hit_path = self._rollout(
                    graph, node.path, targets, h, ctx, max_hops=max_hops, direction=direction, rng=rng
                )
            if hit_path is not None:
                key = tuple(hit_path.nodes)
                prev = found.get(key)
                if prev is None or reward > prev[0]:
                    found[key] = (reward, hit_path)

            # 4) 回传
            cur: _Node | None = node
            while cur is not None:
                cur.visits += 1
                cur.value += reward
                cur = cur.parent

        results = [p for _r, p in sorted(found.values(), key=lambda x: (-x[0], x[1].hops, x[1].nodes))]
        for p in results:
            p.score = round(h.score(graph, p.nodes[-1], ctx), 4)
        return results[:max_paths], expanded
