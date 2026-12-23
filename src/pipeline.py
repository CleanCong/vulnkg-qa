"""端到端问答管线（M3/M4）：解析 → 链接 → 规划 → 路径搜索 → 证据+反例 → 受约束作答 → 实体落证 → 拒答策略。

- analyze()：完成到"证据与反例"为止的检索阶段，返回结构化中间结果（M4 消融实验复用）。
- answer()：在 analyze() 基础上做受约束作答、落证校验与拒答，返回完整 JSON。
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from src.kg.linking import LinkingResult, link_entities
from src.kg.store import GraphStore
from src.llm.client import LLMError, OllamaClient
from src.reasoning.answerer import DraftAnswer, generate_template, generate_with_llm
from src.reasoning.evidence import (
    EvidenceItem,
    NegativeItem,
    build_negatives,
    build_positive_evidence,
    build_subgraph,
    render_evidence_text,
    render_negative_text,
)
from src.reasoning.planner import ExecutionPlan, build_plan
from src.reasoning.query_parser import ParsedQuery, parse_query
from src.reasoning.verifier import GroundingResult, verify_grounding
from src.search import (
    AStarGASearch,
    AStarSearch,
    BFSSearch,
    DFSSearch,
    GeneticSearch,
    MCTSSearch,
    SemanticHeuristic,
    ZeroHeuristic,
)
from src.search.base import SearchResult


@dataclass
class PipelineConfig:
    default_strategy: str = "astar"
    max_evidence: int = 12
    max_negative: int = 3
    max_expansions: int = 2000
    mcts_simulations: int = 200
    ga_population: int = 32
    ga_generations: int = 30


class VulnKGPipeline:
    def __init__(
        self,
        graph: GraphStore,
        llm_client: OllamaClient | None = None,
        config: PipelineConfig | None = None,
        heuristic: SemanticHeuristic | None = None,
    ) -> None:
        self.graph = graph
        self.llm = llm_client
        self.config = config or PipelineConfig()
        self.heuristic = heuristic or SemanticHeuristic()
        self._strategies: dict[str, Any] | None = None

    # ------------------------------------------------------------------ 策略
    def strategy_names(self) -> list[str]:
        return list(self._get_strategies().keys())

    def _get_strategies(self) -> dict[str, Any]:
        if self._strategies is None:
            h = self.heuristic
            cfg = self.config
            self._strategies = {
                "astar": AStarSearch(heuristic=h, weight=1.0),
                "astar_w2": AStarSearch(heuristic=h, weight=2.0),
                "ucs": AStarSearch(heuristic=ZeroHeuristic(), weight=0.0),
                "bfs": BFSSearch(),
                "dfs": DFSSearch(),
                "mcts": MCTSSearch(simulations=cfg.mcts_simulations, heuristic=h, seed=0),
                "ga": GeneticSearch(
                    population=cfg.ga_population,
                    generations=cfg.ga_generations,
                    heuristic=h,
                    seed=0,
                ),
                "astar+ga": AStarGASearch(
                    heuristic=h,
                    weight=1.0,
                    ga_population=cfg.ga_population,
                    ga_generations=cfg.ga_generations,
                    seed=0,
                ),
            }
        return self._strategies

    # ------------------------------------------------------------------ 工具
    @staticmethod
    def _base_result(
        question: str,
        parsed: ParsedQuery,
        linking: LinkingResult,
        plan: ExecutionPlan,
        strategy: str,
        timings: dict[str, float],
        flags: list[str],
    ) -> dict[str, Any]:
        return {
            "question": question,
            "answer": "",
            "refused": False,
            "reason": "",
            "confidence": 0.0,
            "cited_paths": [],
            "parsed": parsed.to_dict(),
            "parse_source": parsed.source,
            "linking": linking.to_dict(),
            "plan": plan.to_dict(),
            "strategy": strategy,
            "evidence": [],
            "negatives": [],
            "subgraph": {"nodes": [], "edges": []},
            "grounding": {"supported": True, "cited": [], "unsupported": []},
            "flags": flags,
            "timings": timings,
            "diagnostics": {},
        }

    @staticmethod
    def _finish_refusal(result: dict[str, Any], reason: str, flag: str = "refused") -> dict[str, Any]:
        result["refused"] = True
        result["answer"] = ""
        result["reason"] = reason
        result["cited_paths"] = []
        result["confidence"] = 0.0
        if flag not in result["flags"]:
            result["flags"].append(flag)
        return result

    def _finish_plan_refusal(self, result: dict[str, Any], reason: str, t0: float, flag: str = "unsupported") -> dict[str, Any]:
        result = self._finish_refusal(result, reason, flag)
        result["timings"]["total_ms"] = round((time.perf_counter() - t0) * 1000, 2)
        result["diagnostics"] = {
            "answer_source": "none",
            "search_expanded": 0,
            "n_evidence": 0,
            "n_negatives": 0,
            "llm": None,
            "graph": {"nodes": self.graph.num_nodes, "edges": self.graph.num_edges},
        }
        return result

    # ------------------------------------------------------------------ 检索分析
    def analyze(
        self,
        question: str,
        *,
        strategy: str | None = None,
        use_llm: bool = True,
        model: str | None = None,
        max_evidence: int | None = None,
    ) -> dict[str, Any]:
        """执行解析、链接、规划、搜索、证据与反例构建；返回中间结果（不调用作答 LLM）。"""
        q = (question or "").strip()
        t0 = time.perf_counter()
        timings: dict[str, float] = {}
        flags: list[str] = []
        strat_name = strategy or self.config.default_strategy
        strategies = self._get_strategies()
        if strat_name not in strategies:
            flags.append(f"unknown_strategy:{strat_name}->astar")
            strat_name = "astar"
        limit = max_evidence or self.config.max_evidence

        if not q:
            parsed = ParsedQuery(source="rules")
            linking = LinkingResult()
            plan = ExecutionPlan(supported=False, note="问题为空。")
            base = self._base_result(q, parsed, linking, plan, strat_name, timings, flags)
            return {
                "question": q, "parsed": parsed, "linking": linking, "plan": plan, "strategy": strat_name,
                "search_res": None, "items": [], "negatives": [], "timings": timings, "flags": flags,
                "base_result": base, "t0": t0, "early_refusal": ("问题为空，请输入自然语言问题。", "empty_question"),
            }

        tp = time.perf_counter()
        client_for_parse = self.llm if (use_llm and self.llm is not None) else None
        parsed = parse_query(q, client_for_parse, use_llm=use_llm and client_for_parse is not None, model=model)
        timings["parse_ms"] = round((time.perf_counter() - tp) * 1000, 2)
        if parsed.source == "rules_fallback":
            flags.append("parse_fallback_to_rules")

        tl = time.perf_counter()
        linking = link_entities(self.graph, parsed, q)
        timings["link_ms"] = round((time.perf_counter() - tl) * 1000, 2)

        plan = build_plan(self.graph, parsed, linking, q)
        base = self._base_result(q, parsed, linking, plan, strat_name, timings, flags)

        if not plan.supported or not plan.source or not self.graph.has_node(plan.source):
            note = plan.note or "无法为该问题生成可执行的检索计划。"
            return {
                "question": q, "parsed": parsed, "linking": linking, "plan": plan, "strategy": strat_name,
                "search_res": None, "items": [], "negatives": [], "timings": timings, "flags": flags,
                "base_result": base, "t0": t0, "early_refusal": (note, "unsupported"),
            }

        ts = time.perf_counter()
        strategy_obj = strategies[strat_name]
        search_res: SearchResult = strategy_obj.search(
            self.graph,
            plan.source,
            plan.target_candidates,
            max_hops=plan.max_hops,
            max_expansions=self.config.max_expansions,
            max_paths=max(limit * 4, 24),  # 多取路径，证据阶段按终点去重后再截到 limit
            direction=plan.direction,
            context=plan.context,
        )
        timings["search_ms"] = round((time.perf_counter() - ts) * 1000, 2)

        te = time.perf_counter()
        items: list[EvidenceItem] = build_positive_evidence(self.graph, search_res.paths, plan.target_type, limit=limit)
        valid_ids = set(plan.target_candidates)
        negatives: list[NegativeItem] = build_negatives(self.graph, parsed, plan.source, valid_ids, limit=self.config.max_negative)
        timings["evidence_ms"] = round((time.perf_counter() - te) * 1000, 2)

        base["evidence"] = [it.to_dict() for it in items]
        base["negatives"] = [n.to_dict() for n in negatives]
        base["subgraph"] = build_subgraph(self.graph, items)

        early = None
        if not items:
            early = (
                f"在 {plan.max_hops} 跳内未检索到满足约束的证据路径（起点 {plan.source}，目标类型 {plan.target_type}）。",
                "no_evidence",
            )
        return {
            "question": q, "parsed": parsed, "linking": linking, "plan": plan, "strategy": strat_name,
            "search_res": search_res, "items": items, "negatives": negatives, "timings": timings,
            "flags": flags, "base_result": base, "t0": t0, "early_refusal": early,
        }

    # ------------------------------------------------------------------ 主流程
    def answer(
        self,
        question: str,
        *,
        strategy: str | None = None,
        use_llm: bool = True,
        model: str | None = None,
        max_evidence: int | None = None,
    ) -> dict[str, Any]:
        ctx = self.analyze(question, strategy=strategy, use_llm=use_llm, model=model, max_evidence=max_evidence)
        result: dict[str, Any] = ctx["base_result"]
        timings: dict[str, float] = ctx["timings"]
        flags: list[str] = ctx["flags"]
        t0: float = ctx["t0"]
        items: list[EvidenceItem] = ctx["items"]
        negatives: list[NegativeItem] = ctx["negatives"]
        search_res: SearchResult | None = ctx["search_res"]

        if ctx["early_refusal"] is not None:
            reason, flag = ctx["early_refusal"]
            return self._finish_plan_refusal(result, reason, t0, flag=flag)

        q = ctx["question"]

        # 受约束作答
        ta = time.perf_counter()
        positive_text = render_evidence_text(items)
        negative_text = render_negative_text(negatives)
        draft: DraftAnswer
        llm_stats: dict[str, Any] | None = None
        if use_llm and self.llm is not None:
            try:
                draft, chat = generate_with_llm(
                    self.llm,
                    q,
                    positive_text,
                    negative_text,
                    valid_pids={it.pid for it in items},
                    model=model,
                )
                llm_stats = {
                    "model": chat.model,
                    "latency_s": round(chat.latency_s, 3),
                    "load_s": round(chat.load_s, 3),
                    "prompt_tokens": chat.prompt_tokens,
                    "eval_tokens": chat.eval_tokens,
                    "tokens_per_s": round(chat.tokens_per_s, 2),
                }
            except LLMError as exc:
                flags.append("llm_error_fallback_template")
                draft = generate_template(q, items)
                draft.reason = f"大模型调用失败（{exc}），已回退为模板回答。"
        else:
            draft = generate_template(q, items)
        timings["answer_ms"] = round((time.perf_counter() - ta) * 1000, 2)

        # 实体级落证校验 + 拒答策略
        grounding: GroundingResult
        if draft.answer:
            grounding = verify_grounding(draft.answer, positive_text)
        else:
            grounding = GroundingResult(supported=True, cited=[], unsupported=[])

        result["grounding"] = grounding.to_dict()
        result["reason"] = draft.reason
        result["confidence"] = round(draft.confidence, 4)
        result["answer"] = draft.answer
        result["refused"] = draft.refused
        result["cited_paths"] = list(draft.cited_paths)
        if draft.refused:
            result["confidence"] = 0.0

        if not draft.refused and not grounding.supported:
            bad = ", ".join(grounding.unsupported)
            result = self._finish_refusal(
                result,
                f"模型输出包含证据未支持的事实实体（{bad}），已按反幻觉策略拒绝作答。",
                "grounding_rejected",
            )
        elif not draft.refused and not draft.cited_paths:
            result["confidence"] = round(draft.confidence * 0.5, 4)
            result["flags"].append("no_citation")

        timings["total_ms"] = round((time.perf_counter() - t0) * 1000, 2)
        result["diagnostics"] = {
            "answer_source": draft.source,
            "search_expanded": search_res.expanded if search_res is not None else 0,
            "n_evidence": len(items),
            "n_negatives": len(negatives),
            "llm": llm_stats,
            "graph": {"nodes": self.graph.num_nodes, "edges": self.graph.num_edges},
        }
        return result
