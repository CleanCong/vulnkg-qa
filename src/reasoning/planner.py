"""执行规划：根据 ParsedQuery + 实体链接结果，决定搜索起点、目标节点类型、跳数上限与候选答案集合。

候选答案集合只由"问题意图 + 显式约束"确定（例如"2024 年的 KEV 漏洞"= 满足年份与 KEV 约束的所有 CVE），
不使用评测金标准答案，与 M2 给定答案集合的路径发现基准不同。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from src.kg.linking import LinkingResult
from src.kg.schema import NODE_CVE, NODE_CWE, NODE_PRODUCT, NODE_VENDOR, REL_HAS_CWE
from src.kg.store import GraphStore
from src.reasoning.query_parser import ParsedQuery
from src.search.base import DIR_BOTH
from src.search.heuristics import QueryContext

KEV_NODE_ID = "KEV:cisa"
PARENT_HINT_RE = re.compile(r"父|大类|上级|上一级|归类|属类")


@dataclass
class ExecutionPlan:
    supported: bool = False
    note: str = ""
    source: str | None = None
    target_type: str | None = None
    max_hops: int = 1
    target_candidates: list[str] = field(default_factory=list)
    context: QueryContext = field(default_factory=QueryContext)
    direction: str = DIR_BOTH
    constraints: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "supported": self.supported,
            "note": self.note,
            "source": self.source,
            "target_type": self.target_type,
            "max_hops": self.max_hops,
            "n_target_candidates": len(self.target_candidates),
            "direction": self.direction,
            "constraints": self.constraints,
            "context": {
                "text": self.context.text,
                "target_type": self.context.target_type,
                "entities": self.context.entities,
                "keywords": self.context.keywords,
                "intent": self.context.intent,
            },
        }


def check_cve_constraints(graph: GraphStore, cve_id: str, parsed: ParsedQuery) -> tuple[bool, list[str]]:
    """检查一个 CVE 是否满足问题中的硬约束；返回 (是否通过, 不满足原因列表)。"""
    node = graph.nodes.get(cve_id)
    if node is None or node.type != NODE_CVE:
        return False, ["节点不存在"]
    attrs = node.attrs
    reasons: list[str] = []
    if parsed.year:
        published = str(attrs.get("published", ""))
        if not published.startswith(parsed.year):
            reasons.append(f"发布于 {published or '未知'}，不是 {parsed.year} 年")
    if parsed.in_kev is True and not attrs.get("in_kev"):
        reasons.append("未列入 CISA KEV")
    if parsed.in_kev is False and attrs.get("in_kev"):
        reasons.append("已列入 CISA KEV")
    if parsed.cwe:
        cwes = {t for t, _ in graph.out_neighbors(cve_id, REL_HAS_CWE)}
        if not (cwes & set(parsed.cwe)):
            reasons.append(f"CWE 为 {', '.join(sorted(cwes)) or '未知'}，不符合 {'/'.join(parsed.cwe)}")
    return (not reasons), reasons


def _ids_by_type(graph: GraphStore, node_type: str) -> list[str]:
    return [n.id for n in graph.nodes.values() if n.type == node_type]


def valid_cve_candidates(graph: GraphStore, parsed: ParsedQuery) -> list[str]:
    return [cid for cid in _ids_by_type(graph, NODE_CVE) if check_cve_constraints(graph, cid, parsed)[0]]


def _plan_context(question: str, parsed: ParsedQuery, linking: LinkingResult, target_type: str | None) -> QueryContext:
    keywords = [*parsed.product, *parsed.vendor, *parsed.cwe, *parsed.cve]
    return QueryContext(
        text=question,
        target_type=target_type,
        entities=linking.ids(),
        keywords=keywords,
        intent=parsed.intent,
    )


def build_plan(graph: GraphStore, parsed: ParsedQuery, linking: LinkingResult, question: str) -> ExecutionPlan:
    src = linking.source_id
    src_type = linking.source_type
    constraints = {"year": parsed.year or None, "in_kev": parsed.in_kev, "cwe": parsed.cwe or None}

    def ctx_for(target_type: str | None) -> QueryContext:
        return _plan_context(question, parsed, linking, target_type)

    # ---- 意图 1：给定 CVE 问影响的产品 ----
    if parsed.intent == "affected_products":
        if src_type != NODE_CVE:
            return ExecutionPlan(supported=False, note="未识别到有效的 CVE 编号，无法查询受影响产品。")
        return ExecutionPlan(
            supported=True,
            note="从 CVE 正向 AFFECTS 查询受影响产品（版本区间见边属性）",
            source=src,
            target_type=NODE_PRODUCT,
            max_hops=1,
            target_candidates=_ids_by_type(graph, NODE_PRODUCT),
            context=ctx_for(NODE_PRODUCT),
            constraints=constraints,
        )

    # ---- 意图 2：给定 CVE 问 CWE（可选父类，2 跳） ----
    if parsed.intent == "cwe_of_cve":
        if src_type != NODE_CVE:
            return ExecutionPlan(supported=False, note="未识别到有效的 CVE 编号，无法查询 CWE 分类。")
        wants_parent = bool(PARENT_HINT_RE.search(question or ""))
        return ExecutionPlan(
            supported=True,
            note="从 CVE 正向 HAS_CWE 查询弱点分类" + ("，并沿 CHILD_OF 上溯父类" if wants_parent else ""),
            source=src,
            target_type=NODE_CWE,
            max_hops=2 if wants_parent else 1,
            target_candidates=_ids_by_type(graph, NODE_CWE),
            context=ctx_for(NODE_CWE),
            constraints=constraints,
        )

    # ---- 意图 2b：给定产品问其漏洞的 CWE 类型（2 跳：产品 <- CVE -> CWE） ----
    if parsed.intent == "cwe_by_product":
        if src_type not in (NODE_PRODUCT, NODE_VENDOR):
            return ExecutionPlan(supported=False, note="未能在图谱中定位问题里的产品/厂商，无法查询其漏洞的 CWE 类型。")
        return ExecutionPlan(
            supported=True,
            note="从产品反向 AFFECTS 到漏洞，再正向 HAS_CWE 汇总弱点类型（2 跳）",
            source=src,
            target_type=NODE_CWE,
            max_hops=2 if src_type == NODE_PRODUCT else 3,
            target_candidates=_ids_by_type(graph, NODE_CWE),
            context=ctx_for(NODE_CWE),
            constraints=constraints,
        )

    # ---- 意图 2c：给定 CWE 问受影响产品（2 跳：CWE <- CVE -> 产品） ----
    if parsed.intent == "products_by_cwe":
        if src_type != NODE_CWE:
            return ExecutionPlan(supported=False, note="未能在图谱中定位问题里的 CWE 编号，无法查询受影响产品。")
        return ExecutionPlan(
            supported=True,
            note="从 CWE 反向 HAS_CWE 到漏洞，再正向 AFFECTS 到产品（2 跳）",
            source=src,
            target_type=NODE_PRODUCT,
            max_hops=2,
            target_candidates=_ids_by_type(graph, NODE_PRODUCT),
            context=ctx_for(NODE_PRODUCT),
            constraints=constraints,
        )

    # ---- 意图 3：给定产品/厂商问漏洞 ----
    if parsed.intent == "cves_by_product":
        if src_type not in (NODE_PRODUCT, NODE_VENDOR):
            return ExecutionPlan(supported=False, note="未能在图谱中定位问题里的产品/厂商，无法查询相关漏洞。")
        candidates = valid_cve_candidates(graph, parsed)
        if not candidates:
            return ExecutionPlan(
                supported=False,
                note="图谱中没有同时满足上述产品与年份/KEV/CWE 约束的漏洞。",
                source=src,
                constraints=constraints,
            )
        return ExecutionPlan(
            supported=True,
            note="从产品/厂商反向 AFFECTS 查询漏洞",
            source=src,
            target_type=NODE_CVE,
            max_hops=1 if src_type == NODE_PRODUCT else 2,
            target_candidates=candidates,
            context=ctx_for(NODE_CVE),
            constraints=constraints,
        )

    # ---- 意图 4：给定 CWE 问漏洞 ----
    if parsed.intent == "cves_by_cwe":
        if src_type != NODE_CWE:
            return ExecutionPlan(supported=False, note="未能在图谱中定位问题里的 CWE 编号，无法查询同类漏洞。")
        candidates = valid_cve_candidates(graph, parsed)
        if not candidates:
            return ExecutionPlan(
                supported=False,
                note="图谱中没有同时满足上述 CWE 与年份/KEV 约束的漏洞。",
                source=src,
                constraints=constraints,
            )
        return ExecutionPlan(
            supported=True,
            note="从 CWE 反向 HAS_CWE 查询属于该弱点的漏洞",
            source=src,
            target_type=NODE_CVE,
            max_hops=1,
            target_candidates=candidates,
            context=ctx_for(NODE_CVE),
            constraints=constraints,
        )

    # ---- 意图 5：多条件筛选 / KEV 优先级 ----
    if parsed.intent == "kev_priority":
        candidates = valid_cve_candidates(graph, parsed)
        if not candidates:
            return ExecutionPlan(
                supported=False,
                note="图谱中没有同时满足年份/KEV/CWE 等约束的漏洞。",
                constraints=constraints,
            )
        # 问题提到了产品/厂商/CWE/CVE 却链接不到图谱实体：必须拒答，不能退化成"只按年份/KEV 查全库"
        if src is None and (parsed.product or parsed.vendor or parsed.cwe or parsed.cve):
            return ExecutionPlan(
                supported=False,
                note="问题中提到的产品/厂商/CWE/CVE 未能在图谱中定位，无法按实体约束检索。",
                constraints=constraints,
            )
        if src is not None:
            if src_type == NODE_PRODUCT:
                hops = 1
            elif src_type == NODE_VENDOR:
                hops = 2
            elif src_type == NODE_CWE:
                hops = 1
            elif src_type == NODE_CVE:
                hops = 1
            else:
                hops = 1
            return ExecutionPlan(
                supported=True,
                note="在实体约束下筛选满足 KEV/年份等条件的漏洞",
                source=src,
                target_type=NODE_CVE,
                max_hops=hops,
                target_candidates=candidates,
                context=ctx_for(NODE_CVE),
                constraints=constraints,
            )
        # 只有年份/KEV 条件、没有可链接实体时，从 KEV 真值节点出发反向找 KEV 漏洞
        if parsed.in_kev is True or parsed.year:
            return ExecutionPlan(
                supported=True,
                note="无产品/厂商实体，从 CISA KEV 节点出发查询已列入 KEV 的漏洞",
                source=KEV_NODE_ID,
                target_type=NODE_CVE,
                max_hops=1,
                target_candidates=candidates,
                context=ctx_for(NODE_CVE),
                constraints=constraints,
            )
        return ExecutionPlan(supported=False, note="问题缺少可用于检索的实体或约束条件。", constraints=constraints)

    # ---- 意图 6：修复建议（围绕 CVE 属性 + 受影响产品/KEV 证据作答） ----
    if parsed.intent == "fix_advice":
        if src_type != NODE_CVE:
            return ExecutionPlan(supported=False, note="修复建议需要指定 CVE 编号，问题中未识别到有效 CVE。")
        return ExecutionPlan(
            supported=True,
            note="围绕该 CVE 的 CVSS/CWE/KEV/受影响产品版本区间生成修复与缓解建议",
            source=src,
            target_type=NODE_CVE,
            max_hops=1,
            target_candidates=[src],
            context=ctx_for(NODE_CVE),
            constraints=constraints,
        )

    return ExecutionPlan(supported=False, note="该问题不属于系统支持的类型（受影响产品/CWE 分类/产品漏洞/KEV 优先级/修复建议）。")
