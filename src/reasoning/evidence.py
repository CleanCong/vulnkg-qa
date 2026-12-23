"""证据组装：把搜索到的路径转成可读三元组、终点摘要、节点上下文，以及"对比式反例证据"。

- 正证据：搜索返回且终点满足约束的路径（P1..Pk）
- 反例证据：与起点相关、但**不满足**问题硬约束的候选漏洞（N1..Nm），附不满足原因；
  它们进入提示词只为提醒模型"这些看似相关的候选已被排除，不得作为答案"。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from src.kg.schema import (
    NODE_CVE,
    NODE_CWE,
    NODE_KEV,
    NODE_PRODUCT,
    NODE_VENDOR,
    REL_AFFECTS,
    REL_HAS_CWE,
    REL_IN_KEV,
    REL_PART_OF,
)
from src.kg.store import Edge, GraphStore
from src.reasoning.planner import KEV_NODE_ID, check_cve_constraints
from src.reasoning.query_parser import ParsedQuery
from src.search.base import Path

TYPE_LABEL = {
    NODE_CVE: "漏洞",
    NODE_CWE: "弱点类型",
    NODE_PRODUCT: "产品",
    NODE_VENDOR: "厂商",
    NODE_KEV: "KEV 目录",
}


# --------------------------------------------------------------------------- 节点摘要
def node_summary(graph: GraphStore, node_id: str) -> str:
    node = graph.nodes.get(node_id)
    if node is None:
        return node_id
    a = node.attrs
    if node.type == NODE_CVE:
        score = a.get("cvss")
        sev = a.get("severity") or "未知"
        published = a.get("published") or "未知"
        kev = "已列入 KEV" if a.get("in_kev") else "未列入 KEV"
        s = f"{node_id}（CVSS {score if score is not None else '未知'} {sev}，发布于 {published}，{kev}）"
        return s
    if node.type == NODE_CWE:
        return f"{node_id} {a.get('name', '')}（{a.get('abstraction', '') or '未知层级'}）".replace("（）", "")
    if node.type == NODE_PRODUCT:
        alias = (a.get("aliases") or [a.get("product", "")])[0]
        return f"{alias}（vendor={a.get('vendor', '')}, product={a.get('product', '')}）"
    if node.type == NODE_VENDOR:
        return f"厂商 {a.get('name') or node_id.split(':', 1)[-1]}"
    if node.type == NODE_KEV:
        return f"CISA KEV 目录（版本 {a.get('catalog_version', '')}）"
    return f"{node_id} {a.get('name', '')}".strip()


def _find_step_edge(graph: GraphStore, u: str, v: str, rel: str, direction: str) -> Edge | None:
    """路径一步 u -> v（带方向 d）对应的原图边：fwd 为 (u -rel-> v)，rev 为 (v -rel-> u)。"""
    if direction == "fwd":
        for e in graph.out_edges(u, rel):
            if e.target == v:
                return e
    else:
        for e in graph.out_edges(v, rel):
            if e.target == u:
                return e
    return None


def _edge_suffix(graph: GraphStore, rel: str, edge: Edge | None) -> str:
    if edge is None or not edge.attrs:
        return ""
    a = edge.attrs
    if rel == REL_AFFECTS and a.get("ranges"):
        return f"（受影响版本: {a['ranges']}）"
    if rel == REL_IN_KEV:
        parts = []
        if a.get("date_added"):
            parts.append(f"加入日期 {a['date_added']}")
        if a.get("due_date"):
            parts.append(f"修复期限 {a['due_date']}")
        if a.get("ransomware"):
            parts.append(f"勒索软件利用 {a['ransomware']}")
        return "（" + "，".join(parts) + "）" if parts else ""
    return ""


def format_path_triples(graph: GraphStore, path: Path) -> list[str]:
    triples: list[str] = []
    for i, rel in enumerate(path.relations):
        u, v = path.nodes[i], path.nodes[i + 1]
        d = path.directions[i] if i < len(path.directions) else "fwd"
        edge = _find_step_edge(graph, u, v, rel, d)
        if d == "fwd":
            triples.append(f"({u}) -[{rel}]-> ({v}){_edge_suffix(graph, rel, edge)}")
        else:
            triples.append(f"({v}) -[{rel}]-> ({u}){_edge_suffix(graph, rel, edge)}")
    return triples


def _short_product(graph: GraphStore, pid: str, max_len: int = 28) -> str:
    node = graph.nodes.get(pid)
    if node is None:
        return pid
    a = node.attrs
    alias = (a.get("aliases") or [a.get("product", "")])[0] or a.get("product", "") or pid
    alias = str(alias)
    return alias if len(alias) <= max_len else alias[: max_len - 1] + "…"


def cve_context_lines(graph: GraphStore, cve_id: str, max_products: int = 4) -> list[str]:
    """CVE 节点的关键上下文（CWE、受影响产品与版本区间、KEV 状态），供作答与修复建议使用。

    为控制提示词长度：产品最多列 4 个、产品名截断，只保留简称与版本区间。
    """
    node = graph.nodes.get(cve_id)
    if node is None or node.type != NODE_CVE:
        return []
    lines: list[str] = []
    cwes = [t for t, _ in graph.out_neighbors(cve_id, REL_HAS_CWE)]
    if cwes:
        lines.append("CWE 分类: " + "、".join(node_summary(graph, c) for c in cwes[:4]))
    prods = graph.out_neighbors(cve_id, REL_AFFECTS)
    if prods:
        parts = []
        for target, edge in prods[:max_products]:
            ranges = edge.attrs.get("ranges", "")
            parts.append(f"{_short_product(graph, target)}" + (f" {ranges}" if ranges else ""))
        more = f" 等共 {len(prods)} 个产品" if len(prods) > max_products else ""
        lines.append("受影响产品: " + "；".join(parts) + more)
    kev_edges = graph.out_neighbors(cve_id, REL_IN_KEV)
    if kev_edges:
        a = kev_edges[0][1].attrs
        lines.append(
            f"KEV 记录: 加入日期 {a.get('date_added', '未知')}，修复期限 {a.get('due_date', '未知')}，"
            f"勒索软件利用 {a.get('ransomware', '未知')}"
        )
    return lines


# --------------------------------------------------------------------------- 证据对象
@dataclass
class EvidenceItem:
    pid: str
    path: Path
    triples: list[str]
    endpoint: str
    endpoint_summary: str
    score: float
    text: str
    extra_lines: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "pid": self.pid,
            "path": self.path.to_dict(),
            "triples": self.triples,
            "endpoint": self.endpoint,
            "endpoint_summary": self.endpoint_summary,
            "score": self.score,
            "text": self.text,
            "extra_lines": self.extra_lines,
        }


@dataclass
class NegativeItem:
    nid: str
    node_id: str
    node_type: str
    summary: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "nid": self.nid,
            "node_id": self.node_id,
            "node_type": self.node_type,
            "summary": self.summary,
            "reason": self.reason,
        }


def build_positive_evidence(
    graph: GraphStore,
    paths: list[Path],
    target_type: str | None,
    limit: int = 12,
) -> list[EvidenceItem]:
    items: list[EvidenceItem] = []
    seen_endpoints: set[str] = set()
    for p in paths:
        if len(items) >= limit:
            break
        endpoint = p.nodes[-1]
        # 同一终点的多条路径只保留启发值最高（最先返回）的一条，避免提示词重复膨胀
        if endpoint in seen_endpoints:
            continue
        seen_endpoints.add(endpoint)
        pid = f"P{len(items) + 1}"
        triples = format_path_triples(graph, p)
        summary = node_summary(graph, endpoint)
        extra: list[str] = []
        # 路径上经过的 CVE 节点都附上关键属性（CVSS / KEV / CWE / 受影响产品），
        # 这样模型引用这些属性时有证据支撑，落证校验也能通过
        for nid in p.nodes:
            node = graph.nodes.get(nid)
            if node is None or node.type != NODE_CVE:
                continue
            if nid != endpoint:
                extra.append(f"{nid} 属性: {node_summary(graph, nid)}")
            extra.extend(cve_context_lines(graph, nid))
        text_parts = []
        if triples:
            text_parts.append("；".join(triples))
        text_parts.append(f"终点: {summary}")
        if extra:
            text_parts.append(" | ".join(extra))
        item = EvidenceItem(
            pid=pid,
            path=p,
            triples=triples,
            endpoint=endpoint,
            endpoint_summary=summary,
            score=float(p.score),
            text=f"{pid}: " + "；".join(text_parts),
            extra_lines=extra,
        )
        items.append(item)
    return items


def _related_cves(graph: GraphStore, source: str | None) -> set[str]:
    if not source or not graph.has_node(source):
        return set()
    node = graph.nodes[source]
    if node.type == NODE_PRODUCT:
        return {s for s, _ in graph.in_neighbors(source, REL_AFFECTS)}
    if node.type == NODE_CWE:
        return {s for s, _ in graph.in_neighbors(source, REL_HAS_CWE)}
    if node.type == NODE_VENDOR:
        out: set[str] = set()
        for prod, _ in graph.in_neighbors(source, REL_PART_OF):
            out |= {s for s, _ in graph.in_neighbors(prod, REL_AFFECTS)}
        return out
    if source == KEV_NODE_ID or node.type == NODE_KEV:
        return {s for s, _ in graph.in_neighbors(source, REL_IN_KEV)}
    if node.type == NODE_CVE:
        return {source}
    return set()


def build_negatives(
    graph: GraphStore,
    parsed: ParsedQuery,
    source: str | None,
    valid_cve_ids: set[str],
    limit: int = 3,
) -> list[NegativeItem]:
    """从与起点相关的 CVE 中挑出违反问题约束的高危候选作为反例证据。"""
    related = _related_cves(graph, source)
    if not related:
        return []
    invalid: list[str] = []
    for cid in related:
        if cid in valid_cve_ids:
            continue
        ok, reasons = check_cve_constraints(graph, cid, parsed)
        if not ok:
            invalid.append(cid)
    if not invalid:
        return []

    def sort_key(cid: str) -> tuple:
        a = graph.nodes[cid].attrs
        return (0 if a.get("in_kev") else 1, -(a.get("cvss") or 0.0), cid)

    invalid.sort(key=sort_key)
    items: list[NegativeItem] = []
    for i, cid in enumerate(invalid[:limit], 1):
        _ok, reasons = check_cve_constraints(graph, cid, parsed)
        items.append(
            NegativeItem(
                nid=f"N{i}",
                node_id=cid,
                node_type=NODE_CVE,
                summary=node_summary(graph, cid),
                reason="；".join(reasons),
            )
        )
    return items


def render_evidence_text(items: list[EvidenceItem]) -> str:
    return "\n".join(item.text for item in items)


def render_negative_text(negatives: list[NegativeItem]) -> str:
    return "\n".join(f"{n.nid}: {n.summary}（不满足约束：{n.reason}）" for n in negatives)

def node_label_short(graph: GraphStore, node_id: str) -> str:
    node = graph.nodes.get(node_id)
    if node is None:
        return node_id
    a = node.attrs
    if node.type == NODE_CVE:
        return node_id
    if node.type == NODE_CWE:
        name = a.get("name", "")
        return f"{node_id} {name}"[:34].strip()
    if node.type == NODE_PRODUCT:
        alias = (a.get("aliases") or [a.get("product", "")])[0]
        return str(alias or a.get("product", ""))[:26]
    if node.type == NODE_VENDOR:
        return f"厂商 {a.get('name') or node_id.split(':', 1)[-1]}"
    if node.type == NODE_KEV:
        return "CISA KEV"
    return node_id


def build_subgraph(graph: GraphStore, items: list[EvidenceItem]) -> dict[str, Any]:
    """把证据路径合并成前端可渲染的子图（节点按类型给标签，边去重并记录所属路径）。"""
    nodes: dict[str, dict[str, Any]] = {}
    edges: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    order: list[str] = []

    def touch(nid: str) -> None:
        if nid in nodes or not graph.has_node(nid):
            return
        nodes[nid] = {
            "id": nid,
            "type": graph.nodes[nid].type,
            "label": node_label_short(graph, nid),
            "summary": node_summary(graph, nid),
        }
        order.append(nid)

    for it in items:
        p = it.path
        for nid in p.nodes:
            touch(nid)
        for i, rel in enumerate(p.relations):
            u, v = p.nodes[i], p.nodes[i + 1]
            d = p.directions[i] if i < len(p.directions) else "fwd"
            key = (u, v, rel, d)
            if key not in edges:
                edges[key] = {"source": u, "target": v, "relation": rel, "direction": d, "path_ids": []}
            if it.pid not in edges[key]["path_ids"]:
                edges[key]["path_ids"].append(it.pid)
    return {"nodes": [nodes[nid] for nid in order], "edges": list(edges.values())}
