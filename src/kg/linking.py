"""实体链接：把解析出的 CVE / CWE / 产品 / 厂商名解析到图谱中的节点。

- CVE / CWE 用规范 ID 精确匹配；
- 产品名（来自解析结果或问题原文）与 PRODUCT 节点的 product / aliases / vendor 文本做规范化匹配
  （完全相等 / 子串 / 词集合重合），返回带分数的候选，避免歧义产品名直接乱连。
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any

from src.kg.schema import NODE_CPE, NODE_CVE, NODE_CWE, NODE_KEV, NODE_PRODUCT, NODE_VENDOR
from src.kg.store import GraphStore
from src.reasoning.query_parser import CVE_RE, CWE_RE, ParsedQuery


@dataclass
class LinkedEntity:
    node_id: str
    node_type: str
    score: float
    via: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class LinkingResult:
    entities: list[LinkedEntity] = field(default_factory=list)
    source_id: str | None = None
    source_type: str | None = None

    def ids(self) -> list[str]:
        return [e.node_id for e in self.entities]

    def to_dict(self) -> dict[str, Any]:
        return {
            "entities": [e.to_dict() for e in self.entities],
            "source_id": self.source_id,
            "source_type": self.source_type,
        }


_SEP_RE = re.compile(r"[\s_\-/]+")


def _norm(text: str) -> str:
    return _SEP_RE.sub(" ", (text or "").strip().lower())


def _tokens(text: str) -> set[str]:
    return {t for t in re.split(r"[^a-z0-9+]+", _norm(text)) if t and len(t) > 1}


def _product_match_score(term: str, product_node) -> tuple[float, str]:
    """把一个产品名 term 与 PRODUCT 节点比较，返回 (score, matched_name)。"""
    t = _norm(term)
    if not t:
        return 0.0, ""
    a = product_node.attrs
    names = [a.get("product", ""), *[x for x in (a.get("aliases") or []) if x]]
    best, matched = 0.0, ""
    for name in names:
        n = _norm(name)
        if not n:
            continue
        if t == n:
            s = 1.0
        elif len(t) >= 3 and (t in n or n in t):
            s = 0.85
        else:
            tt, nt = _tokens(t), _tokens(n)
            if tt and nt:
                inter = len(tt & nt)
                union = len(tt | nt)
                s = 0.6 * inter / union if inter and union and inter / union >= 0.5 else 0.0
            else:
                s = 0.0
        if s > best:
            best, matched = s, name
    return best, matched


def _known_vendor_names(graph: GraphStore) -> set[str]:
    names: set[str] = set()
    for node in graph.nodes.values():
        if node.type == NODE_VENDOR:
            names.add(_norm(node.attrs.get("name") or node.id.split(":", 1)[-1]))
        elif node.type == NODE_PRODUCT:
            v = node.attrs.get("vendor")
            if v:
                names.add(_norm(v))
    names.discard("")
    return names


def _match_products(graph: GraphStore, terms: list[str], question: str, limit: int = 3) -> list[LinkedEntity]:
    terms = [t for t in terms if t and t.strip()]
    scored: dict[str, tuple[float, str]] = {}
    for node in graph.nodes.values():
        if node.type != NODE_PRODUCT:
            continue
        best, matched = 0.0, ""
        for term in terms:
            s, m = _product_match_score(term, node)
            if s > best:
                best, matched = s, m
        if best > 0 and best >= scored.get(node.id, (0.0, ""))[0]:
            scored[node.id] = (best, matched)

    # 解析器没给产品名时，用问题原文扫描别名的长串子串（如 "Tomcat"、"Log4j"）
    if not scored:
        q = _norm(question)
        for node in graph.nodes.values():
            if node.type != NODE_PRODUCT:
                continue
            for name in [node.attrs.get("product", ""), *(node.attrs.get("aliases") or [])]:
                n = _norm(name)
                if len(n) >= 4 and n in q:
                    scored[node.id] = (0.75 + min(len(n), 30) / 200.0, name)
                    break

    ranked = sorted(scored.items(), key=lambda kv: (-kv[1][0], kv[0]))[:limit]
    return [
        LinkedEntity(node_id=nid, node_type=NODE_PRODUCT, score=round(score, 3), via=f"product_name:{matched}")
        for nid, (score, matched) in ranked
    ]


def link_entities(graph: GraphStore, parsed: ParsedQuery, question: str) -> LinkingResult:
    entities: list[LinkedEntity] = []

    # 1) CVE / CWE 精确 ID
    for cve in parsed.cve or []:
        cid = cve.upper()
        if graph.has_node(cid) and graph.nodes[cid].type == NODE_CVE:
            entities.append(LinkedEntity(cid, NODE_CVE, 1.0, "cve_id"))
    for cwe in parsed.cwe or []:
        wid = cwe.upper()
        if graph.has_node(wid) and graph.nodes[wid].type == NODE_CWE:
            entities.append(LinkedEntity(wid, NODE_CWE, 1.0, "cwe_id"))

    # 解析器没给 ID 时兜底扫描原文
    if not any(e.node_type == NODE_CVE for e in entities):
        for m in CVE_RE.findall(question or ""):
            cid = m.upper()
            if graph.has_node(cid) and graph.nodes[cid].type == NODE_CVE:
                entities.append(LinkedEntity(cid, NODE_CVE, 0.95, "text_scan_cve"))
    if not any(e.node_type == NODE_CWE for e in entities):
        for m in CWE_RE.findall(question or ""):
            wid = m.upper()
            if graph.has_node(wid) and graph.nodes[wid].type == NODE_CWE:
                entities.append(LinkedEntity(wid, NODE_CWE, 0.95, "text_scan_cwe"))

    # 2) 产品名（若某个"产品名"实际是已知厂商名，如 apache/redhat/vmware，则按厂商处理）
    vendor_norm = _known_vendor_names(graph)
    product_terms: list[str] = []
    vendor_like: list[str] = []
    for term in parsed.product or []:
        if _norm(term) in vendor_norm:
            vendor_like.append(term)
        else:
            product_terms.append(term)
    products = _match_products(graph, product_terms, question)
    entities.extend(products)

    # 3) 厂商：显式 vendor 字段、被识别为厂商的产品名、或产品匹配到的产品所属厂商
    vendor_terms = [v.strip().lower() for v in (parsed.vendor or []) if v and v.strip()]
    vendor_terms.extend(v.strip().lower() for v in vendor_like)
    if products:
        for p in products[:1]:
            vendor_terms.append(str(graph.nodes[p.node_id].attrs.get("vendor", "")).lower())
    seen_vendor: set[str] = set()
    for vt in vendor_terms:
        if not vt or vt in seen_vendor:
            continue
        seen_vendor.add(vt)
        vid = f"vendor:{vt}"
        if graph.has_node(vid) and graph.nodes[vid].type == NODE_VENDOR:
            entities.append(LinkedEntity(vid, NODE_VENDOR, 0.9, f"vendor_name:{vt}"))

    result = LinkingResult(entities=entities)

    # 4) 起点选择：按意图优先级挑主实体
    def pick(*types: str) -> LinkedEntity | None:
        for t in types:
            for e in entities:
                if e.node_type == t:
                    return e
        return None

    source: LinkedEntity | None
    if parsed.intent in ("affected_products", "cwe_of_cve", "fix_advice"):
        source = pick(NODE_CVE, NODE_CWE, NODE_PRODUCT, NODE_VENDOR)
    elif parsed.intent == "cves_by_cwe":
        source = pick(NODE_CWE, NODE_PRODUCT, NODE_CVE, NODE_VENDOR)
    elif parsed.intent in ("cves_by_product", "kev_priority"):
        source = pick(NODE_PRODUCT, NODE_VENDOR, NODE_CWE, NODE_CVE)
    else:
        source = pick(NODE_CVE, NODE_PRODUCT, NODE_CWE, NODE_VENDOR)

    result.source_id = source.node_id if source else None
    result.source_type = source.node_type if source else None
    return result
