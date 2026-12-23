"""评测打分：把答案文本解析成实体集合，与金标准比较；统计落证/幻觉相关指标。"""

from __future__ import annotations

import re
from typing import Any

from src.kg.store import GraphStore
from src.reasoning.verifier import CVE_RE, CWE_RE, extract_entities, verify_grounding

GENERIC_PRODUCT_NAMES = {
    "server", "client", "data", "core", "http", "java", "web", "cloud", "code", "test", "docs",
    "tool", "text", "file", "json", "mail", "auth", "xml", "ssl", "tls", "ssh", "linux", "windows",
    "open", "source", "project", "engine", "platform", "console", "agent", "plugin", "library",
    "framework", "gateway", "portal", "manager", "service", "system", "module", "suite", "studio",
    "network", "security", "monitor", "builder", "runtime", "container", "operator", "package",
    "backend", "frontend", "mobile", "android", "ios", "node", "edge", "proxy", "router", "server",
}


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").lower()).strip()


def build_product_lexicon(graph: GraphStore, min_len: int = 4) -> list[tuple[str, str]]:
    """产品名/别名 -> product 节点 ID 的词表，按名称长度降序（优先匹配长名）。

    规范化变体：下划线/连字符连接的名字额外生成空格版本（spring_security -> spring security），
    以兼容自然语言回答里的空格写法；与厂商同名的通用产品名（如 jenkins:jenkins）不进词表，
    避免回答里只提到品牌名时产生误报。
    """
    vendor_names = set()
    for node in graph.nodes.values():
        if node.type == "VENDOR":
            vendor_names.add(_norm(node.attrs.get("name") or node.id.split(":", 1)[-1]))
        elif node.type == "PRODUCT" and node.attrs.get("vendor"):
            vendor_names.add(_norm(node.attrs["vendor"]))
    entries: dict[str, str] = {}
    candidates: list[tuple[str, str]] = []
    for node in graph.nodes.values():
        if node.type != "PRODUCT":
            continue
        a = node.attrs
        product = _norm(a.get("product", ""))
        if product and product == _norm(a.get("vendor", "")):
            continue  # 与厂商同名（如 jenkins:jenkins），由厂商/具体产品代表
        for name in [a.get("product", ""), *(a.get("aliases") or [])]:
            n = _norm(name)
            if len(n) < min_len or n in GENERIC_PRODUCT_NAMES or n in vendor_names:
                continue
            variants = {n}
            if "_" in n or "-" in n:
                variants.add(n.replace("_", " ").replace("-", " "))
            for v in variants:
                if len(v) >= min_len:
                    candidates.append((v, node.id))
    for name, pid in sorted(candidates, key=lambda kv: (-len(kv[0]), kv[0])):
        if name not in entries:
            entries[name] = pid
    return sorted(entries.items(), key=lambda kv: (-len(kv[0]), kv[0]))


def extract_pred_ids(answer: str, entity_kind: str, graph: GraphStore, lexicon: list[tuple[str, str]]) -> set[str]:
    text = answer or ""
    if entity_kind == "cve":
        return {m.upper() for m in CVE_RE.findall(text)}
    if entity_kind == "cwe":
        return {m.upper() for m in CWE_RE.findall(text)}
    if entity_kind == "product":
        norm = re.sub(r"\s+", " ", text.lower())
        hits: set[str] = set()
        for name, pid in lexicon:
            # 词边界：避免 nifi 命中 unified、threadx 命中 threadx_usbx
            if re.search(rf"(?<![a-z0-9_]){re.escape(name)}(?![a-z0-9_])", norm):
                hits.add(pid)
        return hits
    return set()


def score_answer(
    pred_ids: set[str],
    gold_ids: list[str],
    refused: bool,
    answerable: bool,
) -> dict[str, Any]:
    """返回单题指标。可答题按集合 P/R/F1；不可答题只看是否正确拒答。"""
    gold = set(gold_ids)
    if not answerable:
        correct = bool(refused)
        return {
            "answerable": False,
            "correct": correct,
            "correct_refusal": bool(refused),
            "false_answer": (not refused),
            "precision": None,
            "recall": None,
            "f1": None,
            "full_match": None,
            "hit": None,
        }
    if refused:
        return {
            "answerable": True, "refused": True,
            "precision": 0.0, "recall": 0.0, "f1": 0.0, "full_match": False, "hit": False,
        }
    tp = len(pred_ids & gold)
    precision = tp / len(pred_ids) if pred_ids else 0.0
    recall = tp / len(gold) if gold else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return {
        "answerable": True, "refused": False,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "full_match": pred_ids == gold,
        "hit": tp > 0,
    }


def hallucination_stats(
    answer: str,
    evidence_text: str,
    graph: GraphStore,
    gold_ids: list[str] | None = None,
    entity_kind: str | None = None,
    lexicon: list[tuple[str, str]] | None = None,
) -> dict[str, Any]:
    """实体级幻觉指标：
    - unsupported_entities: 答案里出现但证据（落证文本）不支持的实体（CVE/CWE/版本号）
    - nonexistent_kg_ids: 答案里出现的 CVE/CWE 编号在知识图谱中根本不存在
    - wrong_entities: 与金标准不符的预测实体数（仅可答题提供 gold 时计算）
    """
    entities = extract_entities(answer or "")
    grounding = verify_grounding(answer or "", evidence_text or "")
    ids = [e.upper() for e in entities if CVE_RE.fullmatch(e.upper()) or CWE_RE.fullmatch(e.upper())]
    nonexistent = [e for e in ids if not graph.has_node(e)]
    out: dict[str, Any] = {
        "n_entities": len(entities),
        "n_unsupported": len(grounding.unsupported),
        "unsupported_entities": grounding.unsupported,
        "n_ids": len(ids),
        "nonexistent_ids": nonexistent,
    }
    if gold_ids is not None and entity_kind is not None and lexicon is not None:
        pred = extract_pred_ids(answer, entity_kind, graph, lexicon)
        gold = set(gold_ids)
        out["n_wrong_pred"] = len(pred - gold)
        out["n_pred"] = len(pred)
    return out
