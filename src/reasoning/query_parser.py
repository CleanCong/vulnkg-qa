"""把自然语言问题解析为结构化查询 ParsedQuery。

两条路径：
1. parse_with_llm：qwen3:8b + few-shot + JSON 输出，失败（连接/格式/校验）时回退；
2. parse_with_rules：正则规则基线（CVE/CWE/年份/KEV），同时作为无 LLM 的对照组。
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any

from src.llm.client import LLMError, OllamaClient
from src.llm.prompts import QUERY_PARSE_FEWSHOT, QUERY_PARSE_SYSTEM

VALID_INTENTS = (
    "affected_products",
    "cves_by_product",
    "cves_by_cwe",
    "cwe_of_cve",
    "cwe_by_product",
    "products_by_cwe",
    "kev_priority",
    "fix_advice",
    "other",
)

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
CWE_RE = re.compile(r"CWE-\d{1,5}", re.IGNORECASE)
YEAR_RE = re.compile(r"(?<!\d)((?:19|20)\d{2})(?!\d)")
KEV_RE = re.compile(r"CISA\s*KEV|(?i:known exploited)|\bKEV\b|已知被利用|在野利用|已被利用", re.IGNORECASE)


@dataclass
class ParsedQuery:
    intent: str = "other"
    cve: list[str] = field(default_factory=list)
    product: list[str] = field(default_factory=list)
    vendor: list[str] = field(default_factory=list)
    cwe: list[str] = field(default_factory=list)
    year: str = ""
    in_kev: bool | None = None
    hop_max: int = 2
    need_cwe: bool = False
    source: str = "rules"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _clean_str_list(value: Any, pattern: re.Pattern[str] | None = None, upper: bool = False) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        items = [value]
    elif isinstance(value, (list, tuple, set)):
        items = [str(v) for v in value if v is not None]
    else:
        items = [str(value)]
    out: list[str] = []
    for item in items:
        s = item.strip()
        if not s:
            continue
        if upper:
            s = s.upper()
        if pattern is not None and not pattern.fullmatch(s):
            continue
        if s not in out:
            out.append(s)
    return out


def _to_bool_or_none(value: Any) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    s = str(value).strip().lower()
    if s in {"true", "1", "yes", "y", "是"}:
        return True
    if s in {"false", "0", "no", "n", "否"}:
        return False
    return None


def normalize_query(raw: dict[str, Any], source: str = "llm") -> ParsedQuery:
    """把模型/规则输出规范化为 ParsedQuery（不抛异常，字段非法时回退默认值）。"""
    intent = str(raw.get("intent", "other")).strip()
    if intent not in VALID_INTENTS:
        intent = "other"

    year_raw = raw.get("year", "")
    year = ""
    if year_raw not in (None, ""):
        m = YEAR_RE.search(str(year_raw))
        year = m.group(1) if m else ""

    try:
        hop_max = int(raw.get("hop_max", 2))
    except (TypeError, ValueError):
        hop_max = 2
    hop_max = max(1, min(3, hop_max))

    need_cwe = bool(_to_bool_or_none(raw.get("need_cwe", False)))
    if not need_cwe and intent == "cwe_of_cve":
        need_cwe = True

    return ParsedQuery(
        intent=intent,
        cve=_clean_str_list(raw.get("cve"), pattern=CVE_RE, upper=True),
        product=_clean_str_list(raw.get("product")),
        vendor=_clean_str_list(raw.get("vendor")),
        cwe=_clean_str_list(raw.get("cwe"), pattern=CWE_RE, upper=True),
        year=year,
        in_kev=_to_bool_or_none(raw.get("in_kev")),
        hop_max=hop_max,
        need_cwe=need_cwe,
        source=source,
    )


def validate_query_dict(obj: dict[str, Any]) -> list[str]:
    """chat_json 的结构校验：只检查关键字段存在且 intent 合法。"""
    errors: list[str] = []
    if "intent" not in obj:
        errors.append("缺少 intent 字段")
    elif obj["intent"] not in VALID_INTENTS:
        errors.append(f"intent 非法: {obj['intent']!r}")
    for key in ("cve", "product", "vendor", "cwe"):
        if key in obj and not isinstance(obj[key], list):
            errors.append(f"{key} 必须是数组")
    if "hop_max" in obj:
        try:
            v = int(obj["hop_max"])
            if not 1 <= v <= 3:
                errors.append("hop_max 必须在 1-3 之间")
        except (TypeError, ValueError):
            errors.append("hop_max 必须是整数")
    return errors


def parse_with_rules(text: str) -> ParsedQuery:
    """纯规则基线。只抽取显式出现的 CVE/CWE/年份/KEV 词。"""
    q = text.strip()
    cves = _clean_str_list(CVE_RE.findall(q), pattern=CVE_RE, upper=True)
    cwes = _clean_str_list(CWE_RE.findall(q), pattern=CWE_RE, upper=True)
    years = YEAR_RE.findall(q)
    year = years[0] if years else ""
    in_kev = True if KEV_RE.search(q) else None

    has_cve = bool(cves)
    has_cwe = bool(cwes)
    if re.search(r"修复|补丁|缓解|升级到|处置建议", q):
        intent = "fix_advice"
    elif has_cve and (has_cwe or re.search(r"CWE|弱点分类|属于什么.*(类型|弱点)", q, re.IGNORECASE)):
        intent = "cwe_of_cve"
    elif has_cve:
        intent = "affected_products"
    elif has_cwe and re.search(r"影响.*?产品|哪些产品|影响的产品|受影响.*?产品", q):
        intent = "products_by_cwe"
    elif has_cwe and re.search(r"哪些|漏洞|反序列化", q):
        intent = "cves_by_cwe"
    elif in_kev or (year and re.search(r"优先级|漏洞|影响", q)):
        intent = "kev_priority"
    else:
        intent = "other"

    hop_max = 3 if (in_kev or re.search(r"同类|同族|间接|链|关联", q)) else 2
    need_cwe = bool(re.search(r"CWE|弱点分类|弱点类型", q, re.IGNORECASE))

    return ParsedQuery(
        intent=intent,
        cve=cves,
        product=[],
        vendor=[],
        cwe=cwes,
        year=year,
        in_kev=in_kev,
        hop_max=hop_max,
        need_cwe=need_cwe,
        source="rules",
    )


def build_messages(text: str) -> list[dict[str, str]]:
    return [{"role": "system", "content": QUERY_PARSE_SYSTEM}, *QUERY_PARSE_FEWSHOT, {"role": "user", "content": text}]


def parse_with_llm(text: str, client: OllamaClient, model: str | None = None) -> ParsedQuery:
    obj = client.chat_json(build_messages(text), validate=validate_query_dict, model=model)
    return normalize_query(obj, source="llm")


def parse_query(
    text: str,
    client: OllamaClient | None = None,
    *,
    use_llm: bool = True,
    model: str | None = None,
) -> ParsedQuery:
    """统一入口：优先 LLM，失败时自动回退到规则基线。"""
    if use_llm and client is not None:
        try:
            return parse_with_llm(text, client, model=model)
        except (LLMError, ValueError, TypeError):
            fallback = parse_with_rules(text)
            fallback.source = "rules_fallback"
            return fallback
    return parse_with_rules(text)
