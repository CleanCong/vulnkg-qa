"""答案的实体级落证（grounding）校验：答案里的 CVE / CWE / 版本号必须出现在证据中。

这是"抑制幻觉"的最后一道确定性防线：LLM 负责自然语言，校验器负责事实实体。
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Iterable

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
CWE_RE = re.compile(r"CWE-\d{1,5}", re.IGNORECASE)
# 至少两段的版本号：2.14.1 / 2.0-beta9 / v1.2.3；年份(2024)与 CWE 数字不会被误抓
VERSION_RE = re.compile(r"(?<![A-Za-z0-9._-])v?(\d+\.\d+(?:\.\d+){0,2}(?:[-_.][A-Za-z0-9]+)?)(?![A-Za-z0-9._-])")


@dataclass
class GroundingResult:
    supported: bool
    cited: list[str] = field(default_factory=list)
    unsupported: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def extract_entities(text: str) -> list[str]:
    """抽取答案中的事实实体，按出现顺序去重。"""
    found: list[str] = []
    for regex in (CVE_RE, CWE_RE):
        for m in regex.findall(text or ""):
            ent = m.upper()
            if ent not in found:
                found.append(ent)
    for m in VERSION_RE.findall(text or ""):
        if m not in found:
            found.append(m)
    return found


def _entity_in_evidence(entity: str, evidence: str) -> bool:
    if CVE_RE.fullmatch(entity) or CWE_RE.fullmatch(entity):
        return re.search(rf"(?<![A-Z0-9]){re.escape(entity)}(?![A-Z0-9])", evidence.upper()) is not None
    # 版本号：容忍证据里带 v 前缀或 -beta 后缀的写法差异
    pattern = rf"(?<![A-Za-z0-9._-])v?{re.escape(entity)}(?![A-Za-z0-9._-])"
    return re.search(pattern, evidence, re.IGNORECASE) is not None


def verify_grounding(answer: str, evidence: str | Iterable[str]) -> GroundingResult:
    """检查 answer 中的所有实体是否被 evidence 支持。

    evidence 可以是字符串，或路径/三元组字符串的可迭代对象（自动拼接）。
    """
    ev_text = evidence if isinstance(evidence, str) else "\n".join(str(e) for e in evidence)
    cited = extract_entities(answer)
    unsupported = [ent for ent in cited if not _entity_in_evidence(ent, ev_text)]
    return GroundingResult(supported=not unsupported, cited=cited, unsupported=unsupported)
