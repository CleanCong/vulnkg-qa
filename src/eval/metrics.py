"""评测指标（M4 实验阶段扩展）。"""

from __future__ import annotations

import re
from typing import Iterable, Sequence


def normalize_text(text: str) -> str:
    s = (text or "").strip().lower()
    s = re.sub(r"[\s，。；;、,!?！？:：\"'“”‘’（）()\[\]【】]+", "", s)
    return s


def exact_match(prediction: str, gold: str | Sequence[str]) -> bool:
    p = normalize_text(prediction)
    golds = [gold] if isinstance(gold, str) else list(gold)
    return any(p == normalize_text(g) for g in golds)


def hit_at_k(retrieved: Sequence[str], gold: str | Sequence[str], k: int = 5) -> bool:
    golds = {g.upper() for g in ([gold] if isinstance(gold, str) else gold)}
    return any(str(item).upper() in golds for item in list(retrieved)[:k])


def mean(values: Iterable[float]) -> float:
    xs = list(values)
    return sum(xs) / len(xs) if xs else 0.0
