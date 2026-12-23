"""M4：小样本置信度校准（Platt scaling）学习曲线与 ECE / Brier 评估。

数据：results/eval_e2e.json（端到端评测结果）。
口径：
  - "已作答"样本 = refused=False 的题；正确性标签 y=1 当且仅当该题可答且答案集合与金标准完全一致（full_match）；
  - 拒答样本单独统计（覆盖率 coverage = 已作答 / 全部）；
  - 原始置信度 c 与校准后置信度 p 分别计算 ECE（10 等宽分箱）、Brier、风险-覆盖率曲线；
  - 学习曲线：在 80% 训练池中随机抽 n = 10 / 30 / 60 条拟合 Platt 参数，在剩余 20% 测试集上评估，重复 5 次取均值。

用法：python scripts/run_calibration.py [--e2e results/eval_e2e.json]
"""

from __future__ import annotations

import argparse
import json
import math
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def logit(c: float, eps: float = 0.02) -> float:
    c = min(1 - eps, max(eps, c))
    return math.log(c / (1 - c))


def sigmoid(x: float) -> float:
    if x >= 0:
        z = math.exp(-x)
        return 1 / (1 + z)
    z = math.exp(x)
    return z / (1 + z)


def fit_platt(xs: list[float], ys: list[float], lr: float = 0.5, iters: int = 400, l2: float = 1e-3) -> tuple[float, float]:
    """一维逻辑回归 p = sigmoid(a*x + b)，梯度下降拟合。"""
    a, b = 1.0, 0.0
    n = max(1, len(xs))
    for _ in range(iters):
        ga = gb = 0.0
        for x, y in zip(xs, ys):
            p = sigmoid(a * x + b)
            diff = p - y
            ga += diff * x
            gb += diff
        a -= lr * (ga / n + l2 * a)
        b -= lr * (gb / n)
    return a, b


def ece(y: list[int], c: list[float], bins: int = 10) -> float:
    total = len(c)
    if total == 0:
        return 0.0
    buckets: list[list[tuple[float, int]]] = [[] for _ in range(bins)]
    for pi, yi in zip(c, y):
        idx = min(bins - 1, max(0, int(pi * bins)))
        buckets[idx].append((pi, yi))
    out = 0.0
    for b in buckets:
        if not b:
            continue
        conf = sum(p for p, _ in b) / len(b)
        acc = sum(y for _, y in b) / len(b)
        out += len(b) / total * abs(conf - acc)
    return out


def brier(y: list[int], c: list[float]) -> float:
    if not c:
        return 0.0
    return sum((pi - yi) ** 2 for pi, yi in zip(c, y)) / len(c)


def risk_coverage(y: list[int], c: list[float], levels=(0.5, 0.6, 0.7, 0.8, 0.9, 1.0)) -> list[dict]:
    pairs = sorted(zip(c, y), key=lambda t: -t[0])
    out = []
    n = len(pairs)
    for lv in levels:
        k = max(1, int(round(n * lv)))
        top = pairs[:k]
        out.append({"coverage": lv, "n": k, "selective_accuracy": round(sum(y for _, y in top) / k, 4)})
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--e2e", default=str(ROOT / "results" / "eval_e2e.json"))
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    data = json.loads(Path(args.e2e).read_text(encoding="utf-8"))
    records = data["records"]
    answered = []
    for r in records:
        if r["refused"]:
            continue
        correct = bool(r["answerable"] and r["score"]["full_match"])
        answered.append({"id": r["id"], "c": float(r["confidence"]), "y": 1 if correct else 0, "answerable": r["answerable"]})
    n_total = len(records)
    n_answered = len(answered)
    ys = [a["y"] for a in answered]
    cs = [a["c"] for a in answered]
    xs = [logit(c) for c in cs]

    result: dict = {
        "n_total": n_total,
        "n_answered": n_answered,
        "coverage": round(n_answered / max(1, n_total), 4),
        "answered_accuracy": round(sum(ys) / max(1, len(ys)), 4),
        "n_correct_answered": sum(ys),
        "n_wrong_answered": len(ys) - sum(ys),
        "raw": {
            "ece": round(ece(ys, cs), 4),
            "brier": round(brier(ys, cs), 4),
            "risk_coverage": risk_coverage(ys, cs),
        },
    }

    # 全体拟合（用于报告最终参数）；若样本全对/全错则退化为常数
    if len(set(ys)) < 2:
        a, b = 1.0, 0.0
        note = "已作答样本正确性单一（全对或全错），Platt 拟合退化"
    else:
        a, b = fit_platt(xs, ys)
        note = ""
    p_all = [sigmoid(a * x + b) for x in xs]
    result["platt_full"] = {"a": round(a, 4), "b": round(b, 4), "n": len(ys), "note": note}
    result["calibrated_full"] = {
        "ece": round(ece(ys, p_all), 4),
        "brier": round(brier(ys, p_all), 4),
        "risk_coverage": risk_coverage(ys, p_all),
    }

    # 学习曲线
    curve: list[dict] = []
    rng = random.Random(args.seed)
    for n_train in (10, 30, 60, len(answered)):
        if n_train > len(answered):
            continue
        raw_eces, raw_briers, cal_eces, cal_briers = [], [], [], []
        for _ in range(args.repeats):
            idx = list(range(len(answered)))
            rng.shuffle(idx)
            n_test = max(1, int(round(0.2 * len(answered)))) if n_train < len(answered) else len(answered)
            test_idx = idx[:n_test]
            train_pool = idx[n_test:]
            if n_train >= len(answered):
                train_idx, test_idx = idx, idx
            else:
                train_idx = train_pool[: min(n_train, len(train_pool))]
            tr_x = [xs[i] for i in train_idx]
            tr_y = [ys[i] for i in train_idx]
            te_x = [xs[i] for i in test_idx]
            te_y = [ys[i] for i in test_idx]
            te_c = [cs[i] for i in test_idx]
            if len(set(tr_y)) < 2:
                continue
            ai, bi = fit_platt(tr_x, tr_y)
            cal_c = [sigmoid(ai * x + bi) for x in te_x]
            raw_eces.append(ece(te_y, te_c))
            raw_briers.append(brier(te_y, te_c))
            cal_eces.append(ece(te_y, cal_c))
            cal_briers.append(brier(te_y, cal_c))
        if raw_eces:
            curve.append({
                "n_train": n_train,
                "n_repeats": len(raw_eces),
                "raw_ece": round(sum(raw_eces) / len(raw_eces), 4),
                "cal_ece": round(sum(cal_eces) / len(cal_eces), 4),
                "raw_brier": round(sum(raw_briers) / len(raw_briers), 4),
                "cal_brier": round(sum(cal_briers) / len(cal_briers), 4),
            })
    result["learning_curve"] = curve

    out = ROOT / "results" / "calibration.json"
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    print(f"written -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
