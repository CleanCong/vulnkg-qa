"""M4：读取 results/ 下的实验 JSON，生成论文所需图表（PNG, 200 dpi）。

用法：python scripts/make_figures.py
生成：results/figures/fig1_kg_stats.png ... fig8_latency.png
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "results"
FIG = RES / "figures"

C_INDI = "#4f46e5"
C_VIO = "#7c3aed"
C_EME = "#059669"
C_AMB = "#d97706"
C_ROSE = "#e11d48"
C_SLATE = "#64748b"
PALETTE = [C_INDI, C_EME, C_AMB, C_ROSE, C_VIO, "#0891b2", "#65a30d", C_SLATE]

plt.rcParams.update({
    "font.sans-serif": ["Microsoft YaHei", "SimHei", "Arial Unicode MS", "DejaVu Sans"],
    "axes.unicode_minus": False,
    "figure.dpi": 200,
    "savefig.dpi": 200,
    "font.size": 10,
    "axes.edgecolor": "#cbd5e1",
    "axes.labelcolor": "#0f172a",
    "text.color": "#0f172a",
    "xtick.color": "#334155",
    "ytick.color": "#334155",
    "axes.grid": True,
    "grid.color": "#e2e8f0",
    "grid.linewidth": 0.7,
    "axes.axisbelow": True,
})


def _save(fig, name: str) -> None:
    FIG.mkdir(parents=True, exist_ok=True)
    path = FIG / name
    fig.savefig(path, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    print("saved", path.name)


def _bar_labels(ax, bars, fmt="{:.0f}", pad=3, fontsize=8.5, color="#334155") -> None:
    for b in bars:
        h = b.get_height()
        ax.annotate(fmt.format(h), (b.get_x() + b.get_width() / 2, h), xytext=(0, pad),
                    textcoords="offset points", ha="center", va="bottom", fontsize=fontsize, color=color)


def fig1_kg_stats() -> None:
    stats = json.loads((ROOT / "data" / "processed" / "kg_stats.json").read_text(encoding="utf-8"))
    by_node = stats["graph"]["by_node_type"]
    by_rel = stats["graph"]["by_relation"]
    labels_map = {"CVE": "CVE 漏洞", "PRODUCT": "产品", "CWE": "CWE 弱点", "VENDOR": "厂商", "KEV": "KEV 节点"}
    rel_map = {"AFFECTS": "AFFECTS\n影响产品", "HAS_CWE": "HAS_CWE\n弱点分类", "PART_OF": "PART_OF\n产品归属",
               "CHILD_OF": "CHILD_OF\nCWE 层级", "IN_KEV": "IN_KEV\n在野利用"}
    nodes = sorted(by_node.items(), key=lambda kv: -kv[1])
    rels = sorted(by_rel.items(), key=lambda kv: -kv[1])
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(10.2, 3.8), gridspec_kw={"width_ratios": [1, 1.15]})
    b1 = a1.bar([labels_map.get(k, k) for k, _ in nodes], [v for _, v in nodes], color=[C_ROSE, C_INDI, C_VIO, C_EME, C_AMB][: len(nodes)])
    a1.set_title("节点类型分布（共 %d 个）" % stats["graph"]["nodes"], fontsize=11, fontweight="bold")
    a1.set_ylabel("数量")
    _bar_labels(a1, b1)
    a1.tick_params(axis="x", labelsize=9)
    a1.set_ylim(0, max(v for _, v in nodes) * 1.18)

    b2 = a2.barh([rel_map.get(k, k) for k, _ in rels][::-1], [v for _, v in rels][::-1], color=[C_SLATE, C_AMB, C_EME, C_INDI, C_VIO][: len(rels)][::-1])
    a2.set_title("关系类型分布（共 %d 条边）" % stats["graph"]["edges"], fontsize=11, fontweight="bold")
    a2.set_xlabel("数量")
    for b in b2:
        a2.annotate(f"{int(b.get_width())}", (b.get_width(), b.get_y() + b.get_height() / 2), xytext=(4, 0),
                    textcoords="offset points", va="center", fontsize=8.5, color="#334155")
    a2.set_xlim(0, max(v for _, v in rels) * 1.15)
    a2.tick_params(axis="y", labelsize=8.5)
    a2.grid(axis="y", visible=False)
    fig.suptitle("图1 漏洞知识图谱规模与结构（NVD + CISA KEV + MITRE CWE）", fontsize=12, fontweight="bold", y=1.02)
    fig.tight_layout()
    _save(fig, "fig1_kg_stats.png")


def fig2_search_benchmark() -> None:
    data = json.loads((RES / "search_benchmark.json").read_text(encoding="utf-8"))
    summary = data["summary"]
    order = ["bfs", "dfs", "ucs", "astar", "astar_w2", "mcts", "ga", "astar+ga"]
    names = [n for n in order if n in summary]
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(11, 4.0), gridspec_kw={"width_ratios": [1.15, 1]})
    hits = [summary[n]["hit_rate"] * 100 for n in names]
    bars = a1.bar(names, hits, color=[C_INDI if h >= 100 else C_AMB for h in hits])
    a1.set_ylim(80, 104)
    a1.set_ylabel("命中率 (%)")
    a1.set_title("路径命中率（%d 题）" % data["config"]["n_tasks"], fontsize=11, fontweight="bold")
    for b, h in zip(bars, hits):
        a1.annotate(f"{h:.1f}%", (b.get_x() + b.get_width() / 2, h), xytext=(0, 3), textcoords="offset points",
                    ha="center", fontsize=8.5, color="#334155")
    a1.tick_params(axis="x", rotation=25, labelsize=8.5)

    exps = [summary[n]["mean_expanded"] for n in names]
    bars2 = a2.bar(names, exps, color=PALETTE[: len(names)])
    a2.set_yscale("log")
    a2.set_ylabel("平均展开数（对数坐标）")
    a2.set_title("搜索代价：平均展开节点数", fontsize=11, fontweight="bold")
    for b, v in zip(bars2, exps):
        a2.annotate(f"{v:.1f}", (b.get_x() + b.get_width() / 2, v), xytext=(0, 3), textcoords="offset points",
                    ha="center", fontsize=8, color="#334155")
    a2.tick_params(axis="x", rotation=25, labelsize=8.5)
    fig.suptitle("图2 M2 真实图谱路径搜索基准：8 类任务 × 8 种策略", fontsize=12, fontweight="bold", y=1.02)
    fig.tight_layout()
    _save(fig, "fig2_search_benchmark.png")


def fig3_retrieval_eval() -> None:
    path = RES / "eval_retrieval.json"
    if not path.exists():
        return
    data = json.loads(path.read_text(encoding="utf-8"))
    summary = data["summary"]
    order = ["bfs", "dfs", "ucs", "astar", "astar_w2", "mcts", "ga", "astar+ga"]
    names = [n for n in order if n in summary]
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(11, 3.9))
    x = range(len(names))
    w = 0.38
    hit1 = [summary[n]["hit@1"] * 100 for n in names]
    rec = [summary[n]["recall@12"] * 100 for n in names]
    b1 = a1.bar([i - w / 2 for i in x], hit1, width=w, label="hit@1", color=C_INDI)
    b2 = a1.bar([i + w / 2 for i in x], rec, width=w, label="recall@12", color=C_EME)
    a1.set_xticks(list(x)); a1.set_xticklabels(names, rotation=25, fontsize=8.5)
    a1.set_ylim(80, 103); a1.set_ylabel("百分比 (%)")
    a1.set_title("端到端题集上的证据检索质量（100 题）", fontsize=11, fontweight="bold")
    a1.legend(fontsize=8.5, loc="lower right", frameon=False)
    _bar_labels(a1, b1, "{:.1f}", fontsize=7.5)
    _bar_labels(a1, b2, "{:.1f}", fontsize=7.5)

    exp = [summary[n]["mean_expanded"] for n in names]
    ms = [summary[n]["mean_ms"] for n in names]
    b3 = a2.bar(names, exp, color=[C_INDI] * len(names))
    a2.set_ylabel("平均展开数", color="#334155")
    a2.set_title("平均展开节点数与耗时", fontsize=11, fontweight="bold")
    a2.tick_params(axis="x", rotation=25, labelsize=8.5)
    _bar_labels(a2, b3, "{:.1f}", fontsize=7.5)
    ax3 = a2.twinx()
    ax3.plot(names, ms, color=C_AMB, marker="o", linewidth=1.8, markersize=4.5, label="平均耗时 ms")
    ax3.set_ylabel("平均检索耗时 (ms)", color=C_AMB)
    ax3.tick_params(axis="y", colors=C_AMB)
    ax3.grid(False)
    fig.suptitle("图3 M4 评测题集上的路径检索对比", fontsize=12, fontweight="bold", y=1.02)
    fig.tight_layout()
    _save(fig, "fig3_retrieval_eval.png")


def fig4_e2e() -> None:
    path = RES / "eval_e2e.json"
    if not path.exists():
        return
    data = json.loads(path.read_text(encoding="utf-8"))
    s = data["summary"]
    bt = s.get("by_type", {})
    label_map = {
        "affected_products": "CVE→产品", "cve_cwe": "CVE→CWE", "product_kev": "产品→KEV漏洞",
        "product_year": "产品→年份漏洞", "cwe_products": "CWE→产品(2跳)", "vendor_kev_year": "厂商+年+KEV(2跳)",
        "product_cwe": "产品→CWE(2跳)",
    }
    types = [t for t in label_map if t in bt] + [t for t in bt if t not in label_map]
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(11.4, 4.0), gridspec_kw={"width_ratios": [1.55, 1]})
    x = range(len(types))
    w = 0.38
    f1 = [bt[t]["mean_f1"] * 100 for t in types]
    fm = [bt[t]["full_match_rate"] * 100 for t in types]
    b1 = a1.bar([i - w / 2 for i in x], f1, width=w, label="集合 F1", color=C_INDI)
    b2 = a1.bar([i + w / 2 for i in x], fm, width=w, label="全对率", color=C_EME)
    a1.set_xticks(list(x)); a1.set_xticklabels([label_map.get(t, t) for t in types], rotation=22, fontsize=8.5)
    a1.set_ylim(0, 108); a1.set_ylabel("百分比 (%)")
    a1.set_title("端到端问答：分题型得分（qwen3:8b）", fontsize=11, fontweight="bold")
    a1.legend(fontsize=8.5, loc="upper center", bbox_to_anchor=(0.5, -0.24), ncol=2, frameon=False)
    _bar_labels(a1, b1, "{:.0f}", fontsize=7.5)
    _bar_labels(a1, b2, "{:.0f}", fontsize=7.5)

    metrics = [
        ("平均 F1", s["mean_f1"] * 100),
        ("平均精确率", s["mean_precision"] * 100),
        ("平均召回率", s["mean_recall"] * 100),
        ("全对率", s["full_match_rate"] * 100),
        ("可答题拒答率", s["answerable_refusal_rate"] * 100),
        ("不可答正确拒答率", s["unanswerable_correct_refusal_rate"] * 100),
        ("总体正确率", s["overall_correct_rate"] * 100),
    ]
    bars = a2.barh([m[0] for m in metrics][::-1], [m[1] for m in metrics][::-1],
                   color=[C_ROSE if "拒答" in m[0] else C_INDI for m in metrics][::-1])
    a2.set_xlim(0, 112); a2.set_xlabel("百分比 (%)")
    a2.set_title("总体指标", fontsize=11, fontweight="bold")
    for b in bars:
        a2.annotate(f"{b.get_width():.1f}", (b.get_width(), b.get_y() + b.get_height() / 2), xytext=(4, 0),
                    textcoords="offset points", va="center", fontsize=8, color="#334155")
    a2.tick_params(axis="y", labelsize=8.5)
    a2.grid(axis="y", visible=False)
    fig.suptitle(f"图4 端到端问答评测（115 题：100 可答 + 15 不可答，{data['config']['model']}）", fontsize=12, fontweight="bold", y=1.02)
    fig.tight_layout()
    _save(fig, "fig4_e2e_eval.png")


def fig5_ablation() -> None:
    path = RES / "eval_ablation.json"
    if not path.exists():
        return
    data = json.loads(path.read_text(encoding="utf-8"))
    s = data["summary"]
    modes = [m for m in ("direct", "rag", "contrastive") if m in s]
    label = {"direct": "直接作答\n(无图谱证据)", "rag": "普通 RAG\n(仅正证据)", "contrastive": "对比式 RAG\n(正+反例+落证)"}
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(11.4, 4.0))
    metrics = [
        ("可答平均 F1", "answerable_mean_f1"),
        ("可答全对率", "answerable_full_match"),
        ("可答命中率", "answerable_hit"),
        ("不可答正确拒答率", "unanswerable_refusal_rate"),
    ]
    x = range(len(metrics)); w = 0.26
    for i, mode in enumerate(modes):
        vals = [s[mode][k] * 100 for _, k in metrics]
        bars = a1.bar([p + (i - 1) * w for p in x], vals, width=w, label=label[mode].replace("\n", " "), color=PALETTE[i])
        _bar_labels(a1, bars, "{:.0f}", fontsize=7)
    a1.set_xticks(list(x)); a1.set_xticklabels([m[0] for m in metrics], fontsize=8.5)
    a1.set_ylim(0, 112); a1.set_ylabel("百分比 (%)")
    a1.set_title("回答质量与拒答行为", fontsize=11, fontweight="bold")
    a1.legend(fontsize=7.6, loc="upper center", bbox_to_anchor=(0.5, -0.18), ncol=3, frameon=False)

    hm = [
        ("未落证实体率", "unsupported_entity_rate"),
        ("不存在ID率", "nonexistent_id_rate"),
    ]
    x2 = range(len(hm))
    for i, mode in enumerate(modes):
        vals = [s[mode][k] * 100 for _, k in hm]
        bars = a2.bar([p + (i - 1) * w for p in x2], vals, width=w, label=mode, color=PALETTE[i])
        _bar_labels(a2, bars, "{:.1f}", fontsize=7.5)
    a2.set_xticks(list(x2)); a2.set_xticklabels([m[0] for m in hm], fontsize=9)
    a2.set_ylabel("百分比 (%)")
    a2.set_title("幻觉指标（越低越好）", fontsize=11, fontweight="bold")
    a2.set_ylim(0, max(100, max(s[m]["unsupported_entity_rate"] for m in modes) * 100 * 1.15))
    fig.suptitle(f"图5 生成方式消融：直接作答 vs 普通 RAG vs 对比式 RAG+落证（{data['config']['n_items']} 题）", fontsize=12, fontweight="bold", y=1.02)
    fig.tight_layout()
    _save(fig, "fig5_ablation.png")


def fig6_calibration() -> None:
    path = RES / "calibration.json"
    if not path.exists():
        return
    data = json.loads(path.read_text(encoding="utf-8"))
    e2e = json.loads((RES / "eval_e2e.json").read_text(encoding="utf-8"))
    answered = [r for r in e2e["records"] if not r["refused"]]
    ys = [1 if (r["answerable"] and r["score"]["full_match"]) else 0 for r in answered]
    cs = [float(r["confidence"]) for r in answered]
    a, b = data["platt_full"]["a"], data["platt_full"]["b"]
    import math

    def sig(x: float) -> float:
        return 1 / (1 + math.exp(-x)) if x >= 0 else math.exp(x) / (1 + math.exp(x))

    xs = [math.log(min(0.98, max(0.02, c)) / (1 - min(0.98, max(0.02, c)))) for c in cs]
    ps = [sig(a * x + b) for x in xs]

    def curve(probs):
        bins = 10
        out = []
        for i in range(bins):
            idx = [j for j, p in enumerate(probs) if min(bins - 1, int(p * bins)) == i]
            if idx:
                out.append((sum(probs[j] for j in idx) / len(idx), sum(ys[j] for j in idx) / len(idx), len(idx)))
        return out

    fig, ax = plt.subplots(figsize=(5.6, 4.8))
    ax.plot([0, 1], [0, 1], "--", color="#94a3b8", linewidth=1.2, label="完美校准")
    rc = curve(cs)
    cc = curve(ps)
    ax.plot([p for p, _, _ in rc], [y for _, y, _ in rc], "o-", color=C_AMB, linewidth=1.8, markersize=6, label="校准前（原始置信度）")
    ax.plot([p for p, _, _ in cc], [y for _, y, _ in cc], "s-", color=C_INDI, linewidth=1.8, markersize=6, label="Platt 校准后")
    ax.set_xlabel("预测置信度")
    ax.set_ylabel("实际正确率")
    ax.set_xlim(0, 1.02); ax.set_ylim(0, 1.02)
    ax.set_title("图6 置信度可靠性曲线（可靠性图）", fontsize=12, fontweight="bold")
    ax.legend(fontsize=8.5, loc="upper left", frameon=False)
    ax.text(0.98, 0.04,
            f"ECE：{data['raw']['ece']:.3f} → {data['calibrated_full']['ece']:.3f}\nBrier：{data['raw']['brier']:.3f} → {data['calibrated_full']['brier']:.3f}\n已作答 {data['n_answered']} 题（覆盖率 {data['coverage']*100:.0f}%）",
            ha="right", va="bottom", fontsize=8.5, color="#334155",
            bbox=dict(boxstyle="round,pad=0.4", facecolor="#f8fafc", edgecolor="#e2e8f0"))
    fig.tight_layout()
    _save(fig, "fig6_calibration_reliability.png")


def fig7_learning_curve() -> None:
    path = RES / "calibration.json"
    if not path.exists():
        return
    data = json.loads(path.read_text(encoding="utf-8"))
    curve = data.get("learning_curve", [])
    if not curve:
        return
    xs = [c["n_train"] for c in curve]
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(10.4, 3.8))
    a1.plot(xs, [c["raw_ece"] for c in curve], "o--", color=C_AMB, label="校准前 ECE", linewidth=1.6)
    a1.plot(xs, [c["cal_ece"] for c in curve], "s-", color=C_INDI, label="Platt 校准后 ECE", linewidth=1.8)
    a1.set_xlabel("校准样本数 n")
    a1.set_ylabel("ECE")
    a1.set_title("ECE 随标注样本数的变化", fontsize=11, fontweight="bold")
    a1.legend(fontsize=8.5, frameon=False)
    a2.plot(xs, [c["raw_brier"] for c in curve], "o--", color=C_AMB, label="校准前 Brier", linewidth=1.6)
    a2.plot(xs, [c["cal_brier"] for c in curve], "s-", color=C_INDI, label="Platt 校准后 Brier", linewidth=1.8)
    a2.set_xlabel("校准样本数 n")
    a2.set_ylabel("Brier")
    a2.set_title("Brier 随标注样本数的变化", fontsize=11, fontweight="bold")
    a2.legend(fontsize=8.5, frameon=False)
    fig.suptitle("图7 小样本置信度校准学习曲线（5 次随机划分均值）", fontsize=12, fontweight="bold", y=1.02)
    fig.tight_layout()
    _save(fig, "fig7_calibration_learning.png")


def fig8_latency() -> None:
    path = RES / "eval_e2e.json"
    if not path.exists():
        return
    data = json.loads(path.read_text(encoding="utf-8"))
    recs = data["records"]
    parse = sum(r.get("parse_ms", 0) for r in recs) / len(recs)
    search = sum(r.get("search_ms", 0) for r in recs) / len(recs)
    answer = sum(r.get("answer_ms", 0) for r in recs) / len(recs)
    total = sum(r.get("total_ms", 0) for r in recs) / len(recs)
    other = max(0.0, total - parse - search - answer)
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(10.4, 3.6), gridspec_kw={"width_ratios": [1, 1.25]})
    parts = [("解析（Qwen3 JSON）", parse, C_INDI), ("路径搜索", search, C_EME), ("受约束作答（Qwen3）", answer, C_AMB), ("链接/规划/证据", other, C_SLATE)]
    left = 0.0
    for name, val, color in parts:
        a1.barh(["平均耗时"], [val], left=left, color=color, label=f"{name} {val:.0f} ms")
        left += val
    a1.set_xlabel("毫秒 (ms)")
    a1.set_title("端到端时延分解", fontsize=11, fontweight="bold")
    a1.legend(fontsize=7.8, loc="upper center", bbox_to_anchor=(0.5, -0.28), ncol=2, frameon=False)
    a1.grid(axis="y", visible=False)

    by_type: dict[str, list[float]] = {}
    for r in recs:
        by_type.setdefault(r["type"], []).append(r.get("total_ms", 0))
    types = sorted(by_type, key=lambda t: -sum(by_type[t]) / len(by_type[t]))
    labels = {
        "affected_products": "CVE→产品", "cve_cwe": "CVE→CWE", "product_kev": "产品→KEV漏洞", "product_year": "产品→年份漏洞",
        "cwe_products": "CWE→产品", "vendor_kev_year": "厂商+年+KEV", "product_cwe": "产品→CWE",
        "unanswerable_unknown_cve": "不可答:未知CVE", "unanswerable_year": "不可答:年份", "unanswerable_unknown_product": "不可答:未知产品",
        "unanswerable_unknown_cwe": "不可答:未知CWE",
    }
    means = [sum(by_type[t]) / len(by_type[t]) for t in types]
    bars = a2.bar([label_map_t(labels, t) for t in types], means, color=C_INDI)
    a2.set_ylabel("平均耗时 (ms)")
    a2.set_title("分题型平均端到端耗时", fontsize=11, fontweight="bold")
    a2.tick_params(axis="x", rotation=30, labelsize=7.5)
    _bar_labels(a2, bars, "{:.0f}", fontsize=7)
    fig.suptitle(f"图8 系统时延（{data['config']['model']}，CPU 搜索 + GPU 推理）", fontsize=12, fontweight="bold", y=1.03)
    fig.tight_layout()
    _save(fig, "fig8_latency.png")


def label_map_t(labels: dict, t: str) -> str:
    return labels.get(t, t)




def fig9_noisy_ablation() -> None:
    path = RES / "eval_noisy_ablation.json"
    if not path.exists():
        return
    data = json.loads(path.read_text(encoding="utf-8"))
    s = data["summary"]
    modes = [m for m in ("noisy_rag", "contrastive") if m in s]
    label = {"noisy_rag": "普通 RAG\n(干扰候选未标注)", "contrastive": "对比式 RAG\n(反例标注+落证)"}
    fig, (a1, a2) = plt.subplots(1, 2, figsize=(10.6, 3.9))
    metrics = [("平均 F1", "mean_f1"), ("全对率", "full_match"), ("干扰候选污染率", "contamination_rate")]
    x = range(len(metrics))
    w = 0.34
    for i, mode in enumerate(modes):
        vals = [s[mode][k] * 100 for _, k in metrics]
        bars = a1.bar([p + (i - 0.5) * w for p in x], vals, width=w, label=label[mode].replace("\n", " "), color=[C_AMB, C_INDI][i])
        _bar_labels(a1, bars, "{:.1f}", fontsize=7.5)
    a1.set_xticks(list(x)); a1.set_xticklabels([m[0] for m in metrics], fontsize=9)
    a1.set_ylim(0, 112); a1.set_ylabel("百分比 (%)")
    a1.set_title("问答质量与干扰候选污染", fontsize=11, fontweight="bold")
    a1.legend(fontsize=8, loc="upper center", bbox_to_anchor=(0.5, -0.12), ncol=2, frameon=False)

    counts = [s[m]["contamination_total"] for m in modes]
    bars = a2.bar([label[m].replace("\n", "\n") for m in modes], counts, color=[C_AMB, C_INDI][: len(modes)])
    a2.set_ylabel("被写进答案的干扰 CVE 数（合计）")
    a2.set_title("答案受干扰候选污染的总次数", fontsize=11, fontweight="bold")
    for b, v in zip(bars, counts):
        a2.annotate(f"{v}", (b.get_x() + b.get_width() / 2, v), xytext=(0, 3), textcoords="offset points", ha="center", fontsize=9, color="#334155")
    a2.set_ylim(0, max(1, max(counts)) * 1.25)
    fig.suptitle(f"图9 干扰证据压力测试：{data['config']['n_items']} 道带硬约束题（{data['config']['model']}）", fontsize=12, fontweight="bold", y=1.02)
    fig.tight_layout()
    _save(fig, "fig9_noisy_ablation.png")

def main() -> int:
    fig1_kg_stats()
    fig2_search_benchmark()
    fig3_retrieval_eval()
    fig4_e2e()
    fig5_ablation()
    fig6_calibration()
    fig7_learning_curve()
    fig8_latency()
    fig9_noisy_ablation()
    print("done")
    return 0


if __name__ == "__main__":
    sys.exit(main())
