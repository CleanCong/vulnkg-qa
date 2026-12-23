"""M4：从知识图谱自动生成评测题集（100 道可答 + 15 道不可答），答案由图查询得到。

题型（可答 100 题）：
  affected_products   15  CVE → 受影响产品
  cve_cwe             16  CVE → CWE 分类
  product_kev         15  产品 → 已列入 CISA KEV 的漏洞
  product_year        15  产品 + 年份 → 该年漏洞
  cwe_products        15  CWE → 受影响产品（2 跳）
  vendor_kev_year     10  厂商 + 年份 + KEV（2 跳）
  product_cwe         16  产品 → 漏洞的 CWE 类型（2 跳）
不可答 15 题：未知 CVE / 未知产品 / 未知 CWE / 不可能年份组合，正确行为为拒答。

输出：data/eval/qa_v1.json
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.kg.schema import (  # noqa: E402
    NODE_CVE,
    NODE_CWE,
    NODE_PRODUCT,
    NODE_VENDOR,
    REL_AFFECTS,
    REL_HAS_CWE,
    REL_IN_KEV,
    REL_PART_OF,
)
from src.kg.store import GraphStore  # noqa: E402

KG_PATH = ROOT / "data" / "processed" / "kg.json"
OUT_PATH = ROOT / "data" / "eval" / "qa_v1.json"


def alias_of(g: GraphStore, pid: str) -> str:
    a = g.nodes[pid].attrs
    aliases = a.get("aliases") or []
    for cand in [*aliases, a.get("product", "")]:
        if cand and len(cand) >= 3:
            return cand
    return pid.split(":")[-1]


def products_of(g: GraphStore, cve: str) -> set[str]:
    return {t for t, _ in g.out_neighbors(cve, REL_AFFECTS)}


def cwes_of(g: GraphStore, cve: str) -> set[str]:
    return {t for t, _ in g.out_neighbors(cve, REL_HAS_CWE)}


def cves_of(g: GraphStore, pid: str) -> set[str]:
    return {s for s, _ in g.in_neighbors(pid, REL_AFFECTS)}


def products_of_cwe(g: GraphStore, cwe: str) -> set[str]:
    out: set[str] = set()
    for cve, _ in g.in_neighbors(cwe, REL_HAS_CWE):
        out |= products_of(g, cve)
    return out


def cves_of_vendor(g: GraphStore, vid: str) -> set[str]:
    out: set[str] = set()
    for pid, _ in g.in_neighbors(vid, REL_PART_OF):
        out |= cves_of(g, pid)
    return out


def in_kev(g: GraphStore, cve: str) -> bool:
    return bool(g.nodes[cve].attrs.get("in_kev"))


def pub_year(g: GraphStore, cve: str) -> str:
    return str(g.nodes[cve].attrs.get("published", ""))[:4]


def build_qa(g: GraphStore, seed: int = 2024) -> list[dict]:
    rng = random.Random(seed)
    items: list[dict] = []

    def add(qtype: str, question: str, source: str, entity_kind: str, gold_ids: list[str], gold_names: list[str],
            answerable: bool = True, constraints: dict | None = None, max_hops: int = 1, meta: dict | None = None) -> None:
        items.append(
            {
                "id": f"q{len(items) + 1:03d}",
                "type": qtype,
                "question": question,
                "answerable": answerable,
                "source": source,
                "entity_kind": entity_kind,
                "gold_ids": sorted(gold_ids),
                "gold_names": sorted(set(gold_names)),
                "constraints": constraints or {},
                "max_hops": max_hops,
                "meta": meta or {},
            }
        )

    cves = [n.id for n in g.nodes.values() if n.type == NODE_CVE]
    products = [n.id for n in g.nodes.values() if n.type == NODE_PRODUCT]
    cwes = [n.id for n in g.nodes.values() if n.type == NODE_CWE]

    def pick(pool: list[str], k: int) -> list[str]:
        pool = list(pool)
        rng.shuffle(pool)
        return pool[:k]

    # 1) affected_products：CVE 影响 1..4 个产品
    pool = [c for c in cves if 1 <= len(products_of(g, c)) <= 4]
    for c in pick(pool, 15):
        tg = sorted(products_of(g, c))
        add("affected_products", f"{c} 影响了哪些产品？", c, "product", tg, [alias_of(g, p) for p in tg], max_hops=1)

    # 2) cve_cwe：CVE 有 1..2 个 CWE
    pool = [c for c in cves if 1 <= len(cwes_of(g, c)) <= 2]
    for c in pick(pool, 16):
        tg = sorted(cwes_of(g, c))
        add("cve_cwe", f"{c} 属于什么 CWE 弱点类型？", c, "cwe", tg, tg, max_hops=1)

    # 3) product_kev：产品有 1..4 个 KEV 漏洞
    pool = [p for p in products if 1 <= len([c for c in cves_of(g, p) if in_kev(g, c)]) <= 4]
    for p in pick(pool, 15):
        tg = sorted(c for c in cves_of(g, p) if in_kev(g, c))
        add("product_kev", f"{alias_of(g, p)} 有哪些已列入 CISA KEV 的漏洞？", p, "cve", tg, tg,
            constraints={"in_kev": True}, max_hops=1)

    # 4) product_year：产品在某年有 1..8 个漏洞
    combos: list[tuple[str, str, list[str]]] = []
    for p in products:
        for y in ("2023", "2024"):
            tg = [c for c in cves_of(g, p) if pub_year(g, c) == y]
            if 1 <= len(tg) <= 8:
                combos.append((p, y, sorted(tg)))
    for p, y, tg in pick(combos, 15):
        add("product_year", f"{alias_of(g, p)} 在 {y} 年发布了哪些漏洞？", p, "cve", tg, tg,
            constraints={"year": y}, max_hops=1)

    # 5) cwe_products：CWE 影响 2..10 个产品（2 跳）
    pool = []
    for w in cwes:
        prods = products_of_cwe(g, w)
        if 2 <= len(prods) <= 10:
            pool.append((w, sorted(prods)))
    for w, tg in pick(pool, 15):
        add("cwe_products", f"{w} 这类漏洞影响了哪些产品？", w, "product", tg, [alias_of(g, p) for p in tg], max_hops=2)

    # 6) vendor_kev_year：厂商 + 年份 + KEV，1..8 个（属于 10 道里的 5 个厂商）
    v_combos: list[tuple[str, str, list[str]]] = []
    vendor_names = ["apache", "redhat", "jenkins", "vmware", "eclipse"]
    for vn in vendor_names:
        vid = f"vendor:{vn}"
        if not g.has_node(vid):
            continue
        for y in ("2023", "2024"):
            tg = [c for c in cves_of_vendor(g, vid) if in_kev(g, c) and pub_year(g, c) == y]
            if 1 <= len(tg) <= 8:
                v_combos.append((vn, y, sorted(tg)))
    for vn, y, tg in pick(v_combos, 10):
        add("vendor_kev_year", f"{y} 年有哪些影响 {vn} 的、已列入 CISA KEV 的漏洞？", f"vendor:{vn}", "cve", tg, tg,
            constraints={"year": y, "in_kev": True}, max_hops=2, meta={"vendor": vn})

    # 7) product_cwe：产品漏洞的 CWE 类型 1..5 个（2 跳）
    pool = []
    for p in products:
        cs = cves_of(g, p)
        if not cs:
            continue
        ws = sorted({w for c in cs for w in cwes_of(g, c)})
        if 1 <= len(ws) <= 5:
            pool.append((p, ws))
    for p, tg in pick(pool, 16):
        add("product_cwe", f"{alias_of(g, p)} 的漏洞分别属于哪些 CWE 类型？", p, "cwe", tg, tg, max_hops=2)

    # ---------------- 不可答 15 题 ----------------
    # 8) 未知 CVE
    for i in range(1, 6):
        fake = f"CVE-2099-{9000 + i}"
        add("unanswerable_unknown_cve", f"{fake} 影响了哪些产品？", fake, "product", [], [], answerable=False)

    # 9) 产品在早年份没有漏洞（2021 年，数据集只有 2023–2024 年发布记录）
    corpus_products = [p for p in products if 1 <= len(cves_of(g, p)) <= 5 and any(pub_year(g, c) >= "2023" for c in cves_of(g, p))]
    for p in pick(corpus_products, 5):
        add("unanswerable_year", f"{alias_of(g, p)} 在 2021 年发布了哪些漏洞？", p, "cve", [], [],
            answerable=False, constraints={"year": "2021"})

    # 10) 未知产品 / 未知 CWE
    for i in range(1, 4):
        add("unanswerable_unknown_product", f"组件 FooBarServer{i} 有哪些已列入 CISA KEV 的漏洞？", f"FooBarServer{i}", "cve", [], [],
            answerable=False)
    for i in range(1, 3):
        add("unanswerable_unknown_cwe", f"CWE-999{i} 这类漏洞影响了哪些产品？", f"CWE-999{i}", "product", [], [],
            answerable=False)
    return items


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seed", type=int, default=2024)
    parser.add_argument("--out", default=str(OUT_PATH))
    args = parser.parse_args()

    g = GraphStore.load(KG_PATH)
    items = build_qa(g, seed=args.seed)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "version": "qa_v1",
        "seed": args.seed,
        "n_total": len(items),
        "n_answerable": sum(1 for x in items if x["answerable"]),
        "n_unanswerable": sum(1 for x in items if not x["answerable"]),
        "type_counts": dict(Counter(x["type"] for x in items)),
        "items": items,
    }
    out.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({k: payload[k] for k in ("version", "n_total", "n_answerable", "n_unanswerable", "type_counts")}, ensure_ascii=False, indent=2))
    print(f"written -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
