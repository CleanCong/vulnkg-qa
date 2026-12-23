"""M1: 把 NVD 原始记录 + CISA KEV + CWE 目录构建为知识图谱。

输入:
  data/raw/nvd/*.json            由 scripts/download_nvd.py 拉取
  data/raw/support/kev.json      CISA KEV 目录
  data/raw/support/cwec_latest.xml.zip   MITRE CWE 目录
输出:
  data/processed/kg.json         GraphStore 可加载的 {nodes, edges}
  data/processed/kg_stats.json   节点/关系统计与构建摘要
"""

from __future__ import annotations

import glob
import json
import re
import sys
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from src.kg.schema import (  # noqa: E402
    NODE_CVE,
    NODE_CWE,
    NODE_KEV,
    NODE_PRODUCT,
    NODE_VENDOR,
    REL_AFFECTS,
    REL_CWE_CHILD_OF,
    REL_HAS_CWE,
    REL_IN_KEV,
    REL_PART_OF,
)
from src.kg.store import GraphStore  # noqa: E402

RAW_NVD = ROOT / "data" / "raw" / "nvd"
SUPPORT = ROOT / "data" / "raw" / "support"
PROCESSED = ROOT / "data" / "processed"
KEV_NODE_ID = "KEV:cisa"
CWE_RE = re.compile(r"CWE-(\d+)")
DESC_MAX = 600


# --------------------------------------------------------------------------- UTL
def _strip_ns(tag: str) -> str:
    return tag.split("}", 1)[-1]


def _local_children(elem: ET.Element, name: str) -> list[ET.Element]:
    return [c for c in elem if _strip_ns(c.tag) == name]


def _local_text(elem: ET.Element, name: str) -> str:
    for c in elem:
        if _strip_ns(c.tag) == name:
            return (c.text or "").strip()
    return ""


# --------------------------------------------------------------------------- CWE
def load_cwe_catalog(zip_path: Path) -> dict[str, dict[str, Any]]:
    """解析 CWE XML，返回 id -> {name, abstraction, desc, parent}。"""
    with zipfile.ZipFile(zip_path) as z:
        xml_name = next(n for n in z.namelist() if n.endswith(".xml"))
        root = ET.fromstring(z.read(xml_name))

    catalog: dict[str, dict[str, Any]] = {}
    weaknesses_el = next(c for c in root if _strip_ns(c.tag) == "Weaknesses")
    for w in weaknesses_el:
        if _strip_ns(w.tag) != "Weakness":
            continue
        cid = f"CWE-{w.attrib['ID']}"
        name = w.attrib.get("Name", "")
        abstraction = w.attrib.get("Abstraction", "")
        desc = _local_text(w, "Description")[:300]

        # 父节点：优先 Research Concepts(1000) 视图下的 ChildOf，退而求其次取任一 ChildOf
        parent = ""
        fallback = ""
        rels_el = next((c for c in w if _strip_ns(c.tag) == "Related_Weaknesses"), None)
        if rels_el is not None:
            for r in rels_el:
                if _strip_ns(r.tag) != "Related_Weakness":
                    continue
                if r.attrib.get("Nature") != "ChildOf":
                    continue
                pid = f"CWE-{r.attrib.get('CWE_ID')}"
                fallback = fallback or pid
                if r.attrib.get("View_ID") == "1000" and not parent:
                    parent = pid
        catalog[cid] = {
            "name": name,
            "abstraction": abstraction,
            "desc": desc,
            "parent": parent or fallback,
        }
    return catalog


# --------------------------------------------------------------------------- KEV
def load_kev(path: Path) -> tuple[dict[str, dict[str, Any]], str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    items: dict[str, dict[str, Any]] = {}
    for v in data.get("vulnerabilities", []):
        cve_id = v.get("cveID", "").upper()
        if not cve_id:
            continue
        items[cve_id] = {
            "date_added": v.get("dateAdded", ""),
            "due_date": v.get("dueDate", ""),
            "ransomware": v.get("knownRansomwareCampaignUse", "Unknown"),
            "required_action": (v.get("requiredAction") or "")[:160],
            "vendor": v.get("vendorProject", ""),
            "product": v.get("product", ""),
            "name": v.get("vulnerabilityName", ""),
        }
    return items, data.get("catalogVersion", "")


# --------------------------------------------------------------------------- CVE
def _unescape_cpe_component(text: str) -> str:
    """CPE 组件中的转义（如 \\/、\\+）还原为普通字符，避免产生怪异的节点 ID。"""
    return (
        text.replace("\\/", "/")
        .replace("\\+", "+")
        .replace("\\(", "(")
        .replace("\\)", ")")
        .replace("\\\\", "\\")
        .rstrip("\\")
    )


def parse_cpe(criteria: str) -> tuple[str, str, str, str]:
    """解析 cpe:2.3:part:vendor:product:version:... -> (vendor, product, version, update)。"""
    parts = criteria.split(":")
    if len(parts) < 6:
        return "", "", "", ""
    vendor = _unescape_cpe_component(parts[3].lower())
    product = _unescape_cpe_component(parts[4].lower())
    version = parts[5]
    update = parts[6] if len(parts) > 6 else ""
    return vendor, product, version, update


def extract_cvss(cve: dict[str, Any]) -> tuple[float | None, str, str]:
    """返回 (base_score, severity, vector)；优先 CVSS v3.1 Primary，其次 v3.1/v3.0/v2。"""
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        primary = [e for e in entries if e.get("type") == "Primary"] or entries
        cvss = primary[0].get("cvssData", {})
        return (
            cvss.get("baseScore"),
            cvss.get("baseSeverity", ""),
            cvss.get("vectorString", ""),
        )
    return None, "", ""


def extract_cwes(cve: dict[str, Any]) -> list[str]:
    ids: list[str] = []
    for w in cve.get("weaknesses", []) or []:
        for d in w.get("description", []) or []:
            m = CWE_RE.search(d.get("value", ""))
            if m:
                cid = f"CWE-{m.group(1)}"
                if cid not in ids:
                    ids.append(cid)
    return ids


def fmt_range(match: dict[str, Any]) -> str:
    """把 cpeMatch 的版本约束格式化为紧凑字符串。"""
    start_inc = match.get("versionStartIncluding")
    start_exc = match.get("versionStartExcluding")
    end_inc = match.get("versionEndIncluding")
    end_exc = match.get("versionEndExcluding")
    parts: list[str] = []
    if start_inc:
        parts.append(f">={start_inc}")
    if start_exc:
        parts.append(f">{start_exc}")
    if end_inc:
        parts.append(f"<={end_inc}")
    if end_exc:
        parts.append(f"<{end_exc}")
    if not parts:
        version = match.get("criteria", "").split(":")[5] if match.get("criteria") else ""
        if version and version not in ("*", "-"):
            parts.append(f"={version}")
    return ",".join(parts)


def collect_products(cve: dict[str, Any]) -> dict[str, dict[str, str]]:
    """返回 product_id -> {'vendor','product','ranges'}（ranges 逗号/分号拼接）。"""
    result: dict[str, dict[str, Any]] = {}
    for config in cve.get("configurations", []) or []:
        for node in config.get("nodes", []) or []:
            for m in node.get("cpeMatch", []) or []:
                if not m.get("vulnerable"):
                    continue
                vendor, product, _, _ = parse_cpe(m.get("criteria", ""))
                if not vendor or not product or "*" in (vendor, product):
                    continue
                pid = f"product:{vendor}:{product}"
                item = result.setdefault(pid, {"vendor": vendor, "product": product, "ranges": []})
                rng = fmt_range(m)
                if rng and rng not in item["ranges"]:
                    item["ranges"].append(rng)
    return result


def collect_aliases(cve: dict[str, Any]) -> dict[str, list[str]]:
    """从 affected（CNA 提供的 vendor/product 名）补充产品别名。"""
    aliases: dict[str, list[str]] = {}
    for aff in cve.get("affected", []) or []:
        for item in aff.get("affectedData", []) or []:
            vendor = (item.get("vendor") or "").strip()
            product = (item.get("product") or "").strip()
            if not vendor or not product:
                continue
            v_low, p_low = vendor.lower(), product.lower()
            # CPE 里的 vendor/product 常是连写小写
            candidates = [
                f"product:{v_low}:{p_low}",
                f"product:{v_low}:{p_low.replace(' ', '')}",
                f"product:{v_low}:{p_low.replace(' ', '_')}",
                f"product:{v_low.replace(' ', '')}:{p_low.replace(' ', '')}",
                f"product:{v_low.replace(' ', '_')}:{p_low.replace(' ', '_')}",
            ]
            for pid in candidates:
                aliases.setdefault(pid, [])
                names = [product, f"{vendor} {product}"]
                for n in names:
                    if n not in aliases[pid]:
                        aliases[pid].append(n)
    return aliases


# --------------------------------------------------------------------------- MAIN
def build(raw_nvd_dir: Path = RAW_NVD, support_dir: Path = SUPPORT) -> tuple[GraphStore, dict[str, Any]]:
    if not raw_nvd_dir.exists():
        raise FileNotFoundError(f"缺少 NVD 原始目录: {raw_nvd_dir}")
    files = sorted(glob.glob(str(raw_nvd_dir / "*.json")))
    if not files:
        raise FileNotFoundError(f"{raw_nvd_dir} 下没有 JSON，请先运行 scripts/download_nvd.py")

    cwes = load_cwe_catalog(support_dir / "cwec_latest.xml.zip")
    kev, kev_catalog = load_kev(support_dir / "kev.json")

    g = GraphStore()
    seen_cves: set[str] = set()
    cwe_counter: Counter[str] = Counter()
    vendor_counter: Counter[str] = Counter()
    source_counts: Counter[str] = Counter()
    product_aliases: dict[str, set[str]] = {}
    cve_without_cwe = 0
    cve_without_cpe = 0
    duplicate_records = 0
    windows_loaded = 0

    for path in files:
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        windows_loaded += 1
        source_counts[Path(path).name] = payload.get("totalResults", 0)
        for wrapper in payload.get("vulnerabilities", []):
            cve = wrapper.get("cve", wrapper)
            cve_id = (cve.get("id") or "").upper()
            if not cve_id:
                continue
            if cve_id in seen_cves:
                duplicate_records += 1
                continue
            seen_cves.add(cve_id)

            published = (cve.get("published") or "")[:10]
            score, severity, vector = extract_cvss(cve)
            desc_en = next(
                (d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"),
                "",
            )
            cwe_ids = extract_cwes(cve)
            products = collect_products(cve)

            kev_info = kev.get(cve_id)
            g.add_node(
                cve_id,
                NODE_CVE,
                published=published,
                cvss=score,
                severity=severity,
                cvss_vector=vector,
                in_kev=bool(kev_info),
                desc=desc_en[:DESC_MAX],
            )

            if not cwe_ids:
                cve_without_cwe += 1
            for cid in cwe_ids:
                info = cwes.get(cid, {"name": "", "abstraction": "", "desc": "", "parent": ""})
                if not g.has_node(cid):
                    g.add_node(
                        cid,
                        NODE_CWE,
                        name=info.get("name", ""),
                        abstraction=info.get("abstraction", ""),
                        desc=info.get("desc", ""),
                    )
                g.add_edge(cve_id, REL_HAS_CWE, cid)
                cwe_counter[cid] += 1

            if not products:
                cve_without_cpe += 1
            for pid, info in products.items():
                if not g.has_node(pid):
                    g.add_node(
                        pid,
                        NODE_PRODUCT,
                        vendor=info["vendor"],
                        product=info["product"],
                    )
                vid = f"vendor:{info['vendor']}"
                if not g.has_node(vid):
                    g.add_node(vid, NODE_VENDOR, name=info["vendor"])
                    vendor_counter[info["vendor"]] = 0
                if not g.out_edges(pid, REL_PART_OF):
                    g.add_edge(pid, REL_PART_OF, vid)
                vendor_counter[info["vendor"]] += 1
                g.add_edge(cve_id, REL_AFFECTS, pid, ranges="; ".join(info["ranges"]))

            if kev_info:
                if not g.has_node(KEV_NODE_ID):
                    g.add_node(
                        KEV_NODE_ID,
                        NODE_KEV,
                        name="CISA Known Exploited Vulnerabilities",
                        catalog_version=kev_catalog,
                    )
                g.add_edge(
                    cve_id,
                    REL_IN_KEV,
                    KEV_NODE_ID,
                    date_added=kev_info["date_added"],
                    due_date=kev_info["due_date"],
                    ransomware=kev_info["ransomware"],
                )

            for pid, names in collect_aliases(cve).items():
                product_aliases.setdefault(pid, set()).update(names)

    # 补全 CWE 祖先链，并连上 CHILD_OF 边
    referenced = [nid for nid, n in g.nodes.items() if n.type == NODE_CWE]
    to_visit = list(referenced)
    visited: set[str] = set()
    while to_visit:
        cid = to_visit.pop()
        if cid in visited:
            continue
        visited.add(cid)
        info = cwes.get(cid)
        if not info:
            continue
        parent = info.get("parent") or ""
        if not parent:
            continue
        if not g.has_node(parent):
            pinfo = cwes.get(parent, {"name": "", "abstraction": "", "desc": ""})
            g.add_node(
                parent,
                NODE_CWE,
                name=pinfo.get("name", ""),
                abstraction=pinfo.get("abstraction", ""),
                desc=pinfo.get("desc", ""),
            )
        g.add_edge(cid, REL_CWE_CHILD_OF, parent)
        if parent not in visited:
            to_visit.append(parent)

    # 产品别名补充到 PRODUCT 节点 attrs
    for pid, names in product_aliases.items():
        if g.has_node(pid):
            g.nodes[pid].attrs["aliases"] = sorted(names)[:6]

    # 统计
    cve_nodes = [n for n in g.nodes.values() if n.type == NODE_CVE]
    in_kev_count = sum(1 for n in cve_nodes if n.attrs.get("in_kev"))
    sev_counter = Counter(n.attrs.get("severity", "UNKNOWN") or "UNKNOWN" for n in cve_nodes)
    top_products = Counter()
    for n in cve_nodes:
        for t, _ in g.out_neighbors(n.id, REL_AFFECTS):
            top_products[t] += 1
    top_cwes = Counter()
    for n in cve_nodes:
        for t, _ in g.out_neighbors(n.id, REL_HAS_CWE):
            top_cwes[t] += 1

    stats = {
        "raw_files": windows_loaded,
        "raw_total_results": sum(source_counts.values()),
        "unique_cves": len(cve_nodes),
        "duplicate_cve_records_skipped": duplicate_records,
        "cve_without_cwe": cve_without_cwe,
        "cve_without_cpe": cve_without_cpe,
        "in_kev": in_kev_count,
        "kev_catalog_version": kev_catalog,
        "kev_catalog_total": len(kev),
        "severity": dict(sev_counter),
        "graph": g.stats(),
        "top_products": top_products.most_common(15),
        "top_cwes": top_cwes.most_common(15),
        "vendor_coverage": dict(vendor_counter),
    }
    return g, stats


def main() -> int:
    g, stats = build()
    PROCESSED.mkdir(parents=True, exist_ok=True)
    g.save(PROCESSED / "kg.json")
    (PROCESSED / "kg_stats.json").write_text(
        json.dumps(stats, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    print(json.dumps(stats, ensure_ascii=False, indent=2))
    print(f"\nkg.json: {(PROCESSED / 'kg.json').stat().st_size / 1024 / 1024:.2f} MB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
