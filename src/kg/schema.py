"""漏洞知识图谱的节点/关系类型约定（M1 建图时使用）。"""

from __future__ import annotations

NODE_CVE = "CVE"
NODE_CWE = "CWE"
NODE_CPE = "CPE"
NODE_VENDOR = "VENDOR"
NODE_PRODUCT = "PRODUCT"
NODE_REFERENCE = "REFERENCE"
NODE_KEV = "KEV"  # CISA KEV 目录（单节点，CVE 经 IN_KEV 指向它）

NODE_TYPES = frozenset(
    {NODE_CVE, NODE_CWE, NODE_CPE, NODE_VENDOR, NODE_PRODUCT, NODE_REFERENCE, NODE_KEV}
)

REL_HAS_CWE = "HAS_CWE"          # CVE -> CWE
REL_AFFECTS = "AFFECTS"          # CVE -> PRODUCT（边上携带受影响版本区间）
REL_CWE_CHILD_OF = "CHILD_OF"    # CWE -> CWE（层级）
REL_IN_KEV = "IN_KEV"            # CVE -> KEV（真值节点）
REL_REFERS_TO = "REFERS_TO"      # CVE -> REFERENCE
REL_RELATED = "RELATED"          # CVE -> CVE（同 CWE / 同产品下的关联，M1 派生，默认不启用）
REL_PART_OF = "PART_OF"          # PRODUCT -> VENDOR

RELATION_TYPES = frozenset(
    {
        REL_HAS_CWE,
        REL_AFFECTS,
        REL_CWE_CHILD_OF,
        REL_IN_KEV,
        REL_REFERS_TO,
        REL_RELATED,
        REL_PART_OF,
    }
)
