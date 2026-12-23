"""建图脚本（scripts/build_kg.py）的离线单测：用合成的小样本验证解析与构图。"""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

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

# 直接按文件路径加载 scripts/build_kg.py（scripts 不是包）
_spec = importlib.util.spec_from_file_location("build_kg", ROOT / "scripts" / "build_kg.py")
build_kg = importlib.util.module_from_spec(_spec)
assert _spec and _spec.loader
_spec.loader.exec_module(build_kg)


CWE_XML = """<?xml version="1.0" encoding="UTF-8"?>
<Weakness_Catalog Name="CWE" Version="5.1" xmlns="http://cwe.mitre.org/cwe-8">
  <Weaknesses>
    <Weakness ID="20" Name="Improper Input Validation" Abstraction="Class">
      <Description>desc 20</Description>
    </Weakness>
    <Weakness ID="502" Name="Deserialization of Untrusted Data" Abstraction="Base">
      <Description>desc 502</Description>
      <Related_Weaknesses>
        <Related_Weakness Nature="ChildOf" CWE_ID="20" View_ID="1000" Ordinal="Primary"/>
      </Related_Weaknesses>
    </Weakness>
    <Weakness ID="94" Name="Code Injection" Abstraction="Base">
      <Description>desc 94</Description>
      <Related_Weaknesses>
        <Related_Weakness Nature="ChildOf" CWE_ID="74" View_ID="1000"/>
        <Related_Weakness Nature="ChildOf" CWE_ID="20" View_ID="1003"/>
      </Related_Weaknesses>
    </Weakness>
    <Weakness ID="74" Name="Improper Neutralization" Abstraction="Class">
      <Description>desc 74</Description>
    </Weakness>
  </Weaknesses>
</Weakness_Catalog>
"""

NVD_DOC = {
    "totalResults": 2,
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2024-0001",
                "published": "2024-03-01T10:00:00.000",
                "lastModified": "2024-03-02T10:00:00.000",
                "descriptions": [
                    {"lang": "es", "value": "es"},
                    {"lang": "en", "value": "Apache Tomcat RCE via deserialization."},
                ],
                "weaknesses": [
                    {"source": "nvd@nist.gov", "type": "Primary", "description": [{"lang": "en", "value": "CWE-502"}]},
                    {"source": "nvd@nist.gov", "type": "Secondary", "description": [{"lang": "en", "value": "NVD-CWE-Other"}]},
                ],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "source": "nvd@nist.gov",
                            "type": "Primary",
                            "cvssData": {
                                "baseScore": 9.8,
                                "baseSeverity": "CRITICAL",
                                "vectorString": "CVSS:3.1/AV:N",
                            },
                        }
                    ]
                },
                "configurations": [
                    {
                        "nodes": [
                            {
                                "operator": "OR",
                                "cpeMatch": [
                                    {
                                        "vulnerable": True,
                                        "criteria": "cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*",
                                        "versionStartIncluding": "9.0.40",
                                        "versionEndExcluding": "9.0.69",
                                    },
                                    {"vulnerable": False, "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"},
                                ],
                            }
                        ]
                    }
                ],
                "affected": [
                    {
                        "source": "security@apache.org",
                        "affectedData": [{"vendor": "Apache", "product": "Tomcat"}],
                    }
                ],
            }
        },
        {
            "cve": {
                "id": "CVE-2024-0002",
                "published": "2024-05-01T10:00:00.000",
                "descriptions": [{"lang": "en", "value": "Apache Struts code injection."}],
                "weaknesses": [
                    {"source": "nvd@nist.gov", "description": [{"lang": "en", "value": "CWE-94"}]},
                ],
                "metrics": {},
                "configurations": [],
            }
        },
    ],
}

KEV_DOC = {
    "catalogVersion": "test-1",
    "vulnerabilities": [
        {
            "cveID": "CVE-2024-0001",
            "vendorProject": "Apache",
            "product": "Tomcat",
            "vulnerabilityName": "Apache Tomcat RCE",
            "dateAdded": "2024-03-05",
            "dueDate": "2024-03-26",
            "requiredAction": "Apply updates.",
            "knownRansomwareCampaignUse": "Known",
        }
    ],
}


class BuildKGTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        cls.raw_nvd = base / "nvd"
        cls.raw_nvd.mkdir()
        (cls.raw_nvd / "apache_2024.json").write_text(json.dumps(NVD_DOC), encoding="utf-8")
        support = base / "support"
        support.mkdir()
        with zipfile.ZipFile(support / "cwec_latest.xml.zip", "w") as z:
            z.writestr("cwec_v5.1.xml", CWE_XML)
        (support / "kev.json").write_text(json.dumps(KEV_DOC), encoding="utf-8")
        cls.g, cls.stats = build_kg.build(raw_nvd_dir=cls.raw_nvd, support_dir=support)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmp.cleanup()

    def test_cve_node_attrs(self) -> None:
        n = self.g.nodes["CVE-2024-0001"]
        self.assertEqual(n.type, NODE_CVE)
        self.assertEqual(n.attrs["published"], "2024-03-01")
        self.assertEqual(n.attrs["cvss"], 9.8)
        self.assertEqual(n.attrs["severity"], "CRITICAL")
        self.assertTrue(n.attrs["in_kev"])
        self.assertIn("deserialization", n.attrs["desc"])
        self.assertFalse(self.g.nodes["CVE-2024-0002"].attrs["in_kev"])

    def test_cwe_extraction_and_hierarchy(self) -> None:
        t = [t for t, _ in self.g.out_neighbors("CVE-2024-0001", REL_HAS_CWE)]
        self.assertEqual(t, ["CWE-502"])
        # 多视图 ChildOf 优先取 1000 视图：CWE-94 -> CWE-74
        self.assertEqual([t for t, _ in self.g.out_neighbors("CWE-94", REL_CWE_CHILD_OF)], ["CWE-74"])
        # 祖先链补齐：CWE-502 -> CWE-20
        self.assertEqual([t for t, _ in self.g.out_neighbors("CWE-502", REL_CWE_CHILD_OF)], ["CWE-20"])
        self.assertEqual(self.g.nodes["CWE-502"].type, NODE_CWE)
        self.assertEqual(self.g.nodes["CWE-502"].attrs["name"], "Deserialization of Untrusted Data")
        self.assertEqual(self.g.nodes["CWE-74"].attrs["abstraction"], "Class")

    def test_affects_only_vulnerable_cpes(self) -> None:
        targets = self.g.out_neighbors("CVE-2024-0001", REL_AFFECTS)
        self.assertEqual([t for t, _ in targets], ["product:apache:tomcat"])
        edge = targets[0][1]
        self.assertEqual(edge.attrs["ranges"], ">=9.0.40,<9.0.69")
        prod = self.g.nodes["product:apache:tomcat"]
        self.assertEqual(prod.type, NODE_PRODUCT)
        self.assertEqual(prod.attrs["vendor"], "apache")
        self.assertIn("Tomcat", prod.attrs["aliases"])

    def test_part_of_vendor(self) -> None:
        targets = self.g.out_neighbors("product:apache:tomcat", REL_PART_OF)
        self.assertEqual([t for t, _ in targets], ["vendor:apache"])
        self.assertEqual(self.g.nodes["vendor:apache"].type, NODE_VENDOR)

    def test_kev_edge(self) -> None:
        targets = self.g.out_neighbors("CVE-2024-0001", REL_IN_KEV)
        self.assertEqual([t for t, _ in targets], ["KEV:cisa"])
        self.assertEqual(targets[0][1].attrs["date_added"], "2024-03-05")
        self.assertEqual(targets[0][1].attrs["ransomware"], "Known")
        self.assertEqual(self.g.nodes["KEV:cisa"].type, NODE_KEV)

    def test_stats(self) -> None:
        self.assertEqual(self.stats["unique_cves"], 2)
        self.assertEqual(self.stats["in_kev"], 1)
        self.assertEqual(self.stats["cve_without_cpe"], 1)
        self.assertEqual(self.stats["severity"]["CRITICAL"], 1)
        self.assertEqual(self.stats["kev_catalog_version"], "test-1")

    def test_parse_cpe_unescapes(self) -> None:
        vendor, product, version, _ = build_kg.parse_cpe(
            "cpe:2.3:a:apache:nifi_minifi_c\\+\\+:1.0:*:*:*:*:*:*:*"
        )
        self.assertEqual((vendor, product, version), ("apache", "nifi_minifi_c++", "1.0"))
        self.assertEqual(build_kg.parse_cpe("bad-cpe")[0], "")

    def test_roundtrip_save_load(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "kg.json"
            self.g.save(path)
            g2 = build_kg.GraphStore.load(path)
            self.assertEqual(g2.num_nodes, self.g.num_nodes)
            self.assertEqual(g2.num_edges, self.g.num_edges)


if __name__ == "__main__":
    unittest.main()
