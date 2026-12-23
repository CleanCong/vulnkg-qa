import tempfile
import unittest
from pathlib import Path

from src.kg.schema import NODE_CVE, NODE_CWE, REL_AFFECTS, REL_HAS_CWE
from src.kg.store import GraphStore


class GraphStoreTest(unittest.TestCase):
    def _build(self) -> GraphStore:
        g = GraphStore()
        g.add_node("CVE-2021-44228", NODE_CVE, cvss=10.0, kev=True)
        g.add_node("CVE-2021-45046", NODE_CVE, cvss=9.0)
        g.add_node("CWE-502", NODE_CWE, name="Deserialization of Untrusted Data")
        g.add_node("apex:log4j", "CPE")
        g.add_edge("CVE-2021-44228", REL_HAS_CWE, "CWE-502")
        g.add_edge("CVE-2021-44228", REL_AFFECTS, "apex:log4j", version_range="[2.0-beta9,2.14.1]")
        g.add_edge("CVE-2021-45046", REL_HAS_CWE, "CWE-502")
        return g

    def test_basic_queries(self) -> None:
        g = self._build()
        self.assertEqual(g.num_nodes, 4)
        self.assertEqual(g.num_edges, 3)
        self.assertTrue(g.has_node("CWE-502"))
        self.assertEqual([t for t, _ in g.out_neighbors("CVE-2021-44228")], ["CWE-502", "apex:log4j"])
        self.assertEqual([t for t, _ in g.out_neighbors("CVE-2021-44228", REL_AFFECTS)], ["apex:log4j"])
        self.assertEqual(g.in_edges("CWE-502")[0].source, "CVE-2021-44228")
        self.assertEqual([s for s, _ in g.in_neighbors("CWE-502", REL_HAS_CWE)], ["CVE-2021-44228", "CVE-2021-45046"])

    def test_duplicate_edge_updates_not_duplicates(self) -> None:
        g = self._build()
        g.add_edge("CVE-2021-44228", REL_HAS_CWE, "CWE-502", source="NVD")
        self.assertEqual(g.num_edges, 3)
        self.assertEqual(g.out_edges("CVE-2021-44228", REL_HAS_CWE)[0].attrs["source"], "NVD")

    def test_missing_node_raises(self) -> None:
        g = self._build()
        with self.assertRaises(KeyError):
            g.add_edge("NOPE", REL_HAS_CWE, "CWE-502")

    def test_save_load_roundtrip_and_stats(self) -> None:
        g = self._build()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "kg.json"
            g.save(path)
            loaded = GraphStore.load(path)
        self.assertEqual(loaded.num_nodes, g.num_nodes)
        self.assertEqual(loaded.num_edges, g.num_edges)
        self.assertEqual(loaded.nodes["CVE-2021-44228"].attrs["cvss"], 10.0)
        stats = loaded.stats()
        self.assertEqual(stats["by_node_type"][NODE_CVE], 2)
        self.assertEqual(stats["by_relation"][REL_HAS_CWE], 2)


if __name__ == "__main__":
    unittest.main()
