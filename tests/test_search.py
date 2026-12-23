import unittest

from src.kg.store import GraphStore
from src.search import AStarSearch, BFSSearch


class BFSSearchTest(unittest.TestCase):
    def _line_graph(self) -> GraphStore:
        g = GraphStore()
        for n in ("A", "B", "C", "D"):
            g.add_node(n)
        g.add_edge("A", "R", "B")
        g.add_edge("B", "R", "C")
        g.add_edge("C", "R", "D")
        return g

    def test_finds_shortest_path(self) -> None:
        g = self._line_graph()
        res = BFSSearch().search(g, "A", {"D"}, max_hops=3)
        self.assertTrue(res.found)
        self.assertEqual(res.paths[0].nodes, ["A", "B", "C", "D"])
        self.assertEqual(res.paths[0].hops, 3)
        self.assertGreater(res.expanded, 0)
        self.assertGreaterEqual(res.elapsed_ms, 0.0)

    def test_respects_max_hops(self) -> None:
        g = self._line_graph()
        res = BFSSearch().search(g, "A", {"D"}, max_hops=2)
        self.assertFalse(res.found)

    def test_source_equals_target_and_missing(self) -> None:
        g = self._line_graph()
        res = BFSSearch().search(g, "A", {"A"})
        self.assertEqual(res.paths[0].nodes, ["A"])
        self.assertEqual(res.expanded, 0)
        self.assertFalse(BFSSearch().search(g, "ZZZ", {"A"}).found)

    def test_stub_not_implemented(self) -> None:
        with self.assertRaises(NotImplementedError):
            AStarSearch().search(self._line_graph(), "A", {"D"})


if __name__ == "__main__":
    unittest.main()
