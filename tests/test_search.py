import unittest

from src.kg.schema import (
    NODE_CVE,
    NODE_CWE,
    NODE_PRODUCT,
    NODE_VENDOR,
    REL_AFFECTS,
    REL_HAS_CWE,
    REL_PART_OF,
)
from src.kg.store import GraphStore
from src.search import (
    AStarGASearch,
    AStarSearch,
    BFSSearch,
    DFSSearch,
    GeneticSearch,
    MCTSSearch,
    QueryContext,
    SemanticHeuristic,
    ZeroHeuristic,
    as_context,
)
from src.search.heuristics import tokenize, tokenize_zh


def line_graph() -> GraphStore:
    g = GraphStore()
    for n in ("A", "B", "C", "D"):
        g.add_node(n)
    g.add_edge("A", "R", "B")
    g.add_edge("B", "R", "C")
    g.add_edge("C", "R", "D")
    return g


def guided_graph() -> GraphStore:
    """S 有 10 个干扰分支 + 1 条正确路径 S -> X -> T。干扰分支节点类型为 PRODUCT，正确路径为 CWE。"""
    g = GraphStore()
    g.add_node("S", NODE_CVE, desc="some vulnerability")
    g.add_node("X", NODE_CWE, name="Improper Input Validation")
    g.add_node("T", NODE_CWE, name="Code Injection")
    # 先加干扰边，使 BFS 先展开所有干扰分支（公平体现启发式的剪枝作用）
    for i in range(10):
        d = f"product:acme:d{i}"
        g.add_node(d, NODE_PRODUCT, vendor="acme", product=f"d{i}")
        g.add_edge("S", REL_AFFECTS, d)
        # 每个干扰分支再挂一个末端节点，制造更多可扩展节点
        leaf = f"vendor:acme{i}"
        g.add_node(leaf, NODE_VENDOR, name=f"acme{i}")
        g.add_edge(d, REL_PART_OF, leaf)
    g.add_edge("S", REL_HAS_CWE, "X")
    g.add_edge("X", REL_HAS_CWE, "T")
    return g


class BFSTest(unittest.TestCase):
    def test_finds_shortest_path(self) -> None:
        g = line_graph()
        res = BFSSearch().search(g, "A", {"D"}, max_hops=3)
        self.assertTrue(res.found)
        self.assertEqual(res.paths[0].nodes, ["A", "B", "C", "D"])
        self.assertEqual(res.paths[0].hops, 3)
        self.assertEqual(res.paths[0].directions, ["fwd", "fwd", "fwd"])
        self.assertGreater(res.expanded, 0)
        self.assertGreaterEqual(res.elapsed_ms, 0.0)

    def test_respects_max_hops(self) -> None:
        g = line_graph()
        self.assertFalse(BFSSearch().search(g, "A", {"D"}, max_hops=2).found)

    def test_source_equals_target_and_missing(self) -> None:
        g = line_graph()
        res = BFSSearch().search(g, "A", {"A"})
        self.assertEqual(res.paths[0].nodes, ["A"])
        self.assertEqual(res.expanded, 0)
        self.assertFalse(BFSSearch().search(g, "ZZZ", {"A"}).found)

    def test_reverse_traversal(self) -> None:
        g = GraphStore()
        g.add_node("CVE-1", NODE_CVE)
        g.add_node("product:apache:tomcat", NODE_PRODUCT, vendor="apache", product="tomcat")
        g.add_edge("CVE-1", REL_AFFECTS, "product:apache:tomcat")
        res = BFSSearch().search(g, "product:apache:tomcat", {"CVE-1"}, max_hops=1)
        self.assertTrue(res.found)
        self.assertEqual(res.paths[0].relations, [REL_AFFECTS])
        self.assertEqual(res.paths[0].directions, ["rev"])
        # 只允许正向时反向不可达
        res_fwd = BFSSearch().search(g, "product:apache:tomcat", {"CVE-1"}, max_hops=1, direction="fwd")
        self.assertFalse(res_fwd.found)


class DFSTest(unittest.TestCase):
    def test_finds_path_and_respects_hops(self) -> None:
        g = line_graph()
        res = DFSSearch().search(g, "A", {"D"}, max_hops=3)
        self.assertTrue(res.found)
        self.assertEqual(res.paths[0].nodes, ["A", "B", "C", "D"])
        self.assertFalse(DFSSearch().search(g, "A", {"D"}, max_hops=2).found)

    def test_avoids_cycles(self) -> None:
        g = GraphStore()
        for n in ("A", "B", "C"):
            g.add_node(n)
        g.add_edge("A", "R", "B")
        g.add_edge("B", "R", "A")  # 回环
        g.add_edge("B", "R", "C")
        res = DFSSearch().search(g, "A", {"C"}, max_hops=5)
        self.assertTrue(res.found)
        self.assertEqual(res.paths[0].nodes, ["A", "B", "C"])

    def test_missing_source(self) -> None:
        self.assertFalse(DFSSearch().search(line_graph(), "nope", {"D"}).found)


class HeuristicTest(unittest.TestCase):
    def _kg(self) -> GraphStore:
        g = GraphStore()
        g.add_node("CVE-2024-0001", NODE_CVE, desc="Apache Tomcat remote code execution via deserialization")
        g.add_node("CVE-2024-0002", NODE_CVE, desc="Cross-site scripting in admin console of some web app")
        g.add_node("CWE-502", NODE_CWE, name="Deserialization of Untrusted Data", desc="deserialization")
        g.add_node("CWE-79", NODE_CWE, name="Cross-site Scripting", desc="xss web page")
        g.add_node("product:apache:tomcat", NODE_PRODUCT, vendor="apache", product="tomcat", aliases=["Tomcat"])
        g.add_edge("CVE-2024-0001", REL_HAS_CWE, "CWE-502")
        g.add_edge("CVE-2024-0002", REL_HAS_CWE, "CWE-79")
        g.add_edge("CVE-2024-0001", REL_AFFECTS, "product:apache:tomcat")
        return g

    def test_zero_heuristic(self) -> None:
        g = self._kg()
        zero = ZeroHeuristic()
        self.assertEqual(zero.score(g, "CVE-2024-0001", QueryContext()), 0.0)
        self.assertEqual(zero.edge_score(g, g.out_edges("CVE-2024-0001")[0], QueryContext()), 0.5)

    def test_semantic_ranks_relevant_node_higher(self) -> None:
        g = self._kg()
        h = SemanticHeuristic()
        ctx = QueryContext(text="Tomcat 的反序列化远程代码执行漏洞", target_type=NODE_CVE)
        s1 = h.score(g, "CVE-2024-0001", ctx)
        s2 = h.score(g, "CVE-2024-0002", ctx)
        self.assertGreater(s1, s2)
        ctx2 = QueryContext(text="跨站脚本", target_type=NODE_CWE)
        self.assertGreater(h.score(g, "CWE-79", ctx2), h.score(g, "CWE-502", ctx2))

    def test_type_prior_and_entity_match(self) -> None:
        g = self._kg()
        h = SemanticHeuristic()
        ctx = QueryContext(text="CWE-502", target_type=NODE_CWE)
        s_cwe = h.score(g, "CWE-502", ctx)
        s_cve = h.score(g, "CVE-2024-0001", ctx)
        self.assertGreater(s_cwe, s_cve)
        self.assertEqual(h.score(g, "CWE-502", ctx), s_cwe)  # 缓存一致

    def test_edge_score_prefers_target_type(self) -> None:
        g = self._kg()
        h = SemanticHeuristic()
        ctx = QueryContext(text="", target_type=NODE_PRODUCT)
        e_affects = g.out_edges("CVE-2024-0001", REL_AFFECTS)[0]
        e_cwe = g.out_edges("CVE-2024-0001", REL_HAS_CWE)[0]
        self.assertGreater(h.edge_score(g, e_affects, ctx), h.edge_score(g, e_cwe, ctx))

    def test_tokenization_and_context_coercion(self) -> None:
        toks = tokenize("Remote code execution via deserialization of untrusted data")
        self.assertIn("remote", toks)
        self.assertNotIn("of", toks)
        self.assertIn("反序列化", "".join(tokenize_zh("哪些反序列化漏洞")))
        self.assertEqual(as_context(None).text, "")
        self.assertEqual(as_context({"text": "abc", "target_type": "CVE", "unknown": 1}).target_type, "CVE")


class AStarTest(unittest.TestCase):
    def test_weight_zero_finds_path(self) -> None:
        g = line_graph()
        res = AStarSearch(heuristic=None, weight=0.0).search(g, "A", {"D"}, max_hops=3)
        self.assertTrue(res.found)
        self.assertEqual(res.paths[0].nodes, ["A", "B", "C", "D"])

    def test_heuristic_reduces_expansions(self) -> None:
        g = guided_graph()
        ctx = QueryContext(text="", target_type=NODE_CWE)
        h = SemanticHeuristic()
        astar = AStarSearch(heuristic=h, weight=2.0).search(
            g, "S", {"T"}, max_hops=2, max_expansions=200, max_paths=1, context=ctx
        )
        bfs = BFSSearch().search(g, "S", {"T"}, max_hops=2, max_expansions=200, max_paths=1, context=ctx)
        self.assertTrue(astar.found)
        self.assertTrue(bfs.found)
        self.assertEqual(astar.paths[0].nodes, ["S", "X", "T"])
        self.assertLess(astar.expanded, bfs.expanded)

    def test_no_path_returns_empty(self) -> None:
        g = guided_graph()
        res = AStarSearch(heuristic=SemanticHeuristic()).search(g, "S", {"T"}, max_hops=1)
        self.assertFalse(res.found)

    def test_missing_source(self) -> None:
        self.assertFalse(AStarSearch().search(guided_graph(), "ZZZ", {"T"}).found)


class MCTSTest(unittest.TestCase):
    def test_finds_line_path(self) -> None:
        g = line_graph()
        res = MCTSSearch(simulations=200, seed=0).search(g, "A", {"D"}, max_hops=3, max_expansions=500)
        self.assertTrue(res.found)
        self.assertEqual(res.paths[0].nodes, ["A", "B", "C", "D"])
        self.assertGreater(res.expanded, 0)

    def test_guided_by_type_heuristic(self) -> None:
        g = guided_graph()
        ctx = QueryContext(text="", target_type=NODE_CWE)
        res = MCTSSearch(simulations=150, heuristic=SemanticHeuristic(), seed=1).search(
            g, "S", {"T"}, max_hops=2, max_expansions=500, context=ctx
        )
        self.assertTrue(res.found)
        self.assertEqual(res.paths[0].nodes, ["S", "X", "T"])

    def test_finds_one_hop_target(self) -> None:
        g = guided_graph()
        res = MCTSSearch(simulations=30, heuristic=SemanticHeuristic(), seed=0).search(
            g, "S", {"product:acme:d3"}, max_hops=1, max_expansions=100
        )
        self.assertTrue(res.found)
        self.assertEqual(res.paths[0].nodes, ["S", "product:acme:d3"])

    def test_deterministic(self) -> None:
        g = guided_graph()
        ctx = QueryContext(text="", target_type=NODE_CWE)
        a = MCTSSearch(simulations=60, heuristic=SemanticHeuristic(), seed=7).search(
            g, "S", {"T"}, max_hops=2, context=ctx
        )
        b = MCTSSearch(simulations=60, heuristic=SemanticHeuristic(), seed=7).search(
            g, "S", {"T"}, max_hops=2, context=ctx
        )
        self.assertEqual([p.nodes for p in a.paths], [p.nodes for p in b.paths])
        self.assertEqual(a.expanded, b.expanded)

    def test_max_hops_respected_and_missing(self) -> None:
        g = line_graph()
        self.assertFalse(MCTSSearch(simulations=50, seed=0).search(g, "A", {"D"}, max_hops=2).found)
        self.assertFalse(MCTSSearch(simulations=50, seed=0).search(g, "zzz", {"D"}).found)


class GATest(unittest.TestCase):
    def test_finds_path_and_is_valid(self) -> None:
        g = line_graph()
        res = GeneticSearch(population=24, generations=20, seed=0).search(g, "A", {"D"}, max_hops=3)
        self.assertTrue(res.found)
        p = res.paths[0]
        self.assertEqual(p.nodes, ["A", "B", "C", "D"])
        self.assertEqual(p.nodes[0], "A")
        self.assertLessEqual(p.hops, 3)

    def test_deterministic(self) -> None:
        g = guided_graph()
        ctx = QueryContext(text="", target_type=NODE_CWE)
        kw = dict(population=24, generations=15, heuristic=SemanticHeuristic(), seed=3)
        a = GeneticSearch(**kw).search(g, "S", {"T"}, max_hops=2, max_expansions=400, context=ctx)
        b = GeneticSearch(**kw).search(g, "S", {"T"}, max_hops=2, max_expansions=400, context=ctx)
        self.assertEqual([p.nodes for p in a.paths], [p.nodes for p in b.paths])
        self.assertEqual(a.expanded, b.expanded)

    def test_respects_budget(self) -> None:
        g = guided_graph()
        res = GeneticSearch(population=32, generations=30, seed=0).search(
            g, "S", {"T"}, max_hops=2, max_expansions=32
        )
        self.assertLessEqual(res.expanded, 32)

    def test_missing_source(self) -> None:
        self.assertFalse(GeneticSearch(seed=0).search(line_graph(), "zzz", {"D"}).found)


class HybridTest(unittest.TestCase):
    def test_finds_path_matching_astar(self) -> None:
        g = guided_graph()
        ctx = QueryContext(text="", target_type=NODE_CWE)
        res = AStarGASearch(heuristic=SemanticHeuristic(), weight=2.0, seed=0).search(
            g, "S", {"T"}, max_hops=2, max_expansions=300, context=ctx
        )
        self.assertTrue(res.found)
        self.assertEqual(res.paths[0].nodes, ["S", "X", "T"])

    def test_missing_source(self) -> None:
        self.assertFalse(AStarGASearch().search(line_graph(), "zzz", {"D"}).found)


if __name__ == "__main__":
    unittest.main()
