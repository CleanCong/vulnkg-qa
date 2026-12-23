import json
import unittest

from src.kg.linking import link_entities
from src.kg.schema import (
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
from src.kg.store import GraphStore
from src.llm.client import ChatResult, LLMError
from src.pipeline import PipelineConfig, VulnKGPipeline
from src.reasoning.evidence import build_negatives, build_positive_evidence, build_subgraph, node_label_short
from src.reasoning.planner import build_plan, check_cve_constraints
from src.reasoning.query_parser import ParsedQuery
from src.search import BFSSearch


def tiny_graph() -> GraphStore:
    g = GraphStore()
    g.add_node("CVE-2024-0001", NODE_CVE, cvss=9.8, severity="CRITICAL", published="2024-03-01", in_kev=True,
               desc="Apache Tomcat deserialization remote code execution")
    g.add_node("CVE-2024-0002", NODE_CVE, cvss=5.3, severity="MEDIUM", published="2023-05-01", in_kev=False,
               desc="Apache Tomcat cross-site scripting in examples")
    g.add_node("CVE-2023-0003", NODE_CVE, cvss=7.5, severity="HIGH", published="2023-11-01", in_kev=True,
               desc="Apache Tomcat denial of service")
    g.add_node("CWE-502", NODE_CWE, name="Deserialization of Untrusted Data", abstraction="Base")
    g.add_node("CWE-20", NODE_CWE, name="Improper Input Validation", abstraction="Class")
    g.add_node("CWE-79", NODE_CWE, name="Cross-site Scripting", abstraction="Base")
    g.add_node("product:apache:tomcat", NODE_PRODUCT, vendor="apache", product="tomcat", aliases=["Apache Tomcat", "Tomcat"])
    g.add_node("vendor:apache", NODE_VENDOR, name="apache")
    g.add_node("KEV:cisa", NODE_KEV, name="CISA Known Exploited Vulnerabilities", catalog_version="test")

    g.add_edge("CVE-2024-0001", REL_HAS_CWE, "CWE-502")
    g.add_edge("CVE-2024-0001", REL_AFFECTS, "product:apache:tomcat", ranges=">=9.0.40,<9.0.69")
    g.add_edge("CVE-2024-0001", REL_IN_KEV, "KEV:cisa", date_added="2024-03-05", due_date="2024-03-26", ransomware="Unknown")
    g.add_edge("CVE-2024-0002", REL_HAS_CWE, "CWE-79")
    g.add_edge("CVE-2024-0002", REL_AFFECTS, "product:apache:tomcat", ranges="=8.5.0")
    g.add_edge("CVE-2023-0003", REL_HAS_CWE, "CWE-20")
    g.add_edge("CVE-2023-0003", REL_AFFECTS, "product:apache:tomcat", ranges="<=9.0.69")
    g.add_edge("CVE-2023-0003", REL_IN_KEV, "KEV:cisa", date_added="2023-11-10", due_date="2023-12-01", ransomware="Known")
    g.add_edge("product:apache:tomcat", REL_PART_OF, "vendor:apache")
    g.add_edge("CWE-502", REL_CWE_CHILD_OF, "CWE-20")
    return g


class StubLLM:
    """模拟 OllamaClient：chat_json 返回查询解析 JSON，chat 返回作答 JSON。"""

    def __init__(self, parsed=None, answer=None, fail=False):
        self.parsed = parsed
        self.answer = answer
        self.fail = fail
        self.calls = 0

    def is_available(self, timeout_s=2.0):
        return not self.fail

    def list_models(self, timeout_s=5.0):
        return ["qwen3:8b"]

    def chat_json(self, messages, *, validate=None, model=None, json_retries=1, **kwargs):
        if self.fail:
            raise LLMError("stub down")
        obj = self.parsed or {"intent": "other", "cve": [], "product": [], "vendor": [], "cwe": [], "year": "", "in_kev": None, "hop_max": 2, "need_cwe": False}
        if validate:
            errors = list(validate(obj) or [])
            if errors:
                raise LLMError("; ".join(errors))
        return obj

    def chat(self, messages, *, model=None, fmt=None, num_predict=None, **kwargs):
        if self.fail:
            raise LLMError("stub down")
        self.calls += 1
        obj = self.answer if self.answer is not None else {
            "answer": "CVE-2024-0001 影响 Apache Tomcat，受影响版本区间为 >=9.0.40,<9.0.69，CVSS 9.8，已列入 KEV。",
            "cited_paths": ["P1"],
            "confidence": 0.92,
            "refused": False,
            "reason": "证据 P1 给出产品与版本区间。",
        }
        return ChatResult(content=json.dumps(obj, ensure_ascii=False), model=model or "qwen3:8b", latency_s=0.5,
                          prompt_tokens=400, eval_tokens=60, eval_s=2.0)


class LinkingTest(unittest.TestCase):
    def test_link_cve_and_product(self) -> None:
        g = tiny_graph()
        parsed = ParsedQuery(intent="cves_by_product", product=["Tomcat"])
        lk = link_entities(g, parsed, "Tomcat 有哪些漏洞")
        ids = lk.ids()
        self.assertIn("product:apache:tomcat", ids)
        self.assertIn("vendor:apache", ids)
        self.assertEqual(lk.source_id, "product:apache:tomcat")

    def test_text_scan_fallback_for_product(self) -> None:
        g = tiny_graph()
        parsed = ParsedQuery(intent="cves_by_product", product=[])
        lk = link_entities(g, parsed, "Apache Tomcat 有哪些已列入 KEV 的漏洞？")
        self.assertEqual(lk.source_type, NODE_PRODUCT)
        self.assertEqual(lk.source_id, "product:apache:tomcat")

    def test_unknown_cve_not_linked(self) -> None:
        g = tiny_graph()
        lk = link_entities(g, ParsedQuery(intent="affected_products", cve=["CVE-1999-0001"]), "CVE-1999-0001 影响哪些产品")
        self.assertIsNone(lk.source_id)


class PlannerTest(unittest.TestCase):
    def test_affected_products_plan(self) -> None:
        g = tiny_graph()
        parsed = ParsedQuery(intent="affected_products", cve=["CVE-2024-0001"])
        lk = link_entities(g, parsed, "CVE-2024-0001 影响哪些产品")
        plan = build_plan(g, parsed, lk, "CVE-2024-0001 影响哪些产品")
        self.assertTrue(plan.supported)
        self.assertEqual(plan.source, "CVE-2024-0001")
        self.assertEqual(plan.target_type, NODE_PRODUCT)
        self.assertEqual(plan.max_hops, 1)

    def test_cves_by_product_constraints_filter_candidates(self) -> None:
        g = tiny_graph()
        parsed = ParsedQuery(intent="cves_by_product", product=["Tomcat"], year="2024", in_kev=True)
        lk = link_entities(g, parsed, "2024 年 Tomcat 已列入 KEV 的漏洞")
        plan = build_plan(g, parsed, lk, "2024 年 Tomcat 已列入 KEV 的漏洞")
        self.assertTrue(plan.supported)
        self.assertEqual(plan.target_candidates, ["CVE-2024-0001"])

    def test_no_candidates_is_unsupported(self) -> None:
        g = tiny_graph()
        parsed = ParsedQuery(intent="cves_by_product", product=["Tomcat"], year="2025", in_kev=True)
        lk = link_entities(g, parsed, "2025 年 Tomcat 已列入 KEV？")
        plan = build_plan(g, parsed, lk, "2025 年 Tomcat 已列入 KEV？")
        self.assertFalse(plan.supported)

    def test_kev_priority_without_entity_starts_from_kev_node(self) -> None:
        g = tiny_graph()
        parsed = ParsedQuery(intent="kev_priority", in_kev=True, year="2023")
        plan = build_plan(g, parsed, link_entities(g, parsed, "2023 年已列入 KEV 的漏洞"), "2023 年已列入 KEV 的漏洞")
        self.assertTrue(plan.supported)
        self.assertEqual(plan.source, "KEV:cisa")
        self.assertEqual(plan.target_candidates, ["CVE-2023-0003"])

    def test_cwe_parent_hint_extends_hops(self) -> None:
        g = tiny_graph()
        parsed = ParsedQuery(intent="cwe_of_cve", cve=["CVE-2024-0001"])
        lk = link_entities(g, parsed, "x")
        plan1 = build_plan(g, parsed, lk, "CVE-2024-0001 的 CWE 是什么")
        plan2 = build_plan(g, parsed, lk, "CVE-2024-0001 所属 CWE 的父类是什么")
        self.assertEqual(plan1.max_hops, 1)
        self.assertEqual(plan2.max_hops, 2)

    def test_kev_priority_unknown_product_refused(self) -> None:
        g = tiny_graph()
        parsed = ParsedQuery(intent="kev_priority", product=["NonexistentThing"], in_kev=True, year="2024")
        lk = link_entities(g, parsed, "NonexistentThing 2024 年已列入 KEV 的漏洞")
        self.assertIsNone(lk.source_id)
        plan = build_plan(g, parsed, lk, "NonexistentThing 2024 年已列入 KEV 的漏洞")
        self.assertFalse(plan.supported)

    def test_vendor_like_product_term_maps_to_vendor(self) -> None:
        g = tiny_graph()
        # "apache" 是已知厂商名，虽然放在 product 字段里，也应链接成 vendor:apache 而不是某个产品
        parsed = ParsedQuery(intent="kev_priority", product=["apache"], year="2024", in_kev=True)
        lk = link_entities(g, parsed, "2024 年影响 apache 的 KEV 漏洞")
        self.assertEqual(lk.source_type, NODE_VENDOR)
        self.assertEqual(lk.source_id, "vendor:apache")

    def test_cwe_by_product_and_products_by_cwe_plans(self) -> None:
        g = tiny_graph()
        p1 = ParsedQuery(intent="cwe_by_product", product=["Tomcat"], hop_max=2)
        lk1 = link_entities(g, p1, "Tomcat 的漏洞分别属于哪些 CWE 类型？")
        plan1 = build_plan(g, p1, lk1, "Tomcat 的漏洞分别属于哪些 CWE 类型？")
        self.assertTrue(plan1.supported)
        self.assertEqual(plan1.target_type, NODE_CWE)
        self.assertEqual(plan1.max_hops, 2)
        p2 = ParsedQuery(intent="products_by_cwe", cwe=["CWE-502"], hop_max=2)
        lk2 = link_entities(g, p2, "CWE-502 这类漏洞影响了哪些产品？")
        plan2 = build_plan(g, p2, lk2, "CWE-502 这类漏洞影响了哪些产品？")
        self.assertTrue(plan2.supported)
        self.assertEqual(plan2.target_type, NODE_PRODUCT)
        self.assertEqual(plan2.max_hops, 2)

    def test_fix_advice_plan(self) -> None:
        g = tiny_graph()
        parsed = ParsedQuery(intent="fix_advice", cve=["CVE-2024-0001"])
        lk = link_entities(g, parsed, "x")
        plan = build_plan(g, parsed, lk, "给 CVE-2024-0001 的修复建议")
        self.assertTrue(plan.supported)
        self.assertEqual(plan.target_candidates, ["CVE-2024-0001"])

    def test_other_intent_unsupported(self) -> None:
        g = tiny_graph()
        parsed = ParsedQuery(intent="other")
        plan = build_plan(g, parsed, link_entities(g, parsed, "今天天气如何"), "今天天气如何")
        self.assertFalse(plan.supported)

    def test_check_cve_constraints_reasons(self) -> None:
        g = tiny_graph()
        parsed = ParsedQuery(year="2024", in_kev=True)
        ok, reasons = check_cve_constraints(g, "CVE-2024-0002", parsed)
        self.assertFalse(ok)
        joined = "；".join(reasons)
        self.assertIn("2023-05-01", joined)
        self.assertIn("未列入 CISA KEV", joined)
        ok2, _ = check_cve_constraints(g, "CVE-2024-0001", parsed)
        self.assertTrue(ok2)


class EvidenceTest(unittest.TestCase):
    def _items(self):
        g = tiny_graph()
        res = BFSSearch().search(g, "CVE-2024-0001", ["product:apache:tomcat"], max_hops=1)
        return g, build_positive_evidence(g, res.paths, NODE_PRODUCT, limit=5)

    def test_positive_evidence_format(self) -> None:
        g, items = self._items()
        self.assertEqual(len(items), 1)
        it = items[0]
        self.assertEqual(it.pid, "P1")
        self.assertEqual(it.endpoint, "product:apache:tomcat")
        self.assertIn("CVE-2024-0001", it.triples[0])
        self.assertIn("AFFECTS", it.triples[0])
        self.assertIn(">=9.0.40,<9.0.69", it.triples[0])
        self.assertIn("Apache Tomcat", it.endpoint_summary)

    def test_negatives_explain_constraint_violation(self) -> None:
        g = tiny_graph()
        parsed = ParsedQuery(intent="cves_by_product", year="2024", in_kev=True)
        negs = build_negatives(g, parsed, "product:apache:tomcat", {"CVE-2024-0001"}, limit=3)
        self.assertEqual(len(negs), 2)
        self.assertEqual([n.nid for n in negs], ["N1", "N2"])
        # 排序：先 KEV 与否再 CVSS，因此 CVE-2023-0003（KEV, 7.5）排在 CVE-2024-0002（非 KEV, 5.3）前
        self.assertEqual(negs[0].node_id, "CVE-2023-0003")
        self.assertIn("2023-11-01", negs[0].reason)
        self.assertIn("未列入 CISA KEV", negs[1].reason)

    def test_positive_evidence_dedupes_same_endpoint(self) -> None:
        g = tiny_graph()
        g.add_edge("CVE-2024-0002", REL_AFFECTS, "product:apache:tomcat")  # 另一条边（已存在会合并，改加一个重复路径场景）
        from src.search.base import Path
        p1 = Path(nodes=["CVE-2024-0001", "product:apache:tomcat"], relations=[REL_AFFECTS], directions=["fwd"])
        p2 = Path(nodes=["CVE-2024-0003", "product:apache:tomcat"], relations=[REL_AFFECTS], directions=["fwd"])
        items = build_positive_evidence(g, [p1, p2], NODE_PRODUCT, limit=5)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].path.nodes[0], "CVE-2024-0001")

    def test_cve_context_compacts_products(self) -> None:
        g = tiny_graph()
        for i in range(6):
            pid = f"product:apache:extra{i}"
            g.add_node(pid, NODE_PRODUCT, vendor="apache", product=f"extra{i}", aliases=[f"Extra Product Number {i}"])
            g.add_edge("CVE-2024-0001", REL_AFFECTS, pid, ranges="<1.0")
        from src.reasoning.evidence import cve_context_lines
        lines = cve_context_lines(g, "CVE-2024-0001")
        prod_line = next(l for l in lines if l.startswith("受影响产品"))
        self.assertIn("等共", prod_line)
        self.assertLessEqual(prod_line.count("；") + 1, 4)

    def test_subgraph_and_labels(self) -> None:
        g, items = self._items()
        sub = build_subgraph(g, items)
        node_ids = [n["id"] for n in sub["nodes"]]
        self.assertEqual(node_ids, ["CVE-2024-0001", "product:apache:tomcat"])
        self.assertEqual(sub["edges"][0]["relation"], REL_AFFECTS)
        self.assertEqual(sub["edges"][0]["path_ids"], ["P1"])
        self.assertEqual(node_label_short(g, "product:apache:tomcat"), "Apache Tomcat")


class PipelineTest(unittest.TestCase):
    def _pipe(self, llm=None) -> VulnKGPipeline:
        return VulnKGPipeline(tiny_graph(), llm, PipelineConfig(max_evidence=5))

    def test_template_mode_offline(self) -> None:
        res = self._pipe().answer("CVE-2024-0001 影响了哪些产品？", use_llm=False)
        self.assertFalse(res["refused"], msg=res)
        self.assertEqual(res["parsed"]["intent"], "affected_products")
        self.assertEqual(res["diagnostics"]["answer_source"], "template")
        self.assertIn("Apache Tomcat", res["answer"])
        self.assertTrue(res["cited_paths"])
        self.assertTrue(res["grounding"]["supported"])
        self.assertEqual(len(res["evidence"]), 1)
        kinds = {n["type"] for n in res["subgraph"]["nodes"]}
        self.assertEqual(kinds, {NODE_CVE, NODE_PRODUCT})

    def test_llm_mode_success(self) -> None:
        llm = StubLLM(parsed={"intent": "affected_products", "cve": ["CVE-2024-0001"], "product": [], "vendor": [], "cwe": [], "year": "", "in_kev": None, "hop_max": 1, "need_cwe": False})
        res = self._pipe(llm).answer("CVE-2024-0001 影响了哪些产品？", use_llm=True)
        self.assertFalse(res["refused"], msg=res)
        self.assertEqual(res["diagnostics"]["answer_source"], "llm")
        self.assertEqual(res["cited_paths"], ["P1"])
        self.assertEqual(res["confidence"], 0.92)
        self.assertEqual(res["diagnostics"]["llm"]["model"], "qwen3:8b")
        self.assertIn("Tomcat", res["answer"])
        self.assertEqual(llm.calls, 1)

    def test_grounding_rejection(self) -> None:
        llm = StubLLM(
            parsed={"intent": "affected_products", "cve": ["CVE-2024-0001"], "product": [], "vendor": [], "cwe": [], "year": "", "in_kev": None, "hop_max": 1, "need_cwe": False},
            answer={"answer": "CVE-2024-0001 影响 Tomcat，还影响 CVE-1999-0001，修复版本 9.9.9。", "cited_paths": ["P1"], "confidence": 0.9, "refused": False, "reason": "ok"},
        )
        res = self._pipe(llm).answer("CVE-2024-0001 影响了哪些产品？", use_llm=True)
        self.assertTrue(res["refused"])
        self.assertEqual(res["answer"], "")
        self.assertIn("grounding_rejected", res["flags"])
        self.assertIn("CVE-1999-0001", res["reason"])
        self.assertIn("9.9.9", res["reason"])
        self.assertFalse(res["grounding"]["supported"])

    def test_llm_refused_is_kept(self) -> None:
        llm = StubLLM(
            parsed={"intent": "affected_products", "cve": ["CVE-2024-0001"], "product": [], "vendor": [], "cwe": [], "year": "", "in_kev": None, "hop_max": 1, "need_cwe": False},
            answer={"answer": "", "cited_paths": [], "confidence": 0.8, "refused": True, "reason": "证据不足"},
        )
        res = self._pipe(llm).answer("CVE-2024-0001 影响了哪些产品？", use_llm=True)
        self.assertTrue(res["refused"])
        self.assertEqual(res["reason"], "证据不足")
        self.assertEqual(res["confidence"], 0.0)
        self.assertEqual(res["cited_paths"], [])

    def test_llm_error_falls_back_to_template(self) -> None:
        llm = StubLLM(fail=True)
        res = self._pipe(llm).answer("CVE-2024-0001 影响了哪些产品？", use_llm=True)
        self.assertFalse(res["refused"], msg=res)
        self.assertIn("parse_fallback_to_rules", res["flags"])
        self.assertIn("llm_error_fallback_template", res["flags"])
        self.assertEqual(res["diagnostics"]["answer_source"], "template")

    def test_unknown_entity_refused_without_llm(self) -> None:
        llm = StubLLM(parsed={"intent": "affected_products", "cve": ["CVE-9999-0001"], "product": [], "vendor": [], "cwe": [], "year": "", "in_kev": None, "hop_max": 1, "need_cwe": False})
        res = self._pipe(llm).answer("CVE-9999-0001 影响了哪些产品？", use_llm=True)
        self.assertTrue(res["refused"])
        self.assertIn("unsupported", res["flags"])
        self.assertEqual(llm.calls, 0)
        self.assertEqual(res["evidence"], [])

    def test_empty_question(self) -> None:
        res = self._pipe().answer("   ", use_llm=False)
        self.assertTrue(res["refused"])
        self.assertIn("empty_question", res["flags"])

    def test_constraint_question_with_negatives(self) -> None:
        pipe = self._pipe()
        res = pipe.answer("2024 年 Apache Tomcat 已列入 CISA KEV 的漏洞有哪些？", use_llm=False)
        self.assertFalse(res["refused"], msg=res)
        self.assertEqual(res["plan"]["constraints"]["year"], "2024")
        self.assertTrue(res["plan"]["constraints"]["in_kev"])
        endpoints = [e["endpoint"] for e in res["evidence"]]
        self.assertEqual(endpoints, ["CVE-2024-0001"])
        self.assertEqual(len(res["negatives"]), 2)
        self.assertEqual({n["node_id"] for n in res["negatives"]}, {"CVE-2024-0002", "CVE-2023-0003"})

    def test_strategy_unknown_falls_back(self) -> None:
        res = self._pipe().answer("CVE-2024-0001 影响了哪些产品？", use_llm=False, strategy="nope")
        self.assertFalse(res["refused"])
        self.assertIn("unknown_strategy:nope->astar", res["flags"])


if __name__ == "__main__":
    unittest.main()
