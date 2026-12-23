import unittest

from tests.test_pipeline import tiny_graph, VulnKGPipeline, PipelineConfig

try:
    from fastapi.testclient import TestClient
    from src.api.app import create_app

    HAS_FASTAPI = True
except Exception:  # pragma: no cover
    HAS_FASTAPI = False
    TestClient = None  # type: ignore[assignment]
    create_app = None  # type: ignore[assignment]


@unittest.skipUnless(HAS_FASTAPI, "fastapi/httpx 未安装")
class ApiTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        pipeline = VulnKGPipeline(tiny_graph(), None, PipelineConfig(max_evidence=5))
        cls.app = create_app(pipeline=pipeline)
        cls.client = TestClient(cls.app)

    def test_health(self) -> None:
        r = self.client.get("/health")
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["stage"], "M3")
        self.assertEqual(data["graph"]["nodes"], 9)
        self.assertIn("astar", data["strategies"])
        self.assertFalse(data["llm"]["available"])

    def test_examples(self) -> None:
        r = self.client.get("/api/examples")
        self.assertEqual(r.status_code, 200)
        self.assertGreaterEqual(len(r.json()["examples"]), 3)

    def test_index_page(self) -> None:
        r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn("VulnKG-QA", r.text)
        self.assertIn("graphSvg", r.text)

    def test_query_template_mode(self) -> None:
        r = self.client.post("/api/query", json={"question": "CVE-2024-0001 影响了哪些产品？", "use_llm": False})
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertFalse(data["refused"], msg=data)
        self.assertIn("Apache Tomcat", data["answer"])
        self.assertEqual(data["plan"]["source"], "CVE-2024-0001")
        self.assertGreaterEqual(len(data["subgraph"]["nodes"]), 2)

    def test_query_with_constraints(self) -> None:
        r = self.client.post(
            "/api/query",
            json={"question": "2024 年 Apache Tomcat 已列入 CISA KEV 的漏洞有哪些？", "use_llm": False},
        )
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertFalse(data["refused"], msg=data)
        self.assertEqual([e["endpoint"] for e in data["evidence"]], ["CVE-2024-0001"])
        self.assertEqual(len(data["negatives"]), 2)

    def test_query_with_strategy_selection(self) -> None:
        r = self.client.post(
            "/api/query",
            json={"question": "CVE-2024-0001 影响了哪些产品？", "use_llm": False, "strategy": "bfs"},
        )
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["strategy"], "bfs")

    def test_blank_question_rejected(self) -> None:
        r = self.client.post("/api/query", json={"question": "   ", "use_llm": False})
        self.assertEqual(r.status_code, 400)

    def test_missing_question_validation(self) -> None:
        r = self.client.post("/api/query", json={"use_llm": False})
        self.assertEqual(r.status_code, 422)


if __name__ == "__main__":
    unittest.main()
