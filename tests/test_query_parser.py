import unittest

from src.llm.client import LLMError, OllamaClient
from src.reasoning.query_parser import (
    normalize_query,
    parse_query,
    parse_with_rules,
    validate_query_dict,
)


class _FakeClient(OllamaClient):
    def __init__(self, payload=None, exc: Exception | None = None) -> None:
        super().__init__()
        self.payload = payload
        self.exc = exc
        self.calls = 0

    def chat_json(self, messages, validate=None, model=None, **kwargs):  # type: ignore[override]
        self.calls += 1
        if self.exc is not None:
            raise self.exc
        return self.payload


class QueryParserTest(unittest.TestCase):
    def test_rules_kev_question(self) -> None:
        q = parse_with_rules("2024 年有哪些影响 Log4j 的、已列入 CISA KEV 的漏洞，它们分别属于什么 CWE？")
        self.assertEqual(q.intent, "kev_priority")
        self.assertEqual(q.year, "2024")
        self.assertTrue(q.in_kev)
        self.assertEqual(q.hop_max, 3)
        self.assertTrue(q.need_cwe)

    def test_rules_cve_question(self) -> None:
        q = parse_with_rules("CVE-2021-44228 影响哪些产品和版本？")
        self.assertEqual(q.intent, "affected_products")
        self.assertEqual(q.cve, ["CVE-2021-44228"])
        self.assertIsNone(q.in_kev)
        self.assertFalse(q.need_cwe)

    def test_rules_cwe_of_cve(self) -> None:
        q = parse_with_rules("CVE-2021-44228 属于什么 CWE 类型？")
        self.assertEqual(q.intent, "cwe_of_cve")
        self.assertTrue(q.need_cwe)

    def test_rules_fix_advice(self) -> None:
        self.assertEqual(parse_with_rules("CVE-2021-44228 的修复建议是什么？").intent, "fix_advice")

    def test_normalize(self) -> None:
        q = normalize_query(
            {
                "intent": "not_exist",
                "cve": ["cve-2021-44228", "bad-id"],
                "cwe": "cwe-502",
                "hop_max": 9,
                "year": 2024,
                "in_kev": "true",
                "product": "Log4j",
            }
        )
        self.assertEqual(q.intent, "other")
        self.assertEqual(q.cve, ["CVE-2021-44228"])
        self.assertEqual(q.cwe, ["CWE-502"])
        self.assertEqual(q.hop_max, 3)
        self.assertEqual(q.year, "2024")
        self.assertTrue(q.in_kev)
        self.assertEqual(q.product, ["Log4j"])

    def test_validate(self) -> None:
        self.assertEqual(validate_query_dict({"intent": "kev_priority"}), [])
        self.assertTrue(validate_query_dict({}))
        self.assertTrue(validate_query_dict({"intent": "x"}))
        self.assertTrue(validate_query_dict({"intent": "kev_priority", "hop_max": 5}))

    def test_llm_path(self) -> None:
        payload = {
            "intent": "kev_priority",
            "cve": [],
            "product": ["Log4j"],
            "vendor": [],
            "cwe": [],
            "year": "2024",
            "in_kev": True,
            "hop_max": 3,
            "need_cwe": True,
        }
        client = _FakeClient(payload)
        q = parse_query("2024 年影响 Log4j 的 KEV 漏洞有哪些？", client=client)
        self.assertEqual(q.source, "llm")
        self.assertEqual(q.intent, "kev_priority")
        self.assertEqual(q.product, ["Log4j"])
        self.assertEqual(client.calls, 1)

    def test_llm_failure_falls_back_to_rules(self) -> None:
        client = _FakeClient(exc=LLMError("boom"))
        q = parse_query("2024 年影响 Log4j 的 KEV 漏洞有哪些？", client=client)
        self.assertEqual(q.source, "rules_fallback")
        self.assertEqual(q.intent, "kev_priority")


if __name__ == "__main__":
    unittest.main()
