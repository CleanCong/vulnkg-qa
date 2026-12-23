import unittest

from src.reasoning.verifier import extract_entities, verify_grounding

EVIDENCE = (
    "P1: (CVE-2021-44228) -[HAS_CWE]-> (CWE-502)；"
    "(CVE-2021-44228) -[AFFECTS]-> (cpe:2.3:a:apache:log4j)；"
    "受影响版本 [2.0-beta9, 2.14.1]；CVSS 10.0；KEV=true"
)


class VerifierTest(unittest.TestCase):
    def test_extract_entities(self) -> None:
        ents = extract_entities("CVE-2021-44228 属于 CWE-502，影响 2.0-beta9 至 2.14.1，另有 cve-2021-44228。")
        self.assertEqual(ents, ["CVE-2021-44228", "CWE-502", "2.0-beta9", "2.14.1"])

    def test_supported_answer(self) -> None:
        res = verify_grounding(
            "CVE-2021-44228 影响 Log4j 2.0-beta9 至 2.14.1，属于 CWE-502。",
            EVIDENCE,
        )
        self.assertTrue(res.supported)
        self.assertEqual(res.unsupported, [])
        self.assertEqual(len(res.cited), 4)

    def test_hallucinated_entities(self) -> None:
        res = verify_grounding("CVE-2099-0001 影响 9.9.9，属于 CWE-999。", EVIDENCE)
        self.assertFalse(res.supported)
        self.assertEqual(set(res.unsupported), {"CVE-2099-0001", "CWE-999", "9.9.9"})

    def test_evidence_as_iterable_and_v_prefix(self) -> None:
        res = verify_grounding("v2.14.1 已修复。", ["版本区间到 2.14.1"])
        self.assertTrue(res.supported)

    def test_no_entities_is_supported(self) -> None:
        res = verify_grounding("证据不足，无法回答。", EVIDENCE)
        self.assertTrue(res.supported)
        self.assertEqual(res.cited, [])


if __name__ == "__main__":
    unittest.main()
