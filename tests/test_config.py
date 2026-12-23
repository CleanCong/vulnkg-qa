import unittest

from src.config import ROOT, load_config


class ConfigTest(unittest.TestCase):
    def test_defaults(self) -> None:
        cfg = load_config()
        self.assertEqual(cfg.project_name, "vulnkg-qa")
        self.assertEqual(cfg.llm.main_model, "qwen3:8b")
        self.assertEqual(cfg.llm.aux_model, "qwen3:4b")
        self.assertFalse(cfg.llm.think)
        self.assertEqual(cfg.llm.num_ctx, 4096)
        self.assertEqual(cfg.search.max_hops, 3)
        self.assertEqual(cfg.paths.raw, ROOT / "data" / "raw")


if __name__ == "__main__":
    unittest.main()
