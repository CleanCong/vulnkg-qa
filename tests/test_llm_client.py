import unittest

from src.llm.client import ChatResult, LLMError, OllamaClient, parse_json_object


class _FakeChatClient(OllamaClient):
    def __init__(self, outputs: list[str]) -> None:
        super().__init__()
        self.outputs = outputs
        self.calls = 0

    def chat(self, messages, **kwargs):  # type: ignore[override]
        out = self.outputs[min(self.calls, len(self.outputs) - 1)]
        self.calls += 1
        return ChatResult(content=out, model=kwargs.get("model") or "fake")


class JsonParsingTest(unittest.TestCase):
    def test_plain(self) -> None:
        self.assertEqual(parse_json_object('{"a": 1}'), {"a": 1})

    def test_code_fence(self) -> None:
        self.assertEqual(parse_json_object('```json\n{"a": 1}\n```'), {"a": 1})

    def test_prose_around(self) -> None:
        self.assertEqual(parse_json_object('结果如下：{"a": {"b": [1, 2]}} 完毕'), {"a": {"b": [1, 2]}})

    def test_invalid(self) -> None:
        with self.assertRaises(ValueError):
            parse_json_object("not json at all")
        with self.assertRaises(ValueError):
            parse_json_object("[1, 2, 3]")


class ChatJsonRetryTest(unittest.TestCase):
    def test_retry_after_invalid_json(self) -> None:
        client = _FakeChatClient(["not json", '{"ok": true}'])
        obj = client.chat_json([{"role": "user", "content": "hi"}], json_retries=1)
        self.assertEqual(obj, {"ok": True})
        self.assertEqual(client.calls, 2)

    def test_retry_after_validation_error(self) -> None:
        client = _FakeChatClient(['{"ok": false}', '{"ok": true}'])
        validate = lambda d: [] if d.get("ok") is True else ["ok 必须为 true"]
        obj = client.chat_json([{"role": "user", "content": "hi"}], validate=validate, json_retries=1)
        self.assertEqual(obj, {"ok": True})
        self.assertEqual(client.calls, 2)

    def test_exhausted_retries_raise(self) -> None:
        client = _FakeChatClient(["still not json"])
        with self.assertRaises(LLMError):
            client.chat_json([{"role": "user", "content": "hi"}], json_retries=1)
        self.assertEqual(client.calls, 2)


if __name__ == "__main__":
    unittest.main()
