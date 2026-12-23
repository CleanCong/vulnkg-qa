"""本地 Ollama 客户端（OpenAI 风格 /api/chat 的简化实现，仅依赖标准库）。

设计要点：
- 默认关闭 Qwen3 的 thinking（think=False），否则 7B-8B 在 4060 上会非常慢；
- 支持 JSON 格式输出 + 可选的校验函数 + 失败自动重试（把错误反馈给模型）；
- 记录加载耗时、首 token 之后的生成速度，便于论文实验统计。
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Sequence

from src.config import LLMConfig


class LLMError(RuntimeError):
    """LLM 服务不可用、请求失败或输出无法满足格式要求。"""


@dataclass
class ChatResult:
    content: str
    thinking: str = ""
    model: str = ""
    latency_s: float = 0.0
    load_s: float = 0.0
    prompt_tokens: int = 0
    eval_tokens: int = 0
    eval_s: float = 0.0
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def tokens_per_s(self) -> float:
        return self.eval_tokens / self.eval_s if self.eval_s > 0 else 0.0


def _strip_code_fence(text: str) -> str:
    s = text.strip()
    if s.startswith("```"):
        lines = s.splitlines()
        # 去掉首行 ```json 与末行 ```
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        s = "\n".join(lines).strip()
    return s


def parse_json_object(text: str) -> dict[str, Any]:
    """从模型输出中解析 JSON 对象，容忍 ```json 围栏与前后少量说明文字。"""
    s = _strip_code_fence(text)
    try:
        obj = json.loads(s)
    except json.JSONDecodeError:
        start, end = s.find("{"), s.rfind("}")
        if start == -1 or end <= start:
            raise ValueError(f"输出中没有 JSON 对象: {text[:120]!r}")
        try:
            obj = json.loads(s[start : end + 1])
        except json.JSONDecodeError as exc:
            raise ValueError(f"JSON 解析失败: {exc}") from exc
    if not isinstance(obj, dict):
        raise ValueError(f"期望 JSON 对象，实际为 {type(obj).__name__}")
    return obj


class OllamaClient:
    """对 http://127.0.0.1:11434 的轻量封装。"""

    def __init__(self, config: LLMConfig | None = None, base_url: str | None = None) -> None:
        self.config = config or LLMConfig()
        self.base_url = (base_url or self.config.base_url).rstrip("/")

    # ------------------------------------------------------------------ HTTP
    def _get(self, path: str, timeout_s: float = 5.0) -> dict[str, Any]:
        req = urllib.request.Request(f"{self.base_url}{path}", method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise LLMError(f"无法连接 Ollama ({self.base_url}): {exc}") from exc

    def _post(self, path: str, payload: dict[str, Any], timeout_s: float) -> dict[str, Any]:
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")[:500]
            raise LLMError(f"Ollama 返回 HTTP {exc.code}: {body}") from exc
        except (urllib.error.URLError, TimeoutError) as exc:
            raise LLMError(f"Ollama 请求失败 ({self.base_url}{path}): {exc}") from exc

    # ------------------------------------------------------------------ API
    def is_available(self, timeout_s: float = 2.0) -> bool:
        try:
            self._get("/api/tags", timeout_s=timeout_s)
            return True
        except LLMError:
            return False

    def list_models(self, timeout_s: float = 5.0) -> list[str]:
        data = self._get("/api/tags", timeout_s=timeout_s)
        return [m["name"] for m in data.get("models", [])]

    def chat(
        self,
        messages: Sequence[dict[str, str]],
        *,
        model: str | None = None,
        think: bool | None = None,
        fmt: str | None = None,
        temperature: float | None = None,
        num_ctx: int | None = None,
        num_predict: int | None = None,
        timeout_s: float | None = None,
    ) -> ChatResult:
        cfg = self.config
        payload: dict[str, Any] = {
            "model": model or cfg.main_model,
            "messages": list(messages),
            "stream": False,
            "think": cfg.think if think is None else bool(think),
            "options": {
                "temperature": cfg.temperature if temperature is None else temperature,
                "num_ctx": cfg.num_ctx if num_ctx is None else num_ctx,
                "num_predict": cfg.num_predict if num_predict is None else num_predict,
            },
        }
        if fmt:
            payload["format"] = fmt

        last_err: Exception | None = None
        for attempt in range(cfg.max_retries + 1):
            t0 = time.perf_counter()
            try:
                data = self._post("/api/chat", payload, cfg.timeout_s if timeout_s is None else timeout_s)
            except LLMError as exc:
                last_err = exc
                if attempt < cfg.max_retries:
                    time.sleep(1.0 * (attempt + 1))
                    continue
                raise
            dt = time.perf_counter() - t0
            msg = data.get("message", {}) or {}
            return ChatResult(
                content=(msg.get("content") or "").strip(),
                thinking=(msg.get("thinking") or "").strip(),
                model=data.get("model", payload["model"]),
                latency_s=dt,
                load_s=data.get("load_duration", 0) / 1e9,
                prompt_tokens=int(data.get("prompt_eval_count", 0) or 0),
                eval_tokens=int(data.get("eval_count", 0) or 0),
                eval_s=data.get("eval_duration", 0) / 1e9,
                raw=data,
            )
        raise LLMError(f"Ollama 请求失败: {last_err}")

    def chat_json(
        self,
        messages: Sequence[dict[str, str]],
        *,
        validate: Callable[[dict[str, Any]], Iterable[str] | None] | None = None,
        model: str | None = None,
        json_retries: int = 1,
        **chat_kwargs: Any,
    ) -> dict[str, Any]:
        """要求模型输出 JSON 对象；解析或校验失败时把错误反馈给模型重试。

        validate: 接收 dict，返回错误列表（空/None 表示通过）。跨字段的规范化
        （如类型转换、去重）由调用方的 normalize 负责，这里只做结构校验。
        """
        convo = list(messages)
        last_error = ""
        for attempt in range(json_retries + 1):
            res = self.chat(convo, model=model, fmt="json", **chat_kwargs)
            try:
                obj = parse_json_object(res.content)
                errors = list(validate(obj) or []) if validate else []
                if not errors:
                    return obj
                last_error = "; ".join(errors)
            except ValueError as exc:
                last_error = str(exc)

            if attempt < json_retries:
                convo = convo + [
                    {"role": "assistant", "content": res.content},
                    {
                        "role": "user",
                        "content": (
                            f"上一次输出不符合要求：{last_error}。"
                            "请只输出一个合法的 JSON 对象，不要解释、不要 Markdown 代码块。"
                        ),
                    },
                ]
        raise LLMError(f"模型输出无法解析为合法 JSON（已重试 {json_retries} 次）：{last_error}")
