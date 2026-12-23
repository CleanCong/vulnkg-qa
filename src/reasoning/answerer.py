"""答案生成：LLM 受约束作答（JSON）+ 无 LLM 时的模板兜底。

LLM 输出经过结构校验与规范化：
- cited_paths 只保留有效的正证据路径 ID；refused=true 时清空 answer；
- 其余字段（置信度取值范围、空答案）做保守修正。
事实实体的落证校验在 pipeline 中用 verifier 完成。
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from src.llm.client import ChatResult, LLMError, OllamaClient, parse_json_object
from src.llm.prompts import build_answer_messages
from src.reasoning.evidence import EvidenceItem, render_evidence_text, render_negative_text


@dataclass
class DraftAnswer:
    answer: str
    cited_paths: list[str] = field(default_factory=list)
    confidence: float = 0.0
    refused: bool = False
    reason: str = ""
    source: str = "llm"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def validate_answer_dict(obj: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if "answer" not in obj or not isinstance(obj["answer"], str):
        errors.append("answer 必须是字符串")
    if "refused" not in obj or not isinstance(obj["refused"], bool):
        errors.append("refused 必须是布尔值")
    if "cited_paths" in obj and not isinstance(obj["cited_paths"], list):
        errors.append("cited_paths 必须是数组")
    if "confidence" in obj:
        try:
            c = float(obj["confidence"])
            if not 0.0 <= c <= 1.0:
                errors.append("confidence 必须在 0 到 1 之间")
        except (TypeError, ValueError):
            errors.append("confidence 必须是数字")
    if "reason" in obj and not isinstance(obj["reason"], str):
        errors.append("reason 必须是字符串")
    return errors


def normalize_answer(raw: dict[str, Any], valid_pids: set[str], source: str = "llm") -> DraftAnswer:
    answer = str(raw.get("answer", "") or "").strip()
    try:
        confidence = float(raw.get("confidence", 0.5))
    except (TypeError, ValueError):
        confidence = 0.5
    confidence = max(0.0, min(1.0, confidence))
    refused = bool(raw.get("refused", False))
    reason = str(raw.get("reason", "") or "").strip()

    cited: list[str] = []
    for p in raw.get("cited_paths", []) or []:
        pid = str(p).strip().upper()
        if pid in valid_pids and pid not in cited:
            cited.append(pid)

    if refused:
        answer = ""
        cited = []
    elif not answer:
        refused = True
        reason = reason or "模型未给出有效答案。"
    return DraftAnswer(answer=answer, cited_paths=cited, confidence=confidence, refused=refused, reason=reason, source=source)


def generate_with_llm(
    client: OllamaClient,
    question: str,
    evidence_text: str,
    negative_text: str,
    *,
    valid_pids: set[str],
    model: str | None = None,
    num_predict: int = 512,
    json_retries: int = 1,
) -> tuple[DraftAnswer, ChatResult]:
    """调用 LLM 生成受约束 JSON 答案；格式/校验失败时把错误反馈给模型重试，并保留最后一次耗时统计。"""
    convo = build_answer_messages(question, evidence_text, negative_text)
    last_err = ""
    res: ChatResult | None = None
    for attempt in range(json_retries + 1):
        res = client.chat(convo, model=model, fmt="json", num_predict=num_predict)
        try:
            obj = parse_json_object(res.content)
            errors = validate_answer_dict(obj)
            if not errors:
                return normalize_answer(obj, valid_pids, source="llm"), res
            last_err = "; ".join(errors)
        except ValueError as exc:
            last_err = str(exc)
        if attempt < json_retries:
            convo = convo + [
                {"role": "assistant", "content": res.content},
                {
                    "role": "user",
                    "content": f"上一次输出不符合要求：{last_err}。请只输出一个合法的 JSON 对象，不要解释、不要 Markdown 代码块。",
                },
            ]
    raise LLMError(f"作答 JSON 无法解析或校验失败（已重试 {json_retries} 次）：{last_err}")


def generate_template(question: str, items: list[EvidenceItem]) -> DraftAnswer:
    """无大模型时的兜底：直接把证据端点摘要拼成回答（适合离线演示/单元测试）。"""
    if not items:
        return DraftAnswer(answer="", cited_paths=[], confidence=0.0, refused=True, reason="没有可用的证据路径。", source="template")
    summaries: list[str] = []
    seen: set[str] = set()
    for it in items:
        if it.endpoint in seen:
            continue
        seen.add(it.endpoint)
        summaries.append(it.endpoint_summary)
    answer = "根据知识图谱检索到的证据：" + "；".join(summaries) + "。"
    return DraftAnswer(
        answer=answer,
        cited_paths=[it.pid for it in items],
        confidence=0.5,
        refused=False,
        reason="未调用大模型，由证据端点模板生成。",
        source="template",
    )


def evidence_prompt_text(items: list[EvidenceItem], negatives) -> tuple[str, str]:
    return render_evidence_text(items), render_negative_text(negatives)
