"""路径搜索的启发式（M2）。

- ZeroHeuristic：恒为 0，A* 权重 w=0 时退化为一致代价搜索（UCS），用于消融。
- SemanticHeuristic：轻量级"问题—节点"语义相似度（纯标准库、可复现、CPU 毫秒级）：
    h(n) = w_text * cos(tf-idf(问题), tf-idf(节点文本))
         + w_type * [节点类型 == 问题期望答案类型]
         + w_entity * [节点是问题中显式提到的实体]
  其中节点文本按类型拼装（CVE: 编号+英文描述；CWE: 编号+名称+描述；
  PRODUCT: 厂商+产品+别名；VENDOR: 名称）；中文问题词通过小型安全术语同义词表
  扩展到英文，弥补中英跨语言词面不匹配。
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from src.kg.store import Edge, GraphStore

TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_\-\.]*|[\u4e00-\u9fff]+")
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
CWE_RE = re.compile(r"CWE-\d{1,4}", re.IGNORECASE)

EN_STOP = frozenset(
    """a an the of to in on at for and or not is are was were be been by with from as
    that this these those which who whom whose what how when where why can could may might
    will would should shall do does did have has had it its they them their there here
    than then also into over under before after during through between via using used use
    such only any all more most some each other both very if but so no nor own same too
    up down out off again further once about against above below""".split()
)
ZH_STOP_BIGRAMS = frozenset({"哪些", "哪个", "什么", "如何", "怎么", "是否", "漏洞", "列出", "给出", "分别", "属于", "影响", "情况", "信息", "请问", "一下", "有哪些", "是什么"})
# 含这些虚词/标点的 n-gram 直接丢弃（避免跨词边界的噪音）
ZH_NOISE_CHARS = set("的地得了吗呢吧啊呀哪请把被这那给")

# 中文安全术语 → 英文关键词（跨语言词面扩展）
SYNONYMS: dict[str, tuple[str, ...]] = {
    "远程代码执行": ("remote", "code", "execution", "rce"),
    "代码执行": ("code", "execution"),
    "命令注入": ("command", "injection", "os"),
    "注入": ("injection",),
    "反序列化": ("deserialization", "deserialize"),
    "序列化": ("serialization",),
    "跨站脚本": ("cross-site", "scripting", "xss"),
    "跨站": ("cross-site", "xss"),
    "越权": ("authorization", "privilege", "bypass"),
    "权限提升": ("privilege", "escalation"),
    "提升": ("escalation",),
    "信息泄露": ("information", "disclosure", "leak"),
    "泄露": ("disclosure", "leak", "exposure"),
    "拒绝服务": ("denial", "service", "dos"),
    "请求伪造": ("request", "forgery", "csrf"),
    "目录遍历": ("path", "traversal"),
    "路径遍历": ("path", "traversal"),
    "文件上传": ("unrestricted", "upload", "file"),
    "身份认证": ("authentication", "bypass", "auth"),
    "认证绕过": ("authentication", "bypass"),
    "授权绕过": ("authorization", "bypass"),
    "开放重定向": ("open", "redirect"),
    "重定向": ("redirect",),
    "加密": ("cryptographic", "encryption", "cipher"),
    "证书": ("certificate", "cert"),
    "随机数": ("random", "randomness"),
    "缓冲区溢出": ("buffer", "overflow"),
    "栈溢出": ("stack", "overflow", "buffer"),
    "空指针": ("null", "pointer", "dereference"),
    "内存": ("memory", "allocation", "free"),
    "竞争条件": ("race", "condition"),
    "资源": ("resource", "consumption"),
    "配置": ("configuration",),
    "硬编码": ("hard-coded", "hardcoded", "credentials", "password"),
    "默认密码": ("default", "password", "credentials"),
    "暴力破解": ("brute", "force"),
    "验证码": ("captcha",),
    "组件": ("component", "dependency"),
    "第三方": ("third-party", "dependency", "library"),
    "数据": ("data",),
    "验证": ("validation", "input"),
    "输入": ("input", "validation"),
    "解析": ("parse", "parsing", "parser"),
    "绕过": ("bypass",),
    "执行": ("execution",),
    "权限": ("permission", "privilege"),
    "敏感": ("sensitive",),
    "逻辑": ("logic",),
    "架构": ("architecture",),
    "版本": ("version",),
}


@dataclass
class QueryContext:
    """搜索时可见的"问题语义"，不含答案（target）本身，避免信息泄露。"""

    text: str = ""
    target_type: str | None = None
    entities: list[str] = field(default_factory=list)
    keywords: list[str] = field(default_factory=list)
    intent: str = ""

    def entity_ids(self) -> set[str]:
        ids = {e.strip().upper() for e in self.entities if e and e.strip()}
        ids.update(m.upper() for m in CVE_RE.findall(self.text))
        ids.update(m.upper() for m in CWE_RE.findall(self.text))
        return ids


def as_context(context: Any) -> QueryContext:
    if context is None:
        return QueryContext()
    if isinstance(context, QueryContext):
        return context
    if isinstance(context, dict):
        allowed = {k: v for k, v in context.items() if k in QueryContext.__dataclass_fields__}
        return QueryContext(**allowed)
    raise TypeError(f"不支持的 context 类型: {type(context)!r}")


# --------------------------------------------------------------------------- 文本
def tokenize_zh(text: str) -> list[str]:
    """连续中文串取 2~4 元 n-gram（不切词，避免删字破坏词形），过滤疑问词与含虚词的 n-gram。"""
    tokens: list[str] = []
    for run in re.findall(r"[\u4e00-\u9fff]+", text):
        for n in (4, 3, 2):
            for i in range(len(run) - n + 1):
                gram = run[i : i + n]
                if gram in ZH_STOP_BIGRAMS or any(c in ZH_NOISE_CHARS for c in gram):
                    continue
                tokens.append(gram)
    return tokens


def tokenize(text: str) -> list[str]:
    tokens: list[str] = []
    for m in TOKEN_RE.finditer(text.lower()):
        piece = m.group()
        if piece[0].isascii():
            if len(piece) <= 1 or piece in EN_STOP:
                continue
            tokens.append(piece)
        else:
            tokens.extend(tokenize_zh(piece))
    return tokens


def node_text(graph: GraphStore, node_id: str) -> str:
    node = graph.nodes[node_id]
    a = node.attrs
    if node.type == "CVE":
        return f"{node_id} {a.get('desc', '')}"
    if node.type == "CWE":
        return f"{node_id} {a.get('name', '')} {a.get('desc', '')}"
    if node.type == "PRODUCT":
        return f"{a.get('vendor', '')} {a.get('product', '')} " + " ".join(a.get("aliases", []) or [])
    if node.type == "VENDOR":
        return f"{a.get('name', '')} vendor"
    return f"{node_id} {a.get('name', '')}"


# --------------------------------------------------------------------------- 启发式
class Heuristic:
    name = "base"

    def score(self, graph: GraphStore, node_id: str, ctx: QueryContext) -> float:
        raise NotImplementedError

    def edge_score(self, graph: GraphStore, edge: Edge, ctx: QueryContext) -> float:
        """边的引导分（0-1），默认中性 0.5；MCTS rollout / GA 变异可用。"""
        return 0.5


class ZeroHeuristic(Heuristic):
    name = "zero"

    def score(self, graph: GraphStore, node_id: str, ctx: QueryContext) -> float:
        return 0.0


class SemanticHeuristic(Heuristic):
    name = "semantic"

    def __init__(self, w_text: float = 0.65, w_type: float = 0.25, w_entity: float = 0.10) -> None:
        self.w_text = w_text
        self.w_type = w_type
        self.w_entity = w_entity
        self._graph_id: int | None = None
        self._doc_tf: dict[str, Counter[str]] = {}
        self._doc_len: dict[str, float] = {}
        self._idf: dict[str, float] = {}
        self._q_key: tuple[Any, ...] | None = None
        self._q_vec: dict[str, float] = {}
        self._entity_ids: set[str] = set()
        self._scores: dict[str, float] = {}

    # ------------------------------------------------------------------ 索引
    def _ensure_index(self, graph: GraphStore) -> None:
        if self._graph_id == id(graph):
            return
        self._graph_id = id(graph)
        self._doc_tf.clear()
        self._doc_len.clear()
        self._idf.clear()
        df: Counter[str] = Counter()
        for node_id in graph.nodes:
            toks = tokenize(node_text(graph, node_id))
            tf = Counter(toks)
            self._doc_tf[node_id] = tf
            self._doc_len[node_id] = sum(tf.values())
            df.update(tf.keys())
        n = max(1, len(graph.nodes))
        self._idf = {t: math.log((n + 1) / (c + 1)) + 1.0 for t, c in df.items()}
        self._q_key = None
        self._scores.clear()

    def _query_vector(self, ctx: QueryContext) -> dict[str, float]:
        toks: list[str] = []
        toks.extend(tokenize(ctx.text))
        for kw in ctx.keywords:
            toks.extend(tokenize(kw))
        for zh, ens in SYNONYMS.items():
            if zh in ctx.text:
                toks.extend(ens)
        toks.extend(t.lower() for e in ctx.entities for t in tokenize(e))
        tf = Counter(toks)
        return {t: c * self._idf.get(t, math.log(len(self._doc_tf) + 1) + 1.0) for t, c in tf.items()}

    # ------------------------------------------------------------------ 打分
    def score(self, graph: GraphStore, node_id: str, ctx: QueryContext) -> float:
        self._ensure_index(graph)
        q_key = (
            id(graph),
            ctx.text,
            tuple(ctx.keywords),
            tuple(ctx.entities),
            ctx.target_type,
            ctx.intent,
        )
        if q_key != self._q_key:
            q_vec = self._query_vector(ctx)
            norm_q = math.sqrt(sum(v * v for v in q_vec.values())) or 1.0
            self._q_vec = {t: v / norm_q for t, v in q_vec.items()}
            self._entity_ids = ctx.entity_ids()
            self._q_key = q_key
            self._scores.clear()
        cached = self._scores.get(node_id)
        if cached is not None:
            return cached

        node = graph.nodes.get(node_id)
        if node is None:
            return 0.0

        # 文本相似度：仅对问题中出现的词累加（稀疏）
        tf = self._doc_tf.get(node_id, {})
        dot = 0.0
        for t, qv in self._q_vec.items():
            c = tf.get(t)
            if c:
                dot += qv * c * self._idf.get(t, 1.0)
        norm_d = math.sqrt(sum((c * self._idf.get(t, 1.0)) ** 2 for t, c in tf.items())) or 1.0
        text_sim = dot / norm_d

        type_match = 1.0 if (ctx.target_type and node.type == ctx.target_type) else 0.0
        entity_match = 1.0 if node_id.upper() in self._entity_ids else 0.0

        val = self.w_text * text_sim + self.w_type * type_match + self.w_entity * entity_match
        val = max(0.0, min(1.0, val))
        self._scores[node_id] = val
        return val

    def edge_score(self, graph: GraphStore, edge: Edge, ctx: QueryContext) -> float:
        """目标节点类型与问题期望一致、且目标节点语义更近的边得分更高。"""
        if ctx.target_type and edge.target in graph.nodes:
            ttype = graph.nodes[edge.target].type
            base = 0.7 if ttype == ctx.target_type else 0.3
        else:
            base = 0.5
        h = self.score(graph, edge.target, ctx) if edge.target in graph.nodes else 0.0
        return max(0.0, min(1.0, 0.5 * base + 0.5 * h))
