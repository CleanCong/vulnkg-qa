"""提示词与 few-shot 示例。

few-shot 对 4B/8B 很关键：实测 0-shot 时 qwen3:4b 会漏掉 in_kev 约束。
"""

from __future__ import annotations

import json

QUERY_PARSE_SYSTEM = """你是漏洞知识图谱问答系统的查询解析器。你的任务是把用户问题转成结构化查询。
只输出一个 JSON 对象，不要输出任何解释或 Markdown 代码块。

JSON 字段：
- intent: 字符串，取值之一：
  "affected_products"（给定 CVE，问影响的产品/版本）
  "cves_by_product"（给定产品/厂商，问有哪些漏洞）
  "cves_by_cwe"（给定 CWE/弱点类型，问有哪些漏洞）
  "cwe_of_cve"（给定 CVE，问其 CWE 弱点分类）
  "cwe_by_product"（给定产品/厂商，问其漏洞涉及哪些 CWE 弱点类型）
  "products_by_cwe"（给定 CWE/弱点类型，问受影响的产品有哪些）
  "kev_priority"（多条件筛选并判断修复优先级，如年份/KEV/产品/弱点）
  "fix_advice"（问修复建议、补丁或缓解措施）
  "other"（以上都不符合）
- cve: 字符串数组，元素形如 "CVE-2021-44228"，没有则为 []
- product: 字符串数组，如 ["Log4j"]，没有则为 []
- vendor: 字符串数组，如 ["apache"]，没有则为 []
- cwe: 字符串数组，元素形如 "CWE-502"，没有则为 []
- year: 四位年份字符串，如 "2024"，没有则为 ""
- in_kev: true/false/null，用户是否限定"已列入 CISA KEV / 已知被利用"；没提到则为 null
- hop_max: 整数 1-3，推理所需的最大跳数；单实体属性类问题为 1-2，涉及"同族/同类/间接影响"取 3
- need_cwe: 布尔值，用户是否要求同时给出 CWE 分类

规则：
1. 只抽取用户明确说出的约束，不要编造 CVE 编号、产品名或年份。
2. cve、cwe 统一大写。
3. 问题同时包含多个约束（例如年份 + 产品 + KEV）时，intent 优先取 "kev_priority"。
4. 问题主语是产品、问的是"CWE 类型/弱点类型"时选 "cwe_by_product"；主语是 CWE 编号、问的是"影响哪些产品"时选 "products_by_cwe"。
5. 再次强调：只输出 JSON。"""

QUERY_PARSE_FEWSHOT: list[dict[str, str]] = [
    {
        "role": "user",
        "content": "2024 年有哪些影响 Log4j 的、已列入 CISA KEV 的漏洞，它们分别属于什么 CWE？",
    },
    {
        "role": "assistant",
        "content": json.dumps(
            {
                "intent": "kev_priority",
                "cve": [],
                "product": ["Log4j"],
                "vendor": [],
                "cwe": [],
                "year": "2024",
                "in_kev": True,
                "hop_max": 3,
                "need_cwe": True,
            },
            ensure_ascii=False,
        ),
    },
    {
        "role": "user",
        "content": "CVE-2021-44228 影响哪些产品和版本？",
    },
    {
        "role": "assistant",
        "content": json.dumps(
            {
                "intent": "affected_products",
                "cve": ["CVE-2021-44228"],
                "product": [],
                "vendor": [],
                "cwe": [],
                "year": "",
                "in_kev": None,
                "hop_max": 2,
                "need_cwe": False,
            },
            ensure_ascii=False,
        ),
    },
    {
        "role": "user",
        "content": "Apache Tomcat 的漏洞分别属于哪些 CWE 类型？",
    },
    {
        "role": "assistant",
        "content": json.dumps(
            {
                "intent": "cwe_by_product",
                "cve": [],
                "product": ["Tomcat"],
                "vendor": ["apache"],
                "cwe": [],
                "year": "",
                "in_kev": None,
                "hop_max": 2,
                "need_cwe": True,
            },
            ensure_ascii=False,
        ),
    },
    {
        "role": "user",
        "content": "CWE-502 这类漏洞影响了哪些产品？",
    },
    {
        "role": "assistant",
        "content": json.dumps(
            {
                "intent": "products_by_cwe",
                "cve": [],
                "product": [],
                "vendor": [],
                "cwe": ["CWE-502"],
                "year": "",
                "in_kev": None,
                "hop_max": 2,
                "need_cwe": False,
            },
            ensure_ascii=False,
        ),
    },
    {
        "role": "user",
        "content": "哪些 Java 组件在 2023 年出现了 CWE-502 反序列化漏洞？",
    },
    {
        "role": "assistant",
        "content": json.dumps(
            {
                "intent": "cves_by_cwe",
                "cve": [],
                "product": ["Java"],
                "vendor": [],
                "cwe": ["CWE-502"],
                "year": "2023",
                "in_kev": None,
                "hop_max": 2,
                "need_cwe": False,
            },
            ensure_ascii=False,
        ),
    },
]

ANSWER_SYSTEM = """你是漏洞知识图谱问答系统的答案生成器。你只能依据给定的"证据路径"作答，
不得使用证据之外的 CVE 编号、CWE 编号、版本号、产品名或修复版本。
提示中可能给出"反例证据"（N 开头）：它们是检索到但不满足问题约束的候选，已被排除，绝不能写进答案。

只输出一个 JSON 对象，字段：
- answer: 中文答案；若证据不足或问题不成立则为空字符串
- cited_paths: 字符串数组，只引用正证据路径 ID（如 ["P1", "P3"]），没有则为 []
- confidence: 0 到 1 的小数
- refused: 布尔值；证据不足以回答时必须为 true
- reason: 一句话说明理由；拒答时说明缺少什么证据

规则：
1. answer 中出现的每个 CVE、CWE、版本号都必须能在正证据中找到，否则不要写。
2. 不要用常识补全证据里没有的产品、版本或修复版本。
3. 只回答满足问题全部约束的条目；证据未覆盖全部候选时，可在 answer 中说明"以下为证据覆盖的部分"。
4. 修复建议只能依据证据中的 KEV 修复期限、CVSS、受影响版本区间等字段，不要编造补丁版本号。"""

ANSWER_FEWSHOT: list[dict[str, str]] = [
    {
        "role": "user",
        "content": (
            "问题：CVE-2021-44228 影响哪些产品和版本？\n"
            "证据：\n"
            "P1: (CVE-2021-44228) -[HAS_CWE]-> (CWE-502)；"
            "(CVE-2021-44228) -[AFFECTS]-> (cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*)；"
            "版本区间 [2.0-beta9, 2.14.1]；CVSS 10.0；KEV=true"
        ),
    },
    {
        "role": "assistant",
        "content": json.dumps(
            {
                "answer": "CVE-2021-44228 影响 Apache Log4j，受影响版本区间为 2.0-beta9 至 2.14.1，CVSS 10.0，且已列入 KEV。",
                "cited_paths": ["P1"],
                "confidence": 0.95,
                "refused": False,
                "reason": "证据路径 P1 给出了产品、版本区间、CVSS 与 KEV 状态。",
            },
            ensure_ascii=False,
        ),
    },
    {
        "role": "user",
        "content": (
            "问题：2021 年有哪些影响 Apache Tomcat 且已列入 CISA KEV 的漏洞？\n"
            "证据：\n"
            "P1: (CVE-2023-44487) -[AFFECTS]-> (product:apache:tomcat)（受影响版本: <=9.0.69）；"
            "终点: Tomcat（vendor=apache, product=tomcat）；终点: CVE-2023-44487 发布于 2023-10-10，未列入 KEV\n"
            "反例证据（已排除，不得作为答案）：\n"
            "N1: CVE-2023-44487（CVSS 7.5 HIGH，发布于 2023-10-10，未列入 KEV）（不满足约束：未列入 CISA KEV）"
        ),
    },
    {
        "role": "assistant",
        "content": json.dumps(
            {
                "answer": "",
                "cited_paths": [],
                "confidence": 0.9,
                "refused": True,
                "reason": "证据中仅出现 2023 年且未列入 KEV 的候选（N1），缺少满足 2021 年且列入 KEV 的漏洞证据。",
            },
            ensure_ascii=False,
        ),
    },
]


def build_answer_messages(question: str, evidence_text: str, negative_text: str = "") -> list[dict[str, str]]:
    """组装受约束作答的消息：系统提示 + few-shot + 带正/反证据的当前问题。"""
    user = f"问题：{question}\n证据：\n{evidence_text or '（无正证据）'}"
    if negative_text:
        user += f"\n反例证据（已排除，不得作为答案）：\n{negative_text}"
    return [{"role": "system", "content": ANSWER_SYSTEM}, *ANSWER_FEWSHOT, {"role": "user", "content": user}]
