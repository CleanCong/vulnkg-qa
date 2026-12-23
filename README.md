# vulnkg-qa

面向漏洞影响链分析的**知识图谱多跳推理系统**：《人工智能》期末课程论文配套实现。  
技术主线：知识图谱（CVE–CWE–CPE–KEV）+ 路径搜索（A\*/MCTS/GA）+ 本地 LLM（Qwen3）语义引导 + 小样本校准 + 对比式检索增强的幻觉抑制。

## 当前进度

**M0 仓库骨架（已完成）**

- [x] 项目结构、`config.toml`、`requirements.txt`、`.gitignore`
- [x] `src/llm/client.py`：Ollama `/api/chat` 客户端（关思考、JSON 模式、校验重试、耗时统计）
- [x] `src/llm/prompts.py`：查询解析 / 证据约束回答的提示词与 few-shot
- [x] `src/reasoning/query_parser.py`：LLM 查询解析 + 规则基线 + 失败回退
- [x] `src/reasoning/verifier.py`：答案实体级落证校验（CVE / CWE / 版本号必须在证据中出现）
- [x] `src/kg/schema.py`、`src/kg/store.py`：图谱 schema 与内存图存储（JSON 持久化）
- [x] `src/search/base.py`、`baselines.py`：搜索接口 + BFS 基线；A\*/MCTS/GA 为占位
- [x] `scripts/smoke_llm.py`、`tests/`（91 个离线单测）

**M1 建图（已完成）**

- [x] `scripts/download_nvd.py`：NVD API 2.0 按 vendor × 120 天窗口拉取（5 厂商 × 7 窗口，限速 + 缓存）
- [x] `scripts/build_kg.py`：解析 NVD + CISA KEV + MITRE CWE XML → `data/processed/kg.json`
- [x] 数据集：apache / redhat / jenkins / vmware / eclipse 五个厂商，2023-01-01–2024-12-31 发布
- [x] 规模：**1232 CVE / 824 产品 / 225 CWE / 124 厂商 / 1 KEV**，共 **2406 节点、4930 边**
- [x] `tests/test_build_kg.py`：合成样本验证解析、取 CWE 首选视图、KEV 边、统计

**M2 搜索（已完成）**

- [x] `src/search/base.py`：双向遍历（`fwd`/`rev`，记录在 `Path.directions`）、统一 `search(..., context=...)`
- [x] `src/search/baselines.py`：BFS + 带深度上限的 DFS
- [x] `src/search/heuristics.py`：`ZeroHeuristic`；`SemanticHeuristic`（TF-IDF 余弦 + 类型先验 + 实体匹配 + 中文安全术语同义词扩展，纯标准库）
- [x] `src/search/a_star.py`：f = g + w·(1−h)，w=0 退化为 UCS；同 f 时优先更深节点
- [x] `src/search/mcts.py`：UCT + 启发式 rollout，固定种子
- [x] `src/search/ga.py`：锦标赛 + 精英保留 + 公共节点交叉 + 4 种变异，固定种子
- [x] `src/search/hybrid.py`：A\* 候选 → GA 种子 → 组合寻优
- [x] `scripts/run_search_benchmark.py`：真实图谱 8 类任务 × 8 策略基准（80 题，seed=42）
- [x] `tests/test_search.py`（28 个用例）：路径、反向遍历、预算、确定性、启发式排序

**M2 基准结果（80 题：7 类结构化题 + 10 道 3 跳难例，`max_expansions=1000`，`max_paths=3`）**

| 策略 | 命中率 | 平均展开 | 中位展开 | 平均耗时 ms | P95 ms |
|---|---|---|---|---|---|
| bfs | 100% | 14.9 | 4 | 0.15 | 0.77 |
| dfs | 100% | 14.1 | 4 | 0.17 | 0.77 |
| ucs (A\*, w=0) | 100% | 17.7 | 5 | 0.27 | 1.32 |
| astar (w=1) | 100% | 13.0 | 4 | 0.26 | 1.45 |
| astar (w=2) | 100% | 12.9 | 4 | 0.24 | 1.28 |
| mcts (200 sims) | 100% | 50.4 | 29 | 0.79 | 2.04 |
| ga (32×30) | 98.8% | 960（适应度评估次数） | 960 | 6.01 | 8.65 |
| astar+ga | 100% | 972.4 | 965 | 6.35 | 10.69 |

语义打分预热（全图 1 次/题）均值 11.68 ms（耗时单列，不计入上表）。仅看 10 道 3 跳难例：BFS 平均展开 92.4，A\* 73.7（−20%）；其余 7 类题目标集合较大且只有 1–2 跳，BFS 顺序即近似最优，启发式收益有限；GA 单独使用有 1 题未命中且预算消耗远高于其他策略，A\*+GA 主要价值在于多候选路径而非提速。这些是 M4 论文"诚实结果"的直接素材。

**M3 管线与系统（已完成）**

- [x] `src/kg/linking.py`：CVE/CWE 精确链接 + 产品/厂商名规范化匹配（完全相等/子串/词集合 + 原文别名扫描兜底）
- [x] `src/reasoning/planner.py`：按意图生成执行计划（起点、目标类型、跳数、候选答案集、硬约束 year/in_kev/cwe）
- [x] `src/reasoning/evidence.py`：三元组证据、终点摘要、CVE 属性上下文（CVSS/CWE/KEV/版本区间）、**对比式反例证据**、前端子图
- [x] `src/reasoning/answerer.py`：Qwen3 受约束 JSON 作答（结构校验+重试）+ 无 LLM 时的模板兜底
- [x] `src/pipeline.py`：解析 → 链接 → 规划 → 路径搜索 → 证据+反例 → 受约束作答 → 实体落证 → 拒答策略，记录各阶段耗时/展开数/Token
- [x] `src/api/app.py`：FastAPI（`/health`、`/api/examples`、`/api/query`、`/` 单页前端）
- [x] `src/api/static/index.html`：单页前端（无外部依赖）——答案卡/置信度/引用、证据子图（按跳数分层、正向实线/反向虚线、路径高亮）、证据路径、反例证据、解析规划、诊断
- [x] `tests/test_pipeline.py`（23 个用例）+ `tests/test_api.py`（8 个用例）
- [x] `scripts/serve.py`、`scripts/smoke_pipeline.py`

**M3 实机冒烟（qwen3:8b，5 题全链路）**

| 问题 | 解析/链接 | 结果 | 落证 |
|---|---|---|---|
| CVE-2023-27524 影响了哪些产品？ | affected_products / CVE | Apache Superset，版本 `<=2.0.1`，CVSS 9.8，已列入 KEV | 通过 |
| CVE-2023-44487 相关的 CWE 是什么？ | cwe_of_cve / CVE | CWE-400 Uncontrolled Resource Consumption | 通过 |
| Apache Tomcat 有哪些已列入 CISA KEV 的漏洞？ | cves_by_product / product:apache:tomcat | CVE-2023-44487、CVE-2023-45648（含版本区间与 KEV 期限；3 条反例） | 通过 |
| 2024 年有哪些影响 apache 的、已列入 CISA KEV 的漏洞？ | kev_priority / **vendor:apache**（2 跳） | 6 条 2024 年 KEV 漏洞（hugegraph/ofbiz/http_server 等；3 条 2023 年反例） | 通过 |
| 给 CVE-2023-46604 的修复建议是什么？ | fix_advice / CVE | 受影响产品版本区间 + KEV 修复期限 2023-11-23 | 通过 |

- 单题耗时：解析约 2.2s（8b JSON）+ 搜索约 1ms–0.2s + 作答约 3.1s；`/api/query` 端到端约 5.3s（模型已热加载，43 tok/s）。
- 反例确实进入提示词：第 4 题给出 3 条 2023 年发布的相关 KEV 漏洞作为被排除候选，模型未误写进答案。
- 已知局限：规则回退解析不抽取产品/厂商（只用 LLM 路径能正确识别 "apache"→`vendor:apache`）；证据默认最多 12 条，列表类问题可能只覆盖前 12 个候选；无大模型时模板回答仅罗列证据端点，不做归纳。

**M3 管线**

```
问题 ──► 查询解析(LLM/规则回退) ──► 实体链接 ──► 执行规划(起点/目标类型/跳数/候选集/约束)
                                                     │
            ┌────────────────────────────────────────┘
            ▼
   路径搜索(A*/MCTS/GA/BFS/DFS 可切换) ──► 正证据(P1..Pk) + 对比式反例(N1..Nm)
                                               │
                                               ▼
                        Qwen3 受约束 JSON 作答 ──► 实体落证校验(verifier)
                                                     │
                        ┌────────────────────────────┴─────────────┐
                        ▼                                          ▼
                 通过：返回答案+引用+置信度            含未落证实体/证据不足：拒答
```

API：`GET /health`、`GET /api/examples`、`POST /api/query`（`question`、`strategy`、`use_llm`、`model`、`max_evidence`）、`GET /` 前端。

**后续里程碑**

- [ ] **M4 评测与论文**：自动生成 100 道多跳题；6 组实验、图表、论文与 1 分钟视频（含小样本置信度校准）



## 快速开始

环境要求：Python 3.11+（用到 `tomllib`），Windows / macOS / Linux 均可；M0 阶段**只依赖标准库**。

```bash
# 1. 确认本地 Ollama 在运行，且有 qwen3:8b 与 qwen3:4b
curl http://127.0.0.1:11434/api/tags

# 2. 冒烟测试：检查连接 + 用 3 个问题测查询解析
python scripts/smoke_llm.py
# 同时测 8b 与 4b（约 1-2 分钟，4b/8b 切换会重新加载模型）
python scripts/smoke_llm.py --both

# 3. 离线单元测试（不需要 Ollama）
python -m unittest discover -s tests -v

# 4. M1 建图（首次约 7 分钟：NVD 无 key 限速 5 req/30s；已下载的窗口会跳过）
python scripts/download_nvd.py
# 支持文件（CWE XML + KEV）需放在 data/raw/support/ 下：
#   cwec_latest.xml.zip  https://cwe.mitre.org/data/xml/cwec_latest.xml.zip
#   kev.json             https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
python scripts/build_kg.py          # -> data/processed/kg.json + kg_stats.json
python -m unittest discover -s tests   # 91 个离线单测

# 5. M3：启动 Web 服务（先在另一个终端确认 Ollama 在运行）
python scripts/serve.py --port 8000     # 浏览器打开 http://127.0.0.1:8000
# 或直接：uvicorn src.api.app:app --host 127.0.0.1 --port 8000
python scripts/smoke_pipeline.py        # 用 qwen3:8b 跑 5 题全链路冒烟（--no-llm 可离线）
```

## 图谱约定（M1）

节点：`CVE`（cvss/severity/in_kev/desc）、`CWE`（name/abstraction/desc）、`PRODUCT`（vendor/product/aliases）、`VENDOR`、`KEV`（单节点 `KEV:cisa`）。
关系：
| 关系 | 方向 | 说明 |
|---|---|---|
| `HAS_CWE` | CVE → CWE | NVD weaknesses 字段 |
| `AFFECTS` | CVE → PRODUCT | 边属性 `ranges` 记录受影响版本区间（如 `>=9.0.40,<9.0.69`） |
| `CHILD_OF` | CWE → CWE | 取 CWE-1000 视图的 `ChildOf`，自动补齐祖先链 |
| `PART_OF` | PRODUCT → VENDOR | |
| `IN_KEV` | CVE → KEV | 边属性含 `date_added`/`due_date`/`ransomware` |

`RELATED`（CVE↔CVE）已定义但 M1 默认不启用，避免同 CWE 下两两连边造成边数爆炸。

## 目录结构

```
vulnkg-qa/
├── config.toml                 # LLM / 路径 / 搜索超参数
├── requirements.txt            # M0 仅标准库；后续包见文件内注释
├── scripts/
│   ├── smoke_llm.py            # Ollama + 查询解析冒烟测试
│   ├── download_nvd.py         # M1：拉取 NVD CVE（分厂商 × 时间窗，缓存/限速）
│   ├── build_kg.py             # M1：NVD + KEV + CWE → kg.json / kg_stats.json
│   ├── run_search_benchmark.py # M2：8 类任务 × 8 策略基准 → results/search_benchmark.*
│   ├── serve.py                # M3：启动 uvicorn
│   └── smoke_pipeline.py       # M3：真实图谱+Qwen3 的 5 题全链路冒烟
├── src/
│   ├── config.py
│   ├── llm/
│   │   ├── client.py           # OllamaClient（think=false / JSON / 重试）
│   │   └── prompts.py          # 提示词 + few-shot
│   ├── reasoning/
│   │   ├── query_parser.py     # 查询解析（LLM + 规则回退）
│   │   ├── planner.py          # 执行规划（起点/目标类型/跳数/约束/候选集）
│   │   ├── evidence.py         # 证据三元组、正/反例证据、子图
│   │   ├── answerer.py         # 受约束作答（LLM JSON + 模板回退）
│   │   └── verifier.py         # 实体级落证校验
│   ├── pipeline.py             # 端到端管线编排
│   ├── kg/
│   │   ├── schema.py           # 节点/关系类型
│   │   ├── store.py            # GraphStore（内存图 + JSON 读写）
│   │   └── linking.py          # 实体链接（CVE/CWE/产品/厂商）
│   ├── search/
│   │   ├── base.py             # SearchStrategy / Path / SearchResult / 双向邻居遍历
│   │   ├── baselines.py        # BFS、带深度上限的 DFS
│   │   ├── heuristics.py       # ZeroHeuristic、SemanticHeuristic、QueryContext
│   │   ├── a_star.py           # A*（启发式加权）
│   │   ├── mcts.py             # UCT + 启发式 rollout
│   │   ├── ga.py               # 遗传算法路径搜索
│   │   └── hybrid.py           # A*+GA 混合
│   ├── eval/metrics.py         # 评测指标
│   └── api/
│       ├── app.py              # FastAPI（/health /api/examples /api/query /）
│       └── static/index.html   # 单页前端（零外部依赖）
├── tests/                      # 离线单元测试（unittest，无需第三方包）
├── data/{raw,processed,eval}/  # 数据目录（raw/processed 不入库）
└── results/                    # 实验结果与图表（不入库）
```

## 设计约定

- **本地模型**：主模型 `qwen3:8b`、对照模型 `qwen3:4b`（Q4_K_M，RTX 4060 Laptop 8GB 实测 8b 占 5.57GB 显存）；请求固定 `think=false`、`num_ctx=4096`、`temperature=0`。切换 4b/8b 会重新加载模型，实验脚本按模型分批运行。
- **分工**：多跳路径搜索由 A\*/MCTS/GA 负责，LLM 只做查询解析、语义引导、受约束生成；事实实体的最终检查交给 `verifier.py`。
- **可复现**：所有随机过程固定种子；实验以脚本输出 `results/*.json`、`results/figures/*.png`。

## 数据来源（M1 使用，均公开、可脚本复现）

实际采用（简化且字段更全）：

- **NVD API 2.0**（`services.nvd.nist.gov/rest/json/cves/2.0`）：CVE 记录、CVSS、`configurations.cpeMatch`（受影响产品与版本区间）、`weaknesses`（CWE）
- **CISA KEV**（`known_exploited_vulnerabilities.json`）：在野利用目录
- **MITRE CWE XML**（`cwec_latest.xml.zip`）：CWE 名称、抽象层级、父子关系

原计划中的 CVE List V5 / 独立 CPE 字典未单独下载：NVD API 返回的记录已包含 CVE 描述与 CPE 配置；独立 CPE 字典体积大且对本任务无额外增益。

抓取范围：`apache`、`redhat`、`jenkins`、`vmware`、`eclipse` 五个 CPE vendor 前缀，发布日期 2023-01-01 至 2024-12-31，`virtualMatchString=cpe:2.3:a:<vendor>`，共 35 个窗口（5 厂商 × 7 个 ≤120 天窗口），原始记录 1238 条、去重后 1232 个 CVE（6 条因跨厂商重复）。局限：KEV 目录共 1863 条，仅 21 条落入本数据集时间窗，因此 KEV 相关题量有限，适合做消融与案例，不适合作为主要评测维度。

## 论文与投稿

- 拟投期刊（待定）：《计算机工程与应用》/《计算机应用研究》；安全方向可选《信息网络安全》。按目标刊模板排版，参考文献用 GB/T 7714。
