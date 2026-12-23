# vulnkg-qa

面向漏洞影响链分析的**知识图谱多跳推理系统**：《人工智能》期末课程论文配套实现。  
技术主线：知识图谱（CVE–CWE–CPE–KEV）+ 路径搜索（A\*/MCTS/GA）+ 本地 LLM（Qwen3）语义引导 + 小样本校准 + 对比式检索增强的幻觉抑制。

## 当前进度

**M0 仓库骨架（本次完成）**

- [x] 项目结构、`config.toml`、`requirements.txt`、`.gitignore`
- [x] `src/llm/client.py`：Ollama `/api/chat` 客户端（关思考、JSON 模式、校验重试、耗时统计）
- [x] `src/llm/prompts.py`：查询解析 / 证据约束回答的提示词与 few-shot
- [x] `src/reasoning/query_parser.py`：LLM 查询解析 + 规则基线 + 失败回退
- [x] `src/reasoning/verifier.py`：答案实体级落证校验（CVE / CWE / 版本号必须在证据中出现）
- [x] `src/kg/schema.py`、`src/kg/store.py`：图谱 schema 与内存图存储（JSON 持久化）
- [x] `src/search/base.py`、`baselines.py`：搜索接口 + BFS 基线；A\*/MCTS/GA 为占位
- [x] `scripts/smoke_llm.py`、`tests/`（20 个离线单测）

**后续里程碑**

- [ ] **M1 建图**：下载并解析 CVE List V5 / CWE / CPE / NVD / CISA KEV，生成 `data/processed/kg.json` 与建图统计
- [ ] **M2 搜索**：A\*（启发项 = 问题—节点语义相似度）、MCTS、GA 及消融开关；BFS/DFS 基线
- [ ] **M3 管线与系统**：对比式检索增强、小样本校准、FastAPI + 前端（推理路径子图高亮）、拒答策略
- [ ] **M4 评测与论文**：自动生成 100 道多跳题；6 组实验、图表、论文与 1 分钟视频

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
```

## 目录结构

```
vulnkg-qa/
├── config.toml                 # LLM / 路径 / 搜索超参数
├── requirements.txt            # M0 仅标准库；后续包见文件内注释
├── scripts/
│   └── smoke_llm.py            # Ollama + 查询解析冒烟测试
├── src/
│   ├── config.py
│   ├── llm/
│   │   ├── client.py           # OllamaClient（think=false / JSON / 重试）
│   │   └── prompts.py          # 提示词 + few-shot
│   ├── reasoning/
│   │   ├── query_parser.py     # 查询解析（LLM + 规则回退）
│   │   └── verifier.py         # 实体级落证校验
│   ├── kg/
│   │   ├── schema.py           # 节点/关系类型
│   │   └── store.py            # GraphStore（内存图 + JSON 读写）
│   ├── search/
│   │   ├── base.py             # SearchStrategy / Path / SearchResult
│   │   ├── baselines.py        # BFS（已实现）/ DFS（占位）
│   │   ├── a_star.py           # 占位（M2）
│   │   ├── mcts.py             # 占位（M2）
│   │   └── ga.py               # 占位（M2）
│   ├── eval/metrics.py         # 评测指标
│   └── api/app.py              # FastAPI 入口占位（M3）
├── tests/                      # 离线单元测试（unittest，无需第三方包）
├── data/{raw,processed,eval}/  # 数据目录（raw/processed 不入库）
└── results/                    # 实验结果与图表（不入库）
```

## 设计约定

- **本地模型**：主模型 `qwen3:8b`、对照模型 `qwen3:4b`（Q4_K_M，RTX 4060 Laptop 8GB 实测 8b 占 5.57GB 显存）；请求固定 `think=false`、`num_ctx=4096`、`temperature=0`。切换 4b/8b 会重新加载模型，实验脚本按模型分批运行。
- **分工**：多跳路径搜索由 A\*/MCTS/GA 负责，LLM 只做查询解析、语义引导、受约束生成；事实实体的最终检查交给 `verifier.py`。
- **可复现**：所有随机过程固定种子；实验以脚本输出 `results/*.json`、`results/figures/*.png`。

## 数据来源（M1 使用，均公开）

- CVE List V5（`CVEProject/cvelistV5`）
- CWE 层级与弱点描述（MITRE）
- CPE 字典（NIST）
- NVD（CVSS 等字段补充）
- CISA KEV 已知被利用漏洞目录

## 论文与投稿

- 拟投期刊（待定）：《计算机工程与应用》/《计算机应用研究》；安全方向可选《信息网络安全》。按目标刊模板排版，参考文献用 GB/T 7714。
