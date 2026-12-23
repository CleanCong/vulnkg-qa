"""HTTP 服务入口（M3）：FastAPI + 单页前端。

运行：
    uvicorn src.api.app:app --host 127.0.0.1 --port 8000
或：
    python scripts/serve.py
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from src.config import load_config
from src.kg.store import GraphStore
from src.llm.client import OllamaClient
from src.pipeline import PipelineConfig, VulnKGPipeline

STATIC_DIR = Path(__file__).resolve().parent / "static"

EXAMPLES = [
    "CVE-2023-27524 影响了哪些产品？",
    "CVE-2023-44487 相关的 CWE 是什么？",
    "Apache Tomcat 有哪些已列入 CISA KEV 的漏洞？",
    "2024 年有哪些影响 apache 的、已列入 CISA KEV 的漏洞？",
    "CWE-502 这类漏洞影响了哪些产品？",
    "给 CVE-2023-46604 的修复建议是什么？",
]


class QueryRequest(BaseModel):
    question: str = Field(..., min_length=1, max_length=600)
    strategy: str | None = None
    use_llm: bool = True
    model: str | None = None
    max_evidence: int | None = Field(default=None, ge=1, le=30)


def create_app(pipeline: VulnKGPipeline | None = None, config_path: str | None = None) -> FastAPI:
    app = FastAPI(
        title="vulnkg-qa",
        version="0.3.0",
        description="漏洞情报知识图谱多跳推理问答系统（知识图谱 + 路径搜索 + 本地 Qwen3 + 实体落证校验）",
    )
    state: dict[str, Any] = {"pipeline": pipeline, "config_path": config_path}

    def get_pipeline() -> VulnKGPipeline:
        if state["pipeline"] is None:
            cfg = load_config(state["config_path"])
            kg_path = cfg.paths.processed / "kg.json"
            if not kg_path.exists():
                raise HTTPException(status_code=503, detail="知识图谱尚未构建：请先运行 scripts/download_nvd.py 与 scripts/build_kg.py")
            graph = GraphStore.load(kg_path)
            llm = OllamaClient(cfg.llm)
            pcfg = PipelineConfig(
                default_strategy="astar",
                max_expansions=cfg.search.max_expansions,
                mcts_simulations=cfg.search.mcts_simulations,
                ga_population=cfg.search.ga_population,
                ga_generations=cfg.search.ga_generations,
            )
            state["pipeline"] = VulnKGPipeline(graph, llm, pcfg)
            state["cfg"] = cfg
        return state["pipeline"]

    @app.get("/health")
    def health() -> dict[str, Any]:
        p = get_pipeline()
        llm_info: dict[str, Any] = {"available": False, "models": []}
        if p.llm is not None:
            try:
                llm_info["available"] = p.llm.is_available(timeout_s=1.5)
                if llm_info["available"]:
                    llm_info["models"] = p.llm.list_models()
            except Exception:  # noqa: BLE001
                llm_info["available"] = False
        return {
            "status": "ok",
            "stage": "M3",
            "graph": {"nodes": p.graph.num_nodes, "edges": p.graph.num_edges},
            "llm": llm_info,
            "strategies": p.strategy_names(),
            "default_strategy": p.config.default_strategy,
        }

    @app.get("/api/examples")
    def examples() -> dict[str, Any]:
        return {"examples": EXAMPLES}

    @app.post("/api/query")
    def query(req: QueryRequest) -> dict[str, Any]:
        p = get_pipeline()
        question = req.question.strip()
        if not question:
            raise HTTPException(status_code=400, detail="问题不能为空")
        try:
            return p.answer(
                question,
                strategy=req.strategy,
                use_llm=req.use_llm,
                model=req.model,
                max_evidence=req.max_evidence,
            )
        except HTTPException:
            raise
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=500, detail=f"管线执行失败: {exc}") from exc

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

        @app.get("/")
        def index() -> FileResponse:
            return FileResponse(str(STATIC_DIR / "index.html"))

    return app


app = create_app()
