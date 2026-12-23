"""HTTP 服务入口（M3 实现，当前为占位）。

安装 requirements.txt 后运行：
    uvicorn src.api.app:app --host 127.0.0.1 --port 8000
未安装 fastapi 时本模块仍可被安全导入（app 为 None）。
"""

from __future__ import annotations

try:  # pragma: no cover - 依赖 fastapi，M3 再安装
    from fastapi import FastAPI
except ImportError:  # pragma: no cover
    FastAPI = None  # type: ignore[assignment]

if FastAPI is not None:  # pragma: no cover
    app = FastAPI(title="vulnkg-qa", version="0.1.0")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "stage": "M0-scaffold"}

else:
    app = None
