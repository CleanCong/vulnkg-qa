"""M1: 从 NVD API 2.0 拉取指定厂商 2023-2024 年的 CVE 记录（带缓存与限速）。

用法:
    python scripts/download_nvd.py            # 全量（缺失的才拉）
    python scripts/download_nvd.py --dry-run  # 只打印计划
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW_NVD = ROOT / "data" / "raw" / "nvd"

BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
# 与 KEV 数据对齐：Java 生态主流厂商
VENDORS = ["apache", "redhat", "jenkins", "vmware", "eclipse"]
DATE_START = date(2023, 1, 1)
DATE_END = date(2024, 12, 31)
WINDOW_DAYS = 120          # NVD API 2.0 单次日期跨度上限
RESULTS_PER_PAGE = 2000    # 单页最大
SLEEP_BETWEEN_REQUESTS = 6.0  # 无 API key: 5 req / 30s，留余量


def build_windows() -> list[tuple[date, date]]:
    windows: list[tuple[date, date]] = []
    start = DATE_START
    while start <= DATE_END:
        end = min(start + timedelta(days=WINDOW_DAYS - 1), DATE_END)
        windows.append((start, end))
        start = end + timedelta(days=1)
    return windows


def fetch_json(url: str, timeout: int = 90, max_retries: int = 4) -> dict:
    last_err: Exception | None = None
    for attempt in range(1, max_retries + 1):
        req = urllib.request.Request(url, headers={"User-Agent": "vulnkg-qa/0.1 (research)"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:  # 403/429/503 常见于限速
            last_err = e
            wait = 20 * attempt if e.code in (403, 429, 503) else 5 * attempt
            print(f"  HTTP {e.code}（第 {attempt} 次），等待 {wait}s ...", flush=True)
            time.sleep(wait)
        except (urllib.error.URLError, TimeoutError) as e:
            last_err = e
            print(f"  网络错误 {e}（第 {attempt} 次），等待 {8 * attempt}s ...", flush=True)
            time.sleep(8 * attempt)
    raise RuntimeError(f"请求失败: {url}") from last_err


def fetch_window(vendor: str, start: date, end: date) -> dict:
    """拉取单个 vendor × window 的全部记录（自动翻页）。"""
    all_vulns: list[dict] = []
    total = None
    start_index = 0
    while True:
        params = {
            "virtualMatchString": f"cpe:2.3:a:{vendor}",
            "pubStartDate": f"{start.isoformat()}T00:00:00.000",
            "pubEndDate": f"{end.isoformat()}T23:59:59.999",
            "resultsPerPage": RESULTS_PER_PAGE,
            "startIndex": start_index,
        }
        url = BASE_URL + "?" + urllib.parse.urlencode(params)
        data = fetch_json(url)
        page = data.get("vulnerabilities", [])
        total = data.get("totalResults", 0)
        all_vulns.extend(page)
        start_index += len(page)
        if not page or start_index >= total:
            break
        print(f"    翻页 {start_index}/{total}", flush=True)
        time.sleep(SLEEP_BETWEEN_REQUESTS)
    return {
        "vendor_filter": f"cpe:2.3:a:{vendor}",
        "window": [start.isoformat(), end.isoformat()],
        "totalResults": total,
        "vulnerabilities": all_vulns,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    RAW_NVD.mkdir(parents=True, exist_ok=True)
    windows = build_windows()
    plan = [(v, s, e) for v in VENDORS for s, e in windows]
    pending = [
        (v, s, e)
        for v, s, e in plan
        if not (RAW_NVD / f"{v}_{s.isoformat()}_{e.isoformat()}.json").exists()
    ]
    print(f"厂商 {len(VENDORS)} 个 × 时间窗 {len(windows)} 个 = {len(plan)} 个任务，待拉取 {len(pending)} 个", flush=True)
    if args.dry_run:
        for v, s, e in pending:
            print(f"  {v} {s} ~ {e}")
        return 0

    for i, (vendor, start, end) in enumerate(pending, 1):
        out = RAW_NVD / f"{vendor}_{start.isoformat()}_{end.isoformat()}.json"
        print(f"[{i}/{len(pending)}] {vendor} {start}~{end} ...", flush=True)
        payload = fetch_window(vendor, start, end)
        out.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        print(f"    -> {out.name}: totalResults={payload['totalResults']} saved={len(payload['vulnerabilities'])}", flush=True)
        if i < len(pending):
            time.sleep(SLEEP_BETWEEN_REQUESTS)
    print("DONE", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
