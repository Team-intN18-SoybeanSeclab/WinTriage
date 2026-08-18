"""报告输出：控制台中文摘要 / JSON / 单文件 HTML（内联 CSS，无外部依赖）。"""
from __future__ import annotations

import html
import json
import socket
import time
from dataclasses import asdict
from datetime import datetime

from wintriage import __version__
from wintriage.core import MODULES, SEVERITIES, SEVERITY_LABEL, ModuleResult, severity_rank

# 控制台中证据/建议的最大展示长度
_CONSOLE_DETAIL_LIMIT = 400


def build_meta(start: float) -> dict:
    """报告元信息：工具名、版本、主机名、运行时间、耗时。"""
    return {
        "tool": "WinTriage",
        "version": __version__,
        "host": socket.gethostname(),
        "time": datetime.now().isoformat(sep=" ", timespec="seconds"),
        "elapsed_seconds": round(time.time() - start, 2),
    }


def severity_counts(results: list[ModuleResult]) -> dict:
    counts = {sev: 0 for sev in SEVERITIES}
    for res in results:
        for finding in res.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return counts


def exit_code(results: list[ModuleResult]) -> int:
    """退出码约定：有 high 返回 2，仅 medium/low 返回 1，干净返回 0。"""
    counts = severity_counts(results)
    if counts.get("high"):
        return 2
    if counts.get("medium") or counts.get("low"):
        return 1
    return 0


def _truncate(text: str, limit: int = _CONSOLE_DETAIL_LIMIT) -> str:
    text = text.replace("\r", "")
    return text if len(text) <= limit else text[:limit] + " ……"


def print_console(results: list[ModuleResult], meta: dict) -> None:
    """控制台摘要：按模块分节，高危置顶，末尾统计。"""
    line = "=" * 64
    print(line)
    print(f" WinTriage v{meta['version']} 巡检报告")
    print(f" 主机: {meta['host']}    时间: {meta['time']}    耗时: {meta['elapsed_seconds']}s")
    print(line)

    for res in results:
        desc = MODULES.get(res.module, "")
        print(f"\n【{res.module}】{desc}")
        status_note = f" — {res.note}" if res.note else ""
        print(f"  状态: {res.status}{status_note}")
        if res.stats:
            stats = ", ".join(f"{k}={v}" for k, v in res.stats.items())
            print(f"  统计: {_truncate(stats, 240)}")
        # 高危置顶：按严重度排序输出
        for finding in sorted(res.findings,
                              key=lambda f: severity_rank(f.severity)):
            label = SEVERITY_LABEL.get(finding.severity, finding.severity)
            print(f"  [{label}] {finding.title}")
            print(f"      证据: {_truncate(finding.detail)}")
            print(f"      建议: {_truncate(finding.suggestion, 200)}")
        if res.status == "ok" and not res.findings:
            print("  （无发现）")

    counts = severity_counts(results)
    status_counter: dict[str, int] = {}
    for res in results:
        status_counter[res.status] = status_counter.get(res.status, 0) + 1
    print("\n" + "-" * 64)
    print(" 总计: " + " | ".join(f"{SEVERITY_LABEL[s]} {counts[s]}" for s in SEVERITIES))
    print(" 模块状态: " + ", ".join(f"{k}×{v}" for k, v in sorted(status_counter.items())))
    print("-" * 64)


def write_json(results: list[ModuleResult], meta: dict, path: str) -> None:
    """JSON 报告：元信息 + 全部 ModuleResult 序列化。"""
    doc = dict(meta)
    doc["severity_counts"] = severity_counts(results)
    doc["exit_code"] = exit_code(results)
    doc["results"] = [asdict(res) for res in results]
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, ensure_ascii=False, indent=2)


_SEV_COLOR = {
    "high": "#d32f2f",
    "medium": "#f57c00",
    "low": "#8d9e63",
    "info": "#1976d2",
}


def write_html(results: list[ModuleResult], meta: dict, path: str) -> None:
    """单文件 HTML 报告：汇总卡片 + 按模块折叠的 finding 表格。"""
    counts = severity_counts(results)
    esc = html.escape

    cards = "".join(
        f'<div class="card" style="border-top-color:{_SEV_COLOR[sev]}">'
        f'<div class="num">{counts[sev]}</div>'
        f'<div class="cap">{esc(SEVERITY_LABEL[sev])}</div></div>'
        for sev in SEVERITIES)

    sections = []
    for res in results:
        desc = esc(MODULES.get(res.module, ""))
        note = f"（{esc(res.note)}）" if res.note else ""
        stats = ""
        if res.stats:
            stats = "<p class=stats>统计: " + esc(
                ", ".join(f"{k}={v}" for k, v in res.stats.items())) + "</p>"
        if res.findings:
            rows = []
            for f in sorted(res.findings, key=lambda x: severity_rank(x.severity)):
                label = esc(SEVERITY_LABEL.get(f.severity, f.severity))
                color = _SEV_COLOR.get(f.severity, "#666")
                rows.append(
                    "<tr>"
                    f'<td><span class="badge" style="background:{color}">{label}</span></td>'
                    f"<td>{esc(f.title)}</td>"
                    f"<td><pre>{esc(f.detail)}</pre></td>"
                    f"<td>{esc(f.suggestion)}</td>"
                    "</tr>")
            table = ("<table><thead><tr><th>严重度</th><th>标题</th>"
                     "<th>证据</th><th>建议</th></tr></thead>"
                     "<tbody>" + "".join(rows) + "</tbody></table>")
        else:
            table = "<p class=empty>无发现</p>"
        sections.append(
            f"<details open><summary>[{esc(res.module)}] {desc} — "
            f"状态 {esc(res.status)}{note}，发现 {len(res.findings)} 条</summary>"
            f"{stats}{table}</details>")

    page = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>WinTriage 巡检报告 - {esc(meta['host'])}</title>
<style>
body {{ font-family: "Microsoft YaHei", "Segoe UI", sans-serif; margin: 24px;
       background: #f5f6f8; color: #222; }}
h1 {{ font-size: 22px; margin-bottom: 4px; }}
.meta {{ color: #666; font-size: 13px; margin-bottom: 16px; }}
.cards {{ display: flex; gap: 12px; margin-bottom: 20px; }}
.card {{ background: #fff; border-top: 4px solid #999; border-radius: 6px;
        padding: 12px 24px; text-align: center; box-shadow: 0 1px 3px rgba(0,0,0,.1); }}
.card .num {{ font-size: 26px; font-weight: 700; }}
.card .cap {{ font-size: 13px; color: #555; }}
details {{ background: #fff; border-radius: 6px; margin-bottom: 12px;
          padding: 10px 14px; box-shadow: 0 1px 3px rgba(0,0,0,.08); }}
summary {{ font-weight: 600; cursor: pointer; }}
table {{ border-collapse: collapse; width: 100%; margin-top: 10px; font-size: 13px; }}
th, td {{ border: 1px solid #e0e0e0; padding: 6px 8px; text-align: left;
         vertical-align: top; }}
th {{ background: #fafafa; }}
td pre {{ margin: 0; white-space: pre-wrap; word-break: break-all;
         font-family: Consolas, monospace; font-size: 12px; }}
.badge {{ color: #fff; border-radius: 4px; padding: 2px 8px; font-size: 12px; }}
.stats {{ color: #777; font-size: 12px; }}
.empty {{ color: #4caf50; }}
footer {{ color: #888; font-size: 12px; margin-top: 20px; }}
</style>
</head>
<body>
<h1>WinTriage 巡检报告</h1>
<div class="meta">主机: {esc(meta['host'])} ｜ 时间: {esc(meta['time'])}
｜ 耗时: {meta['elapsed_seconds']}s</div>
<div class="cards">{cards}</div>
{''.join(sections)}
<footer>由 WinTriage v{esc(meta['version'])} 生成 ｜ 主机 {esc(meta['host'])}
｜ {esc(meta['time'])} ｜ 仅限授权场景使用</footer>
</body>
</html>
"""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(page)
