"""进程-网络关联分析：按 PID 关联进程与 TCP 连接，识别可疑外联与监听。

数据采集为两次 PowerShell 调用（JSON 输出）：
- Get-CimInstance Win32_Process
- Get-NetTCPConnection
"""
from __future__ import annotations

import os

from wintriage.core import ModuleResult
from wintriage import util

# 常见监听端口白名单（LISTENING 且进程路径在用户目录时才判定）
LISTEN_PORT_WHITELIST = {80, 443, 445, 3389, 135, 136, 137, 138, 139}

# 无 ExecutablePath 但属正常的系统/受保护进程（普通权限拿不到其路径，避免误报）
KNOWN_PATHLESS_PROCESSES = {
    "system idle process", "system", "registry", "memory compression",
    "secure system", "msmpeng.exe",
}

# 不计入"外联"的地址
_NON_OUTBOUND_ADDRS = {"", "-", "127.0.0.1", "::1", "0.0.0.0", "::"}

# info 汇总中每个进程最多列出的远端端点数
MAX_ENDPOINTS_PER_PROC = 20


def run(ctx: dict) -> ModuleResult:
    result = ModuleResult(module="procnet")
    try:
        procs = util.powershell_json(
            "Get-CimInstance Win32_Process | Select-Object "
            "Name,ProcessId,ParentProcessId,ExecutablePath,CommandLine")
        conns = util.powershell_json(
            "Get-NetTCPConnection | Select-Object "
            "LocalPort,RemoteAddress,RemotePort,"
            "@{n='State';e={$_.State.ToString()}},OwningProcess")
    except RuntimeError as exc:
        result.status = "error"
        result.note = f"进程/网络数据采集失败: {exc}"
        return result

    proc_by_pid = {int(p.get("ProcessId") or -1): p for p in procs}

    # PID -> 外联(ESTABLISHED 且非本机)端点集合 / 监听端口集合
    outbound: dict[int, set[str]] = {}
    listening: dict[int, set[int]] = {}
    for c in conns:
        try:
            pid = int(c.get("OwningProcess"))
        except (TypeError, ValueError):
            continue
        state = str(c.get("State", ""))
        remote = str(c.get("RemoteAddress", "") or "")
        if state == "Established" and remote not in _NON_OUTBOUND_ADDRS:
            outbound.setdefault(pid, set()).add(f"{remote}:{c.get('RemotePort')}")
        elif state == "Listen":
            try:
                listening.setdefault(pid, set()).add(int(c.get("LocalPort")))
            except (TypeError, ValueError):
                pass

    for proc in procs:
        pid = int(proc.get("ProcessId") or -1)
        name = str(proc.get("Name") or "?")
        path = proc.get("ExecutablePath") or ""
        cmdline = proc.get("CommandLine") or ""
        outs = sorted(outbound.get(pid, ()))
        listens = sorted(listening.get(pid, ()))
        base = f"进程: {name} (PID {pid})\n路径: {path or '(无)'}\n命令行: {cmdline or '(无)'}"

        # high：可疑命令行模式
        hits = util.match_suspicious_cmdline(cmdline)
        if hits:
            result.add(
                "high",
                f"可疑命令行进程: {name} (PID {pid})",
                base + f"\n命中规则: {'; '.join(hits)}",
                "立即核对进程来源；确认恶意后结束进程、隔离文件并排查持久化入口",
            )
            continue

        # high：进程位于 Temp/AppData/Public 等目录且存在 ESTABLISHED 外联
        if outs and util.is_user_writable_path(path):
            result.add(
                "high",
                f"高风险目录进程存在外联: {name} (PID {pid})",
                base + f"\n外联端点: {', '.join(outs[:MAX_ENDPOINTS_PER_PROC])}",
                "临时/用户目录下的程序通常不应联网，建议隔离文件并做病毒扫描",
            )
            continue

        # medium：无 ExecutablePath（可能已自删除）且存在外联
        if outs and not path and name.lower() not in KNOWN_PATHLESS_PROCESSES:
            result.add(
                "medium",
                f"无可执行文件路径的进程存在外联: {name} (PID {pid})",
                base + f"\n外联端点: {', '.join(outs[:MAX_ENDPOINTS_PER_PROC])}"
                "\n（普通权限下部分系统进程路径不可见，需结合进程名人工判断）",
                "用管理员权限复跑确认路径；若确实无镜像文件，按自删除木马处置",
            )

        # medium：LISTENING 于非常用端口且进程路径在用户目录
        odd_ports = [p for p in listens if p not in LISTEN_PORT_WHITELIST]
        if odd_ports and util.is_user_dir_path(path):
            result.add(
                "medium",
                f"用户目录进程监听非常用端口: {name} (PID {pid})",
                base + f"\n监听端口: {', '.join(str(p) for p in odd_ports)}",
                "确认是否为本人启动的合法服务；否则按后门监听处置",
            )

    # info：全部外联汇总（按进程聚合），供人工排查
    for pid, endpoints in sorted(outbound.items()):
        proc = proc_by_pid.get(pid)
        if proc is None:
            continue
        name = str(proc.get("Name") or "?")
        eps = sorted(endpoints)
        shown = ", ".join(eps[:MAX_ENDPOINTS_PER_PROC])
        if len(eps) > MAX_ENDPOINTS_PER_PROC:
            shown += f" 等 {len(eps)} 个"
        result.add(
            "info",
            f"外联连接: {name} (PID {pid})",
            f"路径: {proc.get('ExecutablePath') or '(无)'}\n远端: {shown}",
            "人工核对远端 IP 归属；异常境外/陌生 IP 需重点排查",
        )

    result.stats = {
        "processes": len(procs),
        "tcp_connections": len(conns),
        "outbound_processes": len(outbound),
        "listening_processes": len(listening),
    }
    return result
