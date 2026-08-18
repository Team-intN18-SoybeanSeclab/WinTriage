"""持久化点排查：自启注册表、启动文件夹、计划任务、服务 ImagePath。

采集手段均为只读：winreg 读注册表、schtasks 查询、列目录。
命中 high/medium 的文件会抽查 Authenticode 签名，未签名则严重度升一级。
"""
from __future__ import annotations

import csv
import io
import os
import re
import winreg

from wintriage.core import ModuleResult
from wintriage import util

# 抽查签名的文件数量上限（避免 PowerShell 调用过慢）
SIGNATURE_CHECK_LIMIT = 20

# 位于 AppData 等目录的常见合法程序白名单（按可执行文件名小写匹配）
LEGIT_RISKY_PATH_NAMES = {
    "onedrive.exe", "onedrive standalone updater.exe",
    "teams.exe", "microsoftteams.exe", "spotify.exe",
}


def _known_good_prefixes() -> tuple[str, ...]:
    """位于高风险目录但属系统组件的已知路径前缀白名单。"""
    prog_data = os.environ.get("ProgramData", r"C:\ProgramData")
    prefixes = [
        # Windows Defender 平台组件常驻 ProgramData 下
        os.path.join(prog_data, "Microsoft", "Windows Defender"),
    ]
    return tuple(os.path.normcase(os.path.normpath(p)) for p in prefixes)


KNOWN_GOOD_PATH_PREFIXES = _known_good_prefixes()


def _is_known_good(exe: str) -> bool:
    """可执行文件是否命中白名单（常见文件名 或 已知系统组件路径前缀）。"""
    base = os.path.basename(exe).lower()
    if base in LEGIT_RISKY_PATH_NAMES:
        return True
    norm_exe = os.path.normcase(os.path.normpath(exe))
    return any(norm_exe.startswith(pre + os.sep) for pre in KNOWN_GOOD_PATH_PREFIXES)

# schtasks /v /fo csv 表头别名（中文系统表头为本地化中文）
_TASK_FIELD_ALIASES = {
    "taskname": ("taskname", "任务名"),
    "author": ("author", "作者", "创建者"),
    "tasktorun": ("task to run", "要运行的任务"),
    "nextrun": ("next run time", "下次运行时间"),
}

# 自启注册表位置：(根键名, 根键, 子键)
_RUN_KEYS = [
    ("HKLM", winreg.HKEY_LOCAL_MACHINE,
     r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", winreg.HKEY_LOCAL_MACHINE,
     r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKCU", winreg.HKEY_CURRENT_USER,
     r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", winreg.HKEY_CURRENT_USER,
     r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
]

# 32/64 位注册表视图各读一次（覆盖 Wow6432Node 重定向）
_REG_VIEWS = [winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY]


def parse_schtasks_csv(text: str) -> list[dict]:
    """解析 schtasks /query /v /fo csv 输出，兼容中英文表头。

    返回 [{"taskname","author","tasktorun","nextrun"}...]，表头缺失时对应字段为空串。
    """
    rows = list(csv.reader(io.StringIO(text)))
    if not rows:
        return []
    header = [cell.strip().lstrip("﻿").lower() for cell in rows[0]]
    col: dict[str, int] = {}
    for field, aliases in _TASK_FIELD_ALIASES.items():
        for idx, cell in enumerate(header):
            if cell in aliases:
                col[field] = idx
                break
    tasks = []
    for row in rows[1:]:
        if not any(cell.strip() for cell in row):
            continue
        def get(field: str) -> str:
            idx = col.get(field)
            return row[idx].strip() if idx is not None and idx < len(row) else ""
        tasks.append({
            "taskname": get("taskname"),
            "author": get("author"),
            "tasktorun": get("tasktorun"),
            "nextrun": get("nextrun"),
        })
    return tasks


def _read_run_key(root, subkey: str, view: int) -> list[tuple[str, str]] | None:
    """读取一个 Run/RunOnce 键的全部 (值名, 数据)，键不存在或无权限返回 None。"""
    try:
        with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ | view) as key:
            items = []
            idx = 0
            while True:
                try:
                    name, value, _ = winreg.EnumValue(key, idx)
                except OSError:
                    break
                items.append((name, str(value)))
                idx += 1
            return items
    except OSError:
        return None


def _collect_registry_autoruns() -> list[dict]:
    """采集注册表自启项（HKLM/HKCU × Run/RunOnce × 32/64 位视图），按位置去重。"""
    entries: list[dict] = []
    seen = set()
    for hive_name, hive, subkey in _RUN_KEYS:
        for view in _REG_VIEWS:
            items = _read_run_key(hive, subkey, view)
            if not items:
                continue
            for name, value in items:
                ident = (hive_name, subkey, name)
                if ident in seen:
                    continue
                seen.add(ident)
                entries.append({
                    "source": f"注册表 {hive_name}\\{subkey}",
                    "name": name,
                    "command": value,
                    "author": "",
                })
    return entries


def _collect_startup_folders() -> list[dict]:
    """采集用户/公共启动文件夹内容（对应 shell:startup 与 shell:common startup）。"""
    folders = [
        os.path.join(os.environ.get("APPDATA", ""),
                     r"Microsoft\Windows\Start Menu\Programs\Startup"),
        os.path.join(os.environ.get("ProgramData", ""),
                     r"Microsoft\Windows\Start Menu\Programs\StartUp"),
    ]
    entries = []
    for folder in folders:
        try:
            names = os.listdir(folder)
        except OSError:
            continue
        for name in sorted(names):
            entries.append({
                "source": f"启动文件夹 {folder}",
                "name": name,
                # 加引号保存完整路径，避免含空格路径被按参数截断
                "command": '"' + os.path.join(folder, name) + '"',
                "author": "",
            })
    return entries


def _collect_services() -> tuple[list[dict], int]:
    """遍历 HKLM\\SYSTEM\\CurrentControlSet\\Services 的 ImagePath。"""
    base = r"SYSTEM\CurrentControlSet\Services"
    services: list[dict] = []
    unreadable = 0
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base,
                            0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as root_key:
            count = winreg.QueryInfoKey(root_key)[0]
            for i in range(count):
                name = winreg.EnumKey(root_key, i)
                try:
                    with winreg.OpenKey(root_key, name, 0,
                                        winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as svc:
                        image_path, _ = winreg.QueryValueEx(svc, "ImagePath")
                except OSError:
                    unreadable += 1
                    continue
                services.append({
                    "source": f"服务 {name}",
                    "name": name,
                    "command": str(image_path),
                    "author": "",
                })
    except OSError:
        unreadable += 1
    return services, unreadable


def _collect_tasks() -> list[dict]:
    """采集计划任务（schtasks /query /v /fo csv）。"""
    rc, out, _err = util.run_cmd(["schtasks", "/query", "/v", "/fo", "csv"], timeout=120)
    if rc != 0:
        return []
    tasks = []
    seen = set()
    for row in parse_schtasks_csv(out):
        # schtasks /v 对多触发器任务会输出多行，按 任务名+命令 去重
        ident = (row["taskname"], row["tasktorun"])
        if ident in seen:
            continue
        seen.add(ident)
        tasks.append({
            "source": f"计划任务 {row['taskname']}",
            "name": row["taskname"],
            "command": row["tasktorun"],
            "author": row["author"],
            "nextrun": row["nextrun"],
        })
    return tasks


def _check_signature_spot(result: ModuleResult, pending: list[tuple[int, str]]) -> None:
    """对 high/medium 命中的文件抽查 Authenticode 签名，未签名则严重度升一级。"""
    # 去重并保持顺序，只抽查磁盘上存在的文件，限量
    paths: list[str] = []
    for _idx, p in pending:
        if p not in paths and os.path.exists(p):
            paths.append(p)
    paths = paths[:SIGNATURE_CHECK_LIMIT]
    if not paths:
        return
    try:
        rows = util.powershell_json(
            "Get-AuthenticodeSignature -FilePath @("
            + ",".join(util.ps_quote(p) for p in paths)
            + ") -ErrorAction SilentlyContinue | ForEach-Object { "
              "[PSCustomObject]@{ FilePath = $_.Path; Status = $_.Status.ToString() } }")
    except RuntimeError as exc:
        result.stats["signature_check"] = f"抽查失败（不影响其他结论）: {exc}"
        return
    status_map = {str(r.get("FilePath", "")): str(r.get("Status", "")) for r in rows}
    checked = 0
    for idx, path in pending:
        status = status_map.get(path)
        if status is None or status == "Valid":
            continue
        checked += 1
        finding = result.findings[idx]
        finding.detail += f"\n签名抽查: Authenticode 状态 = {status}"
        if status != "Valid" and finding.severity == "medium":
            finding.severity = "high"
            finding.detail += "（未通过验签，严重度由 medium 提升为 high）"
    result.stats["signature_checked"] = len(paths)


def run(ctx: dict) -> ModuleResult:
    result = ModuleResult(module="persist")
    pending_sig: list[tuple[int, str]] = []   # (finding 下标, 文件路径)，供签名抽查

    def judge(entry: dict) -> None:
        """对单条自启项/任务/服务应用判定规则。"""
        command = entry["command"]
        exe = util.extract_exe_path(command)
        evidence = f"位置: {entry['source']}\n内容: {command}"

        if exe:
            base = os.path.basename(exe).lower()
            # 仅对可执行文件套用 high 路径规则（排除 desktop.ini/.lnk 等数据文件）
            executable = os.path.splitext(base)[1] in util.EXECUTABLE_EXTS
            # 启动文件夹条目自身即位于用户目录，不适用"高风险目录"规则
            is_startup_item = entry["source"].startswith("启动文件夹")
            whitelisted = _is_known_good(exe)
            # high：仿冒系统进程名但不在 System32
            if executable and base in util.SYSTEM_PROCESS_NAMES \
                    and not util.is_system32_path(exe):
                idx = result.add(
                    "high",
                    f"疑似仿冒系统进程的自启项: {base}",
                    evidence + f"\n解析路径: {exe}（不在 System32 下）",
                    "立即隔离该文件并排查创建者；核对注册表/任务/服务的创建时间",
                )
                pending_sig.append((idx, exe))
                return
            # high：可执行文件位于高风险目录且非白名单常见项
            if executable and not is_startup_item and not whitelisted \
                    and util.is_risky_path(exe):
                idx = result.add(
                    "high",
                    f"可执行文件位于高风险目录: {entry['name']}",
                    evidence + f"\n解析路径: {exe}",
                    "确认为正常软件后可忽略；否则隔离文件并核查其来源与持久化方式",
                )
                pending_sig.append((idx, exe))
                return

        # medium：可疑命令行模式（powershell -enc/-nop/-w hidden、mshta、rundll32 指临时目录等）
        hits = util.match_suspicious_cmdline(command)
        if hits:
            idx = result.add(
                "medium",
                f"自启项命中可疑命令行模式: {entry['name']}",
                evidence + f"\n命中规则: {'; '.join(hits)}",
                "人工复核该命令行；确认恶意后删除对应持久化项并追查投递入口",
            )
            if exe:
                pending_sig.append((idx, exe))
            return

        # medium：服务 ImagePath 含空格且未加引号（路径劫持面）
        if entry["source"].startswith("服务 "):
            raw = command.strip()
            m = None if raw.startswith('"') else re.match(
                r"^[A-Za-z]:\\[^\"]*?\.exe", os.path.expandvars(raw))
            if m and " " in m.group(0):
                result.add(
                    "medium",
                    f"服务路径含空格且未加引号: {entry['name']}",
                    evidence + "\n存在未加引号路径劫持（unquoted service path）利用面",
                    "为 ImagePath 补上引号，或确认上级目录不存在可写的伪装 exe",
                )
            return

    # ---- 采集各类持久化点 ----
    autoruns = _collect_registry_autoruns()
    startups = _collect_startup_folders()
    services, svc_unreadable = _collect_services()
    tasks = _collect_tasks()

    for entry in autoruns + startups + services:
        judge(entry)

    third_party_tasks = 0
    for entry in tasks:
        judge(entry)
        # low：作者为空的第三方计划任务，列出供人工复核
        author = entry.get("author", "").strip()
        exe = util.extract_exe_path(entry["command"])
        if (author in ("", "N/A", "不适用") and exe
                and not util.is_windows_path(exe) and not _is_known_good(exe)):
            third_party_tasks += 1
            result.add(
                "low",
                f"作者为空的第三方计划任务: {entry['name']}",
                f"位置: {entry['source']}\n要运行的任务: {entry['command']}",
                "人工复核任务用途；非本人/本机软件创建的任务建议禁用并排查",
            )

    _check_signature_spot(result, pending_sig)

    result.stats.update({
        "run_key_entries": len(autoruns),
        "startup_items": len(startups),
        "checked_services": len(services),
        "checked_tasks": len(tasks),
        "service_keys_unreadable": svc_unreadable,
        "third_party_tasks_no_author": third_party_tasks,
    })
    return result
