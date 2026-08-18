"""通用工具：子进程封装、GBK 编码处理、熵计算、路径风险判定、可疑命令行正则表。

说明：中文 Windows 上 schtasks / net / wevtutil 等系统命令输出为 GBK，
PowerShell 则可通过设置 OutputEncoding 强制 UTF-8，这里统一做"尽力解码"。
"""
from __future__ import annotations

import json
import math
import os
import re
import subprocess
from collections import Counter

# ---------------------------------------------------------------------------
# 子进程执行与编码处理
# ---------------------------------------------------------------------------


def _decode(data: bytes) -> str:
    """尽力解码子进程输出。

    优先识别 UTF-16(BOM) / UTF-8，失败后按 GBK 解码（中文系统命令的默认编码），
    最后兜底 GBK + replace，保证任何情况下不抛异常。
    """
    if not data:
        return ""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    for enc in ("utf-8", "gbk"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("gbk", errors="replace")


def run_cmd(cmd: list[str], timeout: int = 60) -> tuple[int, str, str]:
    """执行系统命令，返回 (退出码, stdout, stderr)。

    - cmd 为参数列表，不走 shell，避免引号与注入问题
    - 超时返回退出码 -1，命令不存在返回 127，均不抛异常
    - 输出经 _decode 做 UTF-8/GBK 尽力解码
    """
    try:
        proc = subprocess.run(cmd, capture_output=True, timeout=timeout)
    except FileNotFoundError:
        return 127, "", f"命令不存在: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return -1, "", f"命令执行超时（>{timeout}s）: {' '.join(str(c) for c in cmd)}"
    return proc.returncode, _decode(proc.stdout), _decode(proc.stderr)


def ps_quote(text: str) -> str:
    """把字符串转义为 PowerShell 单引号字面量。"""
    return "'" + text.replace("'", "''") + "'"


def powershell_json(pipeline: str, timeout: int = 120) -> list:
    """执行一段 PowerShell 管道并解析其 JSON 输出，始终返回列表。

    - 强制 UTF-8 输出，避免中文系统上 GBK 乱码
    - pipeline 末尾由本函数统一追加 ConvertTo-Json
    - 空结果返回 []；单对象结果包装为 [obj]
    - 失败时抛出 RuntimeError，由调用方决定降级策略
    """
    script = ("[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"
              + pipeline + " | ConvertTo-Json -Compress -Depth 3")
    rc, out, err = run_cmd(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        timeout=timeout,
    )
    if rc != 0:
        raise RuntimeError(err.strip() or f"PowerShell 退出码 {rc}")
    out = out.strip()
    if not out:
        return []
    data = json.loads(out)
    return data if isinstance(data, list) else [data]


# ---------------------------------------------------------------------------
# 熵与文本特征
# ---------------------------------------------------------------------------


def shannon_entropy(data: bytes) -> float:
    """计算字节串的香农熵（bit/byte），空串为 0。"""
    if not data:
        return 0.0
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in Counter(data).values())


# ---------------------------------------------------------------------------
# 路径风险判定
# ---------------------------------------------------------------------------


def _norm(path: str) -> str:
    """规范化路径：去引号、展开环境变量、统一大小写与分隔符。"""
    return os.path.normcase(os.path.normpath(os.path.expandvars(path.strip().strip('"'))))


def _env_root(*names: str) -> list[str]:
    return [_norm(os.environ[n]) for n in names if os.environ.get(n)]


def _under(path: str, roots: list[str]) -> bool:
    return any(path == root or path.startswith(root + os.sep) for root in roots)


def is_risky_path(path: str | None) -> bool:
    """持久化 high 规则的高风险目录判定。

    覆盖 %TEMP%/%TMP%、%APPDATA%、%LOCALAPPDATA%\\Temp、C:\\Users\\Public、
    C:\\ProgramData（对应 DESIGN 6.1 的目录清单）。
    """
    if not path:
        return False
    p = _norm(path)
    roots = _env_root("TEMP", "TMP", "APPDATA", "PUBLIC", "ProgramData")
    local = os.environ.get("LOCALAPPDATA")
    if local:
        roots.append(_norm(os.path.join(local, "Temp")))
    return _under(p, roots)


def is_user_writable_path(path: str | None) -> bool:
    """进程视角的可写高风险目录：Temp/AppData/Public/ProgramData（DESIGN 6.2）。"""
    if not path:
        return False
    p = _norm(path)
    roots = _env_root("TEMP", "TMP", "APPDATA", "LOCALAPPDATA", "PUBLIC", "ProgramData")
    return _under(p, roots)


def is_user_dir_path(path: str | None) -> bool:
    """是否位于用户目录（含公共目录）下。"""
    if not path:
        return False
    return _under(_norm(path), _env_root("USERPROFILE", "PUBLIC"))


def is_system32_path(path: str | None) -> bool:
    """是否位于 %SystemRoot%\\System32 / SysWOW64 下。"""
    if not path:
        return False
    p = _norm(path)
    return ("\\windows\\system32\\" in p) or ("\\windows\\syswow64\\" in p)


def is_windows_path(path: str | None) -> bool:
    """是否位于 C:\\Windows 下（视为系统自有组件，降低第三方误报）。"""
    if not path:
        return False
    return _under(_norm(path), _env_root("SystemRoot"))


# 可执行文件扩展名（用于路径提取边界与 persist 判定）
EXECUTABLE_EXTS = (
    ".exe", ".dll", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
    ".ps1", ".com", ".scr", ".msi", ".hta",
)

# 未加引号命令行中的可执行文件路径（到第一个可执行扩展名边界为止）
_EXE_PATH_RE = re.compile(
    r"([A-Za-z]:\\[^\"]*?\.(?:exe|dll|bat|cmd|vbs|vbe|js|jse|ps1|com|scr|msi|hta))\b",
    re.I,
)


def extract_exe_path(cmdline: str | None) -> str | None:
    """从命令行 / ImagePath 中提取可执行文件路径。

    支持带引号与不带引号两种形式；未加引号且路径含空格时，
    截取到第一个可执行扩展名边界（如 "...\\MpCmdRun.exe -IdleTask"）。
    返回 None 表示无法定位绝对路径（如裸文件名、"\\SystemRoot\\..." 相对形式）。
    """
    if not cmdline:
        return None
    s = cmdline.strip()
    if not s:
        return None
    quoted = re.match(r'"([^"]+)"', s)
    if quoted:
        cand = quoted.group(1)
    else:
        m = _EXE_PATH_RE.match(s)
        cand = m.group(1) if m else s.split()[0]
    cand = os.path.expandvars(cand)
    if re.match(r"([a-zA-Z]:\\|\\\\)", cand):
        return cand
    return None


# ---------------------------------------------------------------------------
# 可疑命令行正则表（persist / procnet 共用，集中放在这里便于维护）
# ---------------------------------------------------------------------------

SUSPICIOUS_CMDLINE_RULES: list[tuple[re.Pattern, str]] = [
    (re.compile(r"powershell(?:\.exe)?\s+[^\"']*-(enc\b|ec\b|encodedcommand\b|nop\b)", re.I),
     "PowerShell 加密/免交互执行（-enc/-nop）"),
    (re.compile(r"powershell(?:\.exe)?\s+[^\"']*-w(?:indowstyle)?\s+hidden", re.I),
     "PowerShell 隐藏窗口执行（-w hidden）"),
    (re.compile(r"mshta(?:\.exe)?\s+https?://", re.I),
     "mshta 加载远程脚本"),
    (re.compile(r"regsvr32(?:\.exe)?\s+[^\"']*/i:https?://", re.I),
     "regsvr32 加载远程脚本（Squiblydoo）"),
    (re.compile(r"certutil(?:\.exe)?\s+[^\"']*-urlcache", re.I),
     "certutil 下载远程文件"),
    (re.compile(r"rundll32(?:\.exe)?\s+[^\"']*(\\temp\\|\\appdata\\)", re.I),
     "rundll32 加载临时目录 DLL"),
    (re.compile(r"bitsadmin(?:\.exe)?\s+[^\"']*/transfer", re.I),
     "bitsadmin 后台传输下载"),
]


def match_suspicious_cmdline(cmdline: str | None) -> list[str]:
    """返回命令行命中的全部可疑模式描述，未命中返回空列表。"""
    if not cmdline:
        return []
    return [desc for pattern, desc in SUSPICIOUS_CMDLINE_RULES if pattern.search(cmdline)]


# 常见系统进程名：出现在非 System32 路径即视为仿冒
SYSTEM_PROCESS_NAMES = {
    "svchost.exe", "lsass.exe", "csrss.exe", "smss.exe", "wininit.exe",
    "winlogon.exe", "services.exe", "spoolsv.exe", "lsm.exe", "taskhostw.exe",
}

# ---------------------------------------------------------------------------
# Web 脚本与上传目录判定（webshell / baseline 共用）
# ---------------------------------------------------------------------------

# Web 脚本扩展名集合（不含点），含 config 等易被解析执行的类型
WEB_EXTENSIONS = {
    "asp", "aspx", "asa", "asax", "cer", "cdx", "php", "phtml", "php3",
    "php5", "jsp", "jspx", "war", "config",
}


def script_suffixes(filename: str) -> list[str]:
    """返回文件名末尾的扩展名链（小写、不含点），如 "a.php.txt" -> ["txt", "php"]。"""
    parts = filename.lower().split(".")
    return parts[1:] if len(parts) > 1 else []


def is_web_script(filename: str) -> bool:
    """是否 Web 脚本文件，兼容双后缀变体（如 shell.php.txt、shell.asa.txt）。"""
    suffixes = script_suffixes(filename)
    # 检查最后两个扩展名，覆盖双后缀绕过场景
    return any(sfx in WEB_EXTENSIONS for sfx in suffixes[-2:])


def script_family(filename: str) -> str | None:
    """按扩展名判断脚本家族：php / asp / jsp，用于选用对应规则集。"""
    for sfx in reversed(script_suffixes(filename)):
        if sfx in ("php", "phtml", "php3", "php5"):
            return "php"
        if sfx in ("asp", "aspx", "asa", "asax", "cer", "cdx", "config"):
            return "asp"
        if sfx in ("jsp", "jspx", "war"):
            return "jsp"
    return None


# 常见上传目录名关键字（按路径组件包含匹配）
UPLOAD_DIR_KEYWORDS = (
    "upload", "uploads", "uploadfiles", "upfiles", "images", "image",
    "file", "files", "attach", "attachment", "attachments",
)


def is_upload_dir(path: str) -> bool:
    """路径中是否包含常见上传目录组件（upload/uploadfiles/images/file 等）。"""
    parts = re.split(r"[\\/]+", _norm(path))
    return any(kw in part for part in parts for kw in UPLOAD_DIR_KEYWORDS)
