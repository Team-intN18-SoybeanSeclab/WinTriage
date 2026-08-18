"""Webshell 扫描：危险函数/特征正则 + 已知家族特征 + 启发式打分。

打分模型（分数可在下方常量调整）：
- 命中规则即累加分数并记录规则名；
- score >= 60 -> high；30~59 -> medium；< 30 不报告；
- 文件位于上传目录且已有命中时，额外加权（严重度升一级的效果）。
"""
from __future__ import annotations

import os
import re

from wintriage.core import ModuleResult
from wintriage import util

# ---- 阈值与加权（可调） ----------------------------------------------------
SCORE_HIGH = 60            # score >= 60 -> high
SCORE_MEDIUM = 30          # 30 ~ 59 -> medium，更低不报告
UPLOAD_DIR_BONUS = 30      # 上传目录上下文加权（相当于升一级）
LONG_LINE_THRESHOLD = 500  # 单行长度阈值
LONG_LINE_SCORE = 30
ENTROPY_THRESHOLD = 5.5    # 文件信息熵阈值
ENTROPY_SCORE = 30
RANDOM_NAME_SCORE = 10
MAX_FILE_SIZE = 5 * 1024 * 1024   # 超过 5MB 的文件跳过（webshell 通常很小）

DEFAULT_WEB_ROOT = r"C:\inetpub\wwwroot"

# ---- 规则表： (规则名, 正则, 分数) ------------------------------------------
# PHP 家族
PHP_RULES = [
    ("PHP:eval 动态执行", r"\beval\s*\(", 40),
    ("PHP:assert 动态执行", r"\bassert\s*\(", 40),
    ("PHP:命令执行函数", r"\b(?:system|passthru|shell_exec|exec|popen|proc_open)\s*\(", 30),
    ("PHP:base64_decode", r"\bbase64_decode\s*\(", 10),
    ("PHP:请求变量动态调用", r"\$_(?:POST|REQUEST)\s*\[[^\]\r\n]{1,40}\]\s*\(", 30),
    ("PHP:eval/assert 直接执行请求参数",
     r"\b(?:eval|assert)\s*\(\s*@?\s*\$_(?:POST|REQUEST|GET|COOKIE)", 30),
]

# ASP 家族
ASP_RULES = [
    ("ASP:eval/execute 动态执行", r"\b(?:eval|execute)\s*[\(\s]", 30),
    ("ASP:WScript.Shell 对象", r"WScript\.Shell", 40),
    ("ASP:Shell.Application 对象", r"Shell\.Application", 40),
    ("ASP:eval/execute 执行请求参数", r"\b(?:eval|execute)\s*\(?\s*request", 30),
]

# JSP 家族
JSP_RULES = [
    ("JSP:Runtime.getRuntime().exec 命令执行",
     r"Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec", 40),
    ("JSP:ProcessBuilder 命令执行", r"\bProcessBuilder\b", 30),
    ("JSP:defineClass 动态类加载", r"\bdefineClass\b", 40),
]

# 已知家族特征（对所有脚本家族生效）：冰蝎/哥斯拉等典型关键字
FAMILY_RULES = [
    ("家族特征:冰蝎 rebeyond 关键字", r"rebeyond", 60),
    ("家族特征:哥斯拉 EvalFunc 关键字", r"EvalFunc", 40),
    ("家族特征:疑似编码密钥注释", r"/\*\s*[A-Za-z0-9+/=]{32,}\s*\*/", 20),
]

_FAMILY_MAP = {"php": PHP_RULES, "asp": ASP_RULES, "jsp": JSP_RULES}

# 预编译全部规则
_RULES_COMPILED = {
    fam: [(name, re.compile(pat, re.I | re.S), score) for name, pat, score in rules]
    for fam, rules in {**{k: v for k, v in _FAMILY_MAP.items()},
                       "all": FAMILY_RULES}.items()
}

# 命中后视为"含危险函数"的规则名关键字（供超长行启发式判断）
_DANGER_HINTS = ("执行", "Shell", "ProcessBuilder", "defineClass", "动态调用")


def _looks_random_name(stem: str) -> bool:
    """文件名主体是否像随机字符串：>=8 位小写字母数字、含数字、元音占比低。"""
    if len(stem) < 8 or not re.fullmatch(r"[a-z0-9]+", stem):
        return False
    if not any(ch.isdigit() for ch in stem):
        return False
    vowels = sum(1 for ch in stem if ch in "aeiou")
    return vowels / len(stem) < 0.35


def _score_content(path: str, data: bytes) -> tuple[int, list[str]]:
    """对单个文件内容打分，返回 (总分, 命中规则名列表)。"""
    score = 0
    hits: list[str] = []
    text = data.decode("utf-8", errors="ignore")

    family = util.script_family(os.path.basename(path))
    rule_sets = list(_RULES_COMPILED.get(family, ())) + _RULES_COMPILED["all"]
    matched = set()
    for name, pattern, pts in rule_sets:
        if pattern.search(text):
            matched.add(name)
            hits.append(f"{name}(+{pts})")
            score += pts

    # 组合规则：base64_decode 与 eval 同时出现，是典型的编码混淆一句话
    if "PHP:base64_decode" in matched and "PHP:eval 动态执行" in matched:
        hits.append(f"PHP:base64_decode+eval 组合(+30)")
        score += 30

    has_danger = any(hint in name for name in matched for hint in _DANGER_HINTS)

    # 启发式 1：超长行且含危险函数（常见于一整行混淆 payload）
    if has_danger and any(len(line) > LONG_LINE_THRESHOLD for line in text.splitlines()):
        hits.append(f"启发:超长行(>{LONG_LINE_THRESHOLD})+危险函数(+{LONG_LINE_SCORE})")
        score += LONG_LINE_SCORE

    # 启发式 2：高信息熵且含 base64_decode（加密/编码 payload 特征）
    if util.shannon_entropy(data) > ENTROPY_THRESHOLD and "base64_decode" in text:
        hits.append(f"启发:高熵(>{ENTROPY_THRESHOLD})+base64_decode(+{ENTROPY_SCORE})")
        score += ENTROPY_SCORE

    # 启发式 3：文件名疑似随机字符串
    stem = os.path.basename(path).split(".")[0]
    if _looks_random_name(stem):
        hits.append(f"启发:疑似随机文件名(+{RANDOM_NAME_SCORE})")
        score += RANDOM_NAME_SCORE

    # 上下文加权：位于上传目录且已有命中，严重度升一级
    if score > 0 and util.is_upload_dir(path):
        hits.append(f"上下文:位于上传目录(+{UPLOAD_DIR_BONUS})")
        score += UPLOAD_DIR_BONUS

    return score, hits


def _severity(score: int) -> str | None:
    if score >= SCORE_HIGH:
        return "high"
    if score >= SCORE_MEDIUM:
        return "medium"
    return None


def run(ctx: dict) -> ModuleResult:
    result = ModuleResult(module="webshell")

    paths = ctx.get("paths") or []
    if not paths:
        # 未指定 --path 时回落到默认 Web 目录，不存在则优雅降级
        if os.path.isdir(DEFAULT_WEB_ROOT):
            paths = [DEFAULT_WEB_ROOT]
        else:
            result.status = "skipped"
            result.note = f"未指定 --path 且默认 Web 目录 {DEFAULT_WEB_ROOT} 不存在"
            return result

    scanned = 0
    skipped_large = 0
    unreadable = 0
    for root in paths:
        if not os.path.isdir(root):
            result.add("info", f"扫描目录不存在: {root}", "该 --path 被跳过",
                       "确认目录路径是否正确")
            continue
        for dirpath, _dirs, files in os.walk(root):
            for fname in sorted(files):
                if not util.is_web_script(fname):
                    continue
                fpath = os.path.join(dirpath, fname)
                try:
                    if os.path.getsize(fpath) > MAX_FILE_SIZE:
                        skipped_large += 1
                        continue
                    with open(fpath, "rb") as fh:
                        data = fh.read()
                except OSError:
                    unreadable += 1
                    continue
                scanned += 1
                score, hits = _score_content(fpath, data)
                severity = _severity(score)
                if not severity:
                    continue
                rel = os.path.relpath(fpath, root)
                result.add(
                    severity,
                    f"疑似 Webshell: {rel}（得分 {score}）",
                    f"文件: {fpath}\n命中规则: {'; '.join(hits)}",
                    "隔离该文件并人工确认；核对文件创建时间与来源（上传组件/中间件日志），"
                    "确认后门后清理并排查对应 Web 漏洞入口",
                )

    result.stats = {
        "scanned_files": scanned,
        "skipped_large": skipped_large,
        "unreadable": unreadable,
        "reported": len(result.findings),
    }
    return result
