"""核心数据结构：Finding / ModuleResult 与模块注册表。"""
from __future__ import annotations

import importlib
from dataclasses import dataclass, field

# 严重度级别（从高到低），用于排序与退出码判定
SEVERITIES = ("high", "medium", "low", "info")

# 控制台/报告使用的中文标签
SEVERITY_LABEL = {
    "high": "高",
    "medium": "中",
    "low": "低",
    "info": "信息",
}

# 模块注册表：模块名 -> 一行说明（模块实现位于 wintriage.modules.<名>）
MODULES = {
    "persist": "持久化点排查（自启注册表/启动文件夹/计划任务/服务）",
    "procnet": "进程-网络关联分析（可疑命令行/异常外联/异常监听）",
    "webshell": "Webshell 扫描（危险函数/家族特征/启发式打分）",
    "account": "账户与安全配置（管理员组/隐藏账户/密码策略/RDP/SMBv1）",
    "eventlog": "登录日志分析（爆破特征/远程登录溯源）",
    "baseline": "文件完整性基线（新增/缺失/变更比对）",
}

# audit 默认执行的全部模块（保持注册表声明顺序）
DEFAULT_MODULES = list(MODULES)


@dataclass
class Finding:
    module: str          # persist / procnet / webshell / account / eventlog / baseline
    severity: str        # high / medium / low / info
    title: str           # 一句话结论，如 "可疑自启项：Temp 目录下的 svchost.exe"
    detail: str          # 证据：路径、键值、命令行、命中规则等
    suggestion: str      # 处置建议


@dataclass
class ModuleResult:
    module: str
    status: str = "ok"               # ok / skipped / error
    note: str = ""                   # skipped/error 原因（如 "Security 日志需要管理员权限"）
    findings: list[Finding] = field(default_factory=list)
    stats: dict = field(default_factory=dict)   # 扫描数量等统计，如 {"checked_services": 213}

    def add(self, severity: str, title: str, detail: str, suggestion: str) -> int:
        """追加一条 Finding，返回其在 findings 中的下标（便于事后修改严重度）。"""
        self.findings.append(Finding(self.module, severity, title, detail, suggestion))
        return len(self.findings) - 1


def load_module(name: str):
    """按名称动态加载检测模块，返回其 run(ctx) 函数。"""
    if name not in MODULES:
        raise ValueError(f"未知模块: {name}")
    mod = importlib.import_module(f"wintriage.modules.{name}")
    return mod.run


def severity_rank(severity: str) -> int:
    """严重度排序权重，数字越小越严重。"""
    try:
        return SEVERITIES.index(severity)
    except ValueError:
        return len(SEVERITIES)
