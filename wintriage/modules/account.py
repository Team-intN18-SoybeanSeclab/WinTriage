"""账户与安全配置检查：管理员组、本地账户、密码策略、RDP/NLA、SMBv1。

采集：net localgroup / net accounts（GBK 输出）、PowerShell CIM、winreg 只读。
"""
from __future__ import annotations

import re
import winreg

from wintriage.core import ModuleResult
from wintriage import util

# 管理员组预期成员（小写）；其余成员视为"非预期"
EXPECTED_ADMIN_MEMBERS = {"administrator", "domain admins", "enterprise admins"}

# 管理员组成员数上限，超过则提示
ADMIN_COUNT_THRESHOLD = 5

# 密码策略最短长度基线
MIN_PASSWORD_LENGTH = 8

# net accounts 字段别名（中文系统为本地化标签）
_NET_ACCOUNTS_ALIASES = {
    "lockout": ("锁定阈值", "lockout threshold"),
    "min_len": ("密码长度最小值", "minimum password length"),
    "max_age": ("密码最长使用期限", "maximum password age"),
}


def parse_net_localgroup(text: str) -> list[str]:
    """解析 net localgroup <组> 输出中的成员清单（兼容中英文）。"""
    members = []
    in_list = False
    for line in text.splitlines():
        s = line.strip()
        if not in_list:
            # 成员列表以一行减号分隔线开始
            if s and set(s) == {"-"}:
                in_list = True
            continue
        if s.startswith("命令成功完成") or s.lower().startswith("the command completed"):
            break
        if s:
            members.append(s)
    return members


def parse_net_accounts(text: str) -> dict[str, str]:
    """解析 net accounts 输出为 {字段标签: 值}（兼容中英文标签）。"""
    result = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        result[key.strip().lower()] = value.strip()
    return result


def _net_accounts_value(parsed: dict[str, str], field: str) -> str:
    """按别名取 net accounts 字段值。"""
    for key, value in parsed.items():
        if any(key.startswith(alias) for alias in _NET_ACCOUNTS_ALIASES[field]):
            return value
    return ""


def _read_reg_dword(subkey: str, value_name: str) -> int | None:
    """只读读取 HKLM 下一个 DWORD 值，失败返回 None。"""
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            value, vtype = winreg.QueryValueEx(key, value_name)
            if vtype == winreg.REG_DWORD:
                return int(value)
    except OSError:
        pass
    return None


def run(ctx: dict) -> ModuleResult:
    result = ModuleResult(module="account")

    # ---- 管理员组成员 ----
    rc, out, err = util.run_cmd(["net", "localgroup", "administrators"])
    if rc == 0:
        members = parse_net_localgroup(out)
        for member in members:
            if member.lower() not in EXPECTED_ADMIN_MEMBERS:
                result.add(
                    "medium",
                    f"管理员组存在非预期成员: {member}",
                    "来源: net localgroup administrators",
                    "确认该账号是否确有管理需求；非预期账号立即移出并排查提权路径",
                )
        if len(members) > ADMIN_COUNT_THRESHOLD:
            result.add(
                "low",
                f"管理员组成员过多: {len(members)} 个",
                "成员: " + ", ".join(members),
                "收敛管理员组成员数量，遵循最小权限原则",
            )
        result.stats["admin_members"] = len(members)
    else:
        result.stats["admin_members"] = f"读取失败: {err.strip() or out.strip()}"

    # ---- 本地用户枚举 ----
    try:
        users = util.powershell_json(
            'Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True" '
            "| Select-Object Name,Disabled")
    except RuntimeError as exc:
        users = []
        result.stats["local_users"] = f"枚举失败: {exc}"
    else:
        result.stats["local_users"] = len(users)
        for user in users:
            name = str(user.get("Name") or "")
            disabled = bool(user.get("Disabled"))
            if name.endswith("$"):
                result.add(
                    "high",
                    f"发现隐藏账户（以 $ 结尾）: {name}",
                    "来源: Win32_UserAccount 本地账户枚举",
                    "隐藏账户常见于入侵后留后门，建议核查创建时间并禁用/删除",
                )
            if name.lower() == "guest" and not disabled:
                result.add(
                    "medium",
                    "Guest 账户处于启用状态",
                    "来源: Win32_UserAccount 本地账户枚举",
                    "禁用 Guest 账户（net user guest /active:no）",
                )

    # ---- 密码/锁定策略 ----
    rc, out, err = util.run_cmd(["net", "accounts"])
    if rc == 0:
        parsed = parse_net_accounts(out)
        lockout = _net_accounts_value(parsed, "lockout")
        if lockout and (lockout in ("从不", "Never", "None")
                        or lockout.isdigit() and int(lockout) == 0):
            result.add(
                "medium",
                "未配置账户锁定阈值",
                f"net accounts: 锁定阈值 = {lockout}，可无限次尝试口令",
                "配置账户锁定阈值（如 net accounts /lockoutthreshold:10）防御口令爆破",
            )
        min_len = _net_accounts_value(parsed, "min_len")
        m = re.search(r"\d+", min_len)
        if m and int(m.group(0)) < MIN_PASSWORD_LENGTH:
            result.add(
                "low",
                f"密码长度最小值过低: {m.group(0)}",
                f"net accounts: 密码长度最小值 = {m.group(0)}，基线要求 >= {MIN_PASSWORD_LENGTH}",
                "通过 secpol.msc 或 net accounts /minpwlen 提高密码长度要求",
            )
        max_age = _net_accounts_value(parsed, "max_age")
        if max_age and max_age.lower() in ("无限", "unlimited"):
            result.add(
                "low",
                "密码最长使用期限为无限",
                "net accounts: 密码最长使用期限 = 无限，口令长期不更换",
                "设置合理的密码有效期（如 90 天）",
            )
    else:
        result.stats["net_accounts"] = f"读取失败: {err.strip() or out.strip()}"

    # ---- RDP 与 NLA ----
    rdp_base = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
    fdeny = _read_reg_dword(rdp_base, "fDenyTSConnections")
    result.stats["rdp_enabled"] = (fdeny == 0)
    if fdeny == 0:
        nla = _read_reg_dword(rdp_base + r"\WinStations\RDP-Tcp", "UserAuthentication")
        if nla != 1:
            result.add(
                "medium",
                "RDP 已开启且 NLA（网络级身份验证）未启用",
                f"注册表: {rdp_base} fDenyTSConnections=0，UserAuthentication={nla}",
                "开启 NLA 以降低 RDP 爆破/预认证攻击面；不需要远程桌面时关闭 RDP",
            )

    # ---- SMBv1 ----
    smb1 = _read_reg_dword(
        r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters", "SMB1")
    result.stats["smbv1_enabled"] = (smb1 == 1)
    if smb1 == 1:
        result.add(
            "medium",
            "SMBv1 协议处于启用状态",
            r"注册表: LanmanServer\Parameters SMB1=1（WannaCry 等蠕虫利用面）",
            "禁用 SMBv1（Set-SmbServerConfiguration -EnableSMB1Protocol $false）",
        )

    return result
