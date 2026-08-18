"""登录日志分析：聚合 Security 日志中的 4625(失败)/4624(成功) 事件。

仅做只读查询（wevtutil qe），不清理、不修改任何日志。
无管理员权限时 status=skipped，不影响其他模块。
"""
from __future__ import annotations

import xml.etree.ElementTree as ET
from collections import Counter

from wintriage.core import ModuleResult
from wintriage import util

# 判定阈值（可调）
IP_FAIL_THRESHOLD = 20       # 同一源 IP 失败次数 -> high（爆破特征）
ACCOUNT_FAIL_THRESHOLD = 10  # 同一账户失败次数 -> medium
MAX_EVENTS = 2000            # wevtutil /c 上限

# 远程登录类型：3=网络，10=远程交互(RDP)
REMOTE_LOGON_TYPES = {"3", "10"}


def parse_events_xml(text: str) -> list[dict]:
    """解析 wevtutil /f:xml 输出（多个并列 <Event> 元素，无公共根）。

    返回 [{"event_id","time","ip","user","logon_type"}...]，解析失败返回 []。
    """
    text = text.strip()
    if not text:
        return []
    # 防御截断输出：裁到最后一个完整事件
    end = text.rfind("</Event>")
    if end == -1:
        return []
    wrapped = "<Events>" + text[:end + len("</Event>")] + "</Events>"
    try:
        root = ET.fromstring(wrapped)
    except ET.ParseError:
        return []

    events = []
    for ev in root:
        eid_node = ev.find("./{*}System/{*}EventID")
        time_node = ev.find("./{*}System/{*}TimeCreated")
        data = {d.get("Name", ""): (d.text or "")
                for d in ev.findall("./{*}EventData/{*}Data")}
        events.append({
            "event_id": (eid_node.text or "").strip() if eid_node is not None else "",
            "time": time_node.get("SystemTime", "") if time_node is not None else "",
            "ip": data.get("IpAddress", ""),
            "user": data.get("TargetUserName", ""),
            "logon_type": data.get("LogonType", ""),
        })
    return events


def run(ctx: dict) -> ModuleResult:
    result = ModuleResult(module="eventlog")
    days = int(ctx.get("days", 7))
    millis = days * 24 * 3600 * 1000
    query = ("*[System[(EventID=4624 or EventID=4625) and "
             f"TimeCreated[timediff(@SystemTime) <= {millis}]]]")
    rc, out, err = util.run_cmd(
        ["wevtutil", "qe", "Security", f"/q:{query}", "/f:xml",
         f"/c:{MAX_EVENTS}"],
        timeout=180,
    )
    if rc != 0:
        # 优雅降级：普通用户读 Security 日志会被拒绝访问
        result.status = "skipped"
        reason = (err or out).strip().splitlines()
        tail = f"（{reason[0]}）" if reason else ""
        if "拒绝" in (err + out) or "denied" in (err + out).lower():
            result.note = f"需管理员运行以读取 Security 日志{tail}"
        else:
            result.note = f"Security 日志查询失败{tail}"
        return result

    events = parse_events_xml(out)
    fails = [e for e in events if e["event_id"] == "4625"]
    oks = [e for e in events if e["event_id"] == "4624"]

    # 失败登录中远程类型占比（暴露面说明，写入 detail）
    remote_fails = sum(1 for e in fails if e["logon_type"] in REMOTE_LOGON_TYPES)
    exposure = ""
    if fails:
        ratio = remote_fails / len(fails)
        exposure = f"\n暴露面: 失败登录中远程类型(LogonType 3/10)占比 {ratio:.0%}"

    # high：同一源 IP 失败 >= 阈值（爆破特征）
    ip_counter = Counter(
        e["ip"] for e in fails
        if e["ip"] and e["ip"] not in ("-", "127.0.0.1", "::1"))
    for ip, count in ip_counter.most_common():
        if count < IP_FAIL_THRESHOLD:
            continue
        users = sorted({e["user"] for e in fails if e["ip"] == ip and e["user"]})
        result.add(
            "high",
            f"疑似口令爆破: 源 IP {ip} 失败 {count} 次",
            f"近 {days} 天 Security 4625 事件聚合\n目标账户: {', '.join(users[:10])}"
            + exposure,
            "在防火墙/主机层面封禁该 IP；核查是否有同 IP 的 4624 成功登录；启用账户锁定策略",
        )

    # medium：同一账户失败 >= 阈值
    user_counter = Counter(e["user"] for e in fails if e["user"])
    for user, count in user_counter.most_common():
        if count < ACCOUNT_FAIL_THRESHOLD:
            continue
        result.add(
            "medium",
            f"账户登录失败频繁: {user} 失败 {count} 次",
            f"近 {days} 天 Security 4625 事件聚合" + exposure,
            "确认是否为合法用户输错口令；否则按定向爆破处置并强制改密",
        )

    # info：4624 中 LogonType=10（RDP）成功登录来源，辅助溯源
    rdp_ips = sorted({e["ip"] for e in oks
                      if e["logon_type"] == "10"
                      and e["ip"] and e["ip"] not in ("-", "127.0.0.1", "::1")})
    if rdp_ips:
        result.add(
            "info",
            f"近 {days} 天 RDP 成功登录来源 {len(rdp_ips)} 个",
            "来源 IP: " + ", ".join(rdp_ips),
            "人工核对来源 IP 是否均为可信运维地址；陌生 IP 需立即排查",
        )

    result.stats = {
        "days": days,
        "events_parsed": len(events),
        "failed_logons": len(fails),
        "success_logons": len(oks),
    }
    return result
