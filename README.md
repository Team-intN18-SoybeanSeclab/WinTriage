# WinTriage

**中文** | [English](README_EN.md)

**Windows 主机入侵排查与安全基线自查工具** —— 面向授权巡检、护网前自查、应急处置场景，
快速回答一个问题：**这台 Windows 主机是否可能已经失陷，失陷点在哪**。

纯 Python 标准库实现，**零第三方依赖**：应急/巡检目标机往往不能装依赖，
直接拷贝整个目录即可运行，也可以用 PyInstaller 打成单文件 exe 即拷即用。

- 运行环境：Windows 10 / Server 2016+，Python 3.10+
- 数据采集全部通过标准库完成：`winreg`（注册表）、系统命令（`schtasks`/`net`/`wevtutil`）、
  PowerShell（`Get-CimInstance`/`Get-NetTCPConnection`/`Get-AuthenticodeSignature`）
- 普通用户可运行大部分模块；权限不足处**优雅降级**（记录 skipped 及原因，不崩溃）

## 功能模块

| 模块 | 检测内容 | 对应防守点 |
| --- | --- | --- |
| `persist` | 自启注册表（含 Wow6432Node）、启动文件夹、计划任务、服务 ImagePath | 防篡改 / 内核加固 |
| `procnet` | 进程-网络连接按 PID 关联：可疑命令行、异常外联、异常监听 | 网络防御 / 微隔离 |
| `webshell` | Web 目录脚本扫描：危险函数、家族特征、启发式打分 | 文件防御 |
| `account` | 管理员组成员、隐藏账户、Guest、密码/锁定策略、RDP+NLA、SMBv1 | 事前安全检查 |
| `eventlog` | Security 日志 4625/4624 聚合：爆破特征、远程登录溯源 | 事前检查 / 攻击溯源 |
| `baseline` | 文件 sha256 基线比对：新增 / 缺失 / 内容变更 | 防篡改 |

## 快速开始

```bash
# 全量巡检（默认全部六个模块）
python -m wintriage audit

# 只跑指定模块
python -m wintriage audit --modules persist,procnet,account

# 扫描 Web 目录（--path 可多次指定）
python -m wintriage audit --modules webshell --path C:\inetpub\wwwroot

# 生成 HTML / JSON 报告
python -m wintriage audit --out report.html
python -m wintriage audit --out report.json

# 文件完整性基线：先建档，后比对
python -m wintriage baseline create --path C:\inetpub\wwwroot --out baseline.json
python -m wintriage baseline check --baseline baseline.json
```

退出码约定（便于脚本化巡检）：有 high 发现返回 `2`，仅 medium/low 返回 `1`，干净返回 `0`。

PyInstaller 单文件打包（需在能联网装 PyInstaller 的机器上进行）：

```bash
pip install pyinstaller
pyinstaller -F -n wintriage wintriage/__main__.py
# 产出 dist/wintriage.exe，拷贝到目标机即可运行
```

## 典型输出示例

```text
================================================================
 WinTriage v0.1.0 巡检报告
 主机: PC    时间: 2026-08-18 09:30:00    耗时: 12.4s
================================================================

【persist】持久化点排查（自启注册表/启动文件夹/计划任务/服务）
  状态: ok
  统计: run_key_entries=9, startup_items=1, checked_services=213, checked_tasks=180
  [高] 疑似仿冒系统进程的自启项: svchost.exe
      证据: 位置: 注册表 HKCU\Software\Microsoft\Windows\CurrentVersion\Run
      建议: 立即隔离该文件并排查创建者；核对注册表/任务/服务的创建时间
  [低] 作者为空的第三方计划任务: \MyTask
      ...

【eventlog】登录日志分析（爆破特征/远程登录溯源）
  状态: skipped — 需管理员运行以读取 Security 日志（拒绝访问。）
  ...
----------------------------------------------------------------
 总计: 高 1 | 中 2 | 低 1 | 信息 5
 模块状态: ok×5, skipped×1
----------------------------------------------------------------
```

## 检测逻辑说明

### persist —— 持久化点排查
- 可执行文件位于 `%TEMP%`、`%APPDATA%`、`%LOCALAPPDATA%\Temp`、`C:\Users\Public`、
  `C:\ProgramData` 且非白名单常见项 → **高**；
- 文件名仿冒系统进程（`svchost.exe`、`lsass.exe` 等）但路径不在 System32 → **高**；
- 计划任务/自启项命令行命中 `powershell -enc/-nop/-w hidden`、`mshta`、
  `rundll32` 指向临时目录等可疑模式 → **中**；
- 服务 ImagePath 含空格且未加引号（unquoted service path 劫持面）→ **中**；
- 作者为空的第三方计划任务 → **低**，列出供人工复核；
- 对高/中危命中的文件抽查 `Get-AuthenticodeSignature` 验签，未签名则严重度升一级。

### procnet —— 进程-网络关联分析
- 进程命令行命中可疑模式（`-enc`、`mshta http`、`regsvr32 /i:http`、
  `certutil -urlcache`、`bitsadmin /transfer` 等，正则表集中在 `util.py`）→ **高**；
- 进程路径位于 Temp/AppData/Public 且存在 ESTABLISHED 外联 → **高**；
- 无 ExecutablePath（可能已自删除）且存在外联 → **中**；
- LISTENING 于非常用端口（非 80/443/445/3389/135-139 等白名单）且进程路径在用户目录 → **中**；
- 全部外联按进程汇总为信息级清单，供人工排查。

### webshell —— Webshell 扫描
- 按脚本家族匹配危险函数/特征：PHP（`eval`、`assert`、`system` 等命令执行函数、
  `base64_decode`+`eval` 组合、`$_POST`/`$_REQUEST` 动态调用）、
  ASP（`eval`/`execute`、`WScript.Shell`、`Shell.Application`）、
  JSP（`Runtime.getRuntime().exec`、`ProcessBuilder`、`defineClass`）；
- 已知家族特征：冰蝎（`rebeyond`）、哥斯拉（`EvalFunc`）、疑似编码密钥注释；
- 启发式：单行长度 > 500 且含危险函数；信息熵 > 5.5 且含 `base64_decode`；
  文件名 8 位以上疑似随机字符；
- 文件位于 upload/uploadfiles/images/file 等上传目录 → 加权升一级；
- 打分映射：score ≥ 60 → 高；30–59 → 中；< 30 不报告（阈值见模块顶部常量）。

### account —— 账户与安全配置
- 管理员组存在非预期成员 → **中**；成员数 > 5 → **低**；
- 本地账户名以 `$` 结尾（隐藏账户）→ **高**；Guest 启用 → **中**；
- 锁定阈值 = 从不（可无限爆破）→ **中**；密码最短 < 8 / 最长使用期限 = 无限 → **低**；
- RDP 开启且 NLA 未启用 → **中**；SMBv1 启用 → **中**。

### eventlog —— 登录日志分析
- 近 N 天（`--days`，默认 7）Security 4625 事件：同一源 IP 失败 ≥ 20 次 → **高**（爆破特征）；
- 同一账户失败 ≥ 10 次 → **中**；失败登录中远程类型（LogonType 3/10）占比写入证据；
- 4624 中 LogonType=10（RDP）成功登录来源 IP 列表 → 信息，辅助溯源；
- 仅做只读查询，不清理不修改任何日志。

### baseline —— 文件完整性基线
- `baseline create`：递归计算 sha256（>50MB 文件跳过并记录），生成 JSON 基线；
- `baseline check`：输出 新增 / 缺失 / 内容变更 三类清单；
- Web 场景下"新增脚本文件"与"脚本被修改"→ **高**，其余 → **中**。

## 权限说明

- 普通用户即可运行 persist / procnet / webshell / account / baseline；
- **eventlog 模块需要管理员权限**读取 Security 日志，否则该模块标记为
  `skipped` 并注明原因，其余模块照常执行；
- 普通权限下部分系统进程的 ExecutablePath/CommandLine 不可见，
  procnet 相关结论需结合进程名人工判断（报告中已注明）；
- 建议以管理员身份运行以获得完整结果；工具不会修改任何系统配置。

## 测试

```bash
python -m unittest discover -s tests -v
```

`tests/samples/` 下的样本为**教学级玩具文件**（两三行演示 `eval` 调用），
仅用于检测规则验证，无任何实际危害。

## 局限性与 Roadmap

已知局限：

- 启发式规则存在误报面（如 AppData 下的合法软件、开发机上的本地监听），
  报告中均给出证据供人工复核；
- 无内核态能力，对 Rootkit/驱动级隐藏无能为力；
- 进程命令行采集依赖 WMI/CIM，普通权限下视野不完整；
- 日志分析依赖 Windows 事件审计策略已开启。

Roadmap：

- Linux 主机版（SSH 登录排查、crontab/systemd 持久化）；
- 对接 Sigma/YARA 规则引擎，规则与检测逻辑解耦；
- 内存字符串扫描（无文件木马检测）；
- 与主机安全管理平台（如金钟罩类产品）对接的上报接口思路。

## 免责声明

本工具仅限**授权**的安全巡检、护网自查与应急处置场景使用。
工具不修改系统配置、不清理日志、不终止进程；所有检测结果均需人工复核确认。
使用者须对使用行为获得的书面授权负责，作者不承担任何因滥用产生的责任。
