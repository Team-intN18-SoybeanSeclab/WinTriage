# WinTriage

[中文](README.md) | **English**

**Windows host intrusion triage & security baseline audit tool** — built for authorized
inspection, pre-HW (defense exercise) self-checks, and incident response. It answers one
question fast: **is this Windows host likely compromised, and where**.

Pure Python standard library, **zero third-party dependencies**: target machines in IR /
inspection scenarios often cannot install packages — copy the whole directory and run,
or build a single-file exe with PyInstaller.

- Runtime: Windows 10 / Server 2016+, Python 3.10+
- All collection via stdlib: `winreg` (registry), system commands
  (`schtasks` / `net` / `wevtutil`), and PowerShell
  (`Get-CimInstance` / `Get-NetTCPConnection` / `Get-AuthenticodeSignature`)
- Most modules run as a normal user; privilege gaps **degrade gracefully**
  (module marked `skipped` with a reason, never a crash)

## Modules

| Module | What it checks | Defense point |
| --- | --- | --- |
| `persist` | Run keys (incl. Wow6432Node), startup folders, scheduled tasks, service ImagePath | Anti-tamper / kernel hardening |
| `procnet` | PID-joined process & network view: suspicious command lines, abnormal outbound connections, unusual listeners | Network defense / micro-segmentation |
| `webshell` | Web-directory script scan: dangerous functions, known family signatures, heuristic scoring | File defense |
| `account` | Local admin group, hidden accounts, Guest, password/lockout policy, RDP+NLA, SMBv1 | Pre-incident security audit |
| `eventlog` | Security log 4625/4624 aggregation: brute-force patterns, remote logon tracing | Pre-incident audit / attack tracing |
| `baseline` | File sha256 baseline diff: added / missing / modified | Anti-tamper |

## Quick start

```bash
# Full audit (all six modules)
python -m wintriage audit

# Selected modules only
python -m wintriage audit --modules persist,procnet,account

# Scan a web directory (--path can be repeated)
python -m wintriage audit --modules webshell --path C:\inetpub\wwwroot

# HTML / JSON report
python -m wintriage audit --out report.html
python -m wintriage audit --out report.json

# File integrity baseline: create, then check
python -m wintriage baseline create --path C:\inetpub\wwwroot --out baseline.json
python -m wintriage baseline check --baseline baseline.json
```

Exit codes (for scripted sweeps): `2` if any high finding, `1` if only medium/low, `0` if clean.

Single-file build with PyInstaller (on a machine with internet access):

```bash
pip install pyinstaller
pyinstaller -F -n wintriage wintriage/__main__.py
# produces dist/wintriage.exe — copy to the target host and run
```

## Sample output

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
      ...

----------------------------------------------------------------
 总计: 高 1 | 中 2 | 低 1 | 信息 5
 模块状态: ok×5, skipped×1
----------------------------------------------------------------
```

(Console output and reports are in Chinese; findings carry evidence and remediation advice.)

## Detection logic

### persist — persistence audit
- Executable located in `%TEMP%`, `%APPDATA%`, `%LOCALAPPDATA%\Temp`, `C:\Users\Public`,
  `C:\ProgramData` and not a known common item → **high**
- Filename masquerading as a system process (`svchost.exe`, `lsass.exe`, …) outside
  System32 → **high**
- Task / autorun command lines matching `powershell -enc/-nop/-w hidden`, `mshta`,
  `rundll32` pointing at temp dirs → **medium**
- Service ImagePath with spaces and no quotes (unquoted service path hijack) → **medium**
- Third-party scheduled tasks with empty author → **low**, listed for manual review
- Files behind high/medium findings are spot-checked with `Get-AuthenticodeSignature`;
  unsigned raises severity by one level

### procnet — process & network correlation
- Command line matches suspicious patterns (`-enc`, `mshta http`, `regsvr32 /i:http`,
  `certutil -urlcache`, `bitsadmin /transfer`, …; regex table lives in `util.py`) → **high**
- Process path under Temp/AppData/Public with an ESTABLISHED outbound connection → **high**
- No ExecutablePath (possibly self-deleted) with an outbound connection → **medium**
- LISTENING on an uncommon port (not 80/443/445/3389/135-139 …) from a user-directory
  path → **medium**
- All outbound connections summarized per process as info-level inventory

### webshell — webshell scan
- Per-family dangerous-function signatures: PHP (`eval`, `assert`, `system`,
  `base64_decode`+`eval` combo, `$_POST`/`$_REQUEST` dynamic calls),
  ASP (`eval`/`execute`, `WScript.Shell`, `Shell.Application`),
  JSP (`Runtime.getRuntime().exec`, `ProcessBuilder`, `defineClass`)
- Known family markers: Behinder (`rebeyond`), Godzilla (`EvalFunc`), suspected encoded-key comments
- Heuristics: single line > 500 chars with dangerous functions; entropy > 5.5 with
  `base64_decode`; filename with 8+ seemingly random characters
- Files under upload directories (upload/uploadfiles/images/file …) weighted up one level
- Score mapping: ≥ 60 → high; 30–59 → medium; < 30 not reported (thresholds are constants
  at the top of the module)

### account — accounts & security configuration
- Unexpected members in the local admin group → **medium**; more than 5 members → **low**
- Local account names ending with `$` (hidden accounts) → **high**; Guest enabled → **medium**
- Lockout threshold = never (unlimited brute force) → **medium**; min password length < 8 /
  no password expiry → **low**
- RDP enabled without NLA → **medium**; SMBv1 enabled → **medium**

### eventlog — logon log analysis
- Security 4625 events within N days (`--days`, default 7): same source IP failing ≥ 20
  times → **high** (brute-force pattern)
- Same account failing ≥ 10 times → **medium**; share of remote logon types
  (LogonType 3/10) included in evidence
- 4624 LogonType=10 (RDP) successful logon source IPs → info, aids tracing
- Read-only queries only; no logs are cleared or modified

### baseline — file integrity
- `baseline create`: recursive sha256 (files > 50 MB skipped and noted), JSON baseline
- `baseline check`: added / missing / modified lists
- Web scenario: "new script file" and "script modified" → **high**, others → **medium**

## Permissions

- persist / procnet / webshell / account / baseline run as a normal user
- **eventlog requires administrator** to read the Security log; otherwise the module is
  marked `skipped` with the reason and the rest run normally
- Without elevation some system processes hide ExecutablePath/CommandLine — procnet
  conclusions then need manual judgment by process name (noted in the report)
- Run as administrator for complete results; the tool never modifies system configuration

## Tests

```bash
python -m unittest discover -s tests -v
```

Files under `tests/samples/` are **toy teaching samples** (two or three lines demonstrating
`eval` calls) used solely to validate detection rules; they are harmless.

## Limitations & roadmap

Known limitations:

- Heuristics have a false-positive surface (e.g. legitimate software under AppData,
  local listeners on dev machines); findings always ship evidence for manual review
- No kernel-mode capability — blind to rootkits / driver-level hiding
- Process command-line collection relies on WMI/CIM; visibility is incomplete without elevation
- Log analysis depends on Windows audit policy being enabled

Roadmap:

- Linux host edition (SSH logon review, crontab/systemd persistence)
- Sigma/YARA rule-engine integration, decoupling rules from detection logic
- In-memory string scanning (fileless malware)
- Reporting interface ideas for host-security management platforms (EDR/HIDS-class products)

## Disclaimer

For **authorized** security inspection, pre-exercise self-checks, and incident response only.
The tool does not modify system configuration, clear logs, or terminate processes; all
findings require manual confirmation. Users are responsible for obtaining written
authorization for their usage; the author assumes no liability for misuse.
