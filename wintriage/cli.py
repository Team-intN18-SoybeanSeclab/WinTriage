"""argparse 命令行入口：audit / baseline create / baseline check。

用法::

    python -m wintriage audit [--modules persist,procnet,... | all]
                              [--path DIR ...] [--days N] [--out report.html|json]
    python -m wintriage baseline create --path DIR [--out baseline.json]
    python -m wintriage baseline check  --baseline baseline.json

退出码：有 high 发现返回 2，仅 medium/low 返回 1，干净返回 0。
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time

from wintriage.core import DEFAULT_MODULES, MODULES, ModuleResult, load_module
from wintriage import report
from wintriage.modules import baseline as baseline_mod


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wintriage",
        description="WinTriage —— Windows 主机入侵排查与安全基线自查工具"
                    "（纯标准库，仅限授权场景使用）",
    )
    sub = parser.add_subparsers(dest="command", metavar="{audit,baseline}")

    p_audit = sub.add_parser("audit", help="执行安全巡检（默认全部模块）")
    p_audit.add_argument(
        "--modules", default="all",
        help="逗号分隔的模块列表或 all（可选: " + ",".join(MODULES) + "），默认 all")
    p_audit.add_argument(
        "--path", action="append", default=[], metavar="DIR",
        help="webshell/baseline 扫描目录，可多次指定")
    p_audit.add_argument(
        "--days", type=int, default=7, metavar="N",
        help="eventlog 回溯天数，默认 7")
    p_audit.add_argument(
        "--out", metavar="FILE",
        help="报告输出路径（.html 或 .json），缺省仅控制台摘要")

    p_base = sub.add_parser("baseline", help="文件完整性基线")
    bsub = p_base.add_subparsers(dest="baseline_command", metavar="{create,check}")
    p_create = bsub.add_parser("create", help="创建基线")
    p_create.add_argument("--path", required=True, metavar="DIR", help="基线目录")
    p_create.add_argument("--out", default="baseline.json", metavar="FILE",
                          help="基线输出路径，默认 baseline.json")
    p_check = bsub.add_parser("check", help="比对基线")
    p_check.add_argument("--baseline", required=True, metavar="FILE",
                         help="baseline create 生成的基线文件")
    return parser


def _parse_modules(parser: argparse.ArgumentParser, spec: str) -> list[str]:
    """解析 --modules 参数：all 或逗号分隔列表，去重并保持顺序。"""
    if spec.strip().lower() == "all":
        return list(DEFAULT_MODULES)
    names: list[str] = []
    for name in spec.split(","):
        name = name.strip()
        if not name:
            continue
        if name not in MODULES:
            parser.error(f"未知模块: {name}（可选: {','.join(MODULES)} 或 all）")
        if name not in names:
            names.append(name)
    if not names:
        parser.error("--modules 为空")
    return names


def _cmd_audit(parser: argparse.ArgumentParser, args: argparse.Namespace) -> int:
    names = _parse_modules(parser, args.modules)
    ctx = {"paths": list(args.path or []), "days": args.days}

    start = time.time()
    results: list[ModuleResult] = []
    for name in names:
        run_fn = load_module(name)
        try:
            res = run_fn(ctx)
        except Exception as exc:  # 单模块异常不应拖垮整体巡检
            res = ModuleResult(module=name, status="error",
                               note=f"模块运行异常: {exc!r}")
        results.append(res)
    meta = report.build_meta(start)

    report.print_console(results, meta)
    if args.out:
        if args.out.lower().endswith(".json"):
            report.write_json(results, meta, args.out)
        else:
            report.write_html(results, meta, args.out)
        print(f"\n报告已写入: {os.path.abspath(args.out)}")
    return report.exit_code(results)


def _cmd_baseline(args: argparse.Namespace) -> int:
    if args.baseline_command == "create":
        if not os.path.isdir(args.path):
            print(f"错误: 目录不存在: {args.path}", file=sys.stderr)
            return 1
        doc = baseline_mod.create_baseline(args.path)
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, ensure_ascii=False, indent=2)
        print(f"基线已生成: {os.path.abspath(args.out)}")
        print(f"  根目录: {doc['root']}")
        print(f"  文件数: {doc['file_count']}，跳过大文件: "
              f"{len(doc['skipped_large_files'])}，不可读: {doc['unreadable_files']}")
        return 0

    if args.baseline_command == "check":
        try:
            with open(args.baseline, "r", encoding="utf-8") as fh:
                doc = json.load(fh)
        except (OSError, json.JSONDecodeError) as exc:
            print(f"错误: 基线文件读取失败: {exc}", file=sys.stderr)
            return 1
        start = time.time()
        result = baseline_mod.check_baseline(doc)
        meta = report.build_meta(start)
        report.print_console([result], meta)
        return report.exit_code([result])

    print("错误: baseline 需要子命令 create 或 check", file=sys.stderr)
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "audit":
        return _cmd_audit(parser, args)
    if args.command == "baseline":
        return _cmd_baseline(args)
    parser.print_help()
    return 0
