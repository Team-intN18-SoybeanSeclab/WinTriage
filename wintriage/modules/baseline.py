"""文件完整性基线：sha256 基线的创建与比对。

- create：递归计算 sha256（>50MB 文件跳过并记录），输出 JSON 基线文件；
- check：比对当前目录与基线，输出 新增/缺失/内容变更 三类清单，
  Web 目录场景下"新增脚本文件"与"脚本被修改"判 high，其余 medium。
"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime

from wintriage import __version__
from wintriage.core import ModuleResult
from wintriage import util

# 大文件跳过阈值（可调）
MAX_FILE_SIZE = 50 * 1024 * 1024

_HASH_CHUNK = 1024 * 1024


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(_HASH_CHUNK)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _scan_tree(root: str) -> tuple[list[dict], list[str], int]:
    """递归扫描目录，返回 (文件条目, 跳过大文件, 不可读文件数)。"""
    entries = []
    skipped_large = []
    unreadable = 0
    for dirpath, _dirs, files in os.walk(root):
        for fname in sorted(files):
            fpath = os.path.join(dirpath, fname)
            try:
                st = os.stat(fpath)
            except OSError:
                unreadable += 1
                continue
            rel = os.path.relpath(fpath, root).replace(os.sep, "/")
            if st.st_size > MAX_FILE_SIZE:
                skipped_large.append(rel)
                continue
            try:
                digest = _sha256_file(fpath)
            except OSError:
                unreadable += 1
                continue
            entries.append({
                "path": rel,
                "size": st.st_size,
                "sha256": digest,
                "mtime": datetime.fromtimestamp(st.st_mtime).isoformat(
                    sep=" ", timespec="seconds"),
            })
    return entries, skipped_large, unreadable


def create_baseline(root: str) -> dict:
    """创建基线文档（dict），由调用方负责写盘。"""
    root = os.path.abspath(root)
    entries, skipped_large, unreadable = _scan_tree(root)
    return {
        "tool": "WinTriage",
        "version": __version__,
        "type": "file-integrity-baseline",
        "created_at": datetime.now().isoformat(sep=" ", timespec="seconds"),
        "root": root,
        "max_file_size": MAX_FILE_SIZE,
        "file_count": len(entries),
        "skipped_large_files": skipped_large,
        "unreadable_files": unreadable,
        "files": entries,
    }


def check_baseline(doc: dict) -> ModuleResult:
    """按基线文档比对当前目录，返回 ModuleResult（模块名 baseline）。"""
    result = ModuleResult(module="baseline")
    root = doc.get("root", "")
    if not root or not os.path.isdir(root):
        result.status = "error"
        result.note = f"基线根目录不存在: {root or '(未记录)'}"
        return result

    old = {e["path"]: e for e in doc.get("files", [])}
    entries, skipped_large, unreadable = _scan_tree(root)
    new = {e["path"]: e for e in entries}

    added = sorted(set(new) - set(old))
    missing = sorted(set(old) - set(new))
    changed = sorted(
        p for p in set(old) & set(new)
        if old[p].get("sha256") != new[p].get("sha256"))

    for rel in added:
        if util.is_web_script(rel):
            result.add(
                "high",
                f"基线外新增脚本文件: {rel}",
                f"路径: {os.path.join(root, rel)}\n大小: {new[rel]['size']} 字节"
                f"\n修改时间: {new[rel]['mtime']}",
                "Web 目录新增脚本文件高度疑似 Webshell，立即人工确认内容并核对上传来源",
            )
        else:
            result.add(
                "medium",
                f"基线外新增文件: {rel}",
                f"路径: {os.path.join(root, rel)}",
                "确认新增文件来源；非预期文件建议移除并排查写入者",
            )

    for rel in changed:
        if util.is_web_script(rel):
            result.add(
                "high",
                f"脚本文件内容被篡改: {rel}",
                f"路径: {os.path.join(root, rel)}"
                f"\n基线 sha256: {old[rel].get('sha256')}"
                f"\n当前 sha256: {new[rel]['sha256']}",
                "与基线/备份比对差异内容，确认是否被植入恶意代码",
            )
        else:
            result.add(
                "medium",
                f"文件内容发生变更: {rel}",
                f"路径: {os.path.join(root, rel)}"
                f"\n基线 sha256: {old[rel].get('sha256')}"
                f"\n当前 sha256: {new[rel]['sha256']}",
                "确认变更是否为正常运维操作",
            )

    for rel in missing:
        result.add(
            "medium",
            f"基线文件缺失: {rel}",
            f"原路径: {os.path.join(root, rel)}（基线大小 {old[rel].get('size')} 字节）",
            "确认文件是否被恶意删除；必要时从备份恢复",
        )

    result.stats = {
        "baseline_created_at": doc.get("created_at", ""),
        "root": root,
        "checked_files": len(new),
        "added": len(added),
        "missing": len(missing),
        "changed": len(changed),
        "skipped_large": len(skipped_large),
        "unreadable": unreadable,
    }
    return result


def run(ctx: dict) -> ModuleResult:
    """audit 模式下的基线模块：需要 ctx['baseline'] 指向基线文件。"""
    result = ModuleResult(module="baseline")
    baseline_path = ctx.get("baseline")
    if not baseline_path:
        result.status = "skipped"
        result.note = ("audit 模式未指定基线文件；请使用 "
                       "`baseline create --path DIR` / `baseline check --baseline FILE` 子命令")
        return result
    try:
        with open(baseline_path, "r", encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        result.status = "error"
        result.note = f"基线文件读取失败: {exc}"
        return result
    return check_baseline(doc)
