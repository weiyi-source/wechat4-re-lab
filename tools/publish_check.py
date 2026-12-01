# -*- coding: utf-8 -*-
"""publish_check.py —— 发布前仓库卫生自检

检查四类问题（本仓库 R163 发布前实际踩过的）：
  1) 编码：所有文件必须 UTF-8；含 NUL 字节/二进制文件 → error
  2) 敏感信息：wxid 形式的真实账号、绝对用户路径、口令/密钥样式、内网地址 → warning（人工复核）
  3) 生成物：__pycache__ / *.pyc / _cache_*.pkl / *.dll / *.exe / 压缩包 → error
  4) 结构：README.md / LICENSE / .gitignore 必须存在

用法：
  python tools/publish_check.py [仓库根目录]
  # 可选：PUBLISH_PERSONAL_WORDS="词1,词2"（逗号分隔）额外扫描隐私词，只在本地环境变量里给，
  # 不要把真实姓名/账号写进本文件。

退出码：0 = 通过（可能只有 warning）；1 = 有 error。
"""
from __future__ import annotations

import os
import re
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = os.path.abspath(sys.argv[1] if len(sys.argv) > 1
                        else os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

SKIP_DIRS = {".git", "__pycache__"}
TEXT_EXT = {".md", ".py", ".cpp", ".h", ".hpp", ".bat", ".cmd", ".ps1", ".sh",
            ".json", ".txt", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".sql"}
BINARY_EXT = {".dll", ".exe", ".pyd", ".so", ".bin", ".7z", ".zip", ".rar", ".tar",
              ".gz", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".pdf",
              ".docx", ".pptx", ".xlsx", ".db", ".pkl"}
GENERATED_PREFIX = ("_cache_",)
REQUIRED = ("README.md", "LICENSE", ".gitignore", "DISCLAIMER.md", "SECURITY.md",
            "CONTRIBUTING.md")
MAX_TEXT_BYTES = 4 * 1024 * 1024   # 单个文本文件上限，防止把大 dump 提交进去

SECRET_PATTERNS = [
    ("wxid 形式的账号（可能是真号）", re.compile(r"wxid_[a-z0-9]{8,}")),
    ("绝对用户路径", re.compile(r"(?i)\b[A-Z]:[\\/]+Users[\\/]+[^\\/\s\"'<>]+|/home/[^/\s\"'<>]+")),
    ("口令/密钥样式", re.compile(r"(?i)(password|passwd|api[_-]?key|secret|token)\s*[:=]\s*[\"'][^\"']{8,}[\"']")),
    ("内网/虚拟化地址", re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b")),
]

extras = [w.strip() for w in os.environ.get("PUBLISH_PERSONAL_WORDS", "").split(",") if w.strip()]
if extras:
    SECRET_PATTERNS.append(("自定义隐私词", re.compile("|".join(re.escape(w) for w in extras))))

errors: list[str] = []
warnings: list[str] = []


def rel(p: str) -> str:
    return os.path.relpath(p, ROOT)


def walk():
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            yield os.path.join(dirpath, fn)


def check_structure() -> None:
    for name in REQUIRED:
        if not os.path.exists(os.path.join(ROOT, name)):
            errors.append("缺少必需文件: %s" % name)


def check_file(path: str) -> None:
    if os.path.abspath(path) == os.path.abspath(__file__):
        return  # 本工具源码里的正则字面量会自匹配，跳过自身
    name = os.path.basename(path)
    ext = os.path.splitext(name)[1].lower()
    r = rel(path)

    if ext in BINARY_EXT:
        errors.append("二进制/生成物文件: %s" % r)
        return
    if name.startswith(GENERATED_PREFIX) or name.endswith(".pyc"):
        errors.append("生成物文件: %s" % r)
        return

    try:
        raw = open(path, "rb").read()
    except OSError as exc:
        errors.append("读不了 %s: %s" % (r, exc))
        return

    if b"\x00" in raw[:8192]:
        errors.append("含 NUL 字节（疑似二进制/编码损坏）: %s" % r)
        return

    is_text = ext in TEXT_EXT or b"." not in raw[:4096] and len(raw) < 4096
    if not is_text:
        return

    if len(raw) > MAX_TEXT_BYTES:
        errors.append("文本文件过大（%d B）: %s" % (len(raw), r))
        return
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        errors.append("不是 UTF-8: %s (%s)" % (r, exc))
        return

    for no, line in enumerate(text.splitlines(), 1):
        for label, pat in SECRET_PATTERNS:
            if pat.search(line):
                warnings.append("%s:%d [%s] %s" % (r, no, label, line.strip()[:120]))


def main() -> int:
    if not os.path.isdir(ROOT):
        print("目录不存在:", ROOT)
        return 1
    files = [p for p in walk()]
    total = sum(os.path.getsize(p) for p in files if os.path.exists(p))
    print("仓库根: %s" % ROOT)
    print("文件数: %d，总大小: %.1f KB" % (len(files), total / 1024.0))
    print("-" * 60)

    check_structure()
    for p in files:
        check_file(p)

    for w in warnings:
        print("[warn] " + w)
    for e in errors:
        print("[ERROR] " + e)
    print("-" * 60)
    print("结果: %d error, %d warning" % (len(errors), len(warnings)))
    if errors:
        print("=> 不能发布，先修 error。")
        return 1
    print("=> 通过（warning 请人工复核后决定是否改）。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
