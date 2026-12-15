#!/usr/bin/env python3
"""RansomGuard - 勒索病毒补丁核查与防护加固自查工具（只读）.

Usage:
  python main.py scan            # 运行全部模块
  python main.py patch           # 仅补丁核查
  python main.py harden          # 仅防护基线
  python main.py canary          # 仅勒索痕迹扫描
  python main.py scan --json out.json --html out.html
  python main.py --help

Safety: 所有操作均为只读检测 + 建议，不修改系统、不读取凭证、不外传数据。
"""
from __future__ import annotations

import argparse
import os
import platform
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.collector import Collector
from core.models import ScanReport, Severity
from modules import patch, harden, canary, report, fixer


BANNER = r"""
 ____                   ____  __  __    _    ____
|  _ \ ___  ___  ___   / ___||  \/  |  / \  |  _ \
| |_) / _ \/ __|/ _ \  \___ \| |\/| | / _ \ | |_) |
|  _ <  __/\__ \ (_) |  ___) | |  | |/ ___ \|  _ <
|_| \_\___||___/\___/  |____/|_|  |_/_/   \_\_| \_\
        RansomGuard · 勒索病毒补丁与防护自查（只读）
"""


def host_name() -> str:
    return f"{platform.node()} ({platform.system()} {platform.release()})"


def make_report() -> ScanReport:
    return ScanReport(host=host_name(), started_at=ScanReport.now())


def run_modules(report: ScanReport, names: list[str], collector: Collector,
                roots: list[str] | None = None) -> None:
    for name in names:
        if name == "patch":
            report.results.append(patch.run(collector))
        elif name == "harden":
            report.results.append(harden.run(collector))
        elif name == "canary":
            report.results.append(canary.run(collector, roots=roots))


def cmd_scan(args, collector: Collector) -> ScanReport:
    rep = make_report()
    run_modules(rep, ["patch", "harden", "canary"], collector, roots=args.roots)
    rep.finished_at = ScanReport.now()
    return rep


def cmd_single(args, collector: Collector, module: str) -> ScanReport:
    rep = make_report()
    run_modules(rep, [module], collector, roots=args.roots)
    rep.finished_at = ScanReport.now()
    return rep


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="RansomGuard",
        description="勒索病毒补丁核查与防护加固自查工具（只读检测）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="仅检测与建议，不修改系统、不读取凭证、不外传数据。",
    )
    p.add_argument("command", nargs="?", default="scan",
                   choices=["scan", "patch", "harden", "canary"],
                   help="运行模式（默认 scan 全量）")
    p.add_argument("--json", dest="json_out", help="导出 JSON 报告到指定路径")
    p.add_argument("--html", dest="html_out", help="导出 HTML 报告到指定路径")
    p.add_argument("--roots", nargs="*", help="canary 扫描根目录（默认用户目录）")
    p.add_argument("--quiet", action="store_true", help="不打印控制台报告")
    p.add_argument("--fix", action="store_true",
                   help="检测后执行分级加固修复（A级自动；需配合 --yes-b 才执行B级）")
    p.add_argument("--yes-b", action="store_true",
                   help="确认执行 B 级修复（改注册表，部分需重启）")
    p.add_argument("--dry-run", action="store_true",
                   help="只预览修复计划，不修改系统")
    p.add_argument("--rollback", dest="rollback_path",
                   help="回滚脚本输出路径（默认 <报告目录>/rollback.ps1）")
    p.add_argument("--no-color", action="store_true", help=argparse.SUPPRESS)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not args.quiet:
        print(BANNER)
    collector = Collector()
    if not collector.available:
        print("[!] 警告：PowerShell 不可用或非 Windows 主机，系统类检查将跳过。",
              file=sys.stderr)

    if args.command == "scan":
        rep = cmd_scan(args, collector)
    else:
        rep = cmd_single(args, collector, args.command)

    if not args.quiet:
        report.print_console(rep)
    if args.json_out:
        report.write_json(rep, args.json_out)
        print(f"[+] JSON 报告已写入: {args.json_out}")
    if args.html_out:
        report.write_html(rep, args.html_out)
        print(f"[+] HTML 报告已写入: {args.html_out}")

    # Optional graded hardening fix (read-only by default; explicit opt-in).
    if args.fix or args.dry_run:
        print("\n" + "=" * 68)
        print(" 分级加固修复")
        print("=" * 68)
        actions = fixer.plan(collector)
        if not actions:
            print(" [i] 未发现需要修复的加固项。")
        else:
            print(f" [i] 检测到 {len(actions)} 项待修复：")
            for a in actions:
                print(f"   [{a.level}] {a.id} — {a.title}"
                      f"{'  (需重启)' if a.restart_required else ''}")
            policy = "AB" if args.yes_b else "A"
            rollback = args.rollback_path or "rollback.ps1"
            fix_rep = fixer.execute(collector, actions, policy=policy,
                                    dry_run=args.dry_run, rollback_path=rollback)
            if args.dry_run:
                print(" [i] DRY-RUN：未修改任何系统设置。")
            else:
                print(f" [+] 已修复 {len(fix_rep.applied)} 项，"
                      f"跳过 {len(fix_rep.skipped)} 项，失败 {len(fix_rep.failed)} 项")
                if fix_rep.pending_reboot:
                    print(f" [!] 以下项需重启后生效: {', '.join(fix_rep.pending_reboot)}")
                print(f" [+] 回滚脚本: {rollback}")
                for err in fix_rep.errors:
                    print(f" [!] {err}")
            # Re-scan to verify fixes actually took effect.
            if not args.dry_run:
                verify = fixer.plan(collector)
                remaining = [a.id for a in verify]
                print(f" [i] 复检：剩余待修复 {len(remaining)} 项"
                      + (f" ({', '.join(remaining)})" if remaining else " — 全部生效"))

    # Exit code reflects worst finding for CI usage.
    if rep.worst in (Severity.CRITICAL, Severity.HIGH):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
