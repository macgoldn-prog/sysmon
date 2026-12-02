import argparse

from rich.console import Console
from rich.live import Live

from sysmon.collector import SystemCollector
from sysmon.policy import ThresholdPolicy
from sysmon.renderer import TerminalRenderer
from sysmon.service import MonitoringService


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Multi-layer local system monitor")
    parser.add_argument("--interval", type=float, default=1.0, help="Poll interval in seconds")
    parser.add_argument("--disk", type=str, default="/", help="Disk mount path to monitor")
    parser.add_argument("--warn", type=float, default=70.0, help="Warning threshold percentage")
    parser.add_argument("--critical", type=float, default=85.0, help="Critical threshold percentage")
    parser.add_argument("--once", action="store_true", help="Print a single reading and exit")
    return parser


def main() -> None:
    args = build_parser().parse_args()
    console = Console()

    collector = SystemCollector(disk_path=args.disk)
    policy = ThresholdPolicy(warn_percent=args.warn, critical_percent=args.critical)
    service = MonitoringService(collector=collector, policy=policy)
    renderer = TerminalRenderer(disk_path=args.disk)

    if args.once:
        console.print(renderer.render(service.poll_once()))
        return

    try:
        with Live(console=console, refresh_per_second=4, screen=True) as live:
            service.watch(
                interval_seconds=args.interval,
                on_snapshot=lambda snap: live.update(renderer.render(snap)),
            )
    except KeyboardInterrupt:
        console.print("\nMonitoring stopped.")
