import argparse
import select
import sys
import termios
import threading
import tty

from rich.console import Console
from rich.live import Live

from sysmon.collector import SystemCollector
from sysmon.policy import ThresholdPolicy
from sysmon.renderer import TerminalRenderer
from sysmon.service import MonitoringService


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sysmon", description="Local system resource monitor")
    p.add_argument("-i", "--interval", type=float, default=1.0, help="poll interval in seconds")
    p.add_argument("-d", "--disk", type=str, default="/", help="disk mount path")
    p.add_argument("-w", "--warn", type=float, default=70.0, help="warning threshold %%")
    p.add_argument("-c", "--critical", type=float, default=85.0, help="critical threshold %%")
    p.add_argument("--once", action="store_true", help="print once and exit")
    return p


def _watch_keys(stop: threading.Event, on_key) -> None:
    if not sys.stdin.isatty():
        return
    fd = sys.stdin.fileno()
    saved = termios.tcgetattr(fd)
    try:
        tty.setcbreak(fd)
        while not stop.is_set():
            if select.select([fd], [], [], 0.1)[0]:
                ch = sys.stdin.read(1)
                if ch:
                    on_key(ch)
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, saved)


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

    stop = threading.Event()
    wake = threading.Event()
    paused = False
    note = ""

    def on_key(ch: str) -> None:
        nonlocal paused, note
        key = ch.lower()
        if key == "q":
            stop.set()
            wake.set()
        elif key == "r":
            note = "refreshed"
            wake.set()
        elif key == "p":
            paused = not paused
            note = "paused" if paused else ""
            wake.set()
        elif ch == "[":
            policy.warn_percent = max(5.0, policy.warn_percent - 5.0)
            note = f"warn {policy.warn_percent:.0f}%"
            wake.set()
        elif ch == "]":
            policy.warn_percent = min(policy.critical_percent - 1.0, policy.warn_percent + 5.0)
            note = f"warn {policy.warn_percent:.0f}%"
            wake.set()

    threading.Thread(target=_watch_keys, args=(stop, on_key), daemon=True).start()
    interval = max(0.2, args.interval)
    last_snap = None

    try:
        with Live(console=console, refresh_per_second=4, screen=True) as live:
            while not stop.is_set():
                forced = wake.is_set()
                wake.clear()

                if not paused or forced or last_snap is None:
                    if not paused or note == "refreshed" or last_snap is None:
                        last_snap = service.poll_once()
                    live.update(renderer.render(last_snap, note=note))
                    if note == "refreshed":
                        note = "paused" if paused else ""

                wake.wait(timeout=interval)
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
