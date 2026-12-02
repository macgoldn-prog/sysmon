import socket
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from sysmon.policy import EvaluatedSnapshot, Severity

_COLORS: dict[Severity, str] = {
    Severity.OK: "green",
    Severity.WARN: "yellow",
    Severity.CRITICAL: "bold red",
}


class TerminalRenderer:
    def __init__(self, disk_path: str) -> None:
        self.disk_path = disk_path
        self.hostname = socket.gethostname().split(".")[0]

    def render(self, snapshot: EvaluatedSnapshot, note: str = "") -> Panel:
        m = snapshot.metrics

        table = Table(expand=True, box=None, padding=(0, 1))
        table.add_column("RESOURCE", style="bold white")
        table.add_column("USAGE", justify="right")
        table.add_column("DETAIL", justify="right", style="dim")
        table.add_column("STATE", justify="right")

        rows = [
            ("CPU", m.cpu_percent, "all cores", snapshot.cpu_severity),
            ("RAM", m.ram_percent, f"{m.ram_used_gb:.1f}/{m.ram_total_gb:.1f} GB", snapshot.ram_severity),
            (f"DISK ({self.disk_path})", m.disk_percent, f"{m.disk_used_gb:.0f}/{m.disk_total_gb:.0f} GB", snapshot.disk_severity),
        ]

        for label, pct, detail, sev in rows:
            color = _COLORS[sev]
            table.add_row(
                label,
                f"[{color}]{pct:>5.1f}%[/]",
                detail,
                f"[{color}]{sev.value}[/]",
            )

        tag = f" · {note}" if note else ""
        header = Text.assemble(
            ("sysmon", "bold cyan"),
            (f" · {self.hostname} · {m.timestamp}{tag}", "dim"),
        )
        footer = Text("r refresh · p pause · [ ] warn · q quit", style="dim")

        return Panel(
            table,
            title=header,
            title_align="left",
            subtitle=footer,
            subtitle_align="left",
            border_style="bright_black",
            padding=(1, 1),
        )
