from rich.panel import Panel
from rich.table import Table

from sysmon.policy import EvaluatedSnapshot, Severity


_STYLE_MAP: dict[Severity, str] = {
    Severity.OK: "bold green",
    Severity.WARN: "bold yellow",
    Severity.CRITICAL: "bold red",
}


class TerminalRenderer:
    def __init__(self, disk_path: str) -> None:
        self.disk_path = disk_path

    def render(self, snapshot: EvaluatedSnapshot) -> Panel:
        m = snapshot.metrics

        table = Table(expand=True, border_style="cyan")
        table.add_column("Metric", style="bold")
        table.add_column("Utilization", justify="right")
        table.add_column("Capacity", justify="right")
        table.add_column("Level", justify="center")

        table.add_row(
            "CPU",
            f"[{_STYLE_MAP[snapshot.cpu_severity]}]{m.cpu_percent:.1f}%[/]",
            "All cores",
            snapshot.cpu_severity.value.upper(),
        )
        table.add_row(
            "RAM",
            f"[{_STYLE_MAP[snapshot.ram_severity]}]{m.ram_percent:.1f}%[/]",
            f"{m.ram_used_gb:.2f} / {m.ram_total_gb:.2f} GB",
            snapshot.ram_severity.value.upper(),
        )
        table.add_row(
            f"Disk ({self.disk_path})",
            f"[{_STYLE_MAP[snapshot.disk_severity]}]{m.disk_percent:.1f}%[/]",
            f"{m.disk_used_gb:.2f} / {m.disk_total_gb:.2f} GB",
            snapshot.disk_severity.value.upper(),
        )

        subtitle = (
            f"Sampled: {m.timestamp}  |  Host: {snapshot.overall_status}  |  Ctrl+C to exit"
        )
        return Panel(table, title="Multi-Layer Infrastructure Monitor", subtitle=subtitle)
