from dataclasses import dataclass
from datetime import datetime
import psutil


@dataclass(frozen=True)
class SystemMetrics:
    timestamp: str
    cpu_percent: float
    ram_percent: float
    ram_used_gb: float
    ram_total_gb: float
    disk_percent: float
    disk_used_gb: float
    disk_total_gb: float


def _to_gb(num_bytes: int) -> float:
    return round(num_bytes / (1024 ** 3), 2)


class SystemCollector:
    def __init__(self, disk_path: str = "/", cpu_sample_seconds: float = 0.2) -> None:
        self.disk_path = disk_path
        self.cpu_sample_seconds = cpu_sample_seconds

    def sample(self) -> SystemMetrics:
        cpu = psutil.cpu_percent(interval=self.cpu_sample_seconds)
        mem = psutil.virtual_memory()
        disk = psutil.disk_usage(self.disk_path)

        return SystemMetrics(
            timestamp=datetime.now().strftime("%H:%M:%S"),
            cpu_percent=round(cpu, 1),
            ram_percent=round(mem.percent, 1),
            ram_used_gb=_to_gb(mem.used),
            ram_total_gb=_to_gb(mem.total),
            disk_percent=round(disk.percent, 1),
            disk_used_gb=_to_gb(disk.used),
            disk_total_gb=_to_gb(disk.total),
        )
