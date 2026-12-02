from dataclasses import dataclass
from enum import Enum

from sysmon.collector import SystemMetrics


class Severity(str, Enum):
    OK = "ok"
    WARN = "warn"
    CRITICAL = "critical"


@dataclass(frozen=True)
class EvaluatedSnapshot:
    metrics: SystemMetrics
    cpu_severity: Severity
    ram_severity: Severity
    disk_severity: Severity
    overall_status: str


class ThresholdPolicy:
    def __init__(self, warn_percent: float = 70.0, critical_percent: float = 85.0) -> None:
        if warn_percent >= critical_percent:
            raise ValueError("warn_percent must be lower than critical_percent")
        self.warn_percent = warn_percent
        self.critical_percent = critical_percent

    def classify(self, percent: float) -> Severity:
        if percent >= self.critical_percent:
            return Severity.CRITICAL
        if percent >= self.warn_percent:
            return Severity.WARN
        return Severity.OK

    def evaluate(self, metrics: SystemMetrics) -> EvaluatedSnapshot:
        cpu_sev = self.classify(metrics.cpu_percent)
        ram_sev = self.classify(metrics.ram_percent)
        disk_sev = self.classify(metrics.disk_percent)

        severities = {cpu_sev, ram_sev, disk_sev}
        if Severity.CRITICAL in severities:
            status = "CRITICAL"
        elif Severity.WARN in severities:
            status = "ELEVATED"
        else:
            status = "HEALTHY"

        return EvaluatedSnapshot(
            metrics=metrics,
            cpu_severity=cpu_sev,
            ram_severity=ram_sev,
            disk_severity=disk_sev,
            overall_status=status,
        )
