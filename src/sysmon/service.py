from collections.abc import Callable
import time

from sysmon.collector import SystemCollector
from sysmon.policy import EvaluatedSnapshot, ThresholdPolicy


class MonitoringService:
    def __init__(self, collector: SystemCollector, policy: ThresholdPolicy) -> None:
        self.collector = collector
        self.policy = policy

    def poll_once(self) -> EvaluatedSnapshot:
        raw_metrics = self.collector.sample()
        return self.policy.evaluate(raw_metrics)

    def watch(
        self,
        interval_seconds: float,
        on_snapshot: Callable[[EvaluatedSnapshot], None],
    ) -> None:
        sleep_time = max(0.2, interval_seconds)
        while True:
            snapshot = self.poll_once()
            on_snapshot(snapshot)
            time.sleep(sleep_time)
