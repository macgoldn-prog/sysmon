from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum

from sysmon.config import (
    ALLOWED_TRANSITIONS,
    DEFAULT_CRIT,
    DEFAULT_WARN,
    VALID_ROLES,
    WARN_MAX,
    WARN_MIN,
)
from sysmon.exceptions import InputError


class Level(str, Enum):
    OK = "ok"
    WARN = "warn"
    CRIT = "crit"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def make_password_hash(password: str, salt: bytes | None = None) -> str:
    if not isinstance(password, str) or len(password) < 8:
        raise InputError("Password must be at least 8 characters.")
    raw_salt = salt if salt is not None else os.urandom(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=raw_salt, n=2**14, r=8, p=1)
    return f"{raw_salt.hex()}${dk.hex()}"


def check_password_hash(password: str, encoded: str) -> bool:
    if not password or "$" not in encoded:
        return False
    salt_hex, expected_hex = encoded.split("$", 1)
    try:
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(expected_hex)
    except ValueError:
        return False
    actual = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1)
    return hashlib.compare_digest(actual, expected)


@dataclass
class User:
    username: str
    role: str
    password_hash: str

    def __post_init__(self) -> None:
        name = self.username.strip().lower()
        if not name or len(name) > 40:
            raise InputError("Username must be 1-40 characters.")
        if self.role not in VALID_ROLES:
            raise InputError(f"Role must be one of {VALID_ROLES}.")
        if "$" not in self.password_hash:
            raise InputError("Password hash is missing salt separator.")
        self.username = name


@dataclass
class Host:
    host_id: str
    hostname: str
    mount: str = "/"

    def __post_init__(self) -> None:
        self.host_id = self.host_id.strip()
        self.hostname = self.hostname.strip()
        self.mount = self.mount.strip()
        if not self.host_id or not self.hostname:
            raise InputError("Host ID and hostname are required.")
        if not self.mount.startswith("/"):
            raise InputError("Mount path must start with '/'.")


@dataclass
class Policy:
    warn: float = DEFAULT_WARN
    crit: float = DEFAULT_CRIT

    def __post_init__(self) -> None:
        self.set_thresholds(self.warn, self.crit)

    def set_thresholds(self, warn: float, crit: float) -> None:
        if not (WARN_MIN <= warn <= WARN_MAX) or not (WARN_MIN <= crit <= WARN_MAX):
            raise InputError(f"must stay between {WARN_MIN} and {WARN_MAX}.")
        if warn >= crit:
            raise InputError("Waning threshold must be lower than critical threshold.")
        self.warn = float(warn)
        self.crit = float(crit)

    def classify(self, pct: float) -> Level:
        if pct < 0.0 or pct > 100.0:
            raise InputError("Percentage must be between 0 and 100.")
        if pct >= self.crit:
            return Level.CRIT
        if pct >= self.warn:
            return Level.WARN
        return Level.OK


@dataclass
class Incident:
    incident_id: str
    host_id: str
    metric: str
    level: Level
    summary: str
    status: str = "open"
    opened_at: str = field(default_factory=_now_iso)
    updated_at: str = field(default_factory=_now_iso)

    def __post_init__(self) -> None:
        self.incident_id = self.incident_id.strip()
        self.host_id = self.host_id.strip()
        self.metric = self.metric.strip().lower()
        self.summary = self.summary.strip()
        if not self.incident_id or not self.host_id or not self.summary:
            raise InputError("Incident ID, host ID, and summary are required.")
        if self.metric not in {"cpu", "ram", "disk"}:
            raise InputError("Metric must be cpu, ram, or disk.")
        if isinstance(self.level, str):
            self.level = Level(self.level.lower())
        if self.status not in ALLOWED_TRANSITIONS:
            raise InputError(f"Unknown status '{self.status}'.")

    def move_to(self, next_status: str) -> None:
        if next_status not in ALLOWED_TRANSITIONS.get(self.status, set()):
            raise InputError(f"Cannot move incident from '{self.status}' to '{next_status}'.")
        self.status = next_status
        self.updated_at = _now_iso()
