from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = ROOT_DIR / "data"
LOG_DIR = ROOT_DIR / "logs"

DB_PATH = DATA_DIR / "sysmon.db"
LOG_FILE = LOG_DIR / "sysmon.log"

WARN_MIN = 5.0
WARN_MAX = 99.0
DEFAULT_WARN = 70.0
DEFAULT_CRIT = 85.0

VALID_ROLES = ("viewer", "operator", "admin")
CAN_TUNE = frozenset({"operator", "admin"})
CAN_MANAGE_INCIDENTS = frozenset({"operator", "admin"})
CAN_MANAGE_USERS = frozenset({"admin"})

ALLOWED_TRANSITIONS: dict[str, set[str]] = {
    "open": {"acknowledged", "resolved"},
    "acknowledged": {"resolved", "open"},
    "resolved": set(),
}


def ensure_dirs() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
