import logging
from sysmon.config import LOG_FILE, ensure_dirs


def init_logging(level: int = logging.INFO) -> None:
    ensure_dirs()
    logger = logging.getLogger("sysmon")
    if logger.handlers:
        return

    logger.setLevel(level)
    fmt = logging.Formatter("%(asctime)s %(levelname)s [%(name)s] %(message)s")

    fh = logging.FileHandler(LOG_FILE, encoding="utf-8")
    fh.setLevel(level)
    fh.setFormatter(fmt)

    sh = logging.StreamHandler()
    sh.setLevel(logging.WARNING)
    sh.setFormatter(fmt)

    logger.addHandler(fh)
    logger.addHandler(sh)
    logger.propagate = False
