from __future__ import annotations

import logging

from sysmon.config import CAN_MANAGE_INCIDENTS, CAN_MANAGE_USERS, CAN_TUNE
from sysmon.exceptions import AuthFailedError, ForbiddenError
from sysmon.models import User, check_password_hash, make_password_hash

log = logging.getLogger("sysmon.auth")


class AuthManager:
    def __init__(self, users: dict[str, User] | None = None) -> None:
        self._users: dict[str, User] = dict(users) if users else {}

    def add_user(self, username: str, password: str, role: str, actor: User | None = None) -> User:
        if self._users and (actor is None or actor.role not in CAN_MANAGE_USERS):
            log.warning("Blocked user creation for '%s'", username)
            raise ForbiddenError("Admin role required to add users.")

        key = username.strip().lower()
        if key in self._users:
            raise AuthFailedError(f"User '{key}' already exists.")

        user = User(username=key, role=role, password_hash=make_password_hash(password))
        self._users[user.username] = user
        log.info("Added user '%s' (%s)", user.username, user.role)
        return user

    def login(self, username: str, password: str) -> User:
        key = (username or "").strip().lower()
        user = self._users.get(key)
        if user is None or not check_password_hash(password, user.password_hash):
            log.warning("Failed login for '%s'", key or "<blank>")
            raise AuthFailedError("Invalid username or password.")
        log.info("Login ok for '%s'", user.username)
        return user

    def check_tune(self, user: User) -> None:
        if user.role not in CAN_TUNE:
            log.warning("User '%s' (%s) blocked from tuning thresholds", user.username, user.role)
            raise ForbiddenError("Operator or admin role required to change thresholds.")

    def check_incidents(self, user: User) -> None:
        if user.role not in CAN_MANAGE_INCIDENTS:
            log.warning("User '%s' (%s) blocked from incident actions", user.username, user.role)
            raise ForbiddenError("Operator or admin role required to manage incidents.")
