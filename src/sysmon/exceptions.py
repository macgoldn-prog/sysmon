class SysmonError(Exception):
    pass


class InputError(SysmonError, ValueError):
    pass


class AuthFailedError(SysmonError, PermissionError):
    pass


class ForbiddenError(SysmonError, PermissionError):
    pass


class StorageError(SysmonError):
    pass
