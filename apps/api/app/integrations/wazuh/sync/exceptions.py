class WazuhSyncError(Exception):
    """Base synchronization failure with no secret-bearing details."""


class WazuhSyncConfigurationError(WazuhSyncError):
    pass


class WazuhSyncPaginationError(WazuhSyncError):
    pass


class WazuhSyncEventError(WazuhSyncError):
    pass
