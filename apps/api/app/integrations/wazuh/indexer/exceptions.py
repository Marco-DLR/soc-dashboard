class WazuhIndexerError(Exception):
    """Base error with secret-free messages."""


class IndexerConfigurationError(WazuhIndexerError):
    pass


class IndexerAuthenticationError(WazuhIndexerError):
    pass


class IndexerAuthorizationError(WazuhIndexerError):
    pass


class IndexerUnavailableError(WazuhIndexerError):
    pass


class IndexerTimeoutError(IndexerUnavailableError):
    pass


class IndexerIndexNotFound(WazuhIndexerError):
    pass


class IndexerPitExpired(WazuhIndexerError):
    """The read-only search snapshot expired and the bounded scan should restart."""


class IndexerProtocolError(WazuhIndexerError):
    pass
