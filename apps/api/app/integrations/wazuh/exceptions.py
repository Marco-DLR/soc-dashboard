class WazuhError(Exception):
    """Base exception; messages intentionally contain no credentials or response body."""


class WazuhConfigurationError(WazuhError):
    pass


class WazuhAuthenticationError(WazuhError):
    pass


class WazuhAuthorizationError(WazuhError):
    pass


class WazuhUnavailableError(WazuhError):
    pass


class WazuhProtocolError(WazuhError):
    pass


class WazuhUnsupportedFeature(WazuhError):
    pass
