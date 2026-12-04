import ssl


def ensure_tls_verification_enabled(verify: bool | str | ssl.SSLContext) -> None:
    if verify is False:
        raise ValueError("TLS verification cannot be disabled")
    if isinstance(verify, ssl.SSLContext) and (
        verify.verify_mode != ssl.CERT_REQUIRED or not verify.check_hostname
    ):
        raise ValueError("TLS certificate and hostname validation must remain enabled")


def is_absolute_unix_socket_path(path: str | None) -> bool:
    return isinstance(path, str) and path.startswith("/") and "\x00" not in path
