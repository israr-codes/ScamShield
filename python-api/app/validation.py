import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from fastapi import HTTPException

LOCAL_SUFFIXES = (
    ".localhost",
    ".local",
    ".localdomain",
    ".lan",
    ".home.arpa",
    ".internal",
    ".intranet",
    ".invalid",
    ".test",
)
LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")


@dataclass(frozen=True)
class Indicator:
    kind: str
    value: str
    hostname: str | None = None
    ip: str | None = None


def _validate_public_ip(value: str) -> str:
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail={"code": "invalid_ip", "message": "Provide a valid IP address."},
        ) from exc
    if not address.is_global:
        raise HTTPException(
            status_code=422,
            detail={
                "code": "non_public_ip",
                "message": "Private, reserved, and local IP addresses cannot be sent to public threat providers.",
            },
        )
    return str(address)


def _validate_domain(value: str) -> str:
    domain = value.strip().rstrip(".").lower()
    if not domain or any(char.isspace() for char in domain) or any(char in domain for char in "/:@?#[]"):
        raise HTTPException(
            status_code=422,
            detail={"code": "invalid_domain", "message": "Provide a public hostname without a scheme, path, or port."},
        )

    try:
        ascii_domain = domain.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise HTTPException(
            status_code=422,
            detail={"code": "invalid_domain", "message": "The hostname is not a valid internationalized domain."},
        ) from exc

    if (
        len(ascii_domain) > 253
        or "." not in ascii_domain
        or ascii_domain.endswith(LOCAL_SUFFIXES)
        or ascii_domain in {"localhost"}
    ):
        raise HTTPException(
            status_code=422,
            detail={"code": "non_public_domain", "message": "Only public fully qualified domain names can be scanned."},
        )
    labels = ascii_domain.split(".")
    if any(len(label) > 63 or not LABEL_RE.fullmatch(label) for label in labels):
        raise HTTPException(
            status_code=422,
            detail={"code": "invalid_domain", "message": "The hostname contains an invalid label."},
        )
    try:
        ipaddress.ip_address(ascii_domain)
    except ValueError:
        return ascii_domain
    raise HTTPException(
        status_code=422,
        detail={"code": "use_ip_endpoint", "message": "Submit IP literals to the IP scan endpoint."},
    )


def normalize_url(value: str) -> Indicator:
    candidate = value.strip()
    if not candidate or len(candidate) > 2048 or any(ord(char) < 32 or char.isspace() for char in candidate):
        raise HTTPException(
            status_code=422,
            detail={"code": "invalid_url", "message": "URL must be a valid absolute HTTP(S) URL."},
        )

    try:
        parsed = urlsplit(candidate)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail={"code": "invalid_url", "message": "URL must be a valid absolute HTTP(S) URL."},
        ) from exc

    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc or not hostname:
        raise HTTPException(
            status_code=422,
            detail={"code": "invalid_url", "message": "Only absolute HTTP and HTTPS URLs can be scanned."},
        )
    if parsed.username is not None or parsed.password is not None:
        raise HTTPException(
            status_code=422,
            detail={"code": "credentials_not_allowed", "message": "URLs containing embedded credentials cannot be scanned."},
        )

    hostname = hostname.lower().rstrip(".")
    ip_value: str | None = None
    try:
        ip_value = _validate_public_ip(hostname)
    except HTTPException as error:
        if error.detail.get("code") != "invalid_ip":
            raise
        hostname = _validate_domain(hostname)

    normalized_port = port
    if (parsed.scheme.lower() == "http" and port == 80) or (parsed.scheme.lower() == "https" and port == 443):
        normalized_port = None
    rendered_host = f"[{hostname}]" if ":" in hostname else hostname
    netloc = f"{rendered_host}:{normalized_port}" if normalized_port else rendered_host
    normalized = urlunsplit(
        (
            parsed.scheme.lower(),
            netloc,
            parsed.path or "/",
            parsed.query,
            "",
        )
    )
    return Indicator(kind="url", value=normalized, hostname=hostname, ip=ip_value)


def normalize_domain(value: str) -> Indicator:
    domain = _validate_domain(value)
    return Indicator(kind="domain", value=domain, hostname=domain)


def normalize_ip(value: str) -> Indicator:
    ip = _validate_public_ip(value.strip())
    return Indicator(kind="ip", value=ip, ip=ip)
