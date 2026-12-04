"""Proxy and CDN detection with one HTTPS HEAD request.

The request goes to the already resolved IP address, with the host name in
the Host header and in SNI. Redirects are not followed. Only Cloudflare is
recognized in this version, because only for Cloudflare do we have verified
facts about what its position in front of a site means.
"""

import http.client
import ssl
from typing import Callable, List, Optional, Tuple

from . import __version__
from .net import Deadline, NetworkError, Resolved, clean_text, close_quietly, connect

MAX_HEADER_VALUE = 200


class CdnInfo:
    def __init__(self):
        self.checked: bool = False  # True when we got an HTTP answer
        self.provider: Optional[str] = None  # "cloudflare" or None
        self.evidence: List[str] = []
        self.http_status: Optional[int] = None
        self.server_header: Optional[str] = None
        self.error: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "checked": self.checked,
            "provider": self.provider,
            "evidence": self.evidence,
            "http_status": self.http_status,
            "server_header": self.server_header,
            "error": self.error,
        }


def analyze_headers(headers: List[Tuple[str, str]], info: CdnInfo) -> None:
    """Look for Cloudflare in the response headers (names are not case sensitive)."""
    lowered = [(k.lower(), v) for k, v in headers]
    for name, value in lowered:
        if name == "server":
            info.server_header = clean_text(value, MAX_HEADER_VALUE)
    if any(name == "cf-ray" for name, _ in lowered):
        info.evidence.append("cf-ray header")
    if info.server_header and info.server_header.lower().startswith("cloudflare"):
        info.evidence.append("server: cloudflare")
    if info.evidence:
        info.provider = "cloudflare"


def head_request(resolved: Resolved, port: int, deadline: Deadline) -> Tuple[int, List[Tuple[str, str]]]:
    """HEAD / over TLS to the resolved address. Certificates are not checked (not our topic)."""
    sock = connect(resolved, port, deadline)
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        tls = ctx.wrap_socket(sock, server_hostname=resolved.target.sni)
        sock = tls
        host_header = resolved.target.display
        if resolved.is_ipv6 and resolved.target.name is None:
            host_header = "[%s]" % host_header
        conn = http.client.HTTPConnection(host_header, port, timeout=deadline.step())
        conn.sock = tls  # use our own connection instead of letting http.client connect
        conn.request(
            "HEAD",
            "/",
            headers={
                "Host": host_header,
                "User-Agent": "quantum-ready-check/%s" % __version__,
                "Accept": "*/*",
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        status = resp.status
        headers = list(resp.getheaders())[:100]
        resp.close()
        return status, headers
    finally:
        close_quietly(sock)


def detect_cdn(
    resolved: Resolved,
    port: int,
    deadline: Deadline,
    request: Callable = head_request,
) -> CdnInfo:
    """Never raises for network or protocol problems: they are stored in ``error``."""
    info = CdnInfo()
    try:
        status, headers = request(resolved, port, deadline)
    except NetworkError as exc:
        info.error = exc.kind
        return info
    except (ssl.SSLError, http.client.HTTPException, OSError, ValueError) as exc:
        info.error = clean_text(exc, 80) or type(exc).__name__
        return info
    info.checked = True
    info.http_status = status
    analyze_headers(headers, info)
    return info
