"""Input validation, name resolution, time limits and safe socket reading.

Everything that touches the network goes through this module, so the limits
(timeouts, sizes) live in one place.
"""

import ipaddress
import re
import socket
import time
from typing import Callable, Optional

# --- Limits -----------------------------------------------------------------

STEP_TIMEOUT = 5.0  # seconds for every single network step
TOTAL_TIMEOUT = 20.0  # seconds for the whole run
MAX_TARGET_LENGTH = 253
MAX_LABEL_LENGTH = 63
MAX_TLS_RECORD = 16384 + 256  # RFC 8446: ciphertext may be 2^14 + 256
MAX_SSH_PACKET = 64 * 1024
MAX_SSH_BANNER_LINE = 255
MAX_SSH_PRE_BANNER_BYTES = 8 * 1024


# --- Errors -----------------------------------------------------------------


class QrcError(Exception):
    """Base class for expected problems. The CLI shows these without a traceback."""


class InputError(QrcError):
    """The target or an option is not valid."""


class ResolveError(QrcError):
    """The name could not be resolved to an address."""


class NetworkError(QrcError):
    """A network step failed: timeout, refused, reset, closed."""

    def __init__(self, kind: str, message: str = ""):
        super().__init__(message or kind)
        self.kind = kind  # "timeout", "refused", "reset", "closed", "unreachable", "other"


class ProtocolError(QrcError):
    """The peer sent data that is too large or does not follow the protocol."""


# --- Time limit ---------------------------------------------------------------


class Deadline:
    """Overall time limit for one run. The clock can be replaced in tests."""

    def __init__(self, total: float = TOTAL_TIMEOUT, clock: Callable[[], float] = time.monotonic):
        self._clock = clock
        self._end = clock() + total

    def remaining(self) -> float:
        return self._end - self._clock()

    def expired(self) -> bool:
        return self.remaining() <= 0

    def step(self, cap: float = STEP_TIMEOUT) -> float:
        """Timeout for the next step: the step limit, but never past the overall limit."""
        left = self.remaining()
        if left <= 0:
            raise NetworkError("timeout", "overall time limit reached")
        return min(cap, left)


# --- Target validation --------------------------------------------------------

_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$")


class Target:
    """A validated target: either a host name (ASCII, lower case) or an IP address."""

    def __init__(self, text: str, name: Optional[str], ip: Optional[str]):
        self.text = text  # as the user typed it (after trimming)
        self.name = name  # ASCII host name, or None for an IP literal
        self.ip_literal = ip  # normalized IP text, or None for a name

    @property
    def display(self) -> str:
        return self.name if self.name is not None else str(self.ip_literal)

    @property
    def sni(self) -> Optional[str]:
        """Server name for TLS. IP addresses must not be sent as SNI (RFC 6066)."""
        return self.name


def validate_target(raw: str) -> Target:
    """Check the target strictly. Raises InputError with a short reason code in args[0].

    Only a host name or an IP address is allowed. No scheme, path, port,
    user name, or spaces. IDN names are converted with the idna codec.
    """
    if not isinstance(raw, str):
        raise InputError("empty")
    text = raw.strip()
    if not text:
        raise InputError("empty")
    if len(text) > MAX_TARGET_LENGTH:
        raise InputError("too_long")
    if any(ord(c) < 33 or ord(c) == 127 for c in text):
        raise InputError("bad_chars")
    if "://" in text:
        raise InputError("has_scheme")
    if "@" in text:
        raise InputError("has_credentials")
    if "/" in text or "\\" in text or "?" in text or "#" in text:
        raise InputError("has_path")
    if text.startswith("[") or text.endswith("]"):
        raise InputError("has_brackets")

    # IP literals (IPv6 contains colons, so test this before the port check).
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        ip = None
    if ip is not None:
        if getattr(ip, "scope_id", None):
            raise InputError("bad_chars")
        return Target(text, None, str(ip))

    if ":" in text:
        raise InputError("has_port")

    name = text[:-1] if text.endswith(".") else text
    if not name:
        raise InputError("empty")
    if not name.isascii():
        try:
            name = name.encode("idna").decode("ascii")
        except UnicodeError:
            raise InputError("bad_name")
    name = name.lower()
    if len(name) > MAX_TARGET_LENGTH:
        raise InputError("too_long")
    labels = name.split(".")
    for label in labels:
        if not label or len(label) > MAX_LABEL_LENGTH or not _LABEL_RE.match(label):
            raise InputError("bad_name")
    # A last label with digits only is not a valid top-level domain.
    # It is most likely a mistyped IPv4 address such as 999.1.1.1 or 1.2.3.
    if labels[-1].isdigit():
        raise InputError("bad_ip")
    return Target(text, name, None)


def validate_port(value: object, option: str = "port") -> int:
    """Accept an integer from 1 to 65535 (or a string with only digits)."""
    if isinstance(value, bool):
        raise InputError("bad_port")
    if isinstance(value, str):
        if not value.isascii() or not value.isdigit():
            raise InputError("bad_port")
        value = int(value)
    if not isinstance(value, int) or not 1 <= value <= 65535:
        raise InputError("bad_port")
    return value


# --- Resolving ------------------------------------------------------------------


class Resolved:
    """The one address that is used for all steps of a run."""

    def __init__(self, target: Target, ip: str, family: int):
        self.target = target
        self.ip = ip
        self.family = family

    @property
    def is_private(self) -> bool:
        return is_private_address(self.ip)

    @property
    def is_ipv6(self) -> bool:
        return self.family == socket.AF_INET6


def is_private_address(ip: str) -> bool:
    """True for private, loopback, link-local and similar non-public addresses."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_unspecified
        or addr.is_multicast
    )


def resolve(
    target: Target,
    prefer: Optional[str] = None,
    getaddrinfo: Callable = socket.getaddrinfo,
) -> Resolved:
    """Resolve the name once. Returns the first IPv4 address, or the first IPv6
    address when only IPv6 exists. ``prefer`` can be "ipv4" or "ipv6" and then
    the other family is not used at all.
    """
    if prefer not in (None, "ipv4", "ipv6"):
        raise InputError("bad_family")

    if target.ip_literal is not None:
        addr = ipaddress.ip_address(target.ip_literal)
        family = socket.AF_INET6 if addr.version == 6 else socket.AF_INET
        if prefer == "ipv4" and family != socket.AF_INET:
            raise ResolveError("family_mismatch")
        if prefer == "ipv6" and family != socket.AF_INET6:
            raise ResolveError("family_mismatch")
        return Resolved(target, str(addr), family)

    want = {None: (socket.AF_INET, socket.AF_INET6), "ipv4": (socket.AF_INET,), "ipv6": (socket.AF_INET6,)}[prefer]
    try:
        infos = getaddrinfo(target.name, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ResolveError("not_found") from exc
    except (UnicodeError, OSError) as exc:
        raise ResolveError("not_found") from exc

    by_family = {}
    for family, _type, _proto, _canon, sockaddr in infos:
        if family in want and family not in by_family:
            by_family[family] = sockaddr[0]
    for family in want:  # IPv4 first, unless only IPv6 was asked for
        if family in by_family:
            ip = by_family[family]
            # Drop a zone id such as fe80::1%eth0; we only use the plain address.
            return Resolved(target, ip.split("%")[0], family)
    raise ResolveError("no_address" if infos else "not_found")


# --- Sockets --------------------------------------------------------------------


def connect(resolved: Resolved, port: int, deadline: Deadline) -> socket.socket:
    """Open a TCP connection to the already resolved address."""
    timeout = deadline.step()
    try:
        sock = socket.create_connection((resolved.ip, port), timeout=timeout)
    except socket.timeout as exc:
        raise NetworkError("timeout", "connect timeout") from exc
    except ConnectionRefusedError as exc:
        raise NetworkError("refused", "connection refused") from exc
    except ConnectionResetError as exc:
        raise NetworkError("reset", "connection reset") from exc
    except OSError as exc:
        raise NetworkError("unreachable", str(exc)) from exc
    sock.settimeout(timeout)
    return sock


class SocketReader:
    """Reads exact amounts from a socket and keeps what is left over.

    Every read has a hard maximum, so a hostile server cannot make us read
    without end. All socket problems become NetworkError.
    """

    def __init__(self, sock: socket.socket, deadline: Deadline):
        self._sock = sock
        self._deadline = deadline
        self._buf = bytearray()

    def _fill(self, want: int) -> None:
        while len(self._buf) < want:
            self._sock.settimeout(self._deadline.step())
            try:
                chunk = self._sock.recv(min(4096, max(want - len(self._buf), 1)))
            except socket.timeout as exc:
                raise NetworkError("timeout", "read timeout") from exc
            except ConnectionResetError as exc:
                raise NetworkError("reset", "connection reset") from exc
            except OSError as exc:
                raise NetworkError("other", str(exc)) from exc
            if not chunk:
                raise NetworkError("closed", "connection closed by the server")
            self._buf += chunk

    def read_exact(self, n: int, limit: int) -> bytes:
        if n < 0 or n > limit:
            raise ProtocolError("length %d is larger than the limit %d" % (n, limit))
        self._fill(n)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def read_line(self, limit: int) -> bytes:
        """Read up to and including a newline byte. Fails if the line is longer than limit."""
        while True:
            idx = self._buf.find(b"\n")
            if 0 <= idx < limit:
                out = bytes(self._buf[: idx + 1])
                del self._buf[: idx + 1]
                return out
            if len(self._buf) >= limit:
                raise ProtocolError("line is longer than %d bytes" % limit)
            self._fill(len(self._buf) + 1)


def close_quietly(sock: Optional[socket.socket]) -> None:
    if sock is None:
        return
    try:
        sock.close()
    except OSError:
        pass


def clean_text(value: object, limit: int = 120) -> str:
    """Make text from the network safe to print: printable ASCII only, limited length.

    This stops terminal escape sequences in banners or headers.
    """
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("latin-1")
    text = "".join(c if 32 <= ord(c) < 127 else "?" for c in str(value))
    return text[:limit]
