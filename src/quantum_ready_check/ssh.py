"""SSH key exchange check: read the server's SSH_MSG_KEXINIT (RFC 4253).

We do not depend on the local ssh client. We open a TCP connection, read the
server banner, send our own banner, and read the first binary packet. At that
point the packet is still not encrypted. The first name-list in it is
``kex_algorithms``. Then we close the connection. We never log in and never
try a password.

This reads the server's list. It is not a finished key exchange.
"""

import re
from typing import Callable, List, Optional, Tuple

from . import __version__
from .net import (
    MAX_SSH_BANNER_LINE,
    MAX_SSH_PACKET,
    MAX_SSH_PRE_BANNER_BYTES,
    Deadline,
    NetworkError,
    ProtocolError,
    Resolved,
    SocketReader,
    clean_text,
    close_quietly,
    connect,
)
from .tls import ERROR, NOT_SUPPORTED, PQ_NEGOTIATED, PQ_SUPPORTED, UNREACHABLE

SSH_MSG_DISCONNECT = 1
SSH_MSG_KEXINIT = 20

PQ_KEX_METHODS = (
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
)
MAX_NAME_LIST = MAX_SSH_PACKET
MAX_KEX_ENTRIES = 64
CLIENT_BANNER = ("SSH-2.0-quantum-ready-check_%s\r\n" % __version__).encode("ascii")

_OPENSSH_RE = re.compile(r"OpenSSH_(\d+)\.(\d+)(?:p(\d+))?")
_NAME_RE = re.compile(r"^[\x21-\x7e]+$")  # printable ASCII without space


# --- Parsing ------------------------------------------------------------------------


def parse_banner_line(line: bytes) -> str:
    """Check one banner line and return it without the line ending."""
    text = line.rstrip(b"\r\n")
    if not text.startswith(b"SSH-"):
        raise ProtocolError("not an SSH banner")
    try:
        decoded = text.decode("ascii")
    except UnicodeDecodeError:
        decoded = text.decode("latin-1")
    if not (decoded.startswith("SSH-2.0-") or decoded.startswith("SSH-1.99-")):
        raise ProtocolError("unsupported SSH protocol version")
    return decoded


def parse_openssh_version(banner: str) -> Optional[Tuple[int, int]]:
    m = _OPENSSH_RE.search(banner)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)))


def parse_name_list(data: bytes, pos: int) -> Tuple[List[str], int]:
    """Read one name-list (uint32 length + comma separated ASCII names) at ``pos``."""
    if pos < 0 or pos + 4 > len(data):
        raise ProtocolError("name-list length is cut off")
    n = int.from_bytes(data[pos : pos + 4], "big")
    pos += 4
    if n > MAX_NAME_LIST or pos + n > len(data):
        raise ProtocolError("name-list is longer than the packet")
    raw = data[pos : pos + n]
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        raise ProtocolError("name-list is not ASCII")
    names = text.split(",") if text else []
    for name in names:
        if not _NAME_RE.match(name):
            raise ProtocolError("name-list has an invalid name")
    return names, pos + n


def parse_kexinit_payload(payload: bytes) -> List[str]:
    """Return ``kex_algorithms`` from a KEXINIT payload (starting at the message type byte)."""
    if len(payload) < 1:
        raise ProtocolError("empty packet")
    msg = payload[0]
    if msg == SSH_MSG_DISCONNECT:
        raise ProtocolError("the server sent a disconnect message")
    if msg != SSH_MSG_KEXINIT:
        raise ProtocolError("expected KEXINIT (20), got message type %d" % msg)
    if len(payload) < 1 + 16 + 4:
        raise ProtocolError("KEXINIT is too short")
    names, _end = parse_name_list(payload, 1 + 16)  # skip the 16 byte cookie
    return names


def parse_packet(data: bytes) -> bytes:
    """``data`` is everything after the 4 byte packet_length. Returns the payload."""
    if len(data) < 1:
        raise ProtocolError("empty packet")
    padding = data[0]
    if padding < 4 or padding > len(data) - 1:
        raise ProtocolError("padding length does not fit the packet")
    return data[1 : len(data) - padding]


def read_packet(reader: SocketReader) -> bytes:
    length = int.from_bytes(reader.read_exact(4, 4), "big")
    if length < 12 or length > MAX_SSH_PACKET:
        raise ProtocolError("packet length %d is not plausible" % length)
    return parse_packet(reader.read_exact(length, MAX_SSH_PACKET))


def read_banner(reader: SocketReader) -> str:
    """The server may send other text lines before its banner (RFC 4253, 4.2)."""
    total = 0
    while total <= MAX_SSH_PRE_BANNER_BYTES:
        line = reader.read_line(MAX_SSH_BANNER_LINE)
        total += len(line)
        if line.startswith(b"SSH-"):
            return parse_banner_line(line)
    raise ProtocolError("no SSH banner found")


# --- The result ---------------------------------------------------------------------------


class SshResult:
    def __init__(self):
        self.status: str = ERROR
        self.reason: str = ""
        self.detail: str = ""
        self.port: int = 22
        self.banner: Optional[str] = None
        self.software: Optional[str] = None
        self.openssh_version: Optional[Tuple[int, int]] = None
        self.kex_algorithms: List[str] = []
        self.pq_methods: List[str] = []  # in the order the server lists them
        self.first_is_pq: Optional[bool] = None

    def to_dict(self) -> dict:
        d = {
            "status": self.status,
            "reason": self.reason or None,
            "port": self.port,
            "banner": self.banner,
            "software": self.software,
            "openssh_version": ".".join(str(n) for n in self.openssh_version) if self.openssh_version else None,
            "pq_methods_offered": self.pq_methods,
            "pq_method_listed_first": self.first_is_pq,
            "kex_algorithms": self.kex_algorithms,
            "note": "This reads the server's list of methods. It is not a finished key exchange.",
        }
        if self.detail:
            d["detail"] = self.detail
        return d


def classify(kex: List[str], result: SshResult) -> None:
    """Fill status and the post-quantum fields from the server's kex_algorithms list."""
    result.kex_algorithms = [clean_text(n, 80) for n in kex[:MAX_KEX_ENTRIES]]
    result.pq_methods = [n for n in kex if n in PQ_KEX_METHODS]
    result.first_is_pq = bool(kex) and kex[0] in PQ_KEX_METHODS
    if not result.pq_methods:
        result.status = NOT_SUPPORTED
        result.reason = "no_pq_method"
    elif result.first_is_pq:
        result.status = PQ_NEGOTIATED
        result.reason = "pq_listed_first"
    else:
        result.status = PQ_SUPPORTED
        result.reason = "pq_supported_not_preferred"


def run_ssh_check(
    resolved: Resolved,
    port: int,
    deadline: Deadline,
    connect_fn: Callable = connect,
) -> SshResult:
    result = SshResult()
    result.port = port
    sock = None
    try:
        try:
            sock = connect_fn(resolved, port, deadline)
        except NetworkError as exc:
            result.status = UNREACHABLE
            result.reason = exc.kind
            result.detail = clean_text(exc)
            return result

        reader = SocketReader(sock, deadline)
        banner = read_banner(reader)
        result.banner = clean_text(banner, 200)
        software = banner.split("-", 2)[2] if banner.count("-") >= 2 else banner
        result.software = clean_text(software.split(" ")[0], 80)
        result.openssh_version = parse_openssh_version(banner)
        sock.sendall(CLIENT_BANNER)
        kex = parse_kexinit_payload(read_packet(reader))
        classify(kex, result)
    except NetworkError as exc:
        # Connected, but the server did not talk SSH to us.
        result.status = ERROR
        result.reason = exc.kind
        result.detail = clean_text(exc)
    except ProtocolError as exc:
        result.status = ERROR
        result.reason = "protocol"
        result.detail = clean_text(exc)
    except OSError as exc:
        result.status = ERROR
        result.reason = "other"
        result.detail = clean_text(exc)
    finally:
        close_quietly(sock)
    return result
