"""TLS key exchange probe (standard library only).

The probe sends a hand-built TLS 1.3 ClientHello that offers exactly the
groups we ask about and an EMPTY key_share list (RFC 8446, section 9.2).
A server that supports a group must answer with a HelloRetryRequest that
names the group it wants. A server that does not support the group sends an
alert. No key is ever generated and no handshake is completed.

Limit of this method: it shows that the server accepts the group when it is
offered. It does not show what a given browser negotiates, and it does not
test certificates or weaknesses.
"""

import os
import socket
import ssl
import struct
import subprocess
from typing import Callable, List, Optional

from .net import (
    MAX_TLS_RECORD,
    Deadline,
    NetworkError,
    ProtocolError,
    Resolved,
    SocketReader,
    clean_text,
    close_quietly,
    connect,
)

# --- Constants ----------------------------------------------------------------

GROUP_X25519MLKEM768 = 0x11EC
GROUP_X25519 = 0x001D
GROUP_SECP256R1 = 0x0017
GROUP_NAMES = {
    0x11EC: "X25519MLKEM768",
    0x001D: "X25519",
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x001E: "X448",
    0x11EB: "SecP256r1MLKEM768",
    0x11ED: "SecP384r1MLKEM1024",
}

# RFC 8446, section 4.1.3: the fixed "random" value that marks a HelloRetryRequest.
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

REC_ALERT = 21
REC_HANDSHAKE = 22
HS_SERVER_HELLO = 2

EXT_SERVER_NAME = 0x0000
EXT_SUPPORTED_GROUPS = 0x000A
EXT_SIGNATURE_ALGORITHMS = 0x000D
EXT_SUPPORTED_VERSIONS = 0x002B
EXT_KEY_SHARE = 0x0033

ALERT_HANDSHAKE_FAILURE = 40
ALERT_ILLEGAL_PARAMETER = 47
ALERT_PROTOCOL_VERSION = 70
ALERT_INSUFFICIENT_SECURITY = 71
ALERT_MISSING_EXTENSION = 109
NOT_SUPPORTED_ALERTS = (ALERT_HANDSHAKE_FAILURE, ALERT_ILLEGAL_PARAMETER, ALERT_INSUFFICIENT_SECURITY)

# Status codes (shared with ssh.py and report.py)
PQ_NEGOTIATED = "pq_hybrid_negotiated"
PQ_SUPPORTED = "pq_hybrid_supported"
NOT_SUPPORTED = "not_supported"
UNREACHABLE = "unreachable"
ERROR = "error"


def group_name(code: Optional[int]) -> str:
    if code is None:
        return "unknown"
    return GROUP_NAMES.get(code, "0x%04x" % code)


# --- Building the ClientHello ---------------------------------------------------


def _ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack(">HH", ext_type, len(body)) + body


def build_client_hello(
    server_name: Optional[str],
    groups: List[int],
    random_bytes: Callable[[int], bytes] = os.urandom,
) -> bytes:
    """Return one TLS record that holds a TLS 1.3 ClientHello.

    * ``supported_groups`` lists exactly ``groups``.
    * ``key_share`` is present and EMPTY (RFC 8446, section 9.2). Without it
      servers answer alert 109 (missing_extension) and the test would be wrong.
    * ``server_name`` is omitted when it is None (IP address targets).
    """
    if not groups:
        raise ValueError("at least one group is needed")
    exts = []
    if server_name:
        name = server_name.encode("ascii")
        # server_name_list: list length, name_type (0 = host_name), name length, name
        exts.append(_ext(EXT_SERVER_NAME, struct.pack(">HBH", len(name) + 3, 0, len(name)) + name))
    group_bytes = b"".join(struct.pack(">H", g) for g in groups)
    exts.append(_ext(EXT_SUPPORTED_GROUPS, struct.pack(">H", len(group_bytes)) + group_bytes))
    exts.append(_ext(EXT_SIGNATURE_ALGORITHMS, struct.pack(">HHH", 4, 0x0804, 0x0403)))
    exts.append(_ext(EXT_SUPPORTED_VERSIONS, b"\x02\x03\x04"))
    exts.append(_ext(EXT_KEY_SHARE, b"\x00\x00"))  # empty client_shares list
    ext_bytes = b"".join(exts)
    body = (
        b"\x03\x03"  # legacy_version
        + random_bytes(32)
        + b"\x20"
        + random_bytes(32)  # legacy_session_id (random, as middlebox-compat mode does)
        + struct.pack(">HH", 2, 0x1301)  # one cipher suite: TLS_AES_128_GCM_SHA256
        + b"\x01\x00"  # one compression method: null
        + struct.pack(">H", len(ext_bytes))
        + ext_bytes
    )
    handshake = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake


# --- Parsing the first record of the answer -----------------------------------


class Reply:
    """What the server's first TLS record was."""

    def __init__(self, kind: str, **kw):
        self.kind = kind  # "hrr", "server_hello", "alert", "other"
        self.alert: Optional[int] = kw.get("alert")
        self.alert_level: Optional[int] = kw.get("alert_level")
        self.selected_group: Optional[int] = kw.get("selected_group")
        self.record_type: Optional[int] = kw.get("record_type")
        self.tls13: bool = kw.get("tls13", False)

    def __repr__(self) -> str:  # helps in test output
        return "Reply(%s, alert=%r, group=%r)" % (self.kind, self.alert, self.selected_group)


def parse_reply(record_type: int, payload: bytes) -> Reply:
    """Parse one received record. Never raises on bad input; it raises ProtocolError only.

    ProtocolError means "the bytes do not look like TLS". Callers turn that
    into the status ``error``.
    """
    if record_type == REC_ALERT:
        if len(payload) < 2:
            raise ProtocolError("alert record is too short")
        return Reply("alert", alert_level=payload[0], alert=payload[1], record_type=record_type)
    if record_type != REC_HANDSHAKE:
        return Reply("other", record_type=record_type)

    if len(payload) < 4:
        raise ProtocolError("handshake record is too short")
    hs_type = payload[0]
    hs_len = int.from_bytes(payload[1:4], "big")
    if hs_type != HS_SERVER_HELLO:
        return Reply("other", record_type=record_type)
    if hs_len > len(payload) - 4:
        raise ProtocolError("ServerHello is split over several records or truncated")
    body = payload[4 : 4 + hs_len]

    # legacy_version (2) + random (32) + session_id (1+n) + cipher (2) + compression (1)
    if len(body) < 2 + 32 + 1:
        raise ProtocolError("ServerHello is too short")
    random_value = body[2:34]
    pos = 34
    sid_len = body[pos]
    pos += 1 + sid_len + 2 + 1
    if pos + 2 > len(body):
        raise ProtocolError("ServerHello has no extensions")
    ext_total = int.from_bytes(body[pos : pos + 2], "big")
    pos += 2
    end = pos + ext_total
    if end > len(body):
        raise ProtocolError("extension block is longer than the message")

    selected = None
    tls13 = False
    while pos < end:
        if pos + 4 > end:
            raise ProtocolError("extension header is cut off")
        ext_type = int.from_bytes(body[pos : pos + 2], "big")
        ext_len = int.from_bytes(body[pos + 2 : pos + 4], "big")
        pos += 4
        if pos + ext_len > end:
            raise ProtocolError("extension is longer than the extension block")
        data = body[pos : pos + ext_len]
        pos += ext_len
        if ext_type == EXT_KEY_SHARE and ext_len >= 2:
            selected = int.from_bytes(data[:2], "big")
        elif ext_type == EXT_SUPPORTED_VERSIONS and ext_len == 2:
            tls13 = data == b"\x03\x04"
    kind = "hrr" if random_value == HRR_RANDOM else "server_hello"
    return Reply(kind, selected_group=selected, record_type=record_type, tls13=tls13)


def read_reply(reader: SocketReader) -> Reply:
    """Read the first TLS record from the server and parse it."""
    header = reader.read_exact(5, 5)
    rec_type = header[0]
    version = int.from_bytes(header[1:3], "big")
    length = int.from_bytes(header[3:5], "big")
    if rec_type not in (20, 21, 22, 23) or (version >> 8) != 3:
        raise ProtocolError("the answer does not look like a TLS record")
    if length > MAX_TLS_RECORD:
        raise ProtocolError("TLS record is larger than the allowed maximum")
    return parse_reply(rec_type, reader.read_exact(length, MAX_TLS_RECORD))


# --- One probe ---------------------------------------------------------------------


class ProbeOutcome:
    """Result of one probe: a Reply, or the reason there was none."""

    def __init__(self, reply: Optional[Reply] = None, failure: Optional[str] = None, detail: str = ""):
        self.reply = reply
        self.failure = failure  # "timeout", "refused", "reset", "closed", "unreachable", "protocol", "other"
        self.detail = detail

    @property
    def answered(self) -> bool:
        return self.reply is not None


def probe_once(
    resolved: Resolved,
    port: int,
    groups: List[int],
    deadline: Deadline,
    connect_fn: Callable = connect,
) -> ProbeOutcome:
    sock = None
    try:
        sock = connect_fn(resolved, port, deadline)
        sock.sendall(build_client_hello(resolved.target.sni, groups))
        return ProbeOutcome(reply=read_reply(SocketReader(sock, deadline)))
    except NetworkError as exc:
        return ProbeOutcome(failure=exc.kind, detail=str(exc))
    except ProtocolError as exc:
        return ProbeOutcome(failure="protocol", detail=str(exc))
    except OSError as exc:
        return ProbeOutcome(failure="other", detail=clean_text(exc))
    finally:
        close_quietly(sock)


# --- The result ---------------------------------------------------------------------


class TlsResult:
    def __init__(self):
        self.status: str = ERROR
        self.reason: str = ""  # short code, see report.py
        self.detail: str = ""
        self.port: int = 443
        self.preferred: Optional[bool] = None  # True/False once support is known
        self.selected_group: Optional[str] = None  # group the server chose in the preference probe
        self.hybrid_probe: str = ""  # text summary of the hybrid-only probe
        self.control_probe: str = ""  # text summary of the X25519 control probe
        self.tls_version: Optional[str] = None
        self.cipher: Optional[str] = None
        self.openssl: Optional["OpenSslCheck"] = None

    def to_dict(self) -> dict:
        d = {
            "status": self.status,
            "reason": self.reason or None,
            "port": self.port,
            "preferred": self.preferred,
            "selected_group": self.selected_group,
            "probes": {"hybrid_only": self.hybrid_probe or None, "control_x25519": self.control_probe or None},
            "tls_version": self.tls_version,
            "cipher": self.cipher,
            "openssl_cross_check": self.openssl.to_dict() if self.openssl else None,
        }
        if self.detail:
            d["detail"] = self.detail
        return d


def describe_outcome(outcome: ProbeOutcome) -> str:
    if outcome.reply is None:
        return "no answer (%s)" % (outcome.failure or "unknown")
    r = outcome.reply
    if r.kind == "alert":
        return "alert %s" % r.alert
    if r.kind == "hrr":
        return "HelloRetryRequest, group %s" % group_name(r.selected_group)
    if r.kind == "server_hello":
        return "ServerHello, group %s" % group_name(r.selected_group)
    return "unexpected record type %s" % r.record_type


def _failure_status(outcome: ProbeOutcome):
    """Map a probe without a reply to (status, reason)."""
    if outcome.failure in ("timeout", "refused", "unreachable", "reset", "closed", "other"):
        return UNREACHABLE, outcome.failure
    return ERROR, "protocol"


def run_tls_check(
    resolved: Resolved,
    port: int,
    deadline: Deadline,
    probe: Callable = probe_once,
) -> TlsResult:
    """The full TLS key exchange check: hybrid probe, control, preference probe."""
    result = TlsResult()
    result.port = port

    hybrid = probe(resolved, port, [GROUP_X25519MLKEM768], deadline)
    result.hybrid_probe = describe_outcome(hybrid)

    # 1. The server answered with a HelloRetryRequest that picks the hybrid group.
    if hybrid.answered and hybrid.reply.kind == "hrr" and hybrid.reply.selected_group == GROUP_X25519MLKEM768:
        result.status = PQ_SUPPORTED
        result.reason = "hrr_selected_hybrid"
        _preference_probe(resolved, port, deadline, probe, result)
        return result

    # 2. A bug in the probe must never be reported as a fact about the server.
    if hybrid.answered and hybrid.reply.kind == "alert" and hybrid.reply.alert == ALERT_MISSING_EXTENSION:
        result.status = ERROR
        result.reason = "probe_alert_109"
        return result

    # 3. Could we not even connect? Then there is nothing more to test.
    if not hybrid.answered and (hybrid.failure in ("refused", "unreachable") or hybrid.detail == "connect timeout"):
        result.status = UNREACHABLE
        result.reason = hybrid.failure or "other"
        result.detail = hybrid.detail
        return result

    # 4. Everything else needs the control probe to be understood.
    control = probe(resolved, port, [GROUP_X25519], deadline)
    result.control_probe = describe_outcome(control)

    if not control.answered:
        if hybrid.answered:
            # The hybrid probe got an answer but the control did not: odd, report as error.
            result.status = ERROR
            result.reason = "control_failed"
            result.detail = describe_outcome(control)
            return result
        result.status, result.reason = _failure_status(control)
        result.detail = describe_outcome(control)
        return result

    creply = control.reply
    if creply.kind == "alert":
        if creply.alert in (ALERT_PROTOCOL_VERSION,) + NOT_SUPPORTED_ALERTS:
            # Even plain X25519 is refused. Most likely the server has no TLS 1.3,
            # so a hybrid TLS 1.3 group is impossible. The server did answer, so it is reachable.
            result.status = NOT_SUPPORTED
            result.reason = "no_tls13"
            return result
        result.status = UNREACHABLE
        result.reason = "control_alert"
        result.detail = "alert %s" % creply.alert
        return result
    if creply.kind not in ("hrr", "server_hello"):
        result.status = ERROR
        result.reason = "control_unexpected"
        result.detail = describe_outcome(control)
        return result

    # The control worked, so the server is reachable and speaks TLS 1.3.
    if hybrid.answered and hybrid.reply.kind == "alert" and hybrid.reply.alert in NOT_SUPPORTED_ALERTS:
        result.status = NOT_SUPPORTED
        result.reason = "alert_%d" % hybrid.reply.alert
        return result
    if hybrid.answered and hybrid.reply.kind == "hrr":
        # The server asked for a different group than the one we offered. Not expected.
        result.status = NOT_SUPPORTED
        result.reason = "hrr_other_group"
        result.detail = describe_outcome(hybrid)
        return result
    result.status = ERROR
    result.reason = "hybrid_unclear"
    result.detail = describe_outcome(hybrid)
    return result


def _preference_probe(resolved, port, deadline, probe, result: TlsResult) -> None:
    """Offer hybrid first and X25519 second. The group in the HRR shows the preference."""
    pref = probe(resolved, port, [GROUP_X25519MLKEM768, GROUP_X25519], deadline)
    if pref.answered and pref.reply.kind in ("hrr", "server_hello") and pref.reply.selected_group is not None:
        result.selected_group = group_name(pref.reply.selected_group)
        if pref.reply.selected_group == GROUP_X25519MLKEM768:
            result.status = PQ_NEGOTIATED
            result.reason = "hybrid_preferred"
            result.preferred = True
        else:
            result.preferred = False
            result.reason = "hybrid_not_preferred"
    else:
        result.reason = "preference_unknown"


# --- Information from a normal handshake ------------------------------------------


def handshake_info(resolved: Resolved, port: int, deadline: Deadline):
    """Negotiated TLS version and cipher from the standard ssl module.

    Information only. Certificates are NOT checked here, because this tool does
    not test certificates (and TLS 1.3 encrypts them).
    """
    sock = None
    try:
        sock = connect(resolved, port, deadline)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with ctx.wrap_socket(sock, server_hostname=resolved.target.sni) as tls:
            sock = None  # the TLS object now owns and closes the socket
            version = tls.version()
            cipher = tls.cipher()
            return (version, cipher[0] if cipher else None)
    except (NetworkError, ssl.SSLError, OSError, ValueError):
        return (None, None)
    finally:
        close_quietly(sock)


# --- Optional OpenSSL cross-check ------------------------------------------------


class OpenSslCheck:
    def __init__(self, path: str, version: str, group: Optional[str], matches: Optional[bool], note: str = ""):
        self.path = path
        self.version = version
        self.group = group  # text after "Negotiated TLS1.3 group:"
        self.matches = matches  # None when no comparison was possible
        self.note = note

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "version": self.version,
            "negotiated_group": self.group,
            "matches_probe": self.matches,
            "note": self.note or None,
        }


def parse_openssl_version(text: str) -> Optional[tuple]:
    """'OpenSSL 3.5.4 30 Sep 2025 (...)' -> (3, 5, 4). Returns None if it is not OpenSSL."""
    parts = text.split()
    if len(parts) < 2 or parts[0] != "OpenSSL":
        return None
    nums = []
    for piece in parts[1].split("."):
        digits = "".join(ch for ch in piece if ch.isdigit())
        if not digits:
            break
        nums.append(int(digits))
    return tuple(nums) if len(nums) >= 2 else None


def find_openssl(explicit: Optional[str] = None, environ: Optional[dict] = None) -> Optional[str]:
    env = os.environ if environ is None else environ
    candidate = explicit or env.get("PQ_CHECK_OPENSSL")
    if candidate and os.path.isfile(candidate):
        return candidate
    return None  # never searched on PATH: the cross-check only runs when the user asks for it


def parse_negotiated_group(output: str) -> Optional[str]:
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("Negotiated TLS1.3 group:"):
            return clean_text(line.split(":", 1)[1].strip(), 60)
    return None


def run_openssl_check(
    resolved: Resolved,
    port: int,
    probe_status: str,
    deadline: Deadline,
    openssl_path: Optional[str],
    runner: Callable = subprocess.run,
) -> Optional[OpenSslCheck]:
    """Cross-check with OpenSSL 3.5 or newer. Returns None if OpenSSL is not usable.

    No shell is used, stdin is closed, and there is a timeout.
    """
    if not openssl_path:
        return None
    try:
        timeout = min(10.0, max(deadline.remaining(), 1.0))
        vproc = runner([openssl_path, "version"], stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, shell=False)
        version_text = vproc.stdout.decode("utf-8", "replace").strip()
    except (OSError, subprocess.SubprocessError):
        return None
    version = parse_openssl_version(version_text)
    if version is None:
        return None
    version_label = ".".join(str(n) for n in version)
    if version < (3, 5):
        return OpenSslCheck(openssl_path, version_label, None, None, "OpenSSL is older than 3.5, skipped")

    host_port = ("[%s]:%d" if resolved.is_ipv6 else "%s:%d") % (resolved.ip, port)
    args = [openssl_path, "s_client", "-connect", host_port]
    if resolved.target.sni:
        args += ["-servername", resolved.target.sni]
    args += ["-tls1_3", "-groups", "X25519MLKEM768"]
    try:
        timeout = min(10.0, max(deadline.remaining(), 1.0))
        proc = runner(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout, shell=False)
        text = (proc.stdout + b"\n" + proc.stderr).decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return OpenSslCheck(openssl_path, version_label, None, None, "OpenSSL timed out")
    except (OSError, subprocess.SubprocessError):
        return OpenSslCheck(openssl_path, version_label, None, None, "OpenSSL could not be run")

    group = parse_negotiated_group(text)
    openssl_hybrid = group is not None and "MLKEM" in group.upper()
    probe_hybrid = probe_status in (PQ_SUPPORTED, PQ_NEGOTIATED)
    if probe_status in (UNREACHABLE, ERROR):
        matches = None
    else:
        matches = openssl_hybrid == probe_hybrid
    return OpenSslCheck(openssl_path, version_label, group, matches)
