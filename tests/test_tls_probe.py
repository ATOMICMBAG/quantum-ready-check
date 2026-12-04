import socket
import subprocess
import threading

import pytest

from quantum_ready_check import tls
from quantum_ready_check.net import Deadline, NetworkError, ProtocolError, Resolved, validate_target
from quantum_ready_check.tls import (
    ERROR,
    NOT_SUPPORTED,
    PQ_NEGOTIATED,
    PQ_SUPPORTED,
    UNREACHABLE,
    ProbeOutcome,
    Reply,
    run_tls_check,
)

import tls_samples as S
from test_net import FakeSock
from test_tls_parse import _parse_extensions, parse_record

HYBRID, X25519 = 0x11EC, 0x001D


def resolved(name="example.org"):
    t = validate_target(name)
    return Resolved(t, "192.0.2.10", socket.AF_INET)


def answer(record_bytes):
    return ProbeOutcome(reply=parse_record(record_bytes))


def fail(kind, detail=""):
    return ProbeOutcome(failure=kind, detail=detail or kind)


class Script:
    """A fake probe function. Maps the offered groups to a prepared outcome."""

    def __init__(self, table):
        self.table = table
        self.calls = []

    def __call__(self, resolved_, port, groups, deadline):
        key = tuple(groups)
        self.calls.append(key)
        return self.table[key]


def run(table):
    script = Script(table)
    return run_tls_check(resolved(), 443, Deadline(), probe=script), script


# --- Every status is reachable ---------------------------------------------------------


def test_status_pq_hybrid_negotiated():
    res, script = run({(HYBRID,): answer(S.HRR_HYBRID), (HYBRID, X25519): answer(S.HRR_HYBRID)})
    assert res.status == PQ_NEGOTIATED
    assert res.preferred is True
    assert res.selected_group == "X25519MLKEM768"
    assert script.calls == [(HYBRID,), (HYBRID, X25519)]  # no control needed when it works


def test_status_pq_hybrid_supported_not_preferred():
    res, _ = run({(HYBRID,): answer(S.HRR_HYBRID), (HYBRID, X25519): answer(S.HRR_X25519)})
    assert res.status == PQ_SUPPORTED
    assert res.preferred is False
    assert res.reason == "hybrid_not_preferred"
    assert res.selected_group == "X25519"


def test_status_pq_hybrid_supported_when_preference_is_unknown():
    res, _ = run({(HYBRID,): answer(S.HRR_HYBRID), (HYBRID, X25519): fail("closed")})
    assert res.status == PQ_SUPPORTED
    assert res.preferred is None
    assert res.reason == "preference_unknown"


@pytest.mark.parametrize("rec,reason", [(S.ALERT_40, "alert_40"), (S.ALERT_47, "alert_47"), (S.ALERT_71, "alert_71")])
def test_status_not_supported_with_working_control(rec, reason):
    res, script = run({(HYBRID,): answer(rec), (X25519,): answer(S.HRR_X25519)})
    assert res.status == NOT_SUPPORTED
    assert res.reason == reason
    assert script.calls == [(HYBRID,), (X25519,)]


def test_real_openssl30_server_replies_give_not_supported():
    """Recorded replies of a real server with OpenSSL 3.0 (no hybrid group)."""
    res, _ = run({(HYBRID,): answer(S.REAL_OPENSSL30_HYBRID), (X25519,): answer(S.REAL_OPENSSL30_X25519)})
    assert res.status == NOT_SUPPORTED


def test_real_cloudflare_and_google_replies_give_hybrid():
    for host in (S.REAL_CLOUDFLARE_HYBRID, S.REAL_GOOGLE_HYBRID):
        res, _ = run({(HYBRID,): answer(host), (HYBRID, X25519): answer(S.REAL_CLOUDFLARE_BOTH)})
        assert res.status == PQ_NEGOTIATED


def test_status_unreachable_connect_refused_skips_the_control():
    res, script = run({(HYBRID,): fail("refused")})
    assert res.status == UNREACHABLE
    assert res.reason == "refused"
    assert script.calls == [(HYBRID,)]


def test_status_unreachable_connect_timeout_skips_the_control():
    res, script = run({(HYBRID,): fail("timeout", "connect timeout")})
    assert res.status == UNREACHABLE
    assert script.calls == [(HYBRID,)]


def test_status_unreachable_when_control_also_fails():
    res, _ = run({(HYBRID,): fail("timeout", "read timeout"), (X25519,): fail("timeout", "read timeout")})
    assert res.status == UNREACHABLE
    assert res.reason == "timeout"


def test_not_supported_is_never_claimed_without_a_working_control():
    # Alert 40 on the hybrid probe, but the control gets no answer: do not claim "not supported".
    res, _ = run({(HYBRID,): answer(S.ALERT_40), (X25519,): fail("reset")})
    assert res.status == ERROR
    assert res.reason == "control_failed"


def test_control_alert_other_than_handshake_failure_is_unreachable_or_blocked():
    res, _ = run({(HYBRID,): answer(S.ALERT_40), (X25519,): answer(S.alert(112))})
    assert res.status == UNREACHABLE
    assert res.reason == "control_alert"


@pytest.mark.parametrize("rec", [S.ALERT_70, S.ALERT_40])
def test_server_without_tls13_is_not_supported(rec):
    res, _ = run({(HYBRID,): answer(S.ALERT_40), (X25519,): answer(rec)})
    assert res.status == NOT_SUPPORTED
    assert res.reason == "no_tls13"


def test_alert_109_is_a_probe_bug_never_a_server_result():
    res, script = run({(HYBRID,): answer(S.ALERT_109)})
    assert res.status == ERROR
    assert res.reason == "probe_alert_109"
    assert script.calls == [(HYBRID,)]


def test_status_error_for_garbage():
    res, _ = run({(HYBRID,): fail("protocol", "not TLS"), (X25519,): fail("protocol", "not TLS")})
    assert res.status == ERROR
    assert res.reason == "protocol"


def test_hybrid_probe_dropped_but_control_works_is_an_error_not_a_verdict():
    res, _ = run({(HYBRID,): fail("reset"), (X25519,): answer(S.HRR_X25519)})
    assert res.status == ERROR
    assert res.reason == "hybrid_unclear"


def test_hrr_with_another_group_is_not_supported():
    res, _ = run({(HYBRID,): answer(S.hrr(0x0017)), (X25519,): answer(S.HRR_X25519)})
    assert res.status == NOT_SUPPORTED
    assert res.reason == "hrr_other_group"


def test_server_hello_instead_of_hrr_is_unclear():
    res, _ = run({(HYBRID,): answer(S.SERVER_HELLO_X25519), (X25519,): answer(S.HRR_X25519)})
    assert res.status == ERROR


def test_to_dict_has_the_documented_keys():
    res, _ = run({(HYBRID,): answer(S.HRR_HYBRID), (HYBRID, X25519): answer(S.HRR_HYBRID)})
    d = res.to_dict()
    assert set(d) >= {"status", "reason", "port", "preferred", "selected_group", "probes", "tls_version", "cipher", "openssl_cross_check"}


# --- probe_once with a scripted socket ------------------------------------------------------


class SendSock(FakeSock):
    def __init__(self, chunks, end="eof", send_error=None):
        super().__init__(chunks, end)
        self.sent = b""
        self.send_error = send_error

    def sendall(self, data):
        if self.send_error:
            raise self.send_error
        self.sent += data


def test_probe_once_sends_the_hello_and_parses_the_answer():
    sock = SendSock([S.HRR_HYBRID])
    out = tls.probe_once(resolved(), 443, [HYBRID], Deadline(), connect_fn=lambda r, p, d: sock)
    assert out.reply.kind == "hrr" and out.reply.selected_group == HYBRID
    assert _parse_extensions(sock.sent)[0x000A] == b"\x00\x02\x11\xec"
    assert sock.closed


def test_probe_once_does_not_send_an_ip_address_as_sni():
    sock = SendSock([S.ALERT_40])
    r = Resolved(validate_target("192.0.2.5"), "192.0.2.5", socket.AF_INET)
    tls.probe_once(r, 443, [HYBRID], Deadline(), connect_fn=lambda *a: sock)
    assert 0x0000 not in _parse_extensions(sock.sent)


@pytest.mark.parametrize(
    "sock,failure",
    [
        (SendSock([], end="timeout"), "timeout"),
        (SendSock([], end="reset"), "reset"),
        (SendSock([]), "closed"),
        (SendSock([b"HTTP/1.1 400 Bad Request\r\n\r\n"]), "protocol"),
        (SendSock([], send_error=BrokenPipeError()), "other"),
    ],
)
def test_probe_once_turns_failures_into_outcomes(sock, failure):
    out = tls.probe_once(resolved(), 443, [HYBRID], Deadline(), connect_fn=lambda *a: sock)
    assert out.reply is None
    assert out.failure == failure
    assert sock.closed


def test_probe_once_connect_errors():
    def refuse(*a):
        raise NetworkError("refused", "connection refused")

    out = tls.probe_once(resolved(), 443, [HYBRID], Deadline(), connect_fn=refuse)
    assert out.failure == "refused"


# --- A real local server (sockets on 127.0.0.1) --------------------------------------------


class LocalTlsServer:
    """Answers the probe like a TLS 1.3 server that supports `supported` groups,
    in the order of its own preference. Uses the recorded/built replies."""

    def __init__(self, supported, behaviour="normal"):
        self.supported = supported
        self.behaviour = behaviour
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        self.sock.settimeout(10)
        try:
            while True:
                conn, _ = self.sock.accept()
                threading.Thread(target=self.handle, args=(conn,), daemon=True).start()
        except OSError:
            pass

    def handle(self, conn):
        try:
            conn.settimeout(5)
            header = conn.recv(5)
            length = int.from_bytes(header[3:5], "big")
            data = header
            while len(data) < 5 + length:
                data += conn.recv(5 + length - len(data))
            groups_raw = _parse_extensions(data)[0x000A][2:]
            offered = [int.from_bytes(groups_raw[i : i + 2], "big") for i in range(0, len(groups_raw), 2)]
            if self.behaviour == "silent":
                return
            if self.behaviour == "garbage":
                conn.sendall(S.HTTP_GARBAGE)
                return
            for group in self.supported:  # server preference
                if group in offered:
                    conn.sendall(S.hrr(group))
                    return
            conn.sendall(S.ALERT_40)
        except OSError:
            pass
        finally:
            conn.close()

    def close(self):
        self.sock.close()


def local_resolved():
    return Resolved(validate_target("127.0.0.1"), "127.0.0.1", socket.AF_INET)


@pytest.mark.parametrize(
    "supported,status,preferred",
    [
        ([HYBRID, X25519], PQ_NEGOTIATED, True),
        ([X25519, HYBRID], PQ_SUPPORTED, False),
        ([X25519], NOT_SUPPORTED, None),
    ],
)
def test_full_check_against_a_local_server(supported, status, preferred):
    server = LocalTlsServer(supported)
    try:
        res = run_tls_check(local_resolved(), server.port, Deadline())
    finally:
        server.close()
    assert res.status == status
    assert res.preferred is preferred


def test_full_check_against_a_closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    res = run_tls_check(local_resolved(), port, Deadline())
    assert res.status == UNREACHABLE


def test_full_check_against_a_server_that_sends_garbage():
    server = LocalTlsServer([X25519], behaviour="garbage")
    try:
        res = run_tls_check(local_resolved(), server.port, Deadline())
    finally:
        server.close()
    assert res.status == ERROR


def test_full_check_respects_the_overall_time_limit():
    server = LocalTlsServer([X25519], behaviour="silent")
    now = [0.0]

    def clock():
        now[0] += 3.0  # every look at the clock "costs" 3 seconds
        return now[0]

    try:
        res = run_tls_check(local_resolved(), server.port, Deadline(8, clock=clock))
    finally:
        server.close()
    assert res.status in (UNREACHABLE, ERROR)


# --- OpenSSL cross-check -------------------------------------------------------------------


@pytest.mark.parametrize(
    "text,expected",
    [
        ("OpenSSL 3.5.4 30 Sep 2025 (Library: OpenSSL 3.5.4 30 Sep 2025)", (3, 5, 4)),
        ("OpenSSL 3.0.2 15 Mar 2022", (3, 0, 2)),
        ("OpenSSL 1.1.1w  11 Sep 2023", (1, 1, 1)),
        ("LibreSSL 3.3.6", None),
        ("", None),
        ("OpenSSL", None),
    ],
)
def test_parse_openssl_version(text, expected):
    assert tls.parse_openssl_version(text) == expected


def test_parse_negotiated_group():
    out = "CONNECTED\nNegotiated TLS1.3 group: X25519MLKEM768\nother"
    assert tls.parse_negotiated_group(out) == "X25519MLKEM768"
    assert tls.parse_negotiated_group("nothing here") is None


class Proc:
    def __init__(self, out=b"", err=b""):
        self.stdout, self.stderr = out, err


def make_runner(version, s_client_out=b"", raises=None):
    calls = []

    def runner(args, **kw):
        calls.append((args, kw))
        if args[1] == "version":
            return Proc(version.encode())
        if raises:
            raise raises
        return Proc(s_client_out)

    runner.calls = calls
    return runner


def test_openssl_cross_check_match():
    r = make_runner("OpenSSL 3.5.4 30 Sep 2025", b"Negotiated TLS1.3 group: X25519MLKEM768\n")
    res = tls.run_openssl_check(resolved(), 443, PQ_NEGOTIATED, Deadline(), "/usr/bin/openssl", runner=r)
    assert res.group == "X25519MLKEM768" and res.matches is True
    args, kw = r.calls[1]
    assert args == ["/usr/bin/openssl", "s_client", "-connect", "192.0.2.10:443", "-servername", "example.org",
                    "-tls1_3", "-groups", "X25519MLKEM768"]
    assert kw["shell"] is False and kw["stdin"] == subprocess.DEVNULL and kw["timeout"] <= 10


def test_openssl_cross_check_mismatch_is_shown_not_hidden():
    r = make_runner("OpenSSL 3.5.4", b"Negotiated TLS1.3 group: X25519\n")
    res = tls.run_openssl_check(resolved(), 443, PQ_NEGOTIATED, Deadline(), "openssl", runner=r)
    assert res.matches is False
    assert res.to_dict()["matches_probe"] is False


def test_openssl_cross_check_ipv6_and_no_sni_for_ip():
    r = make_runner("OpenSSL 3.5.0", b"")
    v6 = Resolved(validate_target("2001:db8::1"), "2001:db8::1", socket.AF_INET6)
    tls.run_openssl_check(v6, 443, NOT_SUPPORTED, Deadline(), "openssl", runner=r)
    args = r.calls[1][0]
    assert "[2001:db8::1]:443" in args and "-servername" not in args


def test_openssl_cross_check_skips_old_versions():
    r = make_runner("OpenSSL 3.0.2 15 Mar 2022")
    res = tls.run_openssl_check(resolved(), 443, NOT_SUPPORTED, Deadline(), "openssl", runner=r)
    assert res.group is None and res.matches is None and "older" in res.note
    assert len(r.calls) == 1  # s_client was not run


def test_openssl_cross_check_timeout_and_missing():
    r = make_runner("OpenSSL 3.5.4", raises=subprocess.TimeoutExpired("openssl", 10))
    res = tls.run_openssl_check(resolved(), 443, NOT_SUPPORTED, Deadline(), "openssl", runner=r)
    assert res.matches is None and "timed out" in res.note
    assert tls.run_openssl_check(resolved(), 443, NOT_SUPPORTED, Deadline(), None) is None

    def missing(*a, **k):
        raise FileNotFoundError()

    assert tls.run_openssl_check(resolved(), 443, NOT_SUPPORTED, Deadline(), "nope", runner=missing) is None


def test_find_openssl_uses_option_then_environment(tmp_path):
    exe = tmp_path / "openssl"
    exe.write_text("x")
    assert tls.find_openssl(str(exe), environ={}) == str(exe)
    assert tls.find_openssl(None, environ={"PQ_CHECK_OPENSSL": str(exe)}) == str(exe)
    assert tls.find_openssl(str(tmp_path / "missing"), environ={}) is None
