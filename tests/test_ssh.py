import random
import socket
import struct
import threading

import pytest

from quantum_ready_check import ssh
from quantum_ready_check.net import Deadline, NetworkError, ProtocolError, Resolved, SocketReader, validate_target
from quantum_ready_check.tls import ERROR, NOT_SUPPORTED, PQ_NEGOTIATED, PQ_SUPPORTED, UNREACHABLE

import ssh_samples as X
from test_net import FakeSock


def reader_for(data, end="eof"):
    return SocketReader(FakeSock([data] if data else [], end=end), Deadline())


class SendSock(FakeSock):
    def __init__(self, chunks, end="eof"):
        super().__init__(chunks, end)
        self.sent = b""

    def sendall(self, data):
        self.sent += data


def resolved():
    return Resolved(validate_target("example.org"), "192.0.2.10", socket.AF_INET)


def check(data, end="eof"):
    sock = SendSock([data] if data else [], end=end)
    res = ssh.run_ssh_check(resolved(), 22, Deadline(), connect_fn=lambda *a: sock)
    assert sock.closed
    return res, sock


# --- Real-world samples ---------------------------------------------------------------------


def test_openssh_96_with_sntrup_first():
    res, sock = check(X.server_bytes(X.BANNER_96, X.OPENSSH_96_KEX))
    assert res.status == PQ_NEGOTIATED
    assert res.pq_methods == ["sntrup761x25519-sha512@openssh.com"]  # the old name with @openssh.com
    assert res.first_is_pq is True
    assert res.openssh_version == (9, 6)
    assert res.software == "OpenSSH_9.6p1"
    assert res.banner == "SSH-2.0-OpenSSH_9.6p1"
    assert sock.sent.startswith(b"SSH-2.0-quantum-ready-check_") and sock.sent.endswith(b"\r\n")


def test_openssh_10_with_mlkem_first():
    res, _ = check(X.server_bytes(X.BANNER_10, X.OPENSSH_10_KEX))
    assert res.status == PQ_NEGOTIATED
    assert res.pq_methods == ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"]
    assert res.openssh_version == (10, 0)


def test_openssh_without_post_quantum_method():
    res, _ = check(X.server_bytes(X.BANNER_88, X.OPENSSH_88_KEX))
    assert res.status == NOT_SUPPORTED
    assert res.pq_methods == [] and res.first_is_pq is False


def test_pq_method_offered_but_not_first():
    res, _ = check(X.server_bytes(X.BANNER_96, X.PQ_NOT_FIRST_KEX))
    assert res.status == PQ_SUPPORTED
    assert res.reason == "pq_supported_not_preferred"
    assert res.first_is_pq is False


def test_both_sntrup_names_are_accepted():
    for name in ("sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"):
        res, _ = check(X.server_bytes(X.BANNER_96, [name, "curve25519-sha256"]))
        assert res.status == PQ_NEGOTIATED, name


def test_empty_kex_list():
    res, _ = check(X.server_bytes(X.BANNER_96, []))
    assert res.status == NOT_SUPPORTED and res.first_is_pq is False


def test_banner_after_other_text_lines():
    res, _ = check(b"Welcome to my server\r\nSecond line\r\n" + X.server_bytes(X.BANNER_96, X.OPENSSH_96_KEX))
    assert res.status == PQ_NEGOTIATED


def test_to_dict():
    res, _ = check(X.server_bytes(X.BANNER_96, X.OPENSSH_96_KEX))
    d = res.to_dict()
    assert d["openssh_version"] == "9.6"
    assert d["pq_method_listed_first"] is True
    assert "not a finished key exchange" in d["note"]


def test_hostile_banner_is_cleaned_for_printing():
    banner = b"SSH-2.0-Evil\x1b[2J\x1b[31m_1.0 rm -rf\r\n"
    res, _ = check(banner + X.packet(X.kexinit_payload(X.OPENSSH_88_KEX)))
    assert "\x1b" not in (res.banner or "") and "\x1b" not in (res.software or "")


# --- Network problems ------------------------------------------------------------------------


def test_port_closed_is_unreachable_not_insecure():
    def refuse(*a):
        raise NetworkError("refused", "connection refused")

    res = ssh.run_ssh_check(resolved(), 22, Deadline(), connect_fn=refuse)
    assert res.status == UNREACHABLE and res.reason == "refused"


def test_port_filtered_is_unreachable():
    def slow(*a):
        raise NetworkError("timeout", "connect timeout")

    res = ssh.run_ssh_check(resolved(), 22, Deadline(), connect_fn=slow)
    assert res.status == UNREACHABLE and res.reason == "timeout"


@pytest.mark.parametrize(
    "data,end,reason",
    [
        (b"", "eof", "closed"),
        (b"", "timeout", "timeout"),
        (b"", "reset", "reset"),
        (X.BANNER_96, "eof", "closed"),  # banner, then nothing
        (X.BANNER_96, "timeout", "timeout"),
    ],
)
def test_connected_but_no_answer_is_an_error_with_a_reason(data, end, reason):
    res, _ = check(data, end)
    assert res.status == ERROR and res.reason == reason


def test_not_an_ssh_server():
    res, _ = check(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
    assert res.status == ERROR and res.reason in ("protocol", "closed")


def test_old_ssh1_banner_is_rejected():
    res, _ = check(b"SSH-1.5-ancient\r\n")
    assert res.status == ERROR and res.reason == "protocol"


def test_server_that_disconnects_instead_of_kexinit():
    payload = b"\x01" + struct.pack(">I", 2) + struct.pack(">I", 4) + b"busy" + struct.pack(">I", 0)
    res, _ = check(X.BANNER_96 + X.packet(payload))
    assert res.status == ERROR and "disconnect" in res.detail


# --- Malformed input ---------------------------------------------------------------------------


def good():
    return X.server_bytes(X.BANNER_96, X.OPENSSH_96_KEX)


def test_packet_length_too_big():
    res, _ = check(X.BANNER_96 + struct.pack(">I", 0x7FFFFFFF) + b"\x00" * 64)
    assert res.status == ERROR and res.reason == "protocol"
    res, _ = check(X.BANNER_96 + struct.pack(">I", ssh.MAX_SSH_PACKET + 1) + b"\x00" * 64)
    assert res.status == ERROR and res.reason == "protocol"


def test_packet_length_too_small():
    res, _ = check(X.BANNER_96 + struct.pack(">I", 3) + b"\x00" * 8)
    assert res.status == ERROR and res.reason == "protocol"


def test_padding_length_larger_than_packet():
    body = bytes([200]) + b"\x14" + b"\x00" * 30
    res, _ = check(X.BANNER_96 + struct.pack(">I", len(body)) + body)
    assert res.status == ERROR and res.reason == "protocol"


def test_name_list_longer_than_packet():
    payload = b"\x14" + b"\x00" * 16 + struct.pack(">I", 0xFFFFFFFF) + b"abc"
    res, _ = check(X.BANNER_96 + X.packet(payload))
    assert res.status == ERROR and res.reason == "protocol"


def test_name_list_not_ascii_or_with_bad_names():
    for raw in (b"curve25519\xff,x", b"a b,c", b"a,,b", b"\x00abc"):
        payload = b"\x14" + b"\x00" * 16 + struct.pack(">I", len(raw)) + raw + b"\x00" * 40
        res, _ = check(X.BANNER_96 + X.packet(payload))
        assert res.status == ERROR and res.reason == "protocol", raw


def test_wrong_message_type():
    res, _ = check(X.BANNER_96 + X.packet(b"\x15" + b"\x00" * 40))
    assert res.status == ERROR and res.reason == "protocol"


def test_empty_name_list_is_valid_but_truncated_cookie_is_not():
    assert ssh.parse_kexinit_payload(b"\x14" + b"\x00" * 16 + b"\x00\x00\x00\x00") == []
    with pytest.raises(ProtocolError):
        ssh.parse_kexinit_payload(b"\x14" + b"\x00" * 10)
    with pytest.raises(ProtocolError):
        ssh.parse_kexinit_payload(b"")


def test_banner_line_too_long():
    res, _ = check(b"SSH-2.0-" + b"A" * 1000 + b"\r\n")
    assert res.status == ERROR and res.reason == "protocol"


def test_endless_text_before_the_banner():
    res, _ = check((b"hello\r\n" * 5000))
    assert res.status == ERROR and res.reason in ("protocol", "closed")


def test_every_truncation_of_a_good_answer_is_safe():
    data = good()
    for cut in range(len(data)):
        res, _ = check(data[:cut])
        assert res.status in (ERROR, UNREACHABLE)
        assert res.status != PQ_NEGOTIATED


def test_every_single_byte_change_is_safe():
    data = good()
    start = len(X.BANNER_96)
    for i in range(start, len(data)):
        for value in (0x00, 0xFF, 0x7F):
            mutated = bytearray(data)
            mutated[i] = value
            res, _ = check(bytes(mutated))
            assert res.status in (ERROR, PQ_NEGOTIATED, PQ_SUPPORTED, NOT_SUPPORTED)


def test_random_bytes_are_safe():
    rng = random.Random(2026)
    for _ in range(1500):
        n = rng.choice([0, 1, 4, 8, 20, 64, 200])
        data = bytes(rng.getrandbits(8) for _ in range(n))
        res, _ = check(data)
        assert res.status in (ERROR, UNREACHABLE)
    for _ in range(1500):  # a valid banner followed by random bytes
        data = X.BANNER_96 + bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 120)))
        res, _ = check(data)
        assert res.status in (ERROR, NOT_SUPPORTED, PQ_SUPPORTED, PQ_NEGOTIATED)


# --- A real local server --------------------------------------------------------------------------


def serve_once(response):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    got = {}

    def run():
        try:
            conn, _ = srv.accept()
            conn.settimeout(5)
            conn.sendall(response[0])
            got["client_banner"] = conn.recv(200)
            conn.sendall(response[1])
            conn.close()
        except OSError:
            pass
        finally:
            srv.close()

    threading.Thread(target=run, daemon=True).start()
    return srv.getsockname()[1], got


def test_against_a_local_server_and_client_banner():
    banner, rest = X.BANNER_96, X.packet(X.kexinit_payload(X.OPENSSH_96_KEX))
    port, got = serve_once((banner, rest))
    r = Resolved(validate_target("127.0.0.1"), "127.0.0.1", socket.AF_INET)
    res = ssh.run_ssh_check(r, port, Deadline())
    assert res.status == PQ_NEGOTIATED
    assert got["client_banner"].startswith(b"SSH-2.0-quantum-ready-check_")
