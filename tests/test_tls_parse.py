import random

import pytest

from quantum_ready_check import tls
from quantum_ready_check.net import Deadline, NetworkError, ProtocolError, SocketReader
from quantum_ready_check.tls import (
    GROUP_X25519,
    GROUP_X25519MLKEM768,
    build_client_hello,
    parse_reply,
    read_reply,
)

from test_net import FakeSock
import tls_samples as S


def parse_record(data):
    return parse_reply(data[0], data[5:])


# --- ClientHello ----------------------------------------------------------------


def _parse_extensions(hello):
    """Walk the built ClientHello and return {ext_type: body}."""
    assert hello[0] == 0x16 and int.from_bytes(hello[3:5], "big") == len(hello) - 5
    hs = hello[5:]
    assert hs[0] == 1 and int.from_bytes(hs[1:4], "big") == len(hs) - 4
    body = hs[4:]
    pos = 2 + 32
    pos += 1 + body[pos]  # session id
    pos += 2 + int.from_bytes(body[pos : pos + 2], "big")  # cipher suites
    pos += 1 + body[pos]  # compression
    total = int.from_bytes(body[pos : pos + 2], "big")
    pos += 2
    assert pos + total == len(body)
    exts = {}
    end = pos + total
    while pos < end:
        t = int.from_bytes(body[pos : pos + 2], "big")
        n = int.from_bytes(body[pos + 2 : pos + 4], "big")
        exts[t] = body[pos + 4 : pos + 4 + n]
        pos += 4 + n
    assert pos == end
    return exts


def test_client_hello_offers_exactly_one_group_and_an_empty_key_share():
    exts = _parse_extensions(build_client_hello("example.org", [GROUP_X25519MLKEM768]))
    assert exts[0x000A] == b"\x00\x02\x11\xec"  # supported_groups: only X25519MLKEM768
    assert exts[0x0033] == b"\x00\x00"  # key_share present and EMPTY (RFC 8446 9.2)
    assert exts[0x002B] == b"\x02\x03\x04"  # TLS 1.3 only
    assert exts[0x0000] == b"\x00\x0e\x00\x00\x0bexample.org"  # SNI


def test_client_hello_group_order_is_kept():
    exts = _parse_extensions(build_client_hello("example.org", [0x11EC, 0x001D]))
    assert exts[0x000A] == b"\x00\x04\x11\xec\x00\x1d"


def test_client_hello_without_sni_for_ip_targets():
    exts = _parse_extensions(build_client_hello(None, [GROUP_X25519]))
    assert 0x0000 not in exts


def test_client_hello_needs_a_group():
    with pytest.raises(ValueError):
        build_client_hello("example.org", [])


def test_client_hello_is_random_each_time():
    assert build_client_hello("a.example", [GROUP_X25519]) != build_client_hello("a.example", [GROUP_X25519])


# --- Real recorded replies ----------------------------------------------------------


@pytest.mark.parametrize(
    "data,group",
    [
        (S.REAL_CLOUDFLARE_HYBRID, 0x11EC),
        (S.REAL_GOOGLE_HYBRID, 0x11EC),
        (S.REAL_CLOUDFLARE_BOTH, 0x11EC),
        (S.REAL_CLOUDFLARE_X25519, 0x001D),
        (S.REAL_OPENSSL30_X25519, 0x001D),
        (S.REAL_OPENSSL30_BOTH, 0x001D),
    ],
)
def test_real_hello_retry_requests(data, group):
    r = parse_record(data)
    assert r.kind == "hrr"
    assert r.selected_group == group
    assert r.tls13


def test_real_alert_40_from_an_openssl30_server():
    r = parse_record(S.REAL_OPENSSL30_HYBRID)
    assert (r.kind, r.alert, r.alert_level) == ("alert", 40, 2)


# --- Built replies ----------------------------------------------------------------------


def test_built_replies():
    assert parse_record(S.HRR_HYBRID).selected_group == 0x11EC
    assert parse_record(S.HRR_HYBRID).kind == "hrr"
    sh = parse_record(S.SERVER_HELLO_X25519)
    assert sh.kind == "server_hello" and sh.selected_group == 0x001D  # not an HRR: different random
    for code, rec in [(40, S.ALERT_40), (47, S.ALERT_47), (70, S.ALERT_70), (109, S.ALERT_109)]:
        assert parse_record(rec).alert == code


def test_server_hello_without_key_share_has_no_group():
    r = parse_record(S.server_hello(group=None))
    assert r.kind == "server_hello" and r.selected_group is None


def test_other_record_types_are_reported_as_other():
    assert parse_reply(23, b"abc").kind == "other"
    assert parse_reply(22, b"\x0b\x00\x00\x00").kind == "other"  # a Certificate message


# --- read_reply (record header checks) --------------------------------------------------------


def reader_for(data, end="eof"):
    return SocketReader(FakeSock([data] if data else [], end=end), Deadline())


def test_read_reply_reads_the_first_record_only():
    r = read_reply(reader_for(S.HRR_HYBRID + b"extra bytes that are ignored"))
    assert r.kind == "hrr"


def test_read_reply_rejects_http_garbage():
    with pytest.raises(ProtocolError):
        read_reply(reader_for(S.HTTP_GARBAGE))


def test_read_reply_rejects_huge_record_length():
    data = bytes([22, 3, 3]) + (0xFFFF).to_bytes(2, "big") + b"\x00" * 100
    with pytest.raises(ProtocolError):
        read_reply(reader_for(data))


def test_read_reply_truncated_record_is_a_network_error():
    with pytest.raises(NetworkError) as exc:
        read_reply(reader_for(S.HRR_HYBRID[:-5]))
    assert exc.value.kind == "closed"


def test_read_reply_empty_is_a_network_error():
    with pytest.raises(NetworkError):
        read_reply(reader_for(b""))


def test_read_reply_timeout():
    with pytest.raises(NetworkError) as exc:
        read_reply(reader_for(b"", end="timeout"))
    assert exc.value.kind == "timeout"


# --- Malformed input: never an unhandled exception ---------------------------------------------


def _safe_parse(payload_type, payload):
    try:
        r = parse_reply(payload_type, payload)
    except ProtocolError:
        return None
    assert r.kind in ("hrr", "server_hello", "alert", "other")
    return r


def test_every_truncation_of_real_replies_is_safe():
    for data in (S.REAL_CLOUDFLARE_HYBRID, S.REAL_OPENSSL30_BOTH, S.SERVER_HELLO_X25519, S.ALERT_40):
        for cut in range(len(data) + 1):
            if cut >= 5:
                _safe_parse(data[0], data[5:cut])


def test_every_single_byte_change_of_a_real_reply_is_safe():
    data = S.REAL_CLOUDFLARE_HYBRID
    for i in range(5, len(data)):
        for value in (0x00, 0xFF, 0x80, 0x01):
            mutated = bytearray(data)
            mutated[i] = value
            _safe_parse(22, bytes(mutated[5:]))


def test_random_bytes_are_safe():
    rng = random.Random(1234)
    for _ in range(3000):
        n = rng.choice([0, 1, 2, 3, 4, 5, 10, 38, 39, 50, 100, 300])
        payload = bytes(rng.getrandbits(8) for _ in range(n))
        _safe_parse(rng.choice([20, 21, 22, 23, 99]), payload)


def test_random_bytes_with_a_valid_server_hello_start_are_safe():
    rng = random.Random(99)
    head = b"\x02\x00\x00\x50" + b"\x03\x03"
    for _ in range(2000):
        tail = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 90)))
        _safe_parse(22, head + tail)


def test_length_fields_that_are_too_big():
    # extension length points far beyond the message
    hs_body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x13\x01\x00" + b"\xff\xff"
    hs = b"\x02" + len(hs_body).to_bytes(3, "big") + hs_body
    with pytest.raises(ProtocolError):
        parse_reply(22, hs)
    # handshake length larger than the record
    with pytest.raises(ProtocolError):
        parse_reply(22, b"\x02\xff\xff\xff" + b"\x00" * 10)


def test_read_reply_random_streams_never_raise_unexpected_errors():
    rng = random.Random(7)
    for _ in range(500):
        data = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 80)))
        try:
            read_reply(reader_for(data))
        except (ProtocolError, NetworkError):
            pass
