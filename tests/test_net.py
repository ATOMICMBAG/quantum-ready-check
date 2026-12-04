import socket

import pytest

from quantum_ready_check import net
from quantum_ready_check.net import (
    Deadline,
    InputError,
    NetworkError,
    ProtocolError,
    ResolveError,
    SocketReader,
    clean_text,
    is_private_address,
    resolve,
    validate_port,
    validate_target,
)


# --- validate_target ----------------------------------------------------------


@pytest.mark.parametrize(
    "text,name",
    [
        ("example.org", "example.org"),
        ("  Example.ORG  ", "example.org"),
        ("example.org.", "example.org"),
        ("a-b.example.co.uk", "a-b.example.co.uk"),
        ("localhost", "localhost"),
        ("xn--bcher-kva.example", "xn--bcher-kva.example"),
        ("bücher.example", "xn--bcher-kva.example"),
    ],
)
def test_valid_names(text, name):
    t = validate_target(text)
    assert t.name == name
    assert t.ip_literal is None
    assert t.sni == name


@pytest.mark.parametrize("text,ip", [("192.0.2.1", "192.0.2.1"), ("::1", "::1"), ("2001:db8::1", "2001:db8::1")])
def test_valid_ips(text, ip):
    t = validate_target(text)
    assert t.ip_literal == ip
    assert t.name is None
    assert t.sni is None  # never send an IP address as SNI


@pytest.mark.parametrize(
    "text,reason",
    [
        ("", "empty"),
        ("   ", "empty"),
        ("https://example.org", "has_scheme"),
        ("ssh://example.org", "has_scheme"),
        ("user@example.org", "has_credentials"),
        ("example.org/path", "has_path"),
        ("example.org?x=1", "has_path"),
        ("example.org#frag", "has_path"),
        ("example.org:443", "has_port"),
        ("192.0.2.1:22", "has_port"),
        ("[::1]", "has_brackets"),
        ("[::1]:443", "has_brackets"),
        ("exa mple.org", "bad_chars"),
        ("example.org\n", "empty"),  # stripped; see next test for embedded control chars
        ("exa\x00mple.org", "bad_chars"),
        ("exa\tmple.org", "bad_chars"),
        ("-bad.example", "bad_name"),
        ("bad-.example", "bad_name"),
        ("bad..example", "bad_name"),
        (".example", "bad_name"),
        ("under_score.example", "bad_name"),
        ("999.1.1.1", "bad_ip"),
        ("1.2.3", "bad_ip"),
        ("fe80::1%eth0", "bad_chars"),
        ("a" * 64 + ".example", "bad_name"),
        ("a." * 130 + "example", "too_long"),
        ("x" * 300, "too_long"),
        ("‮example.org", "bad_name"),
    ],
)
def test_invalid_targets(text, reason):
    if text == "example.org\n":
        assert validate_target(text).name == "example.org"
        return
    with pytest.raises(InputError) as exc:
        validate_target(text)
    assert exc.value.args[0] == reason


def test_non_string_is_rejected():
    with pytest.raises(InputError):
        validate_target(None)  # type: ignore[arg-type]


@pytest.mark.parametrize("value,port", [(1, 1), (443, 443), ("22", 22), (65535, 65535)])
def test_valid_ports(value, port):
    assert validate_port(value) == port


@pytest.mark.parametrize("value", [0, -1, 65536, "0", "abc", "", "22 ", "2.2", None, True, 22.0, "٢٢"])
def test_invalid_ports(value):
    with pytest.raises(InputError):
        validate_port(value)


# --- resolve ------------------------------------------------------------------


def _gai(*entries):
    def fake(host, port, type=0):  # noqa: A002 - mirrors socket.getaddrinfo
        return [(fam, socket.SOCK_STREAM, 6, "", (addr, 0)) for fam, addr in entries]

    return fake


def test_resolve_prefers_ipv4():
    t = validate_target("example.org")
    r = resolve(t, getaddrinfo=_gai((socket.AF_INET6, "2001:db8::1"), (socket.AF_INET, "192.0.2.7"), (socket.AF_INET, "192.0.2.8")))
    assert r.ip == "192.0.2.7"
    assert not r.is_ipv6


def test_resolve_falls_back_to_ipv6():
    t = validate_target("example.org")
    r = resolve(t, getaddrinfo=_gai((socket.AF_INET6, "2001:db8::1")))
    assert r.ip == "2001:db8::1"
    assert r.is_ipv6


def test_resolve_family_choice():
    t = validate_target("example.org")
    fake = _gai((socket.AF_INET, "192.0.2.7"), (socket.AF_INET6, "2001:db8::1"))
    assert resolve(t, "ipv6", getaddrinfo=fake).ip == "2001:db8::1"
    assert resolve(t, "ipv4", getaddrinfo=fake).ip == "192.0.2.7"
    with pytest.raises(ResolveError):
        resolve(t, "ipv6", getaddrinfo=_gai((socket.AF_INET, "192.0.2.7")))


def test_resolve_not_found():
    def boom(*a, **k):
        raise socket.gaierror(-2, "Name or service not known")

    with pytest.raises(ResolveError) as exc:
        resolve(validate_target("nope.invalid"), getaddrinfo=boom)
    assert exc.value.args[0] == "not_found"


def test_resolve_ip_literal_does_not_use_dns():
    def boom(*a, **k):  # pragma: no cover - must not be called
        raise AssertionError("DNS used for an IP literal")

    r = resolve(validate_target("192.0.2.1"), getaddrinfo=boom)
    assert r.ip == "192.0.2.1"
    with pytest.raises(ResolveError):
        resolve(validate_target("192.0.2.1"), "ipv6", getaddrinfo=boom)


def test_resolve_bad_family_option():
    with pytest.raises(InputError):
        resolve(validate_target("example.org"), "ipv5")


@pytest.mark.parametrize(
    "ip,private",
    [
        ("10.0.0.1", True),
        ("192.168.1.1", True),
        ("172.16.5.5", True),
        ("127.0.0.1", True),
        ("169.254.1.1", True),
        ("::1", True),
        ("fe80::1", True),
        ("fd00::1", True),
        ("93.184.216.34", False),
        ("2606:4700::1111", False),
        ("not an ip", False),
    ],
)
def test_private_detection(ip, private):
    assert is_private_address(ip) is private


# --- Deadline -----------------------------------------------------------------


def test_deadline_caps_steps_and_expires():
    now = [100.0]
    d = Deadline(20, clock=lambda: now[0])
    assert d.step() == 5.0
    now[0] += 17
    assert d.step() == pytest.approx(3.0)
    assert not d.expired()
    now[0] += 3
    assert d.expired()
    with pytest.raises(NetworkError) as exc:
        d.step()
    assert exc.value.kind == "timeout"


# --- SocketReader -------------------------------------------------------------


class FakeSock:
    """A socket stand-in that returns scripted chunks, then a final action."""

    def __init__(self, chunks, end="eof"):
        self.chunks = list(chunks)
        self.end = end
        self.closed = False

    def settimeout(self, t):
        pass

    def recv(self, n):
        if self.chunks:
            chunk = self.chunks.pop(0)
            if len(chunk) > n:
                self.chunks.insert(0, chunk[n:])
                chunk = chunk[:n]
            return chunk
        if self.end == "timeout":
            raise socket.timeout()
        if self.end == "reset":
            raise ConnectionResetError()
        return b""

    def close(self):
        self.closed = True


def test_read_exact_joins_chunks():
    r = SocketReader(FakeSock([b"ab", b"cd", b"ef"]), Deadline())
    assert r.read_exact(5, 10) == b"abcde"
    assert r.read_exact(1, 10) == b"f"


def test_read_exact_enforces_limit():
    r = SocketReader(FakeSock([b"x" * 100]), Deadline())
    with pytest.raises(ProtocolError):
        r.read_exact(100, 50)
    with pytest.raises(ProtocolError):
        r.read_exact(-1, 50)


@pytest.mark.parametrize("end,kind", [("eof", "closed"), ("timeout", "timeout"), ("reset", "reset")])
def test_read_exact_network_failures(end, kind):
    r = SocketReader(FakeSock([b"ab"], end=end), Deadline())
    with pytest.raises(NetworkError) as exc:
        r.read_exact(5, 10)
    assert exc.value.kind == kind


def test_read_line_and_leftover():
    r = SocketReader(FakeSock([b"SSH-2.0-x\r\n\x00\x00\x00\x10"]), Deadline())
    assert r.read_line(255) == b"SSH-2.0-x\r\n"
    assert r.read_exact(4, 10) == b"\x00\x00\x00\x10"


def test_read_line_too_long():
    r = SocketReader(FakeSock([b"A" * 1000]), Deadline())
    with pytest.raises(ProtocolError):
        r.read_line(255)


# --- clean_text -----------------------------------------------------------------


def test_clean_text_removes_control_characters():
    assert clean_text("OpenSSH_9.6\x1b[31mred") == "OpenSSH_9.6?[31mred"
    assert clean_text(b"abc\x00\xffdef") == "abc??def"
    assert clean_text("x" * 500, 10) == "x" * 10
