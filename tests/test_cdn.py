import shutil
import socket
import ssl
import subprocess
import threading

import pytest

from quantum_ready_check import cdn, tls
from quantum_ready_check.net import Deadline, NetworkError, Resolved, validate_target


def resolved(name="example.org", ip="192.0.2.10"):
    return Resolved(validate_target(name), ip, socket.AF_INET)


def test_cloudflare_by_cf_ray():
    info = cdn.CdnInfo()
    cdn.analyze_headers([("Date", "x"), ("CF-RAY", "8a1b2c3d4e5f-FRA"), ("Server", "cloudflare")], info)
    assert info.provider == "cloudflare"
    assert info.evidence == ["cf-ray header", "server: cloudflare"]


def test_cloudflare_by_server_header_only():
    info = cdn.CdnInfo()
    cdn.analyze_headers([("server", "cloudflare")], info)
    assert info.provider == "cloudflare"


def test_no_cdn():
    info = cdn.CdnInfo()
    cdn.analyze_headers([("Server", "Apache"), ("Content-Type", "text/html")], info)
    assert info.provider is None and info.evidence == []
    assert info.server_header == "Apache"


def test_hostile_server_header_is_cleaned():
    info = cdn.CdnInfo()
    cdn.analyze_headers([("Server", "x\x1b[31m" + "A" * 1000)], info)
    assert "\x1b" not in info.server_header and len(info.server_header) <= cdn.MAX_HEADER_VALUE


def test_detect_cdn_success_and_failures():
    ok = cdn.detect_cdn(resolved(), 443, Deadline(), request=lambda *a: (301, [("CF-Ray", "1")]))
    assert ok.checked and ok.provider == "cloudflare" and ok.http_status == 301

    def timeout(*a):
        raise NetworkError("timeout", "x")

    assert cdn.detect_cdn(resolved(), 443, Deadline(), request=timeout).error == "timeout"

    def tls_error(*a):
        raise ssl.SSLError("handshake failure")

    info = cdn.detect_cdn(resolved(), 443, Deadline(), request=tls_error)
    assert not info.checked and info.error

    def garbage(*a):
        import http.client

        raise http.client.BadStatusLine("garbage")

    assert not cdn.detect_cdn(resolved(), 443, Deadline(), request=garbage).checked


# --- A local HTTPS server (needs the openssl command to make a test certificate) ----------------


@pytest.fixture(scope="module")
def local_https(tmp_path_factory):
    exe = shutil.which("openssl")
    if not exe:
        pytest.skip("openssl command not found")
    d = tmp_path_factory.mktemp("cert")
    key, crt = str(d / "k.pem"), str(d / "c.pem")
    proc = subprocess.run(
        [exe, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
         "-keyout", key, "-out", crt, "-days", "1", "-subj", "/CN=localhost"],
        capture_output=True,
    )
    if proc.returncode != 0:
        pytest.skip("could not create a test certificate")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    seen = []

    def serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            try:
                conn.settimeout(5)
                with ctx.wrap_socket(conn, server_side=True) as s:
                    data = b""
                    while b"\r\n\r\n" not in data:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                    seen.append(data)
                    s.sendall(b"HTTP/1.1 403 Forbidden\r\nServer: cloudflare\r\nCF-RAY: abc-FRA\r\nContent-Length: 0\r\n\r\n")
            except (OSError, ssl.SSLError):
                pass

    threading.Thread(target=serve, daemon=True).start()
    yield srv.getsockname()[1], seen
    srv.close()


def test_head_request_against_a_local_https_server(local_https):
    port, seen = local_https
    r = Resolved(validate_target("localhost"), "127.0.0.1", socket.AF_INET)
    info = cdn.detect_cdn(r, port, Deadline())
    assert info.checked and info.http_status == 403 and info.provider == "cloudflare"
    request = seen[-1].decode()
    assert request.startswith("HEAD / HTTP/1.1\r\n")
    assert "Host: localhost\r\n" in request  # the name, not the IP


def test_handshake_info_against_a_local_https_server(local_https):
    port, _ = local_https
    r = Resolved(validate_target("localhost"), "127.0.0.1", socket.AF_INET)
    version, cipher = tls.handshake_info(r, port, Deadline())
    assert version in ("TLSv1.3", "TLSv1.2") and cipher


def test_handshake_info_on_a_closed_port_returns_nothing():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    r = Resolved(validate_target("127.0.0.1"), "127.0.0.1", socket.AF_INET)
    assert tls.handshake_info(r, port, Deadline()) == (None, None)
