import json
import socket

import pytest

from quantum_ready_check import __version__, cli
from quantum_ready_check.net import ResolveError
from quantum_ready_check.tls import ERROR, NOT_SUPPORTED, PQ_NEGOTIATED, UNREACHABLE, TlsResult
from quantum_ready_check.ssh import SshResult, classify

import ssh_samples as X
from test_ssh import serve_once
from test_tls_probe import LocalTlsServer

ENV = {}  # an empty environment: English, no color, no OpenSSL


def run_cli(capsys, *argv, env=None):
    code = cli.main(list(argv), environ=ENV if env is None else env)
    cap = capsys.readouterr()
    return code, cap.out, cap.err


def fake_tls(status, reason="", port=443):
    def run(resolved, port_, deadline):
        r = TlsResult()
        r.status, r.reason, r.port = status, reason, port_
        r.hybrid_probe = "HelloRetryRequest, group X25519MLKEM768"
        return r

    return run


def fake_ssh(status, reason="", kex=None):
    def run(resolved, port_, deadline):
        r = SshResult()
        r.status, r.reason, r.port = status, reason, port_
        if kex is not None:
            classify(kex, r)
        return r

    return run


@pytest.fixture
def offline(monkeypatch):
    """No network: the handshake info and the proxy check return nothing."""
    monkeypatch.setattr(cli, "handshake_info", lambda *a: ("TLSv1.3", "TLS_AES_256_GCM_SHA384"))
    from quantum_ready_check.cdn import CdnInfo

    monkeypatch.setattr(cli, "detect_cdn", lambda *a: CdnInfo())


# --- Usage errors: exit code 64, no traceback ----------------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["https://example.org"],
        ["user@example.org"],
        ["example.org/path"],
        ["example.org:443"],
        ["[::1]"],
        ["bad name"],
        ["-bad.example"],
        ["999.1.1.1"],
        ["example.org", "--tls-port", "0"],
        ["example.org", "--ssh-port", "70000"],
        ["example.org", "--ssh-port", "abc"],
        ["example.org", "--ipv4", "--ipv6"],
        ["example.org", "--skip-tls", "--skip-ssh"],
        ["example.org", "--lang", "fr"],
        ["example.org", "--no-such-option"],
        ["example.org", "second-target.example"],
    ],
)
def test_usage_errors_exit_64_without_traceback(capsys, argv):
    code, out, err = run_cli(capsys, *argv)
    assert code == 64
    assert "Traceback" not in out + err
    assert out == ""
    assert err.strip()


def test_help_and_version(capsys):
    code, out, _ = run_cli(capsys, "--help")
    assert code == 0
    assert "0   every tested check uses a hybrid method" in out
    assert "64  wrong command line usage" in out
    assert "only starts a connection handshake and reads the server's offer" in " ".join(out.split())
    assert "does not scan ports" in " ".join(out.split())
    code, out, _ = run_cli(capsys, "--version")
    assert code == 0 and __version__ in out


def test_help_in_german(capsys):
    code, out, _ = run_cli(capsys, "--lang", "de", "--help")
    assert code == 0
    assert "Exit-Codes:" in out and "scannt keine Ports" in " ".join(out.split())
    code, out, _ = run_cli(capsys, "--help", env={"LANG": "de_DE.UTF-8"})
    assert "Exit-Codes:" in out


def test_error_messages_follow_the_language(capsys):
    _, _, err = run_cli(capsys, "https://example.org", "--lang", "de")
    assert "ohne Vorsatz" in err
    _, _, err = run_cli(capsys, "https://example.org", env={"LANG": "de_DE.UTF-8"})
    assert "ohne Vorsatz" in err
    _, _, err = run_cli(capsys, "https://example.org", "--lang", "en", env={"LANG": "de_DE.UTF-8"})
    assert "without a prefix" in err


# --- Name not found / network problems: exit code 2 ---------------------------------------------


def test_host_not_found_is_exit_2_with_a_friendly_message(capsys, monkeypatch):
    def not_found(target, prefer=None, **kw):
        raise ResolveError("not_found")

    monkeypatch.setattr(cli, "resolve", not_found)
    code, out, err = run_cli(capsys, "nope.example")
    assert code == 2
    assert "could not be found" in err and "Traceback" not in err


def test_nothing_reachable_is_exit_2(capsys, offline, monkeypatch):
    monkeypatch.setattr(cli, "run_tls_check", fake_tls(UNREACHABLE, "timeout"))
    monkeypatch.setattr(cli, "run_ssh_check", fake_ssh(UNREACHABLE, "refused"))
    code, out, _ = run_cli(capsys, "192.0.2.1")
    assert code == 2
    assert "UNREACHABLE" in out and "not an emergency" not in out


# --- Normal runs ----------------------------------------------------------------------------------------


def test_all_hybrid_is_exit_0(capsys, offline, monkeypatch):
    monkeypatch.setattr(cli, "run_tls_check", fake_tls(PQ_NEGOTIATED, "hybrid_preferred"))
    monkeypatch.setattr(cli, "run_ssh_check", fake_ssh(PQ_NEGOTIATED, kex=X.OPENSSH_96_KEX))
    code, out, _ = run_cli(capsys, "192.0.2.1")
    assert code == 0
    assert "Summary: TLS: OK, SSH: OK" in " ".join(out.split())


def test_tls_not_supported_is_exit_1_even_if_ssh_is_unreachable(capsys, offline, monkeypatch):
    monkeypatch.setattr(cli, "run_tls_check", fake_tls(NOT_SUPPORTED, "alert_40"))
    monkeypatch.setattr(cli, "run_ssh_check", fake_ssh(UNREACHABLE, "refused"))
    code, out, _ = run_cli(capsys, "192.0.2.1")
    assert code == 1
    assert "[NOT YET]" in out


def test_ports_are_passed_on(capsys, offline, monkeypatch):
    seen = {}

    def tls_(resolved, port, deadline):
        seen["tls"] = port
        return fake_tls(PQ_NEGOTIATED)(resolved, port, deadline)

    def ssh_(resolved, port, deadline):
        seen["ssh"] = port
        return fake_ssh(PQ_NEGOTIATED, kex=X.OPENSSH_96_KEX)(resolved, port, deadline)

    monkeypatch.setattr(cli, "run_tls_check", tls_)
    monkeypatch.setattr(cli, "run_ssh_check", ssh_)
    run_cli(capsys, "192.0.2.1", "--tls-port", "8443", "--ssh-port", "2022")
    assert seen == {"tls": 8443, "ssh": 2022}


def test_skip_options(capsys, offline, monkeypatch):
    monkeypatch.setattr(cli, "run_tls_check", fake_tls(PQ_NEGOTIATED))
    monkeypatch.setattr(cli, "run_ssh_check", lambda *a: pytest.fail("SSH must be skipped"))
    code, out, _ = run_cli(capsys, "192.0.2.1", "--skip-ssh")
    assert code == 0 and "SSH check skipped" in out
    monkeypatch.setattr(cli, "run_tls_check", lambda *a: pytest.fail("TLS must be skipped"))
    monkeypatch.setattr(cli, "run_ssh_check", fake_ssh(PQ_NEGOTIATED, kex=X.OPENSSH_96_KEX))
    code, out, _ = run_cli(capsys, "192.0.2.1", "--skip-tls")
    assert code == 0 and "TLS check skipped" in out


def test_json_output(capsys, offline, monkeypatch):
    monkeypatch.setattr(cli, "run_tls_check", fake_tls(NOT_SUPPORTED, "alert_40"))
    monkeypatch.setattr(cli, "run_ssh_check", fake_ssh(PQ_NEGOTIATED, kex=X.OPENSSH_10_KEX))
    code, out, err = run_cli(capsys, "192.0.2.1", "--json")
    d = json.loads(out)  # the whole stdout is JSON
    assert code == 1 and d["summary"]["exit_code"] == 1
    assert d["checks"]["tls"]["status"] == "not_supported"
    assert d["checks"]["ssh"]["status"] == "pq_hybrid_negotiated"
    assert d["target"]["ip"] == "192.0.2.1"


def test_german_output(capsys, offline, monkeypatch):
    monkeypatch.setattr(cli, "run_tls_check", fake_tls(NOT_SUPPORTED, "alert_40"))
    monkeypatch.setattr(cli, "run_ssh_check", fake_ssh(UNREACHABLE, "refused"))
    code, out, _ = run_cli(capsys, "192.0.2.1", "--lang", "de")
    assert "Was wir gefunden haben" in out and "NOCH NICHT" in out and "NICHT ERREICHBAR" in out
    code, out2, _ = run_cli(capsys, "192.0.2.1", env={"LANG": "de_DE.UTF-8"})
    assert "Was wir gefunden haben" in out2


def test_explain_with_and_without_target(capsys, offline, monkeypatch):
    code, out, _ = run_cli(capsys, "--explain")
    assert code == 0 and "Harvest now, decrypt later" in out
    monkeypatch.setattr(cli, "run_tls_check", fake_tls(PQ_NEGOTIATED))
    monkeypatch.setattr(cli, "run_ssh_check", fake_ssh(PQ_NEGOTIATED, kex=X.OPENSSH_96_KEX))
    code, out, _ = run_cli(capsys, "192.0.2.1", "--explain")
    assert "Short glossary" in out


# --- Colors ---------------------------------------------------------------------------------------------------


class Tty:
    def __init__(self, tty):
        self._tty = tty

    def isatty(self):
        return self._tty


def test_color_rules(monkeypatch):
    monkeypatch.setattr(cli.os, "name", "posix")
    assert cli.use_color(Tty(True), {}) is True
    assert cli.use_color(Tty(False), {}) is False  # not a terminal
    assert cli.use_color(Tty(True), {"NO_COLOR": "1"}) is False
    assert cli.use_color(Tty(True), {"NO_COLOR": ""}) is True  # an empty value does not count
    assert cli.use_color(Tty(True), {"TERM": "dumb"}) is False
    assert cli.use_color(object(), {}) is False


def test_no_color_in_captured_output(capsys, offline, monkeypatch):
    monkeypatch.setattr(cli, "run_tls_check", fake_tls(PQ_NEGOTIATED))
    monkeypatch.setattr(cli, "run_ssh_check", fake_ssh(PQ_NEGOTIATED, kex=X.OPENSSH_96_KEX))
    _, out, _ = run_cli(capsys, "192.0.2.1")
    assert "\x1b" not in out


# --- Robustness -----------------------------------------------------------------------------------------------


def test_unexpected_errors_show_no_traceback_unless_debug(capsys, offline, monkeypatch):
    def boom(*a):
        raise RuntimeError("internal detail")

    monkeypatch.setattr(cli, "run_tls_check", boom)
    code, out, err = run_cli(capsys, "192.0.2.1")
    assert code == 2 and "Traceback" not in err and "internal detail" not in err and "--debug" in err
    code, out, err = run_cli(capsys, "192.0.2.1", "--debug")
    assert code == 2 and "Traceback" in err and "internal detail" in err


def test_ctrl_c_is_quiet(capsys, offline, monkeypatch):
    def interrupt(*a):
        raise KeyboardInterrupt()

    monkeypatch.setattr(cli, "run_tls_check", interrupt)
    code, _, err = run_cli(capsys, "192.0.2.1")
    assert code == 130 and "Traceback" not in err


def test_unusable_openssl_path_is_mentioned(capsys, offline, monkeypatch):
    monkeypatch.setattr(cli, "run_tls_check", fake_tls(PQ_NEGOTIATED))
    monkeypatch.setattr(cli, "run_ssh_check", fake_ssh(PQ_NEGOTIATED, kex=X.OPENSSH_96_KEX))
    code, out, err = run_cli(capsys, "192.0.2.1", "--openssl", "/no/such/openssl")
    assert code == 0 and "could not be used" in err


def test_the_tool_never_runs_openssl_unless_asked(capsys, offline, monkeypatch):
    monkeypatch.setattr(cli, "run_tls_check", fake_tls(PQ_NEGOTIATED))
    monkeypatch.setattr(cli, "run_ssh_check", fake_ssh(PQ_NEGOTIATED, kex=X.OPENSSH_96_KEX))
    monkeypatch.setattr(cli, "run_openssl_check", lambda *a, **k: pytest.fail("OpenSSL must not run"))
    assert run_cli(capsys, "192.0.2.1")[0] == 0


# --- End to end against local servers (real sockets, no mocks) -------------------------------------------------


def test_end_to_end_against_local_servers(capsys):
    tls_server = LocalTlsServer([0x11EC, 0x001D])
    ssh_port, got = serve_once((X.BANNER_96, X.packet(X.kexinit_payload(X.OPENSSH_96_KEX))))
    try:
        code, out, err = run_cli(capsys, "127.0.0.1", "--tls-port", str(tls_server.port), "--ssh-port", str(ssh_port), "--json")
    finally:
        tls_server.close()
    assert err == ""
    d = json.loads(out)
    assert code == 0, d
    assert d["checks"]["tls"]["status"] == "pq_hybrid_negotiated"
    assert d["checks"]["ssh"]["status"] == "pq_hybrid_negotiated"
    assert d["target"]["private_address"] is True
    assert got["client_banner"].startswith(b"SSH-2.0-quantum-ready-check_")


def test_end_to_end_with_closed_ports(capsys):
    def free_port():
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        p = s.getsockname()[1]
        s.close()
        return p

    code, out, err = run_cli(capsys, "127.0.0.1", "--tls-port", str(free_port()), "--ssh-port", str(free_port()))
    assert code == 2
    assert "UNREACHABLE" in out and "private address" in out and "Traceback" not in out + err
