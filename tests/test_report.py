import json
import re
import socket

import pytest

from quantum_ready_check import report as R
from quantum_ready_check.cdn import CdnInfo
from quantum_ready_check.net import Resolved, validate_target
from quantum_ready_check.report import Report, Style, exit_code_for
from quantum_ready_check.report import render_text as _render_text
from quantum_ready_check.ssh import SshResult, classify
from quantum_ready_check.tls import ERROR, NOT_SUPPORTED, PQ_NEGOTIATED, PQ_SUPPORTED, UNREACHABLE, OpenSslCheck, TlsResult


def render_text(*args, **kwargs):
    """Rendered text with line wrapping undone, so tests do not depend on the terminal width."""
    return " ".join(_render_text(*args, **kwargs).split())


def resolved(name="example.org", ip="93.184.216.34", family=socket.AF_INET):
    return Resolved(validate_target(name), ip, family)


def tls(status, reason="", **kw):
    r = TlsResult()
    r.status, r.reason = status, reason
    r.hybrid_probe = "HelloRetryRequest, group X25519MLKEM768"
    for k, v in kw.items():
        setattr(r, k, v)
    return r


def ssh(status, reason="", **kw):
    r = SshResult()
    r.status, r.reason = status, reason
    for k, v in kw.items():
        setattr(r, k, v)
    return r


TLS_CASES = [
    tls(PQ_NEGOTIATED, "hybrid_preferred", preferred=True, selected_group="X25519MLKEM768", tls_version="TLSv1.3", cipher="TLS_AES_256_GCM_SHA384"),
    tls(PQ_SUPPORTED, "hybrid_not_preferred", preferred=False, selected_group="X25519"),
    tls(PQ_SUPPORTED, "preference_unknown"),
    tls(NOT_SUPPORTED, "alert_40", control_probe="HelloRetryRequest, group X25519"),
    tls(NOT_SUPPORTED, "no_tls13"),
    tls(UNREACHABLE, "timeout"),
    tls(UNREACHABLE, "refused"),
    tls(ERROR, "probe_alert_109"),
    tls(ERROR, "protocol"),
]


def ssh_ok():
    r = ssh(PQ_NEGOTIATED, "pq_listed_first", software="OpenSSH_9.6p1", openssh_version=(9, 6))
    classify(["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"], r)
    r.software, r.openssh_version = "OpenSSH_9.6p1", (9, 6)
    return r


def ssh_none(banner_version=(8, 8), software="OpenSSH_8.8"):
    r = ssh(NOT_SUPPORTED, "no_pq_method", software=software, openssh_version=banner_version)
    classify(["curve25519-sha256"], r)
    r.software, r.openssh_version = software, banner_version
    return r


SSH_CASES = [
    ssh_ok(),
    ssh_none(),
    ssh_none((9, 9), "OpenSSH_9.9"),
    ssh_none(None, "dropbear_2022.83"),
    ssh(UNREACHABLE, "timeout"),
    ssh(UNREACHABLE, "refused"),
    ssh(ERROR, "protocol"),
    ssh(ERROR, "closed"),
]


# --- Exit codes -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "statuses,code",
    [
        ([PQ_NEGOTIATED], 0),
        ([PQ_NEGOTIATED, PQ_NEGOTIATED], 0),
        ([PQ_SUPPORTED, PQ_NEGOTIATED], 0),
        ([PQ_NEGOTIATED, UNREACHABLE], 0),  # no public SSH is not a failure
        ([NOT_SUPPORTED], 1),
        ([PQ_NEGOTIATED, NOT_SUPPORTED], 1),
        ([NOT_SUPPORTED, UNREACHABLE], 1),
        ([NOT_SUPPORTED, ERROR], 1),
        ([UNREACHABLE], 2),
        ([UNREACHABLE, UNREACHABLE], 2),
        ([ERROR], 2),
        ([PQ_NEGOTIATED, ERROR], 2),
        ([], 2),
    ],
)
def test_exit_codes(statuses, code):
    assert exit_code_for(statuses) == code


# --- Text rendering ----------------------------------------------------------------------------


def all_reports():
    for tl in TLS_CASES:
        yield Report("example.org", resolved(), tls=tl, ssh=SSH_CASES[0], cdn=CdnInfo())
    for sh in SSH_CASES:
        yield Report("example.org", resolved(), tls=TLS_CASES[0], ssh=sh, cdn=CdnInfo())


@pytest.mark.parametrize("lang", ["en", "de"])
def test_every_status_renders_with_the_three_parts_and_no_raw_keys(lang):
    labels = {"en": ("What we found", "What it means", "What you can do"), "de": ("Was wir gefunden haben", "Was das bedeutet", "Was Sie tun können")}[lang]
    for rep in all_reports():
        text = render_text(rep, lang)
        for label in labels:
            assert label in text
        assert not re.search(r"\b(found|means|do|detail|note|footer|explain|err|badge|reason)\.[a-z_0-9.]+", text), text
        assert "{" not in text and "}" not in text, text
        assert "Traceback" not in text


def test_footer_lines_are_in_every_report():
    for rep in all_reports():
        text = render_text(rep, "en")
        assert "This test shows what the server offers to this client." in text
        assert "does not check signatures or certificates." in text
        assert "Why hybrid?" in text
        assert "Only test servers you own or have permission to test." in text


def test_status_words_not_only_colors():
    text = render_text(Report("x", resolved(), tls=TLS_CASES[3], ssh=SSH_CASES[4]), "en")
    assert "[NOT YET]" in text and "[UNREACHABLE]" in text
    assert "[OK]" in render_text(Report("x", resolved(), tls=TLS_CASES[0]), "en")
    assert "[ERROR]" in render_text(Report("x", resolved(), tls=TLS_CASES[7]), "en")
    assert "Summary: TLS: NOT YET, SSH: UNREACHABLE" in text


def test_not_supported_is_calm():
    text = render_text(Report("x", resolved(), tls=TLS_CASES[3]), "en")
    assert "This is common and not an emergency" in text
    assert "OpenSSL older than 3.5" in text
    assert "ssl_ecdh_curve X25519:secp384r1:prime256v1;" in text
    assert "reload does not reload the TLS library" in text


def test_nothing_needed_when_hybrid():
    text = render_text(Report("x", resolved(), tls=TLS_CASES[0]), "en")
    assert "Nothing is needed right now." in text


def test_alert_109_is_described_as_a_probe_problem_not_a_server_problem():
    text = render_text(Report("x", resolved(), tls=TLS_CASES[7]), "en")
    assert "the probe itself was wrong" in text
    assert "does not (yet) use hybrid" not in text


def test_color_is_off_by_default_and_on_when_asked():
    rep = Report("x", resolved(), tls=TLS_CASES[0])
    assert "\x1b[" not in render_text(rep, "en")
    assert "\x1b[" in render_text(rep, "en", Style(True))


def test_cloudflare_note_and_no_2027_claim():
    cdn = CdnInfo()
    cdn.provider = "cloudflare"
    text = render_text(Report("x", resolved(), tls=TLS_CASES[0], ssh=SSH_CASES[4], cdn=cdn), "en")
    assert "behind Cloudflare" in text and "not the connection to your own (origin) server" in text
    assert "Post-quantum signatures are not used yet." in text
    assert "2027" not in text
    assert "usually does not forward SSH" in text
    assert "behind Cloudflare" not in render_text(Report("x", resolved(), tls=TLS_CASES[0], cdn=CdnInfo()), "en")


def test_private_address_line():
    text = render_text(Report("10.0.0.5", resolved("10.0.0.5", "10.0.0.5"), tls=TLS_CASES[0]), "en")
    assert "private address" in text
    assert "Target: 10.0.0.5 (IPv4)" in text
    assert "private address" not in render_text(Report("x", resolved(), tls=TLS_CASES[0]), "en")


def test_ssh_advice_depends_on_the_software():
    old = render_text(Report("x", resolved(), ssh=ssh_none()), "en")
    assert "Update OpenSSH to version 9.9 or newer" in old
    new = render_text(Report("x", resolved(), ssh=ssh_none((9, 9), "OpenSSH_9.9")), "en")
    assert "KexAlgorithms" in new and "Update OpenSSH" not in new
    other = render_text(Report("x", resolved(), ssh=ssh_none(None, "dropbear_2022.83")), "en")
    assert "does not seem to run OpenSSH (dropbear_2022.83)" in other


def test_skipped_checks_and_time_limit_are_mentioned():
    text = render_text(Report("x", resolved(), tls=TLS_CASES[0], time_limit_hit=True), "en")
    assert "SSH check skipped" in text and "time limit of 20 seconds" in text


def test_openssl_cross_check_lines():
    ok = tls(PQ_NEGOTIATED, "hybrid_preferred", openssl=OpenSslCheck("o", "3.5.4", "X25519MLKEM768", True))
    assert "It matches the probe." in render_text(Report("x", resolved(), tls=ok), "en")
    bad = tls(PQ_NEGOTIATED, "hybrid_preferred", openssl=OpenSslCheck("o", "3.5.4", "X25519", False))
    text = render_text(Report("x", resolved(), tls=bad), "en")
    assert "does NOT match" in text  # a mismatch is shown, not hidden
    skipped = tls(PQ_NEGOTIATED, "hybrid_preferred", openssl=OpenSslCheck("o", "3.0.2", None, None, "OpenSSL is older than 3.5, skipped"))
    assert "cross-check skipped" in render_text(Report("x", resolved(), tls=skipped), "en")


def test_explain_adds_the_glossary():
    text = render_text(Report("x", resolved(), tls=TLS_CASES[0]), "en", explain=True)
    for word in ("Hybrid:", "Key exchange:", "X25519:", "ML-KEM:", "Harvest now, decrypt later:", "Signatures and certificates:"):
        assert word in text
    assert "--explain" not in text  # the hint is not needed when the glossary is shown


# --- JSON -----------------------------------------------------------------------------------------


def test_json_shape_and_serialization():
    cdn = CdnInfo()
    cdn.checked, cdn.http_status, cdn.provider, cdn.evidence = True, 200, "cloudflare", ["cf-ray header"]
    rep = Report("example.org", resolved(), tls=TLS_CASES[0], ssh=SSH_CASES[0], cdn=cdn)
    d = json.loads(json.dumps(rep.to_dict()))
    assert d["schema_version"] == 1
    assert d["tool"]["name"] == "quantum-ready-check"
    assert set(d["target"]) == {"input", "host", "ip", "ip_version", "private_address"}
    assert d["checks"]["tls"]["status"] == "pq_hybrid_negotiated"
    assert d["checks"]["ssh"]["pq_methods_offered"] == ["sntrup761x25519-sha512@openssh.com"]
    assert d["proxy"]["provider"] == "cloudflare"
    assert d["summary"]["exit_code"] == 0
    assert "does not test for weaknesses" in d["disclaimer"]


def test_json_for_skipped_checks_and_ip_target():
    rep = Report("2001:db8::1", resolved("2001:db8::1", "2001:db8::1", socket.AF_INET6), tls=TLS_CASES[3])
    d = rep.to_dict()
    assert d["checks"]["ssh"] is None and d["proxy"] is None
    assert d["target"]["host"] is None and d["target"]["ip_version"] == 6
    assert d["summary"]["exit_code"] == 1


def test_json_statuses_are_only_the_documented_ones():
    allowed = {"pq_hybrid_negotiated", "pq_hybrid_supported", "not_supported", "unreachable", "error"}
    for rep in all_reports():
        d = rep.to_dict()
        for check in d["checks"].values():
            assert check["status"] in allowed
