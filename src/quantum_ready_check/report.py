"""Result model, exit codes, JSON and the text report.

Every result block has three parts: what we found, what it means, what you
can do. Wording rules: never "quantum-safe" or "secure"; the tone is calm.
"""

import shutil
import textwrap
from typing import Dict, List, Optional

from . import __version__
from .cdn import CdnInfo
from .i18n import reason_text, t, t_list
from .net import Resolved
from .ssh import SshResult
from .tls import ERROR, NOT_SUPPORTED, PQ_NEGOTIATED, PQ_SUPPORTED, UNREACHABLE, TlsResult

SCHEMA_VERSION = 1
HYBRID_STATUSES = (PQ_NEGOTIATED, PQ_SUPPORTED)
DISCLAIMER_EN = (
    "This test shows what the server offers to this client. It does not test for weaknesses, "
    "and it does not check signatures or certificates."
)


# --- Exit code ------------------------------------------------------------------------


def exit_code_for(statuses: List[str]) -> int:
    """0 = all tested checks use a hybrid method, 1 = at least one does not,
    2 = could not test. 'Tested' means the check got a real answer.
    An unreachable port (for example no public SSH) is not a failure of the server.
    """
    if NOT_SUPPORTED in statuses:
        return 1
    if not any(s in HYBRID_STATUSES for s in statuses):
        return 2
    if ERROR in statuses:
        return 2
    return 0


# --- Report object --------------------------------------------------------------------


class Report:
    def __init__(
        self,
        target_input: str,
        resolved: Resolved,
        tls: Optional[TlsResult] = None,
        ssh: Optional[SshResult] = None,
        cdn: Optional[CdnInfo] = None,
        time_limit_hit: bool = False,
        time_limit: float = 20.0,
    ):
        self.target_input = target_input
        self.resolved = resolved
        self.tls = tls
        self.ssh = ssh
        self.cdn = cdn
        self.time_limit_hit = time_limit_hit
        self.time_limit = time_limit

    def statuses(self) -> List[str]:
        return [c.status for c in (self.tls, self.ssh) if c is not None]

    def exit_code(self) -> int:
        return exit_code_for(self.statuses())

    def to_dict(self) -> dict:
        r = self.resolved
        return {
            "schema_version": SCHEMA_VERSION,
            "tool": {"name": "quantum-ready-check", "version": __version__},
            "target": {
                "input": self.target_input,
                "host": r.target.name,
                "ip": r.ip,
                "ip_version": 6 if r.is_ipv6 else 4,
                "private_address": r.is_private,
            },
            "checks": {
                "tls": self.tls.to_dict() if self.tls else None,
                "ssh": self.ssh.to_dict() if self.ssh else None,
            },
            "proxy": self.cdn.to_dict() if self.cdn else None,
            "summary": {
                "exit_code": self.exit_code(),
                "time_limit_reached": self.time_limit_hit,
            },
            "disclaimer": DISCLAIMER_EN,
        }


# --- Text report ----------------------------------------------------------------------


class Block:
    def __init__(self, badge: str, found: str, means: List[str], do: List[str]):
        self.badge = badge  # "ok", "not_yet", "unreachable", "error"
        self.found = found
        self.means = means
        self.do = do
        self.details: List[str] = []
        self.notes: List[str] = []


def badge_for(status: str) -> str:
    if status in HYBRID_STATUSES:
        return "ok"
    if status == NOT_SUPPORTED:
        return "not_yet"
    if status == UNREACHABLE:
        return "unreachable"
    return "error"


def tls_block(res: TlsResult, cdn: Optional[CdnInfo], lang: str) -> Block:
    badge = badge_for(res.status)
    if res.status == PQ_NEGOTIATED:
        block = Block(
            badge,
            t(lang, "found.tls.pq_hybrid_negotiated", group=res.selected_group or "X25519MLKEM768"),
            [t(lang, "means.hybrid")],
            [t(lang, "do.nothing")],
        )
    elif res.status == PQ_SUPPORTED:
        if res.reason == "hybrid_not_preferred":
            block = Block(
                badge,
                t(lang, "found.tls.pq_hybrid_supported.hybrid_not_preferred", group=res.selected_group or "X25519"),
                [t(lang, "means.tls.supported_not_preferred")],
                t_list(lang, "do.tls.supported_not_preferred"),
            )
        elif res.reason == "preference_unknown":
            block = Block(
                badge,
                t(lang, "found.tls.pq_hybrid_supported.preference_unknown"),
                [t(lang, "means.hybrid")],
                [t(lang, "do.nothing")],
            )
        else:
            block = Block(badge, t(lang, "found.tls.pq_hybrid_supported"), [t(lang, "means.hybrid")], [t(lang, "do.nothing")])
    elif res.status == NOT_SUPPORTED:
        if res.reason == "no_tls13":
            found = t(lang, "found.tls.not_supported.no_tls13")
            do = t_list(lang, "do.tls.no_tls13") + t_list(lang, "do.tls.not_supported")
        else:
            found = t(lang, "found.tls.not_supported")
            do = t_list(lang, "do.tls.not_supported")
        block = Block(badge, found, [t(lang, "means.tls.not_supported")], do)
    elif res.status == UNREACHABLE:
        block = Block(
            badge,
            t(lang, "found.tls.unreachable", port=res.port, reason=reason_text(lang, res.reason)),
            [t(lang, "means.unreachable")],
            t_list(lang, "do.unreachable"),
        )
    else:
        block = Block(
            badge,
            t(lang, "found.tls.error", port=res.port, reason=reason_text(lang, res.reason)),
            [t(lang, "means.error")],
            t_list(lang, "do.error"),
        )

    if res.tls_version:
        block.details.append(t(lang, "detail.tls.info", version=res.tls_version, cipher=res.cipher or "?"))
    if res.hybrid_probe and res.control_probe:
        block.details.append(t(lang, "detail.tls.probes", hybrid=res.hybrid_probe, control=res.control_probe))
    elif res.hybrid_probe:
        block.details.append(t(lang, "detail.tls.probes_short", hybrid=res.hybrid_probe))
    if res.selected_group and res.status in HYBRID_STATUSES:
        block.details.append(t(lang, "detail.tls.choice", group=res.selected_group))

    if res.openssl is not None:
        o = res.openssl
        if o.matches is None:
            block.notes.append(t(lang, "note.openssl.skipped", note=o.note or "no comparison possible"))
        elif o.matches and o.group:
            block.notes.append(t(lang, "note.openssl.match", version=o.version, group=o.group))
        elif o.matches:
            block.notes.append(t(lang, "note.openssl.nogroup_ok", version=o.version))
        elif o.group:
            block.notes.append(t(lang, "note.openssl.mismatch", version=o.version, group=o.group))
        else:
            block.notes.append(t(lang, "note.openssl.nogroup", version=o.version))

    if cdn is not None and cdn.provider == "cloudflare":
        block.notes.extend(t_list(lang, "note.cloudflare"))
    return block


def ssh_block(res: SshResult, cdn: Optional[CdnInfo], lang: str) -> Block:
    badge = badge_for(res.status)
    methods = ", ".join(res.pq_methods)
    if res.status == PQ_NEGOTIATED:
        block = Block(badge, t(lang, "found.ssh.pq_hybrid_negotiated", methods=methods), [t(lang, "means.ssh.hybrid")], [t(lang, "do.nothing")])
    elif res.status == PQ_SUPPORTED:
        block = Block(
            badge,
            t(lang, "found.ssh.pq_hybrid_supported", methods=methods),
            [t(lang, "means.ssh.supported_not_preferred")],
            t_list(lang, "do.ssh.supported_not_preferred"),
        )
    elif res.status == NOT_SUPPORTED:
        version = res.openssh_version
        if version is None:
            do = t_list(lang, "do.ssh.not_supported_other", software=res.software or "?")
        elif version >= (9, 9):
            do = [t(lang, "do.ssh.not_supported_configured")] + t_list(lang, "do.ssh.not_supported")[2:]
        else:
            do = t_list(lang, "do.ssh.not_supported")
        block = Block(badge, t(lang, "found.ssh.not_supported"), [t(lang, "means.ssh.not_supported")], do)
    elif res.status == UNREACHABLE:
        block = Block(
            badge,
            t(lang, "found.ssh.unreachable", port=res.port, reason=reason_text(lang, res.reason)),
            [t(lang, "means.ssh.unreachable")],
            t_list(lang, "do.ssh.unreachable"),
        )
        if cdn is not None and cdn.provider == "cloudflare":
            block.notes.append(t(lang, "note.cloudflare.ssh"))
    else:
        block = Block(
            badge,
            t(lang, "found.ssh.error", reason=reason_text(lang, res.reason)),
            [t(lang, "means.error")],
            t_list(lang, "do.error"),
        )

    if res.software:
        block.details.append(t(lang, "detail.ssh.software", software=res.software))
    if res.status in HYBRID_STATUSES or res.status == NOT_SUPPORTED:
        if res.pq_methods:
            block.details.append(t(lang, "detail.ssh.methods", methods=methods))
        else:
            block.details.append(t(lang, "detail.ssh.none"))
    return block


# --- Rendering ------------------------------------------------------------------------


class Style:
    """Colors only when asked for. Words always carry the meaning."""

    CODES = {"ok": "32", "not_yet": "33", "unreachable": "90", "error": "31", "bold": "1", "dim": "2"}

    def __init__(self, color: bool = False):
        self.color = color

    def apply(self, kind: str, text: str) -> str:
        if not self.color:
            return text
        return "\x1b[%sm%s\x1b[0m" % (self.CODES[kind], text)


def _width() -> int:
    try:
        cols = shutil.get_terminal_size((88, 24)).columns
    except (OSError, ValueError):
        cols = 88
    return max(60, min(cols, 100))


def _wrap(text: str, indent: str, first: Optional[str] = None, width: Optional[int] = None) -> str:
    return textwrap.fill(
        text,
        width=width or _width(),
        initial_indent=first if first is not None else indent,
        subsequent_indent=indent,
        break_long_words=False,
        break_on_hyphens=False,
    )


def render_block(title: str, block: Block, lang: str, style: Style) -> List[str]:
    out = []
    badge_text = t(lang, "badge." + block.badge)
    out.append(style.apply("bold", "== %s ==" % title) + "  [" + style.apply(block.badge, badge_text) + "]")
    out.append("")
    out.append(style.apply("bold", t(lang, "label.found")))
    out.append(_wrap(block.found, "  "))
    out.append("")
    out.append(style.apply("bold", t(lang, "label.means")))
    out.append(_wrap(" ".join(block.means), "  "))
    out.append("")
    out.append(style.apply("bold", t(lang, "label.do")))
    if len(block.do) == 1:
        out.append(_wrap(block.do[0], "  "))
    else:
        for i, step in enumerate(block.do, 1):
            out.append(_wrap(step, "     ", first="  %d. " % i))
    if block.details or block.notes:
        out.append("")
        for line in block.details:
            out.append(style.apply("dim", _wrap(line, "    ", first="  - ")))
        for line in block.notes:
            out.append(_wrap(line, "    ", first="  * "))
    return out


def render_explain(lang: str) -> str:
    keys = ["hybrid", "key_exchange", "x25519", "mlkem", "hndl", "signatures"]
    lines = [t(lang, "explain.title"), ""]
    for key in keys:
        lines.append(_wrap(t(lang, "explain." + key), "    ", first="  - "))
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_text(report: Report, lang: str, style: Optional[Style] = None, explain: bool = False) -> str:
    style = style or Style(False)
    r = report.resolved
    lines: List[str] = []
    lines.append(style.apply("bold", t(lang, "app.title", version=__version__)))
    lines.append(t(lang, "notice.permission"))
    lines.append("")
    if r.target.name is not None:
        lines.append(t(lang, "target.line", host=r.target.name, ip=r.ip, ver=6 if r.is_ipv6 else 4))
    else:
        lines.append(t(lang, "target.line_ip", ip=r.ip, ver=6 if r.is_ipv6 else 4))
    if r.is_private:
        lines.append(_wrap(t(lang, "target.private"), "  ", first=""))
    lines.append("")

    summary_parts = []
    if report.tls is not None:
        block = tls_block(report.tls, report.cdn, lang)
        title = t(lang, "section.tls", port=report.tls.port)
        lines.extend(render_block(title, block, lang, style))
        lines.append("")
        summary_parts.append(t(lang, "summary.part", name="TLS:", badge=t(lang, "badge." + block.badge)))
    else:
        lines.append(t(lang, "note.skipped.tls"))
        lines.append("")
    if report.ssh is not None:
        block = ssh_block(report.ssh, report.cdn, lang)
        title = t(lang, "section.ssh", port=report.ssh.port)
        lines.extend(render_block(title, block, lang, style))
        lines.append("")
        summary_parts.append(t(lang, "summary.part", name="SSH:", badge=t(lang, "badge." + block.badge)))
    else:
        lines.append(t(lang, "note.skipped.ssh"))
        lines.append("")

    if report.time_limit_hit:
        lines.append(_wrap(t(lang, "err.time_limit", seconds=int(report.time_limit)), "  ", first=""))
        lines.append("")
    if summary_parts:
        lines.append(style.apply("bold", t(lang, "summary.line", parts=", ".join(summary_parts))))
        lines.append("")

    lines.append(_wrap(t(lang, "footer.disclaimer"), "", first=""))
    if report.tls is not None:
        lines.append(_wrap(t(lang, "footer.tls_limit"), "", first=""))
        lines.append(_wrap(t(lang, "footer.web_cert"), "", first=""))
    lines.append(_wrap(t(lang, "footer.why_hybrid"), "", first=""))
    lines.append("")
    if explain:
        lines.append(render_explain(lang).rstrip())
    else:
        lines.append(t(lang, "footer.explain_hint"))
    return "\n".join(lines) + "\n"
