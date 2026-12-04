"""Command line: quantum-ready-check (alias: pq-check).

Exit codes: 0 = all tested checks use a hybrid method, 1 = at least one does
not, 2 = could not test, 64 = wrong usage (for example an invalid target).
"""

import argparse
import json
import os
import sys
import textwrap
import traceback
from typing import List, Mapping, Optional, Sequence

from . import __version__
from .cdn import detect_cdn
from .i18n import LANGUAGES, detect_lang, t
from .net import (
    Deadline,
    InputError,
    QrcError,
    ResolveError,
    TOTAL_TIMEOUT,
    resolve,
    validate_port,
    validate_target,
)
from .report import Report, Style, render_explain, render_text
from .ssh import run_ssh_check
from .tls import UNREACHABLE, find_openssl, handshake_info, run_openssl_check, run_tls_check

EXIT_OK = 0
EXIT_NOT_YET = 1
EXIT_COULD_NOT_TEST = 2
EXIT_USAGE = 64


class _Parser(argparse.ArgumentParser):
    """Wrong usage ends with exit code 64 and a short, friendly message."""

    def __init__(self, *args, lang: str = "en", **kwargs):
        super().__init__(*args, **kwargs)
        self.lang = lang

    def error(self, message):  # noqa: D401 - argparse hook
        sys.stderr.write("%s %s\n%s\n" % (t(self.lang, "err.prefix"), message, t(self.lang, "help.usage_hint")))
        raise SystemExit(EXIT_USAGE)


def _prescan_lang(argv: Sequence[str]) -> Optional[str]:
    """Find --lang before the real parse, so that --help can use the right language."""
    for i, arg in enumerate(argv):
        if arg == "--lang" and i + 1 < len(argv):
            return argv[i + 1]
        if arg.startswith("--lang="):
            return arg.split("=", 1)[1]
    return None


def build_parser(lang: str) -> _Parser:
    parser = _Parser(
        prog="quantum-ready-check",
        lang=lang,
        usage=None,
        description=t(lang, "help.description"),
        epilog="%s\n\n%s\n\n%s" % (t(lang, "help.safety"), t(lang, "help.permission"), t(lang, "help.exit_codes")),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser._positionals.title = t(lang, "help.positional")
    parser._optionals.title = t(lang, "help.options")
    parser.add_argument("target", nargs="?", help=t(lang, "help.target"))
    parser.add_argument("--tls-port", default="443", metavar="PORT", help=t(lang, "help.tls_port"))
    parser.add_argument("--ssh-port", default="22", metavar="PORT", help=t(lang, "help.ssh_port"))
    parser.add_argument("--ipv4", action="store_true", help=t(lang, "help.ipv4"))
    parser.add_argument("--ipv6", action="store_true", help=t(lang, "help.ipv6"))
    parser.add_argument("--json", action="store_true", help=t(lang, "help.json"))
    parser.add_argument("--lang", choices=LANGUAGES, default=None, help=t(lang, "help.lang"))
    parser.add_argument("--explain", action="store_true", help=t(lang, "help.explain"))
    parser.add_argument("--openssl", default=None, metavar="PATH", help=t(lang, "help.openssl"))
    parser.add_argument("--skip-tls", action="store_true", help=t(lang, "help.skip_tls"))
    parser.add_argument("--skip-ssh", action="store_true", help=t(lang, "help.skip_ssh"))
    parser.add_argument("--debug", action="store_true", help=t(lang, "help.debug"))
    parser.add_argument(
        "--version", action="version", version="quantum-ready-check %s" % __version__, help=t(lang, "help.version")
    )
    return parser


def use_color(stream, environ: Mapping[str, str]) -> bool:
    """Colors only on a terminal, never when NO_COLOR is set (any non-empty value)."""
    if environ.get("NO_COLOR"):
        return False
    if environ.get("TERM") == "dumb":
        return False
    try:
        if not stream.isatty():
            return False
    except (AttributeError, ValueError):
        return False
    if os.name == "nt":  # old Windows consoles do not understand color codes
        return bool(environ.get("WT_SESSION") or environ.get("ANSICON") or environ.get("TERM_PROGRAM") or environ.get("COLORTERM"))
    return True


def _say(stream, text: str) -> None:
    try:
        stream.write(text)
        stream.flush()
    except UnicodeEncodeError:
        stream.write(text.encode("ascii", "replace").decode("ascii"))


def _problem(lang: str, code: str, **kw) -> str:
    key = "err." + code
    return "%s %s" % (t(lang, "err.prefix"), t(lang, key, **kw))


def run_checks(args, lang: str, resolved, tls_port: int, ssh_port: int, deadline: Deadline, openssl_path: Optional[str]) -> Report:
    report = Report(args.target, resolved, time_limit=TOTAL_TIMEOUT)

    if not args.skip_tls:
        res = run_tls_check(resolved, tls_port, deadline)
        report.tls = res
        if res.status != UNREACHABLE:
            if not deadline.expired():
                res.tls_version, res.cipher = handshake_info(resolved, tls_port, deadline)
            else:
                report.time_limit_hit = True
            if not deadline.expired():
                report.cdn = detect_cdn(resolved, tls_port, deadline)
            else:
                report.time_limit_hit = True
            if openssl_path and not deadline.expired():
                res.openssl = run_openssl_check(resolved, tls_port, res.status, deadline, openssl_path)
        if "time limit" in (res.detail or ""):
            report.time_limit_hit = True

    if not args.skip_ssh:
        if deadline.expired():
            report.time_limit_hit = True
        else:
            report.ssh = run_ssh_check(resolved, ssh_port, deadline)
            if "time limit" in (report.ssh.detail or ""):
                report.time_limit_hit = True
    return report


def main(argv: Optional[List[str]] = None, environ: Optional[Mapping[str, str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    env = os.environ if environ is None else environ
    out, err = sys.stdout, sys.stderr
    for stream in (out, err):
        try:
            stream.reconfigure(errors="replace")  # never crash on a console that lacks a character
        except (AttributeError, ValueError):
            pass

    lang = _prescan_lang(argv)
    if lang not in LANGUAGES:
        lang = detect_lang(env)
    parser = build_parser(lang)
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else (0 if exc.code is None else EXIT_USAGE)
    if args.lang:
        lang = args.lang
    debug = args.debug

    try:
        return _run(args, lang, env, out, err)
    except KeyboardInterrupt:
        _say(err, "\n" + t(lang, "err.interrupted") + "\n")
        return 130
    except QrcError as exc:
        if debug:
            traceback.print_exc()
        _say(err, _problem(lang, "unexpected") + "\n")
        return EXIT_COULD_NOT_TEST
    except Exception:  # noqa: BLE001 - last line of defence: no traceback for users
        if debug:
            traceback.print_exc()
        _say(err, _problem(lang, "unexpected") + "\n")
        return EXIT_COULD_NOT_TEST


def _run(args, lang: str, env: Mapping[str, str], out, err) -> int:
    if args.target is None:
        if args.explain:
            _say(out, render_explain(lang))
            _say(out, "\n" + t(lang, "err.explain_only") + "\n")
            return EXIT_OK
        _say(err, _problem(lang, "empty") + "\n" + t(lang, "help.usage_hint") + "\n")
        return EXIT_USAGE

    if args.ipv4 and args.ipv6:
        _say(err, _problem(lang, "bad_family") + "\n")
        return EXIT_USAGE
    if args.skip_tls and args.skip_ssh:
        _say(err, _problem(lang, "nothing_to_do") + "\n")
        return EXIT_USAGE
    try:
        tls_port = validate_port(args.tls_port)
        ssh_port = validate_port(args.ssh_port)
        target = validate_target(args.target)
    except InputError as exc:
        _say(err, _problem(lang, str(exc.args[0])) + "\n")
        return EXIT_USAGE

    prefer = "ipv4" if args.ipv4 else "ipv6" if args.ipv6 else None
    try:
        resolved = resolve(target, prefer)
    except ResolveError as exc:
        _say(err, _problem(lang, str(exc.args[0]), host=target.display) + "\n")
        return EXIT_COULD_NOT_TEST

    openssl_path = find_openssl(args.openssl, env)
    deadline = Deadline(TOTAL_TIMEOUT)
    report = run_checks(args, lang, resolved, tls_port, ssh_port, deadline, openssl_path)
    if (args.openssl or env.get("PQ_CHECK_OPENSSL")) and report.tls is not None and report.tls.openssl is None and openssl_path is None:
        _say(err, t(lang, "note.openssl.unusable") + "\n")

    if args.json:
        _say(out, json.dumps(report.to_dict(), indent=2) + "\n")
    else:
        style = Style(use_color(out, env))
        _say(out, render_text(report, lang, style, explain=args.explain))
    return report.exit_code()
