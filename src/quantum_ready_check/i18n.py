"""All texts, in English and German. A plain dictionary: no machine translation at run time.

Rules for the English text: short sentences, no idioms (so browser translation
works well), calm tone. Keys that end in ``.1``, ``.2`` ... are numbered
steps; ``t_list`` collects them in order.
Placeholders like ``{host}`` must be the same in both languages (a test checks this).
"""

import os
import re
from typing import Dict, List, Mapping, Optional

LANGUAGES = ("en", "de")

EN: Dict[str, str] = {
    # --- Header ---
    "app.title": "quantum-ready-check {version}",
    "notice.permission": "Only test servers you own or have permission to test.",
    "target.line": "Target: {host} ({ip}, IPv{ver})",
    "target.line_ip": "Target: {ip} (IPv{ver})",
    "target.private": "Note: this is a private address (for example in a home or office network). It cannot be reached from the public internet.",
    # --- Sections and labels ---
    "section.tls": "TLS key exchange (web, port {port})",
    "section.ssh": "SSH key exchange (port {port})",
    "label.found": "What we found",
    "label.means": "What it means",
    "label.do": "What you can do",
    "badge.ok": "OK",
    "badge.not_yet": "NOT YET",
    "badge.unreachable": "UNREACHABLE",
    "badge.error": "ERROR",
    # --- Reasons (short, used inside sentences) ---
    "reason.timeout": "no answer in time",
    "reason.refused": "connection refused",
    "reason.reset": "connection reset by the server",
    "reason.closed": "connection closed by the server",
    "reason.unreachable": "network not reachable",
    "reason.other": "network error",
    "reason.protocol": "the answer was not valid",
    "reason.probe_alert_109": "the probe itself was wrong (alert 109); please report this",
    "reason.control_failed": "the control test failed",
    "reason.control_alert": "the control test was refused",
    "reason.control_unexpected": "the control test gave an unexpected answer",
    "reason.hybrid_unclear": "the answer to the hybrid test was not clear",
    "reason.unknown": "unknown problem",
    # --- TLS: what we found ---
    "found.tls.pq_hybrid_negotiated": "This server uses hybrid post-quantum key exchange ({group}) and prefers it.",
    "found.tls.pq_hybrid_supported.hybrid_not_preferred": "This server supports hybrid post-quantum key exchange (X25519MLKEM768). In our test it chose {group} first.",
    "found.tls.pq_hybrid_supported.preference_unknown": "This server supports hybrid post-quantum key exchange (X25519MLKEM768). We could not tell if it is the first choice.",
    "found.tls.pq_hybrid_supported": "This server supports hybrid post-quantum key exchange (X25519MLKEM768).",
    "found.tls.not_supported": "This server does not (yet) use hybrid post-quantum key exchange.",
    "found.tls.not_supported.no_tls13": "This server does not (yet) use hybrid post-quantum key exchange. It also seems not to offer TLS 1.3, which hybrid key exchange needs.",
    "found.tls.unreachable": "We could not connect to port {port} ({reason}).",
    "found.tls.error": "We could not finish this test ({reason}).",
    # --- TLS: what it means ---
    "means.hybrid": "Two key exchange methods run together here. If one of them is broken one day, the other one still protects the connection.",
    "means.tls.not_supported": "Many servers do not support this yet. This is common and not an emergency. Experts see no immediate threat, and your site works as before.",
    "means.tls.supported_not_preferred": "The server can do it, but it picks a classical method first when a client offers both. Many browsers offer the hybrid method first, so they may still use it.",
    "means.unreachable": "Nothing was tested here, so this says nothing about how well the server is set up. The port may be closed, blocked by a firewall, or the service may use another port.",
    "means.error": "The tool could not read a clear answer. This says nothing about how well the server is set up.",
    # --- TLS: what you can do ---
    "do.nothing": "Nothing is needed right now. Keep your software updated.",
    "do.tls.not_supported.1": "The operating system and its OpenSSL version decide this. OpenSSL older than 3.5 cannot do hybrid key exchange.",
    "do.tls.not_supported.2": "The clean fix is an upgrade to a system release that ships OpenSSL 3.5 or newer, or a front end that supports it (for example a CDN, or a reverse proxy built with a newer TLS library).",
    "do.tls.not_supported.3": "The web server itself must be built against OpenSSL 3.5 or newer.",
    "do.tls.not_supported.4": "nginx: a hardening line such as ssl_ecdh_curve X25519:secp384r1:prime256v1; silently turns the hybrid group off. Restart nginx after a change, because a reload does not reload the TLS library.",
    "do.tls.not_supported.5": "For all servers: keep software updated, use two-factor login and use unique passwords.",
    "do.tls.supported_not_preferred.1": "Nothing urgent is needed.",
    "do.tls.supported_not_preferred.2": "If you manage the server, look in the documentation of your web server or proxy for the setting that orders the key exchange groups. Put the hybrid group before the classical ones.",
    "do.tls.supported_not_preferred.3": "Keep software updated.",
    "do.tls.no_tls13.1": "Turn on TLS 1.3 in your web server or proxy. Hybrid key exchange only works with TLS 1.3.",
    "do.tls.no_tls13.2": "Then see the steps above for OpenSSL 3.5 or newer.",
    "do.unreachable.1": "Check that the name and the port are correct.",
    "do.unreachable.2": "If this is your own server, check the firewall and that the service is running.",
    "do.unreachable.3": "For another port, use --tls-port or --ssh-port.",
    "do.error.1": "Try again in a few minutes.",
    "do.error.2": "If it happens again, run the tool with --debug and open an issue on the project page. Do not include secrets.",
    # --- SSH ---
    "found.ssh.pq_hybrid_negotiated": "This server offers hybrid post-quantum key exchange for SSH ({methods}) and lists it first.",
    "found.ssh.pq_hybrid_supported": "This server offers hybrid post-quantum key exchange for SSH ({methods}), but not as its first choice.",
    "found.ssh.not_supported": "This server does not (yet) offer hybrid post-quantum key exchange for SSH.",
    "found.ssh.unreachable": "We could not connect to port {port} ({reason}).",
    "found.ssh.error": "The server answered, but we could not read its list of methods ({reason}).",
    "means.ssh.hybrid": "A client that knows this method will use it, and recent OpenSSH clients do. For SSH we read the server's list. A real connection is needed to be sure.",
    "means.ssh.supported_not_preferred": "The server can do it, but lists a classical method first. A client usually picks the first method that it also knows.",
    "means.ssh.not_supported": "Many servers do not support this yet. This is common and not an emergency. Experts see no immediate threat, and your logins work as before.",
    "means.ssh.unreachable": "Nothing was tested here. Many servers do not offer SSH to the public, and some use another port. This says nothing about how well the server is set up.",
    "do.ssh.not_supported.1": "Update OpenSSH to version 9.9 or newer. Version 10.0 or newer is better, because hybrid key exchange is the default there.",
    "do.ssh.not_supported.2": "If you use a hosting panel or a managed server, ask your provider.",
    "do.ssh.not_supported.3": "For all servers: keep software updated, use two-factor login and use unique passwords.",
    "do.ssh.not_supported_other.1": "This server does not seem to run OpenSSH ({software}). Look in the documentation of that software for hybrid key exchange (ML-KEM).",
    "do.ssh.not_supported_other.2": "Keep software updated.",
    "do.ssh.not_supported_configured": "Your OpenSSH is new enough to offer hybrid key exchange. Check the KexAlgorithms setting in your SSH server configuration, because it may remove the hybrid methods.",
    "do.ssh.supported_not_preferred.1": "Nothing urgent is needed.",
    "do.ssh.supported_not_preferred.2": "If you manage the server, look in the documentation of your SSH server for the setting KexAlgorithms. Put the hybrid method first.",
    "do.ssh.unreachable.1": "Nothing is needed if you do not offer SSH to the public.",
    "do.ssh.unreachable.2": "If your server uses another SSH port, run the tool again with --ssh-port.",
    "detail.ssh.software": "Software: {software}",
    "detail.ssh.methods": "Post-quantum methods offered: {methods}",
    "detail.ssh.none": "Post-quantum methods offered: none",
    # --- Notes ---
    "note.cloudflare.1": "This site is behind Cloudflare. The TLS result above describes the connection from visitors to the Cloudflare edge, not the connection to your own (origin) server.",
    "note.cloudflare.2": "There are two connections: visitor to Cloudflare, and Cloudflare to your origin. Cloudflare turns on post-quantum key agreement for visitors automatically when TLS 1.3 is on. It uses it to your origin only when your origin supports it. So your origin can still be classical.",
    "note.cloudflare.3": "Post-quantum signatures are not used yet.",
    "note.cloudflare.ssh": "Cloudflare's web proxy usually does not forward SSH. To test your own server, use its real IP address, or a name that points directly to it.",
    "detail.tls.info": "Normal connection: {version}, cipher {cipher} (information only).",
    "detail.tls.probes": "Probe results: hybrid group only: {hybrid}; X25519 control: {control}.",
    "detail.tls.probes_short": "Probe result: hybrid group only: {hybrid}.",
    "detail.tls.choice": "When the hybrid group and X25519 were both offered, the server chose: {group}.",
    "note.openssl.match": "OpenSSL {version} cross-check: negotiated group {group}. It matches the probe.",
    "note.openssl.mismatch": "OpenSSL {version} cross-check: negotiated group {group}. This does NOT match the probe result. Please report it.",
    "note.openssl.nogroup": "OpenSSL {version} cross-check: no group was reported. This does NOT match the probe result. Please report it.",
    "note.openssl.nogroup_ok": "OpenSSL {version} cross-check: no hybrid group was negotiated. It matches the probe.",
    "note.openssl.skipped": "OpenSSL cross-check skipped: {note}.",
    "note.openssl.unusable": "OpenSSL cross-check skipped: the given OpenSSL program could not be used.",
    "note.skipped.tls": "TLS check skipped (--skip-tls).",
    "note.skipped.ssh": "SSH check skipped (--skip-ssh).",
    # --- Footer ---
    "summary.line": "Summary: {parts}",
    "summary.part": "{name} {badge}",
    "footer.disclaimer": "This test shows what the server offers to this client. It does not test for weaknesses, and it does not check signatures or certificates.",
    "footer.tls_limit": "For TLS we check that the server accepts the hybrid group when it is offered. What a given browser picks can differ.",
    "footer.web_cert": "Web certificates are still classical today. Hybrid key exchange does not protect against forged certificates.",
    "footer.why_hybrid": "Why hybrid? If the new ML-KEM part is weakened one day, the classical X25519 part still holds against classical attackers. If a quantum computer breaks X25519, the ML-KEM part still protects.",
    "footer.explain_hint": "New to this? Run again with --explain for a short glossary.",
    # --- Glossary (--explain) ---
    "explain.title": "Short glossary",
    "explain.hybrid": "Hybrid: two methods run together, for example X25519 and ML-KEM. An attacker would have to break both.",
    "explain.key_exchange": "Key exchange: when two computers connect, they first agree on a secret key. Everything after that step is encrypted with this key.",
    "explain.x25519": "X25519: the classical key exchange that most servers use today. It is fast and well tested, but a large quantum computer could break it in the future.",
    "explain.mlkem": "ML-KEM: a newer key exchange method that is built to resist quantum computers. NIST published it as a standard in 2024 (FIPS 203).",
    "explain.hndl": "Harvest now, decrypt later: someone records encrypted traffic today and hopes to open it with a quantum computer in the future. Hybrid key exchange is meant to help against this.",
    "explain.signatures": "Signatures and certificates: they prove who a server is. They are a separate topic from key exchange, most of them are still classical today, and this tool does not check them.",
    # --- Errors (shown without a traceback) ---
    "err.prefix": "Problem:",
    "err.empty": "No target was given. Example: quantum-ready-check example.org",
    "err.has_scheme": "Please give only the host name, without a prefix such as https://. Example: example.org",
    "err.has_credentials": "The target must not contain a user name or password. Example: example.org",
    "err.has_path": "Please give only the host name, without a path or a query. Example: example.org",
    "err.has_port": "Please give the host name without a port. For other ports use --tls-port or --ssh-port.",
    "err.has_brackets": "Please write IPv6 addresses without square brackets. Example: 2001:db8::1",
    "err.bad_chars": "The target has characters that are not allowed (spaces or control characters).",
    "err.bad_name": "This is not a valid host name. Check the spelling.",
    "err.bad_ip": "This looks like a wrong IPv4 address. Check the numbers.",
    "err.too_long": "The target is too long. A host name can have at most 253 characters.",
    "err.bad_port": "A port must be a whole number from 1 to 65535.",
    "err.bad_family": "Use either --ipv4 or --ipv6, not both.",
    "err.nothing_to_do": "Nothing to check: --skip-tls and --skip-ssh were both given.",
    "err.not_found": "The name {host} could not be found. Check the spelling and your internet connection.",
    "err.no_address": "The name {host} has no address that we can use.",
    "err.family_mismatch": "The address of {host} does not match --ipv4 or --ipv6.",
    "err.time_limit": "The time limit of {seconds} seconds was reached before all checks were done. The results above are partial.",
    "err.unexpected": "Something unexpected went wrong. Run again with --debug to see details.",
    "err.interrupted": "Stopped.",
    "err.explain_only": "Run with a target to test a server, for example: quantum-ready-check example.org",
    # --- Help ---
    "help.usage_hint": "Try --help for usage.",
    "help.description": "Check in plain words whether a server uses hybrid post-quantum key exchange today, for TLS (port 443) and for SSH (port 22).",
    "help.safety": "quantum-ready-check only starts a connection handshake and reads the server's offer. It does not log in, does not send passwords, does not change anything, and does not scan ports.",
    "help.permission": "Only test servers you own or have permission to test.",
    "help.exit_codes": "Exit codes:\n  0   every tested check uses a hybrid method\n  1   at least one check does not (yet)\n  2   could not test (name not found, network problem, no answer)\n  64  wrong command line usage (for example an invalid target)",
    "help.target": "host name or IP address to test (no https://, no path, no port)",
    "help.tls_port": "TLS port (default: 443)",
    "help.ssh_port": "SSH port (default: 22)",
    "help.ipv4": "use the IPv4 address only",
    "help.ipv6": "use the IPv6 address only",
    "help.json": "print the result as JSON",
    "help.lang": "language of the output: en or de (default: from LANG, else en)",
    "help.explain": "also print a short glossary in plain words",
    "help.openssl": "path to OpenSSL 3.5 or newer for an optional cross-check (or set PQ_CHECK_OPENSSL)",
    "help.skip_tls": "do not check TLS",
    "help.skip_ssh": "do not check SSH",
    "help.debug": "show technical details and tracebacks",
    "help.version": "show the version and exit",
    "help.positional": "arguments",
    "help.options": "options",
    "help.usage": "usage:",
}

DE: Dict[str, str] = {
    # --- Header ---
    "app.title": "quantum-ready-check {version}",
    "notice.permission": "Testen Sie nur Server, die Ihnen gehören oder die Sie testen dürfen.",
    "target.line": "Ziel: {host} ({ip}, IPv{ver})",
    "target.line_ip": "Ziel: {ip} (IPv{ver})",
    "target.private": "Hinweis: Das ist eine private Adresse (zum Beispiel in einem Heim- oder Firmennetz). Sie ist aus dem öffentlichen Internet nicht erreichbar.",
    # --- Sections and labels ---
    "section.tls": "TLS-Schlüsselaustausch (Web, Port {port})",
    "section.ssh": "SSH-Schlüsselaustausch (Port {port})",
    "label.found": "Was wir gefunden haben",
    "label.means": "Was das bedeutet",
    "label.do": "Was Sie tun können",
    "badge.ok": "OK",
    "badge.not_yet": "NOCH NICHT",
    "badge.unreachable": "NICHT ERREICHBAR",
    "badge.error": "FEHLER",
    # --- Reasons ---
    "reason.timeout": "keine Antwort in der Zeit",
    "reason.refused": "Verbindung abgelehnt",
    "reason.reset": "Verbindung vom Server zurückgesetzt",
    "reason.closed": "Verbindung vom Server geschlossen",
    "reason.unreachable": "Netzwerk nicht erreichbar",
    "reason.other": "Netzwerkfehler",
    "reason.protocol": "die Antwort war nicht gültig",
    "reason.probe_alert_109": "die Prüfung selbst war falsch (Alert 109); bitte melden",
    "reason.control_failed": "der Kontrolltest ist fehlgeschlagen",
    "reason.control_alert": "der Kontrolltest wurde abgelehnt",
    "reason.control_unexpected": "der Kontrolltest gab eine unerwartete Antwort",
    "reason.hybrid_unclear": "die Antwort auf den Hybrid-Test war nicht eindeutig",
    "reason.unknown": "unbekanntes Problem",
    # --- TLS ---
    "found.tls.pq_hybrid_negotiated": "Dieser Server nutzt hybriden Post-Quanten-Schlüsselaustausch ({group}) und bevorzugt ihn.",
    "found.tls.pq_hybrid_supported.hybrid_not_preferred": "Dieser Server unterstützt hybriden Post-Quanten-Schlüsselaustausch (X25519MLKEM768). In unserem Test hat er zuerst {group} gewählt.",
    "found.tls.pq_hybrid_supported.preference_unknown": "Dieser Server unterstützt hybriden Post-Quanten-Schlüsselaustausch (X25519MLKEM768). Wir konnten nicht feststellen, ob er die erste Wahl ist.",
    "found.tls.pq_hybrid_supported": "Dieser Server unterstützt hybriden Post-Quanten-Schlüsselaustausch (X25519MLKEM768).",
    "found.tls.not_supported": "Dieser Server nutzt (noch) keinen hybriden Post-Quanten-Schlüsselaustausch.",
    "found.tls.not_supported.no_tls13": "Dieser Server nutzt (noch) keinen hybriden Post-Quanten-Schlüsselaustausch. Er bietet außerdem scheinbar kein TLS 1.3 an, das der hybride Schlüsselaustausch braucht.",
    "found.tls.unreachable": "Wir konnten keine Verbindung zu Port {port} herstellen ({reason}).",
    "found.tls.error": "Wir konnten diesen Test nicht abschließen ({reason}).",
    "means.hybrid": "Hier laufen zwei Methoden für den Schlüsselaustausch gemeinsam. Wird eine davon eines Tages gebrochen, schützt die andere die Verbindung weiter.",
    "means.tls.not_supported": "Viele Server unterstützen das noch nicht. Das ist üblich und kein Notfall. Fachleute sehen derzeit keine unmittelbare Gefahr, und Ihre Seite funktioniert wie bisher.",
    "means.tls.supported_not_preferred": "Der Server kann es, wählt aber zuerst eine klassische Methode, wenn ein Client beide anbietet. Viele Browser bieten die hybride Methode zuerst an, deshalb nutzen sie sie vielleicht trotzdem.",
    "means.unreachable": "Hier wurde nichts getestet. Das sagt also nichts darüber, wie gut der Server eingerichtet ist. Der Port kann geschlossen oder durch eine Firewall gesperrt sein, oder der Dienst nutzt einen anderen Port.",
    "means.error": "Das Werkzeug konnte keine klare Antwort lesen. Das sagt nichts darüber, wie gut der Server eingerichtet ist.",
    "do.nothing": "Im Moment ist nichts nötig. Halten Sie Ihre Software aktuell.",
    "do.tls.not_supported.1": "Das Betriebssystem und seine OpenSSL-Version entscheiden darüber. OpenSSL vor Version 3.5 kann keinen hybriden Schlüsselaustausch.",
    "do.tls.not_supported.2": "Die saubere Lösung ist ein Umstieg auf eine Systemversion mit OpenSSL 3.5 oder neuer, oder ein vorgeschalteter Dienst, der es kann (zum Beispiel ein CDN oder ein Reverse-Proxy mit einer neueren TLS-Bibliothek).",
    "do.tls.not_supported.3": "Der Webserver selbst muss gegen OpenSSL 3.5 oder neuer gebaut sein.",
    "do.tls.not_supported.4": "nginx: Eine Härtungszeile wie ssl_ecdh_curve X25519:secp384r1:prime256v1; schaltet die hybride Gruppe unbemerkt ab. Starten Sie nginx nach einer Änderung neu, denn ein Reload lädt die TLS-Bibliothek nicht neu.",
    "do.tls.not_supported.5": "Für alle Server gilt: Software aktuell halten, Zwei-Faktor-Anmeldung nutzen und eindeutige Passwörter verwenden.",
    "do.tls.supported_not_preferred.1": "Es ist nichts Dringendes nötig.",
    "do.tls.supported_not_preferred.2": "Wenn Sie den Server verwalten: Suchen Sie in der Dokumentation Ihres Webservers oder Proxys die Einstellung, die die Reihenfolge der Gruppen für den Schlüsselaustausch festlegt. Stellen Sie die hybride Gruppe vor die klassischen.",
    "do.tls.supported_not_preferred.3": "Halten Sie die Software aktuell.",
    "do.tls.no_tls13.1": "Schalten Sie TLS 1.3 in Ihrem Webserver oder Proxy ein. Hybrider Schlüsselaustausch geht nur mit TLS 1.3.",
    "do.tls.no_tls13.2": "Beachten Sie danach die obigen Schritte zu OpenSSL 3.5 oder neuer.",
    "do.unreachable.1": "Prüfen Sie, ob Name und Port stimmen.",
    "do.unreachable.2": "Wenn es Ihr eigener Server ist: Prüfen Sie die Firewall und ob der Dienst läuft.",
    "do.unreachable.3": "Für einen anderen Port nutzen Sie --tls-port oder --ssh-port.",
    "do.error.1": "Versuchen Sie es in ein paar Minuten noch einmal.",
    "do.error.2": "Wenn es wieder passiert, starten Sie das Werkzeug mit --debug und eröffnen Sie ein Issue auf der Projektseite. Geben Sie dabei keine Geheimnisse an.",
    # --- SSH ---
    "found.ssh.pq_hybrid_negotiated": "Dieser Server bietet für SSH hybriden Post-Quanten-Schlüsselaustausch an ({methods}) und nennt ihn zuerst.",
    "found.ssh.pq_hybrid_supported": "Dieser Server bietet für SSH hybriden Post-Quanten-Schlüsselaustausch an ({methods}), aber nicht als erste Wahl.",
    "found.ssh.not_supported": "Dieser Server bietet für SSH (noch) keinen hybriden Post-Quanten-Schlüsselaustausch an.",
    "found.ssh.unreachable": "Wir konnten keine Verbindung zu Port {port} herstellen ({reason}).",
    "found.ssh.error": "Der Server hat geantwortet, aber wir konnten seine Liste der Methoden nicht lesen ({reason}).",
    "means.ssh.hybrid": "Ein Client, der diese Methode kennt, nutzt sie, und neuere OpenSSH-Clients tun das. Bei SSH lesen wir die Liste des Servers. Erst eine echte Verbindung zeigt es eindeutig.",
    "means.ssh.supported_not_preferred": "Der Server kann es, nennt aber zuerst eine klassische Methode. Ein Client wählt meist die erste Methode, die er auch kennt.",
    "means.ssh.not_supported": "Viele Server unterstützen das noch nicht. Das ist üblich und kein Notfall. Fachleute sehen derzeit keine unmittelbare Gefahr, und Ihre Anmeldungen funktionieren wie bisher.",
    "means.ssh.unreachable": "Hier wurde nichts getestet. Viele Server bieten SSH nicht öffentlich an, und manche nutzen einen anderen Port. Das sagt nichts darüber, wie gut der Server eingerichtet ist.",
    "do.ssh.not_supported.1": "Aktualisieren Sie OpenSSH auf Version 9.9 oder neuer. Besser ist Version 10.0 oder neuer, weil dort der hybride Schlüsselaustausch Standard ist.",
    "do.ssh.not_supported.2": "Wenn Sie ein Hosting-Panel oder einen verwalteten Server nutzen, fragen Sie Ihren Anbieter.",
    "do.ssh.not_supported.3": "Für alle Server gilt: Software aktuell halten, Zwei-Faktor-Anmeldung nutzen und eindeutige Passwörter verwenden.",
    "do.ssh.not_supported_other.1": "Dieser Server scheint kein OpenSSH zu nutzen ({software}). Suchen Sie in der Dokumentation dieser Software nach hybridem Schlüsselaustausch (ML-KEM).",
    "do.ssh.not_supported_other.2": "Halten Sie die Software aktuell.",
    "do.ssh.not_supported_configured": "Ihr OpenSSH ist neu genug für hybriden Schlüsselaustausch. Prüfen Sie die Einstellung KexAlgorithms in der Konfiguration Ihres SSH-Servers, denn sie kann die hybriden Methoden entfernen.",
    "do.ssh.supported_not_preferred.1": "Es ist nichts Dringendes nötig.",
    "do.ssh.supported_not_preferred.2": "Wenn Sie den Server verwalten: Suchen Sie in der Dokumentation Ihres SSH-Servers die Einstellung KexAlgorithms. Stellen Sie die hybride Methode an die erste Stelle.",
    "do.ssh.unreachable.1": "Es ist nichts nötig, wenn Sie SSH nicht öffentlich anbieten.",
    "do.ssh.unreachable.2": "Wenn Ihr Server einen anderen SSH-Port nutzt, starten Sie das Werkzeug erneut mit --ssh-port.",
    "detail.ssh.software": "Software: {software}",
    "detail.ssh.methods": "Angebotene Post-Quanten-Methoden: {methods}",
    "detail.ssh.none": "Angebotene Post-Quanten-Methoden: keine",
    # --- Notes ---
    "note.cloudflare.1": "Diese Seite liegt hinter Cloudflare. Das TLS-Ergebnis oben beschreibt die Verbindung von Besuchern zum Cloudflare-Rand, nicht die Verbindung zu Ihrem eigenen Server (Origin).",
    "note.cloudflare.2": "Es gibt zwei Verbindungen: Besucher zu Cloudflare und Cloudflare zu Ihrem Origin. Cloudflare schaltet den Post-Quanten-Schlüsselaustausch für Besucher automatisch ein, wenn TLS 1.3 aktiv ist. Zum Origin nutzt es ihn nur, wenn Ihr Origin ihn unterstützt. Ihr Origin kann also noch klassisch sein.",
    "note.cloudflare.3": "Post-Quanten-Signaturen werden noch nicht verwendet.",
    "note.cloudflare.ssh": "Der Web-Proxy von Cloudflare leitet SSH in der Regel nicht weiter. Um Ihren eigenen Server zu testen, nutzen Sie seine echte IP-Adresse oder einen Namen, der direkt auf ihn zeigt.",
    "detail.tls.info": "Normale Verbindung: {version}, Cipher {cipher} (nur zur Information).",
    "detail.tls.probes": "Prüfergebnisse: nur hybride Gruppe: {hybrid}; X25519-Kontrolle: {control}.",
    "detail.tls.probes_short": "Prüfergebnis: nur hybride Gruppe: {hybrid}.",
    "detail.tls.choice": "Als die hybride Gruppe und X25519 beide angeboten wurden, wählte der Server: {group}.",
    "note.openssl.match": "OpenSSL-{version}-Gegenprobe: ausgehandelte Gruppe {group}. Sie passt zur Prüfung.",
    "note.openssl.mismatch": "OpenSSL-{version}-Gegenprobe: ausgehandelte Gruppe {group}. Das passt NICHT zum Ergebnis der Prüfung. Bitte melden Sie es.",
    "note.openssl.nogroup": "OpenSSL-{version}-Gegenprobe: Es wurde keine Gruppe gemeldet. Das passt NICHT zum Ergebnis der Prüfung. Bitte melden Sie es.",
    "note.openssl.nogroup_ok": "OpenSSL-{version}-Gegenprobe: Es wurde keine hybride Gruppe ausgehandelt. Das passt zur Prüfung.",
    "note.openssl.skipped": "OpenSSL-Gegenprobe übersprungen: {note}.",
    "note.openssl.unusable": "OpenSSL-Gegenprobe übersprungen: Das angegebene OpenSSL-Programm ließ sich nicht nutzen.",
    "note.skipped.tls": "TLS-Prüfung übersprungen (--skip-tls).",
    "note.skipped.ssh": "SSH-Prüfung übersprungen (--skip-ssh).",
    # --- Footer ---
    "summary.line": "Zusammenfassung: {parts}",
    "summary.part": "{name} {badge}",
    "footer.disclaimer": "Dieser Test zeigt, was der Server diesem Client anbietet. Er prüft nicht auf Schwachstellen und prüft keine Signaturen oder Zertifikate.",
    "footer.tls_limit": "Bei TLS prüfen wir, ob der Server die hybride Gruppe annimmt, wenn sie angeboten wird. Was ein bestimmter Browser wählt, kann abweichen.",
    "footer.web_cert": "Webzertifikate sind heute noch klassisch. Hybrider Schlüsselaustausch schützt nicht vor gefälschten Zertifikaten.",
    "footer.why_hybrid": "Warum hybrid? Wird der neue ML-KEM-Teil eines Tages geschwächt, hält der klassische X25519-Teil gegen klassische Angreifer weiter. Bricht ein Quantencomputer X25519, schützt der ML-KEM-Teil weiter.",
    "footer.explain_hint": "Neu in dem Thema? Starten Sie mit --explain für ein kurzes Glossar.",
    # --- Glossary ---
    "explain.title": "Kurzes Glossar",
    "explain.hybrid": "Hybrid: Zwei Methoden laufen gemeinsam, zum Beispiel X25519 und ML-KEM. Ein Angreifer müsste beide brechen.",
    "explain.key_exchange": "Schlüsselaustausch: Wenn zwei Computer sich verbinden, einigen sie sich zuerst auf einen geheimen Schlüssel. Alles danach wird mit diesem Schlüssel verschlüsselt.",
    "explain.x25519": "X25519: der klassische Schlüsselaustausch, den die meisten Server heute nutzen. Er ist schnell und gut erprobt, aber ein großer Quantencomputer könnte ihn in Zukunft brechen.",
    "explain.mlkem": "ML-KEM: eine neuere Methode für den Schlüsselaustausch, die Quantencomputern standhalten soll. Das NIST hat sie 2024 als Standard veröffentlicht (FIPS 203).",
    "explain.hndl": "\"Harvest now, decrypt later\" (jetzt sammeln, später entschlüsseln): Jemand zeichnet heute verschlüsselten Datenverkehr auf und hofft, ihn in Zukunft mit einem Quantencomputer zu öffnen. Hybrider Schlüsselaustausch soll dagegen helfen.",
    "explain.signatures": "Signaturen und Zertifikate: Sie beweisen, wer ein Server ist. Sie sind ein eigenes Thema neben dem Schlüsselaustausch, die meisten sind heute noch klassisch, und dieses Werkzeug prüft sie nicht.",
    # --- Errors ---
    "err.prefix": "Problem:",
    "err.empty": "Es wurde kein Ziel angegeben. Beispiel: quantum-ready-check example.org",
    "err.has_scheme": "Bitte geben Sie nur den Host-Namen an, ohne Vorsatz wie https://. Beispiel: example.org",
    "err.has_credentials": "Das Ziel darf keinen Benutzernamen und kein Passwort enthalten. Beispiel: example.org",
    "err.has_path": "Bitte geben Sie nur den Host-Namen an, ohne Pfad und ohne Abfrage. Beispiel: example.org",
    "err.has_port": "Bitte geben Sie den Host-Namen ohne Port an. Für andere Ports nutzen Sie --tls-port oder --ssh-port.",
    "err.has_brackets": "Bitte schreiben Sie IPv6-Adressen ohne eckige Klammern. Beispiel: 2001:db8::1",
    "err.bad_chars": "Das Ziel enthält nicht erlaubte Zeichen (Leerzeichen oder Steuerzeichen).",
    "err.bad_name": "Das ist kein gültiger Host-Name. Prüfen Sie die Schreibweise.",
    "err.bad_ip": "Das sieht nach einer falschen IPv4-Adresse aus. Prüfen Sie die Zahlen.",
    "err.too_long": "Das Ziel ist zu lang. Ein Host-Name darf höchstens 253 Zeichen haben.",
    "err.bad_port": "Ein Port muss eine ganze Zahl von 1 bis 65535 sein.",
    "err.bad_family": "Nutzen Sie entweder --ipv4 oder --ipv6, nicht beides.",
    "err.nothing_to_do": "Nichts zu prüfen: --skip-tls und --skip-ssh wurden beide angegeben.",
    "err.not_found": "Der Name {host} wurde nicht gefunden. Prüfen Sie die Schreibweise und Ihre Internetverbindung.",
    "err.no_address": "Der Name {host} hat keine Adresse, die wir nutzen können.",
    "err.family_mismatch": "Die Adresse von {host} passt nicht zu --ipv4 oder --ipv6.",
    "err.time_limit": "Das Zeitlimit von {seconds} Sekunden war erreicht, bevor alle Prüfungen fertig waren. Die Ergebnisse oben sind unvollständig.",
    "err.unexpected": "Es ist etwas Unerwartetes schiefgegangen. Starten Sie mit --debug, um Details zu sehen.",
    "err.interrupted": "Abgebrochen.",
    "err.explain_only": "Geben Sie ein Ziel an, um einen Server zu testen, zum Beispiel: quantum-ready-check example.org",
    # --- Help ---
    "help.usage_hint": "Mit --help sehen Sie die Hilfe.",
    "help.description": "Prüft in einfachen Worten, ob ein Server heute hybriden Post-Quanten-Schlüsselaustausch nutzt, für TLS (Port 443) und für SSH (Port 22).",
    "help.safety": "quantum-ready-check startet nur einen Verbindungsaufbau und liest das Angebot des Servers. Es meldet sich nicht an, sendet keine Passwörter, ändert nichts und scannt keine Ports.",
    "help.permission": "Testen Sie nur Server, die Ihnen gehören oder die Sie testen dürfen.",
    "help.exit_codes": "Exit-Codes:\n  0   jede getestete Prüfung nutzt eine hybride Methode\n  1   mindestens eine Prüfung nutzt sie (noch) nicht\n  2   Test nicht möglich (Name nicht gefunden, Netzwerkproblem, keine Antwort)\n  64  falsche Bedienung (zum Beispiel ein ungültiges Ziel)",
    "help.target": "Host-Name oder IP-Adresse zum Testen (ohne https://, ohne Pfad, ohne Port)",
    "help.tls_port": "TLS-Port (Standard: 443)",
    "help.ssh_port": "SSH-Port (Standard: 22)",
    "help.ipv4": "nur die IPv4-Adresse nutzen",
    "help.ipv6": "nur die IPv6-Adresse nutzen",
    "help.json": "Ergebnis als JSON ausgeben",
    "help.lang": "Sprache der Ausgabe: en oder de (Standard: aus LANG, sonst en)",
    "help.explain": "zusätzlich ein kurzes Glossar in einfachen Worten ausgeben",
    "help.openssl": "Pfad zu OpenSSL 3.5 oder neuer für eine optionale Gegenprobe (oder PQ_CHECK_OPENSSL setzen)",
    "help.skip_tls": "TLS nicht prüfen",
    "help.skip_ssh": "SSH nicht prüfen",
    "help.debug": "technische Details und Tracebacks anzeigen",
    "help.version": "Version anzeigen und beenden",
    "help.positional": "Argumente",
    "help.options": "Optionen",
    "help.usage": "Aufruf:",
}

MESSAGES: Mapping[str, Mapping[str, str]] = {"en": EN, "de": DE}

_PLACEHOLDER = re.compile(r"\{(\w+)\}")


def placeholders(text: str) -> set:
    return set(_PLACEHOLDER.findall(text))


def detect_lang(environ: Optional[Mapping[str, str]] = None) -> str:
    """German when LANG starts with "de", else English."""
    env = os.environ if environ is None else environ
    if (env.get("LANG") or "").lower().startswith("de"):
        return "de"
    return "en"


def t(lang: str, key: str, **kw) -> str:
    table = MESSAGES.get(lang, EN)
    text = table.get(key)
    if text is None:
        text = EN.get(key, key)
    if kw:
        try:
            return text.format(**kw)
        except (KeyError, IndexError, ValueError):
            return text
    return text


def has(lang: str, key: str) -> bool:
    return key in MESSAGES.get(lang, EN)


def t_list(lang: str, prefix: str, **kw) -> List[str]:
    """Numbered texts ``prefix.1``, ``prefix.2`` ... in order."""
    out = []
    i = 1
    while has(lang, "%s.%d" % (prefix, i)):
        out.append(t(lang, "%s.%d" % (prefix, i), **kw))
        i += 1
    return out


def reason_text(lang: str, code: Optional[str]) -> str:
    key = "reason.%s" % (code or "unknown")
    return t(lang, key) if has("en", key) else t(lang, "reason.unknown")
