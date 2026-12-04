# quantum-ready-check

**Is your server ready for the quantum future? Find out in 60 seconds, in plain words, without fear.**

`quantum-ready-check` (short command: `pq-check`) tests one server and tells you whether it already uses **hybrid post-quantum key exchange** for the web (TLS, port 443) and for remote login (SSH, port 22). Then it tells you what you can do next.

Python standard library only. No dependencies. No web version. No telemetry.

[Deutsche Version: README.de.md](README.de.md)

```text
$ quantum-ready-check cloudflare.com

quantum-ready-check 0.1.0
Only test servers you own or have permission to test.

Target: cloudflare.com (104.16.133.229, IPv4)

== TLS key exchange (web, port 443) ==  [OK]

What we found
  This server uses hybrid post-quantum key exchange (X25519MLKEM768) and prefers it.

What it means
  Two key exchange methods run together here. If one of them is broken one day, the
  other one still protects the connection.

What you can do
  Nothing is needed right now. Keep your software updated.

  - Normal connection: TLSv1.3, cipher TLS_AES_256_GCM_SHA384 (information only).
  - Probe result: hybrid group only: HelloRetryRequest, group X25519MLKEM768.
  ...

== SSH key exchange (port 22) ==  [UNREACHABLE]
  ...

Summary: TLS: OK, SSH: UNREACHABLE

This test shows what the server offers to this client. It does not test for weaknesses,
and it does not check signatures or certificates.
```

*(Real output, shortened. SSH is "UNREACHABLE" here because this site does not offer SSH to the public. That is normal.)*

## Should I worry?

**No.** There is no practical attack on today's web encryption, and experts see no immediate threat. This tool does not try to scare you. It only shows where you stand.

Why is there news about it? A future quantum computer could break some of today's key exchange methods. Someone could record encrypted traffic today and try to open it years later ("harvest now, decrypt later"). To prepare, servers add a second, quantum-resistant method next to the classical one. This is called **hybrid** key exchange. On 2 December 2026 the NSA asked operators of national security systems to speed up this move.

The calm advice for ordinary server owners: **turn on hybrid key exchange when your software supports it, and keep your software updated.**

Read more in plain words: [What the NSA post-quantum warning says, and what it does not say](https://mbclaude.maazi.de/post/nsa-post-quantum-warning-what-it-says-and-what-it-does-not).

## Try it in 60 seconds

You need **Python 3.9 or newer**. Check if you have it:

| System | Command |
|---|---|
| Windows (PowerShell) | `py --version` |
| macOS / Linux | `python3 --version` |

If you see `Python 3.9` or higher, you are ready. If not, install Python from [python.org](https://www.python.org/downloads/).

Pick **one** of these ways. The safe first test is always `cloudflare.com`.

### a) Install with pipx (recommended)

`pipx` installs command line tools in their own space.

```text
pipx install git+https://github.com/ATOMICMBAG/quantum-ready-check
quantum-ready-check cloudflare.com
```

*(A package on PyPI is planned but not published yet. Until then, install from GitHub as shown.)*

### b) Download one file and run it

No installation. Download [`quantum_ready_check.py`](quantum_ready_check.py) and run it:

```text
# Windows
py quantum_ready_check.py cloudflare.com

# macOS / Linux
python3 quantum_ready_check.py cloudflare.com
```

### c) Run from the cloned repository

```text
git clone https://github.com/ATOMICMBAG/quantum-ready-check
cd quantum-ready-check
python3 -m pip install .
quantum-ready-check cloudflare.com
```

Then test your own server:

```text
quantum-ready-check example.org
quantum-ready-check example.org --lang de       # German output
quantum-ready-check example.org --ssh-port 2022  # SSH on another port
quantum-ready-check example.org --explain        # add a short glossary
quantum-ready-check example.org --json           # machine-readable result
```

`pq-check` works as a short name for the same command.

## How to read the result

Every check ends with one of these words. The words matter more than the colors.

| Word | Status in JSON | What it means |
|---|---|---|
| **OK** | `pq_hybrid_negotiated` | The server uses (TLS) or lists first (SSH) a hybrid post-quantum method. |
| **OK** | `pq_hybrid_supported` | The server can do it, but it is not its first choice in our test. Nothing urgent. |
| **NOT YET** | `not_supported` | The server does not use hybrid key exchange (yet). This is common today and not an emergency. |
| **UNREACHABLE** | `unreachable` | We could not connect, so nothing was tested. This says nothing about security. |
| **ERROR** | `error` | The tool could not read a clear answer. The reason is shown. This says nothing about the server. |

Each result has three parts: **What we found**, **What it means**, **What you can do**.

Exit codes (useful in scripts):

| Code | Meaning |
|---|---|
| 0 | Every tested check uses a hybrid method. (An unreachable port is not counted as a failure.) |
| 1 | At least one check does not (yet). |
| 2 | Could not test: name not found, network problem, or no clear answer. |
| 64 | Wrong command line usage, for example an invalid target. |

## What can I do?

Pick your situation. For all of them: **keep software updated, use two-factor login, use unique passwords.**

**Web (TLS) says NOT YET.**
The operating system and its OpenSSL version decide this. OpenSSL older than 3.5 cannot do hybrid key exchange. The clean fix is one of these:
- Move to a system release that ships OpenSSL 3.5 or newer (see the table below).
- Put a front end in front that supports it, for example a CDN, or a reverse proxy built with a newer TLS library.
- Your web server must be built against OpenSSL 3.5 or newer.

**nginx warning.** A hardening line like `ssl_ecdh_curve X25519:secp384r1:prime256v1;` silently turns the hybrid group off. After a change, **restart** nginx. A reload does not reload the TLS library.

**SSH says NOT YET.**
Update OpenSSH to **9.9 or newer**, better **10.0 or newer** (hybrid is the default there). If you use a managed server or hosting panel, ask your provider. If OpenSSH is already new and the result is still NOT YET, check `KexAlgorithms` in your SSH server configuration.

**My site is behind Cloudflare.**
There are two connections: visitor to Cloudflare, and Cloudflare to your server (the "origin"). Our TLS result describes the first one. Cloudflare turns on post-quantum key agreement for visitors automatically when TLS 1.3 is on. It uses it to your origin only if your origin supports it. So your origin may still be classical. Cloudflare Tunnel uses it between `cloudflared` and Cloudflare. Post-quantum signatures are not used yet. See the Cloudflare pages in [Facts and sources](#facts-and-sources).

**UNREACHABLE.**
Check the name, the port, and the firewall. Use `--tls-port` or `--ssh-port` for other ports.

### Which systems can do it?

Background only, not a requirement. Distribution details change, so check your own release.

| System | OpenSSL | Hybrid TLS group |
|---|---|---|
| Ubuntu 24.04 LTS | 3.0.13 | No. OpenSSL 3.0 cannot do it. |
| Debian 12 "bookworm" | 3.0.x | No. OpenSSL 3.0 cannot do it. |
| Ubuntu 26.04 LTS | 3.5.x | Yes, in the default group list of OpenSSL 3.5. |
| Debian 13 "trixie" | 3.5.x | Yes, in the default group list of OpenSSL 3.5. |
| RHEL 10 | 3.5.x | Yes. Details depend on the minor release and on FIPS mode. |

Notes: OpenSSL 3.5 changed its default group list to include and prefer hybrid groups. A web server can still override that list in its own settings (see the nginx warning). Applications that bring their own TLS library do not follow the system OpenSSL.
OpenSSH: `sntrup761x25519-sha512` since 9.0, `mlkem768x25519-sha256` since 9.9, default since 10.0.
Verified on 2026-12-04 against the sources below.

## Is it safe to run this?

`quantum-ready-check` **only starts a connection handshake and reads the server's offer. It does not log in, does not send passwords, does not change anything, and does not scan ports.**

What it sends to the one server you name:
- **TLS:** a few small TLS "hello" messages that offer one or two key exchange groups. No key is created and no handshake is finished. Then one normal TLS handshake (to read the TLS version and cipher; the certificate is **not** checked), and one `HEAD /` request over HTTPS (to see if Cloudflare is in front).
- **SSH:** it reads the server's banner and its list of methods, which every SSH server sends before any login. It sends its own banner `SSH-2.0-quantum-ready-check_<version>`, then closes. Your server log may show a closed connection before login. That is expected.

What it does **not** do: no passwords, no keys, no files written, no telemetry, no connection to any other host. The name is resolved once, and all steps use that one IP address. There is a time limit of 5 seconds per step and 20 seconds in total.

Only test servers you own or have permission to test.

You can read the code. It is short:
[`net.py`](src/quantum_ready_check/net.py) (input checks, limits),
[`tls.py`](src/quantum_ready_check/tls.py),
[`ssh.py`](src/quantum_ready_check/ssh.py),
[`cdn.py`](src/quantum_ready_check/cdn.py),
[`report.py`](src/quantum_ready_check/report.py).
How the probe works is explained in [docs/how-it-works.md](docs/how-it-works.md).

## What it does not do

- It is **not a vulnerability scanner**. It does not look for weaknesses.
- It does **not check certificates** or **signatures**. Web certificates are still classical today, and hybrid key exchange does not protect against forged certificates.
- It checks **only** TLS and SSH, on the ports you give. No other ports, no mail servers, no VPNs.
- It shows what a server **offers to this client**. For TLS this does not show what a given browser picks. For SSH it reads the server's list, not a finished key exchange.
- It does not test lists of hosts or ranges.
- There is **no web version**. If you want a web page, you can build one on your own.

## JSON output

`--json` prints one JSON document and nothing else. A formal schema is in [docs/json-schema.json](docs/json-schema.json).

```json
{
  "schema_version": 1,
  "tool": {"name": "quantum-ready-check", "version": "0.1.0"},
  "target": {"input": "example.org", "host": "example.org", "ip": "93.184.216.34", "ip_version": 4, "private_address": false},
  "checks": {
    "tls": {
      "status": "not_supported",
      "reason": "alert_40",
      "port": 443,
      "preferred": null,
      "selected_group": null,
      "probes": {"hybrid_only": "alert 40", "control_x25519": "HelloRetryRequest, group X25519"},
      "tls_version": "TLSv1.3",
      "cipher": "TLS_AES_256_GCM_SHA384",
      "openssl_cross_check": null
    },
    "ssh": {
      "status": "pq_hybrid_negotiated",
      "reason": "pq_listed_first",
      "port": 22,
      "banner": "SSH-2.0-OpenSSH_9.6p1",
      "software": "OpenSSH_9.6p1",
      "openssh_version": "9.6",
      "pq_methods_offered": ["sntrup761x25519-sha512@openssh.com"],
      "pq_method_listed_first": true,
      "kex_algorithms": ["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"],
      "note": "This reads the server's list of methods. It is not a finished key exchange."
    }
  },
  "proxy": {"checked": true, "provider": null, "evidence": [], "http_status": 200, "server_header": "Apache", "error": null},
  "summary": {"exit_code": 1, "time_limit_reached": false},
  "disclaimer": "This test shows what the server offers to this client. ..."
}
```

(The example is shortened and the values are made up for illustration.) A check that was skipped with `--skip-tls` or `--skip-ssh` is `null`. Status values are stable. Texts are English in JSON.

## FAQ

**1. Should I be afraid?**
No. See [Should I worry?](#should-i-worry). There is no immediate threat. This tool helps you plan.

**2. My result says NOT YET. Is my site unsafe?**
No. It means your server does not use the new hybrid method yet. Most servers do not. It is common and not an emergency. Your site works as before, and the classical methods are still in use everywhere. The steps in [What can I do?](#what-can-i-do) show the way when you want to change it.

**3. My site is behind Cloudflare. What does the result mean?**
The TLS result describes the connection from visitors to Cloudflare. Your own server may still be classical. See the Cloudflare paragraph above.

**4. Why does my server say UNREACHABLE?**
We could not connect. The port may be closed, blocked by a firewall, or the service uses another port. Many web hosts do not offer SSH to the public, so SSH is often UNREACHABLE. That is normal. Use `--ssh-port` if you use another port.

**5. Can I test my router or my home server?**
Yes. Private addresses such as `192.168.1.1` are allowed. The tool prints a short note that the address is private. Run it from inside the same network. Do not open your router to the internet just to test it.

**6. Does OK mean my server is "quantum-safe"?**
No. We never use that word. OK means the server uses hybrid post-quantum **key exchange** today. Signatures and certificates are a separate topic and are still classical. This tool does not check them.

**7. Why does my browser show something different?**
For TLS we check that the server accepts the hybrid group when it is offered. A browser may offer other groups in another order. The result of this tool is a good hint, not a promise about every client.

**8. SSH shows `sntrup761x25519-sha512`, not ML-KEM. Is that bad?**
No. Both are hybrid methods. `sntrup761x25519-sha512` has been in OpenSSH since 9.0. `mlkem768x25519-sha256` was added in 9.9 and is the default since 10.0. Both names of the sntrup method are accepted (with and without `@openssh.com`).

**9. What does ERROR mean?**
The tool could not read a clear answer, for example because the server sent something unexpected. The reason is shown. Try again. If it happens again, open an issue with `--debug` output (no secrets).

**10. Is it allowed to test any server?**
Only test servers you own or have permission to test. The tool is light and does not attack anything, but other people's servers are not yours to probe.

**11. Does this work for email, VPN or databases?**
No. Only TLS on web ports and SSH. Other services may also use TLS, and you can try `--tls-port` for a port that speaks TLS right from the start. STARTTLS ports (for example mail submission) are not supported.

**12. I run an OpenSSL 3.5 cross-check and it says something different. What now?**
The tool shows the difference, it does not hide it. Please open an issue with both outputs.

### Optional cross-check with OpenSSL

If you have OpenSSL 3.5 or newer, you can add a second opinion: `quantum-ready-check example.org --openssl /path/to/openssl` (or set `PQ_CHECK_OPENSSL`). It is never required and never runs unless you ask.

## Facts and sources

Checked on 2026-12-04. Distribution and vendor details change, so please check the current pages.

- OpenSSH: [openssh.com/pq.html](https://www.openssh.com/pq.html). Post-quantum key agreement by default since 9.0 (`sntrup761x25519-sha512`), `mlkem768x25519-sha256` added in 9.9 and default in 10.0. OpenSSH 10.1 warns when a connection does not use a post-quantum method.
- OpenSSL 3.5: [NEWS](https://github.com/openssl/openssl/blob/openssl-3.5/NEWS.md). The default TLS group list changed to include and prefer hybrid groups, and the default key shares offer X25519MLKEM768 and X25519.
- Cloudflare: [post-quantum to origin](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-to-origin/) and [post-quantum in Cloudflare products](https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-cloudflare-products/).
- Ubuntu: [24.04 "noble"](https://packages.ubuntu.com/noble/openssl), [26.04 "resolute"](https://packages.ubuntu.com/resolute/openssl). Debian: [security tracker for openssl](https://security-tracker.debian.org/tracker/source-package/openssl). Red Hat: [RHEL post-quantum page](https://access.redhat.com/security/pqc/rhel) and [RHEL 10.1 release notes](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/10.1_release_notes/new-features-and-enhancements).
- Standards: [RFC 8446 section 9.2](https://www.rfc-editor.org/rfc/rfc8446#section-9.2) (TLS 1.3: an empty `key_share` is allowed and triggers a HelloRetryRequest), [RFC 4253](https://www.rfc-editor.org/rfc/rfc4253) (SSH transport), [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) (ML-KEM).
- Background article: [MBclaude: what the NSA post-quantum warning says, and what it does not say](https://mbclaude.maazi.de/post/nsa-post-quantum-warning-what-it-says-and-what-it-does-not).

## Contributing, security reports, license

- Ideas and bug reports are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). The project stays small: standard library only, no scanning.
- Security problems: please report in private, see [SECURITY.md](SECURITY.md).
- Changes: [CHANGELOG.md](CHANGELOG.md).
- License: [MIT](LICENSE).
