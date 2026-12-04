# How it works

This page is for people who want to know exactly what `quantum-ready-check` sends and how it decides. The code is short, and every step below points to it.

## TLS key exchange ([`tls.py`](../src/quantum_ready_check/tls.py))

**Idea.** In TLS 1.3 the client offers key exchange groups. If the client names a group in `supported_groups` but sends no key for it (an empty `key_share` list), a server that supports the group must answer with a *HelloRetryRequest* that names the group it wants. A server that does not support it sends an alert. No key is created and no handshake is finished.

1. Open a TCP connection to the resolved IP on port 443 (5 second timeout).
2. Send a hand-built TLS 1.3 ClientHello that offers **exactly one** group, `X25519MLKEM768` (0x11EC), has `supported_versions` = TLS 1.3, the server name (SNI, only for host names, never for IP addresses), and an **empty** `key_share` extension.
   The empty `key_share` is required. RFC 8446 section 9.2 says a ClientHello with `supported_groups` must also contain `key_share`, and an empty list is allowed. Without it, servers answer alert 109 (`missing_extension`). The tool treats alert 109 as **a bug in the probe, never as a result about the server**, and reports `error`.
3. Read the first TLS record (at most 16640 bytes):
   - HelloRetryRequest (a ServerHello whose random is the fixed HRR value) with selected group 0x11EC: **supported**.
   - Alert 40 (`handshake_failure`), 47 (`illegal_parameter`) or 71 (`insufficient_security`): the server does not support the group, **but only if the control probe works**.
4. **Control probe:** the same probe with group X25519 (0x001D).
   - Control works, hybrid probe refused: `not_supported`.
   - Control is refused with alert 40, 47, 70 or 71: the server most likely has no TLS 1.3. `not_supported` (reason `no_tls13`).
   - Control fails in another way (timeout, reset, other alert): `unreachable`. We never say "not supported" when we could not be sure.
   - Hybrid probe got no clear answer but the control works: `error` (reason `hybrid_unclear`). We do not guess.
5. **Preference probe** (only if the hybrid group is supported): offer `X25519MLKEM768` first and `X25519` second, again with an empty `key_share`. The group in the HelloRetryRequest shows the server's preference. If it picks the hybrid group the status is `pq_hybrid_negotiated`. If it picks X25519 the status is `pq_hybrid_supported` and `preferred` is `false`.
6. Information only: one normal handshake with Python's `ssl` module to read the TLS version and cipher. Certificates are **not** checked or parsed.

Limit: this shows that the server accepts the group when it is offered. It does not show what a given browser negotiates, and it does not test certificates or weaknesses.

## SSH key exchange ([`ssh.py`](../src/quantum_ready_check/ssh.py))

We do not use the local `ssh` program. We read the server's `SSH_MSG_KEXINIT` ourselves (RFC 4253):

1. Connect, read the server banner (other text lines before it are allowed, up to a limit).
2. Send our banner `SSH-2.0-quantum-ready-check_<version>`.
3. Read the first binary packet. At this point it is not encrypted. Parse: packet length, padding length, message type 20, a 16 byte cookie, then name-lists. The first name-list is `kex_algorithms`. Every length is checked against the packet and a hard maximum of 64 KiB.
4. Close. No login is attempted.

Post-quantum methods that count: `mlkem768x25519-sha256`, `sntrup761x25519-sha512` and `sntrup761x25519-sha512@openssh.com`. If one is listed **first**, the status is `pq_hybrid_negotiated`. If one is listed but not first, the status is `pq_hybrid_supported` (reason `pq_supported_not_preferred`). If there is none, `not_supported`. A closed or filtered port is `unreachable`, never "insecure".

Limit: this reads the server's list. A server can offer a method that a client never picks.

## Proxy detection ([`cdn.py`](../src/quantum_ready_check/cdn.py))

One `HEAD /` request over HTTPS to the same IP, with the name in `Host` and in SNI. Redirects are not followed. Cloudflare is recognized by the `cf-ray` header or `server: cloudflare`.

## Safety limits ([`net.py`](../src/quantum_ready_check/net.py))

- One target per run. Strict check: no scheme, path, port or credentials; at most 253 characters; IDN names are converted with the `idna` codec; IPv6 is allowed.
- The name is resolved once. All steps use that IP.
- 5 seconds per network step and 20 seconds in total.
- Everything read from the network has a hard size limit. Text from the network is cleaned before it is printed.
- No shell, no `eval`, no unsafe deserialization. The optional OpenSSL cross-check starts a program only when you give `--openssl` or `PQ_CHECK_OPENSSL`, with an argument list, closed stdin and a timeout.
