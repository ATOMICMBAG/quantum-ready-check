# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.1.0] - not released yet

First version.

### Added
- TLS check (port 443): standard-library probe for `X25519MLKEM768` with an empty `key_share`, a control probe with X25519, and a preference probe.
- SSH check (port 22 or `--ssh-port`): reads the server's `SSH_MSG_KEXINIT` and lists post-quantum methods (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`, `sntrup761x25519-sha512@openssh.com`).
- Cloudflare detection (`cf-ray`, `server: cloudflare`) with an explanation of the two connections.
- Reports in English and German with three parts: what we found, what it means, what you can do. Glossary with `--explain`.
- `--json` output, exit codes 0/1/2/64, `NO_COLOR` support.
- Optional OpenSSL 3.5+ cross-check with `--openssl` or `PQ_CHECK_OPENSSL`.
- Single-file build `quantum_ready_check.py`.
