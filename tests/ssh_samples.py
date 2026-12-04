"""Built SSH KEXINIT packets. The algorithm lists follow the OpenSSH defaults of each release."""
import struct

OPENSSH_96_KEX = [
    "sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
    "diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256",
    "ext-info-s", "kex-strict-s-v00@openssh.com",
]
OPENSSH_10_KEX = [
    "mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
    "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
    "diffie-hellman-group14-sha256", "ext-info-s", "kex-strict-s-v00@openssh.com",
]
OPENSSH_88_KEX = [  # no post-quantum method (before OpenSSH 9.0)
    "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
    "diffie-hellman-group14-sha256", "ext-info-s",
]
# PQ method offered, but not first
PQ_NOT_FIRST_KEX = ["curve25519-sha256", "sntrup761x25519-sha512", "ecdh-sha2-nistp256"]

BANNER_96 = b"SSH-2.0-OpenSSH_9.6p1\r\n"
BANNER_10 = b"SSH-2.0-OpenSSH_10.0\r\n"
BANNER_88 = b"SSH-2.0-OpenSSH_8.8\r\n"


def name_list(names):
    raw = ",".join(names).encode("ascii")
    return struct.pack(">I", len(raw)) + raw


def kexinit_payload(kex, extra_lists=9):
    other = [["ssh-ed25519"], ["chacha20-poly1305@openssh.com"], ["chacha20-poly1305@openssh.com"],
             ["hmac-sha2-256"], ["hmac-sha2-256"], ["none"], ["none"], [], []]
    body = b"\x14" + bytes(range(16)) + name_list(kex)
    for names in other[:extra_lists]:
        body += name_list(names)
    return body + b"\x00" + b"\x00\x00\x00\x00"  # first_kex_packet_follows + reserved


def packet(payload, padding=None):
    if padding is None:
        padding = 4
        while (len(payload) + 1 + padding + 4) % 8:
            padding += 1
    body = bytes([padding]) + payload + b"\x00" * padding
    return struct.pack(">I", len(body)) + body


def server_bytes(banner, kex):
    return banner + packet(kexinit_payload(kex))
