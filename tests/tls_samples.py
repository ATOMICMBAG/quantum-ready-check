"""Recorded and built TLS replies for the tests.

The REAL_* values are the first TLS record that real servers sent in December 2026
in answer to the probe (recorded with the probe itself; they contain no secrets,
only a random session id that the server echoes).
"""
import struct
from quantum_ready_check.tls import HRR_RANDOM

# real record, cloudflare.com, hybrid probe
REAL_CLOUDFLARE_HYBRID = bytes.fromhex(
    "1603030058020000540303cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c203877228f5c35388230bf75b1637800f274a12c3f442eefad26170e1075417082130100000c002b000203040033000211ec"
)

# real record, cloudflare.com, x25519 probe
REAL_CLOUDFLARE_X25519 = bytes.fromhex(
    "1603030058020000540303cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c20795a57849e8ce379f315fedf0f1589fd9ef8bc1484d6aa02310d45ebefb1d1ed130100000c002b0002030400330002001d"
)

# real record, cloudflare.com, both probe
REAL_CLOUDFLARE_BOTH = bytes.fromhex(
    "1603030058020000540303cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c20cc878e2b3ccd3d61153e4f1c89de13625b811cab94b6c13892973e4232a48d0f130100000c002b000203040033000211ec"
)

# real record, www.google.com, hybrid probe
REAL_GOOGLE_HYBRID = bytes.fromhex(
    "1603030058020000540303cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c2009a6949afc97f4105448491970057954f10433e3bd6259fe575b7c42ce254ad1130100000c002b000203040033000211ec"
)

# real server with OpenSSL 3.0 (no hybrid group): alert 40 (handshake_failure)
REAL_OPENSSL30_HYBRID = bytes.fromhex(
    "15030300020228"
)

# real server with OpenSSL 3.0: answer to the x25519 probe
REAL_OPENSSL30_X25519 = bytes.fromhex(
    "1603030058020000540303cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c202538ec21930606750a306e65fbdeebf21f3f272af685d81ee217ae5d67fb815e130100000c002b0002030400330002001d"
)

# real server with OpenSSL 3.0: answer to the both probe
REAL_OPENSSL30_BOTH = bytes.fromhex(
    "1603030058020000540303cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c207e211b9b99b647e055bedb8dc2c6ea737593c6847e2c1b8e582fc5cb3c336f10130100000c002b0002030400330002001d"
)



# --- Built samples (the same layout as real servers use) ------------------------


def record(rec_type, payload, version=0x0303):
    return struct.pack(">BHH", rec_type, version, len(payload)) + payload


def alert(code, level=2):
    return record(21, bytes([level, code]))


def server_hello(random_value=b"\x11" * 32, group=0x001D, key_exchange=None, tls13=True, session_id=b"\x22" * 32):
    """A ServerHello (or a HelloRetryRequest if random_value is HRR_RANDOM)."""
    exts = b""
    if tls13:
        exts += struct.pack(">HH", 0x002B, 2) + b"\x03\x04"
    if group is not None:
        body = struct.pack(">H", group)
        if key_exchange is not None:
            body += struct.pack(">H", len(key_exchange)) + key_exchange
        exts += struct.pack(">HH", 0x0033, len(body)) + body
    body = (
        b"\x03\x03" + random_value + bytes([len(session_id)]) + session_id
        + b"\x13\x01" + b"\x00" + struct.pack(">H", len(exts)) + exts
    )
    hs = b"\x02" + struct.pack(">I", len(body))[1:] + body
    return record(22, hs)


def hrr(group):
    return server_hello(HRR_RANDOM, group)


HRR_HYBRID = hrr(0x11EC)
HRR_X25519 = hrr(0x001D)
SERVER_HELLO_X25519 = server_hello(group=0x001D, key_exchange=b"\x33" * 32)
ALERT_40 = alert(40)
ALERT_47 = alert(47)
ALERT_70 = alert(70)
ALERT_71 = alert(71)
ALERT_109 = alert(109)
ALERT_80 = alert(80)
HTTP_GARBAGE = b"HTTP/1.1 400 Bad Request\r\n\r\n"
