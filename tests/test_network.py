"""Optional tests that connect to real hosts. Run on purpose with:  python -m pytest -m network

They are not part of the normal test run. Nothing here is a promise about a
third-party host: servers change. To test a host that you know does NOT support
the hybrid group, set QRC_EXPECT_NOT_SUPPORTED=your.host.example
"""
import os

import pytest

from quantum_ready_check import tls
from quantum_ready_check.net import Deadline, resolve, validate_target

pytestmark = pytest.mark.network


def check(host):
    return tls.run_tls_check(resolve(validate_target(host)), 443, Deadline())


@pytest.mark.parametrize("host", ["cloudflare.com", "www.google.com"])
def test_known_hybrid_hosts(host):
    assert check(host).status in (tls.PQ_NEGOTIATED, tls.PQ_SUPPORTED)


@pytest.mark.skipif(not os.environ.get("QRC_EXPECT_NOT_SUPPORTED"), reason="set QRC_EXPECT_NOT_SUPPORTED=host")
def test_host_without_hybrid_support():
    assert check(os.environ["QRC_EXPECT_NOT_SUPPORTED"]).status == tls.NOT_SUPPORTED
