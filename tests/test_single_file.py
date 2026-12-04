import ast
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SINGLE = ROOT / "quantum_ready_check.py"


def run(args, **kw):
    env = dict(os.environ)
    env.pop("PYTHONPATH", None)
    env.pop("NO_COLOR", None)
    env["LANG"] = "C"
    return subprocess.run([sys.executable, "-I"] + args, capture_output=True, timeout=60, env=env, **kw)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_single_file_is_up_to_date():
    proc = run([str(ROOT / "tools" / "build_single_file.py"), "--check"])
    assert proc.returncode == 0, proc.stdout.decode() + proc.stderr.decode()


def test_single_file_has_only_standard_library_imports():
    tree = ast.parse(SINGLE.read_text(encoding="utf-8"))
    stdlib = set(sys.stdlib_module_names) if hasattr(sys, "stdlib_module_names") else None
    for node in ast.walk(tree):
        names = []
        if isinstance(node, ast.Import):
            names = [a.name.split(".")[0] for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "relative import left in the single file"
            names = [(node.module or "").split(".")[0]]
        if stdlib is not None:
            for name in names:
                assert name in stdlib, name


def test_single_file_syntax_is_valid_for_python_39():
    ast.parse(SINGLE.read_text(encoding="utf-8"), feature_version=(3, 9))


def test_single_file_runs():
    proc = run([str(SINGLE), "--version"])
    assert proc.returncode == 0 and b"quantum-ready-check" in proc.stdout
    proc = run([str(SINGLE), "--help"])
    assert proc.returncode == 0 and b"Exit codes:" in proc.stdout
    proc = run([str(SINGLE), "https://example.org"])
    assert proc.returncode == 64 and b"Traceback" not in proc.stderr


def test_single_file_checks_a_closed_port():
    proc = run([str(SINGLE), "127.0.0.1", "--tls-port", str(free_port()), "--ssh-port", str(free_port()), "--json"])
    assert proc.returncode == 2, proc.stderr.decode()
    d = json.loads(proc.stdout)
    assert d["checks"]["tls"]["status"] == "unreachable"
    assert d["checks"]["ssh"]["status"] == "unreachable"


def test_package_can_be_run_as_a_module():
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    proc = subprocess.run([sys.executable, "-m", "quantum_ready_check", "--version"], capture_output=True, timeout=60, env=env)
    assert proc.returncode == 0 and b"quantum-ready-check" in proc.stdout


def test_package_and_single_file_agree():
    port = free_port()
    args = ["127.0.0.1", "--tls-port", str(port), "--ssh-port", str(port), "--json", "--skip-ssh"]
    a = run([str(SINGLE)] + args)
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
    b = subprocess.run([sys.executable, "-m", "quantum_ready_check"] + args, capture_output=True, timeout=60, env=env)
    assert json.loads(a.stdout) == json.loads(b.stdout)
