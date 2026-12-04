"""Checks that real output follows docs/json-schema.json. A tiny validator, because
the project has no third-party packages."""
import json
import socket
from pathlib import Path

from quantum_ready_check.cdn import CdnInfo
from quantum_ready_check.net import Resolved, validate_target
from quantum_ready_check.report import Report

from test_report import SSH_CASES, TLS_CASES

SCHEMA = json.loads((Path(__file__).resolve().parent.parent / "docs" / "json-schema.json").read_text(encoding="utf-8"))


def _type_ok(value, name):
    return {
        "string": isinstance(value, str),
        "null": value is None,
        "boolean": isinstance(value, bool),
        "integer": isinstance(value, int) and not isinstance(value, bool),
        "array": isinstance(value, list),
        "object": isinstance(value, dict),
    }[name]


def validate(value, schema, path="$"):
    """Returns a list of problems (empty = valid)."""
    if "$ref" in schema:
        ref = SCHEMA
        for part in schema["$ref"].lstrip("#/").split("/"):
            ref = ref[part]
        return validate(value, ref, path)
    problems = []
    if "oneOf" in schema:
        results = [validate(value, s, path) for s in schema["oneOf"]]
        if sum(1 for r in results if not r) != 1:
            problems.append("%s: does not match exactly one of oneOf" % path)
        return problems
    if "const" in schema and value != schema["const"]:
        problems.append("%s: expected %r" % (path, schema["const"]))
    if "enum" in schema and value not in schema["enum"]:
        problems.append("%s: %r not in %r" % (path, value, schema["enum"]))
    types = schema.get("type")
    if types is not None:
        types = [types] if isinstance(types, str) else types
        if not any(_type_ok(value, t) for t in types):
            problems.append("%s: type %r not in %r" % (path, type(value).__name__, types))
            return problems
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            problems.append("%s: below minimum" % path)
        if "maximum" in schema and value > schema["maximum"]:
            problems.append("%s: above maximum" % path)
    if isinstance(value, dict):
        for key in schema.get("required", []):
            if key not in value:
                problems.append("%s: missing %r" % (path, key))
        for key, sub in schema.get("properties", {}).items():
            if key in value:
                problems += validate(value[key], sub, "%s.%s" % (path, key))
    if isinstance(value, list):
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            problems.append("%s: too many items" % path)
        if "items" in schema:
            for i, item in enumerate(value):
                problems += validate(item, schema["items"], "%s[%d]" % (path, i))
    return problems


def make(tls=None, ssh=None, cdn=None):
    r = Resolved(validate_target("example.org"), "93.184.216.34", socket.AF_INET)
    return Report("example.org", r, tls=tls, ssh=ssh, cdn=cdn).to_dict()


def test_every_status_combination_follows_the_schema():
    cdn = CdnInfo()
    cdn.checked, cdn.http_status = True, 200
    for tls in TLS_CASES:
        for ssh in SSH_CASES:
            d = json.loads(json.dumps(make(tls, ssh, cdn)))
            assert validate(d, SCHEMA) == [], (tls.status, ssh.status)


def test_skipped_checks_follow_the_schema():
    assert validate(make(tls=TLS_CASES[0]), SCHEMA) == []
    assert validate(make(ssh=SSH_CASES[0]), SCHEMA) == []


def test_the_validator_catches_mistakes():
    d = make(tls=TLS_CASES[0])
    d["checks"]["tls"]["status"] = "secure"
    assert validate(d, SCHEMA)
    d = make(tls=TLS_CASES[0])
    del d["summary"]
    assert validate(d, SCHEMA)
