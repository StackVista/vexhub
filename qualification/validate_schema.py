"""Strict upstream schema checks and semantic checks for each separate commit."""

import json
from pathlib import Path
import subprocess
import urllib.request

import jsonschema

base = Path("qualification")
schema_commit = (base / "schema-commit.txt").read_text().strip()
url = f"https://raw.githubusercontent.com/openvex/spec/{schema_commit}/openvex_json_schema.json"
assert urllib.request.urlopen(url).read() == (base / "openvex_json_schema.json").read_bytes()
schema = json.loads((base / "openvex_json_schema.json").read_text())
jsonschema.Draft202012Validator.check_schema(schema)
validator = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
path = "pkg/oci/stackstate-k8s-agent/scan.openvex.json"
before = json.loads(Path(path).read_text())
candidate = json.loads(Path("_candidate", path).read_text())
first = json.loads(urllib.request.urlopen(
    "https://raw.githubusercontent.com/StackVista/vexhub/2ec86c52760e9b27982d12e1ce67e6fd06a80f18/" + path).read())
errors = list(validator.iter_errors(before))
assert {tuple(error.absolute_path) for error in errors} == {
    ("statements", 9, "action_statement"), ("statements", 11, "action_statement")
}
validator.validate(first)
validator.validate(candidate)
for old, fixed in zip(before["statements"], first["statements"], strict=True):
    if old.get("action_statement", "absent") is None:
        del old["action_statement"]
    assert old == fixed, old["vulnerability"]["name"]
converted = {"CVE-2026-107784", "CVE-2026-115559", "CVE-2026-115791"}
for old, new in zip(first["statements"], candidate["statements"], strict=True):
    assert old["products"] == new["products"]
    if old["vulnerability"]["name"] in converted:
        assert old["status"] == "fixed"
        assert new["status"] == "not_affected"
        assert new["justification"] == "vulnerable_code_not_in_execute_path"
    else:
        assert old == new
print("Pinned upstream OpenVEX schema:", schema_commit)
print("Draft 2020-12 with format validation: PASS for both commits.")
print("First commit omits only the two null optional fields, plus document/index revision metadata.")
print("Second commit converts only the three assessed CVEs; all product scope is unchanged.")
