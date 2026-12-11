"""Compare published-main and follow-up VEX using identical scanner databases."""

import collections
import json
from pathlib import Path


def read(name):
    return json.loads(Path("reports", name).read_text())


def identity(match):
    artifact = match["artifact"]
    return (
        match["vulnerability"]["id"], artifact["name"], artifact["version"],
        artifact.get("purl"),
        tuple(sorted(location["path"] for location in artifact.get("locations", []))),
    )


before, after = read("grype.json"), read("grype-candidate.json")
assert len(before["matches"]) == len(after["matches"]) == 0
old_ignored = collections.Counter(map(identity, before.get("ignoredMatches", [])))
new_ignored = collections.Counter(map(identity, after.get("ignoredMatches", [])))
assert old_ignored == new_ignored
converted = {"CVE-2026-107784", "CVE-2026-115559", "CVE-2026-115791"}
retained = {"CVE-2026-103995", "CVE-2026-116566", "CVE-2026-124249", "CVE-2026-16052"}
found = set()
for match in after["ignoredMatches"]:
    cve = match["vulnerability"]["id"]
    if cve not in converted | retained:
        continue
    assert match["artifact"]["purl"] == "pkg:generic/python@3.13.18"
    expected = "not_affected" if cve in converted else "fixed"
    assert any(rule.get("namespace") == "vex" and rule.get("vex-status") == expected
               for rule in match["appliedIgnoreRules"]), (cve, match["appliedIgnoreRules"])
    found.add(cve)
    print(cve, "VEX status:", expected)
assert found == converted | retained


def trivy_identity(report):
    return collections.Counter(
        (result["Target"], vuln["VulnerabilityID"], vuln["PkgName"],
         vuln["InstalledVersion"], vuln.get("PkgPath"))
        for result in report.get("Results", [])
        for vuln in result.get("Vulnerabilities", [])
    )


trivy_before, trivy_after = map(trivy_identity, (read("trivy.json"), read("trivy-candidate.json")))
assert trivy_before == trivy_after
assert sum(len(result.get("Secrets", []))
           for result in read("trivy-secrets.json").get("Results", [])) == 0
print("Grype active: 0 -> 0")
print("Grype ignored:", sum(old_ignored.values()), "->", sum(new_ignored.values()),
      "; every vulnerability/package/location identity unchanged.")
print("Trivy active:", sum(trivy_before.values()), "->", sum(trivy_after.values()),
      "; every identity unchanged.")
print("Image secrets: 0 across all severities.")
