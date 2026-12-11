"""Disposable scan comparison; not part of the VEX product PR."""

import collections
import json
from pathlib import Path


def read(name):
    return json.loads(Path("reports", name).read_text())


def identity(match):
    artifact = match["artifact"]
    return (
        match["vulnerability"]["id"],
        artifact["name"],
        artifact["version"],
        artifact.get("purl"),
        tuple(sorted(location["path"] for location in artifact.get("locations", []))),
    )


expected = {"CVE-2025-15367"} | {
    "CVE-2026-" + number
    for number in ("103995", "107784", "115559", "115791", "116566", "124249", "16052", "19552")
}
before, after = read("grype.json"), read("grype-candidate.json")
active_before = collections.Counter(map(identity, before["matches"]))
active_after = collections.Counter(map(identity, after["matches"]))
removed, added = active_before - active_after, active_after - active_before
assert not added, added
assert len(removed) == 9 and sum(removed.values()) == 9, removed
assert {row[0] for row in removed} == expected, removed
assert all(row[1:3] == ("python", "3.13.18") for row in removed), removed
assert all(any(path.startswith("/opt/stackstate-agent/embedded/") for path in row[4]) for row in removed), removed
ignored_before = collections.Counter(identity(x["match"]) for x in before.get("ignoredMatches", []))
ignored_after = collections.Counter(identity(x["match"]) for x in after.get("ignoredMatches", []))
assert ignored_after - ignored_before == removed
assert not ignored_before - ignored_after


def trivy_identity(report):
    return collections.Counter(
        (result["Target"], vuln["VulnerabilityID"], vuln["PkgName"], vuln["InstalledVersion"], vuln.get("PkgPath"))
        for result in report.get("Results", [])
        for vuln in result.get("Vulnerabilities", [])
    )


trivy_before = trivy_identity(read("trivy.json"))
trivy_after = trivy_identity(read("trivy-candidate.json"))
assert trivy_before == trivy_after, (trivy_before - trivy_after, trivy_after - trivy_before)
assert not any(row[1] in expected and row[2] == "python" for row in trivy_before)
assert sum(len(result.get("Secrets", [])) for result in read("trivy-secrets.json").get("Results", [])) == 0
print("Grype active:", sum(active_before.values()), "->", sum(active_after.values()))
print("Grype ignored:", sum(ignored_before.values()), "->", sum(ignored_after.values()))
print("Exactly nine embedded python@3.13.18 findings moved from active to VEX ignored:")
for row in sorted(removed):
    print(*row)
print("Every other Grype active/ignored identity is unchanged.")
print("Trivy active:", sum(trivy_before.values()), "->", sum(trivy_after.values()), "; all identities unchanged.")
print("Image secrets: 0 across all severities.")
