# Copyright (c) 2026 SanctiKey, LLC.
# SPDX-License-Identifier: Apache-2.0
"""Stop a release when a build tool or an action has a published advisory.

Asks osv.dev about every pin in requirements-release.txt and release.yml. On the
standard library, so that nothing is installed before the answer. For an action the
versions are compared here, because osv.dev misses some when it compares them.
"""
from __future__ import annotations

import json
import re
import sys
import urllib.request
from pathlib import Path
from typing import Any

HERE = Path(__file__).parent


def pins(folder: Path) -> list[tuple[str, str, str]]:
    """Every pin as (ecosystem, name, version); a line that cannot be read stops the run."""
    found = []
    for name, start, pattern, ecosystem in (
        ("requirements-release.txt", r"[^#\s]", r"([\w.-]+)==([\w.]+) --hash=sha256:", "PyPI"),
        ("workflows/release.yml", r".*\buses:", r".*\buses: ([\w./-]+)@[0-9a-f]{40} # v([\d.]+)$", "GitHub Actions"),
    ):
        lines = [line for line in (folder / name).read_text().splitlines() if re.match(start, line)]
        for line in lines:
            pin = re.match(pattern, line)
            if not pin:
                raise SystemExit(f"{name}: a pin that cannot be read: {line.strip()}")
            found.append((ecosystem, pin[1], pin[2]))
        if not lines:
            raise SystemExit(f"{name}: no pin found")
    return found


def advisories(ecosystem: str, name: str, version: str) -> list[str]:
    query: dict[str, Any] = {"package": {"ecosystem": ecosystem, "name": name}}
    if ecosystem == "PyPI":
        query["version"] = version
    request = urllib.request.Request("https://api.osv.dev/v1/query", json.dumps(query).encode(),
                                     {"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=30) as response:
        answer = json.load(response)
    if "next_page_token" in answer:
        raise SystemExit(f"{name}: more advisories than one answer holds")
    return [vuln["id"] for vuln in answer.get("vulns", [])
            if ecosystem == "PyPI" or any(affected(entry, version) for entry in vuln["affected"])]


def _number(version: str) -> list[int]:
    return [int(part) for part in (version.removeprefix("v") + ".0.0").split(".")[:3]]


def affected(entry: dict[str, Any], version: str) -> bool:
    """Whether one advisory covers this version of an action. What cannot be read counts as covered."""
    try:
        mine, ranges = _number(version), [each for each in entry.get("ranges", []) if each["type"] != "GIT"]
        for each in ranges:
            inside = False
            for event in each["events"]:
                (kind, value), = event.items()
                if kind == "introduced" and mine >= _number(value):
                    inside = True
                elif (kind == "fixed" and mine >= _number(value)) or (kind == "last_affected" and mine > _number(value)):
                    inside = False
            if inside:
                return True
        listed = entry.get("versions") or []
        return not (ranges or listed) or version in [value.removeprefix("v") for value in listed]
    except (KeyError, ValueError):
        return True


def main() -> int:
    asked = pins(HERE)
    found = [f"{name} {version}: {advisory}" for ecosystem, name, version in asked
             for advisory in advisories(ecosystem, name, version)]
    print("\n".join(found) or f"no advisory for {len(asked)} pins")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
