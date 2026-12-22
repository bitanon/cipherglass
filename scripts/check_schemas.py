"""Check a SARIF and a CycloneDX report against the official schemas.

Usage: python3 scripts/check_schemas.py report.sarif report.cbom.json
Needs: pip install jsonschema
"""

import json
import sys
import urllib.request

from jsonschema.validators import validator_for
from referencing import Registry, Resource

SARIF = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"
CYCLONEDX = "https://raw.githubusercontent.com/CycloneDX/specification/master/schema/"


def fetch(url):
    with urllib.request.urlopen(url, timeout=30) as r:
        return json.load(r)


def check(path, schema, registry=Registry()):
    with open(path, encoding="utf-8") as f:
        report = json.load(f)
    errors = list(validator_for(schema)(schema, registry=registry).iter_errors(report))
    for e in errors[:20]:
        print(f"{path}: {e.json_path}: {e.message[:300]}")
    print(f"{path}: {len(errors)} errors")
    return not errors


def main():
    sarif, cbom = sys.argv[1:]
    parts = ["cryptography-defs.schema.json", "jsf-0.82.schema.json", "spdx.schema.json"]
    registry = Registry().with_resources(
        ("http://cyclonedx.org/schema/" + p, Resource.from_contents(fetch(CYCLONEDX + p))) for p in parts
    )
    ok = check(sarif, fetch(SARIF))
    ok = check(cbom, fetch(CYCLONEDX + "bom-1.7.schema.json"), registry) and ok
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
