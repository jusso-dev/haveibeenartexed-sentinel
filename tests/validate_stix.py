"""Validate STIX 2.1 bundles object by object with the OASIS stix2-validator. Exit 1 on any error."""
import json
import sys

from stix2validator import ValidationOptions, validate_instance

opts = ValidationOptions(version="2.1", strict=False)
failed = 0
for path in sys.argv[1:]:
    objects = json.loads(open(path, encoding="utf-8").read())["objects"]
    bad = 0
    for obj in objects:
        result = validate_instance(obj, opts)
        if not result.is_valid:
            bad += 1
            if bad <= 10:
                for err in result.errors:
                    print(f"  {obj['id']}: {err}")
    print(f"{path}: {len(objects)} objects, {bad} invalid")
    failed += bad
sys.exit(1 if failed else 0)
