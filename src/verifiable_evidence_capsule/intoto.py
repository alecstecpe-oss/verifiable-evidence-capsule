from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .core import _absolute_without_resolving, _strict_json_loads, verify_capsule

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = (
    "https://raw.githubusercontent.com/alecstecpe-oss/"
    "verifiable-evidence-capsule/v0.2.0/spec/VEC_IN_TOTO_PREDICATE_V1.md"
)


def export_intoto_statement(
    capsule_dir: str | Path,
    *,
    expected_root: str | None = None,
) -> dict[str, Any]:
    verification = verify_capsule(capsule_dir, expected_root=expected_root)
    if verification["integrity"] != "VALID":
        return {
            "error_code": verification.get("error_code", "CAPSULE_INTEGRITY_INVALID"),
            "errors": verification.get("errors", []),
            "format": "VEC_IN_TOTO_EXPORT_RESULT_V1",
            "integrity": "INVALID",
            "status": "BLOCKED",
        }
    capsule = _absolute_without_resolving(capsule_dir)
    try:
        manifest = _strict_json_loads((capsule / "manifest.json").read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as error:
        return {
            "error_code": "INVALID_MANIFEST_JSON",
            "errors": [{"code": "INVALID_MANIFEST_JSON", "message": str(error)}],
            "format": "VEC_IN_TOTO_EXPORT_RESULT_V1",
            "integrity": "INVALID",
            "status": "BLOCKED",
        }
    return {
        "_type": STATEMENT_TYPE,
        "predicate": {
            "capsuleRoot": verification["root"],
            "hashAlgorithm": manifest["hash_algorithm"],
            "integrity": "VALID",
            "manifestFormat": manifest["format"],
            "profile": "VEC_INTEGRITY_V1",
            "treeAlgorithm": manifest["tree_algorithm"],
        },
        "predicateType": PREDICATE_TYPE,
        "subject": [
            {"digest": {"sha256": row["sha256"]}, "name": row["path"]} for row in manifest["files"]
        ],
    }
