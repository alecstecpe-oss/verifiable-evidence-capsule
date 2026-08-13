from __future__ import annotations

import json
from pathlib import Path

from verifiable_evidence_capsule import build_capsule, verify_capsule


def _capsule(tmp_path: Path) -> Path:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "a.txt").write_text("a\n", encoding="utf-8")
    (evidence / "b.txt").write_text("b\n", encoding="utf-8")
    capsule = tmp_path / "capsule"
    build_capsule(
        evidence,
        capsule,
        claims=[
            {
                "id": "a-is-a",
                "statement": "This claim is blocked because a.txt is not JSON.",
                "source": "a.txt",
                "pointer": "",
                "operator": "eq",
                "expected": "a",
            }
        ],
    )
    return capsule


def _manifest(capsule: Path) -> dict[str, object]:
    return json.loads((capsule / "manifest.json").read_text(encoding="utf-8"))


def _write(capsule: Path, manifest: dict[str, object]) -> None:
    (capsule / "manifest.json").write_text(
        json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )


def test_leaf_outside_evidence_or_claims_namespace_fails_closed(tmp_path: Path) -> None:
    capsule = _capsule(tmp_path)
    manifest = _manifest(capsule)
    manifest["files"][1]["path"] = "misc/b.txt"  # type: ignore[index]
    _write(capsule, manifest)

    result = verify_capsule(capsule)

    assert result["integrity"] == "INVALID"
    assert result["error_code"] == "INVALID_LEAF_NAMESPACE"


def test_present_claim_registry_cannot_be_disabled_by_null_pointer(tmp_path: Path) -> None:
    capsule = _capsule(tmp_path)
    manifest = _manifest(capsule)
    manifest["claims_registry"] = None
    _write(capsule, manifest)

    result = verify_capsule(capsule)

    assert result["integrity"] == "INVALID"
    assert result["error_code"] == "CLAIMS_REGISTRY_POINTER_MISMATCH"


def test_boolean_file_index_is_not_an_integer(tmp_path: Path) -> None:
    capsule = _capsule(tmp_path)
    manifest = _manifest(capsule)
    manifest["files"][1]["index"] = True  # type: ignore[index]
    _write(capsule, manifest)

    result = verify_capsule(capsule)

    assert result["integrity"] == "INVALID"
    assert result["error_code"] == "NON_CANONICAL_FILE_TABLE"
