from __future__ import annotations

import hashlib
import json
import os
import struct
from pathlib import Path
from typing import Any

import pytest

from verifiable_evidence_capsule import build_capsule, verify_capsule


def _capsule(tmp_path: Path) -> Path:
    evidence = tmp_path / "evidence-source"
    evidence.mkdir()
    (evidence / "payload.json").write_text('{"value":7}\n', encoding="utf-8")
    capsule = tmp_path / "capsule"
    build_capsule(evidence, capsule)
    return capsule


def _manifest(capsule: Path) -> dict[str, Any]:
    return json.loads((capsule / "manifest.json").read_text(encoding="utf-8"))


def _write_manifest(capsule: Path, manifest: dict[str, Any]) -> None:
    (capsule / "manifest.json").write_text(
        json.dumps(manifest, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )


def _leaf_digest(index: int, path: str, size: int, sha256: str) -> bytes:
    path_bytes = path.encode("utf-8")
    return hashlib.sha256(
        b"\x00"
        + struct.pack(">I", index)
        + struct.pack(">I", len(path_bytes))
        + path_bytes
        + struct.pack(">Q", size)
        + bytes.fromhex(sha256)
    ).digest()


def _recommit_manifest(capsule: Path, manifest: dict[str, Any]) -> None:
    leaves = [bytes.fromhex(row["leaf_digest"]) for row in manifest["files"]]
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [
            hashlib.sha256(b"\x01" + leaves[index] + leaves[index + 1]).digest()
            for index in range(0, len(leaves), 2)
        ]
    root = leaves[0].hex()
    manifest["root"] = root
    _write_manifest(capsule, manifest)
    (capsule / "root.txt").write_text(root + "\n", encoding="ascii", newline="\n")


def _rewrite_registry_and_recommit(
    capsule: Path,
    registry_value: list[dict[str, Any]],
) -> None:
    registry = capsule / "claims" / "registry.json"
    registry.write_text(
        json.dumps(registry_value, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    manifest = _manifest(capsule)
    raw = registry.read_bytes()
    row = next(row for row in manifest["files"] if row["path"] == "claims/registry.json")
    row["size"] = len(raw)
    row["sha256"] = hashlib.sha256(raw).hexdigest()
    row["leaf_digest"] = _leaf_digest(row["index"], row["path"], row["size"], row["sha256"]).hex()
    _recommit_manifest(capsule, manifest)


def test_manifest_path_traversal_is_rejected_before_file_read(tmp_path: Path) -> None:
    capsule = _capsule(tmp_path)
    outside = tmp_path / "outside.json"
    outside.write_text('{"secret":"must-not-be-read"}\n', encoding="utf-8")
    manifest = _manifest(capsule)
    manifest["files"][0]["path"] = "../outside.json"
    _write_manifest(capsule, manifest)

    result = verify_capsule(capsule)

    assert result["integrity"] == "INVALID"
    assert result["error_code"] == "UNSAFE_PATH"
    assert result["errors"][0]["path"] == "../outside.json"


def test_absolute_manifest_path_is_rejected(tmp_path: Path) -> None:
    capsule = _capsule(tmp_path)
    manifest = _manifest(capsule)
    manifest["files"][0]["path"] = "C:/Windows/win.ini"
    _write_manifest(capsule, manifest)

    result = verify_capsule(capsule)

    assert result["integrity"] == "INVALID"
    assert result["error_code"] == "UNSAFE_PATH"


def test_duplicate_json_keys_in_manifest_fail_closed(tmp_path: Path) -> None:
    capsule = _capsule(tmp_path)
    text = (capsule / "manifest.json").read_text(encoding="utf-8")
    duplicate = text.replace(
        '"format":"VEC_MANIFEST_V1"',
        '"format":"VEC_MANIFEST_V0","format":"VEC_MANIFEST_V1"',
        1,
    )
    (capsule / "manifest.json").write_text(duplicate, encoding="utf-8")

    result = verify_capsule(capsule)

    assert result["integrity"] == "INVALID"
    assert result["error_code"] == "DUPLICATE_JSON_KEY"


def test_malformed_manifest_fails_closed(tmp_path: Path) -> None:
    capsule = _capsule(tmp_path)
    (capsule / "manifest.json").write_text("{not-json", encoding="utf-8")

    result = verify_capsule(capsule)

    assert result["integrity"] == "INVALID"
    assert result["error_code"] == "INVALID_MANIFEST_JSON"


def test_missing_declared_file_fails_closed(tmp_path: Path) -> None:
    capsule = _capsule(tmp_path)
    (capsule / "evidence" / "payload.json").unlink()

    result = verify_capsule(capsule)

    assert result["integrity"] == "INVALID"
    assert result["error_code"] == "DECLARED_FILE_MISSING"


def test_symlinked_evidence_is_rejected_when_supported(tmp_path: Path) -> None:
    capsule = _capsule(tmp_path)
    target = capsule / "evidence" / "payload.json"
    outside = tmp_path / "outside.json"
    outside.write_bytes(target.read_bytes())
    target.unlink()
    try:
        os.symlink(outside, target)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is unavailable for this account")

    result = verify_capsule(capsule)

    assert result["integrity"] == "INVALID"
    assert result["error_code"] == "LINK_OR_REPARSE_POINT"


def test_claim_registry_pointer_cannot_escape_capsule(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "metrics.json").write_text('{"score":1}\n', encoding="utf-8")
    capsule = tmp_path / "capsule"
    build_capsule(
        evidence,
        capsule,
        claims=[
            {
                "id": "score",
                "statement": "Score is one.",
                "source": "metrics.json",
                "pointer": "/score",
                "operator": "eq",
                "expected": 1,
            }
        ],
    )
    manifest = _manifest(capsule)
    manifest["claims_registry"] = "../outside.json"
    _write_manifest(capsule, manifest)
    (tmp_path / "outside.json").write_text("[]\n", encoding="utf-8")

    result = verify_capsule(capsule)

    assert result["integrity"] == "INVALID"
    assert result["error_code"] == "UNSAFE_PATH"
    assert result["errors"][0]["path"] == "../outside.json"


def test_claim_source_cannot_escape_evidence_tree(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "metrics.json").write_text('{"score":1}\n', encoding="utf-8")
    (tmp_path / "outside.json").write_text('{"secret":1}\n', encoding="utf-8")
    capsule = tmp_path / "capsule"
    build_capsule(
        evidence,
        capsule,
        claims=[
            {
                "id": "external-secret",
                "statement": "Score is one.",
                "source": "metrics.json",
                "pointer": "/score",
                "operator": "eq",
                "expected": 1,
            }
        ],
    )
    registry = json.loads((capsule / "claims" / "registry.json").read_text(encoding="utf-8"))
    registry[0]["source"] = "../../outside.json"
    registry[0]["pointer"] = "/secret"
    _rewrite_registry_and_recommit(capsule, registry)

    result = verify_capsule(capsule)

    assert result["integrity"] == "INVALID"
    assert result["error_code"] == "UNSAFE_PATH"
    assert result["errors"][0]["path"] == "../../outside.json"


def test_claim_source_must_be_a_declared_evidence_leaf(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "metrics.json").write_text('{"score":1}\n', encoding="utf-8")
    capsule = tmp_path / "capsule"
    build_capsule(
        evidence,
        capsule,
        claims=[
            {
                "id": "missing-source",
                "statement": "Score is one.",
                "source": "metrics.json",
                "pointer": "/score",
                "operator": "eq",
                "expected": 1,
            }
        ],
    )
    registry = json.loads((capsule / "claims" / "registry.json").read_text(encoding="utf-8"))
    registry[0]["source"] = "not-declared.json"
    _rewrite_registry_and_recommit(capsule, registry)

    result = verify_capsule(capsule)

    assert result["integrity"] == "INVALID"
    assert result["error_code"] == "CLAIM_SOURCE_NOT_DECLARED"


def test_unknown_manifest_format_fails_closed(tmp_path: Path) -> None:
    capsule = _capsule(tmp_path)
    manifest = _manifest(capsule)
    manifest["format"] = "VEC_MANIFEST_V2"
    _write_manifest(capsule, manifest)

    result = verify_capsule(capsule)

    assert result["integrity"] == "INVALID"
    assert result["error_code"] == "UNSUPPORTED_MANIFEST_CONTRACT"


def test_duplicate_json_keys_in_claim_registry_fail_closed(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "metrics.json").write_text('{"score":1}\n', encoding="utf-8")
    capsule = tmp_path / "capsule"
    build_capsule(
        evidence,
        capsule,
        claims=[
            {
                "id": "score",
                "statement": "Score is one.",
                "source": "metrics.json",
                "pointer": "/score",
                "operator": "eq",
                "expected": 1,
            }
        ],
    )
    registry = capsule / "claims" / "registry.json"
    registry.write_text(
        registry.read_text(encoding="utf-8").replace(
            '"id":"score"',
            '"id":"shadowed","id":"score"',
        ),
        encoding="utf-8",
    )
    manifest = _manifest(capsule)
    raw = registry.read_bytes()
    row = next(row for row in manifest["files"] if row["path"] == "claims/registry.json")
    row["size"] = len(raw)
    row["sha256"] = hashlib.sha256(raw).hexdigest()
    row["leaf_digest"] = _leaf_digest(row["index"], row["path"], row["size"], row["sha256"]).hex()
    _recommit_manifest(capsule, manifest)

    result = verify_capsule(capsule)

    assert result["integrity"] == "INVALID"
    assert result["error_code"] == "DUPLICATE_JSON_KEY"
