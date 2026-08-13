from __future__ import annotations

import hashlib
import json
from importlib.metadata import version
from pathlib import Path

from verifiable_evidence_capsule import __version__, build_capsule, verify_capsule


def test_runtime_and_distribution_versions_match() -> None:
    assert __version__ == version("verifiable-evidence-capsule")


def _load(path: Path) -> object:
    return json.loads(path.read_text(encoding="utf-8"))


def _write(path: Path, value: object) -> None:
    path.write_text(
        json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )


def _root(rows: list[dict[str, object]]) -> str:
    leaves = [bytes.fromhex(str(row["leaf_digest"])) for row in rows]
    while len(leaves) > 1:
        if len(leaves) % 2:
            leaves.append(leaves[-1])
        leaves = [
            hashlib.sha256(b"\x01" + leaves[index] + leaves[index + 1]).digest()
            for index in range(0, len(leaves), 2)
        ]
    return leaves[0].hex()


def _recommit(capsule: Path, manifest: dict[str, object]) -> None:
    root = _root(manifest["files"])  # type: ignore[arg-type]
    manifest["root"] = root
    _write(capsule / "manifest.json", manifest)
    (capsule / "root.txt").write_text(root + "\n", encoding="ascii", newline="\n")


def _claimed_capsule(tmp_path: Path) -> Path:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "a.json").write_text('{"score":1}\n', encoding="utf-8")
    (evidence / "b.txt").write_text("second\n", encoding="utf-8")
    capsule = tmp_path / "capsule"
    build_capsule(
        evidence,
        capsule,
        claims=[
            {
                "id": "score-one",
                "statement": "Score is one.",
                "source": "a.json",
                "pointer": "/score",
                "operator": "eq",
                "expected": 1,
            }
        ],
    )
    return capsule


def test_noncanonical_file_order_fails_closed(tmp_path: Path) -> None:
    capsule = _claimed_capsule(tmp_path)
    manifest = _load(capsule / "manifest.json")
    manifest["files"] = list(reversed(manifest["files"]))
    _recommit(capsule, manifest)

    result = verify_capsule(capsule)

    assert result["integrity"] == "INVALID"
    assert result["error_code"] == "NON_CANONICAL_FILE_TABLE"


def test_extra_manifest_field_fails_closed(tmp_path: Path) -> None:
    capsule = _claimed_capsule(tmp_path)
    manifest = _load(capsule / "manifest.json")
    manifest["attacker_note"] = "ignored by permissive implementations"
    _write(capsule / "manifest.json", manifest)

    result = verify_capsule(capsule)

    assert result["integrity"] == "INVALID"
    assert result["error_code"] == "INVALID_MANIFEST_SCHEMA"


def test_duplicate_claim_ids_in_recommitted_capsule_fail_closed(tmp_path: Path) -> None:
    capsule = _claimed_capsule(tmp_path)
    registry_path = capsule / "claims" / "registry.json"
    registry = _load(registry_path)
    registry.append(dict(registry[0]))
    _write(registry_path, registry)

    manifest = _load(capsule / "manifest.json")
    raw = registry_path.read_bytes()
    row = next(row for row in manifest["files"] if row["path"] == "claims/registry.json")
    row["size"] = len(raw)
    row["sha256"] = hashlib.sha256(raw).hexdigest()
    path_bytes = row["path"].encode("utf-8")
    import struct

    row["leaf_digest"] = hashlib.sha256(
        b"\x00"
        + struct.pack(">I", row["index"])
        + struct.pack(">I", len(path_bytes))
        + path_bytes
        + struct.pack(">Q", row["size"])
        + bytes.fromhex(row["sha256"])
    ).hexdigest()
    _recommit(capsule, manifest)

    result = verify_capsule(capsule)

    assert result["integrity"] == "INVALID"
    assert result["error_code"] == "DUPLICATE_CLAIM_ID"
