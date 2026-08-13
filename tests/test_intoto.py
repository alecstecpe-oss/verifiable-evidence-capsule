from __future__ import annotations

import json
from pathlib import Path

from verifiable_evidence_capsule import build_capsule, export_intoto_statement


def test_export_unsigned_intoto_statement_from_verified_capsule(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "metrics.json").write_text('{"score":1}\n', encoding="ascii")
    (evidence / "run.log").write_text("done\n", encoding="ascii")
    capsule = tmp_path / "capsule"
    root = build_capsule(evidence, capsule)["root"]

    statement = export_intoto_statement(capsule, expected_root=root)

    assert statement == {
        "_type": "https://in-toto.io/Statement/v1",
        "predicate": {
            "capsuleRoot": root,
            "hashAlgorithm": "SHA-256",
            "integrity": "VALID",
            "manifestFormat": "VEC_MANIFEST_V1",
            "profile": "VEC_INTEGRITY_V1",
            "treeAlgorithm": "DOMAIN_SEPARATED_SHA256_PAIRWISE_V1",
        },
        "predicateType": (
            "https://raw.githubusercontent.com/alecstecpe-oss/"
            "verifiable-evidence-capsule/v0.2.0/spec/VEC_IN_TOTO_PREDICATE_V1.md"
        ),
        "subject": [
            {
                "digest": {"sha256": row["sha256"]},
                "name": row["path"],
            }
            for row in json.loads((capsule / "manifest.json").read_text(encoding="utf-8"))["files"]
        ],
    }


def test_intoto_export_fails_closed_when_capsule_is_invalid(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "payload.txt").write_text("original\n", encoding="ascii")
    capsule = tmp_path / "capsule"
    build_capsule(evidence, capsule)
    (capsule / "evidence" / "payload.txt").write_text("tampered\n", encoding="ascii")

    statement = export_intoto_statement(capsule)

    assert statement["format"] == "VEC_IN_TOTO_EXPORT_RESULT_V1"
    assert statement["status"] == "BLOCKED"
    assert statement["integrity"] == "INVALID"
    assert statement["error_code"] == "EVIDENCE_BYTES_MISMATCH"
