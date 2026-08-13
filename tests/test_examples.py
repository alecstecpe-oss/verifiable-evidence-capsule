from __future__ import annotations

import json
from pathlib import Path

from verifiable_evidence_capsule import build_capsule, verify_capsule

ROOT = Path(__file__).parents[1]
EXAMPLES = ROOT / "examples"


def test_committed_valid_example_rebuilds_byte_for_byte(tmp_path: Path) -> None:
    committed = EXAMPLES / "minimal-valid"
    rebuilt = tmp_path / "rebuilt"
    claims = json.loads((EXAMPLES / "claims.json").read_text(encoding="utf-8"))

    build_capsule(EXAMPLES / "source", rebuilt, claims=claims)

    committed_files = sorted(
        path.relative_to(committed).as_posix() for path in committed.rglob("*") if path.is_file()
    )
    rebuilt_files = sorted(
        path.relative_to(rebuilt).as_posix() for path in rebuilt.rglob("*") if path.is_file()
    )
    assert rebuilt_files == committed_files
    for relative in committed_files:
        assert (rebuilt / relative).read_bytes() == (committed / relative).read_bytes()


def test_committed_valid_example_passes_with_external_pin() -> None:
    trusted_root = (EXAMPLES / "trusted-root.txt").read_text(encoding="ascii").strip()

    result = verify_capsule(EXAMPLES / "minimal-valid", expected_root=trusted_root)

    assert result["integrity"] == "VALID"
    assert [claim["status"] for claim in result["claim_results"]] == [
        "SUPPORTED",
        "NOT_SUPPORTED",
        "BLOCKED",
    ]


def test_committed_tampered_example_fails_with_stable_diagnostic() -> None:
    result = verify_capsule(EXAMPLES / "minimal-tampered")

    assert result["integrity"] == "INVALID"
    assert result["error_code"] == "EVIDENCE_BYTES_MISMATCH"
    assert result["errors"][0]["path"] == "evidence/metrics.json"
