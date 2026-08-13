from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


def _run(*args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    environment = os.environ.copy()
    source = str(Path(__file__).parents[1] / "src")
    environment["PYTHONPATH"] = source + os.pathsep + environment.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "verifiable_evidence_capsule.cli", *args],
        cwd=cwd,
        env=environment,
        text=True,
        capture_output=True,
        check=False,
    )


def test_cli_build_and_verify_emit_machine_readable_json(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "metrics.json").write_text('{"score":0.92}\n', encoding="utf-8")
    claims = tmp_path / "claims.json"
    claims.write_text(
        json.dumps(
            [
                {
                    "id": "score-floor",
                    "statement": "Score reaches 0.90.",
                    "source": "metrics.json",
                    "pointer": "/score",
                    "operator": "gte",
                    "expected": 0.90,
                }
            ]
        ),
        encoding="utf-8",
    )
    capsule = tmp_path / "capsule"

    built = _run("build", str(evidence), str(capsule), "--claims", str(claims), cwd=tmp_path)
    verified = _run("verify", str(capsule), cwd=tmp_path)

    assert built.returncode == 0, built.stderr
    assert verified.returncode == 0, verified.stderr
    assert json.loads(built.stdout)["status"] == "BUILT"
    result = json.loads(verified.stdout)
    assert result["integrity"] == "VALID"
    assert result["claim_results"][0]["status"] == "SUPPORTED"


def test_cli_verify_returns_two_for_tampered_capsule(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "payload.txt").write_text("original\n", encoding="utf-8")
    capsule = tmp_path / "capsule"
    assert _run("build", str(evidence), str(capsule), cwd=tmp_path).returncode == 0
    (capsule / "evidence" / "payload.txt").write_text("tampered\n", encoding="utf-8")

    verified = _run("verify", str(capsule), cwd=tmp_path)

    assert verified.returncode == 2
    result = json.loads(verified.stdout)
    assert result["integrity"] == "INVALID"
    assert result["error_code"] == "EVIDENCE_BYTES_MISMATCH"


def test_cli_external_root_pin_is_enforced(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "payload.txt").write_text("bounded\n", encoding="utf-8")
    capsule = tmp_path / "capsule"
    built = _run("build", str(evidence), str(capsule), cwd=tmp_path)
    root = json.loads(built.stdout)["root"]

    verified = _run("verify", str(capsule), "--expected-root", "0" * 64, cwd=tmp_path)
    trusted = _run("verify", str(capsule), "--expected-root", root, cwd=tmp_path)

    assert verified.returncode == 2
    assert json.loads(verified.stdout)["error_code"] == "EXPECTED_ROOT_MISMATCH"
    assert trusted.returncode == 0


def test_cli_rejects_duplicate_keys_in_claim_input(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "metrics.json").write_text('{"score":1}\n', encoding="utf-8")
    claims = tmp_path / "claims.json"
    claims.write_text(
        '[{"id":"shadow","id":"score","statement":"Score is one.",'
        '"source":"metrics.json","pointer":"/score","operator":"eq","expected":1}]',
        encoding="utf-8",
    )
    capsule = tmp_path / "capsule"

    built = _run("build", str(evidence), str(capsule), "--claims", str(claims), cwd=tmp_path)

    assert built.returncode == 2
    result = json.loads(built.stdout)
    assert result["error_code"] == "COMMAND_INPUT_ERROR"
    assert "duplicate" in result["errors"][0]["message"].lower()
    assert not capsule.exists()


def test_cli_rejects_non_string_claim_operator_without_traceback(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "metrics.json").write_text('{"score":1}\n', encoding="utf-8")
    claims = tmp_path / "claims.json"
    claims.write_text(
        '[{"id":"bad-operator","statement":"Invalid operator type.",'
        '"source":"metrics.json","pointer":"/score","operator":[],"expected":1}]',
        encoding="utf-8",
    )
    capsule = tmp_path / "capsule"

    built = _run("build", str(evidence), str(capsule), "--claims", str(claims), cwd=tmp_path)

    assert built.returncode == 2
    result = json.loads(built.stdout)
    assert result["error_code"] == "COMMAND_INPUT_ERROR"
    assert "UNSUPPORTED_CLAIM_OPERATOR" in result["errors"][0]["message"]
    assert "Traceback" not in built.stderr
    assert not capsule.exists()
