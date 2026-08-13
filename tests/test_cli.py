from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path


def _run(
    *args: str,
    cwd: Path,
    environment_overrides: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    environment = os.environ.copy()
    source = str(Path(__file__).parents[1] / "src")
    environment["PYTHONPATH"] = source + os.pathsep + environment.get("PYTHONPATH", "")
    environment.update(environment_overrides or {})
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


def test_cli_json_output_is_ascii_safe_under_cp1252(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "unicode.json").write_text('{"value":"🔒"}\n', encoding="utf-8")
    claims = tmp_path / "claims.json"
    claims.write_text(
        json.dumps(
            [
                {
                    "id": "unicode-value",
                    "statement": "The value is the lock emoji.",
                    "source": "unicode.json",
                    "pointer": "/value",
                    "operator": "eq",
                    "expected": "🔒",
                }
            ],
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    capsule = tmp_path / "capsule"
    cp1252 = {"PYTHONIOENCODING": "cp1252:strict"}

    built = _run(
        "build",
        str(evidence),
        str(capsule),
        "--claims",
        str(claims),
        cwd=tmp_path,
        environment_overrides=cp1252,
    )
    verified = _run(
        "verify",
        str(capsule),
        cwd=tmp_path,
        environment_overrides=cp1252,
    )

    assert built.returncode == 0, built.stderr
    assert verified.returncode == 0, verified.stderr
    assert "Traceback" not in verified.stderr
    assert "\\ud83d\\udd12" in verified.stdout
    assert json.loads(verified.stdout)["claim_results"][0]["observed"] == "🔒"


def test_cli_invalid_unicode_path_is_json_under_cp1252(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "payload.txt").write_text("bounded\n", encoding="utf-8")
    capsule = tmp_path / "capsule"
    assert _run("build", str(evidence), str(capsule), cwd=tmp_path).returncode == 0
    extra_name = "não-declarado-🔒.txt"
    (capsule / extra_name).write_text("extra\n", encoding="utf-8")

    verified = _run(
        "verify",
        str(capsule),
        cwd=tmp_path,
        environment_overrides={"PYTHONIOENCODING": "cp1252:strict"},
    )

    assert verified.returncode == 2
    assert "Traceback" not in verified.stderr
    result = json.loads(verified.stdout)
    assert result["error_code"] == "UNDECLARED_FILE"
    assert result["errors"][0]["path"] == extra_name


def test_cli_json_output_handles_lone_surrogate(capsys) -> None:
    from verifiable_evidence_capsule.cli import _json_output

    _json_output({"value": "\ud800"})

    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out == '{"value":"\\ud800"}\n'


def test_cli_subprocess_emits_platform_independent_lf_bytes(tmp_path: Path) -> None:
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "verifiable_evidence_capsule.cli",
            "verify",
            str(tmp_path / "missing"),
        ],
        cwd=Path(__file__).parents[1],
        env={
            **os.environ,
            "PYTHONPATH": str(Path(__file__).parents[1] / "src"),
        },
        check=False,
        capture_output=True,
    )

    assert completed.returncode == 2
    assert completed.stderr == b""
    assert completed.stdout.endswith(b"\n")
    assert not completed.stdout.endswith(b"\r\n")
    assert completed.stdout.count(b"\n") == 1


def test_cli_version_matches_release() -> None:
    completed = _run("--version", cwd=Path.cwd())

    assert completed.returncode == 0
    assert completed.stdout.strip() == "vec 0.2.0"


def test_cli_argument_errors_are_machine_readable_json(tmp_path: Path) -> None:
    completed = _run("verify", cwd=tmp_path)

    assert completed.returncode == 2
    assert completed.stderr == ""
    result = json.loads(completed.stdout)
    assert result["format"] == "VEC_COMMAND_ERROR_V1"
    assert result["error_code"] == "COMMAND_INPUT_ERROR"
    assert "required" in result["errors"][0]["message"]


def test_cli_ecv_profile_receipt_and_replay(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    profile = evidence / "ecv"
    profile.mkdir(parents=True)
    document = {
        "claim": {
            "kind": "unique-solution",
            "matrix": [["1"]],
            "rhs": ["2"],
            "solution": ["2"],
        },
        "domain": "rational-linear-system",
        "spec": "ECV/1",
    }
    result = {
        "claim_kind": "unique-solution",
        "derived": {"solution": ["2"]},
        "domain": "rational-linear-system",
        "errors": [],
        "format": "ECV_RESULT_V1",
        "spec": "ECV/1",
        "verdict": "EXACTLY_VERIFIED_IN_DOMAIN",
    }
    (profile / "input.json").write_bytes(
        (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    )
    (profile / "result.json").write_bytes(
        (json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
    )
    checker = profile / "checker.py"
    checker.write_text(
        "import json,sys\n"
        f"RESULT={result!r}\n"
        "sys.stdout.buffer.write((json.dumps(RESULT,ensure_ascii=True,sort_keys=True,"
        "separators=(',',':'))+'\\n').encode('ascii'))\n",
        encoding="ascii",
        newline="\n",
    )
    receipt = _run(
        "ecv-profile",
        "receipt",
        str(evidence),
        "--input",
        "ecv/input.json",
        "--result",
        "ecv/result.json",
        "--checker",
        "ecv/checker.py",
        "--checker-declared-version",
        "test-checker-1",
        cwd=tmp_path,
    )
    capsule = tmp_path / "capsule"
    built = _run("build", str(evidence), str(capsule), cwd=tmp_path)
    root = json.loads(built.stdout)["root"]

    replay = _run(
        "ecv-profile",
        "verify",
        "--checker",
        str(checker),
        "--expected-root",
        root,
        str(capsule),
        "--",
        sys.executable,
        "{checker}",
        "{input}",
        cwd=tmp_path,
    )

    assert receipt.returncode == 0
    assert json.loads(receipt.stdout)["format"] == "VEC_ECV_PROFILE_V1"
    assert replay.returncode == 0
    assert json.loads(replay.stdout)["profile"] == "VALID"


def test_cli_ecv_profile_invalid_replay_exits_two(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "payload.txt").write_text("no profile\n", encoding="ascii")
    capsule = tmp_path / "capsule"
    build = _run("build", str(evidence), str(capsule), cwd=tmp_path)
    assert build.returncode == 0
    checker = tmp_path / "checker.py"
    checker.write_text("pass\n", encoding="ascii")

    replay = _run(
        "ecv-profile",
        "verify",
        "--checker",
        str(checker),
        str(capsule),
        "--",
        sys.executable,
        "{checker}",
        "{input}",
        cwd=tmp_path,
    )

    assert replay.returncode == 2
    result = json.loads(replay.stdout)
    assert result["integrity"] == "VALID"
    assert result["profile"] == "INVALID"


def test_cli_exports_unsigned_intoto_statement_only_for_valid_capsule(tmp_path: Path) -> None:
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "payload.txt").write_text("bounded\n", encoding="ascii")
    capsule = tmp_path / "capsule"
    built = _run("build", str(evidence), str(capsule), cwd=tmp_path)
    root = json.loads(built.stdout)["root"]

    exported = _run(
        "export-intoto",
        str(capsule),
        "--expected-root",
        root,
        cwd=tmp_path,
    )
    (capsule / "evidence" / "payload.txt").write_text("tampered\n", encoding="ascii")
    blocked = _run("export-intoto", str(capsule), cwd=tmp_path)

    assert exported.returncode == 0
    statement = json.loads(exported.stdout)
    assert statement["_type"] == "https://in-toto.io/Statement/v1"
    assert statement["predicate"]["integrity"] == "VALID"
    assert blocked.returncode == 2
    assert json.loads(blocked.stdout)["status"] == "BLOCKED"
