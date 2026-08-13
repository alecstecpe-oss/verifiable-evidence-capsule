from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from . import __version__
from .core import _strict_json_loads, build_capsule, verify_capsule
from .ecv_profile import verify_ecv_profile, write_ecv_receipt
from .intoto import export_intoto_statement


class _MachineReadableArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise ValueError(f"invalid command arguments: {message}")


def _json_output(value: Any) -> None:
    encoded = (
        json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode("ascii")
        + b"\n"
    )
    output = getattr(sys.stdout, "buffer", None)
    if output is None:
        sys.stdout.write(encoded.decode("ascii"))
    else:
        output.write(encoded)
        output.flush()


def _load_claims(path: Path | None) -> list[dict[str, Any]]:
    if path is None:
        return []
    value = _strict_json_loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise ValueError("claims file must contain a JSON array of objects")
    return value


def _parser() -> argparse.ArgumentParser:
    parser = _MachineReadableArgumentParser(
        prog="vec",
        description="Build and verify deterministic evidence capsules.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    build = commands.add_parser("build", help="build a capsule from an evidence directory")
    build.add_argument("evidence", type=Path)
    build.add_argument("capsule", type=Path)
    build.add_argument("--claims", type=Path)

    verify = commands.add_parser("verify", help="verify a capsule offline")
    verify.add_argument("capsule", type=Path)
    verify.add_argument("--expected-root")

    profile = commands.add_parser(
        "ecv-profile",
        help="bind or replay an Exact Claim Verifier receipt",
    )
    profile_commands = profile.add_subparsers(dest="profile_command", required=True)
    receipt = profile_commands.add_parser(
        "receipt",
        help="write a canonical ECV receipt into an evidence tree",
    )
    receipt.add_argument("evidence", type=Path)
    receipt.add_argument("--input", required=True)
    receipt.add_argument("--result", required=True)
    receipt.add_argument("--checker", required=True)
    receipt.add_argument("--checker-declared-version", required=True)
    profile_verify = profile_commands.add_parser(
        "verify",
        help="verify capsule integrity and replay its bound ECV result",
    )
    profile_verify.add_argument("capsule", type=Path)
    profile_verify.add_argument("--checker", type=Path, required=True)
    profile_verify.add_argument("--expected-root")
    profile_verify.add_argument("--timeout-seconds", type=int, default=60)
    profile_verify.add_argument("replay_command", nargs=argparse.REMAINDER)

    export_intoto = commands.add_parser(
        "export-intoto",
        help="export an unsigned in-toto Statement from a verified capsule",
    )
    export_intoto.add_argument("capsule", type=Path)
    export_intoto.add_argument("--expected-root")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    try:
        arguments = _parser().parse_args(argv)
        if arguments.command == "build":
            result = build_capsule(
                arguments.evidence,
                arguments.capsule,
                claims=_load_claims(arguments.claims),
            )
        elif arguments.command == "verify":
            result = verify_capsule(
                arguments.capsule,
                expected_root=arguments.expected_root,
            )
        elif arguments.command == "export-intoto":
            result = export_intoto_statement(
                arguments.capsule,
                expected_root=arguments.expected_root,
            )
        elif arguments.profile_command == "receipt":
            result = write_ecv_receipt(
                arguments.evidence,
                input_path=arguments.input,
                result_path=arguments.result,
                checker_path=arguments.checker,
                checker_version=arguments.checker_declared_version,
            )
        else:
            replay_command = arguments.replay_command
            if replay_command[:1] == ["--"]:
                replay_command = replay_command[1:]
            result = verify_ecv_profile(
                arguments.capsule,
                checker_path=arguments.checker,
                command=replay_command,
                expected_root=arguments.expected_root,
                timeout_seconds=arguments.timeout_seconds,
            )
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as error:
        _json_output(
            {
                "format": "VEC_COMMAND_ERROR_V1",
                "integrity": "INVALID",
                "error_code": "COMMAND_INPUT_ERROR",
                "errors": [{"code": "COMMAND_INPUT_ERROR", "message": str(error)}],
            }
        )
        return 2
    _json_output(result)
    succeeded = (
        result.get("status") == "BUILT"
        or result.get("_type") == "https://in-toto.io/Statement/v1"
        or result.get("format") == "VEC_ECV_PROFILE_V1"
        or result.get("integrity") == "VALID"
        and result.get("profile", "VALID") == "VALID"
    )
    return 0 if succeeded else 2


if __name__ == "__main__":
    raise SystemExit(main())
