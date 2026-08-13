from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from . import __version__
from .core import _strict_json_loads, build_capsule, verify_capsule


class _MachineReadableArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise ValueError(f"invalid command arguments: {message}")


def _json_output(value: Any) -> None:
    print(json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")))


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
        else:
            result = verify_capsule(
                arguments.capsule,
                expected_root=arguments.expected_root,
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
    succeeded = result.get("status") == "BUILT" or result.get("integrity") == "VALID"
    return 0 if succeeded else 2


if __name__ == "__main__":
    raise SystemExit(main())
