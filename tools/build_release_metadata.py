from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
from pathlib import Path

COMMIT_PATTERN = re.compile(r"^[0-9a-f]{40}$")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def build_release_metadata(
    dist_dir: Path,
    output_dir: Path,
    *,
    version: str,
    tag: str,
    commit: str,
    example_root: str,
) -> tuple[Path, Path]:
    if tag != f"v{version}":
        raise ValueError(f"release tag {tag!r} does not match version {version!r}")
    if not COMMIT_PATTERN.fullmatch(commit):
        raise ValueError("commit must be a 40-character lowercase hexadecimal SHA")
    if not re.fullmatch(r"[0-9a-f]{64}", example_root):
        raise ValueError("example root must be a lowercase SHA-256 digest")

    distributions = sorted([*dist_dir.glob("*.whl"), *dist_dir.glob("*.tar.gz")])
    wheels = [path for path in distributions if path.suffix == ".whl"]
    sdists = [path for path in distributions if path.name.endswith(".tar.gz")]
    if len(wheels) != 1 or len(sdists) != 1:
        raise ValueError("dist_dir must contain exactly one wheel and one source distribution")
    expected_names = {
        f"verifiable_evidence_capsule-{version}-py3-none-any.whl",
        f"verifiable_evidence_capsule-{version}.tar.gz",
    }
    if {path.name for path in distributions} != expected_names:
        raise ValueError("distribution filenames do not match the declared VEC version")

    if output_dir.exists() and any(output_dir.iterdir()):
        raise ValueError("output_dir must be absent or empty")
    output_dir.mkdir(parents=True, exist_ok=True)
    artifacts: list[dict[str, str | int]] = []
    copied: list[Path] = []
    for source in distributions:
        target = output_dir / source.name
        if source.resolve() != target.resolve():
            shutil.copy2(source, target)
        artifacts.append(
            {
                "name": target.name,
                "sha256": _sha256(target),
                "size": target.stat().st_size,
            }
        )
        copied.append(target)

    statement = output_dir / "VEC_RELEASE_STATEMENT_V1.json"
    statement.write_text(
        json.dumps(
            {
                "artifacts": artifacts,
                "commit": commit,
                "example_roots": {"minimal-valid": example_root},
                "format": "VEC_RELEASE_STATEMENT_V1",
                "tag": tag,
                "version": version,
            },
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n",
        encoding="ascii",
        newline="\n",
    )

    checksums = output_dir / "SHA256SUMS.txt"
    subjects = sorted([*copied, statement], key=lambda path: path.name)
    checksums.write_text(
        "".join(f"{_sha256(path)}  {path.name}\n" for path in subjects),
        encoding="ascii",
        newline="\n",
    )
    return statement, checksums


def main() -> int:
    parser = argparse.ArgumentParser(description="Build deterministic VEC release metadata.")
    parser.add_argument("--dist-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--example-root", required=True)
    arguments = parser.parse_args()
    statement, checksums = build_release_metadata(
        arguments.dist_dir,
        arguments.output_dir,
        version=arguments.version,
        tag=arguments.tag,
        commit=arguments.commit,
        example_root=arguments.example_root,
    )
    print(statement)
    print(checksums)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
