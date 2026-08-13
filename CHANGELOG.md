# Changelog

All notable changes will be documented in this file.

The project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-08-13

### Security

- make CLI JSON output ASCII-safe and convert argument errors to JSON so command failures cannot escape the machine-readable protocol;
- reject literal backslashes in POSIX evidence filenames before any capsule output is promoted;
- build capsules in a sibling staging directory and publish them only after every file and control record is complete;
- add a tag-triggered release workflow with exact artifact replay, basename checksums, build provenance attestations, and draft-first publication.

### Fixed

- define and enforce a portable VEC v1 limit of 640 decimal digits for JSON integers across Python 3.10-3.14;
- stream evidence copy and SHA-256 calculation instead of retaining all evidence bytes in memory;
- generate `SHA256SUMS.txt` entries that work when all release assets are downloaded into one directory;
- derive `vec --version` from the package version constant.

### Changed

- add `VEC_RELEASE_STATEMENT_V1.json`, binding the release version and commit to distribution digests and the committed example root;
- add regressions for cp1252 output, Unicode diagnostics, lone surrogates, oversized integers, POSIX backslash paths, staging cleanup, and release metadata.

## [0.1.0] - 2026-08-13

### Added

- deterministic directory-to-capsule builder;
- offline verifier with domain-separated SHA-256 Merkle trees;
- exact file inventory and external root pin support;
- bounded JSON claim predicates with `SUPPORTED`, `NOT_SUPPORTED`, and `BLOCKED` results;
- strict JSON, path confinement, and link/reparse rejection;
- committed positive and tampered examples;
- cross-platform automated tests and packaging metadata.
