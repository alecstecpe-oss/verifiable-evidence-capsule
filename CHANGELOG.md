# Changelog

All notable changes will be documented in this file.

The project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-08-13

### Added

- add `VEC_ECV_PROFILE_V1` for byte-binding and exact replay of ECV input, result, and externally selected checker artifacts;
- add unsigned in-toto Statement v1 export after successful VEC verification;
- add an interoperability map for BagIt, RO-Crate, in-toto, Sigstore, and ECV;
- add a reusable composite GitHub Action requiring an external VEC root pin.

### Security

- require caller-supplied ECV replay commands with exact `{checker}` and `{input}` placeholders; never load commands from the capsule;
- require the external checker bytes to equal the checker artifact committed by the VEC profile before execution;
- distinguish checker `declared_version` metadata from the verified artifact digest;
- emit platform-independent LF bytes from the CLI on Windows and POSIX;
- reject JSON arrays/objects nested deeper than 256 levels before parsing;
- fail closed on unsafe paths inside a valid, recomputed ECV profile receipt instead of leaking a verifier exception;
- reject mismatched distribution filenames and contaminated release-output directories.

### Changed

- retain `VEC_MANIFEST_V1`; all new capabilities are optional profiles/tooling and do not widen the capsule wire format;
- label in-toto output explicitly as unsigned and outside VEC's identity/signature authority.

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
