# Contributing

Thanks for helping improve Verifiable Evidence Capsule.

## Before opening a change

Use a normal GitHub issue for bugs, feature proposals, or format questions. Do not open a public issue for a vulnerability; follow [SECURITY.md](SECURITY.md).

Changes to the VEC format need a concrete interoperability or security reason. A new field, operator, algorithm, or status is a protocol change, not a cosmetic refactor. V1 verifiers intentionally reject unknown contracts.

## Development setup

VEC supports Python 3.10 and newer.

```bash
python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows PowerShell
# .venv\Scripts\Activate.ps1

python -m pip install -e ".[dev]"
```

Run the local gates:

```bash
ruff format --check src tests tools
ruff check src tests tools
pytest
python -m build
```

## Test-first changes

For a behavior change or bug fix:

1. add a focused test that fails for the expected reason;
2. make the smallest implementation change that passes it;
3. run the full suite;
4. add or update a negative fixture when the change affects verification or security.

Changes to `VEC_ECV_PROFILE_V1` or the in-toto predicate require their own specification update and adversarial binding/replay tests. Do not silently widen `VEC_MANIFEST_V1`.

Tests should exercise public behavior rather than internal call counts. Security tests should build a self-consistent malicious capsule when an earlier integrity layer would otherwise mask the condition under test.

## Claims and documentation

Use the same epistemic boundary as the verifier:

- `VALID` is byte-level and structural integrity;
- `SUPPORTED` is a predicate result over included JSON;
- neither status proves factual truth, authorship, or scientific validity.
- `profile: VALID` proves binding and replay agreement, not that an ECV claim is verified;
- an unsigned in-toto Statement is a mapping artifact, not an authenticated attestation.

Documentation and pull-request descriptions must not broaden those meanings.

## Pull requests

A pull request should include:

- a short description of the observable change;
- the threat or use case it addresses;
- tests for acceptance and rejection paths;
- specification updates if the wire contract changes;
- confirmation that no runtime dependency was added, or a clear justification if one is necessary.

Keep changes scoped. Avoid unrelated formatting, renames, or generated artifacts.

By contributing, you agree that your contribution is licensed under the MIT License in this repository.
