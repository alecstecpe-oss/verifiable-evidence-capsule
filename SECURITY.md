# Security policy

## Supported versions

VEC is currently alpha software.

| Version | Security fixes |
|---|---|
| 0.2.x | Yes |
| 0.1.x | Yes |
| Earlier | No |

## Report a vulnerability

Use GitHub's private vulnerability reporting page:

<https://github.com/alecstecpe-oss/verifiable-evidence-capsule/security/advisories/new>

If GitHub does not show the private report form, open a public issue containing no vulnerability details and ask the maintainer to establish a private channel.

Include:

- the VEC and Python versions;
- the operating system and filesystem;
- a minimal capsule or script that reproduces the issue;
- the expected and observed result;
- whether the issue requires concurrent filesystem access or elevated link privileges.

Do not include secrets or personal data in the report. Please avoid publishing an exploit before a fix and advisory are available.

## Security boundary

VEC v0.2 checks byte integrity, file inventory, path confinement, strict JSON, Merkle consistency, claim-registry integrity, and optional equality with an external root pin. Its optional ECV profile additionally binds checker/input/result bytes and exact replay output.

It does not provide:

- signatures or publisher authentication;
- trusted timestamps;
- proof that evidence is factually or scientifically valid;
- confidentiality;
- total-byte, file-count, depth, or JSON-complexity quotas for hostile inputs;
- protection against concurrent mutation of the capsule directory.
- a sandbox for caller-selected ECV checkers;
- signatures or authentication for exported in-toto Statements.

Read [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) before using VEC in a security-sensitive workflow.
