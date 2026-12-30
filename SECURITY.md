# Security Policy

## Supported Versions

| Version | Supported | Notes |
| :--- | :---: | :--- |
| `0.2.x` | ✅ | Current release on crates.io (`picket` and `picket-core`) |
| `0.1.0` | ❌ | Yanked; superseded by `0.2.0` |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately using one of these channels:

1. **GitHub Private Vulnerability Reporting (preferred):**  
   https://github.com/senthil1216/picket-core/security/advisories/new
2. **Email:**  
   `mail@senthilsiva.com`

Please include:
- A clear description of the vulnerability and affected crate/module (`picket` or `picket-core`).
- Minimal reproduction steps or a failing test case.
- Your assessment of impact relative to the documented trust boundary.

We aim to acknowledge reports within **72 hours** and coordinate a fix and advisory before public disclosure.

## Scope and Trust Boundary

Before reporting, please review the explicit security claims and non-goals in:
- [Picket Core Trust Boundary](crates/picket-core/README.md#trust-boundary-for-02)
- [Threat Model](docs/THREAT_MODEL.md)

In particular, **in-scope** vulnerabilities include:
- Any bypass allowing authority widening during attenuation or via crafted Biscuit blocks.
- Any path-canonicalization or symlink bypass allowing out-of-root read/write authorization.
- Any bypass of signature, root-key, expiry, or request-binding verification in `pep`.
- Any hash-chain integrity bypass or log-injection issue in `audit`.

**Out-of-scope** for `0.2.x` (documented limitations):
- Compromise of the trusted host process or manifest provenance.
- Concurrent filesystem races (TOCTOU) between authorization and host file open.
- Actions executed inside an allowlisted subprocess/interpreter (requires OS containment).
- Replay of an identical request + nonce (caller owns replay prevention).
