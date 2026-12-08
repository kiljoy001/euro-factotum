# EuroFactotum

A sovereign, tokenless, hybrid post-quantum identity stack built around **BSI TR-02102** cryptography, **eIDAS 2.0-style SD-JWT** selective disclosure, a **Plan 9 Factotum** capability firewall, and **9mint** BFT settlement over HTTPS and the **Yggdrasil (`200::/7`)** mesh.

- **Live zero-install browser demo (WebAssembly + Fog 9P2000):** https://scottjguyton.dev/euro-social/
- **Live 6-node `euro-9mint-1` BFT cluster status:** https://scottjguyton.dev/9mint/status · https://halatha.rentonsoftworks.com/9mint/status
- **Executive brief:** [docs/EUROPEAN-SOCIAL-BRIEF.md](docs/EUROPEAN-SOCIAL-BRIEF.md)
- **Formal verification & refinement report:** [specs/REFINEMENT.md](specs/REFINEMENT.md)
- **Companion BFT ledger & 9P2000 tools (Go, Linux & Plan 9 / 9front):** https://github.com/kiljoy001/secstorechain

## What is implemented

- **BSI TR-02102 Hybrid Post-Quantum Cryptography** (`src/EuroFactotum.Core/Crypto/`):
  - Signatures: **Ed25519 + ML-DSA-65** (FIPS 204), pure managed C# via BouncyCastle (runs natively in .NET 10 and browser WebAssembly).
  - Key Encapsulation: **X25519 + ML-KEM-768** (FIPS 203).
- **W3C `did:9mint` Documents** (`src/EuroFactotum.Core/Did/`):
  - Self-certifying tokenless identifiers derived from the hybrid public key fingerprint.
  - Binds ActivityPub (Mastodon), ATProto / Eurosky, Matrix, and dual-homed HTTPS + Yggdrasil (`200::/7`) endpoints under one RFC 8785 canonical hybrid signature.
- **eIDAS 2.0-style SD-JWT Selective Disclosure** (`src/EuroFactotum.Core/Credentials/`):
  - Per-claim salted SHA-256 digests (`_sd`); hidden claims are cryptographically omitted from presentations.
- **Plan 9 Factotum Capability Firewall** (`src/EuroFactotum.Core/Factotum/`):
  - Exposes only 5 capability files (`/did`, `/handles`, `/sign`, `/present`, `/trace`). Private key material is absent from the namespace — walking or opening any secret/private path is rejected and audited.
- **Portable Inferno DisVM Applet** (`appl/eurosocial.b` → `appl/eurosocial.dis`):
  - Limbo implementation tested on Inferno `emu` and portable to DisVM-Sharp.

## Formal Verification

All core safety invariants (hybrid signature conjunction, monotonic `(epoch, revision)` CAS, permanent revocation, Factotum namespace isolation, and SD-JWT selective disclosure soundness) are machine-checked across three tools:

| Tool | Artifact | Result |
|---|---|---|
| **Dafny 4.11** | [specs/EuroFactotum.dfy](specs/EuroFactotum.dfy) | 17 verified, 0 errors |
| **Z3 SMT** | [specs/invariants.smt2](specs/invariants.smt2) | 5/5 invariants proved (`unsat`) |
| **TLA+ TLC 2.19** | [specs/EuroFactotum.tla](specs/EuroFactotum.tla) | 701 states (231 distinct), depth 11, 0 errors |
| **Executable trace refinement** | [tests/EuroFactotum.Tests/TlaRefinementTests.cs](tests/EuroFactotum.Tests/TlaRefinementTests.cs) | 71/71 xUnit tests passing |

## Build & Test

Requires .NET 10 SDK:

```sh
dotnet build EuroFactotum.sln
dotnet run --project tests/EuroFactotum.Tests/EuroFactotum.Tests.csproj
```

## License

MIT — see [LICENSE](LICENSE).
