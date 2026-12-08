# Formal Verification & Code Refinement Map

This document maps the machine-checked **Z3 SMT** proofs ([invariants.smt2](invariants.smt2)) and **TLA+ / TLC 2.19** model ([EuroFactotum.tla](EuroFactotum.tla)) directly to the executable Go (`secstorechain`) and C#/.NET 10 (`EuroFactotum.Core`) implementations.

## 1. Z3 SMT Proofs (All 5 Proved — `unsat` under negation)

| Proof | Scope | Concrete Code Refined | Result |
|---|---|---|---|
| `HybridPqSoundness` | BSI TR-02102 composite verification (`Ed25519 ∧ ML-DSA-65`) | `secstorechain/app/hybrid_pq.go` (`HybridVerify`), `EuroFactotum.Core/Crypto/HybridIdentity.cs` (`Verify`) | **PROVED** (27 ms) |
| `SdJwtNonLeakage` | eIDAS 2.0 selective disclosure non-leakage & issuer integrity | `EuroFactotum.Core/Credentials/SdJwtWallet.cs` (`Present`, `VerifyPresentation`) | **PROVED** (20 ms) |
| `FactotumNoKeyLeak` | Disjointness of capability & private key namespaces | `EuroFactotum.Core/Factotum/FactotumAgent.cs` (`Read`, `Write`, `RejectPrivatePath`) | **PROVED** (9 ms) |
| `Uint32CasTotalOrder` | Exact Go `uint32` bitvector `(epoch, revision)` CAS irreflexivity, asymmetry, transitivity, & `0xFFFFFFFF` boundary | `secstorechain/app/app.go:223` (`tx.Epoch < ce \|\| (tx.Epoch == ce && tx.Revision <= cr)`) | **PROVED** (32 ms) |
| `FactotumWhitelistStrings` | Z3 String Theory proof over all strings `p : String` against exact 5-path `switch` whitelist | `EuroFactotum.Core/Factotum/FactotumAgent.cs:99-170` | **PROVED** (15 ms) |

## 2. TLA+ State Machine Refinement (`EuroFactotum.tla`, TLC 2.19)

Exhaustive BFS: **701 states generated, 231 distinct states, depth 11, 0 errors**.

| TLA+ Variable / Invariant | Concrete Implementation Mapping | Verified By |
|---|---|---|
| `epoch`, `revision`, `MonotonicCAS` | `Record.Epoch`, `Record.Revision` in `secstorechain/app/app.go` & `did.go` | TLC + `TestDIDStaleCAS` + Z3 `Uint32CasTotalOrder` |
| `activeKey`, `retiredKeys`, `OldKeyCannotActAfterRotation` | `did_rotate` active hybrid pubkey check in `secstorechain/app/did.go` | TLC + `TestDIDRotateRejectsOldKey` |
| `revoked`, `RevokedNeverUnrevokes`, `RevokedFreezesDidState` | `DIDDocument.Revoked` guard in `secstorechain/app/did.go` | TLC + `TestDIDRevoke` |
| `auditCount`, `keyLeaked`, `PrivateKeyNeverLeaked` | `FactotumAgent._trace`, `Read`, `Write` in `FactotumAgent.cs` | TLC + `TlaRefinementTests` + Z3 `FactotumWhitelistStrings` |

## 3. Machine-Verified Executable Dafny 4.11 (`EuroFactotum.dfy`)

`dafny verify specs/EuroFactotum.dfy` — **17 verified, 0 errors** (compiles directly to C# via `dafny translate cs` and Go via `dafny translate go`):
- `uint32` (`{:nativeType "uint"}`) exact CAS comparator (`CasAccept`) + `LemmaCasIrreflexive`, `LemmaCasAsymmetric`, `LemmaCasTransitive`
- BSI TR-02102 `HybridVerify` + `LemmaHybridUnforgeable`
- Verified `DidRecord` class (`DidPut`, `DidRotate`, `DidRevoke`) preserving `Valid()`, monotonic CAS, retired-key exclusion, and irreversible revocation
- Verified `SelectDisclosures` eIDAS 2.0 SD-JWT filter proving zero hidden-claim leakage
- Verified `IsAllowedReadPath` / `IsAllowedWritePath` + `LemmaPrivatePathsNeverAllowed`

## 4. Re-running All Verification Layers

```bash
# 1. Dafny 4.11 executable proof verification (17 verified, 0 errors)
dafny verify specs/EuroFactotum.dfy

# 2. TLA+ exhaustive model check (TLC 2.19)
cd specs && java -cp ~/.cache/z3-tla-mcp/tla2tools.jar tlc2.TLC -deadlock -cleanup -config EuroFactotum.cfg EuroFactotum.tla

# 3. C#/.NET 10 unit + TLA+ trace-refinement tests (71/71 pass)
dotnet run --project tests/EuroFactotum.Tests/EuroFactotum.Tests.csproj

# 4. Go 1.26 secstorechain Hybrid-PQ + did:9mint tests (27/27 pass)
cd ../secstorechain && go test -v ./...
```
