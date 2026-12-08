# European.Social: sovereign identity for the European fediverse

**Technical brief for European.Social builders (Eurosky, Mastodon, Matrix, Danube Tech, Peergos) and NLnet / NGI0 reviewers.**

European.Social should not require a person to rent an identity from a platform. This stack makes the identity a hybrid key pair the user controls, exposes only the capabilities an application needs, and keeps private keys outside every application. It uses W3C DID Core, RFC 9901 SD-JWT, FIPS 204, FIPS 203 and the Plan 9 Factotum capability model. The same identity works across ActivityPub, ATProto and Matrix without a Big Tech OAuth dependency.

## 1. Hybrid post-quantum cryptography

Signatures are **Ed25519 + ML-DSA-65 (FIPS 204)**; key agreement is **X25519 + ML-KEM-768 (FIPS 203)**. A hybrid signature verifies only if both components pass over one domain-separated message. Vault keys are wrapped from both KEM secrets with HKDF-SHA256 and AES-256-GCM. This is the hybrid transition construction in BSI TR-02102-1 and ANSSI guidance: the classical component keeps interoperability, the post-quantum component removes harvest-now-decrypt-later risk. Implementation and forgery/tamper tests are in `src/EuroFactotum.Core/Crypto/HybridIdentity.cs`.

## 2. Tokenless BFT DID and encrypted vault directory (`did:9mint` on `secstorechain`)

The self-certifying identifier is `base64url(SHA-256("EuroFactotum/HybridPublicKey/v1" || Ed25519 pub || ML-DSA-65 pub))`; the W3C document carries both verification methods, `alsoKnownAs` bindings, and dual-homed HTTPS / Yggdrasil endpoints. `secstorechain` orders and replicates **ciphertext only** over 9mint/Tendermint BFT. Writes are signed by an enrolled device key and applied with a monotonic `(epoch, revision)` compare-and-swap; DIDs support `put`, `rotate` and permanent `revoke` under the current hybrid key.

There are **zero tokens and zero gas**. The deployment model is a permissioned quorum of European civic operators (universities, libraries, cooperatives, NGOs), replacing the single-operator `plc.directory` trust point. The chain never sees a password or plaintext.

## 3. eIDAS 2.0 SD-JWT selective disclosure + Factotum capability isolation

Credentials are RFC 9901 SD-JWTs: each disclosable claim is salted, hashed into `_sd`, and omitted from the signed payload. A holder reveals only what the verifier may see — for example `age_over_18` and `eu_resident` without name, birth date or address. Issuer signatures use the hybrid scheme, so credentials remain verifiable after the post-quantum transition; this is the shape eIDAS 2.0 PID and QEAA presentations need.

Private keys never enter the app. A sandboxed app sees only capability files:

| Capability | Access | Purpose |
|---|---|---|
| `/mnt/factotum/did` | read-only | public DID document |
| `/mnt/factotum/handles` | read-only | bound Mastodon / Eurosky / Matrix handles |
| `/mnt/factotum/sign` | write request, read signature | protocol-bound hybrid signature |
| `/mnt/factotum/present` | write request, read presentation | selective disclosure |
| `/mnt/factotum/trace` | read-only | audit log of capability use |
| `/mnt/factotum/private` | denied | never resolves |

An app writes a JSON request and reads a JSON response. It cannot open the key, dump the seed, or obtain a reusable bearer token. XSS can misuse the capability the user granted, but cannot exfiltrate the key; there is no OAuth token to steal.

## 4. Yggdrasil encrypted mesh + portable DisVM applets

DID documents publish HTTPS and Yggdrasil `200::/7` endpoints. Yggdrasil provides an encrypted IPv6 overlay with cryptographic node addressing, so federation does not depend on DNS or public CA issuance. Social clients are Inferno DisVM applets: `appl/eurosocial.b` is standard Limbo (`sys.m`, `draw.m`) and compiles to `appl/eurosocial.dis`; the same bytecode runs in `emu` on Linux, Plan 9/9front and Inferno. It reads the DID and handles, obtains a hybrid ActivityPub signature, obtains a two-claim SD-JWT presentation, and confirms that `/mnt/factotum/private` is denied. No native code runs in the applet.

```
limbo -I $INFERNO/module -o appl/eurosocial.dis appl/eurosocial.b
```

## Integration surface

| Network | Binding | Flow |
|---|---|---|
| Mastodon / ActivityPub | `acct:user@domain` in `alsoKnownAs` | sign activities with `protocol=activitypub` |
| Eurosky / ATProto | `did:plc:...` binding, migration path to `did:9mint` | sign records with `protocol=atproto` |
| Matrix | `@user:domain` | sign events with `protocol=matrix`; federate over Yggdrasil |
| Danube Tech | DID resolution and eIDAS 2.0 credentials | resolve `did:9mint`, verify hybrid SD-JWT |
| Peergos | encrypted capability storage | hybrid-KEM wrapped vault directory |

## Status and NGI0 fit

Implemented and tested here: hybrid signatures and KEM, W3C DID documents, RFC 9901 issuance and verification, the Factotum agent, and `eurosocial.dis`. The companion `secstorechain` repository implements ciphertext-only vault and DID transactions over 9mint/Tendermint.

Open work is operational: quorum governance, HSM-backed issuer custody, Mastodon/Matrix adapters, and third-party review. NGI0 funding would take a working reference implementation to audited, deployable infrastructure for European civic operators.

Standards: W3C DID Core; RFC 9901; FIPS 204; FIPS 203; BSI TR-02102-1; eIDAS 2.0. No tokens, no gas, no proprietary identity provider.
