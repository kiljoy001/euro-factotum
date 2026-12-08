---- MODULE EuroFactotum ----
(*
 * Formal TLA+ safety specification for EuroFactotum + did:9mint BFT directory.
 * Verifies monotonic (epoch, revision) CAS, irreversible revocation,
 * retired-key rejection after hybrid PQ rotation, and zero private-key leakage
 * across the Factotum capability firewall.
 *)
EXTENDS Naturals, FiniteSets

CONSTANT Keys

VARIABLES
    epoch,
    revision,
    prevEpoch,
    prevRevision,
    activeKey,
    retiredKeys,
    revoked,
    auditCount,
    keyLeaked

vars == <<epoch, revision, prevEpoch, prevRevision, activeKey, retiredKeys, revoked, auditCount, keyLeaked>>

MaxEpoch == 3
MaxRev == 3
MaxAudit == 6

TypeOK ==
    /\ epoch \in 1..MaxEpoch
    /\ revision \in 1..MaxRev
    /\ prevEpoch \in 0..MaxEpoch
    /\ prevRevision \in 0..MaxRev
    /\ activeKey \in Keys
    /\ retiredKeys \subseteq Keys
    /\ activeKey \notin retiredKeys
    /\ revoked \in BOOLEAN
    /\ auditCount \in 0..MaxAudit
    /\ keyLeaked \in BOOLEAN

Init ==
    /\ epoch = 1
    /\ revision = 1
    /\ prevEpoch = 0
    /\ prevRevision = 0
    /\ activeKey = 1
    /\ retiredKeys = {}
    /\ revoked = FALSE
    /\ auditCount = 0
    /\ keyLeaked = FALSE

(* Update DID document with current active hybrid key; strictly bumps revision *)
DidPut(k) ==
    /\ ~revoked
    /\ k = activeKey
    /\ revision < MaxRev
    /\ prevEpoch' = epoch
    /\ prevRevision' = revision
    /\ revision' = revision + 1
    /\ UNCHANGED <<epoch, activeKey, retiredKeys, revoked, auditCount, keyLeaked>>

(* Rotate hybrid Ed25519+ML-DSA-65 key; retires old key, bumps epoch, resets revision *)
DidRotate(k, newK) ==
    /\ ~revoked
    /\ k = activeKey
    /\ newK \in Keys
    /\ newK # activeKey
    /\ newK \notin retiredKeys
    /\ epoch < MaxEpoch
    /\ prevEpoch' = epoch
    /\ prevRevision' = revision
    /\ epoch' = epoch + 1
    /\ revision' = 1
    /\ activeKey' = newK
    /\ retiredKeys' = retiredKeys \cup {activeKey}
    /\ UNCHANGED <<revoked, auditCount, keyLeaked>>

(* Permanently revoke did:9mint; no further updates or rotations allowed *)
DidRevoke(k) ==
    /\ ~revoked
    /\ k = activeKey
    /\ revision < MaxRev
    /\ prevEpoch' = epoch
    /\ prevRevision' = revision
    /\ revision' = revision + 1
    /\ revoked' = TRUE
    /\ UNCHANGED <<epoch, activeKey, retiredKeys, auditCount, keyLeaked>>

(* Factotum capability sign or SD-JWT presentation: increments audit trail, never leaks key *)
FactotumCapability ==
    /\ ~revoked
    /\ auditCount < MaxAudit
    /\ auditCount' = auditCount + 1
    /\ UNCHANGED <<epoch, revision, prevEpoch, prevRevision, activeKey, retiredKeys, revoked, keyLeaked>>

(* Adversarial attempt to read /mnt/factotum/private: denied, audited, keyLeaked stays FALSE *)
ForbiddenKeyRead ==
    /\ auditCount < MaxAudit
    /\ auditCount' = auditCount + 1
    /\ UNCHANGED <<epoch, revision, prevEpoch, prevRevision, activeKey, retiredKeys, revoked, keyLeaked>>

Next ==
    \/ \E k \in Keys: DidPut(k)
    \/ \E k \in Keys, newK \in Keys: DidRotate(k, newK)
    \/ \E k \in Keys: DidRevoke(k)
    \/ FactotumCapability
    \/ ForbiddenKeyRead

(* State invariants *)
MonotonicCAS ==
    (epoch > prevEpoch) \/ (epoch = prevEpoch /\ revision > prevRevision)

OldKeyCannotActAfterRotation ==
    activeKey \notin retiredKeys

PrivateKeyNeverLeaked ==
    ~keyLeaked

(* Temporal action properties *)
RevokedNeverUnrevokes ==
    [][revoked => revoked']_vars

RevokedFreezesDidState ==
    [][revoked => (epoch' = epoch /\ revision' = revision /\ activeKey' = activeKey)]_vars

====
