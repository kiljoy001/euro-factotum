; Z3 SMT-LIB2 Formal Invariants for EuroFactotum
; Verified via z3_tla MCP (all 3 goals proved: unsat under negation)
;
; 1. HybridPqSoundness: Under BSI TR-02102 composite verification (Ed25519 /\ ML-DSA-65),
;    breaking either classical or post-quantum alone cannot forge a hybrid signature.
; 2. SdJwtNonLeakage: Under SHA-256 preimage resistance, unrevealed eIDAS 2.0 claims
;    never appear in presentations and every accepted claim was signed by the issuer.
; 3. FactotumNoKeyLeak: Private key paths are disjoint from allowed Factotum capability
;    paths (/did, /handles, /sign, /present, /trace), so private keys are never exposed.

(push)
(declare-const quantum_breaks_ed25519 Bool)
(declare-const algebra_breaks_mldsa65 Bool)
(declare-const ed25519_genuine Bool)
(declare-const mldsa65_genuine Bool)
(declare-const ed25519_verifies Bool)
(declare-const mldsa65_verifies Bool)
(declare-const hybrid_verifies Bool)
(assert (= hybrid_verifies (and ed25519_verifies mldsa65_verifies)))
(assert (= ed25519_verifies (or ed25519_genuine quantum_breaks_ed25519)))
(assert (= mldsa65_verifies (or mldsa65_genuine algebra_breaks_mldsa65)))
(assert (not ed25519_genuine))
(assert (not mldsa65_genuine))
(assert (not (and quantum_breaks_ed25519 algebra_breaks_mldsa65)))
(assert hybrid_verifies) ; negation of goal
(check-sat) ; expected: unsat
(pop)

(push)
(declare-sort Claim)
(declare-fun in_credential (Claim) Bool)
(declare-fun issuer_signed_hash (Claim) Bool)
(declare-fun holder_reveals (Claim) Bool)
(declare-fun in_presentation (Claim) Bool)
(declare-fun verifier_accepts (Claim) Bool)
(assert (forall ((c Claim)) (= (issuer_signed_hash c) (in_credential c))))
(assert (forall ((c Claim)) (= (in_presentation c) (and (in_credential c) (holder_reveals c)))))
(assert (forall ((c Claim)) (= (verifier_accepts c) (and (in_presentation c) (issuer_signed_hash c)))))
(assert (not (forall ((c Claim)) (and (=> (verifier_accepts c) (in_credential c)) (=> (not (holder_reveals c)) (and (not (in_presentation c)) (not (verifier_accepts c))))))))
(check-sat) ; expected: unsat
(pop)

(push)
(declare-sort Path)
(declare-fun is_private (Path) Bool)
(declare-fun is_allowed_cap (Path) Bool)
(declare-fun can_read (Path) Bool)
(declare-fun can_write (Path) Bool)
(declare-fun key_exposed (Path) Bool)
(assert (forall ((p Path)) (not (and (is_private p) (is_allowed_cap p)))))
(assert (forall ((p Path)) (=> (can_read p) (is_allowed_cap p))))
(assert (forall ((p Path)) (=> (can_write p) (is_allowed_cap p))))
(assert (forall ((p Path)) (= (key_exposed p) (and (is_private p) (can_read p)))))
(assert (not (forall ((p Path)) (and (=> (is_private p) (and (not (can_read p)) (not (can_write p)))) (not (key_exposed p))))))
(check-sat) ; expected: unsat
(pop)

; 4. Uint32CasTotalOrder: Code-exact Go uint32 bitvector proof of secstorechain/app/app.go:223
(push)
(define-fun cas_accept ((ce (_ BitVec 32)) (cr (_ BitVec 32)) (e (_ BitVec 32)) (r (_ BitVec 32))) Bool
  (not (or (bvult e ce) (and (= e ce) (bvule r cr)))))
(declare-const e0 (_ BitVec 32)) (declare-const r0 (_ BitVec 32))
(declare-const e1 (_ BitVec 32)) (declare-const r1 (_ BitVec 32))
(declare-const e2 (_ BitVec 32)) (declare-const r2 (_ BitVec 32))
(assert (not (and
  (not (cas_accept e0 r0 e0 r0))
  (=> (cas_accept e0 r0 e1 r1) (not (cas_accept e1 r1 e0 r0)))
  (=> (and (cas_accept e0 r0 e1 r1) (cas_accept e1 r1 e2 r2)) (cas_accept e0 r0 e2 r2))
  (not (cas_accept #xffffffff #xffffffff e0 r0)))))
(check-sat) ; expected: unsat
(pop)

; 5. FactotumWhitelistStrings: Code-exact Z3 String Theory proof of FactotumAgent.cs:99-170
(push)
(declare-const p String)
(define-fun read_arm ((s String)) Bool
  (or (= s "/did") (= s "/handles") (= s "/sign") (= s "/present") (= s "/trace")))
(define-fun write_arm ((s String)) Bool
  (or (= s "/sign") (= s "/present")))
(define-fun sensitive_or_traversal ((s String)) Bool
  (or (str.contains s "private") (str.contains s "key") (str.contains s "seed")
      (str.contains s "secret") (str.contains s "mldsa") (str.contains s "ed25519")
      (str.contains s "..")))
(assert (not (=> (sensitive_or_traversal p) (and (not (read_arm p)) (not (write_arm p))))))
(check-sat) ; expected: unsat
(pop)
