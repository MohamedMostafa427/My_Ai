# Proof Assistant & Formal Verification Security

`generic-methodologies-and-resources/proof-assistant-formal-verification-security.md` · **recon** · [raw HackTricks page](../../../knowledge/raw/generic-methodologies-and-resources/proof-assistant-formal-verification-security.md)

> Attack/audit methodology for proof assistants (Lean): differentially evaluate the same closed term through logical vs native/compiled paths, exploit any mismatch to derive False (then prove anything), and audit the expanded trusted computing base with #print axioms and external checkers.

## Fire when you see (fingerprints)
- Target is a Lean (or other proof-assistant) codebase / formally-verified claim
- A proof relies on native_decide, decide +native, bv_decide, @[implemented_by], FFI, or compiler intrinsics
- You must validate an untrusted or hostile proof rather than trust editor checkmarks / a successful build
- Security-critical theorem whose integrity depends on compiled execution entering the logic via an axiom


## Detection
- Prioritize primitives whose executable (compiled) implementation differs from their logical model: compiler intrinsics, FFI, runtime overrides, @[implemented_by] definitions
- Differentially evaluate the SAME closed term through logical reduction and compiled/native path; treat any value/exception/termination mismatch as a security finding
- Boundary-value classes: indexes around 0/length/machine-word-limit/2^63+; zero/one-byte ranges; start=end, start>end, far-beyond positions; empty vs non-empty, multibyte, invalid boundaries, truncating arithmetic; heap-backed values with native ownership/borrowing absent from logical model
- Audit the TCB: run #print axioms on each security-critical theorem; _native names = native-eval dependency, sorryAx = incomplete proof, nonstandard names = custom axioms
- Source review grep for native decision procedures / escape hatches, then confirm with #print axioms (deps may be indirect/generated)
- Triage layers: (1) statement integrity, (2) proof dependencies/unexpected axioms, (3) kernel replay via lean4checker, (4) hostile-proof validation in sandbox via lake comparator + external checkers


## Exploitation
- Core exploit: if logical eval proves E=A and trusted native eval proves E=B with A,B observably distinct, transitivity yields A=B -> False; then False.elim (explosion) proves any target proposition -- kernel need not have a wrong reduction rule, the failure is a compiler-backed result entering the logic via an axiom
- Concrete case: String.Pos.Raw.extract -- vulnerable native code returned the original string for an enormous one-byte range while definitional reduction returned empty string (semantic mismatch, fixed separately from the related use-after-free)
- Validation defense: lean4checker --fresh replays declarations from .olean (but trusts .olean structural correctness and running untrusted meta-code can compromise the checker)
- For high-risk proofs use comparator: exports proof outside sandbox, checks statement against trusted challenge, replays through independently-implemented checkers -- implementation diversity reduces single-defect validation


## Payloads
```
#print axioms targetTheorem
rg -n 'native_decide|decide\s+\+native|bv_decide|sorry|axiom' .
lean4checker --fresh <Module>   (after lake build)
lake comparator   (hostile-proof validation with external checkers)
Lean PoC: def value : String := "non-empty" / def startPos : String.Pos.Raw := ⟨2^63⟩ / def endPos := ⟨2^63 + 1⟩ ; example : False := by have logical : ...extract value startPos endPos = "" := rfl ; have native : ... = value := by native_decide ; exact (by decide) (logical.symm.trans native)
Generated native-axiom signature to look for: targetTheorem._native.native_decide.ax_1_1
```


## Tools
- Lean 4
- native_decide / decide +native / bv_decide
- #print axioms
- ripgrep (rg)
- lake build
- lean4checker
- lake comparator
- sorryAx
- @[implemented_by]


## Notes
- This is an auditing/formal-verification-security methodology, not a web vuln -- not applicable to a typical web engagement surface (no Lean/proof-assistant assets)
- Key principle: a proof is only as strong as every component allowed to contribute trusted results; native decision procedures enlarge the TCB (compiler + native-implemented definitions become proof-integrity-relevant)
- Do NOT rely on editor checkmarks or a successful build to validate an untrusted proof
- The semantic mismatch (model/runtime) was distinct from and fixed separately from the memory-safety (use-after-free) defect in the same primitive

