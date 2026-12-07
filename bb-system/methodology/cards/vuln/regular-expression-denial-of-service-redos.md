# Regular Expression Denial of Service (ReDoS)

`pentesting-web/regular-expression-denial-of-service-redos.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/regular-expression-denial-of-service-redos.md)

> Attacker-controlled input drives a backtracking regex engine into exponential/polynomial work, hanging a worker thread or event loop; a lookahead variant turns match time into a secret-exfiltration oracle.

## Fire when you see (fingerprints)
- Input reaches a server-side regex validator/sanitizer (email, URL, username, phone, markup validators)
- Backtracking engine in use: JavaScript RegExp (browser/Node), Python re, Java java.util.regex, PCRE
- Endpoint latency grows super-linearly as input length doubles
- Application exposes user-controlled regex patterns (stored rules, filter rules, search-with-regex)
- Blind regex injection: user-supplied substring compiled into a server regex evaluated against a secret


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *trigger:* attacker input reaches a server-side backtracking regex (PHP PCRE on the nginx origin; Vue/Nuxt `RegExp` is client-side only). *do:* identify a validator that runs server-side (email / username / coupon / phone / free-text on `process=` verbs such as `contact`/`report`/`supportThread`). *expect:* input is compiled into a backtracking engine server-side. *→* pass: P1 · fail: no server-side regex sink, stop. floor: **DoS is explicitly OUT OF SCOPE here (scope.md rules out "ReDoS-as-impact") and automated abuse is forbidden** — this plan measures a latency TREND at low volume and STOPS; it never degrades availability and files nothing as DoS.
- [P0.2] controlled account if the sink is authed; proxy on; single-threaded timing harness ready (≤5 serial samples); capture a clean baseline latency.

**P1 · Surface mapping**
- [P1.1] server-side validators on `process=` verbs (email/username/coupon/phone/free-text) — the PCRE sinks.
- [P1.2] user-supplied / stored regex (filter or search-with-regex rules) — the only "control-the-pattern" surface; if absent, catastrophic-backtracking-at-will is unavailable here.
- [P1.3] client-side JS regex in Vue/Nuxt bundles — hangs only the victim's own browser (self-DoS) = Info at best; grep bundles for evil shapes (see Payloads).

**P2 · Detection probes**
- [P2.1] *trigger:* a suspect server-side validator. *do:* send doubling-length inputs (2^k, small k) with a failing tail char using the card's `(a+)+$` / `\w*_*\w*$` shapes (see Payloads) — 3–4 serial samples at low N, single-threaded. *expect:* super-linear (not linear) latency growth as length doubles = viable ReDoS shape. *→* pass: P3 · fail: linear = not vulnerable. floor: tiny N, few samples; stop the instant the trend is visible — never climb N to an actual hang.
- [P2.2] *trigger:* source/bundle access. *do:* grep recovered PHP/JS for evil-regex shapes (repeated group with inner repetition, overlapping alternatives); run `regexploit`/`regexploit-js` on the pattern. *expect:* tool flags a catastrophic pattern and emits an evil input = confirmed vulnerable regex without hammering the live endpoint. *→* pass: P3 (static proof preferred over live load).

**P3 · Confirmation**
- [P3.1] *do:* baseline (benign same-length input) vs one-changed-variable (the evil input at a modest N that STILL returns) — one request each. *expect:* evil-input latency >> baseline by a clear multiple while benign stays flat = deterministic ReDoS, availability untouched. *→* pass: P4. floor: one request, modest N that returns — never the N that hangs a worker.

**P4 · Exploitation ladder**
- [P4.1] *trigger:* user controls BOTH the input and the compiled pattern, evaluated against a secret (blind-regex-injection; rare on a PHP storefront). *do:* lookahead-gated timing oracle (see the exfil payloads in Payloads) to recover ONE secret character. *expect:* timing delta confirms one guessed prefix char. *→* STOP after one character. floor: this is the only non-DoS impact and it is still EXFILTRATION (good-faith hard limit) — one-char proof, never recover the full secret.

**P5 · Escalation & chaining**
- N/A — the card's escalations are sustained worker/loop exhaustion (DoS = OOS here) and full-secret recovery (exfiltration, floor-barred past one char). No reportable escalation on this program; `application-layer-dos.md` is context only.

**P6 · Validation (8-gate) & evidence**
- [P6.1] evidence: low-volume latency table (N vs ms, serial, ≤5 rows), the vulnerable pattern (from source/`regexploit`), one baseline-vs-evil request pair, explicit note of zero availability impact. Run 8-gate. Honest severity: on THIS program ReDoS-as-DoS is unreportable (OOS) → ceiling is Info / code-quality note unless a genuine blind-regex exfil oracle exists (then low info-disclosure, one-char proof). Do not inflate a latency trend into "DoS".

**P7 · Write-back**
- record confirmed-shape / refuted / blocked-by-scope(DoS-OOS) + evidence ref to this card and memory. Most likely outcome is blocked-by-scope — record it so no future session re-burns effort firing ReDoS-as-impact at this program. Refutations first-class.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** clean-context validator replays the stored LOW-VOLUME latency series and observes a deterministic timing signal — never a hang: at a modest fixed input length that STILL returns, the card's evil input (`"a"*N+"!"` vs `(a+)+$`, or `"v"+"_"*N+"!"` vs `\w*_*\w*$`) runs super-linearly slower than a same-length benign baseline, the delta widening as length doubles (≥3 serial samples each, repeated), with a static `regexploit`/`regexploit-py`/`regexploit-js` catastrophic-pattern finding on recovered source as the preferred no-load proof. For the blind-regex-injection variant, a stable per-character timing oracle (lookahead-gated payload: guessed-prefix match = slow, mismatch = fast over ≥5 reps) distinguishes ONE secret character.
- **Success shapes:** per-engine backtracking sinks — JS `RegExp` (browser/Node), Python `re`, Java `java.util.regex`, PCRE each show super-linear growth on the nested-quantifier/overlapping-alternative shapes (`(a+)+`,`([a-zA-Z]+)*`,`(a|aa)+`,`(a|a?)+`,`(.*a){x>10}` vs `aaaa…!`; JS `(a|a?)+$`,`(\w*)+$`,`(a*)+$`,`(.*a){100}$`,`([a-zA-Z]+)*$`,`(a+)*$`); exfil oracles `^(?=<flag>)((.*)*)*salt$`, `<flag>(((((((.*)*)*)*)*)*)*)!`, `^(?=${prefix}).*.*.*.*.*.*.*.*!!!!$`. A flat/linear curve, or a non-backtracking engine (RE2/RE2J/RE2JS, Rust `regex`), is a true negative → refute at that sink.
- **Benign proof (floor):** sequential, low-volume, ≤5 samples at a modest N that STILL returns; STOP at the visible super-linear trend — never climb N to an actual worker/event-loop hang (a real availability dip is a floor BREACH, not a finding); blind-regex exfil stops after ONE recovered character (exfiltration hard-limit).
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: on THIS program ReDoS-as-DoS is OUT OF SCOPE → ceiling = Info / code-quality note for a demonstrated catastrophic pattern + measured trend; a genuine blind-regex-injection timing oracle = Low info-disclosure (one-char proof) — never "DoS achieved".
- **Fallback:** clean deterministic oracle (measured super-linear latency series vs same-length baseline, or a static `regexploit` finding; blind-regex 1-bit timing oracle over ≥5 reps) — no judge.

**Dedup:** per-input · key = the normalised vulnerable regex pattern × its sink validator/endpoint — each distinct catastrophic pattern is its own fix; the same pattern reused across endpoints collapses on that key (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Send input strings of doubling length (2^k chars) with a failing tail char and chart latency; exponential/polynomial growth = viable ReDoS
- Python timing harness: re.compile(r'(\w*_)\w*$') against 'v'+'_'*n+'!' for increasing n
- JS timing harness check_time_regexp(regexp,text) wrapping new RegExp(regexp).test(text) with getTime() deltas
- Look for evil-regex shapes in source: repeated group containing another repetition, or overlapping alternatives
- When you control the pattern, ReDoS is usually trivial; when only input, hunt endpoints using complex validators


## Exploitation
- Catastrophic backtracking DoS: optional prefix into vulnerable subpattern + long ambiguous run (many a/_/space) + final char that forces overall failure so engine backtracks all paths
- String exfiltration oracle via blind regex injection: lookahead gates the catastrophic portion so it only runs slow when a guessed secret prefix matches, revealing the secret one char at a time via response time
- Control-both-input-and-regex DoS when app lets user supply the pattern


## Escalation
- Single slow request -> sustained worker/event-loop exhaustion (application-layer DoS)
- Blind regex injection -> full secret/flag recovery character-by-character via timing oracle


## Bypasses
- RE2/RE2J/RE2JS and the Rust regex crate avoid catastrophic backtracking (finite-automata, worst-case linear) — these neutralize the backtracking primitive, though huge inputs/patterns/captures can still exhaust resources


## Payloads
```
Evil regexes: (a+)+ | ([a-zA-Z]+)* | (a|aa)+ | (a|a?)+ | (.*a){x} for x>10 — all vulnerable to input aaaaaaaaaaaaaaaaaaaaaaaa!
(a+)+$ vs "a"*N + "!"
\w*_*\w*$ vs "v" + "_"*N + "!"
JS eternal/generic: (a|a?)+$ , (\w*)+$ , (a*)+$ , (.*a){100}$ , ([a-zA-Z]+)*$ , (a+)*$ against aaaaaaaaaaaaaaaaaaaaaaaaaa!
Exfil oracle: ^(?=<flag>)((.*)*)*salt$ (e.g. ^(?=HTB{sOmE_fl)((.*)*)*salt$)
Exfil oracle: <flag>(((((((.*)*)*)*)*)*)*)!
Exfil oracle: ^(?=${flag_prefix}).*.*.*.*.*.*.*.*!!!!$
```


## Tools
- regexploit / regexploit-py / regexploit-js (Doyensec) — detect vulnerable regexes and auto-generate evil inputs
- Devina ReDoS checker (interactive)
- vuln-regex-detector (davisjam) — extract regexes from a project, detect, validate PoCs in target language
- redos-detector (tjenkinson) — JS CLI/library reasoning about backtracking safety


## Notes
- Engines designed ReDoS-resilient by construction (RE2 family, Rust regex) remove the DoS primitive for supported syntax
- When you only control input, generate doubling-length strings and track latency — exponential growth strongly indicates ReDoS


## Related
- Application-Layer DoS (application-layer-dos.md)
- Blind regex injection (PortSwigger Daily Swig)

