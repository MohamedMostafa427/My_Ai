# Fuzzing Methodology — Coverage, Grammar, Stateful, Snapshot & Differential Campaigns

`generic-methodologies-and-resources/fuzzing.md` · **recon** · [raw HackTricks page](../../../knowledge/raw/generic-methodologies-and-resources/fuzzing.md)

> Campaign-level fuzzing tradecraft: comparison-aware mutation, grammar/stateful/snapshot fuzzing, harness introspection, graph-first target selection, kernel-race exploration, and differential crypto/Go fuzzing.

## Fire when you see (fingerprints)
- You have source or a binary and want to drive a parser/interpreter/protocol engine to crash or diverge (not web endpoint fuzzing)
- A coverage-guided campaign has plateaued and you need to diagnose why: hard comparisons, shallow harness, or a missing corpus feature-family
- Target gates deep logic behind magic bytes, file signatures, protocol verbs, type tags, checksums, or version-dependent feature bits
- Target only becomes reachable after expensive setup (VM boot, login, handshake, container parse) -> snapshot fuzzing
- Target is a multi-stage/stateful protocol, authenticated workflow, IPC driver (Android Binder), or timing-sensitive kernel race
- A filename/path/URL parameter may be an interpreted mini-language (CFITSIO EFS) rather than a literal file lookup
- You have a Go testing.F harness, or want to differential-fuzz two implementations or crypto key encodings for consensus/spec drift


## Detection
- Corpus discipline: start from real-world samples (public corpora, crawling, captured traffic, ecosystem file sets), distill with coverage-based minimization, keep seeds small enough that mutations land on meaningful fields; re-minimize after any harness/instrumentation change
- Hard-comparison plateau -> rebuild target twice (plain AFL + AFL_LLVM_CMPLOG=1 cmplog build), run afl-fuzz with -c cmplog binary; solve earliest magic comparisons first then re-minimize so later stages start from valid prefixes
- Filename-language fuzzing -> classify each open/import API as literal-path vs interpreted-path, harness the production entry (e.g. fits_open_file read-only), keep backing files separate from the fuzzed selector string, give each worker a disposable + private temp dir, disable network, constrain writable paths with container/mount-ns, reset dir after each exec and treat unexpected FS changes as findings
- Crash-to-patch-to-fuzz loop: cluster crashes (AFLTriage) before repair; per cluster minimize + reproduce under ASan, record exact failing access + alloc/free history + parser state, apply one narrow patch, replay original reproducer AND every input in its cluster with leak detection on, run functional tests, resume queue
- Richer feedback when edge coverage collapses paths: AFL++ Ball-Larus per-function path coverage (AFL_LLVM_PATH=1 relaxed ->3 strict), or LTO caller+path (AFL_LLVM_LTO_CALLER=1 + AFL_LLVM_LTO_PATH=1); run an ordinary edge instance in parallel, allowlist template-heavy code, keep toolchain fixed (path IDs change across LLVM majors)
- Stateful fuzzing: treat the message SEQUENCE as the seed, keep valid prefix messages stable and mutate only the transition-driving message, cache server-generated identifiers, use response codes/protocol states as a cheap state oracle (AFLNet-style)
- Snapshot fuzzing: run target to the interesting state, snapshot memory+registers, inject each testcase into the input buffer, execute to crash/timeout, restore (dirty pages for VMs); place snapshot just after recv/read/deserialize; incremental snapshots watch a protocol-state field (e.g. libslirp tcpcb.t_state) and save a new snapshot per state change
- Harness introspection: when a campaign stalls, compare static reachability vs runtime coverage (Fuzz Introspector) to find reachable-but-uncovered functions -> harness too early/late, missing corpus family, or need a second harness
- Graph-first target selection: build a call graph, annotate with cyclomatic complexity + untrusted-input reachability + blast radius, project SARIF findings by file+line, prioritize nodes that are complex AND reachable from an entrypoint AND high blast-radius; promote reachable mutation survivors touching boundary/overflow/parser arithmetic into new harnesses (unreachable/constrained survivors are equivalent mutants)
- Differential fuzzing: feed the same mutated bytes to independent implementations and compare acceptance/errors/parse-trees/state-transitions; for randomized crypto use correctness oracles (verify signatures, compare KEM shared secrets) not byte comparison


## Exploitation
- CMPLOG build + fuzz: ./configure --cc=afl-clang-fast; make; cp target target.afl; make clean; AFL_LLVM_CMPLOG=1 ./configure --cc=afl-clang-fast; make; cp target target.cmplog; afl-fuzz -i in -o out -c ./target.cmplog -- ./target.afl @@
- Filename-language dict run: afl-fuzz -i filename-seeds -o out -x filename-language.dict -- ./filename-harness @@ (derive dict from spec + lexer/parser source: delimiters, operators, keywords, function names, field names)
- AFL++ path coverage: make clean; export CC=afl-clang-fast CXX=afl-clang-fast++ AFL_LLVM_PATH=1; ./configure; make; afl-fuzz -i in -o out -- ./target @@
- AFL++ LTO caller+path: export CC=afl-clang-lto CXX=afl-clang-lto++ AFL_LLVM_LTO_CALLER=1 AFL_LLVM_LTO_PATH=1; use AFL_LLVM_ALLOWLIST to restrict instrumentation
- Jackalope single-machine diversity: server /path/to/fuzzer -start_server 127.0.0.1:8337 -out serverout; workers loop restart with -in empty (fresh corpus) + -server 127.0.0.1:8337 -server_update_interval T (delayed sync, novelty first reuse later); sleep T*2 then kill
- Android Binder LKL fuzzer: protobuf + libprotobuf-mutator, one persistent context-manager client + two ordinary clients; cache returned values (BC_FREE_BUFFER reuses a prior ioctl transaction-buffer pointer), generate valid default replies, reject impossible transitions, keep BINDER_SET_CONTEXT_MGR singleton outside per-input reset; lifetime-race template: transfer BINDER_TYPE_WEAK_BINDER then race BINDER_THREAD_EXIT vs BC_FREE_BUFFER (CVE-2020-0423)
- Build Binder LKL harness: PROTOBUF_MUTATOR_DIR=/tmp/libprotobuf-mutator tools/lkl/scripts/libprotobuf-mutator-build.sh; make -C tools/lkl LKL_FUZZING=1 MMU=1 PROTOBUF_MUTATOR_DIR=/tmp/libprotobuf-mutator clean-conf fuzzers -j$(nproc); replay seed: tools/lkl/fuzzers/binder/binder-fuzzer tools/lkl/fuzzers/binder/seeds/CVE-2023-20938
- MAccConc kernel race build flags: CONFIG_KASAN=y CONFIG_KASAN_OUTLINE=y CONFIG_KCOV=y CONFIG_KCOV_EXT_RECORDS=y CONFIG_KCOV_MEMORY=y CONFIG_KALLSYMS_ALL=y CONFIG_DEBUG_INFO_DWARF5=y CONFIG_PREEMPT=y CONFIG_RANDOMIZE_BASE=n; export KCFLAGS='-fno-optimize-sibling-calls -mllvm -sanitizer-coverage-prune-blocks=false'; run cc -shared -fPIC -o testcase.so testcase.c; ./kcov-autorace ./testcase.so (or ./kcov-terminal); KCOV_SET_DI ioctl actions DI_STACK_WAKE_PRE / DI_STACK_WAIT / DI_STACK_WAKE_POST build A-happens-before-B schedules
- Fuzz Introspector: python3 infra/helper.py introspector libdwarf --seconds=30 ; python3 infra/helper.py introspector libdwarf --public-corpora
- Trailmark graph triage: uv pip install trailmark; trailmark analyze --complexity 10 path/to/project; QueryEngine.from_directory(...).complexity_hotspots(10) and .paths_between('handle_request','parse_ipv6')
- gosentry Go fuzzing: ./bin/go test -fuzz=FuzzHarness --focus-on-new-code=false --catch-races=true --catch-leaks=true ; promote silent failures with --panic-on=pkg.Func,... ; grammar mode ./bin/go test -fuzz=FuzzGrammarJSON --use-grammar --grammar=./testdata/JSON.json ; coverage replay ./bin/go test -fuzz=FuzzHarness --generate-coverage .
- Differential crypto oracles: ML-DSA expanded signing keys -> alter packed s1/s2 coefficients outside [-eta,eta] keep parseable, check import/sign reject + whether signature verifies; ML-KEM -> encapsulate with pk, decapsulate with sk, compare shared secrets (libcrux validate_public_key(pk)/validate_private_key(sk,ct) do NOT replace a PCT); XMSS/XMSSMT -> round-trip serialized signing+verifying keys across param sets, watch OID-only parsers that try XMSS first misclassifying XMSSMT


## Payloads
```
afl-fuzz -i in -o out -c ./target.cmplog -- ./target.afl @@
afl-fuzz -i filename-seeds -o out -x filename-language.dict -- ./filename-harness @@
export AFL_LLVM_PATH=1   # 1=relaxed 2=restricted 3=strict
export CC=afl-clang-lto CXX=afl-clang-lto++ AFL_LLVM_LTO_CALLER=1 AFL_LLVM_LTO_PATH=1
/path/to/fuzzer -start_server 127.0.0.1:8337 -out serverout
make -C tools/lkl LKL_FUZZING=1 MMU=1 PROTOBUF_MUTATOR_DIR=/tmp/libprotobuf-mutator clean-conf fuzzers -j$(nproc)
tools/lkl/fuzzers/binder/binder-fuzzer tools/lkl/fuzzers/binder/seeds/CVE-2023-20938
export KCFLAGS="-fno-optimize-sibling-calls -mllvm -sanitizer-coverage-prune-blocks=false"
cc -shared -fPIC -o testcase.so testcase.c && ./kcov-autorace ./testcase.so
python3 infra/helper.py introspector libdwarf --seconds=30
python3 infra/helper.py introspector libdwarf --public-corpora
uv pip install trailmark && trailmark analyze --complexity 10 path/to/project
./bin/go test -fuzz=FuzzHarness --focus-on-new-code=false --catch-races=true --catch-leaks=true
./bin/go test -fuzz=FuzzGrammarJSON --use-grammar --grammar=./testdata/JSON.json --focus-on-new-code=false
./bin/go test -fuzz=FuzzHarness --generate-coverage .
```


## Tools
- AFL++ (afl-clang-fast, afl-clang-lto, CMPLOG/Redqueen, Ball-Larus path coverage, AFL_LLVM_ALLOWLIST)
- AFLTriage
- AddressSanitizer (ASan)
- Jackalope (googleprojectzero)
- libprotobuf-mutator
- Linux Kernel Library (LKL)
- KASAN
- KCOV
- MAccConc (googleprojectzero)
- Fuzz Introspector / OSS-Fuzz / ClusterFuzz (infra/helper.py)
- Trailmark (trailofbits)
- gosentry (trailofbits forked Go toolchain, LibAFL backend, Nautilus grammar, goleak, go-panikint)
- LibAFL / LibAFL-Qemu (SnapshotModule, AsanHostModule, DrCovModule, QASAN)
- Nautilus grammar fuzzing
- Fuzzilli / BigSleep (Project Zero V8 comparison)
- slirp_snapshots_stateful (quarkslab)


## Notes
- Mutational grammar fuzzing stays grammar-valid but coverage-guided mode drops 'closer-to-bug' samples that add no new coverage; with 3+ dependent dataflow steps random recombination fails -> hybridize mutational + generative, bias toward function-chaining
- Large-generated-program bias: some bugs need a generated-code SIZE threshold (V8 needed >256MiB bytecode via repeated yield*), which small-input preference + short timeouts disfavor even at high grammar coverage
- A 'read-only' library flag does NOT guarantee a side-effect-free testcase (CFITSIO EFS rewrote inputs, created temp/output files) -> sandbox and isolate
- Ball-Larus path coverage distinguishes branch combinations but NOT loop iteration counts; caller+path supports only one caller depth
- MAccConc is experimental (needs LLVM 23+, patched kernel, two test threads); interpret forced-schedule timeouts separately from successful reorderings (a lock/publication dependency may make the order impossible)
- LibAFL-Qemu user-mode SnapshotModule saves mappings+memory but NOT CPU registers; one root snapshot tree, cannot share snapshot IDs across workers
- An LLM can draft crash triage/patches but the patch is untrusted; ASan replay + regression gates decide acceptance, not the model's explanation
- Crypto acceptance differences alone are not standards violations (FIPS 204 mandates no extra ML-DSA private-key checks)


## Related
- generic-methodologies-and-resources/pentesting-methodology.md
- proof-assistant-formal-verification-security.md (differential/grammar fuzzing ref)
- pentesting-web/ssrf-server-side-request-forgery (filename mini-languages as SSRF/file primitives, CFITSIO EFS)
