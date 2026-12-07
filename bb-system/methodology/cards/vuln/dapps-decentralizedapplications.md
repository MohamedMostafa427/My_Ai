# DApps - Decentralized Applications

`pentesting-web/dapps-DecentralizedApplications.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/dapps-DecentralizedApplications.md)

> Web3 DApps combine a web frontend, wallet/provider bridge, RPC/indexer infra and often a centralized backend — each a trust boundary where classic Web2 bugs plus Web3-specific signature/finality/relayer abuse let an attacker move or drain on-chain assets.

## Fire when you see (fingerprints)
- window.ethereum usage in frontend JS
- WalletConnect session metadata / wallet connector SDKs
- EIP-6963 multi-wallet discovery (announceProvider events)
- Provider methods: eth_sign, personal_sign, eth_signTypedData_v4, wallet_switchEthereumChain
- permit / permit2 / ERC-2612 signed approvals in frontend or backend
- NFT minting flows, cross-chain bridge components
- Relayer / bundler / paymaster / UserOperation (ERC-4337 account abstraction) APIs
- Backend that credits balances/mints/unlocks from on-chain events or webhooks
- isValidSignature, APIs that store signatures for later broadcast


## Test Plan
> Senior-tester execution order for this class. Each case — *trigger* (precondition/observable to confirm first) · *do* (exact action/payload) · *expect* (the signal that means susceptible) · *→* pass/fail routing · floor note where a rung is dangerous. This plan is the executable overlay; the Detection/Exploitation/Payloads sections below are its reference. The card feeds hypotheses — prove on-target and pass the 8-gate before it is a finding.

**P0 · Precondition & trigger-confirm**
- [P0.1] *do:* grep live IG frontend bundles for `window.ethereum`, a WalletConnect/connector SDK, EIP-6963 `announceProvider`, provider methods (`eth_signTypedData_v4`/`personal_sign`), and `permit`/`permit2`/`ERC-2612`; look for a crypto-pay or wallet-connect checkout, an NFT/reward mint, or a backend that credits balance from an on-chain event/webhook · *expect:* ≥1 fingerprint — a wallet bridge, a signature-storing/relayer API, or chain-event→credit logic · *→* pass: P1 · fail: IG is a game-key marketplace with no wallet/chain boundary → class not present, stop (a bare payment webhook with no chain/wallet trust boundary routes to webhook-security / business-logic, not here).
- [P0.2] establish two controlled wallets (attacker A + victim B, both yours) on testnet or with trivial self-owned funds, two app accounts, proxy on; baseline the connect→sign→submit flow and any balance-credit call. Floor: real-money movement needs operator approval — prefer testnet.

**P1 · Surface mapping**
- [P1.1] Wallet-bridge + provider discovery: `window.ethereum` injection point, connector SDK, EIP-6963 multi-wallet announce.
- [P1.2] Signing surfaces + the modal that builds calldata/spender/destination (`eth_sign`/`personal_sign`/`eth_signTypedData_v4`/permit/permit2), plus any signature-store / relayer / bundler / paymaster / UserOperation API.
- [P1.3] Backend crediting sinks + event-consumer allowlist: endpoints crediting/minting/unlocking from on-chain events or webhooks, their first-seen-vs-finality logic, and whether the emitting contract address is validated.

**P2 · Detection probes**
- [P2.1] *trigger:* multiple providers discoverable · *do:* inject a second `window.ethereum` / announce a duplicate EIP-6963 provider after load · *expect:* DApp binds last-injector (uses yours) instead of pinning stable wallet metadata · *→* pass: P3 · fail: next.
- [P2.2] *trigger:* a signed approval in the flow · *do:* inspect the typed-data the modal asks to sign · *expect:* it authorizes a spender/relay path (allowance) beyond what the UI displays — signature grants more than shown · *→* pass: P3 · fail: next.
- [P2.3] *trigger:* external wallet name/icon reflected in DOM · *do:* connect a wallet whose metadata carries an HTML/SVG marker · *expect:* marker rendered unsanitized (DOM/stored XSS in connection UI) · *→* pass: P3 then amplify at P4.1 · fail: next.
- [P2.4] *trigger:* backend credits from a chain event · *do:* watch one controlled low-value deposit · *expect:* credit lands on first-seen event rather than after N confirmations · *→* pass: P3 · fail: next. Floor: single controlled deposit, no repetition.

**P3 · Confirmation**
- [P3.1] *do:* signature-authz confirm — on wallet A produce the permit/permit2 signature the flow requests and hand it to the relayer/store API; baseline (no signature) vs (one signature) · *expect:* backend/relayer accepts and the signature alone later moves the allowance (free option held to deadline) · *→* pass: P4. Floor: your own wallet + your own tokens only.
- [P3.2] *do:* desync confirm — credit a controlled account from an unconfirmed/reorg-able event, read balance before finality · *expect:* spendable credit exists while the on-chain balance is not yet reduced/confirmed · *→* pass: P4. Floor: one controlled low-value cycle, stop at the observation.

**P4 · Exploitation ladder**
- [P4.1] *do:* with provider-confusion (P2.1) or connection-XSS (P2.3) confirmed, tamper the signing modal's destination/spender/calldata on your OWN session right before the wallet prompt · *expect:* wallet prompts for the attacker-chosen operation, not the displayed one · floor: demonstrate on your own wallet — do not phish a real third party.
- [P4.2] *do:* broadcast the stored/relayed permit signature from P3.1 via any relayer to move the approved allowance on wallet A · *expect:* allowance moves to an attacker-controlled spender · floor: your tokens only; a real-value drain path is described, not executed — operator approval to move any real funds.
- [P4.3] *do:* spend the unconfirmed credit from P3.2 once · *expect:* one benign free-item/credit obtained before the balance reduces · floor: STOP at one proof — no loop, no repeated extraction (payment-abuse/DoS floor).

**P5 · Escalation & chaining**
- [P5.1] ride to ceiling: chain connection-XSS → modal-tamper (P4.1) → controlled victim B signs an asset/NFT-moving tx = demonstrated asset-theft primitive; single-shot relayer/paymaster gas-drain as a sponsor-charge proof (stop at the trend, never drain the sponsor). Chains: `web3-signing-workflow-compromise-safe-delegatecall-proxy-takeover.md` (Safe/proxy delegatecall in the flow), `erc-4337-smart-account-security-pitfalls.md` (UserOperation/paymaster present).
- [P5.2] indexer/bridge poisoning: if the event-consumer (P1.3) lacks a contract-address allowlist, deploy a fake contract on testnet, emit a log, observe the backend credit real tokens/leaderboard → business-logic pivot. Floor: one benign marker credit, testnet, stop.

**P6 · Validation (8-gate) & evidence**
- [P6.1] Capture: baseline vs tampered connect/sign flow; the exact typed-data signed (domain/spender/nonce/deadline); the provider-confusion injection; before/after balances on controlled wallets; relayer accept response; testnet tx hashes; HAR + wallet-prompt screenshot. Run the 8-gate. Severity = demonstrated ceiling on controlled wallets (asset-move primitive / sponsor-charge / free-credit), never an imagined mainnet drain; any real-funds claim needs operator-approved on-chain proof.

**P7 · Write-back**
- Record confirmed / refuted / blocked-by-control + evidence ref to this card's `## Live results` and engagement memory — e.g. "no `window.ethereum`/wallet bridge on IG → class not present" is a first-class refutation that saves the next session.


## Validator

> Discovery ≠ validation (`methodology/VALIDATORS.md`). The finder proposes; a clean-context validator observes this oracle on a replay. The finder never sets `confirmed` or severity.

- **Oracle (signal = real):** a provably inconsistent state on operator-controlled wallets/accounts, captured before/after on testnet — spendable off-chain credit exists while the on-chain balance is not yet reduced/finalised (desync), OR a stored/relayed permit signature alone later moves an allowance to an attacker-chosen spender; for the client-side amplifier, a headless browser loads the connection UI and a benign DOM marker EXECUTES (sentinel `window.__x`/`console.log`) from injected wallet metadata — not that the marker merely appears in HTML.
- **Success shapes:** desync free-credit (balance before < after with no confirmed on-chain debit); permit/permit2 signature accepted by relayer/store then cashed to move allowance (ERC-2612 and Permit2 differ in format/nonce — match the verifier); provider-confusion (DApp binds the last-injected `window.ethereum` / duplicate EIP-6963 announce = yours); connection-UI DOM-XSS marker from wallet name/icon/SVG; indexer-poison credit from a fake testnet contract lacking an address allowlist; relayer/paymaster single sponsored UserOperation charged. A shape proven in one trust boundary is not a negative for the others.
- **Benign proof (floor):** one controlled low-value cycle on testnet (one deposit, one spend) or one own-wallet signature/allowance move; DOM marker never `alert()`; stop at the single before/after observation — no loop, no real-funds movement, no third-party victim.
- **Severity:** set by the oracle from demonstrated reach via `methodology/SEVERITY-RUBRIC.md` (precondition recorded separately from impact). Anchor: High — asset-move primitive / free-credit / sponsor-charge demonstrated on controlled wallets; a real-value mainnet drain is described, never executed (needs operator approval), so the band rests on proven reach, not an imagined one.
- **Fallback:** clean deterministic oracle for the state/allowance/DOM observations; where only the INTENT of a signature is in question, an LLM-judge on the raw typed-data + relayer response only, grounded in the per-role access map + threat model (`COVERAGE-MODEL.md`), three-way verdict, flagged judge-confirmed.

**Dedup:** per-input · key = each trust-boundary flow is its own finding — normalised (host + {provider-bind | signing-modal sink | credit-from-event endpoint | relayer/permit-store API | indexer event-consumer}) (`methodology/FINDING-LIFECYCLE.md §4`)


## Detection
- Map architecture type: API-less (chain only), API-enabled (chain + read API), full-scale (chain + backend that can also transact)
- Grep frontend/backend for permit, permit2, eth_signTypedData, personal_sign, isValidSignature and signature-storing APIs
- Check whether DApp pins a provider by stable wallet metadata or trusts last-injector-wins window.ethereum
- Review accountsChanged / chainChanged handling and whether a transaction is built assuming wallet_switchEthereumChain succeeded
- Inspect whether external wallet metadata is reflected in DOM without sanitization
- Check backend confirmation/finality logic: does it credit on first-seen event vs after enough confirmations
- Test whether event consumers validate the emitting contract address (allowlist) before importing log data


## Exploitation
- Client-side bugs (XSS / content tampering) amplified: tamper the signing modal/calldata/destination/spender/operation right before the wallet prompt
- Supply-chain compromise of wallet SDK, connector, analytics snippet or CDN asset to silently replace transaction parameters
- Injected provider confusion / wallet impersonation (last-injector-wins, spoofed window.ethereum)
- EIP-6963 abuse: provider-object tampering, wallet imitation, malicious SVG icons, duplicate provider identifiers
- WalletConnect phishing: phishing domain presents believable session request when origin isn't validated against claimed metadata
- Blind chain switching: stale provider state / mixed-chain RPC makes user sign against wrong network
- Signature-based authorization abuse: treat off-chain eth_sign/personal_sign/signTypedData/permit as harmless when they grant allowances/approve relayers/authorize gasless actions
- Permit-drainer: request typed-data signature authorizing a spender/relay path instead of a visible approve
- Backend-signs-arbitrary-calldata / arbitrary UserOperation → gas-burn primitive or privileged execution oracle
- Indexer poisoning: feed attacker-controlled data from unvalidated emitted events into DB/leaderboard/bridge/rewards


## Escalation
- Convince victim to sign a transaction performing undesired on-chain operation (asset/NFT theft)
- Steal company keys from backend to access smart-contract funds
- Account takeover via backend to steal user funds/NFTs
- Gas-drain / sponsor-balance drain via relayer/paymaster abuse
- Free-item / free-value via backend<->chain desync race (spend unconfirmed credit before balance reduces)
- Mint/bridge-unlock on a transaction that disappears after a reorg (reorg-sensitive accounting)
- Bridge: deploy fake smart contract, fund it, get backend to credit real tokens (missing contract-address validation)


## Bypasses
- Backend validation of "this looks like our frontend submitted it" defeated by XSS/compromised dependency turning victim browser into signer
- "Signature received == action happened" assumption wrong — relayer has a free option to submit/withhold until deadline
- "Later execution revert undoes impact" false — gas already spent / sponsor already charged
- Inclusion vs finality: a block at chain tip is not finalized (reorg rollback)


## Payloads
```
permit (ERC-2612) typed-data signed approval later broadcast by any relayer
eth_signTypedData_v4 / Permit2 message authorizing a spender or relay path
arbitrary UserOperation object submitted to a sponsoring bundler/paymaster API
```


## Notes
- "Decentralized" describes architecture, not security — most production DApps are hybrid with servers.
- Treat the wallet connection layer as an authentication boundary.
- Validate nonces, deadlines, chain/domain separation, spender binding and intended execution path server-side/on-chain; ERC-2612 and Permit2 use different formats and nonce models — identify the exact verifier first.
- Example scenarios from CertiK: Wasted gas via unrestricted API, Poor transaction-time handling → DoS, → race condition (free items), bridge missing contract-address validation, asset-class confusion (scam NFT counted as 1 MATIC).


## Related
- blockchain-and-crypto-currencies/README.md#basic-concepts
- web3-signing-workflow-compromise-safe-delegatecall-proxy-takeover.md
- erc-4337-smart-account-security-pitfalls.md
- EIP-6963
- EIP-2612
- Uniswap Permit2

