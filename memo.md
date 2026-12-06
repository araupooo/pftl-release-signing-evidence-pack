# Decision memo — PFTL post-quantum release signing

**Pinned commit:** `3e0eeaffd1edcbb87d14749c0d1d11904a9c031c`
(postfiatorg/postfiatl1v2, `main`, "CI: cancel a pull request's superseded runs
when a newer commit is pushed (#557)", 2026-12-06T01:50:00Z)
**Published release probed:** `v0.5.0-devnet2` (published 2026-11-28T19:36:29Z,
manifest sequence 3, git_revision `9f04bf2a22c7b0e74ce927d20c91e9d18def6c16`)
**Pack date:** 2026-12-07 WIB. **Primary references:** FIPS 204 (ML-DSA),
the pinned source tree, and the published release assets listed in
`index.md`. Every line citation below was re-verified with `grep -n` on a
local checkout of the pinned commit; blob SHAs are recorded in
`outputs/pin-checks.txt`.

## Principal recommendation

**Adopt ML-DSA-only release signing — do not claim, build, or migrate to a
"hybrid Ed25519 + ML-DSA-65" release-signing design, because no such design
exists in the pinned source.** Release signing at the pinned commit is pure
FIPS 204 ML-DSA-65 end to end: the 2-of-3 manifest format
(`postfiat.release_manifest.v3`), the keyset format
(`postfiat.release_keyset.v1`), the node upgrade path
(`crates/node/src/release_upgrade.rs`), and the first-install verifier
(`scripts/verify-release`) all carry ML-DSA-65 only. There is zero Ed25519
in the release-signing path, no dual-signature manifest field, and no
firmware signing: the only occurrence of the word "firmware" in the whole
tree is a benchmark machine's disk firmware version
(`benchmarks/state-engine/pfchk3-quiet-9950x/machine.txt:9`), and the
release artifact set (node binaries for x86_64 and aarch64, systemd unit
bundle, Docker profiles, SBOM, SHA256SUMS, and circuit metadata) contains no
firmware artifact. The strongest supported
design is the documented one, hardened: ML-DSA-65 2-of-3, with genuinely
independent signers, HSM custody, a written compromise-response procedure,
`min_compatible_protocol_version` enforcement, and branch protection on
`main`.

## What the harness measured (live probes, not assertions)

- The published `v0.5.0-devnet2` manifest verifies against its published
  keyset: exactly 2 signatures, `release-lead-1` and `independent-builder-2`,
  both ML-DSA-65, both under the keys the keyset pins; threshold 2 met
  (`outputs/results.json`, checks P5).
- The published x86_64 binary matches the manifest: size 78,323,408 bytes,
  SHA-256 `318a18b32195913e3b8ef477b4a30aa1043fe31ae6ad75bcf41224fb7c418e89`,
  ELF x86-64, and the SHA256SUMS entry matches (P6).
- All six negative cases fail as they must: one signature (below
  threshold), tampered binary hash, replaced keyset key, duplicate
  signature, expired manifest, wrong signing context (P7, N1–N6).
- ML-DSA-65 verify costs a mean 14,185.6 µs per verification on this VM
  (200 runs, pure-Python `dilithium-py`); a 2-of-3 quorum costs ~28.37 ms.
  Keygen costs a mean 12,333.0 µs and signing 83,317.3 µs (20 runs each).
  The measured cost is small in absolute terms; the findings that matter
  are ceremonial (F-2, F-3, F-5), not computational (P8).
- The rollback gate behaves as documented in simulation: lower sequence
  refused (`release_downgrade`), equal sequence with a different release id
  refused (`release_sequence_conflict`), equal sequence with the same id is
  `up_to_date`, higher sequence accepted (P9, S1–S4). These are simulations
  of documented logic, not executions of the node binary — labelled
  SIMULATION in the harness output.

## Findings

### F-1 (HIGH) — The "hybrid Ed25519 + ML-DSA-65" premise is not supported by the source

Zero hits (case-insensitive) for `ed25519` in
`crates/node/src/release_upgrade.rs`, `crates/crypto_provider/src/signature.rs`,
and `scripts/verify-release`; no `ed25519` dependency in
`crates/crypto_provider/Cargo.toml`; the spec calls the format "pure FIPS 204
ML-DSA-65". No "hybrid" signing exists in filenames, and the v3 manifest
schema has no dual-signature field. **Consequence:** any claim that this
release path is hybrid is false at the pinned commit. The pack corrects the
premise instead of asserting it. (Ed25519 may exist elsewhere in the repo,
e.g. Solana-adjacent code — that is a different claim and was not
established here.)

### F-2 (HIGH) — The 2-of-3 quorum is one person, so it proves provenance, not independent review

`docs/release-process.md` L55–60: "Post Fiat is one developer today, and all
three keys are held by that one person. The two signatures on a devnet
release therefore show that the release came from the key holder and was not
altered; they do not show that two people checked it." A 2-of-3 threshold
with a single key holder is a single point of compromise: one person holds
all three keys. Until the independent-builder and security-custodian keys are held
by different people (ideally different organisations), the threshold is a
tamper-evidence mechanism, not a separation-of-duties control.

### F-3 (HIGH) — No release-key compromise-response procedure was found in the mapped files

The rotation mechanism exists (`release-keyset-rotation-sign`, two signers
of the current keyset sign the new keyset; `docs/release-process.md`
L209–212), but rotation **requires two signers whose keys are still
trusted**. If 2 of 3 release keys are compromised, the documented
mechanism cannot produce a trustworthy rotation — the new keyset would be
signed with compromised keys — and no fallback is documented anywhere in
the mapped files. The validator
hot-key runbook (`docs/runbooks/validator-emergency-key-rotation.md`) and
the consensus-key compromise example
(`crates/consensus_cobalt/examples/cobalt_key_compromise_recovery.rs`) do
not cover release keys. **Consequence:** a 2-of-3 release-key compromise
has no documented trustworthy recovery path under the current procedure —
operators would have no documented path to a trustworthy new keyset.
Executing a real key-compromise recovery cannot be tested without real
keys; the recovery *design* can be drilled with disposable keys (the prior
hybrid pack's compromise drill does exactly that — it demonstrates
rotation mechanics, not production readiness). The procedure itself is
what is missing: it needs to be written (including a pre-signed emergency
rotation or an out-of-band keyset bootstrap) before mainnet, not after an
incident.

### F-4 (MEDIUM) — `min_compatible_protocol_version` enforcement is unverified

The field is carried in the manifest (v0.5.0-devnet2: `protocol_version` 1,
`min_compatible_protocol_version` 1; `release_upgrade.rs` L192, L932, L988)
but no comparison against the installed binary's protocol version was
found in `release_upgrade.rs`. Sequence ordering is enforced (L2330–2366);
protocol-version downgrade protection in the upgrade path is **not
established**. A release that lowers the protocol version while raising the
sequence would pass the sequence gate. Marked UNTESTABLE/UNVERIFIED in the
harness (P9 S5) — the fix is a comparison in the upgrade path plus a test.

### F-5 (MEDIUM) — HSM custody is not part of the documented release process; release-key storage at rest is unconfirmed

The process doc says only "the private halves never leave the key holder's
machine and are never in this repository" (`docs/release-process.md`
L70–73), and production promotion "additionally requires … HSM/remote-signer
custody" (L43–45) — i.e. HSM custody is listed as an additional production
requirement, not as part of this process. No HSM custody for release keys
is documented in the mapped files, and no passphrase, encryption, or HSM
protection for release key files was found in them. Combined with F-2 (one
person holds all three keys), the entire release trust root rests on that
one key holder, and the at-rest protection of the key files is unconfirmed
(see the untestable gaps below).

### F-6 (MEDIUM) — No branch protection on `main`

`docs/release-process.md` L220–226: a PR can be merged by its author
without review. The release gates are procedural, not enforced by GitHub.
A malicious or mistaken merge into the tree the release is built from is
not blocked by any control the repo itself enforces.

### F-7 (LOW) — The replay's own limits, stated by the source itself

`docs/release-process.md` L129–135: the candidate judges its own replay; a
release weakening `verify-blocks` would pass; only devnet-2 code paths are
exercised; the aarch64 binary is not replayed; the history checkpoint
builder fails at block 12 (#320). The replay is a smoke check, not an
independent verification. A second, independent builder replaying from a
clean environment (the model this pack's CI run imitates at small scale)
is the documented direction and is not yet in place.

### F-8 (LOW) — The probed release predates the pinned commit; the evidence-linking work has nothing to integrate

The published manifest's `git_revision` is
`9f04bf2a22c7b0e74ce927d20c91e9d18def6c16` (2026-11-28), older than the
pinned HEAD `3e0eeaff` (2026-12-06). The live probe therefore shows a
published release conforms to the documented process and verifies
cryptographically; it does not execute the pinned commit's code, and the
manifest predates the pinned commit. On the evidence-linking work: the
prior hybrid pack itself exists publicly and is integrated under "Prior
work" below — it is the work to be linked, not the linking work. The
linking work has no published artifact found by this pack's checks
(checked 2026-12-07), so there is nothing of it to integrate.
This pack builds its claim-to-evidence index from primary sources
directly and is structured so that index can be merged in if/when it
lands. No link, file, or result for it is invented here.

## Trade-offs and counterclaims

- **"ML-DSA-only is risky because ML-DSA is new."** ML-DSA is FIPS 204, a
  published NIST standard; the repo vendors NIST ACVP vectors
  (`tests/fixtures/acvp-ml-dsa-external-pure.json`) and the FIPS 204
  reference code. Standardisation and test vectors address implementation
  correctness; they do not eliminate algorithmic risk (future
  cryptanalysis is untestable here). The risks this pack *demonstrates*
  are operational — the ceremony around the algorithm (F-2, F-3, F-5) —
  not a measured algorithmic failure. A hybrid would add a second
  algorithm's implementation and key-management surface without fixing
  any of those.
- **"A hybrid would hedge against ML-DSA breaking."** True in principle,
  and the repo already carries ML-DSA-87 and SLH-DSA-256s names
  (re-exported in `crates/crypto_provider/src/lib.rs` L16–22, defined in
  `crates/crypto_provider/src/signature.rs` L29, L37–38) for other paths.
  But a hedge that exists nowhere in the release path cannot be claimed as
  a property of the release path. If a hybrid is wanted, it is a design
  change (new manifest schema version, dual signatures, dual keysets),
  not a description of the current one — and it should be specified,
  implemented, and tested before it is claimed. The prior hybrid pack
  (see "Prior work" below) recommends hybrid signing as a design
  proposal, measured against OpenSSL; that recommendation is about what
  should be built, while this pack assesses what is built at the pinned
  commit. The two agree once scoped.
- **"The single-developer quorum is fine for devnet."** Agreed — for
  devnet. The process doc itself says so, and the release notes say so.
  The finding matters because the same ceremony, unchanged, is the
  candidate for mainnet promotion, where L43–45 already requires external
  review plus HSM custody. The gap is between the devnet ceremony and the
  mainnet bar, and it should be closed deliberately, not by drift.
- **"Sequence numbers are enough; protocol versions don't need a gate."**
  The sequence gate stops *older* releases. It does not stop a *newer*
  release that speaks an older, weaker protocol. The
  `min_compatible_protocol_version` field — present in the manifest schema
  and carried in the manifest — is the field that expresses the minimum
  compatible protocol version, but the saved evidence shows it is carried,
  not whether the upgrade path enforces it (F-4). Minimum-compatibility
  enforcement is also not the same as a protocol-version non-regression
  policy; the evidence establishes neither. Carrying the field without
  demonstrated enforcement risks operators assuming it is enforced.

## What would change this memo's recommendation

1. A manifest schema version with dual signatures and a second keyset
   (i.e. a real hybrid, implemented and tested) would make "hybrid" an
   accurate description.
2. Independent key holders for the three signer roles, plus HSM custody,
   would retire F-2 and F-5.
3. A written, rehearsed compromise-response procedure covering 2-of-3
   compromise would retire F-3.
4. An enforced `min_compatible_protocol_version` comparison in the upgrade
   path would retire F-4.
5. Branch protection on `main` would retire F-6.

## Prior work (integrated, not recreated)

- **Hybrid release-signing pack** (public repo):
  https://github.com/araupooo/pftl-hybrid-release-signing-evidence-pack
  (HEAD `2a141f4e397ffdabcce15ebbd2557fccc3ace0f7`, verified 2026-12-07).
  OpenSSL 3.5.9 benchmarks (17 algorithms × 3 ops), a runnable hybrid
  Ed25519 + ML-DSA-65 manifest demo, a downgrade simulation, a
  key-compromise drill, a key-compromise playbook
  (`docs/key-compromise-playbook.md`), and a claim-to-evidence index —
  against `postfiatd` (commit `0085a1ff`) and a *proposed* hybrid design.
- **Earlier PQC assessment** (14 Nov 2026, public repo):
  https://github.com/araupooo/postfiat-release-signing-pqc-assessment
  (HEAD `aef7ab057c076dd745e26120f71bc7e598aa2324`, verified 2026-12-07).

**What this pack takes from the prior work:** scheme-comparison context
for the timing measurements — the prior pack reports ML-DSA-65 verify
~291 µs under OpenSSL EVP (`docs/scheme-comparison.md`, saved at
`outputs/raw/prior-pack-scheme-comparison.md`); this pack measures
~14,186 µs under pure-Python `dilithium-py`. The two numbers come from
different stacks and are not directly comparable; no ordering claim is
made from this comparison. Its key-compromise playbook is the model
for the written procedure F-3 calls for (note: the playbook is generic —
BootHole, Baton Drop, CVE-2024-7344, Android OEM keys — not a
postfiatl1v2 release-key procedure, which still needs to be written, and
its compromise drill used ephemeral test-only keys, so it demonstrates
rotation mechanics, not production readiness); its claim-to-evidence
index shape.

**What is new here:** an assessment of the *actual* postfiatl1v2
release-signing implementation at a pinned commit (manifest, keyset,
upgrade path, first-install verifier) plus live verification of a
published release. The prior pack assessed a proposed hybrid design
against `postfiatd`, not the shipped postfiatl1v2 code — so nothing is
recreated.

**Evidence-linking work:** the work that would link the prior pack's
claims to immutable evidence has no published artifact found by this
pack's checks (checked 2026-12-07). This pack's claim-to-evidence index
(`index.md`) is therefore built from primary sources directly.

## Untestable gaps (labelled, not papered over)

- Real key-compromise response: cannot be executed without real keys.
- `min_compatible_protocol_version` enforcement: no comparison found;
  cannot be confirmed without executing the upgrade path.
- Firmware signing: no firmware path exists in the tree, so there is
  nothing to test.
- Release-key storage at rest: the `release-key-create` implementation
  was not located in this pass; passphrase/encryption status unconfirmed.
- The evidence-linking work for the prior pack's claims: no published
  artifact for it was found by this pack's checks (checked 2026-12-07).
