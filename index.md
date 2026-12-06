# Claim-to-evidence index

Every decision-relevant claim in `memo.md` traced to its source, harness
output, or simulation — or marked UNTESTABLE. Pinned commit throughout:
`3e0eeaffd1edcbb87d14749c0d1d11904a9c031c` (postfiatorg/postfiatl1v2).
Line numbers were re-verified with `grep -n` on a local checkout of the
pinned commit; see `outputs/pin-checks.txt` (unedited grep output, including
git blob SHAs computed from file bytes). Blob SHAs below are from that file.

**Label key:** SOURCE = pinned source tree or published release asset.
HARNESS = measured by `harness/run_pack.py` (see `outputs/results.json`,
`outputs/results.txt`, `outputs/run.log`). SIMULATION = documented logic
re-implemented in the harness, not node execution. LIVE PROBE = fetched
live from the primary public source at run time. UNTESTABLE = cannot be
established from the available sources.

| ID | Claim | Type | Evidence |
|----|-------|------|----------|
| M-1 | Pinned commit is `3e0eeaff…`, "CI: cancel a pull request's superseded runs…" (#557), 2026-12-06T01:50:00Z | SOURCE + HARNESS | GitHub API `GET /repos/…/commits/3e0eeaff…` agrees with `git ls-remote` HEAD; harness P1 PASS; local checkout `git rev-parse HEAD` = pin |
| M-2 | Release signing is ML-DSA-65-only; zero Ed25519 in the release path | SOURCE | `grep -ci ed25519` = 0 in `crates/node/src/release_upgrade.rs`, `crates/crypto_provider/src/signature.rs`, `scripts/verify-release` (pin-checks.txt); no `ed25519` dep in `crates/crypto_provider/Cargo.toml`; `crates/crypto_provider/src/lib.rs` L25–27 (`ML_DSA_65_ALGORITHM`, PK/SIG lengths from `fips204::ml_dsa_65`) |
| M-3 | No firmware signing in the release path; no firmware artifact in the release set | SOURCE | Content search for "firmware" over the whole tree (excluding `.git`) returns exactly one hit: a benchmark machine's disk firmware version (`benchmarks/state-engine/pfchk3-quiet-9950x/machine.txt:9`); 0 files named `*firmware*` in the 9,318-entry tree; the release artifact set is node binaries (x86_64, aarch64), systemd unit bundle, Docker profiles, SBOM, SHA256SUMS, and circuit metadata (manifest `artifacts` keys, `outputs/raw/release-manifest.json`) |
| M-4 | No dual-signature manifest field: the v3 schema section shows a single `signatures` array of ML-DSA-65 entries | SOURCE | `docs/specs/validator-rpc-profiles-v1.md` L104–181 (signature examples 6618-hex-char, L93–94, L169, L177); the published manifest itself carries one `signatures` array with ML-DSA-65 entries (harness P5) |
| M-5 | Ceremony: one manifest (`postfiat.release_manifest.v3`), signed by 2 of 3 release signers; CI build signs nothing | SOURCE | `docs/release-process.md` L47–50; `.github/workflows/release-build.yml` L8–10 ("It signs nothing and publishes nothing… two of the three release signers sign it offline"); `docs/specs/validator-rpc-profiles-v1.md` L28, L46 |
| M-6 | All three release keys are held by one person today; 2-of-3 proves provenance, not independent review | SOURCE | `docs/release-process.md` L55–60 (verbatim: "Post Fiat is one developer today, and all three keys are held by that one person… they do not show that two people checked it") |
| M-7 | HSM custody is not part of the documented release process; production promotion lists it as an additional requirement | SOURCE | `docs/release-process.md` L43–45 ("Production/mainnet promotion additionally requires external cryptography, circuits, contracts, and protocol review plus HSM/remote-signer custody… Those are not implied by this process"); no HSM custody for release keys is documented in the mapped files (see memo F-5) |
| M-8 | Private key halves never leave the key holder's machine, never in the repo | SOURCE | `docs/release-process.md` L70–73; key-file detection markers in `crates/node/src/release_upgrade.rs` L73–79 (`private_key_hex`, `secret_key`, …) |
| M-9 | Key rotation: two signers of the current keyset sign the new keyset; operators apply with `upgrade --rotate-keyset` | SOURCE | `docs/release-process.md` L209–212; `crates/node/src/release_upgrade.rs` L725–755 (`release_keyset_rotation_signing_bytes`, `sign_release_keyset_rotation`, ML-DSA-65, context rotation); `docs/specs/validator-rpc-profiles-v1.md` L85–101 |
| M-10 | Rollback gate: lower sequence refused (`release_downgrade`, exit 3); equal sequence + different id refused (`release_sequence_conflict`); equal + same id is `up_to_date` | SOURCE + SIMULATION | `crates/node/src/release_upgrade.rs` L2330–2366 (comment L2330: "Releases have an order. An older one is refused; there is no flag to skip this."); harness P9 S1–S4 simulates the documented gate — SIMULATION, not node execution; unit test L4243–4276 asserts the same three outcomes |
| M-11 | `min_compatible_protocol_version` is carried but its enforcement in the upgrade path is unverified | SOURCE + UNTESTABLE | Field present: `crates/node/src/release_upgrade.rs` L192, L932, L988; test values L3637, L4656; no comparison found in the file; harness P9 S5 = UNTESTABLE/UNVERIFIED |
| M-12 | Published v0.5.0-devnet2 manifest verifies: 2 ML-DSA-65 signatures (release-lead-1, independent-builder-2), both under keyset-pinned keys, threshold 2 met | HARNESS (LIVE PROBE) | `outputs/results.json` P5; `outputs/raw/release-manifest.json` sha256 `8254d8ef…0534fa`; `outputs/raw/release-keyset.json` sha256 `db8a71a1…99851`; signing message sha256 in results.json; validity window [1795894357, 1803670357] covers run time |
| M-13 | Published x86_64 binary matches the manifest (size, SHA-256, ELF x86-64) and SHA256SUMS | HARNESS (LIVE PROBE) | `outputs/results.json` P6; binary sha256 `318a18b3…c418e89`, size 78,323,408; `outputs/raw/SHA256SUMS` sha256 `2cd5f584…76404b1` (binary itself downloaded for the check, not committed — digest recorded in `outputs/digests.sha256`) |
| M-14 | Negative cases all fail as they must (one signature, tampered hash, replaced key, duplicate signature, expired manifest, wrong context) | HARNESS | `outputs/results.json` P7 N1–N6, each rejected with the recorded reason |
| M-15 | ML-DSA-65 verify costs ~14.19 ms per verification (pure-Python `dilithium-py` on this VM); 2-of-3 quorum ~28.37 ms; keygen ~12,333 µs, sign ~83,317 µs | HARNESS (MEASUREMENT) | `outputs/results.json` P8 (verify 200 runs, mean 14,185.6 µs; keygen/sign 20 runs each). Cross-stack note: the prior hybrid pack reports ML-DSA-65 verify ~291 µs under OpenSSL EVP (`outputs/raw/prior-pack-scheme-comparison.md` L77); the two numbers come from different stacks and are not directly comparable — no ordering claim is made from this comparison. This is a library measurement, not a node benchmark. |
| M-16 | No branch protection on `main`; a PR can be merged by its author without review | SOURCE | `docs/release-process.md` L220–226 |
| M-17 | Replay limits: candidate judges its own replay; weakening `verify-blocks` would pass; only devnet-2 paths exercised; aarch64 not replayed; history checkpoint builder fails at block 12 (#320) | SOURCE | `docs/release-process.md` L129–135 |
| M-18 | Signing records and key files under any name are never backed up or rolled back | SOURCE | `crates/node/src/release_upgrade.rs` L3889–3955 (test `signing_records_and_key_files_under_any_name_are_never_backed_up_or_rolled_back`); backup-exclusion markers L73–79 |
| M-19 | The work that would link the prior pack's claims to immutable evidence has no published artifact found by this pack's checks to integrate | UNTESTABLE (GAP) | Checked 2026-12-07: no published artifact for that evidence-linking work was found by this pack's checks; the prior hybrid pack itself DOES exist publicly (see M-25) — it is the work to be linked, not the linking work. This pack's index is therefore built from primary sources directly — stated as a gap in `memo.md` F-8, no link invented |
| M-20 | ML-DSA is NIST FIPS 204 | SOURCE (PUBLIC REFERENCE) | NIST CSRC, FIPS 204 (Module-Lattice-Based Digital Signature Standard), https://csrc.nist.gov/pubs/fips/204/final — verified live HTTP 200, 2026-12-07; vendored ACVP vectors `tests/fixtures/acvp-ml-dsa-external-pure.json`; `docs/specs/mldsa-ntt-precompile-spec.md` L3: NTT precompile "validated for code review; not deployed" |
| M-21 | The probed release predates the pinned commit (manifest `git_revision 9f04bf2a…`, 2026-11-28) | HARNESS (LIVE PROBE) | `outputs/results.json` P3; `docs/release-process.md` L4–6 records the same release (sequence 3) |
| M-22 | Keyset format rules: threshold ≥ 2 and ≤ total, total ≥ 3, algorithm ML-DSA-65, signing context `postfiat-l1-v2/release-manifest/v3`, each public key valid ML-DSA-65 | SOURCE + HARNESS | `crates/node/src/release_upgrade.rs` L1053–1110 (`validate_release_keyset_v1`); `scripts/verify-release` L42–43, L71, L85–109; harness P4 PASS on the published keyset |
| M-23 | ML-DSA-87 and SLH-DSA-256s names exist in the crypto provider, but for other paths — not release signing | SOURCE | Re-exported in `crates/crypto_provider/src/lib.rs` L16–22; defined in `crates/crypto_provider/src/signature.rs` L29, L37–38; `fips205` optional dep in `crates/crypto_provider/Cargo.toml` L23 |
| M-24 | Fresh-environment reproduction: CI runs the harness on a clean runner | HARNESS (CI — pending first run) | `.github/workflows/verify.yml` — run URL recorded in `README.md` after the first run (this pack's CI run is the reproduction; see `index.html`) |
| M-25 | Prior hybrid release-signing pack exists publicly and is integrated as prior work (not recreated) | SOURCE (PUBLIC REFERENCE) | https://github.com/araupooo/pftl-hybrid-release-signing-evidence-pack — HEAD `2a141f4e397ffdabcce15ebbd2557fccc3ace0f7` per `outputs/raw/prior-repos-ls-remote.txt` (git ls-remote, 2026-12-07); public repo confirmed by `outputs/raw/prior-pack-repo-api.json` (`private: false`, pushed 2026-11-20). Earlier PQC assessment https://github.com/araupooo/postfiat-release-signing-pqc-assessment — HEAD `aef7ab057c076dd745e26120f71bc7e598aa2324` per the same ls-remote file. Prior benchmark figure (ML-DSA-65 verify ~291 µs, OpenSSL EVP) from `outputs/raw/prior-pack-scheme-comparison.md` L77; playbook from `outputs/raw/prior-pack-compromise-playbook.md`. Integrated: scheme-comparison context (M-15), compromise playbook as the model for F-3's procedure, index shape. New here: assessment of the actual postfiatl1v2 implementation at the pinned commit + live verification of a published release. See `memo.md` "Prior work" and `README.md` "Prior work". |

## Sources and digests

- Pinned commit `3e0eeaffd1edcbb87d14749c0d1d11904a9c031c` — verified via
  GitHub API and local checkout (harness P1, pin-checks.txt).
- Published release `v0.5.0-devnet2` — GitHub Releases API response saved
  at `outputs/raw/release-api.json`; asset digests in
  `outputs/digests.sha256`.
- FIPS 204 — https://csrc.nist.gov/pubs/fips/204/final (verified live
  2026-12-07).
- All other claims cite the pinned files above by path and line, with
  blob SHAs in `outputs/pin-checks.txt`.
