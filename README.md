# PFTL Post-Quantum Release-Signing Evidence Pack

An evidence pack assessing hybrid Ed25519 + ML-DSA-65 firmware and release
signing against a pinned postfiatl1v2 commit and primary public references —
and correcting the premise where the source does not support it.

## Headline result

**Release signing at the pinned commit is ML-DSA-65-only, not hybrid.**
Zero Ed25519 in the release-signing path, no firmware signing in the
release path (the only "firmware" in the tree is a benchmark machine's disk
firmware version), and no dual-signature manifest field. The published
`v0.5.0-devnet2` release **does verify**: both ML-DSA-65 signatures check
out against the published keyset, the x86_64 binary matches the manifest,
and all six negative cases fail as they must. The principal recommendation
is to adopt the documented ML-DSA-only design, hardened — genuinely
independent signers, HSM custody, a written compromise-response procedure,
`min_compatible_protocol_version` enforcement, and branch protection on
`main`. See `memo.md` for the full decision memo (findings F-1–F-8) and
`index.md` for the claim-to-evidence index (M-1–M-25).

## Pinned sources

| Item | Value |
|------|-------|
| Repo | `postfiatorg/postfiatl1v2`, `main` |
| Pinned commit | `3e0eeaffd1edcbb87d14749c0d1d11904a9c031c` (#557, 2026-12-06T01:50:00Z) |
| Published release probed | `v0.5.0-devnet2` (2026-11-28T19:36:29Z, manifest sequence 3, git_revision `9f04bf2a22c7b0e74ce927d20c91e9d18def6c16`) |
| Standard | NIST FIPS 204 (ML-DSA) — https://csrc.nist.gov/pubs/fips/204/final |
| Harness | Python 3 stdlib + `dilithium-py` (`harness/run_pack.py`) |

## Prior work (integrated, not recreated)

- **Hybrid release-signing pack** (public repo):
  https://github.com/araupooo/pftl-hybrid-release-signing-evidence-pack
  (HEAD `2a141f4e397ffdabcce15ebbd2557fccc3ace0f7`, verified 2026-12-07).
  OpenSSL 3.5.9 benchmarks (17 algorithms × 3 ops), a runnable hybrid
  Ed25519 + ML-DSA-65 manifest demo, a downgrade simulation, a
  key-compromise drill, a key-compromise playbook, and a
  claim-to-evidence index — against `postfiatd` (commit `0085a1ff`) and a
  *proposed* hybrid design.
- **Earlier PQC assessment** (14 Nov 2026, public repo):
  https://github.com/araupooo/postfiat-release-signing-pqc-assessment
  (HEAD `aef7ab057c076dd745e26120f71bc7e598aa2324`, verified 2026-12-07).

**What this pack takes from the prior work:** scheme-comparison context
for the timing measurements — the prior pack reports ML-DSA-65 verify
~291 µs under OpenSSL EVP (`docs/scheme-comparison.md`, saved at
`outputs/raw/prior-pack-scheme-comparison.md`); this pack measures
~14,186 µs under pure-Python `dilithium-py`. The two numbers come from
different stacks and are not directly comparable; no ordering claim is
made from this comparison. Its key-compromise playbook is the model for
the written procedure F-3 calls for (note: the playbook is generic —
postfiatd scope — and its compromise drill used ephemeral test-only keys,
so it demonstrates rotation mechanics, not production readiness); its
claim-to-evidence index shape.

**What is new here:** an assessment of the *actual* postfiatl1v2
release-signing implementation at a pinned commit (manifest, keyset,
upgrade path, first-install verifier) plus live verification of a
published release. The prior pack assessed a proposed hybrid design
against `postfiatd`, not the shipped postfiatl1v2 code — so nothing is
recreated, and its "hybrid now" recommendation does not conflict with
this pack's "ML-DSA-only is what exists" finding once scoped: one is a
design proposal, the other is a description of the shipped code.

**Evidence-linking work:** the work that would link the prior pack's
claims to immutable evidence has no published artifact found by this
pack's checks (checked 2026-12-07). This pack's claim-to-evidence index
(`index.md`) is therefore built from primary sources directly.

## Migration-criteria table

Criteria for deciding between the designs under assessment, with the
verdict each criterion yields at the pinned commit.

| # | Criterion | Hybrid Ed25519 + ML-DSA-65 | ML-DSA-only (documented design) | Verdict |
|---|-----------|---------------------------|--------------------------------|---------|
| C-1 | Implemented in the release path at the pinned commit | No code path, no manifest field, zero Ed25519 in the three release-signing files | Yes — manifest, keyset, node upgrade path, first-install verifier | ML-DSA-only |
| C-2 | Firmware signing covered | No firmware path exists in the tree (the only "firmware" is a benchmark machine's disk firmware version) | Same gap — the artifact set is node binaries (x86_64, aarch64), systemd unit bundle, Docker profiles, SBOM, SHA256SUMS, and circuit metadata, not firmware | Neither; out of scope until a firmware artifact exists |
| C-3 | Independent verification possible today | No — nothing to verify | Yes — published manifest + keyset verify with `dilithium-py` (harness P5–P6) | ML-DSA-only |
| C-4 | Tamper evidence (one signer compromised) | Unspecified | Yes — 2-of-3, negative cases N1–N6 all fail correctly | ML-DSA-only |
| C-5 | Recovery from 2-of-3 key compromise | Unspecified | No documented procedure; rotation needs 2 signers whose keys are still trusted (F-3) | Neither — gap to close before mainnet |
| C-6 | Rollback / downgrade protection | Unspecified | Sequence gate enforced (L2330–2366); protocol-version gate unverified (F-4) | ML-DSA-only, with F-4 open |
| C-7 | Algorithm hedge if ML-DSA breaks | In principle yes | No — single algorithm (ML-DSA-87/SLH-DSA constants exist only for other paths) | Hybrid, in principle only — not implementable by claiming it |
| C-8 | Ceremony cost | Two key types, two keysets, dual signatures | One algorithm; verify ~14.19 ms per signature, 2-of-3 quorum ~28.37 ms (harness P8) | ML-DSA-only |

**Reading:** criteria C-1, C-3, C-4, C-6 and C-8 favour ML-DSA-only because
it is the design that exists and is verifiable. C-7 is the only criterion
favouring a hybrid, and it is a design-change argument (new manifest
schema version, dual signatures, dual keysets, tests) — not a description
of the current release path. C-2 and C-5 are gaps in both designs.

## Contents

| Component | File(s) |
|-----------|---------|
| Decision memo (findings F-1–F-8, recommendation, trade-offs) | `memo.md` |
| Claim-to-evidence index (M-1–M-25) | `index.md` |
| Runnable harness (Python stdlib + `dilithium-py`) | `harness/run_pack.py` |
| Harness outputs (unedited) | `outputs/results.json`, `outputs/results.txt`, `outputs/run.log`, `outputs/pin-checks.txt`, `outputs/raw/*` |
| Digest manifest (SHA-256 of every committed output) | `outputs/digests.sha256` |
| Public results page | `index.html` |
| Fresh-environment reproduction | `.github/workflows/verify.yml` (CI run URL below) |

## How to reproduce

```bash
git clone https://github.com/araupooo/pftl-release-signing-evidence-pack.git
cd pftl-release-signing-evidence-pack
python3 -m venv .venv && .venv/bin/pip install dilithium-py
.venv/bin/python harness/run_pack.py outputs
# Fetches the published v0.5.0-devnet2 assets from GitHub, verifies both
# ML-DSA-65 signatures against the published keyset, checks the x86_64
# binary, runs negative cases N1-N6, measures verify timing, and simulates
# the documented rollback gate. Writes unedited results to outputs/.
# No postfiatl1v2 clone is needed at run time; pinned-line citations were
# verified against a local checkout of 3e0eeaff at build time
# (outputs/pin-checks.txt).
```

Or run the CI workflow (`.github/workflows/verify.yml`), which does the
same on a clean runner — CI run: [verify-pack run #3 (success)](https://github.com/araupooo/pftl-release-signing-evidence-pack/actions/runs/47718018806).

## Evidence-linking work note

The prior hybrid pack itself exists publicly and is linked under
"Prior work" above — it is the work to be linked, not the linking work.
The linking work itself has no published artifact found by this pack's
checks (checked 2026-12-07), so there is nothing of it to integrate.
This pack builds its claim-to-evidence index from primary sources
directly and is structured so that index can be merged in if/when it
lands. See `memo.md` F-8 and `index.md` M-19, M-25.

## Separation of evidence kinds

- **Source-derived findings** — pinned files, cited by path and line,
  re-verified with `grep -n` on the pinned checkout
  (`outputs/pin-checks.txt`).
- **Harness measurements** — `outputs/results.json` / `results.txt` /
  `run.log` (checks P1–P10).
- **Simulations** — rollback gate S1–S4: documented logic re-implemented,
  labelled SIMULATION, not node execution.
- **Live probes** — the published release assets, fetched live at run
  time (P2, P3, P5, P6).
- **Untestable gaps** — real key-compromise response, `min_compatible_
  protocol_version` enforcement (P9 S5), firmware signing, release-key
  storage at rest, evidence-linking integration. Labelled UNTESTABLE, not asserted.

## Environment and provenance

Harness run 2026-12-07 ~04:58 WIB, Python 3.12.3, Linux VM,
`dilithium-py` (ML-DSA-65). All measurements fetched live from the primary
sources listed in `index.md` at run time; raw retrievals saved under
`outputs/raw/` with SHA-256 digests in `outputs/digests.sha256`.
Specification-derived values are labelled as such.
