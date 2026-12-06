#!/usr/bin/env python3
"""Deterministic harness for the PFTL post-quantum release-signing evidence pack.

Verifies, against primary public sources only:

  P1  pinned postfiatl1v2 commit (GitHub API, no clone needed)
  P2  published release v0.5.0-devnet2 metadata (GitHub Releases API)
  P3  release asset digests (manifest, keyset, SHA256SUMS)
  P4  keyset format validation (schema / threshold / algorithm / context /
      distinct keys), per scripts/verify-release `check_keyset` and
      crates/node/src/release_upgrade.rs `validate_release_keyset_v1`
  P5  live signature verification of the published manifest against the
      published keyset (ML-DSA-65, context
      postfiat-l1-v2/release-manifest/v3), same construction as
      scripts/verify-release: message is the canonical JSON of the manifest
      with "signatures": [] (keys sorted, no spaces, UTF-8)
  P6  published x86_64 binary check (size, SHA-256, ELF machine) against
      the manifest artifact entry, cross-checked against SHA256SUMS
  P7  negative cases N1..N6 (each must FAIL verification, as expected)
  P8  ML-DSA-65 timing measurements (verify / sign / keygen)  P9  rollback-gate SIMULATION S1..S5 (the sequence gate as documented in
      release_upgrade.rs; this is a simulation of documented logic, NOT an
      execution of the node binary — labelled SIMULATION in the output)
  P10 key-format measurements (public-key / signature byte lengths)

Everything the harness fetches is saved unedited under outputs/raw/ with its
SHA-256 recorded in outputs/digests.sha256 (the 78 MB node binary is
downloaded to outputs/raw/ for the check but is NOT committed to the
evidence repo; its SHA-256 is recorded instead).

Exit 0: all positive checks passed and all negative cases failed as
expected. Exit 1: any check behaved unexpectedly.
"""

from __future__ import annotations

import hashlib
import json
import statistics
import sys
import time
import urllib.request
from pathlib import Path

PINNED_COMMIT = "3e0eeaffd1edcbb87d14749c0d1d11904a9c031c"
REPO = "postfiatorg/postfiatl1v2"
RELEASE_TAG = "v0.5.0-devnet2"
SIGNING_CONTEXT = b"postfiat-l1-v2/release-manifest/v3"
ALGORITHM = "ML-DSA-65"
MANIFEST_SCHEMA = "postfiat.release_manifest.v3"
KEYSET_SCHEMA = "postfiat.release_keyset.v1"
API = "https://api.github.com/repos/postfiatorg/postfiatl1v2"
RELEASE_BASE = f"https://github.com/postfiatorg/postfiatl1v2/releases/download/{RELEASE_TAG}"

RESULTS: dict = {"pin": PINNED_COMMIT, "release_tag": RELEASE_TAG, "checks": {}}


def log(msg: str) -> None:
    print(msg, flush=True)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def fetch(url: str, dest: Path) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "pftl-release-signing-pack/1.0",
                                               "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        data = resp.read()
    dest.write_bytes(data)
    return data


def canonical_json_bytes(value) -> bytes:
    """The bytes the signers sign: keys sorted, no spaces, UTF-8 as is."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def check(name: str, ok: bool, detail: str = "") -> bool:
    RESULTS["checks"][name] = {"pass": bool(ok), "detail": detail}
    log(f"[{'PASS' if ok else 'FAIL'}] {name} {detail}")
    return ok


def main() -> int:
    out_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "outputs"
    raw_dir = out_dir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    failures: list[str] = []

    def expect(name: str, ok: bool, detail: str = "") -> None:
        if not check(name, ok, detail):
            failures.append(name)

    log(f"== PFTL post-quantum release-signing pack harness ==")
    log(f"pinned commit: {PINNED_COMMIT}")
    log(f"release tag:   {RELEASE_TAG}")
    log(f"run start (unix): {int(time.time())}")

    # ---- P1: pinned commit exists and matches, via GitHub API ----
    commit_raw = fetch(f"{API}/commits/{PINNED_COMMIT}", raw_dir / "commit-api.json")
    commit = json.loads(commit_raw)
    expect("P1 pinned commit SHA matches",
           commit.get("sha") == PINNED_COMMIT,
           f"api sha={commit.get('sha')}")
    RESULTS["commit"] = {"sha": commit.get("sha"),
                         "message": (commit.get("commit") or {}).get("message"),
                         "date": ((commit.get("commit") or {}).get("committer") or {}).get("date"),
                         "author": ((commit.get("commit") or {}).get("author") or {}).get("name")}

    # ---- P2: release metadata ----
    rel_raw = fetch(f"{API}/releases/tags/{RELEASE_TAG}", raw_dir / "release-api.json")
    rel = json.loads(rel_raw)
    assets = {a["name"]: a for a in rel.get("assets", [])}
    expect("P2 release tag + published date",
           rel.get("tag_name") == RELEASE_TAG and rel.get("published_at") == "2026-11-28T19:36:29Z",
           f"tag={rel.get('tag_name')} published_at={rel.get('published_at')}")
    expect("P2 release has 8 assets", len(assets) == 8, f"count={len(assets)}")
    RESULTS["release"] = {"tag": rel.get("tag_name"), "published_at": rel.get("published_at"),
                          "assets": sorted(assets)}

    # ---- P3: download the three small assets, record digests ----
    digests: dict[str, str] = {}
    for name in ("release-manifest.json", "release-keyset.json", "SHA256SUMS"):
        data = fetch(f"{RELEASE_BASE}/{name}", raw_dir / name)
        digests[name] = hashlib.sha256(data).hexdigest()
        log(f"[INFO] {name}: {len(data)} bytes sha256={digests[name]}")
    RESULTS["asset_digests"] = digests

    manifest = json.loads((raw_dir / "release-manifest.json").read_text(encoding="utf-8"))
    keyset = json.loads((raw_dir / "release-keyset.json").read_text(encoding="utf-8"))
    RESULTS["manifest"] = {"schema": manifest.get("schema"), "release_id": manifest.get("release_id"),
                           "release_sequence": manifest.get("release_sequence"),
                           "git_revision": manifest.get("git_revision"),
                           "protocol_version": manifest.get("protocol_version"),
                           "min_compatible_protocol_version": manifest.get("min_compatible_protocol_version"),
                           "keyset_id": (manifest.get("signing_policy") or {}).get("keyset_id"),
                           "threshold": (manifest.get("signing_policy") or {}).get("threshold")}
    expect("P3 manifest schema is postfiat.release_manifest.v3",
           manifest.get("schema") == MANIFEST_SCHEMA)
    expect("P3 manifest git_revision is 9f04bf2a22c7b0e74ce927d20c91e9d18def6c16",
           manifest.get("git_revision") == "9f04bf2a22c7b0e74ce927d20c91e9d18def6c16",
           "(release built from an older commit than the pinned HEAD — recorded, not an error)")
    expect("P3 manifest release_sequence is 3", manifest.get("release_sequence") == 3)

    # ---- P4: keyset format validation ----
    expect("P4 keyset schema", keyset.get("schema") == KEYSET_SCHEMA)
    expect("P4 keyset algorithm ML-DSA-65", keyset.get("algorithm_id") == ALGORITHM)
    expect("P4 keyset signing context",
           keyset.get("signing_context") == SIGNING_CONTEXT.decode())
    signers = keyset.get("signers", [])
    expect("P4 keyset signer count == total_signers == 3",
           isinstance(signers, list) and len(signers) == keyset.get("total_signers") == 3,
           f"count={len(signers)} total={keyset.get('total_signers')}")
    expect("P4 keyset threshold 2 (2 <= threshold <= total)",
           isinstance(keyset.get("threshold"), int) and 2 <= keyset["threshold"] <= len(signers),
           f"threshold={keyset.get('threshold')}")
    ids = [s.get("signer_id") for s in signers]
    keys = [s.get("public_key_hex") for s in signers]
    expect("P4 keyset distinct signer ids and keys",
           len(set(ids)) == len(signers) == len(set(keys)) and None not in ids and None not in keys,
           f"ids={ids}")
    expect("P4 each public key is 1952 bytes (ML-DSA-65)",
           all(len(bytes.fromhex(k)) == 1952 for k in keys),
           f"hex lens={[len(k) for k in keys]}")
    expect("P4 keyset_id matches manifest signing_policy",
           keyset.get("keyset_id") == (manifest.get("signing_policy") or {}).get("keyset_id"),
           f"keyset_id={keyset.get('keyset_id')}")

    # ---- P5: live signature verification ----
    from dilithium_py.ml_dsa import ML_DSA_65

    message = canonical_json_bytes({**manifest, "signatures": []})
    RESULTS["signing_message_sha256"] = hashlib.sha256(message).hexdigest()
    pinned = {s["signer_id"]: s for s in signers}
    sigs = manifest.get("signatures", [])
    expect("P5 manifest has exactly 2 signatures", len(sigs) == 2, f"count={len(sigs)}")
    verified: list[str] = []
    for entry in sigs:
        sid = entry.get("signer_id")
        signer = pinned.get(sid)
        ok_alg = entry.get("algorithm_id") == ALGORITHM
        ok_key = signer is not None and entry.get("public_key_hex") == signer["public_key_hex"]
        ok_sig = False
        if signer is not None:
            try:
                ok_sig = ML_DSA_65.verify(bytes.fromhex(signer["public_key_hex"]), message,
                                          bytes.fromhex(entry.get("signature_hex", "")),
                                          ctx=SIGNING_CONTEXT)
            except ValueError:
                ok_sig = False
        expect(f"P5 signature verifies: {sid}",
               ok_alg and ok_key and ok_sig,
               f"alg={ok_alg} pinned_key={ok_key} verify={ok_sig}")
        if ok_alg and ok_key and ok_sig:
            verified.append(sid)
    expect("P5 verified signers meet threshold 2",
           len(verified) >= keyset["threshold"], f"verified={sorted(verified)}")
    expect("P5 each signature is 3309 bytes (ML-DSA-65)",
           all(len(bytes.fromhex(e.get("signature_hex", ""))) == 3309 for e in sigs),
           f"hex lens={[len(e.get('signature_hex', '')) for e in sigs]}")
    RESULTS["verified_signers"] = sorted(verified)

    # ---- validity window ----
    now = int(time.time())
    expect("P5 manifest validity window covers now",
           isinstance(manifest.get("valid_from_unix"), int)
           and manifest["valid_from_unix"] <= now <= manifest["valid_until_unix"],
           f"window=[{manifest.get('valid_from_unix')}, {manifest.get('valid_until_unix')}] now={now}")
    RESULTS["validity_window"] = {"from": manifest.get("valid_from_unix"),
                                  "until": manifest.get("valid_until_unix"), "now": now}

    # ---- P6: binary check (x86_64) ----
    artifact = (manifest.get("artifacts") or {}).get("linux-x86_64", {})
    binary_path = raw_dir / "postfiat-node-linux-x86_64"
    log("[INFO] downloading x86_64 binary (78 MB) for the P6 check ...")
    fetch(f"{RELEASE_BASE}/postfiat-node-linux-x86_64", binary_path)
    bsha = sha256_file(binary_path)
    bsize = binary_path.stat().st_size
    head = binary_path.open("rb").read(20)
    ei_class = head[4]  # 2 = 64-bit
    e_type = int.from_bytes(head[16:18], "little")  # 2 = EXEC, 3 = DYN
    e_machine = int.from_bytes(head[18:20], "little")  # 62 = x86-64
    is_elf = head[:4] == b"\x7fELF" and ei_class == 2 and e_type in (2, 3) and e_machine == 62
    expect("P6 binary size matches manifest", bsize == artifact.get("binary_size_bytes"),
           f"size={bsize} manifest={artifact.get('binary_size_bytes')}")
    expect("P6 binary SHA-256 matches manifest", bsha == artifact.get("binary_sha256"),
           f"sha256={bsha}")
    expect("P6 binary is a 64-bit ELF x86-64 executable/shared object",
           is_elf, f"EI_CLASS={ei_class} e_type={e_type} e_machine={e_machine}")
    sums = (raw_dir / "SHA256SUMS").read_text(encoding="utf-8")
    expect("P6 SHA256SUMS entry matches downloaded binary",
           f"{bsha}  postfiat-node-linux-x86_64" in sums)
    RESULTS["binary"] = {"size": bsize, "sha256": bsha, "elf_x86_64": is_elf}

    # ---- P7: negative cases (each must FAIL verification) ----
    def verify_manifest(m, k) -> tuple[bool, str]:
        """Independent re-implementation of the verify-release decision."""
        try:
            if m.get("schema") != MANIFEST_SCHEMA:
                return False, "schema"
            if not (m.get("valid_from_unix", 0) <= now <= m.get("valid_until_unix", 0)):
                return False, "validity window"
            if k.get("schema") != KEYSET_SCHEMA or k.get("algorithm_id") != ALGORITHM \
                    or k.get("signing_context") != SIGNING_CONTEXT.decode():
                return False, "keyset"
            ks = k.get("signers", [])
            if len(ks) != k.get("total_signers") or not (2 <= k.get("threshold", 0) <= len(ks)):
                return False, "keyset threshold/count"
            pin = {s["signer_id"]: s for s in ks}
            if len(pin) != len(ks) or len({s["public_key_hex"] for s in ks}) != len(ks):
                return False, "keyset distinctness"
            msg = canonical_json_bytes({**m, "signatures": []})
            seen: set[str] = set()
            for e in m.get("signatures", []):
                sid = e.get("signer_id")
                s = pin.get(sid)
                if s is None or sid in seen:
                    return False, f"signer {sid} unknown/duplicate"
                if e.get("algorithm_id") != ALGORITHM or e.get("public_key_hex") != s["public_key_hex"]:
                    return False, f"signer {sid} not under pinned key"
                if not ML_DSA_65.verify(bytes.fromhex(s["public_key_hex"]), msg,
                                        bytes.fromhex(e.get("signature_hex", "")),
                                        ctx=SIGNING_CONTEXT):
                    return False, f"signer {sid} signature does not verify"
                seen.add(sid)
            if len(seen) < k["threshold"]:
                return False, f"{len(seen)} valid, need {k['threshold']}"
            return True, "verified"
        except (ValueError, KeyError, TypeError) as exc:
            return False, f"exception {exc}"

    import copy

    def negative(name: str, mutate) -> None:
        m2, k2 = copy.deepcopy(manifest), copy.deepcopy(keyset)
        mutate(m2, k2)
        ok, reason = verify_manifest(m2, k2)
        expect(f"P7 {name} rejected", not ok, f"reason={reason}")

    negative("N1 one signature removed (below threshold)",
             lambda m, k: m.__setitem__("signatures", m["signatures"][:1]))
    negative("N2 tampered artifact binary_sha256 (signature no longer matches)",
             lambda m, k: m["artifacts"]["linux-x86_64"].__setitem__(
                 "binary_sha256", "00" * 32))
    negative("N3 keyset public key replaced with a fresh ML-DSA-65 key",
             lambda m, k: k["signers"][0].__setitem__(
                 "public_key_hex", ML_DSA_65.keygen()[0].hex()))
    negative("N4 duplicate signature entry",
             lambda m, k: m["signatures"].append(copy.deepcopy(m["signatures"][0])))
    # N5: expired manifest (valid_until moved before now) must be rejected.
    m5b = copy.deepcopy(manifest)
    m5b["valid_until_unix"] = now - 1  # manifest already expired at verification time
    ok5b, reason5b = verify_manifest(m5b, keyset)
    expect("P7 N5 expired manifest rejected", not ok5b, f"reason={reason5b}")
    # N6: wrong signing context
    msg = canonical_json_bytes({**manifest, "signatures": []})
    wrong_ctx = ML_DSA_65.verify(bytes.fromhex(pinned[verified[0]]["public_key_hex"]), msg,
                                 bytes.fromhex(sigs[0]["signature_hex"]),
                                 ctx=b"postfiat-l1-v2/release-manifest/v2")
    expect("P7 N6 signature under wrong context rejected", not wrong_ctx)

    # ---- P8: timing (verify / sign / keygen) ----
    pk = bytes.fromhex(pinned[verified[0]]["public_key_hex"])
    sig = bytes.fromhex(sigs[0]["signature_hex"])
    n = 200
    t0 = time.perf_counter()
    for _ in range(n):
        assert ML_DSA_65.verify(pk, msg, sig, ctx=SIGNING_CONTEXT)
    dt = time.perf_counter() - t0
    per_verify_us = dt / n * 1e6
    expect("P8 ML-DSA-65 verify measured (200 runs)", per_verify_us > 0,
           f"mean={per_verify_us:.1f} us/verify, {1e6 / per_verify_us:.0f} verifies/sec, "
           f"2-of-3 quorum ~= {2 * per_verify_us / 1000:.2f} ms")
    t0 = time.perf_counter()
    for _ in range(20):
        pk_new, sk_new = ML_DSA_65.keygen()
    dt_keygen = (time.perf_counter() - t0) / 20 * 1e6
    t0 = time.perf_counter()
    for _ in range(20):
        ML_DSA_65.sign(sk_new, msg, ctx=SIGNING_CONTEXT)
    dt_sign = (time.perf_counter() - t0) / 20 * 1e6
    expect("P8 ML-DSA-65 keygen/sign measured (20 runs each)", dt_keygen > 0 and dt_sign > 0,
           f"keygen mean={dt_keygen:.1f} us, sign mean={dt_sign:.1f} us")
    RESULTS["timing"] = {"verify_runs": n, "verify_mean_us": round(per_verify_us, 1),
                         "quorum_2of3_ms": round(2 * per_verify_us / 1000, 3),
                         "keygen_runs": 20, "keygen_mean_us": round(dt_keygen, 1),
                         "sign_runs": 20, "sign_mean_us": round(dt_sign, 1)}

    # ---- P9: rollback-gate SIMULATION (documented logic, not node execution) ----
    def sequence_gate(installed_seq: int, installed_id: str, cand_seq: int, cand_id: str) -> str:
        if cand_seq < installed_seq:
            return "refused:release_downgrade"
        if cand_seq == installed_seq and cand_id != installed_id:
            return "refused:release_sequence_conflict"
        if cand_seq == installed_seq:
            return "up_to_date"
        return "upgrade_accepted"

    sims = [
        ("S1 installed seq 3, candidate seq 2 -> refused:release_downgrade",
         sequence_gate(3, "v0.5.0-devnet2", 2, "v0.5.0-devnet2") == "refused:release_downgrade"),
        ("S2 installed seq 3, candidate seq 3, different id -> refused:release_sequence_conflict",
         sequence_gate(3, "v0.5.0-devnet2", 3, "v0.5.0-devnet2-fork") == "refused:release_sequence_conflict"),
        ("S3 installed seq 3, candidate seq 3, same id -> up_to_date",
         sequence_gate(3, "v0.5.0-devnet2", 3, "v0.5.0-devnet2") == "up_to_date"),
        ("S4 installed seq 3, candidate seq 4 -> upgrade_accepted",
         sequence_gate(3, "v0.5.0-devnet2", 4, "v0.5.0-devnet3") == "upgrade_accepted"),
    ]
    for name, ok in sims:
        expect(f"P9 SIMULATION {name}", ok)
    # S5: min_compatible_protocol_version enforcement is UNVERIFIED in the
    # source (field carried, no comparison found in release_upgrade.rs).
    RESULTS["checks"]["P9 S5 min_compatible_protocol_version enforcement"] = {
        "pass": None, "detail": "UNTESTABLE/UNVERIFIED: field carried in manifest "
        "(min_compatible_protocol_version=1) but no comparison against the installed "
        "binary's protocol version was found in release_upgrade.rs; see memo F-4."}
    log("[INFO] P9 S5 min_compatible_protocol_version enforcement: UNTESTABLE/UNVERIFIED (see memo F-4)")

    # ---- P10: key-format measurements ----
    expect("P10 public keys 1952 bytes, signatures 3309 bytes (ML-DSA-65 sizes)",
           all(len(bytes.fromhex(k)) == 1952 for k in keys)
           and all(len(bytes.fromhex(e.get("signature_hex", ""))) == 3309 for e in sigs))

    # ---- write outputs ----
    RESULTS["run_finished_unix"] = int(time.time())
    RESULTS["failures"] = failures
    (out_dir / "results.json").write_text(json.dumps(RESULTS, indent=2, sort_keys=True), encoding="utf-8")
    lines = [f"PFTL post-quantum release-signing evidence pack — harness results",
             f"pinned commit: {PINNED_COMMIT}",
             f"release tag: {RELEASE_TAG} (published {rel.get('published_at')})",
             f"manifest: {manifest.get('release_id')} sequence {manifest.get('release_sequence')} "
             f"git_revision {manifest.get('git_revision')}",
             f"verified signers: {', '.join(sorted(verified))} (threshold {keyset['threshold']})",
             f"binary x86_64 sha256: {bsha}",
             ""]
    for name, rec in sorted(RESULTS["checks"].items()):
        status = "PASS" if rec["pass"] is True else ("UNTESTABLE" if rec["pass"] is None else "FAIL")
        lines.append(f"{status:10s} {name} {rec['detail']}")
    lines.append("")
    lines.append(f"failures: {failures if failures else 'none'}")
    (out_dir / "results.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")

    # digest manifest (all committed outputs except the binary and this file;
    # run.log is the caller's log, still open while this runs, so it is
    # excluded here and hashed by the caller after the run exits)
    digest_lines = []
    for path in sorted(out_dir.rglob("*")):
        if path.is_file() and path.name not in ("digests.sha256", "postfiat-node-linux-x86_64", "run.log"):
            digest_lines.append(f"{sha256_file(path)}  {path.relative_to(out_dir)}")
    digest_lines.append(f"{bsha}  raw/postfiat-node-linux-x86_64 (downloaded input, not committed)")
    digest_lines.append("# run.log: hash it after the run exits, then append its line here")
    (out_dir / "digests.sha256").write_text("\n".join(digest_lines) + "\n", encoding="utf-8")
    log("[INFO] wrote results.json, results.txt, digests.sha256 (run.log hashed by caller after exit)")
    log(f"[INFO] failures: {failures if failures else 'none'}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
