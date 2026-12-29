# meilynx-verify

Independent verifier for Meilynx audit chains.

Meilynx records every governed AI interaction in an append-only, SHA-256
hash-chained log. This repository holds the tool that lets **anyone** check
such a log without Meilynx in the loop: an examiner, an internal auditor, a
vendor-risk reviewer, or a customer's own engineer. It recomputes every
record's hash from the record's own bytes, confirms each record links to the
one before it back to a fixed genesis value, and reports the first place the
chain breaks if it does.

The verifier is a single Python file with no dependencies beyond the standard
library when run offline. The format it checks is documented in
[SPEC.md](SPEC.md) precisely enough to write a second verifier from scratch.

## Quick start

```bash
# 1. Confirm the verifier itself works (pinned fixture hashes + an offline tamper test)
python3 verify-pack.py --self-test

# 2. Verify the sample chains shipped with this repository
#    (the samples are not signed, which --allow-unsigned acknowledges)
python3 verify-pack.py --records fixtures/records --manifest fixtures/manifest.json --allow-unsigned
python3 verify-pack.py --records fixtures/coverage/records --manifest fixtures/coverage/manifest.json --allow-unsigned

# 3. Verify an anchored sample: a chain whose heads carry RFC 3161 timestamps
#    from two test witnesses, whose roots are passed with --tsa-root
python3 verify-pack.py --records fixtures/anchors/packs/fully-anchored/records \
  --manifest fixtures/anchors/packs/fully-anchored/manifest.json --allow-unsigned \
  --tsa-root test-rsa=fixtures/anchors/roots/rsa-root.pem \
  --tsa-root test-ec=fixtures/anchors/roots/ec-root.pem

# 4. Verify a chain whose records carry Ed25519 signatures, pinned to the
#    key the proxy publishes on /readyz
python3 verify-pack.py --records fixtures/record-sigs/signed/records \
  --manifest fixtures/record-sigs/signed/manifest.json --allow-unsigned \
  --gateway-key d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a

# 5. Verify a local-chain pack (a gateway with no write-once store), then the
#    same chain packed earlier and checked against a later anchor (exit 4)
python3 verify-pack.py --records fixtures/local-chain/clean/records \
  --manifest fixtures/local-chain/clean/manifest.json --allow-unsigned \
  --tsa-root test-rsa=fixtures/anchors/roots/rsa-root.pem \
  --tsa-root test-ec=fixtures/anchors/roots/ec-root.pem
python3 verify-pack.py --records fixtures/local-chain/earlier-pack/records \
  --manifest fixtures/local-chain/earlier-pack/manifest.json --allow-unsigned \
  --tsa-root test-rsa=fixtures/anchors/roots/rsa-root.pem \
  --tsa-root test-ec=fixtures/anchors/roots/ec-root.pem

# 6. Verify a chain that holds judgment verdict receipts
python3 verify-pack.py --records fixtures/local-chain/judgment-verdicts/records \
  --manifest fixtures/local-chain/judgment-verdicts/manifest.json --allow-unsigned
python3 verify-pack.py --records fixtures/local-chain/judgment-verdicts-v2/records \
  --manifest fixtures/local-chain/judgment-verdicts-v2/manifest.json --allow-unsigned

# 7. Verify a chain that holds scheduled control probe runs
python3 verify-pack.py --records fixtures/local-chain/control-probe-runs/records \
  --manifest fixtures/local-chain/control-probe-runs/manifest.json --allow-unsigned

# 8. Check the local-chain pack against the heads its control plane witnessed,
#    with the test project's attestation key, and write a receipt
python3 verify-pack.py --records fixtures/local-chain/clean/records \
  --manifest fixtures/local-chain/clean/manifest.json --allow-unsigned \
  --tsa-root test-rsa=fixtures/anchors/roots/rsa-root.pem \
  --tsa-root test-ec=fixtures/anchors/roots/ec-root.pem \
  --witness fixtures/witness/files/signed.zip \
  --witness-key fixtures/witness/attestation-key.jwk --receipt /tmp/receipt.json
```

Exit codes, the same online and offline:

| Code | Meaning |
|---|---|
| `0` | Every record verified, and on a signed pack the signature too. An unsigned pack reaches `0` only with `--allow-unsigned`, and the output still says authenticity is not established. |
| `1` | Verification failed. The output names the first record that failed and why (hash mismatch, chain break, missing record, unknown record kind, two stored copies of one record that differ), what in the manifest's list of records failed (a missing sequence number, a sequence listed twice, a sequence outside the range the manifest states, an entry that states another hash than its record's), why the signature failed, which chain-head anchor failed and why, which gateway evidence-key check failed (see "Gateway evidence key" below), which witnessed head the pack contradicts (see "Witness files" below), which signed retention policy or retirement receipt failed the policy check (see "Further checks"), which numbered answer has neither a record nor a marker (see "AI system packages" below), which file of a monthly evidence package is missing, added or changed (see "Monthly evidence packages" below), why a restored backup's section fails (see "Local-chain evidence"), or why the closing entry in the pack contradicts the pack (see "Further checks"). |
| `2` | This verifier cannot evaluate the pack: an unsupported hash version, manifest version, storage layout, evidence class, content claim, signature method or bundle format (use a newer release), an unusable `--trusted-root`, an anchor from a witness with no trust root (pass `--tsa-root`), a timestamp token beside a run registry's anchor that has no trust root or cannot be parsed, a pack signed by a per-tenant signer checked without `--certificate-identity`, a pack or export signed by a gateway evidence key checked with neither `--attestation-key` nor `--gateway-key`, a pack with record signatures no key checked (pass every key the chain was signed with, see "Gateway evidence key"), a content-stripped pack read with `--bucket` or `--s3-bucket`, made under an earlier set of removed fields, or still carrying a removed field or a caller-set value outside its class, a retention rule or pack source this verifier does not read, a retirement receipt whose signature no key checks, a supplied retention policy whose format, rule or signature format this verifier does not read, a restored backup's section or a chain's closing entry it cannot read, a system package or a monthly evidence package checked without `--attestation-key`, a monthly evidence package in a format this verifier does not read, `--retention-policy` without `--retention-policy-key` (or the other way round), or a pack read online from a store other than the one its manifest names. |
| `3` | The records verified, but the pack is unsigned, so nothing shows who produced the manifest. |
| `4` | Integrity passed, coverage not established. Every record verified, but the pack stops before a sequence the chain is known to have reached or one you asked for, or none of its records could be compared with a witnessed head: the pack claims the whole chain up to its head and a verified chain-head anchor, or a chain head the gateway signed, names a later head, the pack stops before the sequence you passed with `--require-through`, or, with `--witness`, it stops before a head its control plane witnessed or holds no record a witnessed head that counts could be compared with. A pack also exits `4`, unless another check gives `1` or `2`, when its manifest lists no records (unless its ledger names a retirement receipt, exit `1`), when it stops before the end of the range its own manifest states, and when the closing entry in it (`chain-finalized.json`) counts records after the pack's last one, or does not count the pack's last records (see "Further checks"). An AI system package also exits `4` when the control plane could not establish its coverage for part of the period, or when a run holds no proof that it held nothing of a route or scope at a root inside the time the system had it (see "AI system packages" below). Not a pass, and not a tampering verdict (see "Local-chain evidence" below). |
| `5` | Uncovered records (AI system packages only). Every record verified and the package is complete as far as the run registry proves it, but some records were sealed after the last anchored root that proves their chain, or a run that is still open has no anchored root as late as the end of the period. Both are listed and not proven complete (see "AI system packages" below). |

When more than one applies, `1` outranks `2`, `2` outranks `4`, `4`
outranks `5`, and `5` outranks `3`. `--allow-unsigned` turns `3` into `0`; it
never turns `4` or `5` into `0`. A script that treats every non-zero exit as a failure needs no change;
one that treats only `1` as a failure should treat `4` as "ask for a pack
that runs further".

The sample chains carry no signature, so step 2 prints "AUTHENTICITY NOT
ESTABLISHED" and relies on `--allow-unsigned` for its `0`. Without the flag it
exits `3`. The first sample is a request chain (model calls and MCP tool
calls, including records that seal the caller's identity); the second is a
coverage chain. The third, under `fixtures/anchors/`, is a chain whose heads
are anchored (see "Chain-head anchors" below); its output includes an
`ANCHORS OK` line.

Try it on a tampered copy:

```bash
cp -r fixtures/records /tmp/records
python3 - <<'EOF'
import json; p='/tmp/records/00000000000000000001.bin'
d=json.load(open(p)); d['input_tokens'] += 1; json.dump(d, open(p,'w'))
EOF
python3 verify-pack.py --records /tmp/records --manifest fixtures/manifest.json; echo "exit=$?"
```

The edited record fails its hash check, and the record after it fails its
chain check, because its stored `previous_hash` no longer matches what the
edited record now hashes to.

## What you need from the Meilynx deployment

A **pack** is what a Meilynx proxy's `integrity-pack` command produces:

| File | What it is |
|---|---|
| `manifest.json` | The window verified (`from_sequence`..`to_sequence`), the hash algorithm and version, the genesis hash, and one entry per record with the hash the generator recomputed |
| `records/<seq>.bin` | The chain records themselves, one JSON document per file, named by 20-digit zero-padded sequence number. This is the per-record layout of the write-once bucket; a chain the bucket stores in segment objects is exported in the same form (see "Segment objects" below). |
| `manifest.json.sigstore.json` | Present on a signed pack: a Sigstore bundle holding a keyless cosign signature over `manifest.json`, the signing certificate, and the Rekor transparency-log proof |
| `records/anchors/<seq>.json` and `records/anchors/<seq>.<witness>.tsr` | Present on an anchored chain: the chain-head statement the proxy timestamped, and one RFC 3161 token per witness |
| `evidence-keys/attestations.json` and `records/head-signatures/<seq>.json` | Present on a pack from a gateway with an evidence key: the control plane's attestations of that key, and the chain heads the gateway signed (see "Gateway evidence key" below) |
| `evidence-keys/run-coverage.json` | Optional, for a chain of evidence format v2 that was open when the project approved a new key that the old one signed no rotation to: proof of how far the chain had got by then ([SPEC.md](SPEC.md) §13.1) |
| `records/control-plane/<seq>.json` | Present on a pack whose manifest (1.3 and later) carries the control-plane chain: the control plane's own record of the human actions a decision involved, one JSON object per record, verified from its genesis and checked against each decision receipt in the pack that cites one of its records ([SPEC.md](SPEC.md) §6.3) |

Records are exported alongside the manifest with
`verify-pack.py --bucket … --export-records DIR` by someone who has read
access to the bucket, or copied straight out of the bucket prefix. A reviewer
then runs the offline form above. `--export-records` also works with a
`--records` directory, which turns a copy of a segmented prefix into one file
per record.

Online form, for a reviewer who has been granted read access to the bucket
(`storage.objects.list` and `storage.objects.get`, which
`roles/storage.objectViewer` holds):

```bash
pip install google-cloud-storage && gcloud auth application-default login
python3 verify-pack.py --bucket <bucket> --manifest manifest.json
```

A pack whose manifest names an S3 bucket as its source (`source.store`
`s3_worm`, `bucket` `s3://<bucket>/<root>`) is read online with
`--s3-bucket` instead, by a reviewer granted `s3:ListBucketVersions` and
`s3:GetObjectVersion`. Each key is read at its first version; later versions
and delete markers are reported as `WARN` and never read as the record.
`--s3-root` sets the key prefix the gateway's objects sit under (ending in
`/`; by default the root the manifest's `s3://` bucket names), and
`--s3-region` and `--s3-endpoint` set the client. `--export-records`
works here too.

```bash
pip install boto3
python3 verify-pack.py --s3-bucket <bucket> --manifest manifest.json
```

`--bucket` reads only a pack from a GCS bucket and `--s3-bucket` only a pack
from an S3 bucket; any other pairing exits `2` before a bucket is read
([SPEC.md](SPEC.md) §6.12).

## Signed packs

On a signed pack the verifier checks the signature before it checks the
records, with the Python standard library only and no network access. It
confirms all of the following:

- the signature verifies over the exact bytes of `manifest.json`;
- the Rekor transparency-log entry is authentic: its signed entry timestamp,
  its inclusion proof, and the signed checkpoint of the log;
- the logged entry is this signature, over this manifest, with this
  certificate;
- the certificate chains to a Sigstore Fulcio certificate authority that was
  trusted when the entry was logged, and was itself valid at that time;
- the certificate names the Meilynx signing identity:
  - identity `https://github.com/Meilynx/meilynx-proxy/.github/workflows/integrity-pack-signed.yml@refs/heads/main`
  - OIDC issuer `https://token.actions.githubusercontent.com`

A pack whose manifest says it is signed, and whose signature is missing or
fails any of these checks, exits `1` with the reason. A signed pack that has
had its signature removed and been relabelled as unsigned exits `3`, not `0`.

A pack exported from a customer project is signed instead by that project's
own signer, a service account whose certificate names it by email with the
issuer `https://accounts.google.com`. Nothing in the pack can say whose
signer it is, so pass the exact email the evidence holder published for the
project with `--certificate-identity <email>`; the issuer follows. Without
it such a pack exits `2`, not `0`, even though the signature itself checks
out. There is no pattern match ([SPEC.md](SPEC.md) §7.2).

The trust anchors (the Fulcio certificates and the Rekor log key) are the
Sigstore public-good values, written out in `verify-pack.py` as
`SIGSTORE_PUBLIC_GOOD_TRUST_ROOT` with the `sigstore/root-signing` commit
they came from. To use anchors you fetched and checked yourself, pass
`--trusted-root trusted_root.json`. When Sigstore rotates a key, a pack signed
under the new key needs a release of this verifier that carries it, or
`--trusted-root`.

The verifier does not check the Certificate Transparency timestamps (SCTs)
embedded in the signing certificate. The Rekor entry it does check contains
that certificate. As an optional second opinion that also checks SCTs, cosign
runs the same assertion:

```bash
cosign verify-blob --bundle manifest.json.sigstore.json \
  --certificate-identity https://github.com/Meilynx/meilynx-proxy/.github/workflows/integrity-pack-signed.yml@refs/heads/main \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  manifest.json
```

`fixtures/run-signature-cases.py` runs the verifier against a set of signed
and tampered test packs, and with `--cosign cosign` compares every verdict
with cosign's.

## Gateway evidence key

A gateway can hold an Ed25519 evidence key. It signs every record it seals,
the chain heads it signs from time to time (`records/head-signatures/`), and
the manifests of its packs and OCSF exports. The control plane attests the
key with the project's attestation key, and the pack carries those
attestations in `evidence-keys/attestations.json`. Pin the key you trust
once, out of band, and check every pack against it offline:

```bash
# a gateway enrolled with a control plane: the project's attestation key
python3 verify-pack.py --records records --manifest manifest.json \
  --attestation-key evidence-attestation-key.json

# a gateway with no control plane: the gateway's own key, as /readyz publishes it
python3 verify-pack.py --records records --manifest manifest.json \
  --gateway-key <64 hex characters, or an Ed25519 JWK or PEM file>
```

With `--attestation-key`, every attestation in the pack must verify under
the key you pinned, and every record signature, signed head and manifest
signature must verify under a key it attests. The verdict names the gateway
and the key:

```
SIGNED BY GATEWAY <proxy> (key sha256:…, key_seq 1), key attested by the project key you pinned
```

With `--gateway-key` (repeat it for each key of a chain whose key was
rotated; `--chain-signing-key` is its older name) the verdict says the key
was pinned by you, not certified. A pack signed by an evidence key and
checked with neither option exits `2`: nothing in the pack can say whose key
it is.

A pack that starts after a chain's first record can hold signatures under an
earlier key that the pack does not announce. The verifier counts them as not
checked, gives the fingerprint of that key when the chain names it, and exits
`2`, with or without `--allow-unsigned`. Pass both keys to check them:

```bash
python3 verify-pack.py --records records --manifest manifest.json \
  --gateway-key <current key> --gateway-key <earlier key>
```

A pack with signed records that announces no key at all exits `2` the same way
until you pass the gateway's key.

What fails (exit `1`): a signature under a key that no attestation covers or
that is not the key you pinned, a chain whose every signature is under a key it
says was held back, a key that took over from another without a
rotation the old key signed or an acknowledged loss, an edited record,
manifest or signed head, and a signed head that names another hash than the
pack's record, or its hash-only stub, at that sequence. A verified signed head after the last record
of a pack that claims the whole chain is "coverage not established" (exit
`4`).

What does not fail: a gateway that lost its key, or whose new key waits for
the project's approval, records why it stopped signing, and its records after
that point are unsigned. The verifier accepts them by hash only and says so;
a pack built in that state exits `3`, or `0` with `--allow-unsigned`. A new
key that the old one signed no rotation to is credited once the organization
approved it, from the sequence its attestation names, and the verdict prints a
`KEY DISCONTINUITY` line. The line says the old key was lost only when the
chain sealed that. Otherwise the key was replaced or lost, and the line says
the records do not show which. In a chain of evidence format v2, it is credited
with the records the pack shows were sealed after that approval. The rest are
listed as `NOT ATTESTED` and not counted ([SPEC.md](SPEC.md) §13.1).

A signature shows which gateway key signed the records, heads and manifest.
It does not show who held the key, or that no record is missing: whoever
runs the host can delete records, the key or the database
([SPEC.md](SPEC.md) §12).

## Chain-head anchors

A hash chain shows order and integrity, not time. A proxy that writes its
chain to a write-once store therefore timestamps the chain head periodically
with RFC 3161 tokens from two independent timestamp authorities (Sigstore's
TSA and GlobalSign), and stores the signed statement and the tokens next to
the chain. The authority sees only a 32-byte digest and a nonce. The format is
in [SPEC.md](SPEC.md) §6.1.

On a pack whose manifest is version 1.1, the verifier checks every anchor the
manifest lists and every anchor it finds next to the records:

- the statement is canonical JSON and names this chain at this sequence;
- the anchored `event_hash` equals the hash recomputed from the record, so a
  record changed or replaced after it was anchored fails with
  `the record changed after it was anchored`;
- each token is a granted RFC 3161 response over the statement's digest,
  signed by a certificate with the time-stamping purpose that chains to a
  trusted root valid at the token's time; SHA-1 is refused everywhere;
- the manifest's coverage summary agrees with the anchors that verified.

A pass prints `ANCHORS OK` with the sequence the anchors verify through and
the number of witnesses that verified. Records after the last anchor are
reported on the same line as not yet anchored. A pack with no anchors still
passes its chain check and prints `ANCHORS: none`. An anchor shows that the
covered records existed no later than the token's time and are unchanged
since (SPEC §6.1).

The roots of the two public witnesses are pinned in `verify-pack.py` with
their SHA-256 fingerprints and trust windows. A deployment that uses its own
timestamp authority passes that authority's root with
`--tsa-root <witness id>=<PEM file>`; the output then names the root and its
fingerprint, so a reviewer can check it against the authority's published
root. A witness with no root is exit `2`, not a pass.

An anchor shows that the covered records existed no later than the token's
time and are unchanged since. It does not show that the chain is complete,
and it does not vouch for the proxy's own clock: a record whose timestamp runs
more than five minutes ahead of its anchor is flagged, and the token's time
is the one to rely on.

`fixtures/run-anchor-cases.py` runs 37 token cases (valid and defective
tokens, including real Sigstore and GlobalSign tokens with altered
signatures, digests and certificates) and nine offline packs, checks that
every verdict matches the one the proxy's own verifier gave, and compares
each token verdict with `openssl ts -verify`.

## Segment objects

A chain's records are stored either one object per record,
`<seq:020>.bin`, or in segment objects, `<first:020>-<last:020>.seg`, each
holding up to 1,024 consecutive records separated by line feeds. Each record
inside a segment is byte-for-byte the per-record object it replaces, and its
hash is unchanged. The verifier reads both kinds under one chain prefix, in
any mix, from a bucket or from a records directory. The format is in
[SPEC.md](SPEC.md) §1, and the pack manifest that records each record's
segment (version 1.2) in §6.2.

- A record held by two objects with identical bytes prints
  `WARN seq=<n>: segment_overlap` and verifies once.
- A record held by two objects with different bytes fails with
  `segment_fork` (exit `1`).
- A missing range fails at the first record after it, which does not link to
  the record before the hole.
- A chain whose objects stop early verifies on the records present. That is
  a completeness question, not an integrity failure.

**Upgrade to 0.7.0 or later before verifying a chain written after the
segment rollout.** An older verifier reports a segmented chain as FAIL
(missing records) in `--bucket` mode, and exits `2` on a 1.2 manifest. It
never reports such a chain as a pass.

`fixtures/segments/` holds six packs built from the anchored sample: the
chain in segments, a mix of both layouts, an identical and a differing
overlap, a gap and a truncation, each with the exit code and lines it must
produce. `fixtures/run-segment-cases.py` runs each one offline and against a
stand-in bucket, and checks that the exported records are byte-identical to
the anchored sample's per-record objects.

## Local-chain evidence

A gateway that runs with no write-once store keeps its audit chain only in
its own database. Its `meilynx-proxy evidence-pack` command writes, for one chain, a pack
with the same layout as above: `manifest.json`, `records/<seq>.bin`, the
gateway's chain-head anchors under `records/anchors/`, a copy of this
verifier and a README. The manifest is version 1.4 with evidence class
`local-chain-not-write-once` ([SPEC.md](SPEC.md) §6.5), and it states what
the pack holds: the whole chain from sequence 0 up to the head the gateway
read (`claim`, §6.7).

**What such a pack can show.** Each record's hash recomputes from its fields,
and each record names the hash of the record before it: the records are
internally consistent. That alone does not show they were never changed,
because whoever holds the records and the unsigned manifest can recompute
every hash after a change. Where an anchor verifies, a timestamp authority
signed the chain head at that sequence: that head existed no later than the
token's time, and the hashed fields of the records up to it have not changed
since. A change to such a record after it was anchored fails, for a reader
who holds that anchor.

**What it cannot show.**

- **Who produced it**, unless the gateway signs with an evidence key (see
  "Gateway evidence key"). Without one the pack is unsigned: the manifest is
  only as trustworthy as the way you received it, and the verifier exits `3`
  unless you pass `--allow-unsigned`.
- **That the history is complete.** The records come from a database on a
  volume the gateway's operator controls. They are not write-once: no
  write-once store ever confirmed them, and whoever controls that volume can
  rewrite or remove records before a pack is built.
- **That records were not rewritten before they were anchored.** A record
  becomes tamper-evident only once a head that a timestamp authority signed
  covers it, and then only for a reader who holds that anchor, and only for
  its hashed fields. A history
  rewritten before its first anchor cannot be detected, and records after
  the last anchor are shown only to be consistent with each other. The
  anchors inside a pack come from the same gateway as the records; anchors
  you obtain separately, for example from the gateway's export sink, do not
  depend on the pack.

**How truncation shows up.** If you hold anchors from the gateway's export
sink, copy them into `records/anchors/` before you run the check. An anchor
that names a head after the pack's last record, and whose token verifies,
shows that the chain went on past what the pack holds. The verifier then
prints

```
COVERAGE anchor seq=4: a verified anchor (…) names chain … at seq=4, after this pack's last record seq=2; …
COVERAGE NOT ESTABLISHED through seq=4: no anchor of this pack failed, but it claims chain … only up to its head at seq=2, …
INTEGRITY OK, COVERAGE NOT ESTABLISHED: all 3 events verified, … This is not a tampering verdict.
```

and exits `4`. The pack may have been built before that anchor, records may
have been removed from its end, or the anchor may belong to another gateway's
chain of the same name; nothing in the pack says which. Ask for a pack that runs
through the anchored sequence. The manifest's claim is unsigned, so the
verifier also refuses a local-chain pack whose claim was edited to a window
(exit `1`). If you know how far the chain had reached from another source,
for example the head the gateway reported to its control plane, pass
`--require-through <seq>`: a pack whose records are not
verified up to it exits `4`, whatever the manifest claims, unless `1` or `2`
outranks it. Release 0.32.0 compares it with the
range the manifest states, so it passes a pack whose last records were taken out
of it and of its manifest, when the range was kept (SPEC §6.7).

The output of a clean local-chain pack carries these lines:

```
EVIDENCE CLASS: local-chain-not-write-once (records read from a gateway's own local hash chain; no write-once store confirmed them, so this pack cannot show that its history is complete).
CLAIM: the whole chain … from seq=0 up to its head at seq=4
ANCHORS OK: verified through seq=4, 2/2 witnesses
AUTHENTICITY NOT ESTABLISHED: this pack carries no signature (window A). …
OK: all 5 events verified. Authenticity not established (unsigned pack, accepted with --allow-unsigned). [evidence class: local-chain-not-write-once]
```

**Evidence modes.** A gateway seals its evidence mode (`write_once` or
`local_chain`) as a record at every start. The verifier prints one line per
seal, `EVIDENCE MODE seq=1: write_once (derived)`, and where the mode
differs from the seal before it, `EVIDENCE MODE CHANGED at seq=4:
write_once -> local_chain (configured)` in its place. A manifest that lists
the modes (`evidence_modes`, [SPEC.md](SPEC.md) §6.8) must list exactly the
seals in the records; otherwise the pack fails with `FAIL evidence_modes`
lines instead.

**Restored backups.** A gateway can also write a pack from the restored copy
of a backup of its chain, once a restore test of that copy passed its digest
and integrity checks. Such a pack is a local-chain pack with evidence class
`restored-backup-not-write-once` and a `restored_backup` section naming the
backup, the restore test and the chain head sealed for the backup
([SPEC.md](SPEC.md) §6.5). The verifier prints `RESTORED BACKUP: backup … taken
… (sha256 …), restore test … at …: passed.` and adds `[restored backup: …,
restore test …]` to every verdict line. It fails a pack that does not end at
the sealed head, a section that contradicts the manifest, and a pack whose
restore test the gateway recorded as failed (exit `1`). A restored-backup
pack shows that the backup restores to a chain that verifies up to that
head; it does not show that the live chain still holds those records.

`fixtures/local-chain/` holds eleven packs: a clean local-chain pack, the
same chain packed at an earlier head and checked against the later anchor
(exit `4`), that pack with its claim edited (exit `1`), a chain with a
change of evidence mode, the same chain with the change left out of the
manifest (exit `1`), and the six judgment verdict packs described below.
`fixtures/run-local-chain-cases.py` runs each one with its expected exit code
and output lines; `fixtures/gen-local-chain-fixtures.py` writes them and says
where each record comes from.

## Witness files

A local-chain pack comes from the gateway whose record it is, and so do the
anchors inside it. A gateway enrolled with a control plane also reports its
chain heads there, on every heartbeat, and uploads each anchor statement
with its timestamp tokens. The control plane verifies the tokens when they
arrive and keeps everything append-only. The organization's compliance
members download it for one gateway as a witness file (a ZIP archive with
`witness-manifest.json`, the statements and tokens under `anchors/` and the
heads the gateway signed under `head-signatures/`, [SPEC.md](SPEC.md) §6.9),
and check a pack against it:

```bash
python3 verify-pack.py --records ./records --manifest manifest.json --allow-unsigned \
  --witness anchor-file.zip --witness-key attestation-key.jwk --receipt receipt.json
```

- A pack that contradicts a witnessed head inside it fails (exit `1`): the
  record at that sequence carries another hash than the one the gateway
  reported or a timestamp authority saw.
- A pack that ends before a witnessed head is coverage not established (exit
  `4`), whatever its manifest claims. Ask for a pack that runs through it.
- A pack that starts after every witnessed head is coverage not established
  too: it holds no record to compare a head with. It fails (`1`) when a head
  that counts is at the last sequence of a retired span and the retirement
  receipt sealed another hash there.
- When the check of the pack's records ends at cannot evaluate, for example
  because no key checked a retirement receipt, the witness file is not judged,
  and a `NOTICE` says so. An ordinary record signature that no key checks does
  not stop the comparison.
- The pack must be labelled with the file's gateway; a file of another
  gateway is cannot evaluate (exit `2`).

**Which heads count.** A head backed by a timestamp token counts on the
timestamp authority's signature alone, when the anchor statement names the
gateway. A head the gateway reported between anchors counts only when the
witness file is signed with the project's evidence attestation key and you
pin that key (`--witness-key`; `--attestation-key` also pins it, and checks
the pack's own evidence keys). An unsigned witness file counts only
timestamp-backed heads, and the verifier says so; a control plane that has
no attestation key configured serves unsigned files.

**What it shows.** A witnessed head shows that the gateway reported that
head, or that a timestamp authority saw it, at that time. A pack that passes
is tamper-evident against the witnessed heads: a record the gateway changed
or removed at or before a witnessed head no longer matches it. It does not
show that the records behind a head were kept, or anything about records
written after the last witnessed head.

**Receipts.** `--receipt FILE` writes the run's conclusion as content-free
JSON (`meilynx.verification_receipt.v1`, SPEC §6.10): the gateway, the
chain and its bounds, the SHA-256 of the pack's manifest and of the witness
file, the highest witnessed head that counted, the verifier's version and
the SHA-256 of the file that ran, and the exit code. It is unsigned, and
re-running the same verifier on the same inputs gives the same receipt apart
from its time.

`fixtures/witness/` holds nine witness files for the local-chain packs and
the two schemas with an example each; `fixtures/run-witness-cases.py` runs
twenty checks against them and `fixtures/gen-witness-fixtures.py` writes
them and says where each byte comes from.

## Judgment verdict receipts

A gateway can run judgments: checks of a model request against an
organization's policy, each with a verdict (`PASS`, `FLAG` or
`INDETERMINATE`) and a reason code. Every verdict is sealed in the
gateway's chain as a receipt (a v1.21, v1.22 or v1.24 `judgment_verdict` record),
after the request it judged and on the same chain. For each receipt the
verifier checks that:

- **it is intact.** Its hash recomputes, and the two parts stored beside the
  hash match the digests the hash covers: the receipt as the gateway uploads
  it, and the part the gateway keeps only in its own audit store;
- **it says what was sealed.** The verdict, reason code, judgment, pack
  digest and the other sealed facts are the ones the stored receipt states;
- **it is linked to the record it judged.** The receipt names that record by
  its event id, event hash and sequence number. When the pack holds the
  record at that sequence, it must be that record, and it must come before
  the receipt. A judged record outside the pack's window is not a failure:
  the receipt's hash still binds the three values.

A v1.22 receipt also records how the judge was given its input, and the
verifier checks that:

- **its stored parts are closed.** The uploaded part
  (`judgment_verdict.v2`) and the local part (`judgment_verdict_local.v2`)
  hold exactly their listed keys, each of its type, fixed vocabulary and
  format, and `null` only where the format allows it. A key the format does
  not list fails the receipt.
- **its input facts agree.** `input_form` is `redacted` or `raw` (one form
  for every input of the judge call). A raw judgment that reached a backend
  names the organization's permission that covered that backend
  (`raw_input_grant`); no other receipt names one. A raw judgment with no
  covering permission is `INDETERMINATE` with reason code
  `raw_input_not_permitted`, and reached no backend. The local part holds
  the digest of the exact input block the backend received
  (`judged_input_sha256`) exactly when a backend was sent one.
- **its stage and snapshot fit the judged record.** `stage` says where the
  judgment ran (`pre_request`, `post_response` or `tool_call`) and
  `snapshot` what was judged: the forwarded request (only before the
  request), the complete or partial candidate reply of a model request (only
  after the response), or the arguments of an MCP tool call
  (`tool_arguments`, exactly at the `tool_call` stage). When the pack holds
  the judged record, `tool_arguments` and the `tool_call` stage must judge
  an MCP tool call, and the other snapshots a model request.

A v1.24 receipt is a v1.22 receipt for one new reason code,
`pacing_limited`: a judgment left unanswered because the gateway's own
request pacing for the judge held it in the queue. It is always an
`INDETERMINATE` from no source, settled at the gateway, with no backend.
The code on any other version, or a v1.24 stamp on any other code, fails
the receipt.

`rule_sha256` is the digest of the rule as the gateway received it; the pack
does not hold the rule, so the verifier checks only its format. The
trigger-floor ids in the local part (`floor_triggers`) name the rule, the
term and the language, never the matched text.

An edit to any of these fails the pack at the receipt (exit `1`).

**What a receipt does not show.** The uploaded part carries ids, digests,
numbers and fixed vocabularies, and no text of the conversation. The judge's
reason and the spans it quoted are in the local part only, which the
gateway keeps in its own encrypted audit store and which a content-stripped
pack removes. A pass shows that a verdict was recorded and has not changed
since; it does not show that the verdict was right, or that every request
that should have been judged has a receipt.

```bash
python3 verify-pack.py --records fixtures/local-chain/judgment-verdicts/records \
  --manifest fixtures/local-chain/judgment-verdicts/manifest.json --allow-unsigned
```

The fixture chain holds two requests and three receipts: a `FLAG`, a `PASS`,
and a verdict of a rule whose judgment pack was not loaded, which names no
pack version. `judgment-verdicts-edited` is the same chain with one
receipt's uploaded part and another's reason edited after sealing, and
`judgment-verdicts-relinked` has a receipt sealed with a link to another
record than the one at the sequence it names; both exit `1`
([SPEC.md](SPEC.md) §4.3).

```bash
python3 verify-pack.py --records fixtures/local-chain/judgment-verdicts-v2/records \
  --manifest fixtures/local-chain/judgment-verdicts-v2/manifest.json --allow-unsigned
```

The v1.22 fixture chain holds a model request, an MCP tool call and four
receipts: a `FLAG` judged on raw input under a permission, a `PASS` judged
on the redacted forwarded request, a `PASS` judged on the tool call's
arguments, and a raw judgment refused for want of a permission.
`judgment-verdicts-v2-malformed` is the same chain sealed with four receipts
that break the v1.22 rules, and `judgment-verdicts-v2-relabelled` the clean
chain with one receipt's stamp edited to v1.21; both exit `1`.

## Control probe runs

A gateway can run scheduled negative tests of its own rules: synthetic
inputs each rule is expected to catch or let through, evaluated through its
governance engine with the policy in force, without calling a model
provider. Each run is sealed in the gateway's chain as one v1.23
`control_probe_run` record. For each run the verifier checks that:

- **it is intact.** Its hash recomputes, and the two parts stored beside the
  hash, the probe sets used and the per-case results, match the digests the
  hash covers;
- **its parts are closed.** Each is the canonical form of a sorted array of
  objects with exactly their listed keys and fixed vocabularies;
- **its counts are its results'.** The passed, failed and not-applicable
  counts the hash binds are the counts of the stored results, and the run's
  shadow flag is set exactly when a case ran in shadow mode.

An edit to any of these fails the pack at the run (exit `1`). A record whose
parts are not in the pack is not a failure: the verifier notes that their
digests are bound but not checked.

**What a run does not show.** The record carries ids, digests, counts and
fixed vocabularies, and no input text. A pass shows that the stated results
were recorded and have not changed since; it does not show that the gateway
ran the cases against the bundle it names. A case in shadow mode shows what
the policy would have done, not that it blocked anything.

```bash
python3 verify-pack.py --records fixtures/local-chain/control-probe-runs/records \
  --manifest fixtures/local-chain/control-probe-runs/manifest.json --allow-unsigned
```

The fixture chain holds two runs: one in shadow mode that passed every case,
and an enforcing run with one failed case and one that did not apply.
`control-probe-runs-edited` is the same chain with the failed case's result
edited to a pass after sealing, and `control-probe-runs-miscounted` a run
sealed with counts its results do not add up to; both exit `1`
([SPEC.md](SPEC.md) §4.3).

## AI system packages

Evidence format v2 attributes each record to the AI system, the route or the
connection it was sealed for, and starts each chain from a genesis that names
its run and chain. The verifier reads v2 records and earlier records in the
same walk, and reads a project id in an earlier record as its scope id. A pack
of one v2 chain carries a manifest 2.0 of kind `chain`, and is checked like
any other pack.

An AI system package holds one AI system's evidence for a period: a chain pack
per scope, the signed roots and key proofs of each run's registry, and the
statements the control plane signed about which scopes, routes and runs
belong to the system. Pass its manifest alone, with the cell's attestation
key:

```bash
python3 verify-pack.py --manifest system-package/manifest.json \
  --attestation-key attestation-key.jwk
```

The verifier checks every chain pack, then that the package is complete:
every chain the registry proves for the system's keys is present and walked
to the head the registry lists, and no chain of another system is counted.
From the first root that lists a route or scope, every later root must list it
too. Before that, the package must prove the run held nothing of it, at every
root inside the time the system had it. A missing proof exits `4`. A route or
scope the system gained during the period needs no proof for the time before.
Where a chain goes on from an earlier one, or records that a route was bound or
moved or a draft system merged, the verifier checks the statement against the
chains the package holds and the binding the control plane signed, and says
when it could not compare a head.
Records sealed after the last anchored root that proves their chain are
listed as `UNCOVERED` and the verifier exits `5`: they verified, but nothing
yet proves the set complete. So does a run that is still open when its last
anchored root is older than the end of the period: nothing in the package
shows what the run sealed after that root. Export the package again once the
run has a later anchored root, or has ended.

A coverage statement says which runs held the system's chains, and whose
listing of the bucket that rests on: the gateway's signed report of its own
bucket, or the control plane's own listing beside that report. The verifier
prints which one in a `COVERAGE` line. A statement the control plane could not
establish exits `4`.

The verifier also checks the timestamp tokens beside the registry's anchors.
A token from a witness it has no root for exits `2`; pass that root with
`--tsa-root ID=FILE`. An anchor with no token is named in a `NOT TIMESTAMPED`
line, and the verdict does not change: only the gateway's own clock says when
that root was signed.

A gateway numbers the answers it gives for an AI system. When it could not
seal the record of an answer, it seals a marker in the same chain that stands
for it. A chain or package with markers passes, and its verdict line says how
many answers have no record:

```
OK: all 4 events verified, and the manifest signature verified. 2 answer(s) NOT RECORDED, in 1 gap marker(s).
```

A number with neither a record nor a marker fails (exit `1`). When the gateway
lost count over an interval, the line says the number is `UNKNOWN`, and never
gives zero for it ([SPEC.md](SPEC.md) §13.7).

A pass says the package is complete as presented and signed. When the manifest
of a chain pack carries no signature and you passed `--allow-unsigned`, it leaves out "signed" and
says that authenticity is not established. `--receipt`,
`--witness` and `--require-through` are refused with a system package (exit
`2`); verify a chain pack under `scopes/` on its own with them. The format and every rule are in [SPEC.md](SPEC.md) §13.

## Monthly evidence packages

An organization can send a report each month as an evidence package: a report
and its anchors. It is a ZIP archive with `report.pdf`, one anchor file (a
witness file, see "Witness files") per self-hosted gateway, and a signed
`package-manifest.json`. Check it on its own, with the attestation key the
organization gave you:

```bash
python3 verify-pack.py --evidence-package package.zip \
  --attestation-key attestation-key.jwk
```

- `0`: the manifest is signed by that key, and the report and the anchor files
  are the ones that were signed together. None is missing, added or changed.
- `1`: something is missing, added or changed, or the signature is not by the
  key you passed. The output names each file.
- `2`: the package cannot be evaluated. You passed no `--attestation-key`, or
  the package has a format this verifier does not read.

A gateway without an anchor file is listed with the reason. A gateway that
Meilynx hosts never has one.

The package holds no records: they stay with the organization. An anchor file
shows the state of a gateway's audit trail at the times stated in it, and says
nothing about what the report says. To check records against it, take the
anchor file out of the package and pass it as `--witness` with an Integrity
Pack of its gateway. The format is in [SPEC.md](SPEC.md) §14.

## Further checks

Each of these runs with the chain check and ranks its verdict against it by
the same exit-code precedence.

- **Decision receipts and the control-plane chain** (no flag). A
  `decision_receipt` record's evidence digest, clock arithmetic and evidence
  entries are checked against the pack, the manifest's `decision_receipts`
  index against the receipts, and, on a manifest 1.3 or later pack that
  carries one, the control-plane chain from its genesis, with each receipt's
  anchor checked against it ([SPEC.md](SPEC.md) §4.3, §6.3, §6.4).
- **The range the manifest states** (no flag). The verifier compares it with the
  records in the pack. A pack that stops before the range ends, or whose manifest
  lists no records, is `4`, or `1` or `2` when another check gives that. A record
  outside the range fails (`1`) ([SPEC.md](SPEC.md) §6.7).
- **The chain's closing entry** (no flag). A closing entry states how many
  records were sealed in a chain. A pack that ships one as `chain-finalized.json` is
  compared with it. When the verifier looked for the pack's records, an entry it can read, of the
  pack's chain, that counts records after the last one gives `RECORDS MISSING`, with their
  number and sequences, and the exit code is `4`, or `1` or `2` when another check gives that. An entry that does not count
  the pack's last records has the same exit code. An entry of another chain
  fails (`1`), and so does one that counts up to the pack's last record and names
  another hash for it, when that record verified. No signature covers the entry.
  For a
  pack without one, this check prints nothing ([SPEC.md](SPEC.md) §6.14).
- **Evidence class and content-stripped packs** (no flag). A 1.4 manifest's
  `evidence_class` is printed on every verdict line; a content-stripped pack
  (manifest 1.5, or 2.0 of a v2 chain) is verified from its sealed digests,
  linked through its hash-only stubs, and refused if a record still carries a
  removed field or a caller-set value outside its closed class. Such a pack
  carries no captured content, personal data or free text ([SPEC.md](SPEC.md)
  §6.5, §6.6, §13.2).
- `--ocsf-export PATH`, with `--ocsf-public-key JWK`: check an OCSF export
  of the chain (a `.manifest.json`, a day's `index.json`, or a directory)
  against the pack: each object's digest, each manifest's signature, and
  every exported event's chain coordinates and digests against the pack
  record at that sequence ([SPEC.md](SPEC.md) §9).
- `--conditions-sha256 HEX`, with `--conditions-acceptance FILE` for a pack
  that does not carry the control-plane chain: the customer-conditions
  verdict for the condition set whose digest you hold, counting the records
  in the window sealed under it, its gaps and its exceptions
  ([SPEC.md](SPEC.md) §10).
- **Judgment verdict receipts** (no flag). A v1.21, v1.22 or v1.24
  `judgment_verdict` record is checked for its stored parts, its sealed
  facts and its link to the record it judged; a v1.22 or v1.24 record also
  for its closed parts, its input facts, its stage and its snapshot, and a
  v1.24 record for the one shape of a `pacing_limited` verdict (see
  "Judgment verdict receipts").
- **Control probe runs** (no flag). A v1.23 `control_probe_run` record is
  checked for its stored probe sets and case results and for its counts
  (see "Control probe runs").
- **Retention retirements** (no flag). A v1.27 `retention_retirement` record
  is checked for its span, times and members. In a manifest 1.6 pack, a
  range of records that is not in the pack verifies as retired only when
  signed receipts of the pack's own store, restated by the manifest's
  `retirements` ledger, cover it exactly; any other gap fails. The verdict
  names the retired records and says the retention policy was not checked,
  unless you supply it ([SPEC.md](SPEC.md) §4.3, §6.11). A chain-head
  anchor kept over a retired record is checked against the receipt that
  retired it: at the span's last record its head must be the hash the
  receipt sealed. It is reported as retired and never counted as anchoring
  coverage ([SPEC.md](SPEC.md) §6.1).
- `--retention-policy PATH`, with `--retention-policy-key FILE`: check each
  retirement receipt against the signed retention policy revision it names.
  Give the revisions as files, or a directory of `.json` files, and pin the
  project's bundle signing key (a P-256 JWK or PEM public key; it is not the
  attestation key). Each revision's signature is checked under the pinned
  key over a statement the verifier builds from the policy's own digest, the
  revisions against each other (linked, retention never decreasing), and
  each receipt against its revision: the digest it names, the retention when
  it was sealed, and the revision's holds (a hold names the chain by the
  receipt's chain id or by the name the pack's prefix gives it). A copy that is unsigned, forged
  or for another project, and a receipt the policy does not allow, fail
  (exit `1`), including a receipt sealed, or a run started, before the
  revision it names was issued (allowing 300 seconds of clock skew). A receipt whose revision you did not supply still reads as
  retired, with that revision "not supplied". The verdict then says
  `policy checked` instead of "not checked"; it never says the chain is
  complete ([SPEC.md](SPEC.md) §6.13).
- **Pack source** (no flag). A manifest's `source` names the store the
  records were read from and what the pack generator observed about its
  immutability. It is printed before the records and on every verdict line
  of a pack not from a GCS bucket; a section that contradicts the manifest
  fails, and an S3 bucket whose Object Lock was not confirmed is labelled,
  never failed. An S3 pack also states the retention the generator read on
  each record and anchor version it packed; it is labelled immutable only
  when the bucket's lock is compliant and every one of those versions is
  retained in compliance mode to the floor ([SPEC.md](SPEC.md) §6.12).
- **Gateway evidence key** (`--attestation-key JWK` or `--gateway-key KEY`).
  Attestations, record signatures, signed chain heads and evidence-key
  manifest signatures (see "Gateway evidence key").
- **Compliance records** (no flag). A v1.20 `compliance_record` record, one
  item a proxy retrieved from a vendor's compliance API with the customer's
  own credential, binds the stored item, its file bytes and its findings
  through digests the verifier recomputes ([SPEC.md](SPEC.md) §4.3).
- **Record signatures** (no flag; `--gateway-key KEY` pins the key,
  `--chain-signing-key` is its alias).
  Every record's `record_sig` is checked over its chain coordinates, and
  records sealed before signing started are reported as an unsigned prefix.
  Pass the key the proxy publishes on `/readyz` (`chain_signing_public_key`)
  and the newest signed record must verify under it, so a chain re-signed
  under another key fails. Signatures no key checked are counted, and the
  pack exits `2` ([SPEC.md](SPEC.md) §11).
  `fixtures/run-record-sig-cases.py` runs the verifier against chains the
  proxy's own writer sealed: intact, rewritten with the signatures kept, and
  rewritten with them removed.
- `--certificate-identity` and `--certificate-oidc-issuer`: the signer a
  signed pack must carry (see "Signed packs").
- `--tsa-root ID=FILE`: a customer witness's root for chain-head anchors
  (see "Chain-head anchors") and for the anchors of a run registry (see "AI
  system packages").
- `--require-through SEQ`: the sequence you expect the pack to reach, from a
  source other than the pack; a pack whose records are not verified up to it
  exits `4`, unless `1` or `2` outranks it (see "Local-chain evidence").
- `--export-records DIR`: write every record read, including control-plane
  records and anchors, as per-record files for a reviewer without bucket
  access.

## What a passing verdict means, and what it does not

A pass proves that, for every record in the window:

- the record's hashed fields are byte-for-byte what they were when the record
  was written, for a pack whose records come from a write-once store or are
  covered by an anchor you hold. For a local-chain pack, records after its
  last anchor are only shown to be consistent with each other (see
  "Local-chain evidence"); and
- the records form one unbroken sequence from the genesis value, with no
  insertion, deletion or reordering. When a `NOTICE` line says that the pack
  starts inside its chain, the sequence starts at the pack's first record, and
  the link of that record to the one before it was not checked. When a
  `RETIRED` line names a range, the pack does not hold those records: a sealed
  receipt in it accounts for them ([SPEC.md](SPEC.md) §6.11).

It does **not** prove:

- for an unsigned pack, that no record was removed. Three packs can pass: one
  whose last records were taken out and whose range was lowered, one whose
  records were numbered and sealed again after some were taken out, and one that
  was cut at the front and labelled a window. Record signatures do not show the
  first: the records that are left keep theirs. The first two do not pass
  when a head that counts (`--witness`), witnessed before the change, is at the
  first record taken out, or later. A hash-only stub at that head can still pass, because the
  verifier compares the hash the stub states. For the third, a `NOTICE` says
  that the pack starts inside its chain ([SPEC.md](SPEC.md) §2, §6.7).
- that the window is complete, meaning that every AI interaction that
  happened was routed through the proxy and recorded. Completeness is a
  deployment property (routing enforcement), not a chain property. The
  verifier reports a shortfall only when it holds evidence of one (exit `4`,
  see "Local-chain evidence"). An AI system package goes further: it proves
  that no chain its runs registered for the system is missing, and says how
  many of the answers its gateways numbered have no record (see "AI system
  packages").
- for a local-chain pack, that the records were never rewritten before the
  pack was built. Its store is not write-once; anchors bound what could have
  changed (see "Local-chain evidence").
- that fields outside the hash preimage are unchanged. Which fields are
  hashed is listed per record version in [SPEC.md](SPEC.md). For LLM-lane
  records sealed under a capture policy (v1.10 and later), digests of the
  prompt, response, findings and tool calls are in the preimage and the
  verifier checks the stored content against them; without a capture policy
  that content is stored but not bound. For MCP-lane records a digest of the
  payload is in the preimage.
- who wrote the record. A signed pack (`manifest.json.sigstore.json`) binds
  the manifest to the signing identity, and the manifest binds each record's
  hash. A record signature (`record_sig`) binds each record to the proxy's
  chain signing key (its evidence key), not to a person or organisation.
- for a judgment verdict receipt, that the verdict was right. A receipt
  shows which judgment produced which verdict on which record, and that the
  record of it has not changed.
- when a record was written, unless the chain is anchored. Without anchors
  the record's timestamp is the proxy's own clock. With anchors, the token's
  time bounds when the covered records existed.

## Versions

The verifier understands chain records with `schema_version` v1 through
v1.28 and v2, stored per record or in segment objects, and pack manifests 1.0
through 1.6 and 2.0 (1.1 adds chain-head anchors, 1.2 the storage layout, 1.3 the
control-plane chain, 1.4 the evidence class label, 1.5 the content-stripped
pack with its hash-only stubs, 1.6 the retirements ledger, 2.0 the v2 chain
pack, which may be content-stripped, and the AI system package). It declares
the pack features it checks in
`VERIFIER_CAPABILITIES`: `chain-anchors-v1`, `segmented-records-v1`,
`decision-receipts-v1`, `evaluation-trace-v1`, `data-reach-evidence-v1`,
`control-plane-chain-v1`, `ocsf-export-v1`, `customer-scope-v1`,
`per-tenant-signer-v1`, `evidence-class-v1`, `content-stripped-v1`,
`customer-conditions-v1`, `record-signatures-v1`, `compliance-records-v1`,
`local-chain-evidence-v1`, `coverage-claim-v1`, `evidence-modes-v1`,
`gateway-evidence-key-v1`, `judgment-verdicts-v1`,
`judgment-verdicts-v2`, `control-probe-runs-v1`, `judgment-verdicts-v3`,
`witness-file-v1`, `verification-receipt-v1`, `context-provenance-v1`,
`provenance-verifications-v1`, `judgment-verdicts-v4`,
`retention-retirement-v1`, `judgment-verdicts-v5`, `pack-source-v1`,
`restored-backup-evidence-v1`, `retention-policy-v1`, `evidence-format-v2`,
`system-package-v1`, `evidence-package-v1`, `evidence-answers-v1`,
`content-stripped-v2` and `chain-finalization-v1`.
A record of an unknown
version or kind fails verification rather than being skipped; a manifest of
an unknown version, storage layout, evidence class or content claim is
cannot evaluate (exit `2`). Changes to the verifier are listed in
[CHANGELOG.md](CHANGELOG.md). The canonical source of this file is the
`meilynx-integrity-pack` crate in the proxy; releases here are byte-identical
copies tagged with the proxy commit they came from.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).

Questions and findings: hello@meilynx.com
