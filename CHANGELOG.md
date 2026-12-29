# Changelog

## 0.33.0 (2026-12-28)

- `verify-pack.py` from meilynx-proxy `main` (`11328aba`), byte-identical.
- **How far a pack reaches is now read from the records in it.** 0.32.0 takes the pack's
  end from the manifest for `--require-through`, and passes packs that have records missing. The verdict of
  these packs changes. "Pass" is exit 0 with `--allow-unsigned`, and exit 3
  without it. If you accepted a pack like these with an earlier release, check it
  again.

  | An unsigned pack | 0.32.0 | 0.33.0 |
  |---|---|---|
  | with records taken out of the middle, and the next record linked to the one before the gap (SPEC §2) | pass | 1 |
  | with a record that states another `sequence_number` than its manifest entry (SPEC §2) | pass | 1 |
  | whose manifest lists a sequence twice, at a hash-only stub that links to itself (SPEC §2) | pass | 1 |
  | whose manifest entry states another `stored_event_hash` than its record (SPEC §6) | pass | 1 |
  | with a hash-only stub whose `event_hash` is not a hash (SPEC §6.6) | pass | 1 |
  | with a record outside the range its manifest states (SPEC §6.7) | pass | 1 |
  | whose last record is before the end of the range its manifest states (SPEC §6.7) | pass | 4 |
  | whose manifest lists no records, names no retirement receipt and has a range this verifier can read, or none (SPEC §6.7) | 1, a Python error | 4 |
  | with a 1.0 manifest that states a range which is not two sequence numbers (SPEC §6.7) | pass | 2 |
  | that is one window and starts inside its chain, with no `retirements` ledger, or an empty one in a 2.0 manifest (SPEC §6.7) | 1 | pass, with a `NOTICE` |
  | with a closing entry of its chain whose count ends after the pack's last record, or before it (SPEC §6.14) | pass | 4 |
  | with the closing entry of another chain, or one that ends at the pack's last record, which verified, and names another hash for it (SPEC §6.14) | pass | 1 |
  | with a closing entry this verifier cannot read (SPEC §6.14) | pass | 2 |
  | checked with `--require-through`, whose last record is before that sequence and whose range is not (SPEC §6.7) | pass | 4 |
  | checked with `--witness`, whose manifest states no range (SPEC §6.9) | 2 | compared with the witness file |
  | whose manifest has no `prefix` and no `anchoring` section, checked with `--witness` (SPEC §6.1) | 2 | compared with the witness file |
  | whose manifest has no `prefix` and has an `anchoring` section (SPEC §6.1) | 1 | read as the chain at `audit/` |
  | whose manifest is there and cannot be opened, checked without `--records` | 2 | 1 |
  | checked with an empty `--witness` value | checked without a witness file | 2 |
  | with a signed head of the pack's own chain, checked under a key you pass, that names another hash than the hash-only stub at its sequence, or that a key signed there which the records held in full show was replaced and did not come back (SPEC §12) | pass | 1 |
  | given as one records file that holds two copies, with different content, of a sequence the manifest lists, the last of them sound (SPEC §1) | pass | 1 |
  | given as one records file, with a signed head beside it on which the same pack, given as a directory, fails or stops (SPEC §12) | pass | 1 or 4 |
  | given as one records file, a JSON object that names its list `records` twice, the last one sound (SPEC §1) | pass | 1 |
  | with a signed head that is a directory, or a link to nothing (SPEC §12) | pass | 1 |
  | of hash-only stubs alone that claims its chain up to the head, with a verified signed head of that chain after its last record (SPEC §12) | pass | 4 |
  | at the prefix `audit/`, of records that name another chain, with a verified signed head that names `legacy-flat` (SPEC §12) | not judged | judged as the pack's own |

- **An unsigned pack that was cut at the front and labelled a window can now
  pass.** 0.32.0 fails it (exit 1). The verifier cannot tell it from a pack that
  was made as a window. It prints a `NOTICE` that the pack starts inside its chain
  and that the link of its first record was not checked. The `CLAIM` line gives
  the range (SPEC §6.7). A `local-chain-not-write-once` pack that claims a window
  still fails.
- **What the verifier does not find in an unsigned pack.** Someone can take out the last
  records and lower the range the manifest states. That changes no signature of
  the records that are left. Someone who can rewrite the chain can take records
  out of the middle, number the rest again and seal them. Both packs can pass. They do
  not when a head that counts (`--witness`), witnessed before the change, is at the
  first record taken out, or later. A hash-only stub at that head can still pass, because the verifier
  compares the hash the stub states (SPEC §2).
- **Exit 4 for a pack that stops before its range ends is not a tampering
  verdict.** The pack may have been asked for more than the chain held, or its last
  records may have been removed; nothing in the pack says why. Ask for one whose range ends
  at the chain's last record.
- **The closing entry of a chain** states how many records were sealed in the chain. The
  verifier reads it from `chain-finalized.json`, beside the manifest, when the
  pack has one. No signature covers that file.
- **A last record that is in the pack and could not be checked is not called
  missing.** When the run gets to the closing entry, and the entry can be read, is of the pack's chain and ends at that record,
  its line says `CANNOT EVALUATE chain end`.
- **The receipt.** Its sequences and its `head_event_hash` are of the records the
  verifier read at the sequences the manifest lists. Its `coverage` is `established` only when the run exits 0 or 3. A hash-only stub that passes its checks counts for it.
- **A system package refuses `--require-through` and `--witness`** (exit 2). It
  did not apply them before. 0.32.0 refused `--receipt <file>`. Check each chain pack under
  `scopes/` on its own with them (SPEC §13.3).
- **A system package with an unsigned chain pack** is no longer called signed when
  you pass `--allow-unsigned`. The exit code is still 0 (SPEC §13.5).
- One new capability, `chain-finalization-v1`.
- `--self-test`: 479 assertions pass (369 in 0.32.0).
- The witness receipt example bumped to 0.33.0.

## 0.32.0 (2026-12-26)

- `verify-pack.py` from meilynx-proxy `main` (`3966003a`), byte-identical.
- **Who this reaches.** A reader of a content-stripped pack of a chain in
  evidence format v2. Any other pack a Meilynx gateway writes gives the same
  verdict as under 0.31.0.
- **A content-stripped pack of a v2 chain now verifies** (SPEC §6.6, §13.2).
  Its manifest 2.0 carries the same signed claim as a 1.5 manifest: `content`,
  `removed_fields` and an optional `stubs` list. The records verify from their
  sealed digests, and the verdict line ends with `[content: stripped]`. Before,
  the pack could not be evaluated (exit 2), with `manifest 2.0 carries content,
  removed_fields, which only 1.5 defines`.
  - A manifest that says `content: stripped` and does not list exactly the
    removed fields of SPEC §6.6 cannot be evaluated (exit 2). The same goes
    for a record that still carries one of them.
  - Only the pack of one v2 chain may carry the claim. On an AI system package,
    or on a manifest 2.0 of an earlier chain, it cannot be evaluated (exit 2).
  - A number that a stub's record may carry is counted as an answer in a
    record the pack does not hold (SPEC §13.7), never as missing.
- **A stub must name its chain's record format.** A hash-only stub that names
  v2 in an earlier chain, or an earlier version in a v2 chain, fails (exit 1).
  0.31.0 did not check this in a 1.5 pack.
- **An AI system package does not take a content-stripped chain pack** (SPEC
  §13.3). Its completeness is checked on full records. The verifier says so in
  a `CANNOT EVALUATE` line and does not read that pack, so its chain counts as
  absent from the package.
- One new capability, `content-stripped-v2`. No new flag, record version,
  manifest version or exit code.
- `--self-test`: 369 assertions pass (368 in 0.31.0).
- The witness receipt example bumped to 0.32.0.

## 0.31.0 (2026-12-26)

- `verify-pack.py` from meilynx-proxy `main` (`f8948179`), byte-identical.
- **Who this reaches.** Three groups: a reader of evidence format v2, a reader
  of a monthly evidence package, and a reader of any pack whose gateway took a
  new evidence key that the old key signed no rotation to. A pack that 0.30.0
  could read gets the same exit code. Some lines of the output changed (below).
- **Answers with no record are now counted in a v2 chain** (SPEC §13.7). A
  gateway numbers the answers it gives, and each answer's record carries its
  number. When a record could not be sealed, the gateway seals a marker in the
  same chain that stands for the answer. The verifier checks that every number
  up to the lowest one still open has exactly one record or one marker.
  - A chain with markers passes. A `MARKER` line reports each one, an
    `ANSWERS` line gives the counts, and the verdict line says how many
    answers are `NOT RECORDED`. The verdict of an AI system package adds up
    its chains.
  - A number with no record and no marker fails (exit 1), and so does one
    accounted for twice.
  - When the gateway lost count over an interval, the verdict says the number
    is `UNKNOWN`. It never gives zero for such an interval.

  Before, a chain with numbered answers failed (exit 1) with `the v2 record's
  attribution is refused: unknown member`. Use 0.31.0 or later for any pack of
  evidence format v2.
- **`--evidence-package FILE` checks a monthly evidence package** (SPEC §14).
  The package is a report and its anchors: a ZIP archive with `report.pdf`,
  one anchor file per self-hosted gateway and a signed manifest. The verifier
  checks the manifest's signature under the attestation key you pass, and that
  no file is missing, added or changed. The package holds no records.
- **A replaced evidence key is no longer called lost unless the chain says
  so** (SPEC §12). The reason `acknowledged_loss` means a new key that the old
  one signed no rotation to and that the organization approved. A gateway that
  was only replaced gets it too. The `KEY DISCONTINUITY` line now says the old
  key was lost only when the chain sealed its loss and the key never signed
  again. Otherwise it says that the key was replaced or lost and that the
  records do not show which. The exit code and the credited records are as
  before.
- **Lines a script may match on.** Every scope chain of evidence format v2
  prints an `ANSWERS` line. The `KEY DISCONTINUITY`, `OPENED AFTER THE
  APPROVAL` and `OPEN AT THE APPROVAL` lines, and one reason in `NOT ATTESTED`
  lines, have new wording.
- Two new capabilities, `evidence-answers-v1` and `evidence-package-v1`, and
  one new flag, `--evidence-package`. No new record version, manifest version
  or exit code.
- `--self-test`: 368 assertions pass (361 in 0.30.0).
- The witness receipt example bumped to 0.31.0.

## 0.30.0 (2026-12-25)

- `verify-pack.py` from meilynx-proxy `main` (`f3fd2080`), byte-identical.
- **Who this reaches.** Two kinds of pack: a content-stripped pack that holds
  one of the six reasons below, and a chain of evidence format v2 signed by a
  key the project approved after the loss of an earlier one. Any other pack
  gives the same verdict as under 0.29.0, unless it holds one of the malformed
  inputs below.
- **A stripped pack can now say why a tool server was not called** (SPEC
  §6.6). A gateway can refuse a call before it reaches the tool server, and
  seals the reason in `mcp_event.reason`. Six reasons are new:
  `upstream_auth_broker_failed`, `upstream_auth_no_vault`,
  `upstream_auth_unresolved`, `upstream_connect_failed`,
  `upstream_host_not_listed` and `upstream_key_not_for_endpoint`.
  Before, a stripped pack that held one could not be evaluated (exit 2), and
  a `CANNOT EVALUATE seq=<N>` line named the record. The same record in a
  pack that is not stripped verified before and still does.
- **Records signed after a lost key was replaced are now credited in a v2
  chain** (SPEC §13.1). Before, none of them was credited to the new key, and
  `NOT ATTESTED` lines listed them. That was so in an AI system package too,
  where SPEC §13.1 said otherwise. There are two cases:
  - the chain opened after the approval. Its first record names the key's
    attestation in a new member, `attestation_sha256`, and every record the
    key signed in the chain counts. An `OPENED AFTER THE APPROVAL` line says
    so;
  - the chain was already open at the approval. A new optional file,
    `evidence-keys/run-coverage.json`, proves how far the chain had got.
    Records after that point count, and earlier ones stay `NOT ATTESTED`. An
    `OPEN AT THE APPROVAL` line gives the first sequence that counts.

  A proof that is missing, changed or about another run or gateway credits
  nothing. It does not fail the pack.
- **Which records are credited does not change the exit code.** Malformed
  inputs that 0.29.0 did not read now fail (exit 1): an `attestation_sha256`
  that is neither a digest nor `none`, or that names an attestation in a chain
  that opened unsigned, and a `run-coverage.json` that is not a JSON array.
- **`NOT ATTESTED` lines about a v2 chain changed.** They now name the run
  and the reason. A script that matches the old text will not find it.
- No new record version, manifest version, exit code, capability or flag.
- `--self-test`: 361 assertions pass, the same set as in 0.29.0.
- The witness receipt example bumped to 0.30.0.

## 0.29.0 (2026-12-25)

- `verify-pack.py` from meilynx-proxy `main` (`ca53dd99`), byte-identical.
  It carries the change of 0.28.0, which was not released on its own.
- **Who this reaches.** Every change below is about the package of one AI
  system (SPEC §13.3 to §13.6). A pack of one chain gives the same verdict as
  under 0.27.0. No exit code is new, but some system packages now get another
  one, and `5` covers one more case. A script that gates on the exit code
  will see it.
- **A missing proof that a run held nothing of a route or scope is now exit
  `4`** (SPEC §13.5 rule 4, 0.28.0). It applies at each anchored or final root
  inside the time the system had that route or scope. The output says
  `COVERAGE NOT ESTABLISHED` and names the run, the key and the roots. Before,
  a root without a proof failed the package (exit 1), wherever it was.
- **A run that is still open is now exit `5` when its last anchored root is
  older than the end of the period** (SPEC §13.5 rule 6, §13.6, 0.28.0). The
  output has an `UNCOVERED run` line with the time nothing proves. Before,
  such a package passed (exit 0) with no line about it. To get a pass, export
  the package again once the run has an anchored root as late as the end of
  the period, or has ended.
- **Timestamp tokens beside a registry anchor are now checked** (SPEC §13.5,
  0.28.0). Before, they were not read.
  - A token whose authority has no known root is exit `2`. Pass its root with
    `--tsa-root ID=FILE`. A token that cannot be parsed is also exit `2`.
  - A token that does not verify, or that is over another statement, fails
    (exit 1).
  - An anchored root with no token does not change the verdict. A
    `NOT TIMESTAMPED` line names it.
- **These packages now verify** (0.28.0). Before, each failed (exit 1):
  - a system that gained a route or scope during the period, when the roots
    before that time hold no proof of it;
  - a retirement of old records sealed after the run's final root;
  - a retirement that reaches the head a root lists. The root's head must be
    the one the signed receipt sealed when it is the last record of the
    retired span. Inside the span there is no hash left to compare, and the
    `RETIRED` line says so.
- **Records stamped after the period do not make a package uncovered**
  (0.28.0). An `AFTER THE PERIOD` line names them. Before, they gave exit `5`.
- **Roots are compared with each other** (SPEC §13.5 rule 4, 0.28.0). A chain
  whose head goes back from one root to the next fails (exit 1); before, it
  passed. A route, scope or chain a root lists must be in every later root. A
  chain that opened before an earlier root must have been listed by it.
- **A coverage statement says whose listing it rests on** (SPEC §13.3,
  0.29.0). It is the gateway's signed report of its own bucket, or the
  control plane's own listing beside that report. The verifier prints which
  one in a `COVERAGE` line. An established statement that does not say it
  fails (exit 1); before, it passed.
- **The reason `report_mismatch` is read** (0.29.0). A coverage statement that
  could not be established for that reason is exit `4`; before, it failed
  (exit 1).
- **The line a system package passes with changed** (0.29.0). It now reads
  `OK: the system package is complete as presented and signed, <from> to
  <to>: N chain pack(s) verified.` A script that matches the old line will not
  find it. Use the exit code.
- No new record version, manifest version, exit code, capability or flag.
- `--self-test`: 361 assertions pass, the same set as in 0.27.0.
- The witness receipt example bumped to 0.29.0.

## 0.27.0 (2026-12-25)

- `verify-pack.py` from meilynx-proxy `main` (`46e09574`), byte-identical.
  It carries the change of 0.26.0, which was not released on its own.
- **Exit code change: a pack with record signatures no key checked now exits
  `2`** (SPEC §11, 0.26.0). A script that gates on the exit code will see it.
  It reaches two kinds of pack that hold signed records:
  - a pack that does not hold the chain from its first record (the first
    records were retired, or the pack is a window of the chain), when the
    signatures at its start are under a key it does not announce and you did
    not pass;
  - a pack that never announces the gateway's key, checked with no key.

  The verdict counts those signatures, lists their sequences and, when the
  chain names the key, gives its fingerprint. `--allow-unsigned` does not
  accept them. To check them, pass every key the chain was signed with, one
  flag each: `--gateway-key <current key> --gateway-key <earlier key>`. The
  gateway publishes its current key on `/readyz` as
  `chain_signing_public_key`. Before, such a pack passed when no key was
  given, and failed (exit 1) when only the current key was.
- **Keys the chain says were held back** (SPEC §11, 0.26.0). A chain whose
  every signature is under a key the chain itself says was held back fails
  under a `--gateway-key` that signed none of it (exit 1); before, it passed.
  A pinned key that replaced an earlier one, was held back and later approved
  verifies; before, the chain failed as signed under another key.
- No new record version, manifest version, exit code, capability or flag.
- **How a v2 chain starts** (SPEC §13.1). The first record of a v2 chain can
  be a `chain_opened`. It names its own chain and the key that signs from
  there, or says why no key signs yet. It can continue an earlier (v1) chain
  under a binding the control plane signed, and it can name the head an
  earlier run left in the same chain. A `chain_resumed` record in a v1 chain
  states that the gateway returned to v1. The verifier checks each of them,
  and fails a second `chain_opened` in one chain.
- **Runs that follow each other in an AI system package** (SPEC §13.5). The
  package prints a `CONTINUES` line for a chain that goes on from a v1 chain
  and a `FOLLOWS` line for one that goes on from an earlier run. When the
  package holds the earlier chain, the head named must be where that chain
  ended, or the package fails (exit 1). When it does not, the line says the
  head was not compared.
- **Transitions sealed in the chains** (SPEC §13.1, §13.3, §13.5). A
  `chain_transition` record says that a route was bound or moved, or that a
  draft AI system was merged into another. The verifier checks its statement,
  its signature and the head it leaves, and prints a `TRANSITION` line. A
  route's provisional chain ends at its bind; a record after it fails. In an
  AI system package, each transition must also match the binding that
  authorizes it, and the run registry must list the transitions the chains
  state.
- **Holds on a whole chain reach the v2 chains that go on from it** (SPEC
  §6.13). A hold in a signed retention policy that names the chain `proxy` or
  `shadow` and no sequences also covers a gateway's v2 chains. A receipt that
  retired records under such a hold fails (exit 1). A hold on sequences stays
  on the chain it names.
- `--self-test`: 361 assertions pass, including 38z, 38aa to 38ae, 44v, 47t,
  49h and 49i.
- The witness receipt example bumped to 0.27.0.

## 0.25.0 (2026-12-20)

- `verify-pack.py` from meilynx-proxy `main` (`23bb3169`), byte-identical.
  It also carries a change to content-stripped packs made after 0.24.0.
- New record version `v2`, manifest version `2.0`, exit code `5`,
  capabilities `evidence-format-v2` and `system-package-v1`, and the flag
  `--evidence-keys DIR`.
- **Evidence format v2** (SPEC §13.1). A v2 record wraps a record of an
  earlier version with who it is attributed to (an AI system and its scope,
  a route not bound yet, a connection, or the sealer). Its hash is taken over
  the inner record's own hash and version and over those claims, and its
  chain starts at a genesis that names its run and chain. Records of every
  earlier version (v1 to v1.28) verify as before, and a project id in an
  earlier record, manifest, signed head or attestation reads as its scope id.
  Chain heads of format v3 and key attestations of version 2 (per cell) are
  read beside the earlier ones.
- **Manifest 2.0 of kind `chain`** (SPEC §13.2). One chain of one scope,
  named in a `chain` object that must agree with the chain id. A v2 chain
  holds only v2 records carrying its own claims; a v1 chain holds none.
- **AI system packages: manifest 2.0 of kind `system`** (SPEC §13.3 to
  §13.5). One AI system's evidence for a period: a chain pack per scope, each
  run's signed registry roots and VRF-placed key proofs, and the control
  plane's signed system manifests, coverage statements and bindings, with
  the transitions that bound a route to the system. The verifier checks every
  chain pack, then that the package is complete. Pass the manifest alone; a
  system package writes no receipt.
- **Exit 5, uncovered records** (SPEC §13.6). Records past the last anchored
  root of a run that is not final are listed as `UNCOVERED`: verified, not
  proven complete. Never a pass. `1`, `2` and `4` outrank it; it outranks
  `3`, and `--allow-unsigned` does not turn it into `0`.
- **Content-stripped packs carry no free text** (SPEC §6.6, §10). The
  removed set grows from nine fields to seventeen: `findings`,
  `mcp_event.finding_summary`, `policy_reason`, `route_reason`, `workflow`,
  `feature`, `trace_id` and `content.provenance` join the nine. None is in
  any preimage, and the sealed digests of the findings and the provenance
  list stay inside the hash, so every record still verifies. A value a
  caller sets that is sealed inside the hash stays only inside its closed
  class; a record with one outside it ships as a stub with the new reason
  `sealed_caller_text`. A stripped record that still carries a removed field
  or a sealed value outside its class, and a 1.5 pack made under the
  nine-field set, are cannot evaluate (exit 2). On a stripped pack the
  customer-conditions verdict reads exceptions only from the sealed
  evaluation trace and says so in a `NOTE` line.
- The unknown-manifest-version anchor case moves to `3.0`, now that `2.0` is
  known.
- `--self-test`: 351 assertions pass, including 32f, 32j, 33c, 35c, 42d and
  49a to 49g.
- The witness receipt example bumped to 0.25.0.

## 0.24.0 (2026-12-16)

- `verify-pack.py` from meilynx-proxy `main` (`bc348705`), byte-identical.
  It carries the change of 0.23.0, which was not released on its own.
- No new record version, manifest version, capability or flag.
- **Anchors over retired records** (SPEC §6.1, §6.11). A retirement can
  delete a span's records and keep their chain-head anchors. The verifier
  no longer fails each such anchor with `cannot read the anchored record`.
  Under a receipt the walk verified and a key checked:
  - the statement and every token are checked as before;
  - at the span's last sequence the anchored head must be the
    `last_event_hash` the receipt sealed, or the pack fails (exit 1);
    inside the span the head is compared with nothing;
  - the anchor is reported in a NOTICE as retired and never counted toward
    the anchoring coverage.

  An anchor in a span whose receipt no key checked is cannot evaluate
  (exit 2). A missing anchored record that no such receipt covers fails as
  before (exit 1).
- **Holds named by the chain's own name** (SPEC §6.13, 0.23.0). A hold in a
  signed retention policy reaches a receipt's span when its `chain_id` is
  the receipt's chain or the chain the pack's `prefix` names, the name a
  bucket chain's heads are witnessed under. Before, only the receipt's
  `chain_id` matched, so such a hold over a retired span did not fail the
  receipt.
- `--self-test`: 343 assertions pass, including 44o to 44u and 47s.
- The witness receipt example bumped to 0.24.0.

## 0.22.0 (2026-12-01)

- `verify-pack.py` from meilynx-proxy `main` (`d49427d5`), byte-identical.
  It carries the changes of 0.20.0 and 0.21.0, which were not released on
  their own.
- No new record version, manifest version, capability or flag.
- **S3 version retention** (SPEC §6.12, 0.20.0). An `s3_worm` pack's source
  states `version_retention`: how many record and anchor versions the
  generator read the retention of, and how many of them are not retained in
  compliance mode to the floor, by code (`s3_retention_missing`,
  `s3_retention_not_compliance_mode`, `s3_retention_below_floor`).
  - The verifier prints the counts. The basis `object_lock_compliant` must
    mean a compliant bucket lock and every packed version retained;
    anything else fails (exit 1).
  - An `s3_worm` pack without `version_retention` now fails (exit 1). Rebuild
    such a pack with a current generator. An unknown code is cannot
    evaluate (exit 2).
- **Retirement receipts held to their policy's issue time** (SPEC §6.13).
  When the revision a receipt names is supplied with `--retention-policy`:
  - 0.21.0: a receipt sealed more than 300 seconds before that revision's
    `issued_at` fails (exit 1);
  - 0.22.0: a receipt whose `run_started_at` is more than 300 seconds before
    that revision's `issued_at` fails (exit 1), even when it was sealed
    after. A sweep acts only under the revision in force when it started.
- **Witnessed heads in a retired span** (SPEC §6.9, 0.21.0). A counted
  witnessed head at the last sequence of a retired span, whose hash is not
  the one the covering receipt sealed, is a contradiction (exit 1). Any
  other head in a retired span still prints a NOTICE and is never counted.
- **No look-ahead** (SPEC §6.11, 0.21.0). A pack that ends before the
  receipt covering a gap inside it fails (exit 1): the verifier never reads
  past a pack's last record. Build the pack through the receipt.
- `--self-test`: 335 assertions pass, including 44n and 47p to 47r.
- The witness receipt example bumped to 0.22.0.

## 0.19.0 (2026-11-27)

- `verify-pack.py` from meilynx-proxy `main` (`9e933c2a`), byte-identical.
- No new record version or manifest version. A verifier older than 0.19.0
  cannot evaluate a restored-backup pack (exit 2), has no
  `--retention-policy`, and reads every retired range with the retention
  policy not checked.
- Signed retention policies (SPEC §6.13). `--retention-policy PATH` (a
  file, or a directory of `.json` files; repeatable) gives the signed
  `retention_policy.v1` revisions a pack's retirement receipts name, and
  `--retention-policy-key FILE` pins the project's bundle signing key (a
  P-256 JWK, bare or as `{"keyId", "jwk"}`, or a PEM public key). Either
  flag without the other is a usage error (exit 2).
  - Each copy is checked under the pinned key over a `bundle_signature.v1`
    statement the verifier builds itself: `artifact` `retention_policy`,
    the policy's `project_id`, and the SHA-256 of the RFC 8785 bytes of the
    policy body alone, which is the digest a receipt names and the next
    revision links to. The key a copy names is never trusted. An unsigned or
    forged copy, or one for another project than the pack's, fails (exit 1).
    A policy format, rule or signature format this verifier does not read
    is cannot evaluate (exit 2).
  - The body holds exactly nine members, and its schedule and holds are
    checked for their shape. The revisions supplied must link through
    `previous_sha256`, never lower retention, and only extend the schedule.
  - Each receipt must not apply less retention than any revision up to its
    own states. Against the revision it names, when supplied, it must carry
    that revision's digest and rule, retire only records older than that
    revision's retention when it was sealed, name only that revision's
    holds, and retire no span one of its holds reaches by chain, sequence
    or time.
  - The `RETIREMENTS` and verdict lines say `policy checked`, `policy
    revision R not supplied` or `policy revision R failed` in place of "the
    retention policy was not checked". A receipt whose revision was not
    supplied still verifies as retired (exit 0). Without
    `--retention-policy` the output is as in 0.18.0.
- Witness files (SPEC §6.9): a witnessed head inside a retired range is
  reported as retired, with its policy revision, and never counted. A file
  whose only heads are retired establishes no coverage (exit 4).
- Restored-backup packs (SPEC §6.5): the evidence class
  `restored-backup-not-write-once` and its required `restored_backup`
  section, which names the backup, its digest, the restore test and the
  chain head sealed for the backup.
  - The verifier prints a `RESTORED BACKUP` line and adds `[restored
    backup: <backup>, restore test <test>]` to every verdict line.
  - A section without the class or the class without a section, a result
    its failures contradict, a pack that does not end at the sealed head,
    and a restore test recorded as failed fail (exit 1). A section it
    cannot read is cannot evaluate (exit 2).
  - The verdict line of a live local-chain pack, and of every other pack,
    is unchanged.
- `VERIFIER_CAPABILITIES` adds `restored-backup-evidence-v1` and
  `retention-policy-v1`. Self-test assertions 46a to 46i and 47a to 47o;
  47a pins the `retention_policy.v1` known-answer vector (two linked
  revisions and a hold, signed under a test key).
- The verification receipt example states 0.19.0.
- Packs without retirements, a witnessed head in a retired range or a
  restored-backup class verify as before.

## 0.18.0 (2026-11-26)

- `verify-pack.py` from meilynx-proxy `main` (`34495402`), byte-identical.
- **Upgrade before verifying chains or packs written after this release.**
  A verifier older than 0.18.0 fails every v1.27 and v1.28 record (exit 1),
  and cannot evaluate a manifest 1.6 pack (exit 2). It never reports such a
  chain as a pass. It ignores a manifest's `source` section: it verifies the
  records but prints no source label, so a pack from an S3 bucket whose
  Object Lock was not confirmed reads like any other.
- Chain v1.27 (SPEC §4.3, `retention.retirement`): a receipt for one span of
  a chain that the gateway retired under a signed retention policy, sealed
  and signed before any record of the span is deleted. 33 hashed fields: the
  kind attestation, then the run id and start, the chain, the store, the
  span's first and last sequence, count, oldest and newest times and end
  hashes, the policy digest and revision, the retention rule and days, the
  hold ids, and, on a `gcs_worm` receipt only, the anchors and captures
  retired with the span and the digest of the capture list.
  - The verifier checks that the payload has exactly these members, the run
    id is a UUID, the times are in UTC, the chain is the one the record is
    sealed on, the count is the span's, the receipt is sealed after its
    span, it retires no record younger than the retention it states, and
    the hold ids are sorted and distinct.
  - A retention rule other than `monotone` is cannot evaluate (exit 2).
    The retention policy itself is not checked.
- Manifest 1.6 (SPEC §6.11): the `retirements` ledger, one entry per
  retirement receipt of the pack's chain, restating its span.
  - A range of records missing from a 1.6 pack verifies as retired only
    when consecutive receipts of the pack's own store cover it exactly and
    link the chain across it, and each receipt is in the pack, verifies, is
    signed by the gateway evidence key while it was in force, and is
    restated by the ledger. Any other gap, an unsigned receipt, a receipt
    of another store and a ledger that differs from its receipt fail.
  - A receipt whose signature no key could check is cannot evaluate
    (exit 2). A ledger on any other manifest version is cannot evaluate.
  - A `chain_to_head` pack may start right after its retired prefix. The
    verdict line counts the retired records and says the policy was not
    checked; it never says the chain is complete.
- Chain v1.28 (SPEC §4.3, `judgment.verdict`): a verdict receipt that names
  the judged turn's verified agent. The v1.22 record and preimage with the
  eighteen reason codes; the uploaded form is `judgment_verdict.v3`, the
  closed v2 form and `agent_id` (a code, or null when the turn had no
  verified agent), bound by `uploaded_sha256`. The local part is checked as
  `judgment_verdict_local.v2` or `.v3`, by its own schema. A v3 form on any
  other stamp, a v2 form on v1.28, and a v3 form without `agent_id` fail.
- Pack source (SPEC §6.12): a manifest's `source` names the store the
  records were read from (`gcs_worm`, `s3_worm` or `local_chain`) and what
  the generator observed about its immutability.
  - The verifier prints it before the records and, for a pack not from a
    GCS bucket, on every verdict line. An unknown store, basis or shape is
    cannot evaluate (exit 2); a section that contradicts itself or the
    manifest fails (exit 1). An S3 bucket whose Object Lock was not
    confirmed is labelled, never failed.
  - `--s3-bucket BUCKET` reads an S3 pack online, each key at its first
    version; later versions and delete markers are reported, never read as
    the record. `--s3-root`, `--s3-region` and `--s3-endpoint` set the
    prefix and the client; it needs boto3.
  - `--bucket` reads only a pack from a GCS bucket and `--s3-bucket` only an
    S3 pack. Any other pairing, a local-chain pack read with `--bucket`
    included, is cannot evaluate (exit 2) before a bucket is read.
- `VERIFIER_CAPABILITIES` adds `retention-retirement-v1`,
  `judgment-verdicts-v5` and `pack-source-v1`. Self-test assertions 39i,
  44a to 44m and 45a to 45h.
- A v1.21 receipt that stores a later uploaded form now fails with "which
  only a later record carries"; the `judgment-verdicts-v2-relabelled`
  fixture expects that line. The verification receipt example states
  0.18.0.
- Packs without v1.27 or v1.28 records, a 1.6 manifest or a `source`
  section verify as before.

## 0.17.0 (2026-11-26)

- `verify-pack.py` from meilynx-proxy `main` (MEI-4265), byte-identical.
- **Upgrade before verifying chains or packs written after this release.**
  A verifier older than 0.17.0 fails every v1.26 record (exit 1). It never
  reports such a chain as a pass.
- Chain v1.26 (SPEC, `judgment.verdict`): a judgment verdict receipt that
  keeps the passages the judge quoted. The local part is
  `judgment_verdict_local.v3`: each span carries its passage as the judge read
  it, or null when the reason text is withheld. Bound by `local_sha256` like
  the v2 local part, so a changed passage fails.
- `VERIFIER_CAPABILITIES` adds `judgment-verdicts-v4`. Self-test assertion 39h.

## 0.16.0 (2026-11-24)

- `verify-pack.py` from meilynx-proxy `e786536`.
- **Upgrade before verifying chains or packs written after this release.**
  A verifier older than 0.16.0 fails every v1.25 record (exit 1). It never
  reports such a chain as a pass.
- Witness files (SPEC §6.9, `--witness FILE`): a pack checked against the
  chain heads its gateway reported to its control plane and the timestamp
  tokens it uploaded there, as a ZIP archive (or directory) with
  `witness-manifest.json` (`meilynx.witness_manifest.v1`) bound to the
  gateway and its chains.
  - A pack that contradicts a counted witnessed head fails (exit 1); one
    that ends before one is coverage not established (exit 4), whatever its
    manifest claims; a witness file of another gateway is cannot evaluate
    (exit 2). Precedence stays 1, 2, 4, 3.
  - Heads backed by a timestamp token over a statement that names the
    gateway count on their own. Heads reported between anchors count only
    when the file's signature verifies under the project's attestation key
    (`--witness-key`, or `--attestation-key`).
- Verification receipts (SPEC §6.10, `--receipt FILE`): the run's
  conclusion as content-free JSON (`meilynx.verification_receipt.v1`).
- `VERIFIER_CAPABILITIES` adds `witness-file-v1` and
  `verification-receipt-v1`; `VERIFIER_VERSION` states the version. Self-test
  assertions 41a to 41e; `fixtures/witness/` with nine witness files and
  twenty runs (`fixtures/run-witness-cases.py`).
- Chain v1.25 (SPEC §4.3): an `llm_request` sealed with its context
  provenance list. The `content` block adds `provenance_sha256_jcs`, the JCS
  SHA-256 of the list, fed presence-tagged after every v1.19 feed. The list
  (`content.provenance`: `entries`, `declarations`, `complete`) is stored
  beside the record, bound through the digest, and stays in a
  content-stripped pack. Each entry names one tool-result or
  caller-declared block by its locator, with its kind, a label as asserted
  by the caller, and the SHA-256 and length of the block's canonical bytes.
  - The list's integrity is always checked: it hashes to the sealed digest,
    has the closed shape, names each locator once, and gives every declared
    block an entry labelled with its declared source id.
  - Where the record retains its messages as captured (capture policy
    `full`, stored prompt digest equal to the captured one), each entry is
    also checked against its block: every tool-result and declared block
    has exactly one entry of the right kind whose sha256 and bytes are the
    block's, no entry names anything else, and the list says it is
    complete. Otherwise the verifier notes "content not retained: list
    integrity only", never a failure and never a content pass.
  - A provenance digest or list on any other version or off the LLM lane, a
    list without its digest, and a v1.25 `llm_request` without a policy
    version fail.
  - A pass shows that the stated list was recorded and has not changed
    since, not that a label names the source it claims.
- Chain v1.25 also holds a new kind, `provenance.verification`: a gateway's
  own run of these checks over its `llm_request` records of a window, as
  counts. 27 hashed fields: the kind attestation, then the run id, the
  window start and cutoff, the verifier version, the evidence mode, and the
  eligible, complete-verified, integrity-only, missing-list,
  integrity-failure and unreadable counts.
  - The verifier checks that the payload has exactly these members, the id
    is a UUID, the window is in UTC and ends after it starts, the verifier
    version is `provenance-check.v1`, the evidence mode is `write_once` or
    `local_chain`, and the eligible count is the sum of the complete,
    integrity-only, missing-list and integrity-failure counts.
  - The payload on any other version or kind, a verification record
    without it, and one that also carries another kind's payload or an LLM
    field fail.
  - `provenance_check_outcome` is the classification such a run counts, so
    a window can be recounted from the records in a pack.
- `VERIFIER_CAPABILITIES` adds `context-provenance-v1` and
  `provenance-verifications-v1`. Self-test assertions 42a to 42g.
- Packs without v1.25 records, checked without `--witness`, verify as
  before.

## 0.15.0 (2026-11-22)

- `verify-pack.py` from meilynx-proxy `69d533f`.
- **Upgrade before verifying chains or packs written after this release.**
  A verifier older than 0.15.0 fails every v1.24 record (exit 1). It never
  reports such a chain as a pass.
- Chain v1.24 (SPEC §4.3): the v1.22 `judgment.verdict` receipt and checks,
  stamped v1.24 on the receipt of a verdict with the eighteenth reason code,
  `pacing_limited`: a judgment left unanswered because the gateway's own
  request pacing for the judge held it in the queue.
  - Its one shape: `INDETERMINATE`, no source, gateway execution, no
    backend. Its timing is the rule's configured timing.
  - `pacing_limited` on v1.21 or v1.22, a v1.24 receipt with any other
    reason code, and a v1.24 stamp on any other kind fail.
- `VERIFIER_CAPABILITIES` adds `judgment-verdicts-v3`. Self-test assertion
  39g pins the v1.24 receipt and eight relabels and wrong shapes.
- Packs without v1.24 records verify as before.

## 0.14.0 (2026-11-22)

- `verify-pack.py` from meilynx-proxy `ae7afa2`.
- **Upgrade before verifying chains or packs written after this release.**
  A verifier older than 0.14.0 fails every v1.23 record (exit 1). It never
  reports such a chain as a pass.
- Chain v1.23 (SPEC §4.3): a new kind, `control_probe.run`, one record per
  scheduled run of synthetic negative tests through the gateway's governance
  engine with the policy in force. 28 hashed fields: the kind attestation,
  then the run id, its start and finish times, the bundle digest and policy
  version in force, the evidence mode, the shadow flag, the digest of the
  probe sets, the passed, failed and not-applicable counts, and the digest
  of the per-case results.
  - The probe sets and the per-case results are stored beside the hash. The
    verifier recomputes both digests, checks that each part is the canonical
    form of a sorted array of closed objects, that the counts are the
    results' outcome counts, and that the shadow flag is set exactly when a
    case ran in shadow mode.
  - A record without its stored parts is noted as bound but not checked,
    never failed.
  - v1.23 holds no other kind, and a probe-run payload on any other version
    or kind fails.
- `VERIFIER_CAPABILITIES` adds `control-probe-runs-v1`. Self-test assertion
  40a pins the v1.23 fixture.
- New fixtures under `fixtures/local-chain/`: two probe runs (exit 0, or 3
  without `--allow-unsigned`), the same chain with a failed case's result
  edited to a pass (exit 1), and a run sealed with counts its results do not
  add up to (exit 1).
- Comments and one help string no longer carry internal tracking
  identifiers. No verification rule changes.
- Packs without v1.23 records verify as before.

## 0.13.0 (2026-11-20)

- `verify-pack.py` from meilynx-proxy `f80356e`.
- The self-test's v1.2 authentication fixture uses a fictional address
  (`fixture-user@example.com`); its pinned hash changes with it. No
  verification rule changes.
- **Upgrade before verifying chains or packs written after this release.**
  A verifier older than 0.13.0 fails every v1.22 record with
  `judgment_verdict payload present on a 'v1.22' 'judgment.verdict' event`
  (exit 1). It never reports such a chain as a pass.
- Chain v1.22 (SPEC §4.3): the same `judgment_verdict` record as v1.21, with
  the same hash fields; only the `schema_version` stamp differs. The stamp
  says the receipt also records how the judge was given its input, and
  obliges the verifier to check those facts:
  - the uploaded form is `judgment_verdict.v2`, a closed object: exactly its
    listed keys, each of its type, fixed vocabulary and format (ids, hex
    digests, an RFC 3339 UTC time, `latency_ms` an unsigned 32-bit integer),
    `null` only where the format allows it, and `pack`, each entry of
    `questions` and `backend` closed objects of their own;
  - its new facts: `stage` (`pre_request`, `post_response` or `tool_call`:
    where the judgment ran), `input_form` (`redacted` or `raw`, one form for
    every input of the judge call), `snapshot` (`forwarded_request`,
    `candidate_reply`, `candidate_reply_partial` or `tool_arguments`: what
    was judged), `rule_sha256` (the SHA-256 of the rule as delivered to the
    gateway) and `raw_input_grant` (the organization's permission that
    covered the backend of a raw judgment);
  - `raw_input_grant` is present exactly when the input form is `raw` and a
    backend answered, and absent otherwise (never `null`);
  - `pool_verdict_id` is always present: `null` in gateway execution; in pool
    execution the shared pool's verdict id (`jv_` and 32 lowercase hex
    digits), or `null` only when the gateway settled the verdict itself
    because the pool issued none (an `INDETERMINATE` not from the judge for a
    reason of the pool's not answering, or a floor's `FLAG`);
  - the new reason code `raw_input_not_permitted` (the 17th) is a raw
    judgment with no covering permission: `INDETERMINATE`, source `none`, no
    backend, no grant;
  - each stage judges its own snapshots: `forwarded_request` only at
    `pre_request`, `candidate_reply` and `candidate_reply_partial` only at
    `post_response`, and `tool_arguments` exactly at `tool_call`;
  - `tool_arguments` judges an MCP tool call, the other three snapshots a
    model request, and the `tool_call` stage an MCP tool call: when the pack
    holds the judged record, its kind must fit;
  - the local part is `judgment_verdict_local.v2`, a closed object that adds
    `judged_input_sha256` (the SHA-256 of the exact input block the backend
    received; `null` exactly when no backend was sent one) and
    `floor_triggers` (the rule, term and language ids of the trigger-floor
    terms that fired; never the matched text).
  - A v1.21 record whose stored uploaded form is `judgment_verdict.v2` is a
    v1.22 receipt with its stamp edited (the stamp is outside the hash) and
    fails. v1.21 receipts written by a v1.21 gateway check as before.
- `VERIFIER_CAPABILITIES` adds `judgment-verdicts-v2`. Self-test assertions
  39d to 39f pin the v1.22 fixture and its failure cases.
- New fixtures under `fixtures/local-chain/`: a chain of a model request, an
  MCP tool call and four v1.22 receipts (exit 0, or 3 without
  `--allow-unsigned`), the same chain sealed with four receipts that break
  the v1.22 rules (exit 1), and the clean chain with one receipt's stamp
  edited to v1.21 (exit 1).
- Packs without v1.22 records verify as before.

## 0.12.0 (2026-11-19)

- `verify-pack.py` from meilynx-proxy `bcbc8eb`.
- **Upgrade before verifying chains or packs written after this release.**
  A verifier older than 0.12.0 fails every v1.21 record with
  `unknown event_kind 'judgment_verdict'` (exit 1). It never reports such a
  chain as a pass. It also ignores the gateway evidence key: it cannot check
  a pack or OCSF export manifest signed by that key, or the chain heads the
  gateway signed.
- Chain v1.21 (SPEC §4.3): a new record kind, `judgment_verdict`, the sealed
  receipt of one judgment on one model request. A receipt is sealed on the
  same chain as the request it judged, after it, and names that request by
  its event id, event hash and sequence number. The verifier checks that:
  - the receipt is intact: its hash recomputes, and the two parts stored
    beside the hash (the receipt as uploaded, and the part kept only in the
    customer's audit store) match the digests the hash covers;
  - the facts the hash covers (verdict, reason code, judgment, pack digest
    and the like) are the ones the stored receipt states;
  - the receipt is linked to the record it judged: the request at that
    sequence, when the pack holds it, has that event id and event hash, and
    it comes before the receipt;
  - a receipt whose judgment pack was not loaded names no pack version, and
    every other receipt names one.

  The uploaded part of a receipt carries ids, digests, numbers and fixed
  vocabularies, and no text of the conversation. The judge's reason and the
  spans it quoted are in the local part only. A pass shows that a verdict
  was recorded and not changed since; it does not show that the verdict was
  right. v1.21 is defined only for this kind. Self-test assertions 39a to
  39c pin the fixture hash and the failure cases.
- Gateway evidence key (SPEC §12): a gateway's Ed25519 evidence key signs
  its records, the chain heads it signs (`records/head-signatures/`), and
  its pack and OCSF export manifests (signature scheme
  `meilynx.evidence.v1`). The control plane attests the key with the
  project's attestation key, and a pack carries the attestations in
  `evidence-keys/attestations.json`.
  - `--attestation-key JWK`: the project's attestation key, pinned once.
    Every attestation must verify under it, and every signature in the pack
    under a key it attests. The verdict names the gateway and the key.
  - `--gateway-key KEY` (hex, an Ed25519 JWK file or a PEM public key) pins
    the gateway's own key, for a gateway with no control plane. The verdict
    says the key was pinned by you, not certified. `--chain-signing-key` is
    now its alias.
  - A pack or export manifest signed by the evidence key and checked with
    neither option exits 2. A signature under a key no attestation covers, a
    key replaced without a rotation the old key signed or an acknowledged
    loss, and a signed head that contradicts the pack, exit 1. A verified
    signed head after the last record of a pack that claims the whole chain
    exits 4. After the gateway sealed that its key was lost, or that signing
    stopped while a new key waits for the project's approval, its unsigned
    records are accepted by hash only; a pack built in that state exits 3,
    or 0 with `--allow-unsigned`, and never 1. A key replaced after an
    acknowledged loss prints a `KEY DISCONTINUITY` line.
  - An OCSF export manifest signed by the evidence key carries
    `mapping_version` `1+gateway-evidence-key-v1`.
- `VERIFIER_CAPABILITIES` adds `gateway-evidence-key-v1` and
  `judgment-verdicts-v1`. Self-test assertions 38a to 38y cover the evidence
  key.
- New fixtures under `fixtures/local-chain/`: a chain of two requests and
  three verdict receipts (exit 0, or 3 without `--allow-unsigned`), the same
  records with one receipt's uploaded part and another's reason edited after
  sealing (exit 1), and a receipt sealed with a link to another record than
  the one at the sequence it names (exit 1).
  `fixtures/gen-local-chain-fixtures.py` writes them and
  `fixtures/run-local-chain-cases.py` runs them.
- Packs without v1.21 records or an evidence-key signature verify as before.

## 0.11.0 (2026-11-15)

- `verify-pack.py` from meilynx-proxy `de763b8`.
- **Upgrade before verifying chains or packs written after this release.**
  A verifier older than 0.11.0 stops at the first v1.20 record with
  `unknown schema_version 'v1.20'`, and exits 2 on a pack labelled
  `local-chain-not-write-once`. It never reports either as a pass. It
  ignores a manifest's `claim` and `evidence_modes`: it neither prints them
  nor checks them against the records and anchors.
- **New exit code 4: integrity passed, coverage not established.** Every
  record verified, but the pack does not reach a sequence the chain is known
  to have reached. Precedence is now 1 > 2 > 4 > 3, and `--allow-unsigned`
  never turns 4 into 0. A script that treats any non-zero exit as a failure
  needs no change. A script that reads only 1 as a failure should handle 4,
  whose remedy is a pack that runs further.
- Chain v1.20 (SPEC §4.3): a new record kind, `compliance_record`, for one
  item a proxy retrieved from a vendor's compliance API with the customer's
  own credential, or one polling run that failed, was partial or was
  skipped. These records are sealed on their own `compliance` chain. The
  v1.2 prefix, the kind attestation `compliance.record`, then 25 fields
  (41 in all). The stored item (`raw_response`) and its findings are outside
  the preimage; the verifier recomputes `record_sha256`, `findings_sha256`
  and `findings_count`, and, when the stored item carries file bytes,
  `content_sha256` and `content_bytes`. v1.20 is defined only for this kind.
  Three self-test assertions pin the fixture hash and the failure cases.
  They print as 37a to 37c, labels the record-signature assertions of 0.10.0
  also use; the descriptions tell them apart.
- Local-chain evidence (SPEC §6.5): manifest 1.4 reads a second evidence
  class, `local-chain-not-write-once`, for a pack a gateway with no
  write-once store writes from its own audit database. Such a pack is
  unsigned and its records were never confirmed by a write-once store. The
  verifier prints the label and its meaning before verification, and appends
  the label to the final verdict. README
  "Local-chain evidence" says what such a pack can and cannot show.
- Coverage claim (SPEC §6.7): a manifest may state `claim`, either
  `chain_to_head` (every record from 0 to the head the generator read) or
  `interval` (one window of a longer chain). A manifest without it is read
  as `chain_to_head` for a local-chain pack and `interval` otherwise. A
  verified anchor that names a head after a `chain_to_head` pack's last
  record now exits 4 with `COVERAGE NOT ESTABLISHED through seq=N` and
  `INTEGRITY OK, COVERAGE NOT ESTABLISHED`. A claim that contradicts the
  manifest, or a local-chain pack that claims `interval`, fails (exit 1).
  An explicit claim with an unknown scope or a malformed shape is exit 2.
- `--require-through SEQ`: the sequence you expect the pack to reach, from a
  source other than the pack. A pack whose manifest `to_sequence` is before
  it exits 4, whatever its manifest claims. In this release the closing
  exit-4 line mentions a verified anchor even when only this option caused
  the result; the `COVERAGE NOT ESTABLISHED through seq=…` line names the
  cause (SPEC §6.7).
- Evidence modes (SPEC §6.8): the verifier prints one line per
  `evidence_mode_resolved` seal in the pack, `EVIDENCE MODE seq=N: <mode>
  (<source>)`, or `EVIDENCE MODE CHANGED at seq=N: <old> -> <new>
  (<source>)` in its place where the mode changes. A manifest's
  `evidence_modes` list must equal those seals; otherwise the pack fails
  with `FAIL evidence_modes` lines instead.
- `VERIFIER_CAPABILITIES` adds `compliance-records-v1`,
  `local-chain-evidence-v1`, `coverage-claim-v1` and `evidence-modes-v1`.
  Self-test assertions 20q (precedence with 4), 25y to 25ac cover them.
- New fixtures under `fixtures/local-chain/`: a clean local-chain pack, the
  same chain packed at an earlier head and checked against a later anchor
  (exit 4), that pack with its claim edited to `interval` (exit 1), a chain
  whose evidence mode changes, and the same chain with the change missing
  from the manifest (exit 1). The anchored packs reuse the proxy-generated
  anchor fixture chain byte for byte; `fixtures/gen-local-chain-fixtures.py`
  writes them and `fixtures/run-local-chain-cases.py` runs them. CI runs
  both on every push.
- Packs without a claim, a local-chain label, evidence-mode seals or v1.20
  records verify as before, apart from one new output line each:
  `CLAIM: …` and `EVIDENCE MODE: …`.

## 0.10.0 (2026-10-26)

- `verify-pack.py` from meilynx-proxy `f3d9d29`.
- **Upgrade before verifying chains or packs written after this release.**
  A verifier older than 0.10.0 stops at the first v1.19 record with
  `unknown schema_version 'v1.19'`. It never reports such a chain as a pass.
  It also ignores `record_sig`, so it would pass a signed chain that was
  rewritten without the key.
- Chain v1.19 (SPEC §4.3): an `llm_request` record binds the policy version
  in force and the model the provider served. The preimage is the v1.18
  `llm_request` layout with the customer block presence-tagged, then
  `policy_version` (u32 LE byte length, then UTF-8 bytes), then
  `model_executed` (a presence byte, then u32 LE byte length and UTF-8
  bytes). Both fields were stored but not hashed in every earlier version.
  An edit to either, or adding or removing the served model, now breaks the
  chain at that record. v1.19 is defined only for `llm_request` and requires
  a `policy_version`. Earlier versions are unchanged. Self-test assertions
  36a to 36d pin the fixture hashes and the failure cases.
- Record signatures (SPEC §11): a proxy with a chain signing key signs every
  record with Ed25519 over `"meilynx.audit.record_sig.v1\0" || u32 LE
  len(chain_id) || chain_id || u64 LE sequence_number || event_hash`, stored
  as `record_sig`. The verifier checks every signature over the hash it
  recomputed, reports records sealed before `chain_signing_started` as an
  unsigned prefix, and fails an unsigned record after signing started, a
  signature that does not verify, and a malformed boundary. It prints one
  `SIGNATURES` line with `signed=true`, `partial` or `false`. Verification
  uses the standard library, or `cryptography` when it is installed.
- `--chain-signing-key HEX` pins the key the proxy publishes on `/readyz`.
  With it, the newest signed record must verify under that key, so a chain
  re-signed under a key of its own fails.
- `VERIFIER_CAPABILITIES` adds `record-signatures-v1`. Self-test assertions
  37a to 37g cover the signature walk.
- New fixtures under `fixtures/record-sigs/`, sealed by the proxy's own
  writer: an intact signed chain, a consistent rewrite with the signatures
  kept, and the same rewrite with them removed.
  `fixtures/run-record-sig-cases.py` runs them, and CI runs it on every push.
- An unsigned chain verifies as before, with `SIGNATURES signed=false`.
  Other exit codes and verdicts are unchanged.

## 0.9.1 (2026-10-20)

- `verify-pack.py` from meilynx-proxy `1e5eb4d`.
- Anchoring is reported as one status line next to the other results:
  `ANCHORS OK: verified through seq=N, a/b witnesses` (with `; seq=A..B not
  yet anchored` for an unanchored tail) or `ANCHORS: none`. A seal is named
  on the same line. The separate `UNANCHORED` notice, the seal notice and the
  note on what an anchor shows are no longer printed; SPEC §6.1 describes
  what an anchor shows.
- The record-clock notice reads `NOTICE: N record(s) carry a timestamp more
  than 5 min after the anchor covering them (first seq=…)`.
- Exit codes and verdicts are unchanged. A script that matched
  `ANCHORS OK: chain=… anchored_through=…` should match the new line.

## 0.9.0 (2026-10-19)

- `verify-pack.py` from meilynx-proxy `647bb71`.
- **Upgrade before verifying chains or packs written after this release.**
  A verifier older than 0.9.0 stops at the first `decision_receipt` record
  with `unknown schema_version 'v1.15'` (and likewise at the first v1.16,
  v1.17 or v1.18 record), and exits 2 on a 1.3, 1.4 or 1.5 manifest. It
  never reports such a chain as a pass.
- Chain v1.15 (SPEC §4.3): a new record kind, `decision_receipt`, sealed
  when a decision on a held call or a reviewed item is recorded. The v1.2
  prefix, the kind attestation `decision.receipt`, then 36 receipt fields in
  the order §4.3 lists (52 fields). The stored `evidence` list is outside the
  preimage and bound by `evidence_set_sha256`, which the verifier recomputes
  (RFC 8785). The verifier also checks the sealed clock arithmetic against
  the timestamps, that a lapse was issued no earlier than its deadline, the
  decider rule, the completeness of a `verified` credential and a `recorded`
  procedure, and that the base `action` is the outcome's projection.
  Each evidence entry that cites a record in the pack must carry that
  record's `event_id` and `event_hash`; one outside the pack is `WARN
  receipt_evidence_outside_pack`. The manifest's `decision_receipts` index
  (SPEC §6.4) must list every receipt in the pack, nothing else, field for
  field. `decision_receipt` on any other version, or v1.15 on any
  other kind, fails verification.
- Chain v1.16 (SPEC §4.3): an `llm_request` record the governance pipeline
  evaluated carries an `evaluation_trace`: which rules ran, what each
  decided, and how the response reached the caller. The preimage is the
  v1.12 layout with the identity block presence-tagged, then
  `outcomes_sha256_jcs`; the stored outcomes are bound by that digest, which
  the verifier recomputes (RFC 8785). Timing is stored but not hashed. A
  trace on any other version (v1.18 aside), or v1.16 without one, fails
  verification. A v1.16 record's stored prompt, response, findings
  and tool calls are re-derived from its content digests as on v1.12.
- Chain v1.17 (SPEC §4.3, §4.7): a `tool_call`-stage `mcp_policy_decision`
  that classified the call's arguments against declared data bindings
  carries `mcp_event.data_reach`. The preimage is the v1.14 layout, then the
  block's six members (binding id, access, outcome, schema flag, argument
  names with length prefixes, omitted count). The verifier requires the
  block's shape: a minted binding id and an access exactly when a binding
  matched, at most 32 argument names, each non-empty, at most 64 characters
  and strictly ascending in byte order. v1.17 on any other kind or stage, or
  a block elsewhere, fails verification.
- Chain v1.18 (SPEC §4.3, §4.6): a record sealed with a `customer` block,
  on both lanes. `llm_request`: the v1.16 layout with the trace
  presence-tagged, then the customer block; MCP kinds: the v1.14 layout with
  the data-reach block presence-tagged, then the customer block. The block
  is `source` (`credential`, `asserted`, `none`), `label_sha256` and
  `credential_kid`, whose shape follows from the source; on an asserted
  customer the verifier recomputes `label_sha256` from the stored
  `customer_id`. A block on any other version, or v1.18 without one, fails
  verification. A v1.18 `llm_request` keeps the content
  attestation and its stored content is re-derived; a content block on a
  v1.18 MCP record fails as unattested.
- Pack manifest 1.3 (SPEC §6.3): a `control_plane` section carrying the
  bucket's control-plane chain, one JSON object per record at
  `control-plane/<seq>.json` (`records/control-plane/` in an exported pack,
  which `--export-records` writes). Every record from sequence 0 is
  recomputed under the control-plane-v1 recipe (sequence, `previous_hash`
  text, canonical JSON of nine members with number tokens copied verbatim)
  and linked from the genesis hash. A decision receipt whose
  `cp_anchor_event_id` names a verified control-plane record must carry its
  `event_hash`; one naming no record in the pack is `WARN
  receipt_anchor_outside_pack`.
- Pack manifest 1.4 (SPEC §6.5): a required `evidence_class` label inside
  the signed bytes, printed before the records and on every verdict line.
  The one label this release reads is `sandbox-non-production`. An unknown
  or missing label, or one on an earlier manifest, exits 2.
- Pack manifest 1.5 (SPEC §6.6): a content-stripped pack. `content:
  stripped` and `removed_fields` (nine fields, none of them hashed) inside
  the signed bytes; records that cannot be stripped and still verify ship as
  hash-only stubs listed in `stubs`. Every record is verified from its
  sealed digests; the content checks skip the removed axes and keep the
  findings axis; the chain is linked through each stub without recomputing
  its hash, with a `STUB` line each and a count on the verdict. A stripped
  pack read with `--bucket`, or a record that still carries a removed field,
  exits 2; a stub whose hashes break the link, or that carries more than its
  four coordinates, exits 1.
- Per-tenant signatures (SPEC §7.2): a pack signed by a customer project's
  own signer (issuer `https://accounts.google.com`, named by an email
  subjectAltName) verifies only against the exact email passed with
  `--certificate-identity`; the issuer follows from an email identity unless
  `--certificate-oidc-issuer` is given. Such a pack checked without an
  identity exits 2, not 0. The Meilynx signing workflow stays the default.
- OCSF export check (SPEC §9): `--ocsf-export PATH`, with
  `--ocsf-public-key JWK`, checks an export of the chain against the pack:
  each object's SHA-256 against its manifest, each manifest's detached ECDSA
  P-256 signature, and every exported event's chain coordinates and digests
  against the pack record at that sequence. A mismatch fails naming the
  object, the line and the field; an event outside the pack is a WARN; a
  gap between manifests is `WARN export_gap`; an unsigned manifest, or one
  checked without a key, lands at exit 3; an unknown `mapping_version` is
  exit 2.
- Customer-conditions verdict (SPEC §10): `--conditions-sha256 HEX` reads
  the set's acceptance from the pack's control-plane chain (or from
  `--conditions-acceptance FILE`, whose hash is recomputed and whose link
  the verdict says is not in the pack), then counts the window's model and
  MCP records sealed under the compiled set by hashed evidence only, prints
  a `GAP` line for every other record, an `EXCEPTION` line for every record
  whose findings or decisions name one of the set's instances, and one
  verdict line. A pack without the acceptance exits 2.
- `VERIFIER_CAPABILITIES` declares `decision-receipts-v1`,
  `evaluation-trace-v1`, `data-reach-evidence-v1`, `control-plane-chain-v1`,
  `ocsf-export-v1`, `customer-scope-v1`, `per-tenant-signer-v1`,
  `evidence-class-v1`, `content-stripped-v1` and `customer-conditions-v1`,
  beside `chain-anchors-v1` and `segmented-records-v1`.
- Self-test: 20s-20y pin the per-tenant signer cases and a 1.4 manifest;
  cp1.0-cp1.4 the control-plane chain vectors; 28a-28n (with 28n2) the
  v1.15 fixtures, the fail-closed cases, the evidence cross-check and the
  receipts index; 29a-29d the v1.16 outcome digest and fixtures; 30a-30d
  the v1.17 fixtures and 27 rejected data-reach shapes; 31a-31e the v1.18
  fixtures on both lanes, a rewritten label and 10 rejected customer shapes;
  32a-32i the content-stripped pack, its stubs and the refusals; 33a-33g the
  customer-conditions verdict; 34a-34k the OCSF export check; 35a-35f the
  content re-derivation on v1.16 and v1.18 and the named failures for a
  trace without its digest, a content block without a capture policy and a
  control-plane sequence outside the signed 64-bit range.
- Known gap: a v1.16 record's asserted-label digest (`identity.asserted_digest`)
  is not re-derived by this release; v1.12, v1.14, v1.17 and v1.18 are. SPEC
  §4.5 says so. The next release closes it.

## 0.8.0 (2026-10-05)

- `verify-pack.py` from meilynx-proxy `b44e24c`.
- **Upgrade before verifying MCP chains written after this release.** A
  verifier older than 0.8.0 stops at the first `mcp_policy_decision` record
  with `unknown schema_version 'v1.14'`.
- Chain v1.14 (SPEC §4.3): every `mcp_policy_decision` record carries
  `mcp_event.stage`, the check the decision is (`access`, `limit`,
  `tool_call`, `tool_result`, `taint`, `adapter_fail_open`). The stage is
  hashed: the v1.12 MCP preimage with the identity block presence-tagged,
  then the stage. A stage on any other version, or v1.14 without one, fails
  verification. The asserted-label check (§4.5) runs on a v1.14 record that
  carries an identity.
- Action `hold` (SPEC §1): a tool call waiting on an approver is sealed
  `hold` instead of `block`. Released calls stay `allow`; denied calls and
  repeats of an approval already used stay `block`. The action is hashed as
  stored, so the preimage recipe is unchanged.
- Self-test 27a-d pins two v1.14 fixtures (a `tool_result`-stage allow
  carrying every earlier axis, and a bare held decision) and the fail-closed
  cases.

## 0.7.0 (2026-10-04)

- `verify-pack.py` from meilynx-proxy `ed2bc9f`.
- **Upgrade before verifying chains written after the segment rollout.** A
  verifier older than 0.7.0 reports a segmented chain as FAIL (missing
  records) in `--bucket` mode, and exits 2 on a 1.2 manifest.
- Segment objects (SPEC §1). A chain's records may be stored as
  `{first:020}-{last:020}.seg` objects, each holding the records `first`
  through `last` (at most 1,024), every record followed by one line feed and
  byte-identical to the `{seq:020}.bin` object it replaces. Record hashes are
  unchanged. The verifier parses every object name under a chain prefix into
  a range and reads the union, so a chain may mix both layouts.
- Verdicts: a record two objects hold with identical bytes is `WARN
  segment_overlap` and verifies; with different bytes it fails as
  `segment_fork`; a hole fails at the next record's `previous_hash` link; a
  chain whose objects stop early verifies on the records present; a segment
  whose body does not hold the records its name gives fails every one of
  them.
- Pack manifest `schema_version` 1.2 (SPEC §6.2): `storage_layout`
  (`per-record` or `segmented-v1`; absent or unknown exits 2) and a per-entry
  `object` reference (`name`, `index`) that must hold the entry's sequence
  and, in `--bucket` mode, be listed. Manifests 1.0 and 1.1 verify as before.
- `--bucket` finds each record through one name-bounded listing of the chain
  prefix, so it needs `storage.objects.list` as well as `storage.objects.get`
  (`roles/storage.objectViewer` holds both).
- `--records` reads a directory in either layout. `--export-records` splits
  segments into one `{seq:020}.bin` file per record, from `--bucket` or from a
  `--records` directory.
- `VERIFIER_CAPABILITIES` declares `segmented-records-v1`, so a release gate
  can tell from the file alone whether a verifier reads segment objects.
- Fixtures: `fixtures/segments/` holds six packs generated by
  `fixtures/gen-segment-fixtures.py` from the fully anchored pack (segmented,
  mixed, identical overlap, forked overlap, gap, truncation), each with the
  exit code and lines it must produce. `fixtures/run-segment-cases.py` runs
  them offline and against a stand-in bucket, checks the exports against the
  per-record objects byte for byte, and checks the committed fixtures match
  the generator.
- The `unknown-manifest-version` anchor fixture moves from 1.2, now a known
  version, to 2.0. Its verdict (exit 2) is unchanged.
- `--self-test` adds the segment assertions (26a to 26m).

## 0.6.0 (2026-10-03)

- `verify-pack.py` from meilynx-proxy `c831e20`. The verifier itself last
  changed in `78cb3a0`; `c831e20` is the commit from which the proxy also
  writes the manifest 1.1 packs this release reads.
- Chain-head anchors (SPEC §6.1). A proxy that writes to a write-once store
  periodically timestamps its chain heads with RFC 3161 tokens from two
  independent witnesses and stores the statement and tokens next to the
  chain. The verifier checks every anchor a pack lists or carries: the
  statement is canonical JSON naming this chain and sequence, the anchored
  `event_hash` equals the record's recomputed hash, and each token verifies
  against a pinned root (Sigstore TSA, GlobalSign Root CA - R6) or a root
  passed with `--tsa-root ID=FILE`. A record changed or replaced under an
  anchor fails with `the record changed after it was anchored`.
- Pack manifest `schema_version` 1.1, which adds the `anchoring` section.
  The verifier checks the manifest's coverage summary against the anchors it
  verified. Manifest 1.0 still verifies, with an `UNANCHORED` notice.
- Verdicts: an anchored pack prints `ANCHORS OK` with the anchored range and
  the witness count; a pack with no anchors passes with a prominent
  `UNANCHORED` notice; a listed anchor that is missing, differs from the
  manifest's digests or does not verify fails (exit 1); a witness with no
  trust root, an unparseable token or an unknown manifest version is cannot
  evaluate (exit 2).
- `--tsa-root ID=FILE`: PEM roots for a customer witness. A token verified
  through one is reported with that root's SHA-256 fingerprint.
- A record whose own clock is more than five minutes ahead of the anchor
  covering it is reported as a NOTICE. The token's genTime is the
  authoritative "existed by" time.
- `VERIFIER_CAPABILITIES` declares `chain-anchors-v1`. Meilynx gates
  production rollouts on it: a proxy build that writes anchors is not rolled
  until a public release declares the capability.
- Fixtures: `fixtures/anchors/` holds nine offline packs (fully, partially
  and un-anchored, tampered head, missing anchor, untrusted root, record
  clock ahead, manifest 1.0, unknown manifest version), each with the exit
  code and lines it must produce, plus 37 RFC 3161 token cases with the
  verdict the proxy's own verifier gave. `fixtures/run-anchor-cases.py` runs
  both sets and compares every token verdict with `openssl ts -verify`.
- `--self-test` adds the anchor assertions (25a to 25x).

## 0.5.0 (2026-10-03)

- `verify-pack.py` from meilynx-proxy `c1581f0`.
- Chain `schema_version` v1.12 (`llm_request` and the MCP kinds): the sealed
  caller identity. The record hashes the agent id, identification tier,
  credential kind and key id, the verified delegated user, and a digest of
  the labels the caller asserted (SPEC §4.3, §4.5). The verifier recomputes
  that digest from the stored labels, so a label rewritten after sealing
  fails. On an MCP record, the hashed delegated user must agree with the
  principal chain's attestation marker.
- The stored-content check (SPEC §4.4) runs on every v1.12 record that
  carries a content block, as on v1.10 and v1.11.
- Chain `schema_version` v1.13 (`coverage.key_inventory`): the provider-key
  inventory for one provider and day, sealed on the coverage chain with its
  per-key list hashed verbatim (SPEC §4.3).
- Releases up to 0.4.0 report an intact v1.12 or v1.13 record as a
  verification failure. Use this release for any pack that holds one.
- Fixtures: the request chain gains three v1.12 records (an agent's model
  call under a `full` capture policy, its MCP tool call on behalf of a
  verified user, and a project-key call with no capture policy), and a new
  coverage chain in `fixtures/coverage/` holds a v1.8 and a v1.13 record.
  `fixtures/generate.py --out DIR` now writes the same layout under `DIR`.
- `--self-test` adds v1.12 and v1.13 fixture hashes (24a to 24h, 16c, 16d).

## 0.4.0 (2026-09-28)

- `verify-pack.py` from meilynx-proxy `ce114ab`.
- Chain `schema_version` v1.11 (`llm_request` whose response made tool
  calls): the v1.10 fields plus `tool_calls_sha256_jcs` and
  `stored_tool_calls_sha256_jcs` (SPEC §4.3, §4.4). The stored-content check
  now also recomputes the stored tool-call digest from the record's own
  `tool_calls`.
- Failure reports name the record that failed. When a record fails, the next
  record's link is checked against the hashes the manifest commits for the
  failed record; if none are committed, the link is reported as not checked
  (`WARN`) rather than as a second failure.
- `--self-test` adds v1.11 fixture hashes and tool-call digest vectors.

## 0.3.0 (2026-09-26)

**Breaking:** an unsigned pack no longer exits `0`. Without `--allow-unsigned`
it exits `3` ("chain verified, authenticity not established"), offline and
online alike. Scripts that verify unsigned samples, including the fixture chain
in this repository, now pass `--allow-unsigned`. A signed pack stripped of its
signature and relabelled as unsigned therefore cannot read as a pass.

- `verify-pack.py` from meilynx-proxy `518e2d6`.
- Signed packs: the verifier checks the keyless cosign signature itself, with
  the standard library only and no network access:
  - the Sigstore bundle `manifest.json.sigstore.json` (v0.3, Rekor v1);
  - the Rekor signed entry timestamp, inclusion proof and checkpoint;
  - the Fulcio chain to embedded Sigstore public-good trust anchors;
  - the certificate's validity when the entry was logged;
  - the Meilynx signing identity and issuer.
  
  Details in SPEC §7.
- New options: `--certificate-identity`, `--certificate-oidc-issuer`,
  `--trusted-root`, `--allow-unsigned`.
- Exit codes: `0` verified, `1` failed with a reason, `2` cannot evaluate, `3`
  unsigned. When more than one applies, 1 outranks 2 and 2 outranks 3.
- A signed manifest must carry `recomputed_event_hash` on every entry.
- `--self-test` adds signature assertions 20a–20r: Wycheproof ECDSA vectors, a
  synthetic signed pack with one tampered variant per failure reason, the
  downgrade at the command line, and a real Sigstore public-good bundle.
- `fixtures/generate-signature-vectors.py` regenerates the embedded signature
  test vectors byte-identically. `fixtures/run-signature-cases.py` runs the
  command line against 30 signed and tampered packs; with `--cosign`, it
  compares every verdict with cosign's (a CI job does this).
- Certificate Transparency timestamps (SCTs) are not checked; see README.

## 0.2.0 (2026-09-25)

- `verify-pack.py` from meilynx-proxy `5e8a9cb`.
- Chain `schema_version` v1.10 (`llm_request` with content attestation): the v1.9 layout plus six `content` fields (SPEC §4.3, §4.4).
- Stored-content check: on every v1.10 record, the stored prompt, response and findings digests are recomputed from the record itself, so a record whose content was edited after sealing fails verification even though that content is outside the hash.
- RFC 8785 (JCS) canonical JSON in the standard library only, with ECMAScript number form.
- `--self-test` assertions 19a–19g: v1.10 fixture hashes, the production recompute path, fail-closed version guards, content digests paired with the proxy, offline tamper detection.
- SPEC §8 states what v1.10 still leaves unbound, and that `redacted` masks only what a detector located.

## 0.1.0 (2026-09-25)

First public release.

- `verify-pack.py` from meilynx-proxy `df7c422` (crate `meilynx-integrity-pack`).
- Offline verification from exported records (`--records DIR|file.jsonl|file.json`), standard library only.
- `--export-records DIR` on the online path.
- `--self-test` covers hash versions v1 through v1.9 against pinned fixture values, plus the offline path on a synthetic chain (clean, tampered, missing record).
- `SPEC.md`: record hash preimage per version, chain linkage, genesis, manifest and signature format.
- `fixtures/`: a three-record sample chain with its manifest.
