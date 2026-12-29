# Meilynx audit chain format

This document describes the audit chain a Meilynx proxy writes, precisely
enough that a verifier can be written from it without reading Meilynx code.
`verify-pack.py` in this repository is one such verifier; its `--self-test`
pins the values below against fixture hashes.

Status: describes chain records with `schema_version` v1 through v1.28 and
v2, the per-record and segment storage layouts, pack manifest
`schema_version` 1.0 through 1.6 and 2.0, the control-plane chain a 1.3 manifest carries, the per-tenant
pack signature, the local-chain and restored-backup evidence classes
(§6.5), the manifest's coverage claim (§6.7) and list of evidence modes
(§6.8), the retirements ledger (§6.11), the manifest's
source section (§6.12), the signed retention policy a retirement names
(§6.13), a chain's closing entry (§6.14), the export copy a pack can be
checked against (§9), the
customer-conditions verdict (§10), record signatures (§11), the gateway
evidence key (§12), evidence format v2 with its chain packs and AI system
packages (§13) and monthly evidence packages (§14), as read by
`verify-pack.py` 0.33.0. A chain written before the
segment rollout is per-record, and its packs carry manifest 1.0 or 1.1.

## 1. Records

A chain is an ordered sequence of records. Each record is one JSON document
(UTF-8), stored under a chain prefix: in a write-once bucket, or, for a
gateway with no write-once store, in the gateway's own audit database, from
which a local-chain pack (§6.5) copies it. The records are
held by objects of two kinds, each named by the sequence numbers it holds,
zero-padded to 20 digits:

- A **per-record object** `{seq:020}.bin` holds one record. Its bytes are the
  record's JSON document.
- A **segment object** `{first:020}-{last:020}.seg` holds the records `first`
  through `last`, inclusive, with `first ≤ last` and at most 1,024 records.
  Its body is each record's bytes, exactly as a per-record object would hold
  them, each followed by one line feed (`0x0A`), in sequence order. A
  one-record segment is `{n:020}-{n:020}.seg`.

A per-record chain:

```
<prefix>/00000000000000000000.bin
<prefix>/00000000000000000001.bin
…
```

The same chain in segments:

```
<prefix>/00000000000000000000-00000000000000001023.seg
<prefix>/00000000000000001024-00000000000000001530.seg
…
```

Records are written as compact JSON, which escapes a line feed inside a
string, so splitting a segment body on `0x0A` returns each record's bytes
unchanged. `event_hash` covers record fields (§3, §4), never object bytes:
a record hashes the same in either layout.

Writers close a segment at 1,024 records or 16 MiB of body, whichever comes
first; a verifier enforces the record cap only. A writer also sets object
metadata on each segment: `meilynx-segment-format` (`v1`),
`meilynx-first-sequence`, `meilynx-last-sequence`, `meilynx-record-count`,
`meilynx-first-previous-hash` (the first record's `previous_hash`),
`meilynx-last-event-hash` (the last record's `event_hash`) and
`meilynx-retention-horizon`. Metadata lets a reader with list access
cross-check a segment without opening it. A verifier does not rely on it:
the name and the body alone determine what a segment holds.

**Coverage.** Each object name under the chain prefix parses to an inclusive
range: `{n}.bin` is `[n, n]`, `{a}-{b}.seg` is `[a, b]`. Any other name is
not a record object; `verify-pack.py` prints a NOTICE for a `.seg` name whose
range is reversed or holds more than 1,024 records, and ignores it. The
records a chain holds are the union of its objects' ranges, so a verifier
reads both kinds under one prefix, in any mix. In a bucket, the objects that
can hold sequence `s` sort between `{max(0, s − 1023):020}` and
`{s + 1:020}` (exclusive), because zero padding keeps name order equal to
sequence order; one bounded listing finds them.

A verifier reads each sequence from every object whose range holds it, and
concludes:

| Finding | Verdict |
|---|---|
| The ranges cover every listed sequence, with no hole | Pass |
| Two objects hold the sequence with byte-identical records | Pass, with `WARN seq=<n>: segment_overlap` naming both objects. The record is verified once. |
| Two objects hold the sequence with different bytes | Fail (exit 1): `segment_fork`, naming both objects |
| The records are given as one file, and it holds two copies, with different content, of a sequence the manifest lists (0.33.0) | Fail (exit 1) |
| The records are given as one file, a JSON object that names its list `records` more than once (0.33.0) | Fail (exit 1) |
| A segment body that does not end in a line feed, or does not hold exactly the number of records its name says | Fail (exit 1) at every sequence the name covers: the segment is malformed |
| A sequence the manifest lists and no object holds | Fail (exit 1): missing record |
| **Gap:** no object holds a sequence before or between the records the manifest lists, and neither a window's start (§6.7) nor a retirement receipt (§6.11) accounts for it | Fail (exit 1), naming the missing sequences (§2). When the manifest does not list the missing records, the first record after the hole fails too when its link can be checked and names no hash the pack gives the last record before it, nor the genesis hash when there is none |
| **Truncation:** the ranges cover a contiguous prefix and stop early | Pass on the records present, for a manifest that lists those records. The shortfall against the chain's final length is a completeness finding, not an integrity one (§8). A manifest whose range goes past the last record is coverage not established (exit 4, §6.7) |

A chain in a write-once bucket begins at sequence `0` on every proxy
instance start and runs until that instance stops. Different instances write
different chains (distinct prefixes); such a chain never spans instances. A
gateway's local chain (§6.5) is different: it lives in the gateway's audit
database and continues across restarts, so one local chain can hold the
startup records of several boots. Model-call and MCP records share
the request chain; coverage records (`coverage_computed`,
`coverage_key_inventory`) are written to a separate per-tenant coverage chain
with the same format and genesis.

Every record carries at least these fields:

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | string | Which preimage layout below applies (`"v1"`, `"v1.1"`, `"v1.2"`, … `"v1.28"`). Absent means `"v1"`. |
| `event_kind` | string | Record kind in serde form (`llm_request`, `admin_action`, `auth_session_started`, `mcp_tool_call`, `mcp_policy_decision`, `mcp_tool_result`, `mcp_tools_list_served`, `mcp_error`, `mcp_catalog_drift`, `coverage_computed`, `coverage_key_inventory`, `decision_receipt`, `compliance_record`, `judgment_verdict`, `control_probe_run`, `provenance_verification`, `retention_retirement`). Absent means `llm_request`. |
| `sequence_number` | integer | Position in the chain, starting at 0. |
| `timestamp_utc` | string | RFC 3339 UTC timestamp, nanosecond precision, `Z` suffix. |
| `event_id` | string | Unique id of this record. |
| `request_id` | string | Id of the request that produced it. |
| `model_requested` | string | Model the caller asked for (empty for non-LLM kinds). |
| `action` | string | Governance decision: `allow`, `warn`, `redact`, `mask_output`, `hold`, `block` (older records may carry `Allow`, `Warn`, `Redact`, `MaskOutput`, `Block`). `hold` appears only on an MCP `mcp_policy_decision` for a tool call waiting on an approver; records sealed before it carry `block` for a held call, with `mcp_event.decision` `require_approval` and a reason starting `rbac_require_approval_hold`. |
| `input_tokens`, `output_tokens` | integer | Token counts, 0 when not applicable. |
| `total_tokens`, `cache_creation_input_tokens`, `cache_read_input_tokens`, `cached_input_tokens`, `reasoning_tokens` | integer or absent | Optional token buckets. Absent and `0` hash differently (see §3). |
| `estimated_cost_usd` | number or null | Estimated cost. |
| `previous_hash` | string | Hex SHA-256 of the previous record, or the genesis hash for sequence 0. |
| `event_hash` | string | Hex SHA-256 of this record's preimage (§3). |
| `record_sig` | string or absent | Ed25519 signature over the record's chain coordinates, 128 lowercase hex characters (§11). Absent on a record sealed before the proxy had a chain signing key. Outside the preimage. |

Kind-specific payloads live under `admin_action`, `auth_session`,
`mcp_event`, `coverage`, `coverage_key_inventory`, `decision_receipt`,
`compliance_record`, `judgment_verdict`, `control_probe_run`,
`provenance_verification`, `retention_retirement`, `join_context`, `content`,
`identity`, `evaluation_trace` and `customer`.
LLM records also carry
`messages`, `response_text`, `findings`, `policy_version`,
`model_executed`, `raw_request`/`raw_response` and routing metadata; **only
the fields listed in the preimage tables (§4) are covered by `event_hash`**.
From v1.10 the content of an LLM record is bound through digests (§4.4).
From v1.19 `policy_version` and `model_executed` are in the preimage (§4.3).

## 2. Chain linkage and genesis

```
genesis_hash = SHA-256("meilynx-genesis-v1")            # hex
record[0].previous_hash  == genesis_hash
record[n].previous_hash  == record[n-1].event_hash       for n ≥ 1
record[n].event_hash     == SHA-256(preimage(record[n])) for all n
```

A chain of v2 records starts at its own genesis and hashes through the
attribution envelope (§13.1).

A verifier walks the records in sequence order, recomputes each
`event_hash`, checks it against the stored value, and checks the stored
`previous_hash` against the hash it recomputed for the preceding record
(genesis for the first; §6.7 says how a pack that starts inside its chain is
read). Any mismatch is a failure at that sequence number. A record whose
`schema_version` or `event_kind` the verifier does not know is a failure.

**A missing sequence number is a failure, never a skip (0.33.0).** The first
record is at sequence 0, and every later one is at the sequence before it plus
one, for full records and for hash-only stubs (§6.6). For sequences before or between
the records the manifest lists, the verifier prints
`FAIL seq=<a>..<b>: <n> record(s) missing` and the reason; for a record the manifest lists
and the pack does not hold, `FAIL seq=<n>: record fetch error: …`. Both exit 1.
Two things pass: the
start of a window that starts inside its chain (§6.7), and a range that the
retirement receipts account for (§6.11). A record must also state, as its own
`sequence_number`, the sequence its manifest entry gives it. A sequence the
manifest lists more than once fails (exit 1).

The links alone do not show a gap. Someone who can seal the record after the gap
again can link it to the record before the gap. For a hash-only stub it is enough
to change the `previous_hash` it states, because its hash is never recomputed
(§6.6).

**What an unsigned pack alone does not show.** Such a pack can pass in three
cases. Its last records were taken out and its range was lowered with them: that
changes no signature (§11) of the records that are left. Someone who can
rewrite the chain took records out of the middle, gave the later ones new numbers
and sealed them again. Its first records were taken out and its claim was changed
to a window (§6.7). The first two do not pass when a head that counts (§6.9), witnessed
before the change, is at the first record taken out, or later. A hash-only stub at that head
can still pass: the verifier compares the hash the stub states, which nothing
recomputes (§6.6).

## 3. Byte encoding of preimage fields

The preimage is the concatenation, in the order given by the field table for
the record's version and kind, of each field encoded as follows. There are
no separators, and no length prefixes except where an encoding below gives
one.

| Kind of field | Encoding |
|---|---|
| string | UTF-8 bytes of the string. |
| optional string | one byte `0x00` if absent/null; otherwise `0x01` followed by the UTF-8 bytes. |
| u64 | 8 bytes little-endian. |
| u32 | 4 bytes little-endian. |
| length-prefixed string | the string's UTF-8 byte length as a u32, then the UTF-8 bytes. Used from v1.19 (§4.3). |
| i64 | 8 bytes little-endian, two's complement. |
| optional u64 | one byte `0x00` if absent/null; otherwise `0x01` followed by 8 bytes little-endian. |
| optional i64 | one byte `0x00` if absent/null; otherwise `0x01` followed by 8 bytes little-endian. |
| optional bool | one byte `0x00` if absent/null; otherwise `0x01` followed by one byte, `0x01` for true or `0x00` for false. |
| f64 | 8 bytes little-endian IEEE 754; `null` is fed as `0.0` with **no** presence byte. |
| principal | a tag byte then the principal's fields: `0x01` + `subject` (string) + `issuer` (optional string) for `{"kind":"human_user"}`; `0x02` + `agent_ref` (string) for `{"kind":"agent"}`. |
| principal chain | `authenticated` (principal) then `0x00` if `on_behalf_of` is absent, else `0x01` + `on_behalf_of` (principal). |
| sealed identity | `agent_id` (optional string), `tier` (string), `credential_kind` (string), `credential_kid` (optional string), then `0x00` if `delegated_human` is absent, else `0x01` + `subject` (string) + `issuer` (string), then `asserted_digest` (string). See §4.5. |
| sealed customer | one byte `0x01`, then `label_sha256` (optional string), `source` (string), `credential_kid` (optional string). See §4.6. |
| data reach | `binding_id` (string), `access` (optional string), `outcome` (string), `schema_known` (one byte, `0x01` for true or `0x00` for false), `arg_keys` (u32 count, then for each name a u32 byte length followed by its UTF-8 bytes), `arg_keys_omitted` (u32). See §4.7. |

Two normalizations apply before hashing:

- **Timestamp.** The stored `timestamp_utc` ends in `Z`; the preimage uses the
  `+00:00` form. Replace a trailing `Z` with `+00:00`, leave everything else
  (including the nanosecond fraction) untouched.
- **Action.** Fed exactly as stored (`allow`, `block`, … or the older
  capitalized forms). No case folding.

## 4. Preimage field order per version

### 4.1 The 15-field base (v1, v1.1)

Every version starts with these fifteen fields in this order:

| # | Field | Encoding |
|---|---|---|
| 1 | `sequence_number` | u64 |
| 2 | `timestamp_utc` (normalized) | string |
| 3 | `event_id` | string |
| 4 | `request_id` | string |
| 5 | `model_requested` | string |
| 6 | `action` | string |
| 7 | `input_tokens` | u32 |
| 8 | `output_tokens` | u32 |
| 9 | `total_tokens` | optional u64 |
| 10 | `cache_creation_input_tokens` | optional u64 |
| 11 | `cache_read_input_tokens` | optional u64 |
| 12 | `cached_input_tokens` | optional u64 |
| 13 | `reasoning_tokens` | optional u64 |
| 14 | `estimated_cost_usd` | f64 (null → 0.0) |
| 15 | `previous_hash` | string |

`v1` and `v1.1` records hash exactly these fifteen fields.

### 4.2 Kind attestation (v1.2 and later)

From v1.2 on, field 16 is the record's **wire kind name** as a string. The
wire names differ from the serde `event_kind` values stored in the JSON:

| stored `event_kind` | wire name fed to the hash |
|---|---|
| absent or `llm_request` | `llm_request` |
| `auth_session_started` | `auth.session_started` |
| `admin_action` | `admin.action` |
| `mcp_tool_call` | `mcp.tool_call` |
| `mcp_policy_decision` | `mcp.policy_decision` |
| `mcp_tool_result` | `mcp.tool_result` |
| `mcp_tools_list_served` | `mcp.tools_list.served` |
| `mcp_error` | `mcp.error` |
| `mcp_catalog_drift` | `mcp.catalog_drift` |
| `coverage_computed` | `coverage.computed` |
| `coverage_key_inventory` | `coverage.key_inventory` |
| `decision_receipt` | `decision.receipt` |
| `compliance_record` | `compliance.record` |
| `judgment_verdict` | `judgment.verdict` |
| `control_probe_run` | `control_probe.run` |
| `provenance_verification` | `provenance.verification` |
| `retention_retirement` | `retention.retirement` |

### 4.3 Per-version suffixes

After field 16, each version and kind appends the fields below, in order.

**v1.2 `llm_request`** — nothing further (16 fields).

**v1.2 `auth.session_started`** — from `auth_session`:
`user_email` (optional string), `user_id` (string), `project_id` (string),
`proxy_id` (string), `session_expires_at` (i64, Unix seconds),
`identity_provenance` (string), `jti` (string), `signing_key_fingerprint`
(string). 24 fields.

**v1.3 `admin.action`** — from `admin_action`:
`action_type`, `actor`, `description`, `metadata_json` (all strings). 20 fields.

**v1.4 MCP kinds** — from `mcp_event`:
`virtual_server` (string), `upstream_slug` (string), `method` (string),
`tool_name` (optional string), `jsonrpc_id` (optional string),
`protocol_version` (string), `decision` (optional string), `reason`
(optional string), `payload_sha256_jcs` (optional string),
`mcp_bundle_sha256` (optional string), `correlated_event_id` (optional
string), `error_code` (optional i64), `traceparent` (string). 29 fields.

**v1.5 MCP kinds** — v1.4 fields, then `principal_chain` (principal chain). 31 fields.

**v1.6 MCP kinds** — v1.5 fields, then `redacted_payload_sha256_jcs`
(optional string). 32 fields.

**v1.7 MCP kinds** — v1.6 fields, then `redaction_pre_sha256_jcs`,
`redaction_post_sha256_jcs`, `hold_id` (all optional strings). 35 fields.

**v1.8 `coverage.computed`** — from `coverage`: `provider`, `day`, `tier`,
`reconciliation_unit` (strings), `proxy_attributed` (i64),
`provider_reported` (i64), `delta_classification` (string),
`bypass_rate_ppm` (i64), `tolerance_band_json`, `claim_language_key`,
`registry_version`, `numerator_source`, `denominator_fetched_at` (strings).
29 fields.

**v1.9 `llm_request`** — from `join_context`: `correlation_id`,
`session_id`, `agent_name` (all optional strings). 19 fields. A record
carries `join_context` only when the caller asserted at least one of these
keys; a `join_context` on any other version is invalid and fails
verification.

**v1.9 MCP kinds** — v1.7 fields, then the three `join_context` fields as
above. 38 fields.

**v1.10 `llm_request`** — the three `join_context` fields as in v1.9 (each
presence-tagged; a v1.10 record need not carry `join_context`, in which case
all three are fed as absent), then from `content`: `capture_policy`
(string), `prompt_sha256_jcs`, `response_sha256`,
`stored_prompt_sha256_jcs`, `stored_response_sha256`,
`findings_sha256_jcs` (all optional strings). 25 fields. A record carries
`content` only when the proxy's policy declared a capture policy; a
`content` payload on any other version, or a v1.10 record without one, is
invalid and fails verification.

**v1.11 `llm_request`**: the v1.10 fields, then from `content`:
`tool_calls_sha256_jcs` and `stored_tool_calls_sha256_jcs` (both optional
strings). 27 fields. A record is v1.11 exactly when the model's response made
at least one tool call; a record without tool calls stays v1.10. Tool-call
digests on any other version, or a v1.11 record without
`tool_calls_sha256_jcs`, are invalid and fail verification.

**v1.12 `llm_request`**: the three `join_context` fields as in v1.10, then
one presence byte for the `content` block: `0x00` if the record carries none,
else `0x01` followed by the eight v1.11 `content` fields in their v1.11
order. Then the sealed identity (§3, §4.5). A record carrying an `identity`
block is v1.12, whatever its join or content state; the proxy stamps it
whenever it resolved the caller's identity. 34 entries counting the presence
byte, when `content` is present.

**v1.12 MCP kinds**: the v1.9 MCP fields (with the three `join_context`
fields fed presence-tagged whether or not the caller asserted any), then the
sealed identity. 44 entries. One number covers both lanes: v1.10 and v1.11
are LLM content buckets, so the MCP lane goes from v1.9 to v1.12.

An `identity` block on any version other than v1.12, or a v1.12 record
without one, is invalid and fails verification, as is v1.12 on any kind
other than `llm_request` and the MCP kinds. On an MCP record, a
`delegated_human` must be present exactly when the principal chain's
stored `on_behalf_of_attestation` marker is `verified`; a record where the
two disagree fails verification.

**v1.13 `coverage.key_inventory`**: from `coverage_key_inventory`:
`provider`, `day`, `attribution_unit`, `claim_language_key`,
`registry_version` (strings), `proxy_key_count`,
`unresolved_proxy_key_count`, `governed_key_count`, `ungoverned_key_count`
(i64, no presence byte), `listing_fetched_at` (string), `keys_json`
(string, fed verbatim as stored, never re-serialized). 27 fields. One record
per provider and UTC day whose inventory changed: which provider API keys
reported usage, and whether each resolved to a key the proxy itself routes
with. `keys_json` holds key ids, the last four characters of each key, names
and usage counts, never key material. The payload on any other version or
kind, or v1.13 on any other kind, is invalid and fails verification.

**v1.14 MCP kinds**: the v1.12 MCP fields up to and including the three
`join_context` fields, then one presence byte for the `identity` block:
`0x00` if the record carries none, else `0x01` followed by the sealed
identity (§4.5). Then `mcp_event.stage` (optional string). 46 entries
counting the presence byte, when `identity` is present. A record is v1.14
exactly when it carries a stage, which only `mcp.policy_decision` records
do: the check the decision is, one of `access` (membership, session, the
approval matrix including holds and standing approvals), `limit` (rate limit
or quota), `tool_call` (content checks over the tool arguments),
`tool_result` (content checks over the tool result), `taint` (session taint)
and `adapter_fail_open` (not a proxy check: a coding-agent hook adapter's
replayed claim that it allowed the tool under fail-open). Every other MCP
record keeps its v1.12 (or earlier) bucket. A stage on any other version, or
a v1.14 record without one, is invalid and fails verification, as is v1.14
on any kind other than the MCP kinds. A v1.14 record's identity, when
present, is checked as in §4.5.

**v1.15 `decision.receipt`** — from `decision_receipt`, after the kind
attestation: `receipt_id`, `receipt_type`, `receipt_type_version`,
`registry_digest`, `source_kind`, `source_ref` (strings),
`subject_ref_sha256` (optional string), `evidence_set_sha256` (string),
`policy_version` (optional string), `outcome` (string),
`outcome_reason_code`, `outcome_reason_sha256`, `decider_user_id`,
`decider_role`, `decider_identity_provenance` (optional strings),
`credential_status` (string), `credential_class`, `credential_registry`
(optional strings), `credential_verified_at` (optional i64),
`procedure_status` (string), `procedure_id`, `procedure_version`,
`procedure_document_sha256` (optional strings), `procedure_effective_at`
(optional i64), `clock_rule`, `clock_start_basis` (strings),
`clock_started_at`, `clock_deadline_at` (i64, Unix seconds),
`clock_decided_at`, `clock_elapsed_seconds` (optional i64), `clock_status`
(string), `held_before_use` (optional bool), `supersedes_receipt_id`
(optional string), `cp_anchor_event_id`, `cp_anchor_event_hash` (strings),
`issued_at` (i64). 52 fields. A required string that is absent is fed as
the empty string. The stored `evidence` list is outside the preimage; the
verifier recomputes its RFC 8785 digest (an absent list is the empty list)
and requires it to equal `evidence_set_sha256`. It also requires:

- when `outcome` is `lapsed`: no `decider_user_id`, no `clock_decided_at`,
  no `clock_elapsed_seconds`, and `clock_status` `lapsed`;
- otherwise: a `decider_user_id`, all three of `clock_started_at`,
  `clock_deadline_at` and `clock_decided_at`, `clock_elapsed_seconds` equal
  to `clock_decided_at − clock_started_at`, and `clock_status` `within` when
  `clock_decided_at ≤ clock_deadline_at`, else `breached`;
- when `outcome` or `clock_status` is `lapsed`: `issued_at` and
  `clock_deadline_at` present, with `issued_at ≥ clock_deadline_at`;
- `credential_class`, `credential_registry` and `credential_verified_at`
  when `credential_status` is `verified`; `procedure_id` and
  `procedure_version` when `procedure_status` is `recorded`;
- `outcome` one of `approved`, `escalated`, `rejected`, `lapsed`, and the
  base `action` its projection (`approved` → `allow`, `escalated` → `hold`,
  `rejected` and `lapsed` → `block`).

Each `evidence` entry names a record by `chain_id`, `sequence_number`,
`event_id` and `event_hash`. An entry that names this pack's chain (the chain
the manifest `prefix` identifies; a chain under the flat `audit/` prefix is
named by a tenant-scoped id of the form `chain_tnt_<proxy>_proxy`) at a
sequence the pack holds must carry
that record's `event_hash` and, when it carries an `event_id`, that record's
`event_id`; a disagreement fails verification, naming the receipt and the
field. An entry with no `chain_id`, or an internal id (`proxy`, `shadow`),
names no chain; it is matched to the pack record at that sequence only when
its `event_hash` is that record's, and an `event_id` it carries must then
also be that record's. Any entry the pack cannot match prints `WARN
receipt_evidence_outside_pack` with its coordinates and verifies. An entry
that cites a hash-only stub (§6.6) is checked on its hash alone. The
receipt's `cp_anchor_event_id` and `cp_anchor_event_hash` are checked against
the control-plane chain when the pack carries one (§6.3), and the manifest's
`decision_receipts` index against the receipts in the pack (§6.4).
`decision.receipt` on any other version, v1.15 on any other kind, a v1.15
record without the payload, or a decider on a lapsed receipt (or none on a
decided one), is invalid and fails verification.

**v1.16 `llm_request`** — the v1.12 `llm_request` layout with the
`identity` block presence-tagged as in the v1.14 MCP kinds (`0x00` when the
record carries none, else `0x01` followed by the sealed identity, §4.5),
then `evaluation_trace.outcomes_sha256_jcs` (string). 36 entries counting
the two presence bytes, when `content` and `identity` are present. A record
is v1.16 when it carries an `evaluation_trace` and no `customer` block (a
record with both is v1.18): the per-rule
outcomes of the governance evaluation and the request's delivery outcome,
stored as an object under `evaluation_trace.outcomes` and bound by that
digest, which the verifier recomputes (RFC 8785). The trace's timing fields
are stored but not hashed. A trace on any version other than v1.16, v1.18, v1.19 or v1.25,
a v1.16 record without one, a trace whose `outcomes_sha256_jcs` is not a
string, or v1.16 on any kind other than `llm_request`, is invalid and fails
verification. A v1.16 record's `content` block, when present, is checked as
in §4.4. Its identity, when present, is hashed as §4.5 gives; this release
does not re-derive a v1.16 identity's asserted-label digest (§4.5).

**v1.17 `mcp.policy_decision`** — the v1.14 MCP fields (identity
presence-tagged, then `stage`), then the data reach (§3, §4.7) from
`mcp_event.data_reach`: `binding_id` (string), `access` (optional string),
`outcome` (string), `schema_known` (one byte), `arg_keys` (u32 count, then
each name as a u32 byte length and its UTF-8 bytes), `arg_keys_omitted`
(u32). 52 entries counting the presence byte, when `identity` is present.
v1.17 is defined only for an `mcp.policy_decision` whose `stage` is
`tool_call` and which carries a `data_reach` block; a record sealed without
one stays in its earlier bucket. v1.17 on any other kind, a `data_reach`
block on any version other than v1.17 or v1.18, on any other kind or stage,
or one whose shape is not as §4.7 gives, is invalid and fails verification.
The identity, when present, is checked as in §4.5.

**v1.18 `llm_request`** — the v1.16 layout with the trace presence-tagged:
`0x00` when the record carries no `evaluation_trace` (a request refused
before evaluation), else `0x01` followed by `outcomes_sha256_jcs`. Then the
sealed customer (§3, §4.6). 41 entries counting the three presence bytes and
the customer block's leading tag byte, when `content`, `identity` and
`evaluation_trace` are all present. The trace,
when present, is checked as for v1.16; the content as in §4.4; the identity
as in §4.5.

**v1.18 MCP kinds** — the v1.14 MCP fields (identity presence-tagged, then
`stage`, an optional string that only `mcp.policy_decision` records carry),
then one presence byte for `mcp_event.data_reach`: `0x00` if the record
carries none, else `0x01` followed by the six v1.17 data-reach fields in
their v1.17 order. Then the sealed customer (§3, §4.6). 57 entries counting
the presence bytes and the customer block's leading tag byte, when
`identity` and `data_reach` are present. A
`data_reach` block is allowed only on a `tool_call`-stage
`mcp.policy_decision`, as in v1.17. A `content` block on a v1.18 MCP record
is invalid and fails verification: the MCP preimage never reads one.

An MCP record is v1.18 exactly when it carries a `customer` block, and so
is an `llm_request` sealed before v1.19. A `customer` block on any version
other than v1.18, v1.19 or v1.25, a v1.18 record without one, a block whose shape
is not as §4.6 gives, or v1.18 on any kind other than `llm_request` and the
MCP kinds, is invalid and fails verification.

**v1.19 `llm_request`** — the v1.18 `llm_request` layout with the sealed
customer presence-tagged: `0x00` when the record carries no `customer`
block, else the sealed customer (§3, §4.6), whose leading `0x01` is its tag.
Then `policy_version` (length-prefixed string, §3), then `0x00` when the
record carries no `model_executed`, else `0x01` followed by
`model_executed` (length-prefixed string). 44 entries counting the four
presence bytes and the customer block's leading tag byte, when `content`,
`identity`, `evaluation_trace`, `customer` and `model_executed` are all
present. `policy_version` names the governance version in force when the
request was decided: a bundle's SHA-256, or `empty`,
`fail-closed-no-bundle` or `none-applied` when no bundle applied.
`model_executed` is the model the provider served; it is absent when none
was served (a block, a refusal). Both fields were stored but not hashed in
every earlier version. On a v1.19 record an edit to either, or adding or
removing `model_executed`, breaks the chain at that record. v1.19 is
defined only for `llm_request` and is stamped exactly when the record
carries a `policy_version`; a v1.19 record without one, or v1.19 on any
other kind, is invalid and fails verification. The trace, content,
identity and customer, when present, are checked as for v1.18.

**v1.20 `compliance.record`**: from `compliance_record`, after the kind
attestation: `vendor`, `api_surface`, `record_type`, `outcome` (strings),
`external_id`, `parent_id`, `external_type`, `external_created_at`,
`external_updated_at`, `organization_uuid`, `actor_type`, `actor_id`,
`error_class` (optional strings), `http_status` (optional i64),
`vendor_request_id`, `cursor_before`, `cursor_after` (optional strings),
`item_count`, `content_bytes` (i64), `content_sha256` (optional string),
`record_sha256`, `scan_status` (strings), `findings_count` (i64),
`findings_sha256` (string), `fetched_at` (i64, Unix seconds). 41 fields. A
required string that is absent is fed as the empty string.

A compliance record is one item a proxy retrieved from a vendor's compliance
API with the customer's own credential (an activity, a chat, a message, a
file and the like), or one polling run that failed, was partial or was
skipped. These records are sealed on their own chain, `compliance`, next to
the proxy's request chain. The item as received is stored in `raw_response`
and its findings in `findings`; both are outside the preimage and bound by
digests the verifier recomputes:

- `record_sha256` is the RFC 8785 digest of `raw_response` (of `null` when
  the record stores none);
- when `raw_response` carries `content_base64`, the decoded bytes must hash
  (SHA-256) to `content_sha256` and measure `content_bytes`;
- `findings_sha256` is the RFC 8785 digest of the findings projected to
  `code`, `validator`, `severity`, `category` and `message`, in order, and
  `findings_count` is their number.

A disagreement fails verification at that record, naming the digest. In a
content-stripped pack (§6.6) whose `removed_fields` include `raw_response`,
only the findings are checked. `compliance_record` on any other version or
kind, v1.20 on any other kind, a v1.20 record without the payload, or a
v1.20 record that also carries another kind's payload (`auth_session`,
`admin_action`, `mcp_event`, `coverage`), is invalid and fails verification.

**v1.21 `judgment.verdict`**: from `judgment_verdict`, after the kind
attestation: `verdict_id`, `judged_event_id`, `judged_upload_event_id`,
`judged_event_hash` (length-prefixed strings, §3), `judged_sequence_number`
(u64), `rule_id`, `judgment`, `pack_sha256`, `verdict`, `source`,
`reason_code` (length-prefixed strings), `enforceable` (one byte, `0x01` for
true or `0x00` for false), `uploaded_sha256`, `local_sha256`
(length-prefixed strings). 30 fields. Every field is required; a field that
is absent or of another type leaves the record with no defined preimage and
fails verification.

A verdict receipt records one judgment (`judgment`, `<id>@<version>`) of
one rule (`rule_id`) on one model request: its verdict (`PASS`, `FLAG` or
`INDETERMINATE`), what produced it (`source`), its reason code and whether
it may act (`enforceable`). It is sealed on the chain of the request it
judged, after it. It names that request three ways: `judged_event_id` (its
chain event id), `judged_event_hash` and `judged_sequence_number`.
`judged_upload_event_id` is the id under which the request's record is
uploaded to the control plane; it equals `judged_event_id` when nothing is
uploaded for the record.

Two parts of the receipt are stored beside the hash and bound by digests the
verifier recomputes:

- `judgment_verdict.uploaded_json`, the **uploaded form**: the receipt as the
  gateway uploads it (`judgment_verdict.v1`), stored as its RFC 8785 text.
  `uploaded_sha256` is the SHA-256 of those UTF-8 bytes as stored. It
  carries ids, digests, numbers and fixed vocabularies, and no text of the
  conversation. Its members `verdict_id`, `judged_event_id`, `rule_id`,
  `judgment`, `pack.sha256`, `verdict`, `source`, `reason_code` and
  `enforceable` must equal, in value and JSON type, the sealed
  `verdict_id`, `judged_upload_event_id`, `rule_id`, `judgment`,
  `pack_sha256`, `verdict`, `source`, `reason_code` and `enforceable`.
  `pack.version` is `null` exactly when `reason_code` is `pack_unavailable`
  (the rule's judgment pack was not loaded), and an unsigned integer on
  every other receipt.
- `raw_response`, the **local part**: an object with exactly the keys
  `schema` (`judgment_verdict_local.v1`), `reason_text`,
  `reason_text_withheld`, `spans` and `floor_unavailable`, or `null`.
  `local_sha256` is its RFC 8785 digest. It holds the judge's reason and the
  spans it quoted, and stays in the gateway's audit store. In a
  content-stripped pack (§6.6) whose `removed_fields` include
  `raw_response`, this check is left out.

The link: `judged_sequence_number` must be below the receipt's own
sequence. When the pack holds a record at that sequence, its `event_id`
must be `judged_event_id` (not compared for a hash-only stub) and its
`event_hash` must be `judged_event_hash`. A judged record outside the pack's
window is not a failure; the receipt's hash still binds the three values.

A disagreement fails verification at that receipt. `judgment_verdict` on any
other version or kind, v1.21 on any other kind, a v1.21 record without the
payload, or a v1.21 record that also carries another kind's payload
(`auth_session`, `admin_action`, `mcp_event`, `coverage`), is invalid and
fails verification. A receipt shows that a verdict was recorded and not
changed since. It does not show that the verdict was right.

**v1.22 `judgment.verdict`**: the v1.21 record and preimage, unchanged (the
same 30 fields; `schema_version` is not in the preimage). The stamp says the
receipt also records how the judge was given its input, and obliges the
checks below on top of every v1.21 check; the v1.21 refusals (another
kind, no payload, another kind's payload) apply to v1.22 alike. Because the stamp is outside the
hash, the uploaded form's own `schema` tells the two apart: a v1.21 record
whose uploaded form is `judgment_verdict.v2` fails verification.

The uploaded form is `judgment_verdict.v2`, a closed object. Any other key,
or a listed key missing, fails the receipt. Its keys (*code* is a string of
1 to 128 characters from `A-Za-z0-9_.:/@+-` starting with a letter or
digit; *hex* is 1 to 128 hex digits):

| Key | Value |
|---|---|
| `schema` | `"judgment_verdict.v2"` |
| `verdict_id`, `judged_event_id`, `rule_id` | code |
| `rule_sha256` | 64 lowercase hex: the SHA-256 of the rule as the gateway received it, in the canonical JSON of its governance bundle |
| `judgment` | `<id>@<version>`, a code; the version an unsigned 32-bit integer with no leading zero |
| `pack` | `{ "version": unsigned integer or null, "sha256": hex }`, closed |
| `verdict` | `PASS`, `FLAG` or `INDETERMINATE` |
| `source` | `judge`, `floor` or `none` |
| `reason_code` | one of `ok`, `clause_violated`, `floor_match`, `abstained`, `input_missing`, `budget_exceeded`, `backend_timeout`, `backend_unavailable`, `backend_error`, `malformed_answer`, `backlog_dropped`, `no_backend_configured`, `no_validated_backend`, `pack_unavailable`, `floor_unavailable`, `floor_triggered_unanswered`, `raw_input_not_permitted`; on v1.24, v1.26 and v1.28 only, `pacing_limited` |
| `enforceable` | boolean |
| `questions` | a list of closed objects `{ "id": code, "clause_sha256": hex, "outcome": PASS, FLAG or INDETERMINATE, "p", "p_pass", "flag_at", "pass_at": number or null }` |
| `execution` | `gateway` or `pool` |
| `pool_verdict_id` | `null`, or `jv_` and 32 lowercase hex digits; always present, as below |
| `backend` | `null`, or the closed object `{ "id": code, "distribution": native, derived or null, "validated": boolean, "prompt_version": code, "prompt_sha256": hex, "validation_run": code or null, "validation_sha256": hex or null }` |
| `timing` | `after_delivery` or `before_delivery` |
| `rollout_stage` | `shadow`, `flag` or `enforce` |
| `action_taken` | `allow`, `warn`, `redact`, `mask_output`, `hold` or `block` |
| `stage` | `pre_request`, `post_response` or `tool_call`: where the judgment ran |
| `input_form` | `redacted` or `raw`: the form of every input of the judge call |
| `snapshot` | `forwarded_request`, `candidate_reply`, `candidate_reply_partial` (a streamed reply that was not seen whole) or `tool_arguments` |
| `raw_input_grant` | code; present only as below, otherwise absent (never `null`) |
| `latency_ms` | unsigned 32-bit integer |
| `evaluated_at` | RFC 3339 UTC time (`Z` or `+00:00`) |

Cross-field rules, each a failure when broken:

- `raw_input_grant` is present exactly when `input_form` is `raw` and
  `backend` is not `null`: a raw judgment that reached a backend names the
  organization's permission that covered that backend, and one that reached
  none names none.
- `pool_verdict_id` links a receipt to the shared decision pool's own record
  of the same verdict. It is `null` when `execution` is `gateway`. When
  `execution` is `pool` it is the pool's verdict id (`jv_` and 32 lowercase
  hex digits), or `null` only when the gateway settled the verdict itself
  because the pool issued none: an `INDETERMINATE` whose `source` is not
  `judge`, with `reason_code` `backend_timeout`, `backend_unavailable`,
  `backend_error`, `malformed_answer`, `raw_input_not_permitted`,
  `backlog_dropped`, `no_backend_configured`, `floor_unavailable` or
  `floor_triggered_unanswered`; or a `FLAG` from `source` `floor` with
  `reason_code` `floor_match`.
- `reason_code` `raw_input_not_permitted` (a raw judgment with no covering
  permission) has `input_form` `raw`, `backend` `null`, `verdict`
  `INDETERMINATE` and `source` `none`.
- Each stage judges its own snapshots: `forwarded_request` only with
  `stage` `pre_request`; `candidate_reply` and `candidate_reply_partial` only
  with `post_response`; `tool_arguments` exactly with `tool_call`.
- When the pack holds the judged record (and it is not a hash-only stub),
  `snapshot` `tool_arguments` judges an `mcp.tool_call` record and the other
  three an `llm_request` record, and `stage` `tool_call` judges an
  `mcp.tool_call` record.
- `pack.version` is `null` exactly when `reason_code` is `pack_unavailable`,
  as in v1.21.

The local part (`raw_response`) is `judgment_verdict_local.v2`, a closed
object: `schema` (`"judgment_verdict_local.v2"`), `reason_text` (string or
null), `reason_text_withheld` and `floor_unavailable` (booleans), `spans` (a
list of closed objects `{ "input": string, "start", "end": unsigned 32-bit
integers }`), `judged_input_sha256` and `floor_triggers`.
`judged_input_sha256` is 64 lowercase hex, the SHA-256 of the UTF-8 bytes of
the judged input block exactly as the backend received it, and is `null`
exactly when the uploaded form's `backend` is `null`. `floor_triggers` is a
list of closed objects `{ "rule_id", "term_id", "language": string }`, the
ids of the trigger-floor terms that fired; it never holds the matched text.
The local part is never uploaded. In a content-stripped pack (§6.6) whose
`removed_fields` include `raw_response`, its checks are left out.

What a v1.22 receipt does not show: `rule_sha256` names the rule as
delivered, but the pack does not hold the rule, so only its format is
checked; the verifier cannot tell whether a permission named by
`raw_input_grant` was live when the judge ran, or whether a reply marked
partial was in fact not seen whole, only that the receipt states these facts
consistently.

**v1.23 `control_probe.run`**: a new kind with a bucket of its own. From
`control_probe_run`, after the kind attestation: `run_id`, `started_at`,
`finished_at`, `bundle_sha256`, `policy_version`, `evidence_mode`
(length-prefixed strings, §3), `shadow_mode` (one byte, `0x01` for true or
`0x00` for false), `sets_sha256` (length-prefixed string), `passed`,
`failed`, `not_applicable` (u64), `results_sha256` (length-prefixed string).
28 fields. Every field is required; a field that is absent or of another
type leaves the record with no defined preimage and fails verification. v1.23
holds no other kind, and a `control_probe_run` payload on any other version
or kind fails.

A probe run records one scheduled run of synthetic negative tests through the
gateway's governance engine, with the policy in force: each case is a
synthetic input with the detection the rule is expected to reach, evaluated
against the one rule instance under test. The run names the policy bundle
(`bundle_sha256`, `policy_version`), the gateway's evidence mode
(`write_once` or `local_chain`), whether any case ran in shadow mode
(`shadow_mode`) and the counts of its case outcomes. It is not traffic: a
probe makes no upstream call and writes no request record.

Two parts are stored beside the hash and bound by digests the hash covers:

- `sets_json`, the probe sets the run used: the RFC 8785 serialization of
  the array of closed objects `{ "set_id": string, "version": unsigned
  integer, "sha256": 64 lowercase hex }`, sorted by `set_id`, `version`,
  `sha256`. Its SHA-256 is `sets_sha256`.
- `results_json`, the per-case results: the RFC 8785 serialization of the
  array of closed objects `{ "set_id", "case_id", "rule_instance": string,
  "configured_action": "block" | "redact" | "warn" | "flag" | "hold",
  "expected_detected", "actual_detected": boolean, "actual_decision":
  "block" | "redact" | "flag" | "hold" | "allow", "outcome": "pass" |
  "fail" | "not_applicable", "shadow": boolean }`, sorted by `set_id`,
  `case_id`, `rule_instance`. `set_id` and `case_id` are 3 to 64
  characters of lowercase letters, digits and hyphens, starting with a
  letter or digit; `rule_instance` is a non-empty string. Its SHA-256 is
  `results_sha256`.

When the record carries a stored part, the verifier checks that it hashes to
its digest, that it is the canonical form of the sorted array of closed
objects, that `passed`, `failed` and `not_applicable` are the counts of the
results' outcomes, and that `shadow_mode` is true exactly when some result
is in shadow. It also checks that the three digests are 64 lowercase hex and
that `evidence_mode` is `write_once` or `local_chain`. A record without a
stored part is not a failure: the verifier says the digest is bound but not
checked. The parts hold ids, digests, booleans and fixed vocabularies; no
input text of a case.

What a probe run does not show: that the gateway ran the cases it names, or
ran them against the bundle it names; only that the stated results were
recorded and have not changed since, and agree with the counts the hash
binds. A case in shadow mode shows what the policy would have done, not that
it blocked anything. A pass of the run says nothing of a rule no delivered
set covers.

**v1.24 `judgment.verdict`**: the v1.22 record, preimage, uploaded form and
local part, unchanged, with every v1.22 check. The stamp marks the receipt
of a verdict whose reason code is `pacing_limited`, the eighteenth code: a
judgment that left the gateway's after-delivery queue unanswered because the
gateway's own request pacing for the judge backend held it. A reader that
knows seventeen codes refuses the version instead of reading the new code as
tampering. The receipt has one shape: `verdict` `INDETERMINATE`, `source`
`none`, `execution` `gateway` and `backend` `null`. `timing` is the rule's
configured timing, so it can be either value. A `pacing_limited` receipt on
any version other than v1.24, v1.26 or v1.28, a v1.24 receipt with any other
reason code, and a v1.24 stamp on any other kind fail verification.

What a v1.24 receipt does not show: that pacing was the cause, or that the
configured rate was the one in force; only that the gateway recorded the
judgment as left unanswered for that reason, and that the record has not
changed since.

**v1.25 `llm_request`**: the v1.19 `llm_request` layout, then the context
provenance digest: `0x00` when the `content` block carries no
`provenance_sha256_jcs`, else `0x01` followed by `provenance_sha256_jcs`
(length-prefixed string, §3). Two entries more than v1.19 when the digest is
present, one when it is absent. `provenance_sha256_jcs` is the hex SHA-256
of the JCS form (RFC 8785) of `content.provenance`, the record's context
provenance list. The list is stored beside the hash in the `content` block
and bound only through the digest. It holds no content, so it stays in a
content-stripped pack (§6.6). A gateway stamps v1.25 only on an
`llm_request` that carries a provenance list; one without a list stays in
its earlier bucket. Like
v1.19, v1.25 requires a `policy_version`, and the trace, content, identity
and customer, when present, are checked as for v1.19.

The list is a closed object:

- `entries`: a list of closed objects, one per block, each with
  - `locator`: `{ "message_index": n }` for a whole message of the record's
    `messages`, or `{ "message_index": n, "block_index": m }` for one block
    of that message's `content_blocks`; `n` and `m` are non-negative
    integers, and no other member is allowed;
  - `kind`: `tool_result` or `declared_context`;
  - `label`: a string or `null`: the tool name of the call a tool result
    answers, or the source id the caller declared for the block, as asserted
    by the caller;
  - `asserted_by`: `caller`, the one value this version defines;
  - `sha256`: 64 lowercase hex, the SHA-256 of the block's canonical bytes
    as captured;
  - `bytes`: a non-negative integer, the length of those bytes.
- `declarations`: a list of closed objects `{ "locator", "source_id":
  string }`, each a block the caller declared as context and the source id
  it gave.
- `complete`: a boolean, true when every tool-result block and every
  declared block of the captured message list has an entry.

The canonical bytes of what a locator names: for a whole message, the JCS
form of its `content_blocks` when it has that list, else the UTF-8 bytes of
its `content` (empty when absent); for a block, the UTF-8 bytes of its
`text` when it is a `text` block with a string `text`, else the JCS form of
the block. The tool-result blocks of a message list are each message whose
`role` is `tool`, as a whole, and each block of type `tool_result` in any
other message's `content_blocks`.

The verifier checks the list's integrity on every v1.25 `llm_request` that
carries a digest or a list:

1. A record that seals `provenance_sha256_jcs` stores the list, and one that
   stores a list seals its digest.
2. SHA-256(JCS(`content.provenance`)) equals `provenance_sha256_jcs`.
3. The list, each entry and each declaration have the closed shapes above,
   and no two entries and no two declarations name the same locator.
4. Every declaration has an entry at its locator whose `label` is the
   declaration's `source_id`.

Where the record retains its messages as captured (`capture_policy` `full`,
`stored_prompt_sha256_jcs` present and equal to `prompt_sha256_jcs`, in a
pack that kept `messages`), it also checks the entries against the blocks:

5. Every tool-result block and every declared block has an entry at its
   locator. The entry's `kind` is `tool_result` for a tool-result block and
   `declared_context` for a declared one, and its `sha256` and `bytes` are
   those of the block's canonical bytes.
6. No entry names a locator that is neither a tool-result block nor a
   declared block, or one that names no block.
7. `complete` is true.

A failed check fails the record. Where the messages are not retained as
captured (under `redacted` or `hash_only` capture, for example, or in a
content-stripped pack), the verifier makes checks 1 to 4 only and prints `NOTE seq=N: content not retained: list integrity only`; that is
never a failure and never a content pass. A provenance digest or list on
any version other than v1.25 or on any kind other than `llm_request`, a
list with no digest, and a v1.25 `llm_request` without a `policy_version`
leave the record with no defined preimage and fail verification.

What a v1.25 record does not show: that a label names the source it claims
to, or that the label of a tool result is the name of the tool that
produced it. Labels are as asserted by the caller and are never checked
against a source; they record what the caller said, and a label never
authorizes anything. It does not show that the caller gave the model no
context outside the blocks it declared: only tool results and declared
blocks have entries. Where the content was not retained, it does not show
that the entries match what the model was given; only that the stated list
was recorded and has not changed since.

**v1.25 `provenance.verification`**: the bucket's second kind, with a
preimage of its own. From `provenance_verification`, after the kind
attestation: `verification_id`, `window_start`, `cutoff`,
`verifier_version`, `evidence_mode` (length-prefixed strings, §3),
`eligible_calls`, `complete_verified`, `integrity_only`, `missing_list`,
`integrity_failures`, `records_unreadable` (u64). 27 fields. Every member is
hashed and nothing rides beside it; a field that is absent or of another
type leaves the record with no defined preimage and fails verification. A
`provenance_verification` payload on any other version or kind, a v1.25
`provenance.verification` record without one, and one that also carries
another kind's payload or an LLM field (`content`, `join_context`,
`identity`, `customer`, `evaluation_trace`, `policy_version`,
`model_executed`) fail.

The record is one run of the v1.25 provenance checks by a gateway over its
own sealed `llm_request` records of a window that starts at `window_start`
and ends at `cutoff`. Each record in the window counts as one outcome:

- not eligible, and not counted: a kind other than `llm_request`; no
  `content` block (sealed with no capture policy, so the record says nothing
  about provenance); or neither a provenance list nor its digest, and no
  tool-result block in its messages (in a content-stripped pack the messages
  are not read);
- `missing_list`: a tool-result block in its messages, and neither a list
  nor its digest;
- `integrity_failures`: a list on a record that is not v1.25, or a list
  that fails a check above;
- `integrity_only`: checks 1 to 4 pass and the content was not retained;
- `complete_verified`: every check passes, the content checks included.

`eligible_calls` is the sum of those four counts. `records_unreadable`
counts records the run could not read, and is not part of the sum.
`verify-pack.py` exposes the classification as `provenance_check_outcome`,
so a window can be recounted from the records of a pack that holds it; the
verifier does not recount a window on its own.

The verifier checks that the payload has exactly these eleven members, that
`verification_id` is a UUID, that `window_start` and `cutoff` are RFC 3339
timestamps in UTC (`Z` or a zero offset) and `cutoff` is after
`window_start`, that `verifier_version` is `provenance-check.v1` and
`evidence_mode` is `write_once` or `local_chain`, that every count is an
unsigned integer, and that `eligible_calls` is `complete_verified` +
`integrity_only` + `missing_list` + `integrity_failures`.

What a provenance verification does not show: that the gateway ran the
checks over every record of the window, or that its counts are right; only
that the stated counts were recorded, have not changed since and add up. It
holds no label, tool name or digest of a list.

**v1.26 `judgment.verdict`**: the v1.22 record, preimage and uploaded form,
unchanged, with every v1.22 check and the eighteen reason codes of v1.24
(`pacing_limited` included). A gateway stamps v1.26 on every receipt while
it keeps the passages a judge quotes, a setting that is off by default. The
local part (`raw_response`) is then `judgment_verdict_local.v3`: the
`judgment_verdict_local.v2` keys and types, with each `spans[]` entry closed
to `{ "input": string, "start", "end": unsigned 32-bit integers, "text":
string or null }`. `input` is one of the judgment's inputs, `start` is not
after `end`, and a `text` that is not null is exactly `end - start` bytes of
UTF-8: the passage as the judge read it. `text` is null when the reason text
is withheld under the capture policy or the range names no whole-character
slice, and a receipt whose `reason_text_withheld` is true keeps no passage.
The local part stays bound by `local_sha256`, so a changed passage fails
verification. A v2 local part on a v1.26 receipt, a v3 local part on any
version other than v1.26 or v1.28, and a v1.26 stamp on any other kind fail
verification.

What a v1.26 receipt does not show: that the passage is where the range
points in the original turn, because the judge's copy of the turn is not
kept; only that the passage the gateway recorded has not changed since, and
fits the range it names.

**v1.27 `retention.retirement`**: a new kind with a bucket of its own. From
`retention_retirement`, after the kind attestation: `run_id`,
`run_started_at`, `chain_id`, `store` (length-prefixed strings, §3),
`first_sequence`, `last_sequence`, `count` (u64), `oldest_occurred_at`,
`newest_occurred_at`, `first_previous_hash`, `last_event_hash`,
`policy_sha256` (length-prefixed strings), `policy_revision` (u64),
`retention_rule` (length-prefixed string), `retention_applied_days` (u64),
`hold_ids` (the number of ids as a u64, then each id as a length-prefixed
string), then `gcs`: `0x00` when it is null, else `0x01` followed by
`anchors_retired`, `captures_retired` (u64) and `capture_list_sha256`
(length-prefixed string). 33 fields, counting `gcs` as one. Every member is
hashed and nothing rides beside it. The payload holds exactly these
seventeen members, and `gcs`, when it is not null, exactly its three; a
member that is missing, extra or of another type fails verification. A
`retention_retirement` payload on any other version or kind, a v1.27 record
of another kind or without the payload, and one that also carries another
kind's payload or an LLM field fail. v1.27 holds no other kind.

A retirement receipt records one contiguous span of one chain,
`first_sequence` through `last_sequence`, that the gateway retired under a
signed retention policy, sealed and signed (§11) before any record of the
span is deleted. It is content free: sequences, times, hashes, the policy's
digest (`policy_sha256`) and revision, the rule applied, the retention it
states in days, and the ids of the holds that ended the span (`hold_ids`).
`first_previous_hash` is the `previous_hash` of the span's first record and
`last_event_hash` the `event_hash` of its last. `store` names the store the
span was pruned from: `local_chain` (a gateway's local chain),
`local_buffer` (the local buffer of a gateway with a write-once store) or
`gcs_worm` (a GCS write-once bucket). `gcs`, present exactly on a `gcs_worm`
receipt, counts the anchors and captures retired with the span and carries
the digest of the capture list.

The verifier checks, at the record, that:

- `run_id` is a UUID;
- `run_started_at`, `oldest_occurred_at` and `newest_occurred_at` are RFC
  3339 timestamps in UTC (`Z` or a zero offset), `newest_occurred_at` is not
  before `oldest_occurred_at`, and the record's own `timestamp_utc` is not
  before `run_started_at`;
- `chain_id` is the chain the record is sealed on (the chain its `source`
  names: `proxy`, absent included, is `proxy`, `shadow_browser` is
  `shadow` and `coverage` is `coverage`);
- `store` is `local_chain`, `local_buffer` or `gcs_worm`, and `gcs` is
  present exactly on a `gcs_worm` receipt, its counts unsigned integers and
  its digest 64 lowercase hex;
- `count` is `last_sequence` − `first_sequence` + 1 (a retired span is one
  contiguous prefix), and the record's own sequence is after
  `last_sequence`;
- `first_previous_hash`, `last_event_hash` and `policy_sha256` are 64
  lowercase hex, and `policy_revision` and `retention_applied_days` are 1
  or more;
- `newest_occurred_at` plus `retention_applied_days` days is not after
  `run_started_at`: the receipt retires no record younger than the
  retention it states;
- `hold_ids` is a sorted list of distinct ids, each 1 to 64 characters from
  `A-Za-z0-9_-` starting with a letter or digit.

A broken check fails verification at that record. `retention_rule` names
the rule the gateway applied; this verifier reads `monotone`, and any other
rule is cannot evaluate (exit 2), never a pass. In a pack whose manifest is
not 1.6, a receipt is checked as a record and nothing more: no missing range
reads as retired. In a 1.6 pack the receipt is what lets a missing range
verify as retired, under the checks of §6.11.

What a retirement receipt does not show: that the retention policy allowed
the retirement. The policy is named by its digest and revision only, and the
pack does not hold it. Unless the reader supplies the signed policy
revisions with the project's key (§6.13), the verifier does not check the
policy, the rule it names or the holds. The `gcs` counts and capture-list
digest are checked for their form only. A receipt shows that the gateway sealed a statement of the span
it retired, and that the statement has not changed since.

**v1.28 `judgment.verdict`**: the v1.22 record and preimage, unchanged, with
every v1.22 check and the eighteen reason codes of v1.24 (`pacing_limited`
included). A gateway that names the judged turn's verified agent stamps
v1.28 on every receipt. The uploaded form is then `judgment_verdict.v3`: the
closed `judgment_verdict.v2` form, its keys, values and cross-field rules,
with `schema` `"judgment_verdict.v3"` and one more key, `agent_id`, always
present: the registered agent the judged turn's verified credential resolved
to, as a code, or `null` when the turn had no verified agent. The form stays
bound by `uploaded_sha256`, so a changed agent fails verification. The local
part is checked by its own `schema`: a `judgment_verdict_local.v3` part
under the v1.26 rules, any other under the `judgment_verdict_local.v2`
rules. A v3 form on any other version, a v2 form on v1.28, a v3 form without
`agent_id`, a v2 form that carries one, an `agent_id` that is neither a code
nor `null`, and a v1.28 stamp on any other kind fail verification.

What a v1.28 receipt does not show: that the agent it names is the one that
made the judged turn. The verifier checks that `agent_id` is a code or null
and has not changed since; it does not compare it with the sealed identity
of the judged record (§4.5).

MCP kinds are: `mcp.tool_call`, `mcp.policy_decision`, `mcp.tool_result`,
`mcp.tools_list.served`, `mcp.error`, `mcp.catalog_drift`. Any MCP hasher
called with a non-MCP kind is an error.

`*_sha256_jcs` values are hex SHA-256 digests over the JSON Canonicalization
Scheme (RFC 8785) serialization of the payload in question. For MCP records
the verifier checks that the digest string is what the record hashed; it does
not recompute the digest from a payload, because the payload is not part of
the record. For LLM records with a `content` block (v1.10, v1.11, v1.12,
v1.16, v1.18, v1.19, v1.25) it also recomputes the stored-content digests (§4.4),
for v1.12, v1.14, v1.17, v1.18, v1.19 and v1.25 records with an identity the
asserted-claims digest (§4.5), for v1.16, v1.18, v1.19 and v1.25 records the
evaluation outcome digest, for v1.15 records the evidence-set digest (§4.3),
for v1.18, v1.19 and v1.25 records the customer label digest (§4.6), for v1.20
records the stored-record, file-content and findings digests (§4.3), and for
v1.21, v1.22, v1.24, v1.26 and v1.28 records the digests of the uploaded form
and the local part, for v1.23 records the digests of the probe sets and the case results, and
for v1.25 `llm_request` records the context provenance digest (§4.3).

### 4.4 LLM content attestation (v1.10, v1.11, v1.12, v1.16, v1.18, v1.19, v1.25)

`capture_policy` names what the record retains:

- `full`: the prompt and response as captured.
- `redacted`: the prompt and response with every span a detector located
  replaced by its placeholder; raw request/response copies are dropped, and
  tool-call inputs in the response are set to `null`. If the masking cannot
  be applied, that side is not retained at all.
- `hash_only`: no prompt, response or tool-call content; digests only.

The six `content` fields:

| Field | Digest of |
|---|---|
| `prompt_sha256_jcs` | JCS of the message list as captured, before the policy |
| `response_sha256` | UTF-8 bytes of the response text as captured; absent when there was no response (a block, a provider error) |
| `stored_prompt_sha256_jcs` | JCS of the record's own `messages`; absent when no prompt was retained |
| `stored_response_sha256` | UTF-8 bytes of the record's own `response_text`; absent when no response was retained |
| `findings_sha256_jcs` | JCS of the record's own `findings` |
| `tool_calls_sha256_jcs` (v1.11) | JCS of the response's tool calls as captured |
| `stored_tool_calls_sha256_jcs` (v1.11) | JCS of the record's own `tool_calls`; absent when none were retained |
| `provenance_sha256_jcs` (v1.25) | JCS of the record's own `content.provenance`, its context provenance list (§4.3); absent when the record has none |

Because the digests are in the preimage and the content they describe is in
the record, a verifier checks, for every v1.10 and v1.11 record and every
v1.12, v1.16, v1.18, v1.19 or v1.25 record that carries a `content` block:

1. `stored_prompt_sha256_jcs`, when present, equals SHA-256(JCS(`messages`));
   when absent, `messages` is empty.
2. `stored_response_sha256`, when present, equals SHA-256(`response_text`);
   when absent, `response_text` is absent.
3. `findings_sha256_jcs`, when present, equals SHA-256(JCS(`findings`)).
4. `stored_tool_calls_sha256_jcs`, when present, equals
   SHA-256(JCS(`tool_calls`)); when absent, `tool_calls` is absent. On a
   v1.10 record, tool calls are not attested.

A record whose content was edited after sealing still hash-verifies (the
content is outside the preimage) and fails these checks. `prompt_sha256_jcs`
and `response_sha256` cover content the record may no longer hold: whoever
holds the original can show it is what the record was sealed over.

A v1.12, v1.16, v1.18, v1.19 or v1.25 record with no `content` block was sealed with no
capture policy. Its prompt and response are stored but not bound, as before
v1.10, and are not checked.

In a content-stripped pack (§6.6) `messages`, `response_text` and
`tool_calls` are removed from every record. Checks 1, 2 and 4 are then not
made: the sealed digests are inside the hash, which the chain walk
recomputes, and that is all a stripped pack can show of them. Check 3 is
still made, because `findings` are kept. A v1.25 record's provenance
list is kept too: its integrity is checked and its content checks are not
made (§4.3).

JCS follows RFC 8785: object keys sorted by UTF-16 code units, no
whitespace, strings escaped as in RFC 8785 §3.2.2.2, numbers in ECMAScript
form (`1.0` → `1`, `1e-7` → `1e-7`, `1e21` → `1e+21`). A plain sorted-keys
JSON dump differs on numbers and must not be used.

### 4.5 Sealed identity (v1.12, v1.14, v1.16, v1.17, v1.18, v1.19, v1.25)

A v1.12 record carries an `identity` block naming who called the proxy (a
v1.14, v1.16, v1.17, v1.18, v1.19 or v1.25 record carries it too, when the proxy resolved
one):

| Field | Hashed | Meaning |
|---|---|---|
| `agent_id` | yes (optional string) | The registered agent the credential belongs to; absent for project-key traffic |
| `tier` | yes | How the caller was identified: `t1`, the agent's own credential (an agent key or a trusted workload token); `t2`, that credential plus a verified user token; `t3`, no agent credential, only labels the caller asserted (project-key traffic); `t4`, only signals the proxy inferred |
| `credential_kind` | yes | `agent_key`, `workload`, `project_key` or `none` |
| `credential_kid` | yes (optional string) | The credential's key id, or `pk:` and a fingerprint for the project key |
| `delegated_human` | yes (presence byte, then `subject` and `issuer`) | The user the agent acted for, present only when the proxy verified that user's token |
| `asserted_digest` | yes | Hex SHA-256 over the JCS form of `asserted` |
| `asserted` | no, bound through `asserted_digest` | What the caller claimed about itself, unverified: `agent_name`, `client_info`, `user_agent_family`, `on_behalf_of` (each omitted when absent) |

The asserted labels are stored beside their digest rather than hashed, so a
reader sees the values and the digest proves they are the ones the proxy
saw. A verifier therefore checks, for every v1.12 record and every v1.14,
v1.17, v1.18, v1.19 or v1.25 record that carries an identity, that
`asserted_digest` equals SHA-256(JCS(`asserted`)). A label rewritten after
sealing leaves the chain hash intact and fails this check. The labels are
claims a caller made, never evidence of who it was; only the hashed fields
record what the proxy verified. In a content-stripped pack (§6.6)
`identity.asserted` is removed and this check is not made; the digest stays
inside the hash. On a v1.16 record the identity is hashed but its
asserted-label digest is not re-derived by this release; a v1.16 label
rewritten after sealing is not caught until the record is checked by a
release that does.

### 4.6 Sealed customer (v1.18, v1.19, v1.25)

A v1.18 record carries a `customer` block naming which of the proxy
operator's customers the call was made for. A v1.19 or v1.25 record carries one when
the proxy resolved a customer:

| Field | Hashed | Meaning |
|---|---|---|
| `source` | yes | How the customer was established: `credential`, from a credential the proxy verified; `asserted`, from a label the caller supplied; `none`, no customer |
| `label_sha256` | yes (optional string) | Hex SHA-256 over the UTF-8 bytes of the customer label; 64 lowercase hex characters |
| `credential_kid` | yes (optional string) | The key id of the credential that established the customer |
| `customer_id` | no, bound through `label_sha256` | The plain label, stored at the top level of the record beside the block |

The block's shape follows from `source`: `none` carries neither a digest
nor a kid; `asserted` carries a digest and no kid; `credential` carries a
digest and a non-blank kid. A block of any other shape, or a `source` not
listed, is invalid and fails verification.

A verifier checks, for every v1.18, v1.19 or v1.25 record whose `source` is `asserted` and
which stores a non-empty `customer_id`, that `label_sha256` equals
SHA-256(UTF-8(`customer_id`)). A label rewritten after sealing leaves the
chain hash intact and fails this check. A missing `customer_id` is not a
problem: a pack produced for one customer carries other customers' records
without their label (as hash-only stubs, §6.6), and a content-stripped pack
removes `customer_id` from every record.

### 4.7 Data-reach block (v1.17, v1.18)

A `tool_call`-stage `mcp.policy_decision` may carry `mcp_event.data_reach`:
which declared data binding, if any, the tool call's arguments matched. Every
member is hashed (§3). The shape a verifier requires, and fails the record
without:

- `outcome` is one of `matched`, `no_match`, `error`;
- `binding_id` is `rb_` followed by 16 lowercase hex characters exactly when
  `outcome` is `matched`, and the string `unbound` otherwise;
- `access` is `read` or `write` exactly when `outcome` is `matched`, and
  absent otherwise;
- `schema_known` is a boolean;
- `arg_keys` is a list of at most 32 strings, each non-empty and at most 64
  characters, strictly ascending in UTF-8 byte order; it holds argument
  names, never values;
- `arg_keys_omitted` is an integer from 0 to 2³² − 1.

## 5. Reference values

The verifier's self-test pins one fixture hash per version. Two of them,
useful for a from-scratch implementation:

- The v1 fixture (`--self-test` assertion 1) hashes to
  `ba7a7f3d…e031` (full value in `verify-pack.py`, `FIXTURE_HASH`).
- A `Z`-suffixed timestamp and its `+00:00` form produce the same hash
  (assertion 2); feeding the `Z` form unnormalized does not.

## 6. Pack manifest

`manifest.json` (schema_version `"1.0"` through `"1.6"`) describes one
verification window of one chain. Manifest 2.0 (§13.2, §13.3) names the chain
and its scope, or describes an AI system package:

```json
{
  "schema_version": "1.0" | "1.1" | "1.2" | "1.3" | "1.4" | "1.5" | "1.6" | "2.0",
  "kind": "chain" | "system",                          … present on 2.0 only, §13.2, §13.3 …
  "chain": { … },                                     … present on 2.0 of kind chain only, §13.2 …
  "pack_id": "<uuid>",
  "window": "A" | "B",
  "signing_deferred": true | false,
  "generated_at": "<RFC 3339>",
  "generator_version": "<string>",
  "substrate_name": "<string or null>",
  "bucket": "<bucket name>",
  "prefix": "<chain prefix, ends with />",
  "from_sequence": 0,
  "to_sequence": 27,
  "claim": {"scope": "chain_to_head" | "interval", "from_sequence": 0, "to_sequence": 27},   … optional, §6.7 …
  "evidence_modes": [ … present when the pack holds evidence-mode seals, §6.8 … ],
  "hash_algorithm": "sha256",
  "hash_version": "v1",
  "genesis_hash": "<hex>",
  "verified": true,
  "records_checked": 28,
  "first_sequence": 0,
  "last_sequence": 27,
  "break_at_sequence": null,
  "violation_kind": null,
  "error": null,
  "signature": { … present on window B only … },
  "anchoring": { … present on 1.1 and later, §6.1 … },
  "storage_layout": "per-record" | "segmented-v1",   … present on 1.2; on 1.3 and later when the chain is segmented, §6.2 …
  "control_plane": { … present on 1.3; on 1.4 to 1.6 when the pack carries that chain, §6.3 … },
  "decision_receipts": [ … present when the pack holds decision receipts, §6.4 … ],
  "evidence_class": "<label>",                        … present on 1.4; optional on 1.5 and 1.6, §6.5 …
  "content": "stripped",                              … present on 1.5; on 2.0 when the pack of a v2 chain is stripped, §6.6 …
  "removed_fields": [ … ],                            … present with content, §6.6 …
  "stubs": [ … ],                                     … optional with content, §6.6 …
  "retirements": [ … ],                               … present on 1.6 and on the 2.0 of one chain, §6.11 …
  "source": { … },                                    … optional, §6.12 …
  "events": [
    {
      "sequence": 0,
      "timestamp_utc": "…",
      "action": "allow",
      "model_requested": "",
      "project_id": "<uuid or null>",
      "request_id": "…",
      "event_id": "…",
      "stored_event_hash": "<hex>",
      "recomputed_event_hash": "<hex>",
      "hash_match": true,
      "previous_hash_match": true,
      "object": {"name": "<object name>", "index": 0}   … present with storage_layout, §6.2 …
    }
  ]
}
```

`hash_version` names the version of the 15-field base layout (`"v1"`); the
per-record `schema_version` selects the suffix. `events[]` carries
identification and hash fields only: no prompt, response or payload content
ever appears in a manifest. When `hash_version` is one the verifier does not support, it reads
no record, signed head or witness file, so no verdict on them in this document applies: the run
exits 2, unless another check gives 1 (§7.3).

A verifier treats the manifest's `recomputed_event_hash` as a claim to check,
not as truth: it recomputes from the record bytes and reports disagreement
with the manifest as a failure.

`stored_event_hash` states the `event_hash` the record carries. From 0.33.0 the
verifier compares the two, and an entry that states another value fails at that
sequence (exit 1). `null` is another value. An entry without the member, or with
an empty string, states nothing, and nothing is compared. The rule is the same
for the entries of the control-plane chain (§6.3) and of hash-only stubs (§6.6).

### 6.1 Chain-head anchors (manifest 1.1 and later)

A chain shows order and integrity. It does not show time: `timestamp_utc`
comes from the proxy's clock, and a writer with access to the chain could
back-date a rewritten chain. A proxy that writes its chain to a write-once
store therefore anchors the chain head periodically with RFC 3161 timestamp
tokens from independent timestamp authorities (witnesses). The witness sees
only a 32-byte digest and a nonce, never a record.

The manifest's `prefix` names the pack's chain. A manifest without one is read as
that of the chain stored at `audit/`, whose name is `legacy-flat` (0.33.0).

**Statement.** An anchor statement is JCS (RFC 8785) JSON with exactly these
fields, `heads` sorted by chain name with no chain repeated:

```json
{"created_at":"2026-05-01T00:10:00.000Z","hash_alg":"sha-256","heads":[{"chain":"<chain name>","event_hash":"<hex>","seq":4}],"run_id":"<instance boot id>","v":"meilynx.anchor.v1"}
```

Each head is the last record the proxy had durably written to the store for
that chain, by sequence and `event_hash`. The imprint the witness signs is
`SHA-256("meilynx-anchor-v1\n" || statement bytes)` over the exact stored
bytes. A statement whose bytes are not the canonical form is invalid, so each
statement has exactly one imprint.

**Objects.** Next to the chain, under the same write-once retention:

| Object | Content |
|---|---|
| `anchors/{chain}/{seq:020d}.json` | The statement |
| `anchors/{chain}/{seq:020d}.{tsa_id}.tsr` | One `TimeStampResp` (RFC 3161) per witness, stored only after the proxy verified it |

`{seq}` is the head sequence the statement records for that chain. In an
exported pack they sit under `records/anchors/`. The verifier reads anchors
from the records directory offline, or from the bucket online. Anchors are
per-record in every layout: the verifier resolves an anchor's `{seq}` to its
record through the record objects of §1, so an anchor over a segmented chain
names the same sequence and `event_hash` it would over a per-record one.

**Token.** A token verifies when all of the following hold:

- `PKIStatus` is `granted`; the TSTInfo imprint equals the statement imprint
  under SHA-256, and a nonce is present.
- The signer certificate carries the `id-kp-timeStamping` extended key usage,
  marked critical, and the signed attributes are limited to contentType,
  messageDigest, signingTime, signingCertificateV2 and
  CMSAlgorithmProtection. ESSCertID v1 (SHA-1) is rejected.
- Digests are SHA-256, SHA-384 or SHA-512; signatures are RSA of at least
  2048 bits (PKCS#1 v1.5 or PSS with salt length equal to the hash length) or
  ECDSA on P-256 or P-384. SHA-1 and MD5 are rejected everywhere.
- The certificate path, built from intermediates carried in the token, ends
  at a trusted root that was valid at the token's `genTime`, and never
  follows a cross-certificate. Roots never come from the token.

**Roots.** Two public witnesses have roots pinned in `verify-pack.py`, each
with its SHA-256 fingerprint and trust window: `sigstore` (the Sigstore TSA
root from `sigstore/root-signing` `trusted_root.json`) and `globalsign-r45`
(GlobalSign Root CA - R6). A customer witness's roots are supplied with
`--tsa-root ID=FILE` (PEM, one or more certificates, each trusted within its
own validity period); the verifier then names that root and its fingerprint
in a NOTICE. No revocation check is made.

**Manifest section.** A 1.1 or 1.2 manifest carries `anchoring`:

```json
"anchoring": {
  "state": "anchored" | "partially_anchored" | "unanchored",
  "chains": [{
    "chain": "<chain name>",
    "reason": "anchored" | "disabled" | "misconfigured" | "no_anchors_found",
    "anchored_through_seq": 4 | null,
    "unanchored_tail": {"from_seq": 5, "to_seq": 9} | null,
    "anchors": [{
      "seq": 4,
      "statement": {"key": "anchors/<chain>/00000000000000000004.json", "sha256": "<hex>"},
      "tokens": {"<tsa_id>": {"gen_time": "<RFC 3339>", "sha256": "<hex>"}}
    }],
    "seals": [{"seq": 0, "event_hash": "<hex>", "action_type": "audit_anchoring_disabled" | "audit_anchoring_misconfigured"}]
  }]
}
```

Only anchors inside `[from_sequence, to_sequence]` are listed. An anchor at
sequence S covers every record from `from_sequence` through S, because each
record's hash commits to the one before it. Records after the last anchor are
the unanchored tail. A `seal` is an `admin_action` record the proxy wrote at
startup when anchoring was switched off or refused its configuration; it
explains an unanchored chain.

**What a verifier checks** (`verify-pack.py` does all of these):

| Finding | Verdict |
|---|---|
| Manifest 1.0, or 1.1 with `state: unanchored` and no anchors | Pass, with the status line `ANCHORS: none` |
| A listed anchor whose statement or token object is missing, or whose bytes differ from the manifest's SHA-256 | Fail (exit 1), naming the chain, the sequence and the reason |
| A statement that is not canonical, or does not name this chain at this sequence | Fail (exit 1) |
| The anchored `event_hash` differs from the record's recomputed hash, or from the hash the record stores | Fail (exit 1): the record changed after it was anchored |
| A listed or found anchor whose record a retirement receipt retired (§6.11), when the walk verified that receipt and a key checked its signature | The statement and every token are checked as above. At the span's last sequence the anchored `event_hash` must be the `last_event_hash` the receipt sealed, or the pack fails (exit 1); inside the span it is compared with nothing. A pass prints `NOTICE anchor seq=N …: retired …; not counted`, and the anchor never counts toward the anchoring coverage (0.24.0) |
| The same anchor when no key checked that receipt's signature | Cannot evaluate (exit 2) |
| An anchor whose record is missing and no such receipt covers, including a receipt that failed the walk or its policy check (§6.13) | Fail (exit 1): the anchored record cannot be read |
| A token that does not verify, including a path that reaches no trusted root | Fail (exit 1), with the same reason code the proxy's verifier uses |
| A listed anchor at a sequence outside `[from_sequence, to_sequence]` | Fail (exit 1), whatever the claim (§6.7) |
| An anchor found in the records directory or bucket that the manifest does not list, at a sequence inside the pack | Verified like a listed one; a pass is reported as a NOTICE, a failure fails the pack |
| An anchor the manifest does not list, found next to the records at a sequence after the pack's last record | Judged only when the pack claims the whole chain up to its head (§6.7): a verified one is coverage not established (exit 4). Otherwise a NOTICE that it was not judged |
| The manifest's `state`, `reason`, `anchored_through_seq` or `unanchored_tail` disagree with the anchors that verified | Fail (exit 1) |
| A listed seal that is not the `admin_action` record it claims to be | Fail (exit 1) |
| A record whose `timestamp_utc` is more than five minutes after the `genTime` of the earliest anchor covering it | Pass, with a NOTICE naming the first such record; the token's `genTime` is the authoritative time |
| No trust root for a witness, an unparseable token, or a manifest `schema_version` this verifier does not know | Cannot evaluate (exit 2) |

The verifier prints one anchoring status line. A pass prints
`ANCHORS OK: verified through seq=<seq>, <verified>/<listed> witnesses`,
followed by `; seq=<from>..<to> not yet anchored` for an unanchored tail. A
pack with no anchors prints `ANCHORS: none`. A seal adds `anchoring turned
off at seq=<n>` or `anchoring misconfigured at seq=<n>` to the line, and a
manifest 1.0 pack prints `ANCHORS: none (manifest 1.0 predates anchoring)`.
An anchor shows that the covered records
existed no later than the token's `genTime` and are unchanged since. It does
not show that the chain is complete (§8).

### 6.2 Storage layout (manifest 1.2)

A 1.2 manifest is a 1.1 manifest, `anchoring` included, with two additions
that record where each record is stored. It is meant for a pack over a chain
stored in segment objects (§1); a pack over a per-record chain can stay on
1.1. A verifier reads either `storage_layout` value.

- `storage_layout`: `"per-record"` or `"segmented-v1"`. Absent, or any other
  value, is cannot evaluate (exit 2): the verifier does not know how to read
  the chain.
- `events[].object`: `{"name": "<object name>", "index": <n>}`. `name` is the
  object holding the record, relative to `prefix` (`{seq:020}.bin` or
  `{first:020}-{last:020}.seg`), and `index` is the record's 0-based position
  in it, so `index` equals `sequence − first`.

**What a verifier checks** (`verify-pack.py` does all of these), on top of
§1, §6 and §6.1:

| Finding | Verdict |
|---|---|
| An entry with no `object`, or one without `name` or `index` | Fail (exit 1) at that sequence |
| An `object` whose name is not a record object, or whose range and `index` do not hold the entry's sequence | Fail (exit 1) at that sequence |
| Reading from the bucket: no listed object of that name holds the sequence | Fail (exit 1) at that sequence |

Offline, the reference is checked against its own name and not against the
records directory, which may hold the same records as per-record files.

**Exported packs.** `verify-pack.py --export-records DIR` writes one
`{seq:020}.bin` file per record, byte-identical to a per-record object,
whatever the bucket's layout: it splits segments. An exported pack therefore
reads like a per-record pack, while its 1.2 manifest still names the segment
each record came from. `--export-records` works from `--bucket` and from a
`--records` directory.

Per-entry hashes are unchanged from 1.1, and a signed pack's signature covers
the 1.2 manifest's exact bytes as before (§7).

**Older verifiers.** A verifier from before this layout fails closed. Given a
1.2 manifest it is cannot evaluate (exit 2). Pointed at a segmented chain in
a bucket with a 1.1 manifest, it finds no `{seq}.bin` object and reports
every record missing (exit 1). It never passes such a chain.

On 1.3 to 1.6, `storage_layout` and `events[].object` are present
exactly when the chain is segmented, and are read as on 1.2; a per-record
chain carries neither.

### 6.3 Control-plane chain (manifest 1.3)

A manifest with `schema_version` 1.3 carries a `control_plane` section
describing a second chain in the same bucket: the control plane's record of
the human actions a governance decision involved (a held call released,
denied or expired; a review disposition; a condition set accepted). A 1.4,
1.5 or 1.6 manifest carries the section when the pack holds that chain; a 1.0, 1.1
or 1.2 manifest that carries one fails verification, as does a 1.3 manifest
without one.

```json
"control_plane": {
  "chain_family": "control-plane",
  "prefix": "control-plane/",
  "hash_algorithm": "SHA-256",
  "hash_version": "v1",
  "genesis_hash": "<hex>",
  "verified": true,
  "records_checked": 3,
  "events": [
    {"sequence": 0, "event_id": "…", "stored_event_hash": "<hex>", "recomputed_event_hash": "<hex>"}
  ]
}
```

Records are one JSON object each, at `control-plane/{seq:020d}.json` in the
bucket; in an exported pack they sit under `records/control-plane/`, where
`--export-records` writes them. Records carry `schema_version` `"v1"`, and
`event_hash` is SHA-256 over the sequence number (i64 little-endian), the
UTF-8 text of `previous_hash`, and the canonical JSON of the members
`actor_user_id`, `correlation_id`, `event_id`, `event_kind`, `occurred_at`,
`payload`, `project_id`, `schema_version` and `target_resource_id` (absent
members as `null`). Canonical JSON orders object members by UTF-16 code
units, has no whitespace, escapes only `"`, `\` and control characters
(`\b`, `\f`, `\n`, `\r`, `\t`, else `\u00xx` in lowercase hex), writes every
other character as UTF-8, and copies number tokens exactly as the stored
record spells them: a verifier must keep the record's number text rather
than re-format a parsed value. A record with a duplicate key, a `NaN` or
`Infinity` token, or one that is not an object, is unreadable. Sequence 0
links to the genesis hash of §2.

**What a verifier checks** (`verify-pack.py` does all of these):

| Finding | Verdict |
|---|---|
| `chain_family` is not `control-plane`, `prefix` is not `control-plane/`, `hash_version` is not `v1`, `genesis_hash` is not the §2 value, or `events[].sequence` is not `0, 1, …` in order | Fail (exit 1) |
| A record that cannot be read, parsed, or whose `schema_version` is not `v1` | Fail (exit 1) at that sequence; the walk continues |
| The record's `sequence_number` is not the entry's; its recomputed hash differs from its stored `event_hash` or from the entry's `recomputed_event_hash`; the entry states another `stored_event_hash` (§6, 0.33.0); the entry's `event_id` is not the record's | Fail (exit 1) at that sequence |
| `previous_hash` is not the hash of the record before it (genesis for sequence 0) | Fail (exit 1): chain break |
| A record after one that failed, whose link could not be checked | Not verified: a `WARN` names it, and the chain's verdict is already Fail |
| `events` is empty, or ends before the chain did | No finding on the exit code: the section does not say how many records the chain held. For an empty list the line says that none was checked |

A pass over at least one record prints `CONTROL-PLANE OK` with the record count. Each decision
receipt (§4.3) whose `cp_anchor_event_id` is the `event_id` of a verified
control-plane record must carry that record's `event_hash` as
`cp_anchor_event_hash`; a disagreement fails verification. A receipt naming
a record that failed is not checked (`WARN`), and one naming no record in
the pack prints `WARN receipt_anchor_outside_pack` and verifies.

### 6.4 Decision receipts index

A pack that holds decision receipts lists them in `decision_receipts`, on
any manifest version:

```json
"decision_receipts": [
  {"sequence": 7, "receipt_id": "…", "receipt_type": "…", "clock_status": "within"}
]
```

A verifier checks that each entry carries exactly those four keys, that no
sequence repeats, that each listed sequence is a `decision_receipt` record in
the pack whose sealed `receipt_id`, `receipt_type` and `clock_status` equal
the entry's, and that every decision receipt in the pack is listed. Any
disagreement fails verification. A manifest without the key, from a generator
that predates the index, is accepted; when the pack holds receipts, a NOTE
says they were checked as records only. A pass prints one `RECEIPT` line per
entry and `RECEIPTS INDEX OK`.

### 6.5 Evidence class (manifest 1.4)

A 1.4 manifest is a 1.3 manifest with a required `evidence_class` label
inside the manifest, covered by its signature when the pack is signed, saying what kind of evidence the pack holds; a 1.5
or 1.6 manifest carries it when it has one. The label must be one the verifier
reads:

| Label | Meaning |
|---|---|
| `sandbox-non-production` | Evidence sealed on a self-serve evaluation tenant, not production evidence. |
| `local-chain-not-write-once` | Records read from a gateway's own local hash chain. No write-once store confirmed them, and the pack is unsigned. |
| `restored-backup-not-write-once` | Records read from the restored copy of a backup of a gateway's local hash chain, not from the live chain. No write-once store confirmed them, and nothing shows that the gateway still holds them. Carried only with a `restored_backup` section (below). |

The verifier prints the label and its meaning before the records and the
label on every verdict line. An unknown label, a 1.4 manifest without one,
or a label on a 1.0 to 1.3 manifest, is cannot evaluate (exit 2): a label is
never ignored.

**Local-chain packs.** A gateway with no write-once store keeps its chain
only in its own audit database. Its pack generator writes, for one chain,
`manifest.json` (1.4, `local-chain-not-write-once`, window A with no
signature, `bucket` set to `local-chain:<gateway id>`), the records under
`records/`, and the local chain-head anchors at or below the pack's last
record under `records/anchors/` (§6.1). The pack always starts at sequence 0
and runs to the head the generator read, and its manifest says so with a
`chain_to_head` claim (§6.7). A chain whose first records the gateway's
retention removed is not packed, except as a 1.6 pack whose retirements
ledger covers them (§6.11).

What such a pack can show: that each record's hash recomputes and links to
the record before it, and, where an anchor verifies, that the chain head at
that sequence existed no later than the token's `genTime`. What it cannot
show: who produced it (it is unsigned, so the manifest is only as
trustworthy as the way the reader received it); that the history is
complete (whoever controls the gateway's data volume can rewrite or remove
records before the pack is built, and a history rewritten before its first
anchor cannot be detected); anything about records after the last anchor
beyond their internal consistency. The one truncation a reader can detect is
a pack that stops before a head that a later anchor names, which §6.7
reports as coverage not established.

**Restored-backup packs.** A gateway can back up its local chain and test a
backup by restoring it to a separate copy. When that copy matches the
backup's digest and passes the database's integrity check, the gateway can
write a pack of the restored chain. Such a pack is built like a local-chain
pack: one chain from sequence 0 to its head, a `chain_to_head` claim
(§6.7), a `local_chain` source (§6.12), unsigned. It carries the
`restored-backup-not-write-once` class and a required `restored_backup`
section naming the backup and its restore test:

```json
"restored_backup": {
  "backup_id": "<uuid>", "backup_taken_at": "<timestamp>", "backup_sha256": "<hex>",
  "test_id": "<uuid>", "tested_at": "<timestamp>",
  "restore_test": "passed", "failures": [],
  "sealed_head": {"sequence": 4, "event_hash": "<hex>"}
}
```

`sealed_head` is the chain head the gateway sealed for the backup when it
took it. The verifier reads the section as follows:

| Finding | Verdict |
|---|---|
| A section that does not hold exactly these eight members; a `backup_id` or `test_id` that is not a lowercase UUID; an empty or non-string time; a `backup_sha256` that is not 64 lowercase hex; a `restore_test` other than `passed` or `failed`; `failures` that are not a list of codes (`[a-z][a-z0-9_]*`); a `sealed_head` that is not exactly an unsigned `sequence` and a 64-hex `event_hash` | Cannot evaluate (exit 2) |
| The section without the class, or the class without the section | Fail (exit 1) |
| `restore_test` `passed` with failures, or `failed` with none | Fail (exit 1) |
| A `sealed_head` sequence other than the manifest's `to_sequence`, or a record at that sequence whose `event_hash` is not the sealed head's | Fail (exit 1) |
| `restore_test` `failed` | Fail (exit 1): the pack is the evidence of that failure, not of a sound backup |

A contradiction or a failed test prints `FAIL restored backup: …`.
Otherwise the verifier prints `RESTORED BACKUP: backup <backup_id> taken
<backup_taken_at> (sha256 <backup_sha256>), restore test <test_id> at
<tested_at>: passed.`, and every verdict line carries `[restored backup:
<backup_id>, restore test <test_id>]` after the class and source labels. The
verdict line of a live local-chain pack, and of every other pack, is
unchanged.

What a restored-backup pack shows: that the copy restored from the backup
holds a chain whose records verify and link, and that it ends at the head the
gateway sealed for the backup. What it does not show, beyond what a
local-chain pack does not: that the live chain still holds these records,
or anything about records sealed after the backup. The restore test is the
gateway's own statement, and the pack is unsigned. A verifier before 0.19.0
is cannot evaluate (exit 2) on the class.

### 6.6 Content-stripped packs (manifest 1.5, or 2.0 of a v2 chain)

A 1.5 manifest describes a pack whose records carry no captured content, no
personal data and no free text, for a reader who is entitled to the evidence
but not to the content. Inside the signed bytes it says `content: "stripped"`
and lists `removed_fields`, which must be exactly this set (a dotted name is
a member of a nested object):

`content.provenance`, `customer_id`, `end_user_id`, `feature`, `findings`,
`identity.asserted`, `mcp_event.finding_summary`, `messages`,
`policy_reason`, `raw_request`, `raw_response`, `response_text`,
`route_reason`, `tags_json`, `tool_calls`, `trace_id`, `workflow`.

From 0.32.0 the manifest 2.0 of one v2 chain may carry the same members, and
this section then applies to its pack (§13.2).

From 0.25.0 the set holds seventeen fields. A 1.5 pack made under the
earlier nine-field set (`customer_id`, `end_user_id`, `identity.asserted`,
`messages`, `raw_request`, `raw_response`, `response_text`, `tags_json`,
`tool_calls`) is cannot evaluate (exit 2).

Some values a caller or an author sets are sealed inside a record's hash and
cannot be removed. A stripped record keeps each only when it falls inside the
field's closed class; `null` and the empty string always pass:

| Field | Class |
|---|---|
| `request_id`, `join_context.correlation_id`, `join_context.session_id` | an opaque id: a UUID (optionally after `probe-` or `control-probe-`), `pr_` and 32 hex characters, or 16 to 64 hex characters that are not all digits |
| `join_context.agent_name`, `mcp_event.tool_name`, `mcp_event.jsonrpc_id` | none: any value is outside the class |
| `mcp_event.traceparent` | a W3C traceparent: four lowercase hex parts of 2, 32, 16 and 2 characters |
| `mcp_event.reason` | a rule reference: one of `RULE_REFERENCE_LITERALS`, or `<family>:<rule id>` with a family from `RULE_REFERENCE_FAMILIES` (both in `verify-pack.py`) and a rule id of 1 to 256 of `[A-Za-z0-9_.-]` starting with neither `.` nor `-` |
| `compliance_record.external_type` | a gateway record type: `connector_state` |

0.30.0 added six rule references, for a call the gateway refused before it
reached the tool server: `upstream_auth_broker_failed`,
`upstream_auth_no_vault`, `upstream_auth_unresolved`,
`upstream_connect_failed`, `upstream_host_not_listed` and
`upstream_key_not_for_endpoint`. An earlier verifier reads a stripped pack
that holds one as cannot evaluate (exit 2).

A record holding a value outside its class ships as a stub with the reason
`sealed_caller_text`.

None of these fields is in any record version's preimage, so every record
still recomputes to its stored hash; a record that sealed its content is
checked against the digests it sealed (§4.4, §4.5, §4.6), not against the
removed content. The findings and a v1.25 record's context provenance list
are removed with their sealed digests kept: the walk recomputes the hash
that covers them, and that is all a stripped pack shows of them. A record that cannot be stripped and still verify, because
its hash or a sealed digest covers a personal identifier
(`auth_session.user_email`), ships as a **hash-only stub**: a JSON object
holding the record's `sequence_number`, `event_hash`, `previous_hash` and
`schema_version`, nothing of the body, listed in the manifest. The stub of a
record without `schema_version` has none. The verifier reads the member of a stub
only to tell a v2 record from a v1 one:

```json
"stubs": [
  {"sequence": 3, "reason": "sealed_personal_identifier", "field": "auth_session.user_email"}
]
```

`reason` is one of `sealed_personal_identifier`, `email_address`,
`sealed_caller_text` or `unreadable_record`; `field` names the field that forced the stub. The stub of
a v2 record has `schema_version` `"v2"` and no `attribution`. The list,
when present, is non-empty, in ascending sequence order with no repeat, and
names only sequences in `events[]`.

**What a verifier checks** (`verify-pack.py` does all of these):

| Finding | Verdict |
|---|---|
| `content` is not `stripped`, `removed_fields` is not exactly the set above, `stubs` is malformed or names an unknown reason, a manifest carries some of the three keys without `content` and `removed_fields`, or any of the three appears on a manifest other than 1.5 and the 2.0 of one v2 chain | Cannot evaluate (exit 2) |
| The pack is read with `--bucket` or `--s3-bucket` | Cannot evaluate (exit 2): the bucket holds the full records, which are not what the manifest describes |
| A record (or stub) still carries a removed field, a non-null `auth_session.user_email`, or a sealed value outside its class | Cannot evaluate (exit 2) at that sequence, after the walk; a chain failure outranks it |
| A stub holds a member other than the four, lacks one of the first three, has an `event_hash` or a `previous_hash` that is not 64 lowercase hex characters or a `sequence_number` that is not an integer (0.33.0), names another sequence, names v2 in an earlier chain or an earlier version in a v2 chain (0.32.0), or its `event_hash` differs from the entry's `stored_event_hash` (§6) or from the `recomputed_event_hash` it carries, where `null` is another value and an empty string states none (on a signed pack the entry must carry one) | Fail (exit 1) at that sequence |
| A stub's `previous_hash` does not link to the record before it, or the record after it does not link to the stub's `event_hash` | Fail (exit 1): chain break |
| A stub whose `reason` is `unreadable_record` | Fail (exit 1): the stub stands for a record that does not parse, and nothing attests its hash |

A stub's hash is never recomputed; the chain is linked through it, and it
prints its own `STUB` line. The verdict line counts the stubs linked through
and carries `[content: stripped]`. A receipt evidence entry (§4.3) or a
chain-head anchor (§6.1) that cites a stub is checked on the stub's
`event_hash`. Read as a full pack, the same records fail their content
checks: the signed claim is what lets them verify.

### 6.7 Coverage claim

A manifest may carry `claim`, covered by the manifest's signature when the
pack is signed, saying what the pack holds:

```json
"claim": {"scope": "chain_to_head", "from_sequence": 0, "to_sequence": 27}
```

- `chain_to_head`: every record of the chain from sequence 0 up to the head
  the generator read. A local-chain pack (§6.5) carries this scope.
- `interval`: one window of a longer chain, which may go on on either side.
  A pack read from a write-once bucket carries this scope; the bucket is the
  record.

An explicit claim is an object with exactly these three keys, and both
bounds are non-negative integers. A manifest without `claim`, or with
`claim: null`, predates it and is read as `chain_to_head` when its evidence
class is `local-chain-not-write-once` and as `interval` otherwise; the
checks on an explicit claim's bounds in the table below are not applied to
such an inferred claim. The verifier prints one `CLAIM:` line, or `FAIL
claim:` with the reason when the claim contradicts the manifest.

| Finding | Verdict |
|---|---|
| An explicit claim whose bounds differ from `from_sequence` and `to_sequence` | Fail (exit 1) |
| An explicit `chain_to_head` claim with `from_sequence` other than 0, unless the manifest carries a retirements ledger and `from_sequence` is one past the prefix its retirements ledger retired from sequence 0 (§6.11) | Fail (exit 1) |
| A `local-chain-not-write-once` pack that claims `interval` | Fail (exit 1): relabelling such a pack as a window would stop a later anchor from being judged |
| An unknown scope, missing or extra keys, or a bound that is not a non-negative integer | Cannot evaluate (exit 2) |
| `chain_to_head`, and a verified anchor that the manifest does not list, found next to the records, names this chain at a sequence N after the pack's last record and after `to_sequence` | Coverage not established (exit 4) |
| `chain_to_head`, and such an anchor at a sequence inside the manifest's range whose record cannot be fetched or read, and is in no retired range (§6.11) | Fail (exit 1): `FAIL anchor seq=N: …` |
| A record in the pack before `from_sequence` or after `to_sequence` (0.33.0) | Fail (exit 1): `FAIL range: …` |
| The pack's last record is before `to_sequence`, or the manifest lists no records and its retirements ledger, if any, names no receipt (0.33.0) | Coverage not established (exit 4), whatever the scope |
| `from_sequence` or `to_sequence` that is not a non-negative integer, or only one of the two missing or `null` (0.33.0) | Cannot evaluate (exit 2) |
| Neither `from_sequence` nor `to_sequence`, or both `null`, and no `claim` | With records, NOTICE: the manifest does not say which sequences the pack covers. With none, coverage is not established (exit 4) |
| `interval`, and an unlisted anchor after the pack's last record | Not judged: `NOTICE: <n> anchor(s) outside this pack's window <from>..<to> were not judged` |

**The range and the records (0.33.0).** `from_sequence` and `to_sequence` say
what the pack should hold. The verifier compares them with the records in the
pack. A record is in the pack when the manifest lists it and it is stored, also
when it does not parse or states another sequence. When the last record is before
`to_sequence`, the verifier prints `COVERAGE NOT ESTABLISHED through seq=<to>: the
manifest says the pack covers seq=<from>..<to>, and its last record is
seq=<last>. …` with the sequences that are not in the pack. That is exit 4, unless
another finding makes the run exit 1 or 2 (§7.3). The pack
may have been asked for more than the chain held, or its last records may have
been removed; nothing in the pack says why. Ask for a pack whose range ends at the chain's
last record.

A pack whose manifest lists no records, and whose range can be read or is absent, is exit 4 for its
range too, with or without `--allow-unsigned`. When its retirements ledger names a receipt, that record is
missing and the pack fails (exit 1, §6.11). A record the manifest lists and the pack does not hold fails
(exit 1).

**A window that starts inside its chain (0.33.0).** The first record of an
`interval` pack whose `from_sequence` is greater than 0 links to a record the
pack does not hold. When the manifest carries no retirements ledger, or is a 2.0
manifest whose ledger is empty, and that first record is at `from_sequence` and
links to a record hash, the verifier takes the link the record states, prints
`NOTICE seq=<n>: this pack starts here, inside its chain. …`, and checks the
record itself and every later link as usual. When the record links to the chain's genesis, as only sequence 0
does, the pack fails (exit 1). In any other `interval` pack the ledger has to
account for the records before the first one (§6.11).

An unsigned pack whose first records were taken out, and whose claim was changed
to `interval` from the first record left, verifies in the same way: it can pass (exit
0 with `--allow-unsigned`), with that `NOTICE`. Verifier 0.32.0 fails it, and every
other window whose first link was not checked, at the first record (exit 1). A
`local-chain-not-write-once` pack fails, as the table says.

Anchors are read on manifest 1.1 and later (§6.1); a 1.0 manifest has
none. An anchor after a `chain_to_head` pack's last record is judged on its
statement and tokens only, because the record it names is not in the pack.
It is evidence of a later head only when at least one token verifies over a
canonical statement that names this chain at that sequence. When none
verifies and one has no trust root or cannot be parsed, the pack is cannot
evaluate (exit 2), because whether history is missing is not known. Any
other such anchor (no statement, a statement that does not name this chain
at that sequence, no token, a token that fails) is not evidence of a later
head and is reported as a NOTICE.

Coverage not established is neither a pass nor a tampering verdict. Every
record verified, but a timestamp authority saw the chain at sequence N and
the pack stops before N. The pack may have been built before that head, the
records after its last one may have been removed, or the anchor may name
another gateway's chain of the same name; nothing in the pack says which.
The verifier prints

```
COVERAGE anchor seq=N: a verified anchor (…) names chain <chain> at seq=N, after this pack's last record seq=M; …
COVERAGE NOT ESTABLISHED through seq=N: …
INTEGRITY OK, COVERAGE NOT ESTABLISHED: all <count> events verified, … This is not a tampering verdict.
```

and exits 4. The remedy is a pack that runs through N. An anchor inside the
claim that names a different head is still a failure (exit 1, §6.1).

**`--require-through SEQ`.** The claim is in the manifest, which a local-chain
pack does not sign. A reader who knows from another source how far the chain
had reached (for example the head the gateway reported to its control plane)
passes it with `--require-through SEQ`. The option compares SEQ with the last
record up to which the verifier verified every record itself, whatever the
manifest claims. A hash-only stub (§6.6) that passes its checks counts, with the
hash it states. When that record is at or after SEQ, the verifier prints
`COVERAGE: the pack reaches seq=M, at or after the required seq=SEQ`. When it is
before SEQ, it prints `COVERAGE NOT ESTABLISHED through seq=SEQ: the pack's last
record is seq=M, before the sequence you required (--require-through)`. When a
later record was not verified in full, the line says `the pack's records were
verified only up to seq=M`. When the first one was not, or the pack holds
none, the line says that. The finding is exit 4, and ranks with the pack's others
as in §7.3. A pack whose records do not verify as the verifier walks its chain
reaches nothing, and neither does one with a
record outside the range its manifest states: the line says which, and the exit
code is 1, the one of that finding.

Verifier 0.32.0 compares SEQ with the manifest's `to_sequence`. It passes a pack
whose last records were taken out of it and of `events[]`, when the range was kept.

### 6.8 Evidence modes

A gateway resolves its evidence mode once at each start and seals it as an
`admin_action` record (v1.3) with `action_type` `evidence_mode_resolved` and
`metadata_json` holding `mode` (`write_once` or `local_chain`), `source`
(`configured` or `derived`, the latter when the mode was inferred from the
storage settings) and `write_once_confirmed`. The mode never changes while
the gateway runs, so a change of mode is visible only across a restart, as
two seals with different modes.

A manifest may carry `evidence_modes`, one entry per such seal among the
pack's records, in sequence order:

```json
"evidence_modes": [
  {"sequence": 1, "mode": "write_once", "source": "derived"},
  {"sequence": 4, "mode": "local_chain", "source": "configured"}
]
```

The verifier reads the seals from the records themselves. When the manifest
carries `evidence_modes`, each entry must hold exactly `sequence`, `mode`
and `source`, and the list must equal the seals found in the records, entry
for entry; otherwise the pack fails (exit 1) and the verifier prints `FAIL
evidence_modes: …` instead of the lines below. A manifest without the key
predates it, and the seals are read from the records alone. When the list is
absent or matches, the verifier prints one line per seal: `EVIDENCE MODE
seq=N: <mode> (<source>)`, or, in its place, `EVIDENCE MODE CHANGED at
seq=N: <old> -> <new> (<source>)` where the mode differs from the seal before
it. A pack with no seal prints `EVIDENCE MODE: no evidence-mode seal among
this pack's records`.

### 6.9 Witness files

A gateway with no write-once store holds its own record (§6.5): whoever
controls it can rewrite or remove records before a pack is built, and the
anchors inside the pack come from the same gateway. A gateway enrolled with
a control plane reports its chain heads there: on each heartbeat the head of
every chain (sequence and `event_hash`, with the head its evidence key
signed, §12), and, on an upload of their own, each anchor statement (§6.1)
with every timestamp token over it. The control plane verifies each token on
arrival and keeps all of it append-only. The organization's compliance
members download it as a **witness file**, and `--witness FILE` judges a
pack against it.

**Layout.** A ZIP archive, or the same tree as a directory:

| Member | Content |
|---|---|
| `witness-manifest.json` | The index below, as RFC 8785 bytes |
| `anchors/{chain}/{seq:020d}.json` | An anchor statement, the exact bytes the tokens are over |
| `anchors/{chain}/{seq:020d}.{tsa_id}.tsr` | One `TimeStampResp` per witness, each verified by the control plane on arrival |
| `head-signatures/{chain}/{head_sequence:020d}.json` | `{statement, signature}`: a chain head the gateway signed (§12), as it reported it |

**Manifest** (`meilynx.witness_manifest.v1`; the JSON schema and an example
are `fixtures/witness/witness-manifest.v1.schema.json` and
`fixtures/witness/witness-manifest.v1.example.json`):

```json
{
  "format": "meilynx.witness_manifest.v1",
  "generated_at": "2026-11-24T00:00:00Z",
  "org_id": "…", "project_id": "…", "proxy_id": "<gateway>",
  "chains": [{
    "chain": "<chain name>",
    "heads": [
      {"basis": "reported", "seq": 3, "event_hash": "<hex>", "observed_at": "…", "received_at": "…",
       "signed_head": {"path": "head-signatures/<chain>/00000000000000000003.json", "sha256": "<hex>"} | null},
      {"basis": "timestamp", "seq": 4, "event_hash": "<hex>", "received_at": "…",
       "statement": {"path": "anchors/<chain>/00000000000000000004.json", "sha256": "<hex>"},
       "tokens": {"<tsa_id>": {"path": "anchors/<chain>/00000000000000000004.<tsa_id>.tsr", "sha256": "<hex>",
                               "gen_time": "…"}}}
    ],
    "omitted_earlier_heads": 0
  }],
  "omitted_chains": 0,
  "contradictions": [{"kind": "fork" | "rewind" | "witness_conflict", "chain": "…", "seq": 4, "event_hash": "<hex>",
                      "earlier_seq": 6, "earlier_event_hash": "<hex>", "source": "heartbeat" | "witness",
                      "detected_at": "…"}],
  "signing": {"state": "signed" | "unsigned", "key_id": "<thumbprint>" | null,
              "reason": "attestation_key" | "no_attestation_key"},
  "disclosure": "<fixed text>",
  "signature": {"scheme": "meilynx.witness_manifest.v1", "alg": "ES256", "key_id": "<thumbprint>",
                "value": "<base64>"}
}
```

Times are UTC to the second. `chains` is sorted by name and `heads` by
sequence. `signature` is present exactly when `signing.state` is `signed`:
ECDSA P-256 with SHA-256 over `"meilynx.witness_manifest.v1" 0x00` followed
by the RFC 8785 bytes of the manifest without `signature`; `value` is the
64-byte `r || s` in standard base64 and `key_id` the RFC 7638 thumbprint of
the project's evidence attestation key (the key of §12's attestations).
`contradictions` lists what the control plane recorded as an integrity
finding: another hash at a sequence already reported (a fork), a lower
sequence after a higher one (a rewind), or another payload under a held
key. The heads on both sides are in `heads`, so a pack can match at most one
of them.

**Which heads count.** A `timestamp` head counts on the timestamp
authority's signature alone: at least one of its tokens verifies (§6.1, with
the roots of §6.1 and `--tsa-root`) over a canonical statement that names
this chain at this sequence with this `event_hash`, and whose `run_id` is
`<proxy_id>/<boot id>` for the file's gateway. A `reported` head, and a
timestamp head whose statement names no gateway, counts only when the
manifest's signature verifies under the attestation key the reader pins
(`--witness-key`, or `--attestation-key`). A file without a signature counts
only timestamp-backed heads; the verifier says so, and lists the others as
not counted. A head's `signed_head` is checked when the reader pins the
gateway's key (`--gateway-key`) or the pack carries attestations
(`--attestation-key`); it never makes a head count on its own.

The pack's first and last record are the ones in the pack, whatever range the
manifest states, and also when it states none (0.33.0). A head at a hash-only stub
(§6.6) is compared with the hash the stub states.

**What a verifier checks** (`verify-pack.py --witness FILE` does all of these):

| Finding | Verdict |
|---|---|
| The walk of the pack's records ends at cannot evaluate, for example because no key checked a retirement receipt or the `hash_version` is not known | The witness file is not judged; a `NOTICE` says so |
| The file cannot be read, has no `witness-manifest.json`, or its manifest is outside the format | Cannot evaluate (exit 2) |
| The pack names no gateway (no `proxy_id`, no `local-chain:<gateway>` bucket label), or another gateway than the file | Cannot evaluate (exit 2) |
| A signature that does not verify under the pinned key, a key that is not pinned, or a `signing` member that disagrees with the signature | Fail (exit 1) |
| A listed object that is missing, does not match its digest or path, a statement that is not canonical or names another head, gateway or chain, a token that does not verify, a `gen_time` that is not the token's, or a signed head that names another gateway, chain or head | Fail (exit 1) |
| A counted head inside the pack whose record carries another `event_hash` | Fail (exit 1): the pack contradicts a witnessed head |
| A counted head after the pack's last record, whatever the pack claims | Coverage not established (exit 4) |
| No counted head for the pack's chain, or none that could be compared with a record of the pack: for example because each is before its first record (0.33.0) | Coverage not established (exit 4) |
| A head that does not count, a head before the pack's first record, another chain of the gateway, a recorded contradiction | NOTICE |
| A counted head at the last sequence of a range the walk read as retired, whose hash is not the one the covering receipt sealed (0.21.0) | Fail (exit 1): a contradiction |
| Any other head inside a range the walk read as retired (§6.11) | NOTICE, never counted: neither coverage nor a contradiction |
| A token whose witness has no trust root, or that cannot be parsed, on a head that does not otherwise count | Cannot evaluate (exit 2) |

A head in a retired range prints `NOTICE witness seq=<seq> (<basis>):
retired under policy revision <R> (seq=<A>..<B>); not counted`, adding
`(policy revision <R> not supplied)` or `(policy not checked)` unless the
receipt was checked against its signed policy (§6.13). When the walk did not
verify the receipt, or its policy check failed, the line says `called retired by
the ledger, under policy revision <R> (receipt not verified)` instead (0.33.0). It is never the head the pack is witnessed through. A file
whose only heads are retired establishes no coverage (exit 4), and the
`WITNESS COVERAGE NOT ESTABLISHED` line counts them: `…; <n> witnessed
head(s) are in spans the ledger calls retired, which this pack does not hold`.

A pass prints `WITNESS OK: chain <chain> matches <n> witnessed head(s)
inside the pack, witnessed through seq=<seq> (<basis>, <time>)`. When a head
that counts names the `event_hash` a record states, and a check of that record did not pass,
the line says that it was not verified in full, and is not `WITNESS OK` (0.33.0).
When the record is a hash-only stub that passed its checks, the line and
`WITNESS OK` say that its hash was not recomputed (0.33.0). A witnessed
head shows that the gateway reported that head, or that a timestamp
authority saw it, at that time; it does not show that the records behind it
were kept. A pack that passes is tamper-evident against the witnessed heads,
not proven complete: records written after the last witnessed head are
shown only to be consistent with each other.

### 6.10 Verification receipts

`--receipt FILE` writes what the run concluded as a content-free JSON
document, `meilynx.verification_receipt.v1`, in RFC 8785 bytes (schema and
example: `fixtures/witness/verification-receipt.v1.schema.json` and
`fixtures/witness/verification-receipt.v1.example.json`). It binds:

- the result: `exit_code` and its name (`pass`, `fail`, `cannot_evaluate`,
  `unsigned`, `coverage_not_established`);
- the verifier: `version` and the SHA-256 of the `verify-pack.py` that ran;
- the gateway: the witness file's `proxy_id` when it was bound to the pack,
  else the pack's own label;
- the pack: the SHA-256 of its `manifest.json` (which lists every record's
  hash), its id, evidence class, claim scope, the number of records it lists and whether its
  signature verified;
- each chain: the sequences of the first and the last record the walk of its chain read at the sequence the manifest lists, and
  the `event_hash` the last one states (`null` when that is not a hash), all three
  `null` when it read none, the
  `--require-through` value, the highest counted witnessed head that is not before
  the first record, at one that was not read, at one the pack does not hold between its first
  and last record, inside a span the ledger calls retired, or at one that states no `event_hash`,
  and `coverage`
  (0.33.0; before, the bounds are the manifest's range);
- the witness file: the SHA-256 of the file and of its manifest, its
  gateway, signature result and key, and the heads counted, matched, after
  the pack and not counted;
- the options that change the verdict: `--allow-unsigned`, the pinned
  attestation keys and the witnesses given roots.

`coverage` is `not_checked` without `--require-through` and `--witness`. It is
`established` when the pack reaches what they ask for and the run exits 0 or 3,
and `not_established` otherwise. A run that leaves a record signature unchecked exits 1
or 2, so its receipt never says `established`, wherever the record is. A hash-only
stub (§6.6) that passes its checks counts for `coverage`, with the hash it states.

`verified_at` is the clock of the host that ran the verifier, and nothing in
the receipt vouches for it. The receipt is unsigned: re-running the same
verifier on the same pack and witness file gives the same receipt apart from
`verified_at`. A receipt is written for every run that read the pack's
manifest (not for a usage error or an unreadable manifest or records
directory). Only exit 0 is a pass.

### 6.11 Retirements ledger (manifest 1.6)

A 1.6 manifest has the 1.4 fields as in 1.4, `evidence_class` optional, and a
required `retirements` ledger: a list, empty when nothing was retired, with
one entry per `retention.retirement` record (§4.3, v1.27) of the pack's
chain, each restating that record's sealed span:

```json
"retirements": [
  {"sequence": 10, "recomputed_event_hash": "<hex>",
   "chain_id": "proxy", "store": "local_chain",
   "first_sequence": 0, "last_sequence": 9, "count": 10,
   "first_previous_hash": "<hex>", "last_event_hash": "<hex>",
   "policy_sha256": "<hex>", "policy_revision": 1}
]
```

`sequence` and `recomputed_event_hash` are the receipt record's own
coordinates. The other nine members must equal the same members of its
`retention_retirement` payload.

A manifest 2.0 of one chain (§13.2) carries the same ledger, and this section
holds for it as for a 1.6 manifest. A `retirements` key on any other manifest, a
2.0 system package included, is cannot evaluate (exit 2), and so is a 1.6
manifest or a 2.0 of one chain whose `retirements` is not a list: a ledger is
never ignored.

The ledger fails the pack (exit 1, `FAIL retirements: …`) when it
contradicts itself: an entry that does not hold exactly these eleven
members; a sequence, count or revision that is not an unsigned integer; a
hash that is not 64 lowercase hex; a store other than `local_chain`,
`local_buffer` or `gcs_worm`, or a `chain_id` that is not a string; a
`count` other than `last_sequence` − `first_sequence` + 1; a receipt
`sequence` that is not after its span; one receipt sequence named twice; two
spans that overlap; or a span that contains a receipt the ledger names (a
retirement record is never retired).

**A retired range.** In a 1.6 pack, a range of sequences the manifest's
`events` do not list, before its first record (from sequence 0) or between
two listed records, verifies as retired only when ledger entries whose
`store` is the pack's store cover it exactly, one after another: the first
starts at the range's first sequence, each next one starts right after the
one before it ends, and the last ends at the range's last sequence. The
first entry's `first_previous_hash` must be the hash of the record before
the range (the genesis hash for a range from 0), each later entry's
`first_previous_hash` must be the `last_event_hash` of the entry before it,
and the record after the range must link to the last entry's
`last_event_hash`. The verifier prints `RETIRED seq=A..B: N record(s) under
K sealed retirement(s) (receipt seq=…), policy revision R, as the manifest's ledger
says; the receipts are checked after the walk`. Any other missing range fails: `FAIL seq=A..B: N
record(s) missing and no sealed retirement covers them exactly`, or the
reason a covering receipt does not count.

The pack's store is the `source` store its manifest names (§6.12), else
`local_chain` for a `local-chain-not-write-once` or
`restored-backup-not-write-once` pack and `gcs_worm` otherwise. A `local_buffer` receipt never covers a range, and no receipt
store names an S3 bucket, so this verifier reads no range of an `s3_worm`
pack as retired.

**The receipts.** After the walk, every receipt the ledger names is checked.
The pack fails (exit 1, `FAIL retirement seq=N: …`) when:

- the pack does not carry the receipt record: every pack carries every
  retirement record of its chain;
- the receipt covers a gap the walk met but is after the last sequence the
  manifest lists:
  a gap is retired only under a receipt the same walk verifies, and the
  walk never reads past that sequence, so a pack whose window
  holds a retired gap runs through the receipt that covers it (0.21.0);
- the receipt record's hash is not the entry's `recomputed_event_hash`, or
  the entry differs from the receipt in any of the nine restated members;
- the receipt record did not verify (its hash, link, the checks of §4.3, or
  its record signature, §11);
- it carries no `record_sig`: a receipt is signed by the gateway evidence key
  before anything is deleted;
- it was signed while the evidence key was not in force, after
  `evidence_key_signing_stopped` or while the key was lost (§12): such a
  gateway retires nothing.

A `retention.retirement` record in the pack that the ledger does not name
also fails. A receipt whose signature no key could check (no
`chain_signing_started` in the pack, and neither `--chain-signing-key` nor
`--attestation-key`) is cannot evaluate (exit 2): `CANNOT EVALUATE
retirement seq=N: its record_sig was not checked …`. A receipt that a
`NOT ATTESTED` line names (§12, §13.1) still allows its gap: that line fails nothing, so read it
before you rely on the gap. A retention rule this
verifier does not read is cannot evaluate too (§4.3). Failures outrank both.

**Verdict.** A pack with retired ranges prints `RETIREMENTS: N record(s)
retired under K sealed retirement(s), policy revision R; the retention
policy was not checked`, and its verdict line adds `N earlier record(s)
retired under K sealed retirement(s) under policy revision R (retired,
policy not checked)`. When a receipt it uses did not verify,
the line is `RETIREMENTS: the ledger calls N record(s) retired under K
receipt(s), M of them not verified (see above), …` (0.33.0).
When the reader supplies the signed policy (§6.13),
both lines say instead how far it was checked. It never says the chain is
complete. A
`chain_to_head` claim (§6.7) on a 1.6 pack may start one past the prefix the
ledger retired from sequence 0, by consecutive entries of the pack's store,
and prints `CLAIM: chain C from seq=L up to its head at seq=H, every record
before seq=L retired under the receipts its retirements ledger names`; the
walk still checks every receipt.

**Anchors over retired records** (0.24.0). A retirement can delete a span's
records and keep their chain-head anchors (§6.1); a `gcs_worm` retirement does.
Each such anchor is judged against the receipt that retired its record, and
only a receipt the walk verified and a key checked covers it. Its statement
and tokens are checked, its head at the span's last sequence must be the
`last_event_hash` the receipt sealed (exit 1 otherwise), and it is reported
as retired and never counted toward the anchoring coverage. Under a receipt
no key checked it is cannot evaluate (exit 2). A missing anchored record that
no such receipt covers fails (exit 1). A verifier before 0.24.0 fails every
anchor over a retired record (`cannot read the anchored record`).

What a retired range does not show: the retired records. They are gone, and
nothing in the pack shows what they held. On its own it does not show that
the retention policy allowed their removal: the pack does not hold the
policy (§4.3). It shows that a signed receipt sealed on the chain names the
range, and that the chain links across it. A reader who holds the project's
signed policy revisions can check each receipt against the revision it
names (§6.13).

**Older verifiers.** A verifier before 0.18.0 is cannot evaluate (exit 2) on
a 1.6 manifest, and fails a v1.27 record in a pack of an earlier manifest
version (exit 1, unknown kind). It never passes such a pack.

### 6.12 Pack source

A manifest may carry `source`, covered by its signature when the pack is
signed, naming the store the pack's records were read from and what the
generator observed, when it built the pack, about whether that store lets a
record change:

```json
"source": {
  "store": "s3_worm",
  "immutability": {
    "basis": "object_lock_compliant",
    "object_lock": {"verdict": "compliant", "mode": "COMPLIANCE",
                    "default_retention_days": 400, "floor_days": 365, "refusals": []},
    "version_findings": {"count": 0, "codes": []},
    "version_retention": {"versions_checked": 12}
  }
}
```

`source` holds exactly `store` and `immutability`; `immutability` holds
`basis`, and `object_lock`, `version_findings` and (from 0.20.0)
`version_retention` besides when the store is `s3_worm`. Each basis belongs to exactly one store, and the verifier prints
its sentence:

| `store` | `basis` | Printed |
|---|---|---|
| `gcs_worm` | `not_read_by_generator` | write-once bucket; its retention policy was not read when the pack was built |
| `s3_worm` | `object_lock_compliant` | immutable: S3 Object Lock in compliance mode, read when the pack was built |
| `s3_worm` | `object_lock_not_confirmed` | NOT CONFIRMED IMMUTABLE: the bucket's Object Lock configuration is not compliant |
| `local_chain` | `not_write_once` | mutable: a gateway's local chain, not confirmed by a write-once store |

On an `s3_worm` source, `object_lock` holds `verdict` (`compliant` or
`refused`) and `floor_days` (a positive integer), and only `mode`,
`default_retention_days` and `refusals` (a list of non-empty strings)
besides; a compliant observation states `mode` and
`default_retention_days`. `version_findings` holds `count` (a non-negative
integer) and only `codes` besides: distinct codes from `s3_extra_version`,
`s3_delete_marker` and `s3_key_without_version`, what a version-aware read
of the chain's keys found besides each key's first version.
`version_retention` holds `versions_checked`, the number of record and
anchor versions whose own retention the generator read (a non-negative
integer), and only `not_confirmed` besides: a map from a code to the
positive number of those versions it applies to, `s3_retention_missing`
(no retention), `s3_retention_not_compliance_mode` (a mode other than
compliance) or `s3_retention_below_floor` (a date short of the floor counted
from the version's write). The basis is `object_lock_compliant` exactly when
the Object Lock verdict is `compliant` and no version is counted under
`not_confirmed`.

| Finding | Verdict |
|---|---|
| An unknown `store` or `basis`, an unknown Object Lock verdict, version-finding code or version-retention code, or a section, `object_lock`, `version_findings` or `version_retention` of another shape | Cannot evaluate (exit 2) |
| A basis of another store | Fail (exit 1) |
| An `s3_worm` source without `object_lock`, `version_findings` or `version_retention`, or another store's source with any of them | Fail (exit 1) |
| Version-retention counts above `versions_checked`, or `versions_checked` of 0 on a pack that holds records | Fail (exit 1) |
| A basis of `object_lock_compliant` without a `compliant` Object Lock verdict and every packed version retained, or another basis with both | Fail (exit 1) |
| A `refused` verdict that names no refusal, or a `compliant` one that lists refusals, whose `mode` is not `COMPLIANCE`, or whose `default_retention_days` is below `floor_days` | Fail (exit 1) |
| A version-findings `count` of 0 with codes, or above 0 with none, or fewer than its codes | Fail (exit 1) |
| A `local_chain` source on a pack without the `local-chain-not-write-once` or `restored-backup-not-write-once` evidence class, or either class with another store | Fail (exit 1) |

A contradiction prints `FAIL source: …` and the verdict `FAIL: the
manifest's source section contradicts the manifest`. Otherwise the verifier
prints `SOURCE: <store>; <sentence>.`, the Object Lock observation (mode,
default retention and floor when compliant, each refusal when not), the
version retention (all versions retained, or how many are not and why), and a
`WARN` with the version findings when their count is above 0. Every verdict
line of a pack whose source is not `gcs_worm` carries `[source: <store>,
<basis>]`. An `object_lock_not_confirmed` bucket is labelled, never failed:
its records verify as any others. A manifest without `source` predates it
and reads as before.

**Online reads.** The store also decides which bucket the verifier may read.
`--bucket` reads a GCS bucket and is used only for a `gcs_worm` pack (or a
pack with no source that is not a local-chain pack); `--s3-bucket` reads an
S3 bucket and is used only for an `s3_worm` pack. Any other pairing is cannot
evaluate (exit 2) before a bucket is read; verify the pack's own records with
`--records` instead.

An S3 pack's manifest `bucket` reads `s3://<bucket>/<root>`, `<root>` empty
or ending in `/`. `--s3-bucket BUCKET` reads the records under
`<root><prefix>`, the anchors (§6.1) under `<root>anchors/<chain>/` and the
control-plane records (§6.3) under `<root>control-plane/`. `--s3-root`
(ending in `/`) gives the root; without it, the root is the manifest's when
its bucket is the one named, else empty. `--s3-region` and `--s3-endpoint`
(an S3-compatible endpoint) set the client. The reader needs boto3 and the
permissions `s3:ListBucketVersions` and `s3:GetObjectVersion`. Each key is
read at its first version: the earliest `LastModified`, and among equal
times the one listed last (S3 lists newer versions first). A later version
(`s3_extra_version`), a delete marker on a key that holds a version
(`s3_delete_marker`) and a key with delete markers and no version
(`s3_key_without_version`) are each reported once, `WARN:
s3://<bucket>/<key>: <code>: …`, and never read as the record; a key with no
version holds no record, so its sequence is missing. A record overwritten in
a versioned bucket is therefore still read as first written, and a first
version that was changed fails its hash.

What a source section does not show: that the store is immutable. It is the
generator's observation when it built the pack. The verifier checks that the
section agrees with itself and with the manifest; it reads no bucket's
retention policy or Object Lock configuration, offline or online. A
`gcs_worm` basis says the bucket's retention policy was not read. A bucket
whose lock was not confirmed is labelled, never failed: nothing shows that
its records could not have been changed, though they may still be intact.

**Older verifiers.** A verifier before 0.18.0 ignores `source`: it verifies
the records but prints no source label, and it has no `--s3-bucket`.

### 6.13 Signed retention policies

A retirement receipt (§4.3, v1.27) names the policy it was sealed under by
`policy_sha256` and `policy_revision`, and the pack does not carry that
policy. The project's control plane signs every revision of its retention
policy with the project's bundle signing key. A reader who obtains the
signed revisions can check each receipt against the revision it names:

- `--retention-policy PATH`: one signed revision as a file, or a directory
  whose `.json` files are each one, read in name order. Repeat it to give
  several.
- `--retention-policy-key FILE`: the project's bundle signing key, a P-256
  public key as a bare JWK, as `{"keyId": …, "jwk": {…}}` (a stated `keyId`
  must be the key's RFC 7638 thumbprint), or as a PEM public key. Repeat it
  to pin several. It is not the gateway attestation key (§12).

Either flag without the other, a path that is neither a file nor a
directory, a directory with no `.json` file, a file that is not a JSON
object with a `policy` object, and a key that is not a P-256 public key are
usage errors (exit 2) before any record is read.

**A signed copy.** A JSON object with exactly `policy` (the revision's body)
and `signature`, and optionally `copy`, which this verifier does not read
(it states whether a gateway may act on the copy now, which says nothing
about records the gateway already retired). Any other member is cannot
evaluate (exit 2). `signature` holds `format_version` and `signature`
(strings), and only `key_id` and `public_key_jwk` besides; a signature
object of another shape fails (exit 1). A `format_version` other than
`bundle_signature.v1` is cannot evaluate.

**The statement.** The verifier builds the signed statement itself, never
reading it from the copy:

```json
{"artifact":"retention_policy","format_version":"bundle_signature.v1","project_id":"<the policy's project_id>","sha256":"<hex>"}
```

`sha256` is the SHA-256 of the RFC 8785 bytes of the policy body alone,
never of the signed copy: it is the `policy_sha256` a receipt names, and the
`previous_sha256` the next revision names. `signature` is ECDSA P-256 with
SHA-256 over the statement's RFC 8785 bytes, the 64-byte `r || s` in
standard base64. It must verify under one of the keys the reader pinned. The
key the copy names (`key_id`, `public_key_jwk`) is never trusted. A copy
without a signature, one that does not verify, one whose policy names no
project, and a signature that is not 64 bytes fail (exit 1).

**The policy body** (`retention_policy.v1`) holds exactly these members:

| Member | Rule |
|---|---|
| `format_version` | `retention_policy.v1`; any other format is cannot evaluate (exit 2) |
| `project_id` | A non-empty string, the project the policy governs |
| `revision` | An integer of 1 or more |
| `previous_sha256` | `null` on revision 1; otherwise 64 lowercase hex, the body digest of the revision before |
| `issued_at` | An RFC 3339 timestamp in UTC |
| `retention_rule` | `monotone`; any other rule is cannot evaluate (exit 2) |
| `retention_days` | An integer of 1 or more |
| `retention_schedule` | A non-empty list of `{revision, effective_from, retention_days}`: each `revision` from 1 to this one and increasing, each `effective_from` an RFC 3339 UTC timestamp not before the entry before it, each `retention_days` 1 or more and never lower than the entry before it; the last entry states `retention_days` |
| `holds` | A list of holds with distinct `hold_id`s (below) |

A hold holds exactly `hold_id` (1 to 64 characters from `A-Za-z0-9_-`,
starting with a letter or digit), `reason_code` (a code of lowercase letters,
digits and underscores, up to 64 characters, starting with a letter),
`chain_id` (a chain, or `null`), `sequences` (`{first, last}` with `first`
≤ `last`, or `null`; a sequence span needs a `chain_id`) and `occurred`
(`{from, until}`, RFC 3339 UTC timestamps, `until` `null` for an open hold
or not before `from`; or `null`). A hold names at least one of a chain, a
sequence span and a time span. It carries no free text. A body that breaks
any of these fails (exit 1), naming the member.

**The revisions against each other.** All supplied revisions must name one
project, and, when the manifest names a `project_id`, the pack's (a pack
that names none prints a NOTICE that the policy is bound to its project by
the pinned key only). Two different bodies under one revision fail. For two
supplied revisions in order:

- consecutive revisions must link: the later one's `previous_sha256` is the
  earlier one's body digest. Revisions that are not consecutive print a
  NOTICE that the link between them was not checked;
- `retention_days` never decreases;
- the later `retention_schedule` begins with the earlier one and adds at
  most one entry per revision in between, each for one of those revisions.

A schedule entry that names a supplied revision must state that revision's
`retention_days`. The verifier then prints one line listing the revisions
that verified: `RETENTION POLICY: revision <R>[, <R>…] signed under the
bundle signing key you pinned`.

**Each receipt against its revision.** Every receipt the retirements ledger
names (§6.11) that passed the ledger's checks is checked. The floor applies
whether or not its revision was supplied: `retention_applied_days` must not
be below the highest retention stated for any revision up to the receipt's,
by that revision's own `retention_days` when it was supplied, or by an entry
for it in any supplied revision's schedule (a later revision's schedule
records the earlier ones). When the revision the receipt names was
supplied, the receipt must also hold to it:

- `policy_sha256` is that revision's body digest;
- `retention_rule` is that revision's rule;
- `newest_occurred_at` plus that revision's `retention_days` is not after
  `run_started_at`: the span was older than the retention when the receipt
  was sealed;
- the receipt record's `timestamp_utc` is not more than 300 seconds before
  that revision's `issued_at`: a receipt cannot be made under a revision
  that did not exist yet (0.21.0);
- `run_started_at` is not more than 300 seconds before that revision's
  `issued_at`, even when the receipt was sealed after it: a sweep reads its
  authority when it starts, so it acts only under a revision that was in
  force then (0.22.0). The 300 seconds allow for clock skew between the
  control plane and the gateway;
- every id in `hold_ids` is a hold of that revision;
- no hold of that revision reaches the span. A hold reaches it when every
  scope the hold names does: its `chain_id` is the receipt's chain or the
  chain the pack's `prefix` names (the name the chain's anchors are stored
  under and its heads witnessed under, §6.1; 0.23.0), its
  sequence span meets `first_sequence`..`last_sequence`, and its time span
  meets `oldest_occurred_at`..`newest_occurred_at` (an open hold runs on).
  Any overlap counts: a held record ends the prefix a gateway retires. A hold
  that names a whole internal chain (`proxy` or `shadow`, with no sequence
  span) also reaches the v2 chains a gateway's records go on in (§13.1):
  `proxy` reaches every `s.` and `r.` chain and `g.proxy`, and `shadow`
  reaches `g.shadow`. It reaches no collector's chain, and a hold with a
  sequence span stays on the chain it names (0.27.0).

A break fails the pack: `FAIL retention policy <file>: …` for a copy,
`FAIL retention policy revision <R>: …` for the revisions against each
other, `FAIL retirement seq=<N>: …` for a receipt (exit 1). A copy this
verifier cannot read prints `CANNOT EVALUATE retention policy <file>: …`
(exit 2); then no receipt is checked against the policy. Failures outrank
cannot evaluate.

**Verdict.** The `RETIREMENTS` line and the verdict line of §6.11 say how far
the policy was checked, by revision: `policy checked` when every revision
the receipts name was supplied and held, `policy revision <R> not supplied`
for a revision the reader did not give, and `policy revision <R> failed` for
one a receipt broke. Without `--retention-policy`, or when a supplied copy
could not be evaluated, both lines keep the wording of §6.11 (the policy was
not checked). A list combines the readings, for
example `(retired, policy revision 1 checked, policy revision 3 not
supplied)`. A receipt whose revision was not supplied still verifies as
retired (exit 0); it is never read as checked. The verdict never says the
chain is complete.

What a checked policy shows: that a revision signed with the key the reader
pinned allowed each receipt as the receipt states it (its retention when the
receipt was sealed, and no hold of that revision over the span), and that
the revisions supplied form one history in which retention never decreases.
What it does not show: that the revision a receipt names was still the
latest when its run started (the verifier checks only that the revision had
been issued by then, within the clock skew, and does not read
`effective_from`); that a hold placed in a later
revision did not cover the span; that the reader holds every revision; or
that the pinned key is the project's. The reader obtains the key from the
project, outside the pack.

**Older verifiers.** A verifier before 0.19.0 has no `--retention-policy`
(a usage error, exit 2), and reads every retired range with the policy not
checked. 0.19.0 and 0.20.0 do not hold a receipt to its revision's
`issued_at`; 0.21.0 checks the sealing time and 0.22.0 the run start.
Before 0.23.0 a hold reached a span only through the receipt's own
`chain_id`, so a hold naming the chain by the name its prefix gives it did
not fail the receipt. Before 0.27.0 a hold on `proxy` or `shadow` did not
reach a v2 chain.

### 6.14 Closing entry of a chain

The closing entry of a chain states how many records were sealed in the chain. A pack may
ship one as `chain-finalized.json`, beside `manifest.json`:

```json
{
  "schema": "meilynx.chain-finalization.v1",
  "chain_name": "<chain>",
  "final_next_sequence": 28,
  "finalized_at_utc": "2026-12-28T09:15:02.104233871+00:00",
  "final_event_hash": "<64 lowercase hex>"
}
```

- `final_next_sequence`: the entry counts the records 0 up to this number minus
  one. `0` counts none.
- `finalized_at_utc`: a time. The verifier does not check it.
- `final_event_hash`: the `event_hash` of the last record the entry counts. The
  member may be missing, and then only the count is compared. `null` is not a
  hash, and is cannot evaluate.

No signature covers the file. For a pack without it, this check prints nothing.
Each chain pack that the verifier reads the records of in an AI system package (§13.3) is checked in the same way.

The verifier (0.33.0 and later; `chain-finalization-v1` in
`VERIFIER_CAPABILITIES`) compares `final_next_sequence` with the last record in
the pack (§6.7), read or not. When it verified that record itself, it compares
`final_event_hash` with the record's hash, never with what the manifest states for
that record. For a hash-only stub (§6.6) that is the hash the stub states. The first
row that applies is the finding on the chain's end, and its exit code ranks with
the pack's others as in §7.3:

| Finding | Verdict |
|---|---|
| Nothing named `chain-finalized.json` beside the manifest, nor, when the manifest is a link, beside the file it leads to | No finding, and no line |
| `chain-finalized.json` is not a file (a directory, a link to nothing, or a link that cannot be followed), cannot be read, is not a JSON object, has another `schema`, a `final_next_sequence` that is not an integer from 0 to 2^64 - 1, or a `final_event_hash` that is `null` or anything else than 64 lowercase hex characters | Cannot evaluate (exit 2) |
| `chain_name` is not the chain of the manifest's `prefix`, or the prefix names no chain | Fail (exit 1): `FAIL chain end: …` |
| The verifier does not support the manifest's `hash_version`, so it read no record | `CANNOT EVALUATE chain end: …` (exit 2), wherever the pack ends |
| The pack ends before the last record the entry counts | Coverage not established (exit 4): `RECORDS MISSING: the closing entry in this pack states <n> record(s) for chain <chain>, …` gives how many records the entry counts after the pack's last one, and their sequences |
| The pack goes on after the last record the entry counts | Coverage not established (exit 4) |
| The pack ends where the entry says, and the verifier did not verify its last record in full: a check of the record failed (for example its hash, link, content or signature, or its place after a record that closed the chain), part of the record is something it cannot evaluate, such as a removed field a content-stripped pack still carries (§6.6), or no key checked its signature | `CANNOT EVALUATE chain end: …`, and nothing else is said of the chain's end. The exit code is 1 for a failed check, and 2 for the others |
| The pack ends where the entry says, and `final_event_hash` is not the hash of the last record | Fail (exit 1): `FAIL chain end: …` |
| The pack ends where the entry says, and `final_event_hash` is that hash or is missing | Pass: `CHAIN END: the closing entry in this pack states <n> record(s) for chain <chain>, and the pack ends at seq=<n - 1>, …`. With no records in both, the line says `and the pack holds no audit records`, and no hash is compared |

Verifier 0.32.0 ignores the file.

## 7. Signed packs (window B)

### 7.1 Descriptor and bundle

A window B pack adds a signature over the exact bytes of `manifest.json`,
described inside the manifest itself:

```json
"signature": {
  "method": "cosign-sigstore-keyless",
  "signed_artifact": "manifest.json",
  "signature_file": "manifest.json.sigstore.json",
  "bundle_file": null,
  "transparency_log": "rekor"
}
```

`signature_file` names a file next to `manifest.json`: a Sigstore bundle
(media type `application/vnd.dev.sigstore.bundle.v0.3+json`) as written by
`cosign sign-blob --bundle`. It holds:

- a message signature over SHA-256 of `manifest.json`;
- the signing certificate (a short-lived Fulcio certificate, ECDSA P-256 key);
- exactly one Rekor v1 `hashedrekord` 0.0.1 entry, with its signed entry
  timestamp, inclusion proof and signed checkpoint.

`bundle_file` is `null`: the transparency-log proof travels inside the bundle.

A manifest is **signed-mode** when any of these holds:
- `window` is `"B"`;
- `signing_deferred` is not `true` (a missing field counts);
- it carries a `signature` descriptor.

A signed-mode manifest without a valid bundle fails. Every entry of a signed
manifest must carry `recomputed_event_hash`, because that field is what
extends the signature from the manifest to the records.

### 7.2 Verification

A verifier accepts the bundle only if every check below holds:

1. `messageSignature.messageDigest` is SHA-256 of the manifest bytes, and the
   ECDSA signature verifies over it under the certificate's key.
2. The log key is identified by `logId.keyId` (the SHA-256 of its DER public
   key) and is trusted and valid at `integratedTime`.
3. The signed entry timestamp verifies over the RFC 8785 JSON of `body`,
   `integratedTime`, `logID` (hex) and `logIndex`.
4. The inclusion proof, checked as in RFC 9162 §2.1.3.2 over
   `SHA-256(0x00 || body)`, reaches `rootHash`.
5. The checkpoint's tree size and root hash match the inclusion proof, and the
   checkpoint is signed by the log key.
6. The logged `hashedrekord` records this manifest's SHA-256, this signature,
   and this certificate.
7. The certificate chains to a trusted Fulcio CA that is valid at
   `integratedTime`, and every certificate in the chain is valid then. The
   signing certificate must carry the digitalSignature key usage and the
   codeSigning extended key usage, must not be a CA, and must have no unknown
   critical extensions.
8. `integratedTime` falls within the signing certificate's validity.
9. The certificate's subjectAltName holds the expected identity, and its
   Fulcio issuer extension (OID `1.3.6.1.4.1.57264.1.8`, falling back to
   `.1.1`) equals the expected issuer. For packs signed by the Meilynx
   signing workflow these are:
   - identity `https://github.com/Meilynx/meilynx-proxy/.github/workflows/integrity-pack-signed.yml@refs/heads/main`
   - OIDC issuer `https://token.actions.githubusercontent.com`

**Per-tenant signers.** A pack exported from a customer project is signed
instead by that project's own signer: a service account whose certificate
carries the issuer `https://accounts.google.com` and names the signer by an
email subjectAltName. Nothing in the pack can say whose signer it is, so the
reader supplies the exact email the evidence holder published for the
project with `--certificate-identity`. The verifier then:

- reads the issuer from the certificate; when it is `https://accounts.google.com`
  the signer is per-tenant, and the identity is matched against the
  certificate's email names only (a URI name never matches);
- refuses to evaluate a per-tenant pack checked without
  `--certificate-identity` (exit 2), even though the signature itself
  checks out;
- takes the expected issuer from `--certificate-oidc-issuer` when given;
  otherwise `https://accounts.google.com` when the supplied identity
  contains `@` and no `://`, and the workflow issuer above in every other
  case, including when no identity is supplied. The issuer is still compared
  exactly with the certificate's.

There is no pattern match on the identity: a per-tenant pack verifies only
against the one email the reader names, and the output says it is the
identity the reader supplied.

Trust anchors (Fulcio CA chains and the Rekor log key, each with its
validity window) come from the Sigstore public-good `trusted_root.json`,
never from the bundle. `verify-pack.py` embeds a copy and accepts
`--trusted-root` to substitute another. Certificate Transparency timestamps
(SCTs) in the certificate are not checked. RFC 3161 timestamps, Rekor v2
entries and DSSE envelopes are outside this format: a verifier reports them
as unsupported, never as a pass.

### 7.3 Verdicts

| Exit | Meaning |
|---|---|
| 0 | Records verified, and for a signed pack the signature. An unsigned pack reaches 0 only when the reader passes `--allow-unsigned`. |
| 1 | A record or the signature failed. The reason is one of: signature required by manifest but missing; manifest bytes changed since signing; untrusted certificate chain; signer identity mismatch; OIDC issuer mismatch; invalid transparency-log proof; transparency-log entry does not match this signature; signed outside certificate validity; malformed signature material. Also a record outside the range the manifest states (§6.7), a sequence the manifest lists more than once (§2), and a closing entry that is of another chain, or that counts up to the pack's last record and names another hash for it when that record verified (§6.14). |
| 2 | Cannot evaluate: unsupported hash version, manifest version, storage layout, evidence class, content claim, signature method or bundle format; unusable trust anchors; a per-tenant signer checked without `--certificate-identity`; a content-stripped pack read with `--bucket` or `--s3-bucket` or still carrying a removed field; a retirements ledger on a manifest other than 1.6 and the 2.0 of one chain, a retention rule it does not read, or a retirement receipt whose signature no key checks (§6.11); a pack source it does not read, a pack read online from a store other than the one it names (§6.12); or a closing entry it cannot read (§6.14). |
| 3 | Unsigned pack: records verified, authenticity not established. |
| 4 | Coverage not established: every record verified, but the pack claims the chain up to its head and a verified anchor (§6.7) or a head the gateway signed (§12) names a later head, the pack holds no audit records or stops before the end of the range its manifest states (§6.7), it stops before the sequence given with `--require-through`, it ends before a witnessed head or holds no record a counted one could be compared with (§6.9), or it ends before, or goes on after, the last record its closing entry counts (§6.14). `--allow-unsigned` does not turn it into 0. |

1 outranks 2, which outranks 4, which outranks 3. The codes are the same whether the records
are read from the bucket or from an exported record set. The export check
(§9) and the customer-conditions verdict (§10) each produce a code by the
same rule, and the highest-ranking code is the exit code.

### 7.4 When this section changes

The following require a new verifier release:
- a Fulcio CA or Rekor key rotation;
- the end of Rekor v1 for new entries;
- any change to how packs are signed.

Packs signed under an anchor that a release carries keep verifying under
later releases.

Cross-check with cosign, which runs the same assertion (and also checks SCTs):

```
cosign verify-blob --bundle manifest.json.sigstore.json \
  --certificate-identity <identity above> \
  --certificate-oidc-issuer <issuer above> manifest.json
```

The signature attests who produced the manifest and that it has not changed
since; the chain hashes attest the records.

## 8. What the chain does not cover

- **Completeness.** The chain proves that the records it contains are intact
  and in order. It cannot show that an interaction which never reached the
  proxy was recorded. A chain whose objects stop before the last record its
  writer sealed (truncation, §1) verifies on the records present; the
  shortfall is not an integrity failure. The verifier reports it only when it
  has evidence of it: a pack that claims the whole chain up to its head and a
  verified anchor or signed head of a later record (§6.7, §12), a pack that stops
  before a witnessed head (§6.9), before the end of the range its manifest states
  or before the sequence a reader required (§6.7), or
  a pack that ends before the last record
  the closing entry in it counts (§6.14, exit 4). In a v2 chain the gateway
  also numbers its answers, and seals a marker for each one it could not record
  (§13.7). A local-chain pack (§6.5) comes from a store its operator can
  rewrite, so its records before the first anchor can have been rewritten
  without any check failing. That includes records taken out and the rest
  numbered and sealed again (§2).
- **Unhashed fields.** For LLM records before v1.10, `messages`,
  `response_text`, `findings`, `raw_request`, `raw_response` and routing
  metadata are stored in the record but not in the preimage. From v1.10 the
  prompt, response and findings are bound through their digests (§4.4), and
  from v1.11 the response's tool calls too, on records sealed under a
  capture policy; `raw_request`, `raw_response` and routing metadata remain
  unbound. For MCP records the payload is bound through its digest fields.
  On v1.12 records the caller's asserted labels are bound through
  `asserted_digest` (§4.5), and the principal chain's
  `on_behalf_of_attestation` marker is stored but not hashed; the hashed
  `delegated_human` must agree with it. On v1.15 records the `evidence`
  list is stored but not hashed; `evidence_set_sha256` binds it (§4.3). On
  v1.16, v1.18, v1.19 and v1.25 records the evaluation trace's timing is stored
  but not hashed; its outcomes are bound by `outcomes_sha256_jcs` (§4.3). On
  v1.18, v1.19 and v1.25 records the plain `customer_id` is stored but not hashed;
  `label_sha256` binds it only when `source` is `asserted` (§4.6). On v1.20
  records the stored item, its file bytes and its findings are bound through
  `record_sha256`, `content_sha256` and `findings_sha256` (§4.3). On v1.21,
  v1.22 and v1.24 records the uploaded form and the local part are bound through
  `uploaded_sha256` and `local_sha256` (§4.3). On v1.23 records the probe
  sets and case results are bound through `sets_sha256` and
  `results_sha256` (§4.3). On v1.25 `llm_request` records the context
  provenance list is bound through `provenance_sha256_jcs` (§4.3). On LLM
  records before v1.19 `policy_version` and `model_executed` are stored but
  not hashed (v1.19 binds both, §4.3), and on every MCP record
  `mcp_event.finding_summary` is; the customer-conditions verdict (§10) says
  which of its findings rest on them.
- **Export copies.** An export of the chain to another format (§9) is a
  copy; the chain is the record. The verifier checks a copy against the
  pack, never the pack against a copy, and cannot recompute a record's hash
  from the copy.
- **Whether a detector missed something.** Under `redacted`, only spans a
  detector located are masked. The stored copy can still contain sensitive
  text no detector recognized.
- **Authorship of the chain.** A signed pack (§7) binds an identity to a
  window. A record signature (§11) binds each record to the proxy's chain
  signing key, not to a person or organisation, and whoever holds both that
  key and the records could sign a rewritten chain. An attestation (§12)
  binds that key to a gateway of a project, not to whoever held it.
- **Whether a verdict was right.** A verdict receipt (§4.3) shows which
  judgment gave which verdict on which record. It does not show that the
  verdict was correct, or that every request that should have been judged
  has a receipt.
- **When a record was written.** `timestamp_utc` is hashed, but it comes from
  the proxy's clock and nothing in the chain shows that clock was right. A
  chain-head anchor (§6.1) shows that a record existed no later than the
  witness's `genTime`, and the verifier flags a record clock that runs ahead
  of its anchor. A pack without anchors shows nothing about time, and the
  verifier prints `ANCHORS: none`. The same holds for a decision receipt's
  clock fields and a control-plane record's `occurred_at`: the sealed
  arithmetic is checked (§4.3), the clock behind it is not.

## 9. Export copies

A proxy may write its sealed records to a sink in OCSF form: gzip-compressed
NDJSON objects named by chain coordinates, each beside a `.manifest.json`
(RFC 8785 bytes) and, when the proxy holds an export signing key, a detached
`.manifest.sig`. The export is a copy of the chain, not the chain; content
fields are excluded from it by design, so a record's hash cannot be
recomputed from the export. `verify-pack.py --ocsf-export PATH` checks the
copy against the pack it is run with. `PATH` is one `.manifest.json`, a day's
`index.json` (whose `manifests` keys are resolved against the sink root that
holds it), or a directory searched for `*.manifest.json`; the object and the
signature are read beside each manifest.

An export manifest carries `mapping_version` (this verifier reads `"1"`),
`chain_id`, `first_sequence`, `last_sequence`, `record_count`,
`event_count`, `object` (the object's sink-relative key), `object_sha256`,
`signed` and `public_key_id`. Each line of the object is one event carrying
`meilynx.chain` (`chain_id`, `sequence_number`, `event_id`, `event_hash`,
`previous_hash`) and `meilynx.digests`, whose members are the digest fields
of §4.3 and §4.4 (`prompt_sha256_jcs`, `response_sha256`,
`stored_prompt_sha256_jcs`, `stored_response_sha256`, `findings_sha256_jcs`,
`tool_calls_sha256_jcs`, `stored_tool_calls_sha256_jcs` from `content`;
`payload_sha256_jcs`, `redacted_payload_sha256_jcs`,
`redaction_pre_sha256_jcs`, `redaction_post_sha256_jcs`, `mcp_bundle_sha256`
from `mcp_event`; `evidence_set_sha256` and `registry_digest` from
`decision_receipt`; `outcomes_sha256_jcs` from `evaluation_trace`;
`asserted_digest` from `identity`), each `null` when the record has none.

**What a verifier checks** (`verify-pack.py` does all of these):

| Finding | Verdict |
|---|---|
| `mapping_version` is not one the verifier reads | Cannot evaluate (exit 2) for that manifest, never a pass |
| `PATH` cannot be read or holds no manifest, or the `--ocsf-public-key` file is not a usable JWK | Cannot evaluate (exit 2) |
| `first_sequence` or `last_sequence` is not an integer; the object is missing beside its manifest; SHA-256 of the object differs from `object_sha256`; the object is not gzip NDJSON | Fail (exit 1), naming the object |
| The number of lines differs from `event_count`; the number of distinct sequences differs from `record_count`; the sequences do not span exactly `first_sequence`..`last_sequence` | Fail (exit 1), naming the object |
| A line that is not JSON, whose `chain_id` is not the manifest's, or whose `sequence_number` is outside the manifest's range | Fail (exit 1), naming the object and the line |
| An event on the pack's chain at a sequence the pack holds whose `event_id` or `event_hash` differs from the pack record's, whose `previous_hash` (when present) differs, or whose non-null digest is not the value the pack record holds in `content` or `mcp_event`, or names a digest the verifier does not know | Fail (exit 1), naming the object, the line and the field |
| An event on another chain, or at a sequence the pack does not hold | Pass, counted in one `WARN export_record_outside_pack`; not checked |
| Consecutive manifests of one chain that leave sequences uncovered, or overlap | Pass, with `WARN export_gap` or `WARN export_overlap` |
| A manifest that says it is `signed` and has no `.manifest.sig` | Signature fail (exit 1) |
| A signed manifest checked with `--ocsf-public-key JWK` (a P-256 EC JWK): the signature is 64 raw bytes `r ‖ s` in standard base64, verified as ECDSA P-256 over SHA-256 of the manifest's exact bytes | Pass when it verifies; signature fail (exit 1) when it does not |
| A signed manifest with no key given, or a manifest that is not signed | Unsigned (exit 3 without `--allow-unsigned`): the copy matches, authenticity not established |

The export's content and signature verdicts combine like a pack's (§7.3),
and the result ranks against the pack's code. An export is not checked
against a pack the verifier cannot evaluate.

## 10. Customer-conditions verdict

An evidence holder's control plane can accept a set of conditions another
party proposed, compile it into the holder's governance and MCP bundles as
rule instances `<family>@cust_<12 hex>` (the first 12 hex digits of the
relationship id), and seal the acceptance on its control-plane chain (§6.3)
as a record of `event_kind` `exchange.conditions_accepted` whose `payload`
carries `conditions_sha256` (the digest of the set the proposer holds),
`relationship_id`, and the compiled `compiled_governance_sha256` and
`compiled_mcp_sha256`. `verify-pack.py --conditions-sha256 HEX` adds one
verdict for that set, from the pack alone:

**The acceptance.** The last `exchange.conditions_accepted` record in the
pack's control-plane chain whose `payload.conditions_sha256` is `HEX`,
whether or not it verified; an earlier acceptance of the same digest is
never used in its place. Its `payload` must name a `relationship_id` that is a UUID, an
`occurred_at` that is a timestamp, and at least one 64-hex compiled bundle
digest; otherwise the verdict cannot be evaluated (a record supplied from
outside the pack that is not usable fails it). An acceptance that did not
verify in §6.3 fails the verdict. A pack that carries no control-plane
chain ("acceptance not in this pack"), or whose chain holds no acceptance
of the set ("this pack's control-plane chain holds no acceptance of the
set"), cannot evaluate the verdict (exit 2), unless the stored record
(`control-plane/{seq:020d}.json`) is given with `--conditions-acceptance
FILE`: its hash is then recomputed as in §6.3 and must equal its
`event_hash` (and, when the pack's chain holds a record with its
`event_id`, equal that record's), and the verdict says its link into the
holder's chain is not in the pack. Without an acceptance, only the records
that name a customer-condition instance are listed.

**The window.** The `llm_request` and MCP records of the pack whose
`timestamp_utc` is at or after the acceptance's `occurred_at` and, when a
later control-plane record released the set (`exchange.conditions_released`
of the same digest) or superseded it (an acceptance of another digest for
the same relationship), before that record's `occurred_at`. A hash-only stub
(§6.6) has no timestamp and is named apart, never placed in the window.

**Sealed under the set.** A record counts only by sealed evidence: an MCP
record whose hashed `mcp_event.mcp_bundle_sha256` equals
`compiled_mcp_sha256`, or an `llm_request` (v1.16, v1.18, v1.19 or v1.25) whose
digest-bound `evaluation_trace.outcomes.rules[].rule_id` includes one ending
in `@cust_<12 hex>` for this relationship. Every other record in the window
is a `GAP` line with its sequence and hash. An `llm_request` whose
`policy_version` equals `compiled_governance_sha256` is counted in a
separate NOTE, never as sealed.

**Exceptions.** Each record in the window that names one of the set's
instances prints an `EXCEPTION` line saying what named it and whether a
sealed digest binds it: a `findings[].validator` (bound by
`content.findings_sha256_jcs` when the record carries one, else stored, not
hashed); the trace's `outcomes.deciding_rule_id` (bound by
`outcomes_sha256_jcs`); an `mcp_event.finding_summary[]` `rule_id` or
`detector` (stored, not hashed). A compiled MCP matrix row (`cust_<12
hex>.…`) is not an instance: a hold it raised that a person released is the
condition working.

On a content-stripped pack (§6.6) the findings and MCP finding summaries are
removed, so only decisions in the sealed evaluation trace are read for
exceptions, and a `NOTE` line says that zero exceptions does not show that no
finding named an instance.

The verdict line is `conditions: set <HEX> accepted at seq N; M of T records
in the window sealed under a governance version carrying it; E exceptions;
compiled by the holder's control plane`. The last clause is what the pack
cannot show: the compile runs in the holder's control plane, and the pack
carries bundle digests, not bundles. The verdict's code ranks against the
pack's as in §7.3; the verdict never changes the chain's own verdict.

## 11. Record signatures

A proxy configured with a chain signing key signs every record it seals, on
every chain and lane. The signature is Ed25519 (RFC 8032) over

```
"meilynx.audit.record_sig.v1" 0x00
|| u32 LE byte length of chain_id || chain_id (UTF-8)
|| u64 LE sequence_number
|| event_hash (64 lowercase hex characters, as ASCII)
```

and is stored on the record as `record_sig`, 128 lowercase hex characters.
`chain_id` is the chain the record belongs to, from its `source`: `proxy`
for `proxy` (or no `source`), `shadow` for `shadow_browser`, `coverage` for
`coverage`. A signed record with any other `source` fails verification. The
signature sits outside the preimage, so signing changes no record version.
Because `event_hash` commits to every earlier hash, a valid signature on a
record also vouches for the chain before it.

The proxy announces its key with an `admin_action` record whose
`action_type` is `chain_signing_started`, sealed when it starts with a key
configured. Its `metadata_json` carries `algorithm` (`ed25519`), `public_key` (the
32-byte key as 64 lowercase hex characters) and `public_key_fingerprint`
(`sha256:` followed by the hex SHA-256 of the raw key). A boundary whose key
is malformed, or whose fingerprint is not that key's, fails verification.
The proxy also publishes the key on its `/readyz` endpoint
(`chain_signing_public_key`).

A verifier walks the signatures with the hashes, in sequence order:

1. Records before the first signed record are the unsigned prefix: sealed
   before signing started, verified by hash only, and reported as such.
2. A record's signature is checked under the key the latest
   `chain_signing_started` boundary announced, else under the keys the
   reader supplied. A signature that does not verify fails at that record:
   the record was edited and every hash after it recomputed without the key.
   Rule 5 gives the one exception. In a v2 chain a `chain_opened` is such a
   boundary, and in a v1 chain a `chain_resumed` is (§13.1).
3. An unsigned record after a signed one fails: the chain was rewritten and
   its signatures stripped.
4. When the reader supplies the key (`--gateway-key`, alias
   `--chain-signing-key`), the newest
   signed record must verify under it. A chain re-signed under another key,
   even one that announces that key with a boundary of its own, fails there.
   Without a supplied key the verdict says the signatures were checked under
   the key the chain announces. A key the chain says was held back (an
   `evidence_key_signing_stopped` seal with the reason
   `pending_acknowledgement`, §12) is set aside when the newest signature is
   judged, unless the reader supplied it. A chain whose every checked
   signature is set aside this way holds none of the supplied key's, and
   fails (0.26.0).
5. A signature no key can check is counted as not checked, never as a pass
   (0.26.0):
   - with no supplied key, every signature before the first boundary in the
     pack, and every signature after a lost key (§12) that no later boundary
     follows;
   - with a supplied key, when the pack does not hold every record from
     sequence 0, the signatures under no supplied key that come before the
     first boundary in the pack and before any signature of a supplied key.
     The record that announced their key can be among the missing ones. When
     no boundary follows them, they fail.

   The pack is then cannot evaluate (exit 2), whether or not
   `--allow-unsigned` is given. The verdict states how many signatures were
   not checked and their sequences, and names the key by its fingerprint when
   a seal of the chain names it. The reader supplies the missing key with
   another `--gateway-key`. A pack that holds the chain from sequence 0 has no
   such exception once a key is supplied: a signature under neither an
   announced nor a supplied key fails.

The verdict prints one `SIGNATURES` line: `signed=true` when every record is
signed, `signed=partial` when an unsigned prefix comes first, and
`signed=false` when no record carries a signature. A pack whose records
carry no signature still verifies by hash. `record-signatures-v1` in
`VERIFIER_CAPABILITIES` declares this check. A verifier before 0.26.0 counts
the signatures of rule 5 and passes the pack when no key is supplied, fails a
pack that starts before a rotation when only the current key is, and passes a
chain signed only by a key it says was held back.

The evidence-key seals of §12 change rules 3 and 4: after an
`evidence_key_signing_stopped` or `evidence_key_lost` seal, unsigned records
are accepted until the next `chain_signing_started`, and they are reported
as such.

## 12. Gateway evidence key

The key of §11 is the gateway's **evidence key**. Besides its records it
signs, with Ed25519, under domain-separated messages:

- **chain heads**, in `records/head-signatures/<head_sequence:020d>.json`:
  a `statement` (`format` `meilynx.evidence.chain_head.v1`, `proxy_id`,
  `chain_id`, `first_sequence`, `head_sequence`, `head_event_hash`,
  `hash_version`, `key_fingerprint`, `key_seq`, `signed_at`, and `org_id`
  and `project_id` when the gateway is enrolled) and a `signature`, 128
  lowercase hex characters, over `"meilynx.evidence.chain_head.v1" 0x00`
  followed by the statement's RFC 8785 bytes. When `--records` names a file, the
  heads are read from `head-signatures/` in the directory of that file. When the
  file is a link and its directory has no `head-signatures/`, they are read from the
  directory of the file it leads to (0.33.0).
  With `--bucket` or `--s3-bucket` they are not read. A head that is a
  directory, or a link to nothing, fails (0.33.0);
- **pack and OCSF export manifests**: a `signature` member with `scheme`
  `meilynx.evidence.v1`, `alg` `Ed25519`, `key_fingerprint`, `key_seq` and
  `value` (64 bytes, standard base64), over
  `"meilynx.evidence.manifest.v1" 0x00`, the kind (`evidence_pack` or
  `ocsf_export`), `0x00`, then the RFC 8785 bytes of the manifest without
  `signature`. An OCSF export manifest signed this way carries
  `mapping_version` `1+gateway-evidence-key-v1`.

**Attestation.** The control plane attests the key with the project's
P-256 attestation key. A pack carries every attestation in
`evidence-keys/attestations.json` (oldest first), each an envelope of a
`statement` (`format_version` `gateway_evidence_key_attestation.v1`,
`public_key_jwk`, `fingerprint`, `key_seq`, `reason`, `supersedes`,
`first_sequences`, `org_id`, `project_id`, `proxy_id`, `not_before`,
`issued_at`), its `sha256`, the `key_id` (RFC 7638 thumbprint) of the
attestation key and an ECDSA P-256 `signature` over SHA-256 of the
statement's RFC 8785 bytes. `reason` is `initial`, `rotation`,
`re_enrollment` or `acknowledged_loss`; an `acknowledged_loss` attestation
names the first sequence of each chain it covers in `first_sequences`.
`acknowledged_loss` means a new key that the old key signed no rotation to and
that the organization approved. It does not say that the old key was lost: a
gateway that was replaced gets the same reason.

**Pinning.** A reader pins one of two keys out of band:

- the project's attestation key (`--attestation-key`, a P-256 JWK). Every
  attestation must verify under it, and every record signature, signed head
  and manifest signature must verify under a key it attests, with the
  `key_seq` the attestation gives. The verdict prints `SIGNED BY GATEWAY
  <proxy> (key <fingerprint>, key_seq <n>), key attested by the project key
  you pinned`;
- the gateway's own key (`--gateway-key`), for a gateway with no control
  plane. The verdict says the key was pinned by the reader, not certified.

A manifest signed under `meilynx.evidence.v1` checked with neither is
cannot evaluate (exit 2).

**Key changes.** The gateway seals each change of key on its chain:
`evidence_key_rotated` (the last record the old key signs, with a rotation
statement the old key signed), `evidence_key_lost`,
`evidence_key_signing_stopped` (signing stops, for example while a new key
waits for the project's approval) and `evidence_key_rekeyed` (signed by the
new key after a loss). A key is credited from its
`chain_signing_started` boundary, after a rotation the previous key signed,
or, after an acknowledged loss, only from the sequence the attestation
names; the verdict then prints `KEY DISCONTINUITY at seq N` with the old
and the new key. The line says the old key was lost only when the chain sealed
that: an `evidence_key_rekeyed` that names both keys, or an `evidence_key_lost`
after which the old key signed nothing in that chain. Otherwise it says that
the key was replaced or lost and that the records do not show which (0.31.0;
before, it always said lost). In a v2 chain it is credited from the point §13.1 gives, and
no such line is printed. A key that took over from another with neither fails.
Records after a stop or a loss may be unsigned until the next boundary; a
record signed while its key was held back is reported as not attested and
never counted. A pack built while the key is lost or held back has an
unsigned manifest: it exits 3, or 0 with `--allow-unsigned`, and those
records never fail it.

**Signed heads and coverage.** A signed head inside the pack must name the
`event_hash` and `schema_version` of the pack's record at `head_sequence`
and the key in force there; otherwise the pack fails. A verified signed head
after the last record of a `chain_to_head` pack is coverage not established
(exit 4, §6.7). After the last record of a window it is a
`NOTICE` and is not judged, and so is a verified head of another chain than the
pack's that names the pack's gateway and scope.

At a hash-only stub (§6.6) the `event_hash` it states is compared (0.33.0). A head that
names another one fails the pack, and so does one signed by a key that the records held in full show was
replaced before that sequence, unless one of them shows that the key started again after that replacement, or that the gateway rotated back to it. A change of key that is itself in a stub
is not seen. Any other head there that passes the checks above is a `NOTICE` and is not counted. The chain of a pack that holds stubs is the one the
manifest names, by its `chain` or its `prefix`, with any named by the full records it holds at the sequence the manifest lists. When it has no `chain`, and its
prefix names none of `proxy`, `shadow` and `coverage`, each head beside the
records is judged as the pack's own.

A v2 chain's heads are signed in format v3, and its keys are attested by
version-2 attestations, per cell (§13.1).

A signature shows which gateway key signed. It does not show who held the
key, or that no record is missing. `gateway-evidence-key-v1` in
`VERIFIER_CAPABILITIES` declares these checks.

## 13. Evidence format v2 (manifest 2.0)

Format v2 attributes each record to what it was sealed for, and lets one AI
system's evidence for a period be checked for completeness. It adds a record
version, a chain-head format, an attestation version and manifest 2.0.
Records of every earlier version (§4) keep their hashes and verify as before.
A `project_id` in an earlier record, manifest, signed head or attestation is
read as that chain's **scope id**. `evidence-format-v2` and
`system-package-v1` in `VERIFIER_CAPABILITIES` declare the checks below.

### 13.1 The v2 record

A v2 record is the flat record of its inner version (`v1` to the newest
v1.x) with three changes: `schema_version` is `"v2"`, `inner_schema_version`
names the inner version, and `attribution` holds the claims below.
`sequence_number`, `previous_hash` and `event_hash` stay where they are.

| Claim | Required | Meaning |
|---|---|---|
| `run_id` | yes | The sealer's run |
| `chain_id` | yes | The chain the record is on (grammar below) |
| `org_id`, `cell_id`, `environment` | yes | The organization, the cell that sealed it and its environment |
| `sealer_kind`, `sealer_id` | yes | `gateway` or `collector`, and which one |
| `attribution_state` | yes | `bound`, `draft`, `unbound`, `connection` or `sealer` |
| `scope_id`, `ai_system_id` | optional | The AI system and its scope |
| `route_id`, `route_epoch` | optional | A route not bound to an AI system yet, and its epoch |
| `connection_id` | optional | The connection a collector read |
| `answer_seq`, `answer_open_from`, `answer_taken_to` | on the record of a numbered answer | The answer's number and the state of the account (0.31.0, §13.7) |

Each state requires and forbids claims:

| `attribution_state` | Requires | Forbids |
|---|---|---|
| `bound`, `draft` | `scope_id`, `ai_system_id` | |
| `unbound` | `route_id`, `route_epoch` | `scope_id`, `ai_system_id` |
| `connection` | `connection_id` | `scope_id`, `ai_system_id`, `route_id`, `route_epoch` |
| `sealer` | | every optional claim |

A present claim is a non-empty string; `route_epoch` is decimal with no
leading zero and at most 10 digits. An unknown member, state or sealer kind
is refused.

**Chain ids.** ASCII, at most 128 bytes. Ids are 1 to 64 of
`[A-Za-z0-9_-]`; epochs are decimal as above.

| Chain id | Holds | Registry key (§13.4) |
|---|---|---|
| `s.{scope}.proxy` | a gateway's `bound` or `draft` records of that scope | `scope:{scope}` |
| `r.{route}.{epoch}.proxy` | a gateway's `unbound` records of that route and epoch | `route:{route}:{epoch}` |
| `c.{connection}.{scope}.{source}` | a collector's `bound` or `draft` records of both | `scope:{scope}` |
| `c.{connection}.{source}` | a collector's `connection` records | `connection:{connection}` |
| `e.{connection}.{endpoint}.{epoch}.{source}` | a collector's `unbound` records of that endpoint and epoch | `endpoint:{connection}:{endpoint}:{epoch}` |
| `g.proxy`, `g.shadow` | the sealer's own records (`sealer`) | `sealer` |

The chain id and the claims must say the same thing; a record whose claims
contradict its chain id is refused. A v1 chain id never matches this
grammar, so the id alone says which format a chain holds.

**Hash.** The inner record hashes under its own version (§4), with
`previous_hash` the previous v2 `event_hash`. Then:

```
lp(s)  = u32 little-endian byte length of UTF-8 s || UTF-8 s
opt(s) = 0x00 when the claim is absent, else 0x01 || lp(s)

event_hash = SHA-256("meilynx.audit.record.v2" 0x00
                     || lp(inner_schema_version)
                     || inner event hash as 64 lowercase hex characters
                     || lp(run_id) || lp(chain_id) || lp(org_id) || lp(cell_id)
                     || lp(sealer_kind) || lp(sealer_id) || lp(environment)
                     || lp(attribution_state)
                     || opt(scope_id) || opt(ai_system_id) || opt(route_id)
                     || opt(route_epoch) || opt(connection_id)
                     || answer)

answer = nothing at all when the record carries no answer number, else
         0x01 || lp(answer_seq) || lp(answer_open_from) || lp(answer_taken_to)

genesis_v2 = SHA-256("meilynx-genesis-v2" 0x00 || lp(run_id) || lp(chain_id))
```

A v2 chain's first record links to `genesis_v2` of its own run and chain
(§2 otherwise applies unchanged). A v2 chain holds only v2 records, each
carrying the chain's `run_id`, `chain_id`, `org_id`, `cell_id`,
`sealer_kind`, `sealer_id` and `environment`; a v1 chain holds no v2 record.
Either mismatch fails at that sequence (exit 1). The checks after the hash
(content digests, kind payloads, signatures) read the inner record.

**Signed heads (format v3).** A v2 chain's heads are signed as in §12, with
`format` `meilynx.evidence.chain_head.v3`: required `environment`,
`sealer_kind`, `sealer_id`, `run_id`, `chain_id`, `registry_key`,
`hash_version` (`v2`) and `signed_at`; optional `org_id`, `cell_id`,
`proxy_id` and the optional claims above; and `first_sequence`,
`head_sequence`, `head_event_hash`, `key_fingerprint` and `key_seq`. The
signature covers `"meilynx.evidence.chain_head.v3" 0x00` followed by the
statement's RFC 8785 bytes. A head of the pack's own chain must name the
claims the manifest's `chain` object states.

**Attestations (version 2).** A version-2 attestation
(`format_version` `gateway_evidence_key_attestation.v2`) is per cell and
names no scope or chain: `org_id`, `cell_id`, `environment`, `sealer_kind`,
`sealer_id`, optional `proxy_id`, `public_key_jwk`, `fingerprint`,
`key_seq`, `not_before`, `supersedes`, `reason`, `issued_at` and, for
`acknowledged_loss`, a `coverage_commitment`
(`{"construction": "meilynx.attestation.coverage.v1", "depth": 16, "root":
<hex>}`) in place of `first_sequences`. It is signed and pinned as in §12. A
v2 chain's cell and sealer must be ones a version-2 attestation in the pack
names.

**A key approved with no rotation from the old one** (0.30.0; before, none of
its records in a v2 chain was credited). In a v2 chain, a key attested as
`acknowledged_loss` is credited only with records the package shows were
sealed after the approval:

- **The chain opened after the approval.** The pack holds the chain's
  `chain_opened`, signed by the key, and its `attestation_sha256` (below)
  names a version-2 attestation the pack holds and verified. That attestation
  is of the same key, organization, cell and sealer, and was not issued before
  the key's newest `acknowledged_loss` attestation (one issued at the same
  time must be `acknowledged_loss` too). Every record the key signed in the
  chain is credited, and an `OPENED AFTER THE APPROVAL` line names the chain.
- **The chain was open at the approval.** A coverage proof (below) shows the
  head of the chain that the approval covers. Records from one past that head
  are credited, and an `OPEN AT THE APPROVAL` line gives the sequence.

Every other record the key signed in the chain, and a signed head below the
first one credited, is reported in a `NOT ATTESTED` line that names the run,
the chain and the reason. It is not counted, and does not by itself fail the
pack.

**Coverage proofs** (0.30.0). `evidence-keys/run-coverage.json` is optional
and nothing signs it: each member is checked down from the attestation. It is
a JSON array, and anything else fails (exit 1). A member has `format`
(`meilynx.evidence.run_coverage.v1`), `sealer_id`, `run_id`,
`attestation_sha256`, `coverage_proof`, `vrf_public_key` (the run's, 64
lowercase hex characters) and `proofs` (key proofs, §13.4). `coverage_proof`
is an `index` below 2^16, an `entry` of exactly `run_id`, `registry_seq`,
`root` and `salt`, and the 16 `siblings` from the root down:

```
slot = SHA-256("meilynx.attestation.coverage.slot.v1" 0x00 0x01 || JCS(entry))
node = SHA-256("meilynx.attestation.coverage.node.v1" 0x00 || left || right)
```

The least significant bit of `index` picks the side of the slot, and each
next bit the side one level up. A member shows a head when all of these hold:

- `attestation_sha256` names the key's newest `acknowledged_loss` attestation,
  and the slot and its siblings give the `root` of that attestation's
  `coverage_commitment`;
- the entry is of the chain's run, and the proof of the chain's registry key
  reaches `entry.root` at `entry.registry_seq`;
- that proof lists the chain once, with a `head`. The pack holds the record at
  that sequence with that hash, or the one after it with that hash as its
  `previous_hash`;
- the attestation is of the organization, cell and sealer that sealed the
  chain.

A member that does not hold credits nothing. When several hold, the highest
head counts.

**How a chain starts and goes on** (0.27.0). These `admin_action` records
state it, each in its `metadata_json`:

- `chain_opened`, which can only be the record at sequence 0 of a v2 chain.
  It names its own `chain_id` and `registry_key`. It carries `public_key`
  and `public_key_fingerprint`, the key that signs from there, and is signed
  by that key; or an `unsigned_reason` (`lost`, `stopped` or `pending`) with
  neither a key nor a signature. It may carry `attestation_sha256` (0.30.0):
  the SHA-256, as 64 lowercase hex characters, of the RFC 8785 bytes of the
  statement of that key's version-2 attestation, or `none`. Any other value,
  or a digest beside an `unsigned_reason`, fails.
  Its `continues` is `null` or a `continue`
  binding (below), and its `follows` is `null` or the head an earlier run of
  the gateway left in the same chain: exactly `run_id`, `chain_id`,
  `head_sequence` and `head_event_hash`. A `chain_opened` at any later
  sequence fails.
- `chain_resumed`, in a v1 chain: the gateway returned to v1 from a v2 run.
  It names that `run_id`, a `reason` (`not_enabled`, `claims_unavailable` or
  `claims_changed`), `left` (the head it left in an `s.` chain, with the
  members of `follows`, or `null`) and the key that signs from there, which
  signs the record.
- `chain_transition`, in a v2 chain: a route was bound or moved, or a draft
  AI system was merged into another. It carries a transition `statement`
  (§13.3) and its `signature`.

A **`continue` binding** lets an `s.{scope}.proxy` chain go on from a v1
chain. It is a binding envelope (§13.3) of `kind` `continue`, whose statement
names the organization, `into` (the `run_id` and `chain_id` it opens) and
`continues` (the head of a v1 chain in the same run, with the members of
`follows`); both of its sides open to the chain's scope. A chain pack checks
it under the key it carries (`public_key_jwk`), which must be the key
`key_id` names. That shows the binding is whole. Whose key it is, an AI system
package checks (§13.5).

The statement of a `chain_transition` must hold all of these, or the pack
fails at that record (exit 1):

- its `org_id`, `cell_id`, `sealer_id` and `run_id` are the record's, and its
  `kind` is `bind`, `move` or `merge`;
- it names a binding as its authority, and its `transition_id` is the one
  that binding and its route give (§13.3);
- it names the record's own chain, in `from` or in `to`. A `move` names one
  side only; the other is a commitment;
- the head it leaves in its own chain is the record before it;
- it is signed by the key in force at that record;
- in a route's provisional chain (`r.`) it is the `bind` that ends the chain.
  A record after it fails.

Each one that holds prints `TRANSITION seq=<N>: <kind> <transition_id>, under
binding <sha256>`, followed by `; it ends the chain` for the last case.

### 13.2 Manifest 2.0 of kind `chain`

A manifest 2.0 carries `kind`, `"chain"` or `"system"`, and never a
`project_id`. A manifest 2.0 of kind `chain` describes one chain of one
scope, with the 1.6 members as in 1.6 plus a `chain` object:

- for a v2 chain (`hash_version` `"v2"`): `run_id`, `chain_id`, `org_id`,
  `cell_id`, `sealer_kind`, `sealer_id`, `environment`, `registry_key` (the
  key the chain id gives, §13.1) and the optional claims the chain id binds
  (`scope_id` for an `s.` chain, and so on), each equal to the chain id's
  part;
- for an earlier chain (`hash_version` `"v1"`): exactly `chain_id` (a v1
  chain id) and `scope_id`.

The pack of a v2 chain may be content-stripped (0.32.0). Its manifest then
carries `content`, `removed_fields` and an optional `stubs` list, with the
meaning and the checks of §6.6. The record's `attribution` is never removed.
A manifest of kind `system`, or one with `hash_version` `"v1"`, that carries
any of the three is cannot evaluate (exit 2). `content-stripped-v2` in
`VERIFIER_CAPABILITIES` declares this; an earlier verifier exits 2.

A v2 chain pack carries no `anchoring` section: its heads are anchored
through its run's registry roots, which its system package carries (§13.4).
The verifier prints a `CHAIN:` line naming the chain, its run, its sealer
and what it is of. `hash_version` `"v2"` in a manifest before 2.0, or a
`kind` or `chain` member in one, is cannot evaluate (exit 2), as is a
`chain` object that does not match its chain id.

### 13.3 Manifest 2.0 of kind `system`

A system package holds one AI system's evidence for a period. Its manifest
names `org_id`, `ai_system_id` and `period` (`{"from", "to"}`, UTC seconds
`YYYY-MM-DDTHH:MM:SSZ`, `from` before `to`), and carries no `hash_version`,
`chain`, `events` or `retirements`. Beside it:

```
scopes/<name>/manifest.json, records/, evidence-keys/     one chain pack each (§13.2)
registry/<sealer_id>/<run_id>/roots/<registry_seq:020d>.json    signed registry roots
registry/<sealer_id>/<run_id>/anchors/<registry_seq:020d>.json  anchor statements
registry/<sealer_id>/<run_id>/anchors/<registry_seq:020d>.<tsa_id>.tsr  timestamp tokens
registry/<sealer_id>/<run_id>/proofs/<registry_seq:020d>.json   key proofs
control-plane/system-manifests/*.json                    signed by the control plane
control-plane/system-coverage/*.json
control-plane/bindings/*.json
transitions/*.json                                       optional copies, signed by an evidence key
evidence-keys/attestations.json                          version-2 attestations
evidence-keys/run-coverage.json                          optional coverage proofs (§13.1)
```

Pass the manifest alone: `verify-pack.py --manifest <package>/manifest.json`,
with `--attestation-key` (the cell's attestation key). `--records`,
`--bucket`, `--s3-bucket` and `--evidence-keys` with a value are refused, and so are
`--receipt`, `--require-through` and `--witness`: each is cannot evaluate
(before 0.33.0 the last two were not applied). The verdict on a system package
does not depend on `--conditions-sha256`, `--ocsf-export`, `--ocsf-public-key`,
`--retention-policy` and `--export-records`, though an unusable value can still
be refused (exit 2). Verify a chain
pack under `scopes/` on its own with them. Each chain pack under `scopes/` is verified
as in §13.2; one that carries no `evidence-keys/` is read with the package's. A
chain pack under `scopes/` holds full records. The verifier names a
content-stripped one in a `CANNOT EVALUATE` line and does not read it, so its
chain counts as absent from the package.

**Control-plane statements** are envelopes of a `statement`, its optional
`sha256`, a `key_id` and an ECDSA P-256 `signature` over SHA-256 of the
statement's RFC 8785 bytes (64 bytes `r || s`, standard base64), under the
pinned attestation key. One statement names another by the hex SHA-256 of
its RFC 8785 bytes.

- A **system manifest** (`meilynx.evidence.system_manifest.v1`) names the
  organization, the AI system, a period (`from`, `to`), the system's
  `scopes`, route `routes[].epochs`, collector `endpoints[].epochs` and
  `merged` drafts, each with the `cells` (and intervals) that served it, a
  `keys_sha256` over the sorted registry keys they give, the `bindings` it
  covers and the `coverage` statements per cell and interval. A later one
  may correct an earlier one (`supersedes`); the correction is the one
  checked.
- A **coverage statement** (`meilynx.evidence.system_coverage.v1`) names a
  cell and interval, `established`, and either `others_hold_none: true` with
  the `runs` that held the system's keys (each with its `first_root_sha256`,
  `last_root_sha256` and whether it is `final`) and a `basis`, or
  `established: false` with a `reason`: `bucket_not_listable`,
  `run_without_checkable_root`, `absence_proof_missing` or `report_mismatch`
  (0.29.0).
  The `basis` of an established statement is exactly two members: whose
  listing of the cell's bucket it rests on, then `absence_proofs` (0.29.0).
  The first is `gateway_reported` (the gateway's signed report of its own
  bucket) or `control_plane_listed` (the control plane's own listing beside
  that report). Any other basis fails (exit 1). The verifier prints the
  listing in a line that starts `COVERAGE: cell`, and names the statement a
  correction replaces (`supersedes`). Before 0.29.0 the basis was not read.
- A **binding** (`meilynx.evidence.binding.v1`) links a route or a draft to
  the system (`kind` `bind` or `merge`) from `links_from`, recorded at
  `bound_at`. Each side is a commitment
  `SHA-256("meilynx.binding.side.v1" 0x00 || salt || lp(subject))`; the
  envelope's `openings` give the salt and subject, and a package opens both
  sides of every bind or merge it carries.

**Transitions** (`meilynx.evidence.transition.v1`) record a chain moving
when a route is bound. They are signed by the sealer's evidence key, as a
signed head is, with `"meilynx.evidence.transition.v1" 0x00` before the
RFC 8785 bytes; `transition_id` is
`SHA-256("meilynx.transition.v1" 0x00 || binding sha256 || lp(route_id))`
and `authority.binding_statement_sha256` names a binding in the package. The
chains' own `chain_transition` records carry them (§13.1); a file under
`transitions/` is an optional copy (0.27.0).

### 13.4 The run registry

Each run of a sealer keeps a registry: a sparse Merkle tree of depth 256
(`meilynx.registry.smt.v1`) holding, per registry key, a value listing the
chains of that key and their heads. The sealer's evidence key signs each
root (`meilynx.evidence.registry_root.v1`: `environment`, `sealer_kind`,
`sealer_id`, `run_id`, `registry_seq`, `previous`, `root`, `construction`,
`vrf_suite`, `vrf_public_key`, `padded_total`, `final`, `anchored`,
`computed_at`, `key_fingerprint`, `key_seq`). A run computes its roots on a
fixed timer of 300 seconds, and `computed_at` is in UTC seconds. Each root
names the one before it (`previous`, the SHA-256 of its statement; `null` for
the first), the VRF key never changes within a run, and no root follows a
`final` one.
An `anchored` root has an anchor statement (`v` `meilynx.anchor.v2`) naming
the sealer, the run and the root statement's SHA-256.

A key's position comes from the run's VRF (RFC 9381
ECVRF-EDWARDS25519-SHA512-TAI), so a reader can check one key without
learning the others:

```
beta     = ECVRF_verify(vrf_public_key, "meilynx.registry.key.v1" 0x00 || key, vrf_proof)
position = SHA-256("meilynx.registry.pos.v1" 0x00 || u64le(registry_seq) || beta)
leaf     = SHA-256(0x00 || position || SHA-256("meilynx.registry.value.v1" 0x00 || JCS(value)))
node     = SHA-256(0x01 || left || right)
empty    = SHA-256("meilynx.registry.empty.v1")
```

A proof names its `key`, `registry_seq`, `vrf_proof` (80 bytes, lowercase
hex), the `siblings` from the root down and a `terminal`: `leaf` (the key is
present; `value` is a `meilynx.registry.leaf.v1` object naming the key and
its `chains`, each with `chain_id`, `opened_at`, `head` `{sequence,
event_hash}`, optional `first_sequence`, `retired_through` (the last sequence
a signed retirement reaches) and `closed_by`, the transition that ended it;
and the `transitions` its chains state), `empty`, or `other` (a
different leaf on the key's path, by `position` and `value_hash`), both
proving the key absent. Bit `i` of the position, most significant first,
picks the side at depth `i`. A proof whose deepest sibling is `empty` is
not canonical and is refused.

A registry only grows. A key a root lists is in every later root of the run,
and so is each chain of it, live or retired.

### 13.5 Completeness

With the attestation key pinned, a system package is complete when:

1. The current system manifests (after corrections) cover the package
   period without overlap, each with a correct `keys_sha256` and spans
   inside its period, and every binding they list is in the package.
2. Their coverage statements match the system and tile every key's cells
   and intervals. Every bind or merge reaching into a manifest's period is
   listed by it, and the key it links is the manifest's; every transition's
   chains are of keys the manifest serving that time lists.
3. Every run a coverage statement lists is in the package, from its first
   to its last root, with each root signed, linked and of that run, cell and
   organization, and at least one anchored or final root.
4. Each key of the system is proven over the run's anchored and final roots,
   taken in order (0.28.0; before, every such root needed a proof of every
   key):
   - from the first root that lists the key, every later one proves it
     present and lists every chain an earlier one listed, live or retired. A
     chain's head never goes back, and never changes its hash at the same
     sequence;
   - before that, the key's absence is proven at the roots inside its
     interval: the time the system manifest gives the key in that cell. The
     first root that needs a proof is the first at least 300 seconds after
     the interval starts, or the first at or after it when the interval
     starts where the manifest's period does. The last is the first of
     those at or after the interval's end. A run whose first root is at or
     after that end needs none. A `NO PROOF NEEDED` line names the roots that
     hold no proof and need none;
   - a chain listed for the first time did not open 300 seconds or more
     before the anchored or final root ahead of that one, which would have
     listed it. It opened at its `opened_at`, or at the time of its record at
     sequence 0 when the package holds that record and it is earlier;
   - every proof the package holds reaches the signed root, whether it was
     needed or not.
5. Every chain a present key lists is in the package once, and every head a
   root lists for it is held: the chain pack holds that record with that
   hash, or a verified retirement of the chain's records from the first one
   covers it (0.28.0). At the last sequence a receipt covers, the listed hash
   must be the `last_event_hash` the receipt sealed; inside the span it is
   compared with nothing. A `RETIRED` line says which of the two it was.
   Records before the pack's first are covered by a retirement, and a chain
   retired through its head may be absent. Every v2 chain pack is of one of
   the system's keys and of a listed run. A legacy (v1) chain pack must be of
   one of the system's scopes; its completeness starts at cutover, which the
   verifier prints.
6. Nothing lies past what the run's last anchored or final root proves:
   - after a `final` root, a chain holds only retirement receipts past the
     head that root lists (0.28.0; before, those failed too). A
     `RETIRED LATER` line names them;
   - a run that is not final has an anchored root as late as the end of the
     time its system manifests give the system in that cell, within the
     period (0.28.0);
   - in a run that is not final, no record past the last listed head is
     stamped before the end of the period. A record stamped at or after it is
     named in an `AFTER THE PERIOD` line and changes no verdict (0.28.0).
7. The chains fit together (0.27.0):
   - a `continue` binding is signed by the pinned attestation key, and the v1
     head it names is the record at that sequence of the v1 chain. Records
     after that head are retirement receipts, or start with a signed
     `chain_resumed` that returns from this run or from one that follows it;
   - the head a `chain_opened` follows is where that run's chain ended: only
     retirement receipts come after it;
   - each transition has the `kind`, `route_id` and `route_epoch` of its
     binding, and the chains it names are the ones the binding's openings
     give;
   - the head a transition leaves in another chain is that chain's record at
     that sequence, and a provisional chain holds nothing after it but the
     record of its own bind and retirement receipts;
   - at every root rule 4 checks, the `transitions` a key lists and each
     chain's `closed_by` are the ones its chains' records state up to the
     listed heads.

   A head in a chain the package does not hold is not compared, and the
   `CONTINUES`, `FOLLOWS` or `TRANSITION` line says so.
8. Every timestamp token beside the anchor statement of a root that rule 4
   reads verifies as in §6.1, with the imprint taken over the RFC 8785 bytes
   of that anchor statement (0.28.0). The roots are the ones pinned for
   `sigstore` and `globalsign-r45`, and those `--tsa-root ID=FILE` gives. A
   `TIMESTAMPS` line counts the tokens that verified.

| Finding | Verdict |
|---|---|
| A chain pack fails, a statement or proof does not verify, or rules 1 to 5 or rule 7 do not hold, except for the missing proof below | Fail (exit 1) |
| Records other than retirement receipts past the head a run's final root lists | Fail (exit 1) |
| A timestamp token that does not verify, or that is over another statement | Fail (exit 1) |
| No attestation key pinned, or a chain pack or statement cannot be evaluated | Cannot evaluate (exit 2) |
| A timestamp token from a witness with no trust root, or one that cannot be parsed | Cannot evaluate (exit 2) |
| A coverage statement with `established: false` | Coverage not established (exit 4) |
| No proof of a key at a root where rule 4 needs its absence proven | Coverage not established (exit 4): `COVERAGE NOT ESTABLISHED` names the run, the key and the roots |
| Records past the last anchored root of a run that is not final, stamped before the end of the period | Uncovered (exit 5): each span is listed as `UNCOVERED`, walked and verified, not proven complete |
| A run that is not final whose last anchored root is before the end rule 6 names | Uncovered (exit 5): an `UNCOVERED run` line gives the time nothing proves |
| An anchored root with no timestamp token beside its anchor statement | No change: a `NOT TIMESTAMPED` line names it. Only the gateway's own clock says when it was signed |
| A root that claims a time more than 5 minutes after the token over it | No change: a NOTICE names it |
| A chain pack is unsigned | Exit 3, or 0 with `--allow-unsigned` |

A pass prints `OK: the system package is complete as presented and signed,
<from> to <to>: N chain pack(s) verified.` When the manifest of a chain pack carries no signature
and `--allow-unsigned` is given, the line leaves out `and signed` and ends with
`Authenticity not established (…)` (0.33.0). (0.29.0; before, `OK: the system
package is complete for <from> to <to>: N chain pack(s) verified.`)

### 13.6 Exit 5

Exit 5 (uncovered records) is returned by system packages only. Every
record verified and the package is complete as far as the registry proves
it, but some records were sealed after the last anchored root that proves
their chain, or a run that is not final has no anchored root as late as the
end rule 6 names (0.28.0). Records removed from the end of a chain leave no
other trace, so the second case is reported even when the package holds no
record past that root. It is never a pass. A failure (1), a cannot-evaluate
(2) or a coverage-not-established (4) outranks it; it outranks unsigned (3),
and `--allow-unsigned` does not turn it into 0.

### 13.7 Answers with no record

§13.5 shows that no sealed record is missing. The rules here (0.31.0) show
which answers a gateway gave without sealing a record. `evidence-answers-v1`
in `VERIFIER_CAPABILITIES` declares them.

A gateway numbers the answers it gives in a chain and run, from 1, before it
gives each. Only an `s.{scope}.proxy` chain has numbers. The `llm_request`
record of a numbered answer carries three more claims in its `attribution`,
all present or all absent, and no other record carries them:

| Claim | Meaning |
|---|---|
| `answer_seq` | The answer's number |
| `answer_open_from` | The lowest number with neither a record nor a marker once this record is sealed |
| `answer_taken_to` | The highest number given out when this record was sealed |

Each is a decimal string with no leading zero and at most 15 digits.
`answer_seq` is from 1 to `answer_taken_to`, `answer_open_from` is from 1 to
one past `answer_taken_to`, and the two are never equal. Anything else is
refused (exit 1). The claims enter the hash as §13.1 gives. An answer the
gateway could not number has a record without them, and is counted apart.

**Markers.** An answer whose record could not be sealed is stood for by an
`admin_action` record of the same chain. Its `metadata_json` has exactly the
members below, with numbers as JSON integers. Another member, or a reason not
listed, fails.

| Member | `answers_not_recorded` | `answers_unknown` |
|---|---|---|
| `chain_id`, `run_id` | the record's own | the record's own |
| `first_answer`, `last_answer`, `count` | the numbers it stands for, both ends included, and how many | |
| `first_unknown`, `next_answer` | | the numbers it settles, from the first to before the second. The range may be empty |
| `from_utc`, `to_utc` | the interval, UTC to the millisecond | the same |
| `reason` | `write_timeout`, `write_failed`, `interrupted`, `gateway_stopped`, `unclean_stop` or `withheld` | `accounting_failed`, `accounting_lost`, `unclean_stop` or `data_dir_lock_lost` |
| `answer_open_from`, `answer_taken_to` | as in a record | as in a record |

`from_utc` is `null` when nothing says when the interval began. `withheld`
means that no answer was given, because the call could not be recorded. An
`answers_unknown` marker has no count: the gateway lost its account of the
interval, and nobody knows how many answers had no record.

**The account.** The verifier reads the chain in order. A number is settled by
the record that carries it, by an `answers_not_recorded` marker or by an
`answers_unknown` marker. The chain fails at a record or marker (exit 1) when:

- a number below its `answer_open_from` is not settled;
- it settles a number that is settled already;
- the number it names as open is settled;
- its `answer_open_from` or `answer_taken_to` is lower than an earlier one.

A number whose record the pack does not hold (the pack starts later, or the
record is retired or a stub) does not fail. It is counted as accounted for in
records the pack does not hold, never as recorded.

**What is printed.** Each marker prints `MARKER seq=<N>:` with `NOT
RECORDED`, `UNKNOWN` or `WITHHELD`. The chain then prints one `ANSWERS:` line
with the answers recorded and not recorded, and the unknown intervals. When
there are any, it also gives the withheld calls, the numbers still open where
the chain ends (as in the chain of a gateway that is running), those in
records the pack does not hold, and the calls that got no number. A chain
whose records verified passes with markers, and its verdict line ends with
the answers `NOT RECORDED`, the intervals over which the number is `UNKNOWN`,
and those still open. In a system package an `ANSWERS <pack>:` line names each
chain pack that has any, and the package's verdict adds them up. While there
is an unknown interval, the count of answers not recorded is a lower bound.

The numbers are the gateway's own account, sealed and signed like the rest of
the chain. They show nothing about a call that never reached the gateway.

## 14. Monthly evidence packages

A monthly evidence package (0.31.0) is a report and its anchors.
`verify-pack.py --evidence-package FILE` checks one on its own, with no pack.
`evidence-package-v1` in `VERIFIER_CAPABILITIES` declares the check.

**Layout.** A ZIP archive, or the same tree as a directory:

| Member | Content |
|---|---|
| `package-manifest.json` | The manifest below, as RFC 8785 bytes |
| `report.pdf` | The report |
| `anchors/<name>.zip` | One anchor file, which is a witness file (§6.9), per self-hosted gateway that has one |

**Manifest** (`meilynx.evidence_package.v1`), with exactly these members:

| Member | Content |
|---|---|
| `format` | `meilynx.evidence_package.v1` |
| `package_id`, `org_id`, `scope_id` | UUIDs: the package, the organization, and the AI system and environment |
| `environment` | A code, or `null` |
| `report_type` | A code |
| `period` | `start` and `end`, with `start` before `end` |
| `captured_at`, `generated_at` | When the report's data was read, and when the package was built |
| `revision`, `replaces` | From 1. `replaces` is `null` for revision 1, else the `revision` before this one and its `report_sha256` |
| `members` | Every other file of the package: `path`, `sha256` and `size` in bytes, sorted by path |
| `gateways` | Every gateway, sorted by `gateway_id`, each with an `anchor_file` or a `reason` and the other `null` |
| `disclosure` | Text: what the package shows and does not show |
| `signature` | `scheme` `meilynx.evidence_package.v1`, `alg` `ES256`, `key_id` and `value` |

A code is 1 to 80 of `[a-z0-9_-]` and starts with a letter or digit. Times are
UTC to the second. An `anchor_file` has `path`, `sha256`, `generated_at` (the
anchor file's own) and `chains`: for each chain with a head in the file, its
name (`chain`), how many `heads`, `first_seq`, `last_seq` and
`last_received_at`. A `reason` is a code: `managed_gateway`,
`witness_reporting_held`, `no_witnessed_heads`, `gateway_not_found` or
`gateway_id_not_supported`. The verifier prints one it does not know as it is.

The signature is ECDSA P-256 with SHA-256 over `"meilynx.evidence_package.v1"
0x00` followed by the RFC 8785 bytes of the manifest without `signature`.
`value` is the 64-byte `r || s` in standard base64, and `key_id` is the RFC
7638 thumbprint of the evidence attestation key (§12). Pin that key with
`--attestation-key`.

| Finding | Verdict |
|---|---|
| The package cannot be opened, has no manifest, holds more than 2,000 files or (an archive) more than 512 MiB, or its manifest names another `format` or has other members than the ones above | Cannot evaluate (exit 2) |
| No `--attestation-key`, when every other check passes | Cannot evaluate (exit 2) |
| A manifest that is damaged in the archive, is not in its RFC 8785 form, has no signature, is signed by a key you did not pin, or has a signature that does not verify | Fail (exit 1) |
| A listed file that is missing or has another size or SHA-256, or a file that is not listed | Fail (exit 1) |
| An anchor file that is of another gateway, organization or time than the manifest states, covers something else, is unsigned, or has a signature that does not verify | Fail (exit 1) |
| Everything holds | `PACKAGE OK` (exit 0) |

The verifier reads the manifest's RFC 8785 form, then its `format`, then its
signature, then its members, and stops at the first of these that fails.

Several `--attestation-key` flags may be given. An anchor file signed by a key
you did not pin does not fail: its bytes are covered by the package's own
signature, and the `ANCHOR FILE` line says that its own was not checked. A
gateway without an anchor file is named in a `NO ANCHOR FILE` line with the
reason. The check writes no receipt and takes no other option.

The package holds no records. They stay with the organization. A pass shows
which report and anchor files were put together and that none changed since.
An anchor file shows the state of a gateway's audit trail at the times stated
in it, and says nothing about what the report says. To check records against
an anchor file, take it out of the package and pass it as `--witness` with a
pack of its gateway (§6.9).
