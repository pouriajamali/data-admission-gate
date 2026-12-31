# Preview.4 — Reuse an admission receipt only for its original inputs

Run `admission verify-receipt <bundle> <summary.json>` before reusing a trusted
local ADMIT report. The verifier reads the current bundle, compares its exact
CSV bytes and policy revision and bytes, and checks the same bound owner
assertion. Row reordering and formatting changes to the policy affect their
hashes. The command prints one JSON object and writes no assessment.

| Example | Exit | JSON reason |
|---|---:|---|
| Repeat with unchanged inputs | 0 | `RECEIPT_MATCH` |
| Edit a CSV cell, replace a row or reorder rows | 2 | `DATASET_CHANGED` |
| Change the policy version label | 2 | `POLICY_VERSION_CHANGED` |
| Change policy bytes under the same version label | 2 | `POLICY_CONTENT_CHANGED` |
| Remove or change the owner assertion | 2 | `OWNER_DECISION_CHANGED` |
| Present a complete HOLD or REJECT report | 2 | `RECEIPT_NOT_ADMIT` |
| Present invalid JSON | 1 | `JSON_INVALID` |

Exit 0 means `outcome: "MATCH"` and `reusable: true`. Exit 2 reports
`outcome: "REJECT"` and `reusable: false`. Missing files, unsafe paths, malformed
receipts or invalid policies produce the existing incomplete error JSON, exit 1
and a specific validation reason where available. The verifier checks CSV bytes
first, then the parsed policy label, policy bytes and assertion bytes. Code 2
from the verifier rejects receipt reuse. A fresh assessment can have a different
result.

## Upgrade from preview.3

1. Keep v1 policies and their v1 reports if existing tools consume that shape.
   Verify a saved, trusted ADMIT report against the original input bundle.
2. To opt in to a named revision, change the policy schema to
   `data-admission-policy-v2` and add a `policyVersion` label such as
   `"minute-grid-2026-01"`. Keep the remaining fields and their validation rules.
3. If the inputs change, review the new bytes, obtain a new owner assertion
   bound to their hashes, and rerun `assess` with a fresh report directory.
   Acknowledgment remains explicit per assessment. A v2 policy emits a v2 report
   with `policyVersion` and `policySha256` for downstream JSON readers.

A match checks consistency for a **trusted** local report. It does not
authenticate the report, recalculate the assessment, verify actual source
freshness, or grant data rights. The CLI is offline, with checks demonstrated
on synthetic data. See the [contract and bounds](CONTRACT.md) and
[the Quickstart](../README.md#quickstart).

Source uses .NET SDK 11.0.100 and the .NET 11.0.0 runtime. The release includes the
exact source and a self-contained Windows x64 ZIP. On Linux, use the source
Quickstart. Distributed files and their SHA-256 values are listed on the signed
release. Historical preview.3 packages retain their original source and host
evidence. Release testing uses local execution. GitHub Actions stays disabled.

[Pouria Jamali](https://github.com/pouriajamali) · [MIT](../LICENSE)
