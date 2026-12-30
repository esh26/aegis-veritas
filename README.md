# aegis-veritas

A **fail-closed AI governance framework** aligned with **ISO/IEC 42001** and **NIST AI RMF**. It enforces register schemas, separates truncation and schema errors from policy verdicts, tracks closed-loop corrective actions, and seals audit evidence with a SHA-256 hash chain inside CI/CD.

*Status:* v0.5 — Mock/Live eval runner, closed-loop NC/CAPA logging, one-command replication, read-only PR gate, and automated tamper detection active.

## Why This Exists

Standard LLM safety checks often miss operational failures that still break auditability:
- **Silent truncation:** A response with `finish_reason=length` and `policy=SAFE` can look clean while dropping required citations or controls.
- **Schema drift:** Malformed register rows or orphaned corrective actions break compliance traceability.
- **Unverified logs:** Mutable CSVs without cryptographic chaining cannot prove evidence wasn't altered after review.

`aegis-veritas` treats completeness, policy violations, and register integrity as distinct fail-closed outcomes.

## Architecture

```text
Prompt Suite (Violations + RT-06/07 Canaries)
   -> eval/run_live_eval.py (--mock default | --live API)
   -> Fail-Closed Gate (blocks silent truncation & policy breaches)
   -> CSV Registers (nonconformities.csv + linked corrective_actions.csv)
   -> SHA-256 Evidence Chain + Tamper Test
   -> Read-Only CI Gate (.github/workflows/pr_gate.yml)
