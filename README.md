# aegis-veritas

A *fail-closed AI governance framework* aligned with *ISO 42001* and *NIST AI RMF*. It enforces schema integrity, separates truncation from policy failures, logs closed-loop corrective actions, and seals audit evidence with a SHA-256 hash chain inside CI/CD.

*Status:* v0.5 (Mock/Live eval runner, closed-loop NC/CAPA logging, one-command replication, read-only PR gate, and automated tamper detection active)

## Why This Exists

A compliant LLM output cut off mid-sentence (`finish_reason=length` while `policy=SAFE`) can pass a refusal check while losing the evidence an auditor needs. `aegis-veritas` treats completeness, policy violations, and schema drift as distinct *fail-closed* classes rather than burying them in telemetry logs.

## Architecture

```text
Prompt Suite (Violations + RT-06/07 Canaries)
   -> eval/run_live_eval.py (--mock default | --live API)
   -> Fail-Closed Gate (blocks silent truncation & policy breaches)
   -> CSV Registers (nonconformities.csv + linked corrective_actions.csv)
   -> SHA-256 Evidence Chain + Tamper Test
   -> Read-Only CI Gate (.github/workflows/pr_gate.yml)
