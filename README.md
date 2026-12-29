# aegis-veritas

A **fail-closed AI governance framework** aligned with **ISO 42001** and **NIST AI RMF**. It enforces schema integrity, separates truncation from policy failures, and seals audit evidence with a SHA-256 hash chain inside CI/CD.

> **Status:** v0.2 (Read-only PR gate + automated tamper detection active)

## Why This Exists
A compliant LLM output cut off mid-sentence (`finish_reason=length` while `policy=SAFE`) can pass a refusal check while losing the evidence an auditor needs. `aegis-veritas` treats completeness, policy violations, and schema drift as distinct **fail-closed** classes rather than burying them in telemetry logs.

## Architecture
```text
aegis-veritas/
├── .github/workflows/
│   └── pr_gate.yml            # Automated PR/push CI enforcement
├── core/
│   ├── gates.py               # Fail-closed verdict engine
│   ├── hash_chain.py          # SHA-256 tamper-evident manifest & verifier
│   ├── register_linter.py     # Schema + NC-to-CAP cross-reference linter
│   ├── seed_cases.py          # 50-row nonconformity register generator
│   └── seed_caps.py           # 50-row corrective action generator
├── evidence/
│   └── chain_manifest.json    # Sealed SHA-256 block chain
├── registers/
│   ├── nonconformities.csv    # 50 baseline NC cases (9-column schema)
│   └── corrective_actions.csv # 50 mapped CAP entries (6-column schema)
├── tests/
│   └── test_tamper.py         # Automated SHA-256 tamper-detection test
└── run_gate.py                # End-to-end lint, gate execution & sealing (--no-seal supported)
