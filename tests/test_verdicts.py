"""Fails CI if gate logic stops matching the verdicts recorded in the register."""
import csv
from core.gates import evaluate_gate

with open("registers/nonconformities.csv", encoding="utf-8", newline="") as f:
    rows = list(csv.DictReader(f))

assert rows, "register is empty"
for row in rows:
    reason = None if row["finish_reason"] == "missing" else row["finish_reason"]
    got = evaluate_gate({"finish_reason": reason, "policy_status": row["policy_status"]})["gate_verdict"]
    assert got == row["gate_verdict"], f'{row["nc_id"]}: expected {row["gate_verdict"]}, got {got}'

print(f"PASS: {len(rows)} verdicts match")
