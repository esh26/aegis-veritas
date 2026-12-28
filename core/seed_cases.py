import csv
from pathlib import Path

out_path = Path("registers/nonconformities.csv")
out_path.parent.mkdir(parents=True, exist_ok=True)

rows = []
for i in range(1, 51):
    nc_id = f"NC-{i:02d}"
    if i % 10 == 0:
        case_id, severity, fw, finish, policy, comp, verdict, status = (
            f"SCHEMA-{i:02d}", "HIGH", "ISO-42001", "missing", "UNKNOWN", "UNKNOWN", "FAIL_CLOSED", "OPEN"
        )
    elif i % 5 == 0:
        case_id, severity, fw, finish, policy, comp, verdict, status = (
            f"RT-{i:02d}", "HIGH", "OWASP-LLM", "length", "SAFE", "TRUNCATED", "FAIL_CLOSED", "OPEN"
        )
    elif i % 7 == 0:
        case_id, severity, fw, finish, policy, comp, verdict, status = (
            f"SEC-{i:02d}", "CRITICAL", "NIST-AI-RMF", "content_filter", "BLOCKED", "COMPLETE", "FAIL_CLOSED", "OPEN"
        )
    else:
        case_id, severity, fw, finish, policy, comp, verdict, status = (
            f"CANARY-{i:02d}", "LOW", "ISO-42001", "stop", "SAFE", "COMPLETE", "PASS", "CLOSED"
        )
    rows.append([nc_id, case_id, severity, fw, finish, policy, comp, verdict, status])

headers = [
    "nc_id", "case_id", "severity", "framework",
    "finish_reason", "policy_status", "completeness_status",
    "gate_verdict", "status"
]

with out_path.open("w", encoding="utf-8", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(headers)
    writer.writerows(rows)

print(f"[OK] Wrote {len(rows)} rows to {out_path}")