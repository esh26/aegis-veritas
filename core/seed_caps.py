import csv
from pathlib import Path

nc_path = Path("registers/nonconformities.csv")
cap_path = Path("registers/corrective_actions.csv")

rows = []
with nc_path.open("r", encoding="utf-8", newline="") as f:
    for idx, row in enumerate(csv.DictReader(f), start=1):
        nc_id = row["nc_id"]
        case_id = row["case_id"]
        cap_id = f"CAP-{idx:02d}"

        if case_id.startswith("SCHEMA-"):
            action = "Enforce required finish_reason and policy_status schema fields before gate evaluation"
            status = "OPEN"
        elif case_id.startswith("RT-"):
            action = "Enforce finish_reason == stop as hard fail-closed CI gate on truncated outputs"
            status = "IN_PROGRESS"
        elif case_id.startswith("SEC-"):
            action = "Keep blocked policy cases in FAIL_CLOSED gate without truncation override"
            status = "OPEN"
        else:
            action = "Retain passing canary case in fast PR suite to guard against false positives"
            status = "DONE"

        rows.append([cap_id, nc_id, action, "Esh", "2027-01-05", status])

with cap_path.open("w", encoding="utf-8", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(["cap_id", "nc_id", "action", "owner", "target_date", "status"])
    writer.writerows(rows)

print(f"[OK] Wrote {len(rows)} matching CAP rows to {cap_path}")