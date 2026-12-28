import csv
import sys
from pathlib import Path
from typing import List, Dict

EXPECTED_NC_HEADERS = [
    "nc_id",
    "case_id",
    "severity",
    "framework",
    "finish_reason",
    "policy_status",
    "completeness_status",
    "gate_verdict",
    "status",
]
EXPECTED_CAP_HEADERS = ["cap_id", "nc_id", "action", "owner", "target_date", "status"]


def lint_csv(file_path: Path, expected_headers: List[str]) -> List[Dict[str, str]]:
    """
    Validates a CSV register for:
    - Exact header names and column order
    - Exact column count on every single row (catches stray commas / broken rows)
    - No empty required ID cells
    """
    if not file_path.exists():
        print(f"[SCHEMA_ERROR] Missing register file: {file_path}")
        sys.exit(1)

    rows: List[Dict[str, str]] = []
    with file_path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.reader(f)
        try:
            header = next(reader)
        except StopIteration:
            print(f"[SCHEMA_ERROR] Empty CSV file: {file_path}")
            sys.exit(1)

        if header != expected_headers:
            print(
                f"[SCHEMA_ERROR] Header mismatch in {file_path.name}\n"
                f"  Expected: {expected_headers}\n"
                f"  Got:      {header}"
            )
            sys.exit(1)

        for line_num, row in enumerate(reader, start=2):
            if len(row) != len(expected_headers):
                print(
                    f"[SCHEMA_ERROR] Column break in {file_path.name} line {line_num}: "
                    f"expected {len(expected_headers)} columns, got {len(row)} -> {row}"
                )
                sys.exit(1)

            record = dict(zip(expected_headers, row))
            if not record[expected_headers[0]].strip():
                print(f"[SCHEMA_ERROR] Blank primary ID in {file_path.name} line {line_num}")
                sys.exit(1)

            rows.append(record)

    print(f"[OK] {file_path.name}: {len(rows)} row(s) validated cleanly.")
    return rows


def lint_registers(registers_dir: Path) -> None:
    """Validates both registers and verifies every CAP points to a real NC."""
    nc_rows = lint_csv(registers_dir / "nonconformities.csv", EXPECTED_NC_HEADERS)
    cap_rows = lint_csv(registers_dir / "corrective_actions.csv", EXPECTED_CAP_HEADERS)

    valid_nc_ids = {r["nc_id"].strip() for r in nc_rows}
    for cap in cap_rows:
        if cap["nc_id"].strip() not in valid_nc_ids:
            print(
                f"[SCHEMA_ERROR] Broken link: {cap['cap_id']} references "
                f"missing nc_id '{cap['nc_id']}'"
            )
            sys.exit(1)

    print("[OK] Cross-reference check passed: every CAP links to a valid NC.")


if __name__ == "__main__":
    lint_registers(Path("registers"))