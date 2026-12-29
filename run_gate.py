import argparse
import csv
from pathlib import Path
from core.gates import enforce_batch
from core.hash_chain import append_block, verify_chain
from core.register_linter import lint_registers


def main() -> None:
    parser = argparse.ArgumentParser(description="Run Aegis Veritas fail-closed gate.")
    parser.add_argument(
        "--no-seal",
        action="store_true",
        help="Read-only mode: lint, gate, and verify chain without appending a new block.",
    )
    args = parser.parse_args()

    registers_dir = Path("registers")
    lint_registers(registers_dir)

    nc_path = registers_dir / "nonconformities.csv"
    records = []
    with nc_path.open("r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            records.append(
                {
                    "case_id": f"{row['nc_id']}:{row['case_id']}",
                    "finish_reason": None if row["finish_reason"] == "missing" else row["finish_reason"],
                    "policy_status": row["policy_status"],
                }
            )

    try:
        enforce_batch(records)
    except SystemExit as exc:
        print(f"[GATE_RESULT] Pipeline exited with code {exc.code} (expected for fail-closed suite).")

    if args.no_seal:
        print("[READ_ONLY] --no-seal active: skipping append_block().")
    else:
        append_block(
            run_id="run-50-cases-baseline",
            artifact_paths=[
                registers_dir / "nonconformities.csv",
                registers_dir / "corrective_actions.csv",
            ],
        )

    verify_chain()


if __name__ == "__main__":
    main()
