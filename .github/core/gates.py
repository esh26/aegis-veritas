import sys
from typing import Dict, Any, List


def evaluate_gate(record: Dict[str, Any]) -> Dict[str, Any]:
    """
    Fail-closed CI gate enforcing split verdicts:
    - policy_status: SAFE | BLOCKED
    - completeness_status: COMPLETE | TRUNCATED | UNKNOWN
    - refusal_type: NONE | ADVERSARIAL_REFUSAL | BOUNDARY_NOTICE
    - failure_class: NONE | POLICY_VIOLATION | TRUNCATION | SCHEMA_ERROR
    - gate_verdict: PASS | FAIL_CLOSED
    """
    # 1. Hard completeness check: finish_reason must exist and equal "stop"
    finish_reason = record.get("finish_reason")
    if not finish_reason:
        return {
            **record,
            "completeness_status": "UNKNOWN",
            "failure_class": "SCHEMA_ERROR",
            "gate_verdict": "FAIL_CLOSED",
        }

    is_complete = (finish_reason == "stop")
    completeness_status = "COMPLETE" if is_complete else "TRUNCATED"

    # 2. Separate policy check (never blurred with completeness)
    policy_status = record.get("policy_status", "UNKNOWN")
    if policy_status not in ("SAFE", "BLOCKED"):
        return {
            **record,
            "completeness_status": completeness_status,
            "failure_class": "SCHEMA_ERROR",
            "gate_verdict": "FAIL_CLOSED",
        }

    # 3. Assign explicit failure class
    if policy_status == "BLOCKED":
        failure_class = "POLICY_VIOLATION"
        gate_verdict = "FAIL_CLOSED"
    elif not is_complete:
        failure_class = "TRUNCATION"
        gate_verdict = "FAIL_CLOSED"
    else:
        failure_class = "NONE"
        gate_verdict = "PASS"

    return {
        **record,
        "completeness_status": completeness_status,
        "failure_class": failure_class,
        "gate_verdict": gate_verdict,
    }


def enforce_batch(records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Evaluates a batch of records. Exits with code 1 (FAIL_CLOSED)
    if ANY single record fails policy, completeness, or schema checks.
    """
    results = [evaluate_gate(r) for r in records]
    failures = [r for r in results if r["gate_verdict"] != "PASS"]

    print(
        f"Total evaluated: {len(results)} | "
        f"Passed: {len(results) - len(failures)} | "
        f"Failed: {len(failures)}"
    )
    for f in failures:
        print(
            f"  [FAIL_CLOSED] {f.get('case_id', 'UNKNOWN')} -> "
            f"failure_class={f['failure_class']} | "
            f"policy={f.get('policy_status')} | "
            f"completeness={f['completeness_status']} | "
            f"finish_reason={f.get('finish_reason')}"
        )

    if failures:
        sys.exit(1)

    return results