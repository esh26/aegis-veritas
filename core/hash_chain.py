import hashlib
import json
import sys
from pathlib import Path
from typing import List, Dict, Any

CHAIN_FILE = Path("evidence/chain_manifest.json")


def sha256_file(path: Path) -> str:
    """Computes the SHA-256 hex digest of a file."""
    if not path.exists():
        print(f"[CHAIN_ERROR] Missing file for hashing: {path}")
        sys.exit(1)
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def compute_entry_hash(prev_hash: str, artifacts: Dict[str, str], run_id: str) -> str:
    """Links the previous block hash + current run_id + sorted artifact hashes."""
    payload = json.dumps(
        {
            "prev_hash": prev_hash,
            "run_id": run_id,
            "artifacts": dict(sorted(artifacts.items())),
        },
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def append_block(run_id: str, artifact_paths: List[Path], chain_path: Path = CHAIN_FILE) -> Dict[str, Any]:
    """Appends a new tamper-evident block to chain_manifest.json."""
    chain: List[Dict[str, Any]] = []
    if chain_path.exists():
        chain = json.loads(chain_path.read_text(encoding="utf-8"))

    prev_hash = chain[-1]["block_hash"] if chain else "0" * 64
    artifacts = {str(p.as_posix()): sha256_file(p) for p in artifact_paths}
    block_hash = compute_entry_hash(prev_hash, artifacts, run_id)

    block = {
        "index": len(chain),
        "run_id": run_id,
        "prev_hash": prev_hash,
        "artifacts": artifacts,
        "block_hash": block_hash,
    }
    chain.append(block)

    chain_path.parent.mkdir(parents=True, exist_ok=True)
    chain_path.write_text(json.dumps(chain, indent=2), encoding="utf-8")
    print(f"[OK] Appended block #{block['index']} ({run_id}) -> {block_hash[:12]}...")
    return block


def verify_chain(chain_path: Path = CHAIN_FILE) -> None:
    """Verifies every block link AND re-hashes the live files on disk."""
    if not chain_path.exists():
        print(f"[CHAIN_ERROR] Chain manifest not found: {chain_path}")
        sys.exit(1)

    chain: List[Dict[str, Any]] = json.loads(chain_path.read_text(encoding="utf-8"))
    if not chain:
        print("[CHAIN_ERROR] Chain manifest is empty.")
        sys.exit(1)

    expected_prev = "0" * 64
    for block in chain:
        if block["prev_hash"] != expected_prev:
            print(f"[TAMPER_DETECTED] Broken prev_hash link at block #{block['index']}")
            sys.exit(1)

        recomputed = compute_entry_hash(block["prev_hash"], block["artifacts"], block["run_id"])
        if recomputed != block["block_hash"]:
            print(f"[TAMPER_DETECTED] Modified block metadata at block #{block['index']}")
            sys.exit(1)

        for rel_path, recorded_hash in block["artifacts"].items():
            actual_hash = sha256_file(Path(rel_path))
            if actual_hash != recorded_hash:
                print(
                    f"[TAMPER_DETECTED] File altered since sealing: {rel_path} "
                    f"(expected {recorded_hash[:12]}..., got {actual_hash[:12]}...)"
                )
                sys.exit(1)

        expected_prev = block["block_hash"]

    print(f"[OK] Chain verified: {len(chain)} block(s) intact, zero tampering detected.")


if __name__ == "__main__":
    verify_chain()