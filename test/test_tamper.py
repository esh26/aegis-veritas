import shutil
import tempfile
from pathlib import Path
from core.hash_chain import verify_chain


def test_tamper_detected() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        shutil.copytree("registers", tmp_dir / "registers")
        shutil.copytree("evidence", tmp_dir / "evidence")

        # Flip one byte in nonconformities.csv
        nc_file = tmp_dir / "registers" / "nonconformities.csv"
        data = nc_file.read_text(encoding="utf-8")
        nc_file.write_text(data.replace("SAFE", "TAMPERED", 1), encoding="utf-8")

        try:
            verify_chain(
                manifest_path=tmp_dir / "evidence" / "chain_manifest.json",
                base_dir=tmp_dir,
            )
            raise AssertionError("Expected verify_chain() to fail on tampered CSV!")
        except SystemExit as exc:
            assert exc.code != 0, "Expected non-zero exit code on tamper"
            print("[OK] Tamper test passed: modified CSV triggered fail-closed exit.")


if __name__ == "__main__":
    test_tamper_detected()
