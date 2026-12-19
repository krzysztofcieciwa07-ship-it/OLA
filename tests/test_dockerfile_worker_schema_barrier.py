from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_worker_postgres_schema_barrier_is_copied_into_runtime_image():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    copy_block = dockerfile.split("COPY scripts/apply_main_ruleset.py", 1)[1].split(
        "COPY web", 1
    )[0]
    assert "scripts/wait_for_postgres_schema.py \\" in copy_block
    assert (ROOT / "scripts/wait_for_postgres_schema.py").is_file()
