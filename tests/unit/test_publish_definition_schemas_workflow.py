from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).absolute().parents[2]
WORKFLOW = ROOT / ".github/workflows/publish-definition-schemas.yml"


def load() -> dict[str, Any]:
    loaded: dict[str, Any] = yaml.safe_load(WORKFLOW.read_text())
    return loaded


def test_runs_from_other_refs_cannot_displace_a_run_on_main() -> None:
    concurrency = load()["concurrency"]
    assert concurrency["group"] == "pages-${{ github.ref }}"
    assert concurrency["cancel-in-progress"] is False


def test_only_main_deploys() -> None:
    condition = load()["jobs"]["deploy"]["if"]
    assert "github.ref == 'refs/heads/main'" in condition
