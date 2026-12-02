import shutil
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).absolute().parents[1]


@pytest.fixture(scope="session")
def chart_dir(tmp_path_factory: pytest.TempPathFactory) -> str:
    """Copy charts into an isolated session directory so tests never mutate tracked files."""
    directory = tmp_path_factory.mktemp("helm-charts")
    charts_dir = directory / "charts"
    shutil.copytree(REPO_ROOT / "charts", charts_dir)
    chart_path = charts_dir / "platform"
    chart_meta = yaml.safe_load((chart_path / "Chart.yaml").read_text(encoding="utf-8"))
    dependencies = chart_meta.get("dependencies", [])
    assert dependencies, "charts/platform/Chart.yaml must declare dependencies."
    for dep in dependencies:
        tarball = chart_path / "charts" / f"{dep['name']}-{dep['version']}.tgz"
        assert tarball.is_file(), (
            f"Missing {tarball.name}; run `make check-helm-deps` or `make setup` to materialize chart dependencies."
        )
    return str(chart_path)
