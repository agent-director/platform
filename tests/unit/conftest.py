"""Shared fixtures for repository-level unit guards."""

import pytest

from tests.integration.conftest import REPO_ROOT
from tests.unit.test_chart_contracts import Manifest
from tests.unit.test_integration_coverage import (
    ci_profile,
    integration_commands,
    recorded_upgrade,
    render_charts,
)


@pytest.fixture(scope="session")
def production(tmp_path_factory: pytest.TempPathFactory) -> list[Manifest]:
    """Every chart, rendered with its defaults under the names that ``deploy.sh`` uses."""
    commands = integration_commands(tmp_path_factory.mktemp("recorded"), ci_profile())
    charts, never_installed = render_charts(REPO_ROOT, commands)
    assert not never_installed, never_installed
    documents: list[Manifest] = []
    for chart in charts:
        upgrade = recorded_upgrade(commands, chart.name)
        assert upgrade is not None
        for document in chart.production:
            # Helm puts an object that names no namespace into that of its release.
            document["metadata"].setdefault("namespace", upgrade.namespace)
            documents.append(document)
    return documents
