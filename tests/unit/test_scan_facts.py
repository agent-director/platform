"""The repository scan and the database agree, though neither imports the other."""

from pathlib import Path
from typing import get_args

from agent_director_db.enums import RISK_TIER
from agent_director_db.models.config_schemas import PrescanFacts
from contracts import RepoSurface
from repo_scan import DirectoryTree, Facts, Tier, scan


def test_scan_facts_fit_the_risk_profile(tmp_path: Path) -> None:
    (tmp_path / "auth").mkdir()
    (tmp_path / "auth/a.py").touch()
    (tmp_path / "requirements.txt").write_text("stripe\nopentelemetry-api\n")
    facts = scan(DirectoryTree(tmp_path)).facts
    assert facts["detected_surfaces"] == ["auth", "payment"]
    assert PrescanFacts.model_validate(facts).model_dump() == facts


def test_scan_facts_name_every_field_of_the_risk_profile() -> None:
    assert Facts.__annotations__.keys() == PrescanFacts.model_fields.keys()


def test_every_surface_at_once_fits() -> None:
    PrescanFacts(detected_surfaces=[surface.value for surface in RepoSurface])


def test_the_tiers_are_the_tiers_of_the_database() -> None:
    assert get_args(Tier) == tuple(member.value for member in RISK_TIER.enum)
