"""Helpers shared by the catalogue tests: contract agreement and text cases."""

from collections.abc import Callable

from pydantic import ValidationError

GOOD_CONTRACT: dict[str, object] = {"inputs": {}, "outputs": {}}


def contracts_accepts(check: Callable[[], object]) -> bool:
    try:
        check()
    except (ValidationError, ValueError):
        return False
    return True


def condition_text(text: str) -> str:
    """Return a valid edge condition that is as long as ``text``."""
    frame = "output.a == ''"
    assert len(text) >= len(frame)
    return f"{frame[:-1]}{text[len(frame) :]}'"


def text_cases(limit: int | None, *, non_blank: bool) -> list[tuple[str, str, bool]]:
    cases: list[tuple[str, str, bool]] = []
    if limit is not None:
        cases += [
            (f"{limit}", "a" * limit, True),
            (f"{limit}+1", "a" * (limit + 1), False),
        ]
        cases += [
            (f"{limit} multibyte", "é" * limit, True),
            (f"{limit}+1 multibyte", "é" * (limit + 1), False),
        ]
    if non_blank:
        cases += [("empty", "", False), ("space tab", " \t", False), ("one", "a", True)]
        cases += [("newlines", "\r\n", False), ("blank then text", "  a", True)]
    return cases
