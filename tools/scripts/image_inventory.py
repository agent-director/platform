"""The inventory of third-party images: what the platform runs and does not build."""

import argparse
import re
import sys
from collections.abc import Collection, Hashable, Sequence
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Any, cast

import yaml
from typing_extensions import override

ROOT = Path(__file__).resolve().parents[2]
INVENTORY = ROOT / "charts/image-policy/files/third-party-images.yaml"
FIRST_PARTY = "ghcr.io/agent-director/"
SCOPES = ("platform", "runtime", "test")
TRIGGERS = ("push", "release", "schedule", "workflow_dispatch")
QUOTING = frozenset("'\"\\")

# Anything but a newline and printable ASCII. U+0085, U+2028 and U+2029 end a YAML
# comment and look like nothing in an editor, so the file may not hold them.
FORBIDDEN_TEXT = re.compile(r"[^\n -~]")
# YAML drops the rest of a line after ` #`, so a reason would lose its end.
TRAILING_COMMENT = re.compile(r"^ *[^ #\n].* #", re.MULTILINE)
HOST = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+"
SEGMENT = r"[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*"
# No port: a port could hide a first-party name from the prefix test.
REPOSITORY = re.compile(rf"{HOST}(?:/{SEGMENT})+")
VERSION = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
GITHUB_REPOSITORY = r"[A-Za-z0-9][A-Za-z0-9-]*/(?!\.{1,2}(?:/|\Z))[A-Za-z0-9._-]+"
PUBLISHER = re.compile(GITHUB_REPOSITORY)
SIGNER_WORKFLOW = re.compile(
    rf"{GITHUB_REPOSITORY}/\.github/workflows/[A-Za-z0-9._-]+\.ya?ml"
)
SOURCE_REF = re.compile(r"refs/(?:heads|tags)(?:/[A-Za-z0-9_+@-][A-Za-z0-9._+@-]*)+")
# A tag pattern that is anchored, and holds only literal characters, `[.]`, `[+]` and
# classes such as `[0-9]+`: no group, alternation, wildcard or bare dot.
SOURCE_REF_PATTERN = re.compile(
    r"\^refs/tags/(?:[A-Za-z0-9_/@-]|\[[.+]\]|\[(?:0-9|a-z|A-Z)+\]\+?)+\$"
)
UPSTREAM = re.compile(r"https://[A-Za-z0-9.-]+/[A-Za-z0-9._~/#?=&%+-]+")
STR_TAG = "tag:yaml.org,2002:str"
# Text without quotes that Helm can read as a number or a boolean, such as 1e3 or y.
AMBIGUOUS = re.compile(r"[-+.]?[0-9][0-9A-Za-z_.+-]*|[yYnN]")


class InventoryError(ValueError):
    """The inventory is malformed; reported on one line, exit 1."""


@dataclass(frozen=True)
class Verified:
    repository: str
    signer_workflow: str
    trigger: str
    source_ref: str | None
    source_ref_pattern: str | None


@dataclass(frozen=True)
class Exemption:
    reason: str
    upstream: str | None
    probe_tag: str | None
    review_by: date


Trust = Verified | Exemption


@dataclass(frozen=True)
class Image:
    repository: str
    version: str
    digest: str
    scope: str
    trust: Trust
    note: str | None

    @property
    def name(self) -> str:
        return f"{self.repository}@{self.digest}"

    @property
    def reference(self) -> str:
        return f"{self.repository}:{self.version}@{self.digest}"


class InventoryLoader(yaml.SafeLoader):
    """A YAML loader for plain data: PyYAML and Helm read anything else differently."""

    @override
    def compose_node(self, parent: yaml.Node | None, index: int) -> yaml.Node | None:
        event = self.peek_event()
        line = f"line {event.start_mark.line + 1}"
        if isinstance(event, yaml.AliasEvent):
            raise InventoryError(f"{line}: write the value again, not an alias")
        if getattr(event, "tag", None) is not None:
            raise InventoryError(f"{line}: write the value without a tag")
        node = super().compose_node(parent, index)
        if (
            isinstance(node, yaml.ScalarNode)
            and node.style is None
            and node.tag == STR_TAG
            and AMBIGUOUS.fullmatch(node.value)
        ):
            raise InventoryError(
                f"{line}: put {node.value} in quotes, or write it as "
                "2027-06-30 if it is a date"
            )
        return node

    @override
    def construct_mapping(
        self, node: yaml.MappingNode, deep: bool = False
    ) -> dict[Hashable, Any]:
        seen: set[str] = set()
        for key_node, _ in node.value:
            line = f"line {key_node.start_mark.line + 1}"
            if not (isinstance(key_node, yaml.ScalarNode) and key_node.tag == STR_TAG):
                raise InventoryError(f"{line}: keys must be plain strings")
            if key_node.value in seen:
                raise InventoryError(f"{line}: repeats the key {key_node.value}")
            seen.add(key_node.value)
        return super().construct_mapping(node, deep)


def string(value: object, where: str) -> str:
    if not isinstance(value, str):
        raise InventoryError(
            f"{where}: must be a string; put a number such as 1.32 in quotes"
        )
    return value


def matching(value: object, pattern: re.Pattern[str], where: str, form: str) -> str:
    text = string(value, where)
    if pattern.fullmatch(text) is None:
        raise InventoryError(f"{where}: {text!r} is not {form}")
    return text


def sentence(value: object, where: str) -> str:
    text = string(value, where)
    if not (
        text.strip()
        and text.isascii()
        and text.isprintable()
        and QUOTING.isdisjoint(text)
    ):
        raise InventoryError(
            f"{where}: must be text of printable ASCII characters, without quotes or backslashes"
        )
    return text


def choice(value: object, options: Sequence[str], where: str) -> str:
    text = string(value, where)
    if text not in options:
        raise InventoryError(f"{where}: must be one of {', '.join(options)}")
    return text


def day(value: object, where: str) -> date:
    if isinstance(value, datetime) or not isinstance(value, date):
        raise InventoryError(f"{where}: write an unquoted date such as 2027-06-30")
    return value


def mapping(
    value: object,
    where: str,
    required: Collection[str],
    optional: Collection[str] = (),
) -> dict[str, object]:
    if not isinstance(value, dict):
        raise InventoryError(f"{where}: must be a mapping")
    fields = cast("dict[str, object]", value)
    missing = sorted(set(required) - fields.keys())
    if missing:
        raise InventoryError(f"{where}: missing {', '.join(missing)}")
    unknown = sorted(fields.keys() - set(required) - set(optional))
    if unknown:
        raise InventoryError(f"{where}: unknown key {', '.join(unknown)}")
    return fields


def parse_exemption(value: object, where: str) -> Exemption:
    fields = mapping(value, where, ("reason", "upstream", "probe_tag", "review_by"))
    upstream, probe_tag = fields["upstream"], fields["probe_tag"]
    return Exemption(
        reason=sentence(fields["reason"], f"{where}.reason"),
        upstream=None
        if upstream is None
        else matching(upstream, UPSTREAM, f"{where}.upstream", "an https URL or null"),
        probe_tag=None
        if probe_tag is None
        else matching(probe_tag, VERSION, f"{where}.probe_tag", "a tag name or null"),
        review_by=day(fields["review_by"], f"{where}.review_by"),
    )


def parse_verified(value: object, where: str) -> Verified:
    fields = mapping(
        value,
        where,
        ("repository", "signer_workflow", "trigger"),
        ("source_ref", "source_ref_pattern"),
    )
    if ("source_ref" in fields) == ("source_ref_pattern" in fields):
        raise InventoryError(
            f"{where}: give exactly one of source_ref and source_ref_pattern"
        )
    return Verified(
        repository=matching(
            fields["repository"],
            PUBLISHER,
            f"{where}.repository",
            "a GitHub repository such as owner/name",
        ),
        signer_workflow=matching(
            fields["signer_workflow"],
            SIGNER_WORKFLOW,
            f"{where}.signer_workflow",
            "a workflow such as owner/name/.github/workflows/release.yml",
        ),
        trigger=choice(fields["trigger"], TRIGGERS, f"{where}.trigger"),
        source_ref=matching(
            fields["source_ref"],
            SOURCE_REF,
            f"{where}.source_ref",
            "a branch or tag such as refs/heads/main",
        )
        if "source_ref" in fields
        else None,
        source_ref_pattern=matching(
            fields["source_ref_pattern"],
            SOURCE_REF_PATTERN,
            f"{where}.source_ref_pattern",
            "an anchored tag pattern such as ^refs/tags/v[0-9]+[.][0-9]+$",
        )
        if "source_ref_pattern" in fields
        else None,
    )


def parse_trust(value: object, where: str) -> Trust:
    kinds = mapping(value, where, (), ("verified", "exception"))
    if len(kinds) != 1:
        raise InventoryError(f"{where}: give exactly one of verified or exception")
    if "exception" in kinds:
        return parse_exemption(kinds["exception"], f"{where}.exception")
    return parse_verified(kinds["verified"], f"{where}.verified")


def parse_image(value: object, where: str) -> Image:
    fields = mapping(
        value,
        where,
        ("repository", "version", "digest", "scope", "trust"),
        ("note",),
    )
    repository = matching(
        fields["repository"],
        REPOSITORY,
        f"{where}.repository",
        "a lowercase registry host and path without a port, such as docker.io/library/nginx",
    )
    if repository.startswith(FIRST_PARTY):
        raise InventoryError(
            f"{where}.repository: images of {FIRST_PARTY} are built here and found "
            "by images.py; they have no entry"
        )
    scope = choice(fields["scope"], SCOPES, f"{where}.scope")
    note = fields.get("note")
    if (scope == "runtime") != (note is not None):
        raise InventoryError(
            f"{where}.note: scope runtime needs a note that names the controller "
            "that starts the image, and other scopes take none"
        )
    return Image(
        repository=repository,
        version=matching(
            fields["version"], VERSION, f"{where}.version", "a tag name such as 1.2.3"
        ),
        digest=matching(
            fields["digest"],
            DIGEST,
            f"{where}.digest",
            "sha256: followed by 64 lowercase hex digits",
        ),
        scope=scope,
        trust=parse_trust(fields["trust"], f"{where}.trust"),
        note=None if note is None else sentence(note, f"{where}.note"),
    )


def parse_inventory(text: str, name: str) -> list[Image]:
    forbidden = FORBIDDEN_TEXT.search(text)
    if forbidden is not None:
        line = text.count("\n", 0, forbidden.start()) + 1
        raise InventoryError(
            f"{name}: line {line} holds {forbidden[0]!r}; only printable ASCII is allowed"
        )
    comment = TRAILING_COMMENT.search(text)
    if comment is not None:
        line = text.count("\n", 0, comment.start()) + 1
        raise InventoryError(
            f"{name}: line {line} holds ' #', which starts a comment unless it is "
            "quoted; leave out the #, and write comments on their own line"
        )
    try:
        data = yaml.load(text, Loader=InventoryLoader)
    except (yaml.YAMLError, ValueError, RecursionError) as error:
        raise InventoryError(f"{name}: {' '.join(str(error).split())}") from error
    entries = mapping(data, name, ("images",))["images"]
    if not isinstance(entries, list) or not entries:
        raise InventoryError(f"{name}: images must be a non-empty list")
    images: list[Image] = []
    for index, entry in enumerate(cast("list[object]", entries)):
        parsed = parse_image(entry, f"{name}: images[{index}]")
        if any(parsed.name == image.name for image in images):
            raise InventoryError(
                f"{name}: images[{index}] repeats {parsed.name}; "
                "list each repository and digest once"
            )
        images.append(parsed)
    return images


def load_inventory(path: Path = INVENTORY) -> list[Image]:
    # Decoding the bytes keeps a carriage return, which is then refused.
    return parse_inventory(path.read_bytes().decode("utf-8"), path.name)


def one_line(text: str) -> str:
    """Escape control characters, so that an untrusted message stays on one line."""
    return "".join(
        char if char.isprintable() else char.encode("unicode_escape").decode("ascii")
        for char in text
    )


def check(path: Path) -> int:
    """Read the file and report that it is well formed; nothing is looked up."""
    images = load_inventory(path)
    print(f"{path.name}: {len(images)} entries are well formed")
    return 0


def main(argv: Sequence[str] | None = None, inventory: Path = INVENTORY) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser(
        "check",
        help="exit 1 unless the inventory is well formed (no registry or chart is read)",
    )
    parser.parse_args(argv)
    try:
        return check(inventory)
    except (ValueError, OSError) as error:
        print(f"image_inventory: {one_line(str(error))}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
