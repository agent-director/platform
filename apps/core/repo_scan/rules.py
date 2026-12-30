"""The scan rules: what each file says, and the lowest tier that follows from it.

Every list in this module is part of the rules. A change to one of them, or to how
it is applied, needs a new ``RULES_VERSION``.

Every pattern that runs on file content takes time in proportion to its length. The
deadline is checked between files, so no file may take long.
"""

import codecs
import json
import re
import time
import tomllib
from collections.abc import Callable, Iterable, Iterator
from contextlib import closing
from dataclasses import dataclass, field
from fnmatch import translate
from typing import Literal, TypedDict

from contracts.enums import RepoSurface
from repo_scan.tree import Entry, EntryKind, FileTree, ScanGap, TreeGap

RULES_VERSION = 1

MAX_PATHS = 200_000
MAX_FILE_BYTES = 256 * 1024
MAX_LOCK_FILE_BYTES = 4 * 1024 * 1024
"""For pnpm's lock file, which is YAML and often larger than any written by hand."""
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_SECONDS = 60

Tier = Literal["T0", "T1", "T2", "T3"]
CiMaturity = Literal["none", "basic", "gated"]
Maturity = Literal["none", "present"]


class Facts(TypedDict):
    """What the scan found, in the shape that the risk profile stores."""

    detected_surfaces: list[str]
    fan_in: None
    ci_maturity: CiMaturity
    flag_maturity: Maturity
    otel_maturity: Maturity


@dataclass(frozen=True, slots=True)
class ScanResult:
    """The facts of one scan and the lowest tier they allow."""

    facts: Facts
    floor_tier: Tier
    rules_version: int
    gaps: tuple[ScanGap, ...]

    @property
    def incomplete(self) -> bool:
        """Whether anything was left out. The floor is ``T3`` then."""
        return bool(self.gaps)


# --- Rules on paths -----------------------------------------------------------------

# A directory, or a file name up to its first dot: "auth/" and "auth.py" both count.
_SEGMENTS = {
    RepoSurface.auth: {
        "auth",
        "login",
        "session",
        "oidc",
        "oauth",
        "rbac",
        "permissions",
    },
    RepoSurface.payment: {
        "billing",
        "payment",
        "payments",
        "checkout",
        "invoice",
        "invoices",
    },
    RepoSurface.crypto_or_secrets: {"crypto", "secrets", "vault", "kms"},
}
_DIRECTORIES = {
    RepoSurface.db_migration: {"migrations", "alembic"},
    RepoSurface.iac: {"ansible", "playbooks"},
}


def _names(*patterns: str) -> re.Pattern[str]:
    return re.compile("|".join(translate(pattern) for pattern in patterns))


_FILE_NAMES = {
    RepoSurface.public_ingress: _names("fly.toml", "vercel.json", "netlify.toml"),
    RepoSurface.public_api_schema: _names(
        "openapi.*", "swagger.*", "*.graphql", "*.proto"
    ),
    RepoSurface.db_migration: _names("*.prisma"),
    RepoSurface.iac: _names(
        "*.tf",
        "chart.yaml",
        "kustomization.yaml",
        "kustomization.yml",
        "pulumi.*",
        "ansible.cfg",
        "playbook*.yml",
        "playbook*.yaml",
    ),
    RepoSurface.container_image: _names("dockerfile*", "containerfile*"),
}
_ENV_FILE = _names(".env", ".env[._-]*")
_ENV_EXAMPLE = re.compile(r"example|sample|template|dist")

# Only at the root, and only with exactly these upper and lower case letters: by
# default, these CI systems run no other file, and having CI lowers the floor.
_CI_FILE = re.compile(
    r"\.github/workflows/[^/]+\.ya?ml|\.gitlab-ci\.yml|Jenkinsfile|\.tekton/.+\.ya?ml",
    re.DOTALL,
)

# --- Rules on content ---------------------------------------------------------------

_YAML = _names("*.yaml", "*.yml")
_LOCK_FILE = _names("pnpm-lock.yaml", "*/pnpm-lock.yaml")

# At the start of a line or after a space or tab, not in "http://h/#a". Only these
# spaces and line breaks count in YAML: after a no-break space, "#" is plain text, and
# behind a lone carriage return the next line starts.
_COMMENT = re.compile(r"(?:\A|(?<=[ \t\n\r\x85\u2028\u2029]))#[^\n\r\x85\u2028\u2029]*")


def _without_sure_comments(text: str) -> str:
    # With a quote after it, the "#" can stand inside a string: {"a": "b #1", ...}. A
    # real comment with a quote in it then counts too, which only adds a finding.
    return _COMMENT.sub(
        lambda found: found[0] if '"' in found[0] or "'" in found[0] else "", text
    )


_INGRESS = re.compile(
    r"""(?<![\w-])(?:
        kind["']?[ \t]*:[ \t]*["']?(?:ingress|gateway|(?:http|grpc|tls|tcp|udp)?route|ingressroute(?:tcp|udp)?)(?![\w-])
        | type["']?[ \t]*:[ \t]*["']?loadbalancer(?![\w-])
        | tailscale\.com/funnel["']?[ \t]*:[ \t]*["']?true
        | allowfunnel
        | tailscale["', \t]+funnel
    )""",
    re.IGNORECASE | re.VERBOSE,
)

_SCHEMA = _names("*.sql", "*.prisma", "openapi.*", "swagger.*", "*.graphql")
# In snake and camel case, and as part of a longer name. The two short words need an
# edge on both sides: "user_ssn", "userSsn" and "ssnLast4", but not "classname".
_PERSONAL_DATA = re.compile(
    r"(?i:date_?of_?birth|birth_?date|passport|phone_?number|home_?address)"
    r"|(?<![A-Za-z0-9])(?i:ssn|iban)(?![a-z])"
    r"|(?<=[a-z0-9])(?:Ssn|SSN|Iban|IBAN)(?![a-z])"
)

_SECURITY_CHECK = re.compile(
    r"trivy|codeql|semgrep|gitleaks|dependency-review|osv-scanner|pip-audit",
    re.IGNORECASE,
)

# A "*/" that shares a character with another "/*" does not end the block: that "/*"
# could be the real start of a comment, and this one part of a string.
_GROOVY_BLOCK = re.compile(r"/\*.*?(?:(?<!/)\*/(?!\*)|\Z)", re.DOTALL)


def _without_possible_comments(path: str, text: str) -> str:
    # For _SECURITY_CHECK. What only looks like a comment goes too, such as the rest of
    # a line after "https://" in a Jenkinsfile or after a "#" in a string. That can miss
    # a check, which is better than to count one that a comment names.
    if path == "Jenkinsfile":
        # The rest of the line goes with a block, which can end inside a line comment.
        text = _GROOVY_BLOCK.sub("#", text).replace("//", "#")
    return re.sub(r"#[^\n\r]*", "", text)


# --- Rules on dependencies ----------------------------------------------------------


def _same(name: str) -> str:
    """Make one form of a name: PyPI treats ``-``, ``_`` and ``.`` alike, and a Go
    module can end in its major version, as in ``/v5``.
    """
    return re.sub(r"[-_.]+", "-", re.sub(r"/v[0-9]+$", "", name.lower()))


_DEPENDENCIES = {
    RepoSurface.auth: {
        _same(name)
        for name in (
            "authlib",
            "oauthlib",
            "passlib",
            "pyjwt",
            "python-jose",
            "jsonwebtoken",
            "next-auth",
            "passport",
            "github.com/golang-jwt/jwt",
            "golang.org/x/oauth2",
        )
    },
    RepoSurface.crypto_or_secrets: {
        _same(name)
        for name in (
            "cryptography",
            "hvac",
            "pycryptodome",
            "pynacl",
            "crypto-js",
            "node-forge",
            "tweetnacl",
            "ring",
            "github.com/hashicorp/vault/api",
            "golang.org/x/crypto",
        )
    },
}
_PAYMENT_DEPENDENCY = re.compile(
    # Not "paddlepaddle", which is a machine learning library.
    r"stripe|braintree|adyen|paypal|(?<![a-z0-9])paddle(?![a-z0-9])"
)
_FLAG_DEPENDENCY = re.compile("open-?feature|launchdarkly|unleash|flagsmith")
_OTEL_DEPENDENCY = re.compile("opentelemetry")

_MAX_DOTS = 100
_NAME = re.compile(r"@?[A-Za-z0-9][\w./-]*")


def _leading_name(text: str) -> Iterator[str]:
    """Read ``name>=1``, ``name[extra]`` and an alias such as ``npm:name@1``."""
    if match := _NAME.match(re.sub(r"^(?:npm|workspace):", "", text.strip())):
        yield match[0]


def _words(text: str) -> Iterator[str]:
    for match in _NAME.finditer(text):
        yield match[0]
        # "[dependencies.ring]" and "ring.workspace" name a package between dots.
        yield from match[0].split(".")


def _strings(value: object) -> Iterator[str]:
    for item in value if isinstance(value, list) else [value]:
        if isinstance(item, str):
            yield from _leading_name(item)


def _declared(document: object) -> Iterator[str]:
    """Find the names in every table or list of dependencies, at any depth."""
    waiting = [document]
    while waiting:
        node = waiting.pop()
        if isinstance(node, list):
            waiting.extend(node)
            continue
        if not isinstance(node, dict):
            continue
        for key, value in node.items():
            waiting.append(value)
            if not key.lower().endswith(
                ("dependencies", "dependency-groups", "requires")
            ):
                continue
            yield from _strings(value)
            if isinstance(value, dict):
                for name, wanted in value.items():
                    # In "dependency-groups", and above a list, stands the name of a
                    # group. But Poetry writes a list of tables for one package with
                    # several versions.
                    if not key.lower().endswith("groups") and (
                        not isinstance(wanted, list)
                        or any(isinstance(item, dict) for item in wanted)
                    ):
                        yield name
                    # Cargo and npm can give a package another name.
                    renamed = (
                        wanted.get("package") if isinstance(wanted, dict) else wanted
                    )
                    yield from _strings(renamed)


def _parse_toml(text: str) -> object:
    # tomllib walks from the top for each key, so many keys below one long dotted name
    # take seconds. Only a line feed ends a name: splitlines() would also break at
    # characters that TOML allows inside one. A long list on one line can end up here
    # as well, which only adds names.
    if any(line.count(".") > _MAX_DOTS for line in text.split("\n")):
        raise ValueError("a name with too many parts")
    return tomllib.loads(text)


def _from_document(parse: Callable[[str], object]) -> Callable[[str], Iterator[str]]:
    def names(text: str) -> Iterator[str]:
        try:
            document = parse(text)
        except (ValueError, RecursionError):
            # A broken or cut-off file: every word in it counts.
            return _words(text)
        return _declared(document)

    return names


def _from_requirements(text: str) -> Iterator[str]:
    for line in text.splitlines():
        yield from _leading_name(line)


def _from_go_mod(text: str) -> Iterator[str]:
    """Read the modules that are required, not those excluded or replaced."""
    block = ""
    for line in text.split("\n"):
        code, _, comment = line.partition("//")
        words = code.replace("(", " ( ").replace(")", " ) ").split()
        if words[:1] == [")"]:
            block = ""
        elif words[1:2] == ["("]:
            block = "" if words[2:3] == [")"] else words[0]
        else:
            if block:
                words.insert(0, block)
            # "// indirect" or "// indirect; more": needed by a dependency, not by this
            # repository. Go takes any other comment for plain text.
            note = comment.split()
            indirect = note == ["indirect"] or (note[:1] == ["indirect;"] and note[1:])
            if words[:1] == ["require"] and len(words) > 2 and not indirect:
                yield words[1].strip('"`')


_MANIFESTS = {
    "pyproject.toml": _from_document(_parse_toml),
    "cargo.toml": _from_document(_parse_toml),
    "package.json": _from_document(json.loads),
    "go.mod": _from_go_mod,
}


def _manifest_reader(path: str) -> Callable[[str], Iterator[str]] | None:
    *folders, name = path.split("/")
    # "dev-requirements.txt" and "requirements/base.txt" are common too.
    if name.endswith(".txt") and "requirements" in "/".join((*folders[-1:], name)):
        return _from_requirements
    return _MANIFESTS.get(name)


# UTF-32 first: its little-endian mark starts with that of UTF-16.
_ENCODINGS = (
    (codecs.BOM_UTF32_LE, "utf-32"),
    (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
)


def _decode(data: bytes) -> str:
    for mark, encoding in _ENCODINGS:
        if data.startswith(mark):
            return data.decode(encoding, "replace")
    return data.decode("utf-8-sig", "replace")


# --- The scan -----------------------------------------------------------------------


@dataclass(slots=True)
class _Findings:
    surfaces: set[RepoSurface] = field(default_factory=set)
    ci: CiMaturity = "none"
    flags: Maturity = "none"
    otel: Maturity = "none"

    def facts(self) -> Facts:
        return {
            "detected_surfaces": sorted(surface.value for surface in self.surfaces),
            "fan_in": None,
            "ci_maturity": self.ci,
            "flag_maturity": self.flags,
            "otel_maturity": self.otel,
        }


def scan(tree: FileTree) -> ScanResult:
    """Infer facts and a floor from the files of ``tree``.

    The rules are hints for an honest repository, not a barrier: whoever hides a
    payment module behind another name is not found out.
    """
    deadline = time.monotonic() + MAX_SECONDS
    found = _Findings()
    gaps: set[ScanGap] = set()
    # All paths first, so that the limits on content cost no fact that a path gives.
    to_read: list[Entry] = []
    try:
        with closing(tree.entries(deadline)) as entries:
            for count, entry in enumerate(entries):
                if count == MAX_PATHS:
                    raise TreeGap(ScanGap.TOO_MANY_PATHS)
                if time.monotonic() > deadline:
                    raise TreeGap(ScanGap.TOO_SLOW)
                _check_path(entry, found)
                if entry.kind is EntryKind.FILE and _is_read(entry.path):
                    to_read.append(entry)
    except TreeGap as gap:
        gaps.add(gap.reason)

    left = MAX_TOTAL_BYTES
    with tree.reader(deadline) as read:
        for entry in to_read:
            if time.monotonic() > deadline:
                gaps.add(ScanGap.TOO_SLOW)
                break
            if left == 0:
                gaps.add(ScanGap.TOO_MUCH_CONTENT)
                break
            allowed = (
                MAX_LOCK_FILE_BYTES
                if _LOCK_FILE.match(entry.path.lower())
                else MAX_FILE_BYTES
            )
            limit = min(allowed, left)
            try:
                data, whole = read(entry, limit)
            except TreeGap as gap:
                gaps.add(gap.reason)
                continue
            if not whole:
                gaps.add(
                    ScanGap.FILE_TOO_LARGE
                    if limit == allowed
                    else ScanGap.TOO_MUCH_CONTENT
                )
            left -= len(data)
            _check_content(entry.path, _decode(data), found)

    return ScanResult(
        facts=found.facts(),
        floor_tier=floor_tier(found.surfaces, found.ci, incomplete=bool(gaps)),
        rules_version=RULES_VERSION,
        gaps=tuple(sorted(gaps)),
    )


def floor_tier(
    surfaces: Iterable[RepoSurface], ci_maturity: CiMaturity, *, incomplete: bool
) -> Tier:
    """Return the highest tier that any finding asks for."""
    found = set(surfaces)
    sensitive = {RepoSurface.payment, RepoSurface.personal_data}
    if incomplete or (RepoSurface.auth in found and found & sensitive):
        return "T3"
    if found & {
        *sensitive,
        RepoSurface.auth,
        RepoSurface.crypto_or_secrets,
        RepoSurface.public_ingress,
    }:
        return "T2"
    if found & {
        RepoSurface.public_api_schema,
        RepoSurface.db_migration,
        RepoSurface.iac,
    }:
        return "T2" if ci_maturity == "none" else "T1"
    return "T0"


def _check_path(entry: Entry, found: _Findings) -> None:
    path = entry.path.lower()
    *directories, name = path.split("/")
    segments = {*directories, name.split(".", 1)[0]}
    if entry.kind is not EntryKind.FILE:
        # A link or a submodule can stand for a directory.
        directories.append(name)
    for surface, words in _SEGMENTS.items():
        if not words.isdisjoint(segments):
            found.surfaces.add(surface)
    for surface, words in _DIRECTORIES.items():
        if not words.isdisjoint(directories):
            found.surfaces.add(surface)
    for surface, names in _FILE_NAMES.items():
        if names.match(name):
            found.surfaces.add(surface)
    if _ENV_FILE.match(name) and not _ENV_EXAMPLE.search(name):
        found.surfaces.add(RepoSurface.crypto_or_secrets)
    if entry.kind is EntryKind.FILE and _CI_FILE.fullmatch(entry.path):
        found.surfaces.add(RepoSurface.ci_workflow)
        if found.ci == "none":
            found.ci = "basic"


def _is_schema(path: str) -> bool:
    *directories, name = path.split("/")
    return bool(
        _SCHEMA.match(name)
        or not _DIRECTORIES[RepoSurface.db_migration].isdisjoint(directories)
    )


def _is_read(path: str) -> bool:
    folded = path.lower()
    return bool(
        _YAML.match(folded)
        or _is_schema(folded)
        or _CI_FILE.fullmatch(path)
        or _manifest_reader(folded)
    )


def _check_content(path: str, text: str, found: _Findings) -> None:
    folded = path.lower()
    if _YAML.match(folded) and _INGRESS.search(_without_sure_comments(text)):
        found.surfaces.add(RepoSurface.public_ingress)
    if _is_schema(folded) and _PERSONAL_DATA.search(text):
        found.surfaces.add(RepoSurface.personal_data)
    if _CI_FILE.fullmatch(path) and _SECURITY_CHECK.search(
        _without_possible_comments(path, text)
    ):
        found.ci = "gated"
    if dependencies := _manifest_reader(folded):
        for dependency in dependencies(text):
            _check_dependency(_same(dependency), found)


def _check_dependency(name: str, found: _Findings) -> None:
    for surface, names in _DEPENDENCIES.items():
        if name in names:
            found.surfaces.add(surface)
    if _PAYMENT_DEPENDENCY.search(name):
        found.surfaces.add(RepoSurface.payment)
    if _FLAG_DEPENDENCY.search(name):
        found.flags = "present"
    if _OTEL_DEPENDENCY.search(name):
        found.otel = "present"
