"""The inventory of third-party images: what the platform runs and does not build."""

import argparse
import http.client
import json
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Collection, Hashable, Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, date, datetime
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, cast

import yaml
from typing_extensions import override

ROOT = Path(__file__).resolve().parents[2]
INVENTORY = ROOT / "charts/image-policy/files/third-party-images.yaml"
RENOVATE = ROOT / "renovate.json"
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
COMMIT = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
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

PROVENANCE = "https://slsa.dev/provenance/v1"
BUNDLE_TYPE = "application/vnd.dev.sigstore.bundle"
# A registry without the referrers API answers one of these.
NO_REFERRERS_API = (400, 404, 406)
NEXT_PAGE = re.compile(r'<([^<>]+)>\s*;\s*rel="?next"?\s*(?:[;,]|\Z)', re.IGNORECASE)
MAX_REFERRER_PAGES = 50
# How Renovate reads a tag by default: a version of dotted numbers and a variant.
DOCKER_VERSION = re.compile(r"v?([0-9]+(?:\.[0-9]+)*)(-.+)?")
DETAIL_LIMIT = 400
TOOL_TIMEOUT = 300

SIGNS = "upstream now signs"
REVIEW_DUE = "review due"
RETAGGED = "version was retagged"
VERIFICATION_FAILED = "verification failed"
COULD_NOT_CHECK = "could not check"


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


@dataclass(frozen=True)
class Publisher:
    repositories: tuple[str, ...]
    trust: Trust


@dataclass(frozen=True)
class Response:
    status: int
    headers: Mapping[str, str]  # with lowercase names
    body: bytes


@dataclass(frozen=True)
class Finding:
    image: str
    kind: str
    detail: str


Runner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]
Fetch = Callable[[str, Mapping[str, str]], Response]


class InventoryLoader(yaml.SafeLoader):
    """A YAML loader for plain data: PyYAML and Helm read anything else differently."""

    @override
    def compose_node(self, parent: yaml.Node | None, index: Any) -> yaml.Node:
        event = self.peek_event()
        line = f"line {event.start_mark.line + 1}"
        if isinstance(event, yaml.AliasEvent):
            raise InventoryError(f"{line}: write the value again, not an alias")
        if getattr(event, "tag", None) is not None:
            raise InventoryError(f"{line}: write the value without a tag")
        # PyYAML passes None, an int or a node as `index`, and always returns a node.
        # types-PyYAML before 6.0.12.20261223 says otherwise, so both are `Any` here.
        node: Any = super().compose_node(parent, index)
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


def load_yaml(text: str, name: str) -> object:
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
        return yaml.load(text, Loader=InventoryLoader)
    except (yaml.YAMLError, ValueError, RecursionError) as error:
        raise InventoryError(f"{name}: {' '.join(str(error).split())}") from error


def parse_inventory(text: str, name: str) -> list[Image]:
    entries = mapping(load_yaml(text, name), name, ("images",))["images"]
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


def parse_publishers(text: str, name: str) -> list[Publisher]:
    """Read the approved publishers: a trust block and the images it covers, each."""
    entries = mapping(load_yaml(text, name), name, ("publishers",))["publishers"]
    if not isinstance(entries, list) or not entries:
        raise InventoryError(f"{name}: publishers must be a non-empty list")
    publishers: list[Publisher] = []
    seen: set[str] = set()
    for index, entry in enumerate(cast("list[object]", entries)):
        where = f"{name}: publishers[{index}]"
        fields = mapping(entry, where, ("repositories", "trust"))
        listed = fields["repositories"]
        if not isinstance(listed, list) or not listed:
            raise InventoryError(f"{where}.repositories: must be a non-empty list")
        repositories = tuple(
            matching(
                item,
                REPOSITORY,
                f"{where}.repositories",
                "an exact image repository such as ghcr.io/owner/name",
            )
            for item in cast("list[object]", listed)
        )
        for repository in repositories:
            if repository in seen:
                raise InventoryError(f"{where}: repeats {repository}; list it once")
            seen.add(repository)
        publishers.append(
            Publisher(repositories, parse_trust(fields["trust"], f"{where}.trust"))
        )
    return publishers


def load_inventory(path: Path = INVENTORY) -> list[Image]:
    # Decoding the bytes keeps a carriage return, which is then refused.
    return parse_inventory(path.read_bytes().decode("utf-8"), path.name)


def one_line(text: str) -> str:
    """Escape control characters, so that an untrusted message stays on one line."""
    return "".join(
        char if char.isprintable() else char.encode("unicode_escape").decode("ascii")
        for char in text
    )


def run_tool(
    argv: Sequence[str], *, timeout: float = TOOL_TIMEOUT
) -> subprocess.CompletedProcess[str]:
    """Run a mise-pinned tool from the repository root without raising on failure."""
    try:
        return subprocess.run(
            ["mise", "exec", "--", *argv],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(
            argv, 124, "", f"timed out after {timeout:g}s"
        )


def output(runner: Runner, argv: Sequence[str], what: str) -> str:
    result = runner(argv)
    if result.returncode != 0:
        raise InventoryError(f"{what} failed: {result.stderr.strip()}")
    return result.stdout


def parse_json(text: str | bytes, what: str) -> object:
    try:
        return json.loads(text)
    except (ValueError, RecursionError) as error:
        raise InventoryError(f"{what} is not JSON") from error


def lookup(value: object, *keys: str) -> object:
    for key in keys:
        if not isinstance(value, dict):
            return None
        value = cast("dict[str, object]", value).get(key)
    return value


def as_list(value: object) -> list[object]:
    return cast("list[object]", value) if isinstance(value, list) else []


# --- Publisher evidence ------------------------------------------------------


def attestation_argv(repository: str, digest: str, trust: Verified) -> list[str]:
    ref = [] if trust.source_ref is None else ["--source-ref", trust.source_ref]
    return [
        "gh",
        "attestation",
        "verify",
        f"oci://{repository}@{digest}",
        "--repo",
        trust.repository,
        "--signer-workflow",
        trust.signer_workflow,
        *ref,
        "--deny-self-hosted-runners",
        "--predicate-type",
        PROVENANCE,
        "--format",
        "json",
    ]


def evidence_problem(
    result: object,
    repository: str,
    digest: str,
    trust: Verified,
    *,
    source_commit: str | None = None,
) -> str | None:
    """Why this result does not prove that the publisher built the image, or None.

    Every check looks at the same result: fields of different results must never add
    up to a pass.
    """
    statement = lookup(result, "verificationResult", "statement")
    certificate = lookup(result, "verificationResult", "signature", "certificate")
    names = {repository}
    if repository.startswith("docker.io/"):
        # The registry's own name, which GitHub's attest action asks publishers to use.
        names.add(f"index.{repository}")
    if not any(
        lookup(subject, "name") in names
        and lookup(subject, "digest", "sha256") == digest.removeprefix("sha256:")
        for subject in as_list(lookup(statement, "subject"))
    ):
        return "its subject is not this image"
    signer = lookup(certificate, "buildSignerURI")
    # gh does not compare the end of the workflow name.
    workflow = signer.partition("@")[0] if isinstance(signer, str) else signer
    for what, found, expected in (
        ("predicate type", lookup(statement, "predicateType"), PROVENANCE),
        (
            "source repository",
            lookup(certificate, "sourceRepositoryURI"),
            f"https://github.com/{trust.repository}",
        ),
        ("signer workflow", workflow, f"https://github.com/{trust.signer_workflow}"),
        ("trigger", lookup(certificate, "githubWorkflowTrigger"), trust.trigger),
    ):
        if found != expected:
            return f"its {what} is {found!r}, not {expected!r}"
    ref = lookup(certificate, "sourceRepositoryRef")
    if trust.source_ref_pattern is None:
        matches = ref == trust.source_ref
    else:
        matches = (
            isinstance(ref, str)
            and re.fullmatch(trust.source_ref_pattern, ref) is not None
        )
    if not matches:
        expected = trust.source_ref or trust.source_ref_pattern
        return f"its source ref is {ref!r}, not {expected!r}"
    if source_commit is not None:
        found_commit = lookup(certificate, "sourceRepositoryDigest")
        if found_commit != source_commit:
            return f"its source commit is {found_commit!r}, not {source_commit!r}"
    return None


def verify_evidence(
    repository: str,
    digest: str,
    trust: Verified,
    runner: Runner,
    *,
    source_commit: str | None = None,
) -> str:
    """Require one result that passes every check, and return its source ref."""
    image = f"{repository}@{digest}"
    what = f"{image}: gh attestation verify"
    text = output(runner, attestation_argv(repository, digest, trust), what)
    results = as_list(parse_json(text, f"{what}: the output"))
    if not results:
        raise InventoryError(f"{image}: gh found no attestation")
    problems: list[str] = []
    for result in results:
        problem = evidence_problem(
            result, repository, digest, trust, source_commit=source_commit
        )
        if problem is None:
            return str(
                lookup(
                    result,
                    "verificationResult",
                    "signature",
                    "certificate",
                    "sourceRepositoryRef",
                )
            )
        problems.append(problem)
    raise InventoryError(
        f"{image}: no attestation passes every check: {'; '.join(problems)}"
    )


def scan_gate(image: str, runner: Runner) -> None:
    script = str(ROOT / "tools/scripts/scan-images.sh")
    # An IMAGE_REF of the caller's environment would win over an argument.
    result = runner(["env", f"IMAGE_REF={image}", script, "scan-image"])
    print(result.stdout, result.stderr, sep="", end="", file=sys.stderr)
    if result.returncode != 0:
        raise InventoryError(f"{image}: the image scan failed or found a vulnerability")


def verify_publisher(
    image: str,
    file: Path,
    scan: bool,
    runner: Runner,
    *,
    source_commit: str | None = None,
) -> int:
    repository, _, digest = image.partition("@")
    if not (REPOSITORY.fullmatch(repository) and DIGEST.fullmatch(digest)):
        raise InventoryError(f"{image!r} is not <repository>@sha256:<digest>")
    if source_commit is not None and COMMIT.fullmatch(source_commit) is None:
        raise InventoryError(
            "--source-commit must be a 40- or 64-character lowercase hex commit id"
        )
    for publisher in parse_publishers(file.read_bytes().decode("utf-8"), file.name):
        if repository in publisher.repositories:
            trust = publisher.trust
            break
    else:
        raise InventoryError(f"{file.name}: no publisher lists {repository}")
    if isinstance(trust, Verified):
        ref = verify_evidence(
            repository, digest, trust, runner, source_commit=source_commit
        )
        answer = {
            "image": image,
            "status": "verified",
            "publisher": trust.repository,
            "source_ref": ref,
        }
        if source_commit is not None:
            answer["signer_workflow"] = trust.signer_workflow
            answer["source_commit"] = source_commit
        code = 0
    else:
        answer = {"image": image, "status": "exception", "reason": trust.reason}
        code = 3
    if scan:
        scan_gate(image, runner)
    print(json.dumps(answer))
    return code


# --- Registry ----------------------------------------------------------------


def crane_digest(runner: Runner, reference: str) -> str | None:
    """The digest of a tag; None only when the registry says that it has no such tag."""
    result = runner(["crane", "digest", reference])
    if result.returncode != 0:
        if "MANIFEST_UNKNOWN" in result.stderr:
            return None
        raise InventoryError(f"{reference}: {result.stderr.strip()}")
    digest = result.stdout.strip()
    if DIGEST.fullmatch(digest) is None:
        raise InventoryError(f"{reference}: crane printed no digest")
    return digest


def existing_digest(runner: Runner, reference: str) -> str:
    digest = crane_digest(runner, reference)
    if digest is None:
        raise InventoryError(f"{reference}: the registry has no such tag")
    return digest


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never follow redirects: requests may carry an Authorization header."""

    @override
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: http.client.HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        return None


HTTP_OPENER = urllib.request.build_opener(_NoRedirect)


def http_get(url: str, headers: Mapping[str, str]) -> Response:
    request = urllib.request.Request(url, headers=dict(headers))
    try:
        with HTTP_OPENER.open(request, timeout=30) as reply:
            names = {key.lower(): value for key, value in reply.headers.items()}
            return Response(reply.status, names, reply.read())
    except urllib.error.HTTPError as error:
        names = {key.lower(): value for key, value in error.headers.items()}
        return Response(error.code, names, b"")
    except (OSError, http.client.HTTPException) as error:
        raise InventoryError(f"{url}: {error}") from error


def anonymous_token(challenge: str, path: str, fetch: Fetch) -> str:
    fields = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
    realm = fields.get("realm", "")
    if not (challenge.lower().startswith("bearer ") and realm.startswith("https://")):
        raise InventoryError("the registry offers no anonymous token")
    query = {"service": fields.get("service", ""), "scope": f"repository:{path}:pull"}
    reply = fetch(f"{realm}?{urllib.parse.urlencode(query)}", {})
    if reply.status != 200:
        raise InventoryError(f"{realm}: HTTP {reply.status}")
    data = parse_json(reply.body, f"{realm}: the answer")
    token = lookup(data, "token") or lookup(data, "access_token")
    if not isinstance(token, str):
        raise InventoryError(f"{realm}: the answer holds no token")
    return token


def lists_bundle(reply: Response, url: str) -> bool:
    """Whether a page of referrers lists a Sigstore bundle; a malformed page is an error."""
    if reply.status != 200:
        raise InventoryError(f"{url}: HTTP {reply.status}")
    manifests = lookup(parse_json(reply.body, f"{url}: the answer"), "manifests")
    if not isinstance(manifests, list):
        raise InventoryError(f"{url}: the answer is not a list of referrers")
    malformed = False
    for manifest in cast("list[object]", manifests):
        # The type is optional, but every descriptor has a digest.
        kind = lookup(manifest, "artifactType")
        if isinstance(kind, str) and kind.startswith(BUNDLE_TYPE):
            return True
        if not isinstance(lookup(manifest, "digest"), str) or not (
            kind is None or isinstance(kind, str)
        ):
            malformed = True
    if malformed:
        raise InventoryError(f"{url}: the answer holds a malformed referrer")
    return False


def next_page(reply: Response, url: str) -> str | None:
    """The next page of a list, which must be on the same host: it gets the token."""
    link = reply.headers.get("link")
    if not link:
        return None
    match = NEXT_PAGE.search(link)
    if match is None:
        raise InventoryError(f"{url}: the link to the next page is unreadable")
    following = urllib.parse.urljoin(url, match[1])
    if urllib.parse.urlsplit(following)[:2] != urllib.parse.urlsplit(url)[:2]:
        raise InventoryError(f"{url}: the next page is on another host")
    return following


def has_bundle_referrer(repository: str, digest: str, fetch: Fetch) -> bool:
    """Whether the registry's referrers API lists a Sigstore bundle for the digest."""
    host, _, path = repository.partition("/")
    if host == "docker.io":
        host = "registry-1.docker.io"
        path = path if "/" in path else f"library/{path}"
    url = f"https://{host}/v2/{path}/referrers/{digest}"
    headers = {"Accept": "application/vnd.oci.image.index.v1+json"}
    reply = fetch(url, headers)
    if reply.status == 401:
        token = anonymous_token(reply.headers.get("www-authenticate", ""), path, fetch)
        headers["Authorization"] = f"Bearer {token}"
        reply = fetch(url, headers)
    if reply.status in NO_REFERRERS_API:
        return False
    for page in range(MAX_REFERRER_PAGES):
        if lists_bundle(reply, url):
            return True
        following = next_page(reply, url)
        if following is None:
            return False
        if page == MAX_REFERRER_PAGES - 1:
            break
        url = following
        reply = fetch(url, headers)
    raise InventoryError(f"{url}: the list has more than {MAX_REFERRER_PAGES} pages")


def renovate_versioning(repository: str) -> str | None:
    """The versioning that the last matching package rule of renovate.json sets."""
    rules = lookup(parse_json(RENOVATE.read_bytes(), RENOVATE.name), "packageRules")
    found: str | None = None
    for rule in as_list(rules):
        versioning = lookup(rule, "versioning")
        names = as_list(lookup(rule, "matchPackageNames"))
        if isinstance(versioning, str) and any(
            # As in Renovate, `*` does not match a slash.
            repository.count("/") == str(name).count("/")
            and fnmatchcase(repository, str(name))
            for name in names
        ):
            found = versioning
    return found


def version_key(
    tag: str, pinned: str, versioning: str | None
) -> tuple[int, ...] | None:
    """The order of a tag among the releases of the pinned form, or None if it is none."""
    if versioning is None:
        match, form = DOCKER_VERSION.fullmatch(tag), DOCKER_VERSION.fullmatch(pinned)
        if match is None or form is None:
            return None
        key = tuple(int(part) for part in match[1].split("."))
        same = len(key) == form[1].count(".") + 1 and match[2] == form[2]
        return key if same else None
    if not versioning.startswith("regex:"):
        raise InventoryError(f"{RENOVATE.name}: cannot order tags by {versioning}")
    # Python writes a named group as (?P<name>...).
    text = re.sub(r"\(\?<(?=[a-z])", "(?P<", versioning.removeprefix("regex:"))
    try:
        pattern = re.compile(text)
    except re.error as error:
        raise InventoryError(
            f"{RENOVATE.name}: cannot order tags by {versioning}"
        ) from error
    if set(pattern.groupindex) != {"major", "minor", "patch"}:
        raise InventoryError(f"{RENOVATE.name}: cannot order tags by {versioning}")
    match = pattern.search(tag)
    if match is None:
        return None
    return tuple(int(match[part]) for part in ("major", "minor", "patch"))


def newest_version(image: Image, runner: Runner) -> str:
    """The newest release in the tag list, by the version form that Renovate uses."""
    versioning = renovate_versioning(image.repository)
    listed = output(
        runner, ["crane", "ls", image.repository], f"{image.repository}: crane ls"
    )
    releases = [
        (key, tag)
        for tag in listed.split()
        if (key := version_key(tag, image.version, versioning)) is not None
    ]
    if not releases:
        raise InventoryError(
            f"{image.repository}: no tag has the form of {image.version}"
        )
    return max(releases)[1]


# --- Changed entries ---------------------------------------------------------


def git(directory: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=directory,
        capture_output=True,
        encoding="utf-8",
        check=False,
    )
    if result.returncode != 0:
        raise InventoryError(f"git {args[0]} failed: {result.stderr.strip()}")
    return result.stdout


def images_at(path: Path, ref: str) -> list[Image]:
    """The inventory at a commit; empty, so that all is checked, if it is unreadable."""
    commit = git(
        path.parent, "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}"
    ).strip()
    if not git(path.parent, "ls-tree", "--name-only", commit, "--", path.name):
        return []
    text = git(path.parent, "show", f"{commit}:./{path.name}")
    try:
        return parse_inventory(text, path.name)
    except InventoryError as error:
        print(
            f"image_inventory: checking every entry, because at {commit} "
            f"{one_line(str(error))}",
            file=sys.stderr,
        )
        return []


def check_changed(images: Sequence[Image], path: Path, ref: str, runner: Runner) -> int:
    """Look up new versions and digests, and verify new pins and claims."""
    before = images_at(path, ref)
    pins = {image.reference for image in before}
    claims = {(image.reference, image.trust) for image in before}
    problems: list[str] = []
    for image in images:
        try:
            if image.reference not in pins:
                tag = f"{image.repository}:{image.version}"
                digest = existing_digest(runner, tag)
                if digest != image.digest:
                    problems.append(f"{tag} is {digest}, not {image.digest}")
            if (
                isinstance(image.trust, Verified)
                and (image.reference, image.trust) not in claims
            ):
                verify_evidence(image.repository, image.digest, image.trust, runner)
        except InventoryError as error:
            problems.append(str(error))
    for problem in problems:
        print(f"image_inventory: {one_line(problem)}", file=sys.stderr)
    return 1 if problems else 0


# --- Weekly review -----------------------------------------------------------


def signing_evidence(
    image: Image, trust: Exemption, runner: Runner, fetch: Fetch
) -> str:
    """What shows that the publisher signs its newest image, or an empty text.

    An error is raised only when nothing was found, because then it could hide a
    signature.
    """
    tag = trust.probe_tag or newest_version(image, runner)
    probed = f"{image.repository}:{tag}"
    digest = existing_digest(runner, probed)
    errors: list[str] = []
    try:
        if has_bundle_referrer(image.repository, digest, fetch):
            return f"{probed} has a Sigstore bundle as a referrer of {digest}"
    except InventoryError as error:
        errors.append(str(error))
    name = digest.replace(":", "-")
    for signature in (name, f"{name}.sig"):
        try:
            if crane_digest(runner, f"{image.repository}:{signature}") is not None:
                return f"{probed} has the tag {signature}"
        except InventoryError as error:
            errors.append(str(error))
    if errors:
        raise InventoryError("; ".join(errors))
    return ""


def review_image(
    image: Image, today: date, runner: Runner, fetch: Fetch
) -> list[Finding]:
    findings: list[Finding] = []

    def report(kind: str, detail: str) -> None:
        findings.append(Finding(image.reference, kind, detail))

    tag = f"{image.repository}:{image.version}"
    try:
        digest = existing_digest(runner, tag)
        if digest != image.digest:
            report(RETAGGED, f"{tag} is now {digest}")
    except InventoryError as error:
        report(COULD_NOT_CHECK, str(error))
    if isinstance(image.trust, Verified):
        try:
            verify_evidence(image.repository, image.digest, image.trust, runner)
        except InventoryError as error:
            report(VERIFICATION_FAILED, str(error))
        return findings
    if image.trust.review_by < today:
        report(REVIEW_DUE, f"review_by was {image.trust.review_by}")
    try:
        evidence = signing_evidence(image, image.trust, runner, fetch)
        if evidence:
            report(SIGNS, evidence)
    except InventoryError as error:
        report(COULD_NOT_CHECK, str(error))
    return findings


def scan_counts(image: Image, runner: Runner) -> dict[str, int]:
    """The number of fixable CRITICAL and HIGH vulnerabilities of the pinned digest."""
    what = f"{image.name}: trivy image"
    command = (
        "trivy image --config trivy.yaml --skip-db-update --skip-java-db-update "
        "--scanners vuln --severity HIGH,CRITICAL --exit-code 0 --format json"
    )
    report = parse_json(
        output(runner, [*command.split(), image.name], what), f"{what}: the report"
    )
    if not isinstance(lookup(report, "SchemaVersion"), int):
        raise InventoryError(f"{what}: the output is not a Trivy report")
    severities = [
        lookup(item, "Severity")
        for result in as_list(lookup(report, "Results"))
        for item in as_list(lookup(result, "Vulnerabilities"))
        if lookup(item, "FixedVersion")
    ]
    return {name.lower(): severities.count(name) for name in ("CRITICAL", "HIGH")}


def code(text: str) -> str:
    """Untrusted text as a code span, in which GitHub renders no link or mention."""
    text = one_line(text).replace("`", "'")
    return f"`{text[:DETAIL_LIMIT]}{'...' if len(text) > DETAIL_LIMIT else ''}`"


def render_issue(
    findings: Sequence[Finding], images: Sequence[Mapping[str, object]]
) -> str:
    lines = [
        "The weekly review of the third-party images found entries that need a person.",
        "CONTRIBUTING.md says what each line means and what to do.",
    ]
    for name in dict.fromkeys(finding.image for finding in findings):
        lines += ["", f"### {code(name)}", ""]
        lines += [f"- {f.kind}: {code(f.detail)}" for f in findings if f.image == name]
    lines += [
        "",
        "### Fixable vulnerabilities",
        "",
        "For information only.",
        "",
        "| Image | CRITICAL | HIGH |",
        "| --- | --- | --- |",
    ]
    for image in images:
        counts = (
            COULD_NOT_CHECK if image[key] is None else image[key]
            for key in ("critical", "high")
        )
        lines.append(
            f"| {code(str(image['image']))} | {' | '.join(map(str, counts))} |"
        )
    return "\n".join(lines) + "\n"


def review(
    images: Sequence[Image],
    issue: Path | None,
    today: date,
    runner: Runner,
    fetch: Fetch,
) -> int:
    """Print what a person should look at; findings are the answer, not a failure."""
    db_error: str | None = None
    for flag in ("--download-db-only", "--download-java-db-only"):
        database = runner(["trivy", "image", "--config", "trivy.yaml", flag])
        if database.returncode != 0:
            db_error = f"the Trivy database download failed: {database.stderr.strip()}"
            break
    findings: list[Finding] = []
    scanned: list[dict[str, object]] = []
    for image in images:
        findings += review_image(image, today, runner, fetch)
        counts: Mapping[str, int | None] = {"critical": None, "high": None}
        try:
            if db_error is not None:
                raise InventoryError(db_error)
            counts = scan_counts(image, runner)
        except InventoryError as error:
            findings.append(Finding(image.reference, COULD_NOT_CHECK, str(error)))
        scanned.append({"image": image.reference, **counts})
    if issue is not None:
        issue.write_text(render_issue(findings, scanned), encoding="utf-8")
    report = {"findings": [asdict(finding) for finding in findings], "images": scanned}
    print(json.dumps(report, indent=2))
    return 0


# --- Commands ----------------------------------------------------------------


def check(path: Path, changed_since: str | None, runner: Runner) -> int:
    """Read the file and report that it is well formed; look up only changed entries."""
    images = load_inventory(path)
    print(f"{path.name}: {len(images)} entries are well formed")
    if changed_since is None:
        return 0
    return check_changed(images, path, changed_since, runner)


def main(
    argv: Sequence[str] | None = None,
    inventory: Path = INVENTORY,
    runner: Runner = run_tool,
    fetch: Fetch = http_get,
    today: date | None = None,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    checking = commands.add_parser(
        "check",
        help="exit 1 unless the inventory is well formed (no registry or chart is read)",
    )
    checking.add_argument(
        "--changed-since",
        metavar="REF",
        help="also look up each entry that differs from this commit",
    )
    verifying = commands.add_parser(
        "verify-publisher",
        help="exit 0 if an approved publisher built the image, 3 if it has an "
        "exception that a person must approve, and 1 otherwise",
    )
    verifying.add_argument("--image", required=True, metavar="REPOSITORY@DIGEST")
    verifying.add_argument("--publishers", required=True, type=Path, metavar="FILE")
    verifying.add_argument(
        "--source-commit",
        metavar="SHA",
        help="require the attestation to name this commit",
    )
    verifying.add_argument(
        "--scan", action="store_true", help="also run the image scan gate"
    )
    reviewing = commands.add_parser(
        "review-exceptions", help="print the entries that a person should look at"
    )
    reviewing.add_argument(
        "--issue", type=Path, metavar="FILE", help="also write the report as Markdown"
    )
    args = parser.parse_args(argv)
    try:
        if args.command == "verify-publisher":
            return verify_publisher(
                args.image,
                args.publishers,
                args.scan,
                runner,
                source_commit=args.source_commit,
            )
        if args.command == "review-exceptions":
            day_of_review = today or datetime.now(UTC).date()
            images = load_inventory(inventory)
            return review(images, args.issue, day_of_review, runner, fetch)
        return check(inventory, args.changed_since, runner)
    except (ValueError, OSError) as error:
        print(f"image_inventory: {one_line(str(error))}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
