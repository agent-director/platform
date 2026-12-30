import codecs
import errno
import os
import shutil
import subprocess
import sys
import tempfile
import time
import zlib
from collections.abc import Callable, Generator, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, nullcontext
from functools import partial
from pathlib import Path
from typing import Any

import pytest

from contracts import RepoSurface
from repo_scan import (
    RULES_VERSION,
    BareRepoTree,
    DirectoryTree,
    Entry,
    EntryKind,
    ScanGap,
    ScanResult,
    TreeError,
    TreeGap,
    floor_tier,
    rules,
    scan,
    tree,
)

# Far above what anything here needs, because a git can need seconds to start on a busy
# machine. It only ends a wait that would never end.
HANG_LIMIT_S = 60


@pytest.fixture(autouse=True)
def _patient_git_checks(monkeypatch: pytest.MonkeyPatch) -> None:
    """The checks of git before a scan have a shorter limit of their own."""
    # Scaled, not replaced, so that a limit of zero in the code still fails the tests.
    monkeypatch.setattr(tree, "_PROBE_S", 6 * tree._PROBE_S)


GIT_ENV = {
    "PATH": os.environ["PATH"],
    "HOME": "/nonexistent",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": "/dev/null",
    "GIT_AUTHOR_NAME": "a",
    "GIT_AUTHOR_EMAIL": "a@example.test",
    "GIT_COMMITTER_NAME": "a",
    "GIT_COMMITTER_EMAIL": "a@example.test",
}


def git(cwd: Path, *args: str, stdin: bytes = b"") -> str:
    result = subprocess.run(
        # After a commit, git would start maintenance that changes the repository later.
        ["git", "-c", "maintenance.auto=false", *args],
        cwd=cwd,
        env=GIT_ENV,
        input=stdin,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr.decode()
    return result.stdout.decode().strip()


def write(root: Path, files: Mapping[str, str | bytes]) -> Path:
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode() if isinstance(content, str) else content)
    return root


def commit(root: Path) -> str:
    if not (root / ".git").exists():
        git(root, "init", "--quiet", "--initial-branch=main")
    git(root, "add", "--all", "--force")
    git(root, "commit", "--quiet", "--allow-empty", "--message=x")
    return git(root, "rev-parse", "HEAD")


def mirror(root: Path) -> Path:
    bare = root.parent / f"{root.name}.git"
    git(root.parent, "clone", "--quiet", "--mirror", str(root), str(bare))
    return bare


class FakeTree:
    """Files in memory, for the rules alone."""

    def __init__(
        self,
        files: Mapping[str, str | bytes],
        on_read: Callable[[], None] = lambda: None,
        kind: EntryKind = EntryKind.FILE,
    ) -> None:
        self.on_read = on_read
        self.kind = kind
        self.files = {
            name: content.encode() if isinstance(content, str) else content
            for name, content in files.items()
        }
        self.read: list[str] = []

    def entries(self, deadline: float) -> Generator[Entry]:
        del deadline
        for name in self.files:
            yield Entry(name, self.kind)

    def reader(self, deadline: float) -> AbstractContextManager[tree.Reader]:
        del deadline
        return nullcontext(self._read)

    def _read(self, entry: Entry, limit: int) -> tuple[bytes, bool]:
        self.read.append(entry.path)
        self.on_read()
        data = self.files[entry.path]
        return data[:limit], len(data) <= limit


def surfaces(files: Mapping[str, str | bytes]) -> list[str]:
    result = scan(FakeTree(files))
    assert result.gaps == ()
    return result.facts["detected_surfaces"]


# --- Facts --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("path", "content", "surface"),
    [
        ("src/auth/a.py", "", "auth"),
        ("src/AUTH/a.py", "", "auth"),
        ("src/login.tsx", "", "auth"),
        ("app/rbac/x", "", "auth"),
        ("src/billing/a.py", "", "payment"),
        ("Invoices/a", "", "payment"),
        ("src/kms/a.go", "", "crypto_or_secrets"),
        (".env", "", "crypto_or_secrets"),
        ("web/.env.production", "", "crypto_or_secrets"),
        ("web/.env-production", "", "crypto_or_secrets"),
        ("db/schema.sql", "create table p (ssn text)", "personal_data"),
        ("db/schema.sql", "create table p (user_ssn text)", "personal_data"),
        ("schema.prisma", "model A {\n  dateOfBirth DateTime\n}", "personal_data"),
        ("openapi.yaml", "phoneNumber:\n  type: string", "personal_data"),
        ("api/a.graphql", "type A { homeAddress: String }", "personal_data"),
        ("migrations/001.py", 'sa.Column("iban", sa.Text())', "personal_data"),
        ("k8s/a.yaml", "apiVersion: v1\nkind: Ingress\n", "public_ingress"),
        ("k8s/a.yml", "- kind: 'Route'\n", "public_ingress"),
        ("k8s/a.yaml", '{"kind": "Gateway"}', "public_ingress"),
        ("k8s/a.yaml", "kind: HTTPRoute", "public_ingress"),
        ("k8s/a.yaml", '{"a": "#", "kind": "Ingress"}', "public_ingress"),
        ("k8s/a.yaml", "{url: http://h/#a, kind: Ingress}", "public_ingress"),
        ("k8s/a.yaml", "kind: Ingress # c", "public_ingress"),
        ("k8s/a.yaml", "# c\rkind: Ingress\r", "public_ingress"),
        ("k8s/a.yaml", '{"a": "see #1", "kind": "Ingress"}', "public_ingress"),
        ("k8s/a.yaml", "{a: 'see #1', kind: Ingress}", "public_ingress"),
        ("k8s/a.yaml", "# c\u2028kind: Ingress", "public_ingress"),
        ("k8s/a.yaml", "{note: b\u00a0#c, kind: Ingress}", "public_ingress"),
        ("k8s/a.yaml", "{note: b\u3000#c, kind: Ingress}", "public_ingress"),
        ("k8s/a.yaml", "kind: IngressRoute", "public_ingress"),
        ("k8s/a.yaml", "kind: IngressRouteTCP", "public_ingress"),
        ("k8s/a.yaml", "kind: IngressRouteUDP", "public_ingress"),
        ("k8s/a.yaml", "kind: GRPCRoute", "public_ingress"),
        ("k8s/a.yaml", "kind: TLSRoute", "public_ingress"),
        ("k8s/a.yaml", "kind: TCPRoute", "public_ingress"),
        ("k8s/a.yaml", "kind: UDPRoute", "public_ingress"),
        ("k8s/a.yaml", 'args: ["tailscale", "funnel", "80"]', "public_ingress"),
        ("db/a.sql", "create table a (ssn4 text)", "personal_data"),
        ("k8s/a.yaml", "spec:\r\n  type: LoadBalancer\r\n", "public_ingress"),
        (
            "k8s/a.yaml",
            'metadata:\n  annotations:\n    tailscale.com/funnel: "true"',
            "public_ingress",
        ),
        ("a.yaml", "AllowFunnel: {}", "public_ingress"),
        ("a.yaml", "run: tailscale funnel 80", "public_ingress"),
        *(
            (f"src/{word}/a", "", surface.value)
            for surface, word in (
                *((RepoSurface.auth, w) for w in ("session", "oidc", "oauth")),
                (RepoSurface.auth, "permissions"),
                *((RepoSurface.payment, w) for w in ("payment", "payments")),
                *((RepoSurface.payment, w) for w in ("checkout", "invoice")),
                *((RepoSurface.crypto_or_secrets, w) for w in ("crypto", "secrets")),
                (RepoSurface.crypto_or_secrets, "vault"),
            )
        ),
        *(
            ("a.sql", f"{name} text", "personal_data")
            for name in (
                "SSN",
                "userSsn",
                "ssnLast4",
                "customer_iban",
                "phone_numbers",
                "userPhoneNumber",
                "phoneNumberVerified",
                "birthdate",
                "passports",
            )
        ),
        ("netlify.toml", "", "public_ingress"),
        ("schema.prisma", "", "db_migration"),
        ("a.graphql", "", "public_api_schema"),
        ("k/kustomization.yaml", "", "iac"),
        ("k/kustomization.yml", "", "iac"),
        ("playbook-web.yml", "", "iac"),
        ("playbook.yaml", "", "iac"),
        ("playbooks/web", "", "iac"),
        ("ansible.cfg", "", "iac"),
        ("fly.toml", "", "public_ingress"),
        ("web/vercel.json", "", "public_ingress"),
        ("api/openapi.json", "", "public_api_schema"),
        ("api/swagger.yaml", "", "public_api_schema"),
        ("api/a.proto", "", "public_api_schema"),
        ("db/migrations/001.sql", "", "db_migration"),
        ("alembic/env.py", "", "db_migration"),
        ("infra/main.tf", "", "iac"),
        ("charts/a/Chart.yaml", "", "iac"),
        ("Pulumi.prod.yaml", "", "iac"),
        ("ansible/hosts", "", "iac"),
        (".github/workflows/ci.yml", "", "ci_workflow"),
        (".github/workflows/ci.yaml", "", "ci_workflow"),
        (".tekton/a.yml", "", "ci_workflow"),
        (".gitlab-ci.yml", "", "ci_workflow"),
        ("Jenkinsfile", "", "ci_workflow"),
        (".tekton/a\nb.yaml", "", "ci_workflow"),
        (".tekton/push/build.yaml", "", "ci_workflow"),
        ("images/a/Dockerfile.dev", "", "container_image"),
        ("Containerfile", "", "container_image"),
    ],
)
def test_a_file_shows_its_surface(path: str, content: str, surface: str) -> None:
    assert surface in surfaces({path: content})


@pytest.mark.parametrize(
    ("path", "content"),
    [
        ("src/author.py", ""),
        ("src/authors/a.py", ""),
        (".env.example", ""),
        (".env.sample", ""),
        (".env.template", ""),
        (".env.dist", ""),
        (".envrc", ""),
        ("go.mod", "require (\n\tgolang.org/x/crypto v0.1.0 // indirect\n)"),
        ("go.mod", "require golang.org/x/crypto v0.1.0 // indirect; pinned"),
        ("go.mod", "require (\n//golang.org/x/crypto v0.1.0\n)"),
        ("go.mod", "exclude golang.org/x/crypto v0.1.0"),
        ("go.mod", "exclude (\n\tgolang.org/x/crypto v0.1.0\n)"),
        ("go.mod", "replace (\ngolang.org/x/crypto v0.2.0 => example.test/a v0.3.0\n)"),
        ("requirements.txt", "paddlepaddle==2.6\npaddleocr"),
        ("README.md", "kind: Ingress, ssn, stripe"),
        ("src/a.py", 'ssn = "stripe"'),
        ("k8s/a.yaml", "# kind: Ingress"),
        ("k8s/a.yaml", "a: 1\n  ## kind: Ingress"),
        ("k8s/a.yaml", "a: 1 # kind: Ingress"),
        ("k8s/a.yaml", "a: 1\u2028# kind: Ingress"),
        ("k8s/a.yaml", "a: 1\t# kind: Ingress"),
        ("k8s/a.yaml", "kind: IngressClass"),
        ("k8s/a.yaml", "someKind: Ingress\ntype: ClusterIP"),
        ("k8s/a.yaml", 'tailscale.com/funnel: "false"'),
        (
            "db/a.sql",
            "create table a (session_number text, classname text, ibanez text, guitarIbanez text)",
        ),
        ("pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages: {}"),
        ("sub/.github/workflows/ci.yml", ""),
        ("sub/.gitlab-ci.yml", ""),
        (".GitHub/Workflows/ci.yml", ""),
        (".github/workflows/README.md", ""),
        (".tekton/notes.txt", ""),
        ("JENKINSFILE", ""),
        ("migrations", ""),
        ("package.json", '{"name": "stripe-fan", "description": "passport"}'),
        ("package.json", '\ufeff{"name": "stripe-fan"}'),
        ("pyproject.toml", '[project]\nname = "cryptography-notes"'),
        ("requirements.txt", "# stripe\n-r stripe.txt\n"),
        ("pyproject.toml", '[project.optional-dependencies]\nstripe = ["requests"]'),
        ("pyproject.toml", "[project.optional-dependencies]\nstripe = []"),
        (
            "pyproject.toml",
            '[dependency-groups]\nt = ["pytest"]\nstripe = [{include-group = "t"}]',
        ),
        (
            "pyproject.toml",
            '[tool.uv.dependency-groups]\nstripe = {requires-python = ">=3.12"}',
        ),
    ],
)
def test_a_file_shows_nothing(path: str, content: str) -> None:
    assert surfaces({path: content}) == []


@pytest.mark.parametrize(
    ("path", "content", "surface"),
    [
        ("pyproject.toml", '[project]\ndependencies = ["PyJWT[crypto]>=2"]', "auth"),
        ("pyproject.toml", '[build-system]\nrequires = ["PyJWT"]', "auth"),
        # A name with too many parts to parse quickly, so every word counts. The
        # line separator inside it does not end the line.
        (
            "pyproject.toml",
            f"[tool.x]\nstripe = 1\n[{'a.' * 60}'\u2028'{'.a' * 60}]\n",
            "payment",
        ),
        (
            "pyproject.toml",
            '[project.optional-dependencies]\npay = ["stripe"]',
            "payment",
        ),
        (
            "pyproject.toml",
            '[dependency-groups]\ndev = ["PyNaCl"]',
            "crypto_or_secrets",
        ),
        (
            "pyproject.toml",
            '[tool.poetry.group.dev.dependencies]\npython_jose = "^3"',
            "auth",
        ),
        (
            "pyproject.toml",
            'tool.poetry.dependencies.stripe = [{version = "1"}, {version = "2"}]',
            "payment",
        ),
        ("requirements.txt", "requests\n  Authlib == 1.3 \n", "auth"),
        ("requirements-dev.txt", "hvac>=2", "crypto_or_secrets"),
        ("api/dev-requirements.txt", "stripe", "payment"),
        ("api/requirements/base.txt", "stripe", "payment"),
        ("package.json", '{"dependencies": {"next-auth": "^5"}}', "auth"),
        (
            "web/package.json",
            '{"devDependencies": {"@stripe/stripe-js": "1"}}',
            "payment",
        ),
        ("package.json", '{"dependencies": {"p": "npm:passport@1"}}', "auth"),
        ("package.json", '\ufeff{"dependencies": {"passport": "1"}}', "auth"),
        ("go.mod", "require (\n\tgolang.org/x/oauth2 v0.1.0\n)", "auth"),
        ("go.mod", "require(\ngolang.org/x/oauth2 v0.1.0 // pinned\n)", "auth"),
        ("go.mod", "require golang.org/x/oauth2 v0.1.0 // indirectly used", "auth"),
        ("go.mod", "require golang.org/x/oauth2 v0.1.0 // indirect use", "auth"),
        ("go.mod", "exclude ()\nrequire golang.org/x/oauth2 v0.1.0", "auth"),
        ("package.json", '{"dependencies": {"p": "workspace:stripe@*"}}', "payment"),
        (
            "go.mod",
            "exclude (\na.test/b v0.1.0\n)\nrequire golang.org/x/oauth2 v0.1.0",
            "auth",
        ),
        ("go.mod", "require github.com/golang-jwt/jwt/v5 v5.0.0", "auth"),
        ("go.mod", "require golang.org/x/crypto v0.1.0", "crypto_or_secrets"),
        (
            "go.mod",
            "require github.com/hashicorp/vault/api v1.0.0",
            "crypto_or_secrets",
        ),
        ("go.mod", "require github.com/stripe/stripe-go/v80 v80.0.0", "payment"),
        ("go.mod", 'require "golang.org/x/oauth2" v0.1.0', "auth"),
        ("Cargo.toml", '[dependencies]\nring = "1"', "crypto_or_secrets"),
        (
            "Cargo.toml",
            '[target.x.dependencies]\np = { package = "adyen-rs" }',
            "payment",
        ),
        *(
            ("requirements.txt", name, "payment")
            for name in ("braintree", "paypalrestsdk", "paddle-billing")
        ),
        # Broken manifests: every word counts, also between dots.
        *(
            (name, f"{'.' * 101 if dots else '='}\n{content}", surface)
            for dots in (True, False)
            for name, content, surface in (
                (
                    "Cargo.toml",
                    '[dependencies.ring]\nversion = "1"',
                    "crypto_or_secrets",
                ),
                (
                    "Cargo.toml",
                    "[dependencies]\nring.workspace = 1",
                    "crypto_or_secrets",
                ),
                ("pyproject.toml", "[tool.poetry.dependencies.pyjwt]", "auth"),
            )
        ),
        ("package.json", '{"dependencies": {"stripe": ', "payment"),
        ("pyproject.toml", '<<<<<<<\ndependencies = ["authlib"]', "auth"),
        ("package.json", "[" * 100_000 + '"stripe"', "payment"),
        ("pyproject.toml", "a = " + "9" * 5000 + "\nstripe = 1", "payment"),
    ],
)
def test_a_dependency_shows_its_surface(path: str, content: str, surface: str) -> None:
    assert surface in surfaces({path: content})


@pytest.mark.parametrize("kind", [EntryKind.LINK, EntryKind.SUBMODULE])
def test_a_link_or_submodule_counts_as_a_folder_but_not_as_ci(kind: EntryKind) -> None:
    def look(*paths: str) -> ScanResult:
        files = FakeTree(dict.fromkeys(paths, "kind: Ingress"), kind=kind)
        result = scan(files)
        assert files.read == []
        return result

    assert look("db/migrations").facts["detected_surfaces"] == ["db_migration"]
    assert look("ansible").facts["detected_surfaces"] == ["iac"]
    for path in (".github/workflows/ci.yml", ".gitlab-ci.yml", "Jenkinsfile"):
        result = look(path, "a.proto")
        assert result.facts["ci_maturity"] == "none"
        # With CI it would be T1.
        assert result.floor_tier == "T2"


def test_every_surface_can_be_found() -> None:
    found = surfaces(
        {
            "auth/a": "",
            "billing/a": "",
            "kms/a": "",
            "a.sql": "ssn",
            "fly.toml": "",
            "a.proto": "",
            "alembic/a": "",
            "a.tf": "",
            "Jenkinsfile": "",
            "Dockerfile": "",
        }
    )
    assert found == sorted(surface.value for surface in RepoSurface)


def test_ci_maturity() -> None:
    workflow = ".github/workflows/ci.yml"
    ci = {
        name: scan(FakeTree({name: content})).facts["ci_maturity"]
        for name, content in {
            "deploy/values.yaml": "scanner: trivy",
            workflow: "run: make test # we don't run 'trivy' yet",
            "Jenkinsfile": "sh 'trivy fs .'",
        }.items()
    }
    assert ci == {
        "deploy/values.yaml": "none",
        workflow: "basic",
        "Jenkinsfile": "gated",
    }
    both = {workflow: "uses: github/codeql-action", ".gitlab-ci.yml": "make"}
    assert scan(FakeTree(both)).facts["ci_maturity"] == "gated"


@pytest.mark.parametrize(
    "check",
    [
        "trivy",
        "codeql",
        "semgrep",
        "gitleaks",
        "dependency-review",
        "osv-scanner",
        "pip-audit",
    ],
)
def test_every_security_check_counts(check: str) -> None:
    facts = scan(FakeTree({".gitlab-ci.yml": f"script: {check} ."})).facts
    assert facts["ci_maturity"] == "gated"


@pytest.mark.parametrize(
    ("surface", "names"),
    [
        (
            "auth",
            "authlib oauthlib passlib pyjwt python-jose jsonwebtoken next-auth passport",
        ),
        (
            "crypto_or_secrets",
            "cryptography hvac pycryptodome pynacl crypto-js node-forge tweetnacl ring",
        ),
        ("payment", "stripe braintree adyen paypal paddle"),
    ],
)
def test_every_dependency_counts(surface: str, names: str) -> None:
    for name in names.split():
        assert surfaces({"requirements.txt": name}) == [surface], name


@pytest.mark.parametrize(
    "name", ["openfeature", "open-feature", "launchdarkly", "unleash", "flagsmith"]
)
def test_every_flag_library_counts(name: str) -> None:
    facts = scan(FakeTree({"requirements.txt": f"{name}-client"})).facts
    assert facts["flag_maturity"] == "present"


@pytest.mark.parametrize(
    ("content", "maturity"),
    [
        ("sh 'make' // then trivy", "basic"),
        ("/* semgrep\n later */ sh 'make'", "basic"),
        ("sh 'make' /* trivy", "basic"),
        ("# trivy\nsh 'make'", "basic"),
        # Something in a string looks like the start or the end of a comment.
        ("git 'https://h/a' /* first\n trivy */\nsh 'make'", "basic"),
        ("sh 'grep a #' /* first\n trivy */\nsh 'make'", "basic"),
        ("x = '/*' // '*/' trivy", "basic"),
        ("x = '/*' /*/\n trivy */", "basic"),
        ("x = '/*' + 2 */* first\n trivy */ 3", "basic"),
        ("//* a */ trivy", "basic"),
        ("// first\nsh 'trivy fs .'", "gated"),
        ("/* a */\nsh 'trivy fs .' /* b */", "gated"),
        ("/** a **/\nsh 'trivy fs .'", "gated"),
    ],
)
def test_a_comment_in_a_jenkinsfile_is_no_security_check(
    content: str, maturity: str
) -> None:
    facts = scan(FakeTree({"Jenkinsfile": content})).facts
    assert facts["ci_maturity"] == maturity


def test_flags_and_telemetry() -> None:
    files = {"requirements.txt": "openfeature-sdk\nopentelemetry-sdk"}
    facts = scan(FakeTree(files)).facts
    assert (facts["flag_maturity"], facts["otel_maturity"]) == ("present", "present")


def test_an_empty_tree_has_every_fact() -> None:
    assert scan(FakeTree({})).facts == {
        "detected_surfaces": [],
        "fan_in": None,
        "ci_maturity": "none",
        "flag_maturity": "none",
        "otel_maturity": "none",
    }


def test_invalid_text_does_not_hide_what_follows() -> None:
    assert surfaces({"a.yaml": b"\xff\x00\xc3\nkind: Ingress"}) == ["public_ingress"]
    # Cut off in the middle of a character.
    cut = codecs.BOM_UTF16_LE + "kind: Ingress\n".encode("utf-16-le") + b"a"
    assert surfaces({"a.yaml": cut}) == ["public_ingress"]


@pytest.mark.parametrize(
    ("mark", "encoding"),
    [
        (codecs.BOM_UTF16_LE, "utf-16-le"),
        (codecs.BOM_UTF16_BE, "utf-16-be"),
        (codecs.BOM_UTF32_LE, "utf-32-le"),
        (codecs.BOM_UTF32_BE, "utf-32-be"),
    ],
)
def test_other_encodings_are_read(mark: bytes, encoding: str) -> None:
    data = mark + "kind: Ingress".encode(encoding)
    assert surfaces({"a.yaml": data}) == ["public_ingress"]


@pytest.mark.parametrize(
    "text",
    [
        # Many keys below a name with as many parts as are still parsed.
        "[" + "a." * 99 + "a]\n" + "".join(f"k{n}=1\n" for n in range(25_000)),
        "[" + "a." * 99 + "a]\n" + "".join(f"{'b.' * 99}k{n}=1\n" for n in range(1200)),
        "kind " * 50_000,
        "kind:" + " " * 250_000,
        "tailscale " * 25_000,
        "a." * 125_000,
        "- " * 125_000,
        "a#" * 125_000,
        "kind#" * 50_000,
        "/*" * 125_000,
        "/* */" * 50_000,
        "/*/" * 83_000,
        "\n" * 250_000,
        "birth_" * 40_000,
        "@" * 250_000,
    ],
    ids=lambda text: repr(text[:12]),
)
def test_no_content_makes_a_rule_slow(text: str) -> None:
    # The time that this thread computes. Waiting for a processor does not count.
    started = time.thread_time()
    names = ("a.yaml", "a.sql", "package.json", "pyproject.toml", "go.mod")
    for name in (*names, "requirements.txt"):
        rules._check_content(name, text, rules._Findings())
    for name in (".gitlab-ci.yml", "Jenkinsfile"):
        rules._check_content(name, text, rules._Findings())
    # Far above the second it takes, and far below what a quadratic rule would.
    assert time.thread_time() - started < 20


def test_a_long_line_does_not_use_up_memory() -> None:
    """In a process of its own, whose peak no other test has raised."""
    script = """
import resource, sys
from repo_scan import rules

def peak():
    used = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return used if sys.platform == "darwin" else used * 1024

before = peak()
for line in ("a", "kind ", "a#", "/*"):
    text = (line * rules.MAX_FILE_BYTES)[: rules.MAX_FILE_BYTES]
    for name in ("a.yaml", "Jenkinsfile", "a.sql", "requirements.txt") * 10:
        rules._check_content(name, text, rules._Findings())
print(peak() - before)
"""
    result = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, check=True, text=True
    )
    assert int(result.stdout) < 100 * 1024 * 1024


# --- Floor --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("found", "ci", "floor"),
    [
        ([], "none", "T0"),
        (["ci_workflow", "container_image"], "basic", "T0"),
        (["public_api_schema"], "basic", "T1"),
        (["db_migration"], "gated", "T1"),
        (["iac"], "basic", "T1"),
        (["iac"], "none", "T2"),
        (["payment"], "gated", "T2"),
        (["personal_data"], "gated", "T2"),
        (["auth"], "gated", "T2"),
        (["crypto_or_secrets"], "gated", "T2"),
        (["public_ingress"], "gated", "T2"),
        (["payment", "personal_data"], "gated", "T2"),
        (["auth", "crypto_or_secrets", "public_ingress"], "none", "T2"),
        (["auth", "payment"], "gated", "T3"),
        (["auth", "personal_data"], "gated", "T3"),
    ],
)
def test_floor(found: list[str], ci: rules.CiMaturity, floor: str) -> None:
    kinds = [RepoSurface(name) for name in found]
    assert floor_tier(kinds, ci, incomplete=False) == floor
    assert floor_tier(kinds, ci, incomplete=True) == "T3"


# --- Limits -------------------------------------------------------------------------


def assert_incomplete(result: ScanResult, *gaps: ScanGap) -> None:
    assert result.gaps == gaps
    assert result.incomplete
    assert result.floor_tier == "T3"


def test_a_complete_scan_says_so() -> None:
    result = scan(FakeTree({"a": ""}))
    assert (result.gaps, result.incomplete) == ((), False)
    assert (result.floor_tier, result.rules_version) == ("T0", RULES_VERSION)


def test_too_many_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rules, "MAX_PATHS", 2)
    assert scan(FakeTree({"a": "", "b": ""})).gaps == ()
    assert_incomplete(
        scan(FakeTree({"a": "", "b": "", "auth": ""})), ScanGap.TOO_MANY_PATHS
    )


def test_a_large_file_is_read_up_to_the_limit() -> None:
    start = b"kind: Ingress\n"
    room = rules.MAX_FILE_BYTES - len(start)
    assert scan(FakeTree({"a.yaml": start + b" " * room})).gaps == ()
    result = scan(FakeTree({"a.yaml": start + b" " * (room + 1)}))
    assert_incomplete(result, ScanGap.FILE_TOO_LARGE)
    assert result.facts["detected_surfaces"] == ["public_ingress"]


def test_a_large_file_that_no_rule_reads_does_not_matter() -> None:
    big = b" " * (rules.MAX_FILE_BYTES + 1)
    files = FakeTree({"video.mp4": big})
    assert scan(files).gaps == ()
    assert files.read == []


@pytest.mark.parametrize(
    "path", ["pnpm-lock.yaml", "web/pnpm-lock.yaml", "PNPM-Lock.yaml"]
)
def test_a_lock_file_may_be_larger_and_is_read_to_its_end(path: str) -> None:
    def lock(size: int, end: bytes = b"") -> FakeTree:
        start = b"lockfileVersion: '9.0'\n"
        fill = b" " * (size - len(start) - len(end))
        return FakeTree({path: start + fill + end})

    assert scan(lock(rules.MAX_LOCK_FILE_BYTES)).gaps == ()
    hidden = scan(lock(rules.MAX_LOCK_FILE_BYTES, b"\n---\nkind: Ingress"))
    assert (hidden.floor_tier, hidden.gaps) == ("T2", ())
    too_large = scan(lock(rules.MAX_LOCK_FILE_BYTES + 1))
    assert_incomplete(too_large, ScanGap.FILE_TOO_LARGE)


def test_several_gaps_have_a_fixed_order(tmp_path: Path) -> None:
    root = write(tmp_path / "r", {"a.yaml": " " * (rules.MAX_FILE_BYTES + 1)})
    os.mkfifo(root / "b.yaml")
    result = scan(DirectoryTree(root))
    assert_incomplete(result, ScanGap.FILE_TOO_LARGE, ScanGap.UNREADABLE)


def test_too_much_content(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(rules, "MAX_TOTAL_BYTES", 10)
    exact = {"a.yaml": " " * 6, "b.yaml": " " * 4}
    assert scan(FakeTree(exact)).gaps == ()
    result = scan(FakeTree({**exact, "c.yaml": "", "auth/x": ""}))
    assert_incomplete(result, ScanGap.TOO_MUCH_CONTENT)
    assert result.facts["detected_surfaces"] == ["auth"]
    cut = scan(FakeTree({"a.yaml": " " * 11}))
    assert_incomplete(cut, ScanGap.TOO_MUCH_CONTENT)


def test_too_slow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    commit(write(tmp_path / "r", {"a.yaml": "kind: Ingress"}))
    monkeypatch.setattr(rules, "MAX_SECONDS", -1)
    for slow in (
        FakeTree({"a": ""}),
        DirectoryTree(tmp_path / "r"),
        BareRepoTree(tmp_path / "r/.git"),
    ):
        assert_incomplete(scan(slow), ScanGap.TOO_SLOW)


def test_git_is_stopped_at_the_deadline(tmp_path: Path) -> None:
    """A tree of trees without a file keeps git busy and prints nothing."""
    root = write(tmp_path / "r", {})
    root.mkdir()
    commit(root)
    below = git(root, "mktree")
    for _ in range(12):
        lines = "".join(f"040000 tree {below}\td{n}\n" for n in range(10))
        below = git(root, "mktree", stdin=lines.encode())
    bomb = git(root, "commit-tree", "-m", "x", below)
    source = BareRepoTree(root / ".git", bomb)
    started = time.monotonic()
    with pytest.raises(TreeGap) as error:
        list(source.entries(started + 1))
    assert error.value.reason is ScanGap.TOO_SLOW
    assert time.monotonic() - started < HANG_LIMIT_S


@pytest.mark.parametrize("kind", ["commit", "checkout", "folder"])
def test_nothing_is_left_behind_when_there_are_too_many_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    root = write(tmp_path / "r", {f"a/{n}.yaml": "" for n in range(5)})
    if kind != "folder":
        commit(root)
    source = BareRepoTree(root / ".git") if kind == "commit" else DirectoryTree(root)
    started: list[tree._Git] = []
    real_git = tree._Git

    def record(git_dir: Path, *args: str, **kwargs: Any) -> tree._Git:
        # Whatever listed the paths has to be gone before the files are read.
        assert all(earlier.stdout.closed for earlier in started)
        started.append(real_git(git_dir, *args, **kwargs))
        return started[-1]

    monkeypatch.setattr(tree, "_Git", record)
    monkeypatch.setattr(rules, "MAX_PATHS", 2)
    temporary = tmp_path / "temporary"
    temporary.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temporary))
    before = len(os.listdir("/dev/fd"))
    assert_incomplete(scan(source), ScanGap.TOO_MANY_PATHS)
    assert len(os.listdir("/dev/fd")) == before
    assert list(temporary.iterdir()) == []
    assert all(process._process.poll() is not None for process in started)


def test_listing_limits(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    commit(write(tmp_path / "r", {"a" * 100: "", "b" * 100: ""}))
    bare = BareRepoTree(tmp_path / "r/.git")
    monkeypatch.setattr(tree, "MAX_LISTING_BYTES", 200)
    assert_incomplete(scan(bare), ScanGap.TOO_MANY_PATHS)


def test_the_walk_checks_its_deadline_and_the_size_of_its_listing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(TreeGap) as error:
        list(DirectoryTree(tmp_path).entries(0))
    assert error.value.reason is ScanGap.TOO_SLOW
    for name in ("a", "b", "c"):
        (tmp_path / name / name).mkdir(parents=True)
    with pytest.raises(TreeGap) as error:
        list(DirectoryTree(tmp_path).entries(0))
    assert error.value.reason is ScanGap.TOO_SLOW
    assert scan(DirectoryTree(tmp_path)).gaps == ()
    monkeypatch.setattr(tree, "MAX_LISTING_BYTES", 5 * tree._ITEM_BYTES)
    assert_incomplete(scan(DirectoryTree(tmp_path)), ScanGap.TOO_MANY_PATHS)


def test_reading_stops_at_the_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [0.0]
    monkeypatch.setattr(time, "monotonic", lambda: clock[0])

    def wait() -> None:
        clock[0] += 40

    files = FakeTree({"a.yaml": "", "b.yaml": "", "c.yaml": ""}, on_read=wait)
    assert_incomplete(scan(files), ScanGap.TOO_SLOW)
    assert files.read == ["a.yaml", "b.yaml"]


# --- Trees --------------------------------------------------------------------------

MIXED: dict[str, str | bytes] = {
    "src/login/a.py": "",
    "k8s/a.yaml": "kind: Ingress",
    "k8s/empty.yaml": "",
    "k8s/last.yaml": "type: LoadBalancer",
    "db/migrations/1.sql": b"\xff ssn",
    "package.json": '{"dependencies": {"stripe": "1", "unleash-client": "1"}}',
    ".github/workflows/ci.yml": "run: semgrep ci",
    "name with\nline break.yaml": "a: 1",
    "café.yaml": "a: 1",
}


def test_every_way_to_read_a_repository_finds_the_same(tmp_path: Path) -> None:
    root = write(tmp_path / "r", MIXED)
    (root / "k8s/a.yaml").chmod(0o755)
    walked = scan(DirectoryTree(root))
    head = commit(root)
    checkout = scan(DirectoryTree(root))
    bare = BareRepoTree(mirror(root))
    assert bare.commit == head
    assert walked == checkout == scan(bare) == scan(FakeTree(MIXED))
    assert walked.floor_tier == "T3"
    assert walked.gaps == ()
    assert set(walked.facts["detected_surfaces"]) == {
        "auth",
        "payment",
        "personal_data",
        "public_ingress",
        "db_migration",
        "ci_workflow",
    }


def test_a_large_file_ends_in_the_same_result(tmp_path: Path) -> None:
    big = b" " * rules.MAX_FILE_BYTES + b"\nkind: Ingress\n"
    files = {"a.yaml": big, "b.sql": "ssn", "c.yaml": big, "d/fly.toml": ""}
    root = write(tmp_path / "r", files)
    walked = scan(DirectoryTree(root))
    commit(root)
    assert walked == scan(DirectoryTree(root)) == scan(BareRepoTree(root / ".git"))
    assert_incomplete(walked, ScanGap.FILE_TOO_LARGE)
    # From b.sql and d/fly.toml, not from what lies behind the limit.
    assert walked.facts["detected_surfaces"] == ["personal_data", "public_ingress"]


def test_a_reader_stops_at_the_limit(tmp_path: Path) -> None:
    root = write(tmp_path / "r", {"a": "0123456789"})
    commit(root)
    deadline = time.monotonic() + HANG_LIMIT_S
    for source in (DirectoryTree(root), BareRepoTree(root / ".git")):
        (entry,) = source.entries(deadline)
        with source.reader(deadline) as read:
            assert read(entry, 4) == (b"0123", False)
            assert read(entry, 10) == (b"0123456789", True)


def test_a_file_of_the_largest_size_is_read_whole(tmp_path: Path) -> None:
    root = write(tmp_path / "r", {"a.yaml": " " * rules.MAX_FILE_BYTES})
    assert scan(DirectoryTree(root)).gaps == ()
    commit(root)
    assert scan(BareRepoTree(root / ".git")).gaps == ()


def test_a_sha256_repository_works(tmp_path: Path) -> None:
    root = write(tmp_path / "r", {"a.yaml": "kind: Ingress"})
    git(root, "init", "--quiet", "--object-format=sha256")
    commit(root)
    for source in (DirectoryTree(root), BareRepoTree(root / ".git")):
        assert scan(source).facts["detected_surfaces"] == ["public_ingress"]


def test_a_commit_is_chosen(tmp_path: Path) -> None:
    root = write(tmp_path / "r", {"fly.toml": ""})
    old = commit(root)
    (root / "fly.toml").unlink()
    commit(root)
    assert scan(BareRepoTree(root / ".git")).floor_tier == "T0"
    assert scan(BareRepoTree(root / ".git", old)).floor_tier == "T2"
    assert scan(BareRepoTree(root / ".git", "HEAD~1")).floor_tier == "T2"
    for wrong in ("nope", "--all", "HEAD:fly.toml", "", "a\0b"):
        with pytest.raises(TreeError):
            BareRepoTree(root / ".git", wrong)


def test_only_tracked_files_count(tmp_path: Path) -> None:
    root = write(tmp_path / "r", {".gitignore": "x/\n", "a": ""})
    commit(root)
    write(root, {"x/fly.toml": "", "auth/new.py": ""})
    assert scan(DirectoryTree(root)).facts["detected_surfaces"] == []


def test_installed_packages_do_not_count_without_git(tmp_path: Path) -> None:
    root = write(
        tmp_path,
        {
            **{f"a/{name}/fly.toml": "" for name in tree.SKIPPED_DIRECTORIES},
            "sub/Node_Modules/fly.toml": "",
            "sub/.git/fly.toml": "",
        },
    )
    assert scan(DirectoryTree(root)).facts["detected_surfaces"] == []


def test_a_deep_directory_opens_each_folder_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tree, "MAX_DEPTH", 20)
    folder = tmp_path.joinpath(*("d" * 20))
    folder.mkdir(parents=True)
    (folder / "fly.toml").touch()
    opened: list[object] = []
    real_open = os.open

    def count(path: str, flags: int, *, dir_fd: int | None = None) -> int:
        opened.append(path)
        return real_open(path, flags, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", count)
    result = scan(DirectoryTree(tmp_path))
    assert (result.floor_tier, result.gaps) == ("T2", ())
    assert opened.count("d") == 20
    (folder / "d").mkdir()
    assert_incomplete(scan(DirectoryTree(tmp_path)), ScanGap.TOO_DEEP)


def test_a_deep_path_in_an_index_is_a_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(tree, "MAX_DEPTH", 3)
    root = write(tmp_path / "r", {"a/b/c/x.yaml": "", "fly.toml": ""})
    commit(root)
    assert scan(DirectoryTree(root)).gaps == ()
    write(root, {"a/b/c/d/x.yaml": ""})
    commit(root)
    assert_incomplete(scan(DirectoryTree(root)), ScanGap.TOO_DEEP)
    assert scan(BareRepoTree(root / ".git")).gaps == ()


@pytest.mark.parametrize("failing", ["open", "scandir"])
def test_a_folder_that_cannot_be_walked_is_a_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failing: str
) -> None:
    write(tmp_path, {"a/fly.toml": "", "b/auth/x": ""})
    real_open, real_scandir = os.open, os.scandir
    blocked: set[int] = set()

    def fake_open(path: str, flags: int, *, dir_fd: int | None = None) -> int:
        if path == "b" and failing == "open":
            # What the flags give when a link took the place of the folder.
            raise OSError(errno.ENOTDIR, "link")
        opened = real_open(path, flags, dir_fd=dir_fd)
        blocked.discard(opened)
        if path == "b":
            blocked.add(opened)
        return opened

    def fake_scandir(directory: int) -> AbstractContextManager[Iterator[Any]]:
        if directory in blocked:
            raise PermissionError
        return real_scandir(directory)

    monkeypatch.setattr(os, "open", fake_open)
    monkeypatch.setattr(os, "scandir", fake_scandir)
    result = scan(DirectoryTree(tmp_path))
    assert_incomplete(result, ScanGap.UNREADABLE)
    assert "auth" not in result.facts["detected_surfaces"]


def list_in_index(root: Path, *paths: bytes, stages: Sequence[int] = (0,)) -> None:
    """Track paths without a file system that may refuse them."""
    root.mkdir()
    git(root, "init", "--quiet", "--initial-branch=main")
    oid = git(root, "hash-object", "-w", "--stdin", stdin=b"kind: Ingress")
    records = b"".join(
        f"100644 {oid} {stage}\t".encode() + path + b"\0"
        for path in paths
        for stage in stages
    )
    git(root, "update-index", "-z", "--index-info", stdin=records)


@pytest.mark.parametrize(
    "name",
    [
        b"\xff\xfe",
        b"a\tb",
        b"a\nb",
        b"-rf",
        b"\x1b[2J",
        b'"a"',
        b"a\\b",
        b"a b",
        "\u202ea".encode(),
        "\u212a".encode(),
        b"100644 blob 1\t",
        b"a" * 5000,
    ],
    ids=lambda name: repr(name[:12]),
)
def test_odd_names_are_read_like_any_other(tmp_path: Path, name: bytes) -> None:
    root = tmp_path / "r"
    list_in_index(root, b"auth/" + name + b".yaml")
    git(root, "commit", "--quiet", "--message=x")
    result = scan(BareRepoTree(root / ".git"))
    assert result.gaps == ()
    assert result.facts["detected_surfaces"] == ["auth", "public_ingress"]
    (listed,) = DirectoryTree(root).entries(time.monotonic() + HANG_LIMIT_S)
    assert os.fsencode(listed.path) == b"auth/" + name + b".yaml"


def test_a_name_that_is_too_long_is_a_gap_wherever_it_stands(tmp_path: Path) -> None:
    for before in (0, 700):
        root = tmp_path / f"r{before}"
        others = [b"%d" % number + b"a" * 90 for number in range(before)]
        list_in_index(root, *others, b"z/" + b"a" * tree.MAX_PATH_BYTES)
        assert_incomplete(scan(DirectoryTree(root)), ScanGap.UNREADABLE)


def test_a_merge_conflict_is_no_gap(tmp_path: Path) -> None:
    root = tmp_path / "r"
    list_in_index(root, b"a.yaml", stages=(1, 2, 3))
    (root / "a.yaml").write_text("<<<<<<< a\nkind: Ingress\n")
    result = scan(DirectoryTree(root))
    assert (result.floor_tier, result.gaps) == ("T2", ())


def test_a_missing_object_does_not_restart_git(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = write(tmp_path / "r", {"a.yaml": "1", "b.yaml": "2", "c.yaml": "ssn"})
    write(root, {"openapi.yaml": "ssn"})
    commit(root)
    for name in ("a.yaml", "b.yaml"):
        oid = git(root, "rev-parse", f"HEAD:{name}")
        (root / ".git/objects" / oid[:2] / oid[2:]).unlink()
    source = BareRepoTree(root / ".git")
    started: list[str] = []
    real_git = tree._Git

    def count(git_dir: Path, *args: str, **kwargs: Any) -> tree._Git:
        started.append(args[0])
        return real_git(git_dir, *args, **kwargs)

    monkeypatch.setattr(tree, "_Git", count)
    result = scan(source)
    assert_incomplete(result, ScanGap.UNREADABLE)
    assert "personal_data" in result.facts["detected_surfaces"]
    assert started == ["ls-tree", "cat-file"]


def test_an_index_that_git_refuses_is_a_gap(tmp_path: Path) -> None:
    root = write(tmp_path / "r", {"fly.toml": ""})
    commit(root)
    index = root / ".git/index"
    whole = index.read_bytes()
    for broken in (b"garbage" * 10, whole[:20]):
        index.write_bytes(broken)
        assert_incomplete(scan(DirectoryTree(root)), ScanGap.UNREADABLE)


def test_a_checkout_without_an_index_is_not_empty(tmp_path: Path) -> None:
    root = write(tmp_path / "r", {"a": ""})
    commit(root)
    (root / ".git/index").unlink()
    assert_incomplete(scan(DirectoryTree(root)), ScanGap.UNREADABLE)


@pytest.mark.parametrize(
    "unfold",
    [
        None,
        "core.sparseCheckout",
        "core.sparseCheckoutCone",
        "index.sparse",
        "missing patterns",
        "other patterns",
    ],
)
# With a file after the folded directory, git succeeds. Without one, it can crash.
@pytest.mark.parametrize("last", ["top", "a"])
def test_a_folded_directory_is_a_gap(
    tmp_path: Path, unfold: str | None, last: str
) -> None:
    root = write(tmp_path / "r", {"in/a": "", "out/fly.toml": "", last: ""})
    commit(root)
    git(root, "sparse-checkout", "set", "--cone", "--sparse-index", "in")
    if unfold and "." in unfold:
        git(root, "config", unfold, "false")
    patterns = root / ".git/info/sparse-checkout"
    if unfold == "missing patterns":
        patterns.unlink()
    elif unfold == "other patterns":
        patterns.write_text("*.py\n")
    assert_incomplete(scan(DirectoryTree(root)), ScanGap.UNREADABLE)


def test_a_warning_of_git_is_no_gap(tmp_path: Path) -> None:
    root = write(tmp_path / "r", {"auth/a": "", "fly.toml": ""})
    commit(root)
    git(root, "config", "core.fsyncObjectFiles", "true")
    warned = subprocess.run(
        ["git", "ls-files"], cwd=root, env=GIT_ENV, capture_output=True, check=True
    )
    assert warned.stderr.startswith(b"warning: "), "find another setting"
    result = scan(DirectoryTree(root))
    assert result.gaps == ()
    assert result.facts["detected_surfaces"] == ["auth", "public_ingress"]


def test_a_warning_cannot_pass_for_a_listed_file(tmp_path: Path) -> None:
    root = write(tmp_path / "r", {"fly.toml": "", "z": ""})
    commit(root)
    git(root, "config", "core.fsync", "x\n100644 a 0\ty")
    warned = subprocess.run(
        ["git", "ls-files"], cwd=root, env=GIT_ENV, capture_output=True, check=True
    )
    assert b"\n100644 a 0\ty" in warned.stderr, "find another setting"
    result = scan(DirectoryTree(root))
    assert_incomplete(result, ScanGap.UNREADABLE)
    assert result.facts["detected_surfaces"] == ["public_ingress"]


def test_a_flood_of_warnings_cannot_hide_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = write(tmp_path / "r", {"in/a": "", "out/fly.toml": "", "top": ""})
    commit(root)
    git(root, "sparse-checkout", "set", "--cone", "--sparse-index", "in")
    # Far more text than a pipe holds.
    git(root, "config", "core.fsync", ",".join("x" * 20_000))
    monkeypatch.setattr(rules, "MAX_SECONDS", 2)
    assert_incomplete(scan(DirectoryTree(root)), ScanGap.TOO_SLOW)


def test_a_file_left_out_of_a_sparse_checkout_is_a_gap_if_a_rule_reads_it(
    tmp_path: Path,
) -> None:
    root = write(tmp_path / "r", {"in/a": "", "out/a.yaml": ""})
    commit(root)
    git(root, "sparse-checkout", "set", "--cone", "in")
    assert_incomplete(scan(DirectoryTree(root)), ScanGap.UNREADABLE)


def test_an_honest_sparse_checkout_is_complete(tmp_path: Path) -> None:
    root = write(tmp_path / "r", {"in/a.yaml": "", "out/fly.toml": "", "top": ""})
    commit(root)
    git(root, "sparse-checkout", "set", "--cone", "--no-sparse-index", "in")
    result = scan(DirectoryTree(root))
    assert (result.floor_tier, result.gaps) == ("T2", ())


def test_an_old_git_is_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = write(tmp_path / "r", {"a": ""})
    commit(root)
    old = write(tmp_path / "bin", {"git": "#!/bin/sh\necho git version 2.44.9\n"})
    (old / "git").chmod(0o755)
    monkeypatch.setenv("PATH", str(old))
    with pytest.raises(TreeError, match=r"git 2\.45 or later"):
        DirectoryTree(root)
    with pytest.raises(TreeError, match=r"git 2\.45 or later"):
        BareRepoTree(root / ".git")


def test_a_git_that_does_not_run_is_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    broken = write(tmp_path / "bin", {"git": "#!/bin/sh\nexit 1\n"})
    (broken / "git").chmod(0o755)
    monkeypatch.setenv("PATH", str(broken))
    with pytest.raises(TreeError, match="git does not run"):
        BareRepoTree(tmp_path)


def test_a_launcher_may_write_down_where_git_is(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = write(tmp_path / "r", {"fly.toml": ""})
    commit(root)
    real, known = shutil.which("git"), tmp_path / "known"
    launcher = (
        f"#!/bin/sh\n[ -s '{known}' ] || echo '{real}' > '{known}' || exit 1\n"
        f"exec '{real}' \"$@\"\n"
    )
    launchers = write(tmp_path / "bin", {"git": launcher})
    (launchers / "git").chmod(0o755)
    monkeypatch.setenv("PATH", str(launchers))
    for open_tree in (
        lambda: DirectoryTree(root),
        lambda: BareRepoTree(root / ".git"),
    ):
        known.unlink(missing_ok=True)
        result = scan(open_tree())
        assert (result.floor_tier, result.gaps) == ("T2", ())


def test_a_linked_worktree_works(tmp_path: Path) -> None:
    root = write(tmp_path / "r", {"a": ""})
    commit(root)
    linked = tmp_path / "w"
    git(root, "worktree", "add", "--quiet", str(linked))
    head = commit(write(linked, {"fly.toml": ""}))
    assert scan(DirectoryTree(linked)).floor_tier == "T2"
    source = BareRepoTree(linked / ".git")
    assert source.commit == head
    assert scan(source).floor_tier == "T2"
    assert scan(DirectoryTree(root)).floor_tier == "T0"


def test_a_missing_file_is_a_gap_only_if_a_rule_reads_it(tmp_path: Path) -> None:
    root = write(tmp_path / "r", {"a.yaml": "", "b.txt": ""})
    commit(root)
    (root / "b.txt").unlink()
    assert scan(DirectoryTree(root)).gaps == ()
    (root / "a.yaml").unlink()
    assert_incomplete(scan(DirectoryTree(root)), ScanGap.UNREADABLE)


def test_two_dots_after_a_link_lead_where_the_system_says(
    tmp_path: Path,
) -> None:
    real = write(tmp_path / "real", {"fly.toml": "", "sub/x": ""})
    commit(real)
    near = write(tmp_path / "near", {"a": ""})
    (near / "link").symlink_to(real / "sub")
    assert scan(DirectoryTree(near / "link/..")).floor_tier == "T2"
    assert scan(BareRepoTree(near / "link/../.git")).floor_tier == "T2"


def test_a_deleted_current_folder_is_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    gone = tmp_path / "gone"
    gone.mkdir()
    monkeypatch.chdir(gone)
    gone.rmdir()
    for open_tree in (DirectoryTree, BareRepoTree):
        with pytest.raises(TreeError, match="no longer exists"):
            open_tree(Path())
    monkeypatch.undo()


def test_what_cannot_be_scanned_is_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(TreeError, match="no such directory"):
        DirectoryTree(tmp_path / "missing")
    with pytest.raises(TreeError, match="no such commit"):
        BareRepoTree(tmp_path)
    (tmp_path / ".git").symlink_to("nonexistent")
    with pytest.raises(TreeError, match="cannot read this checkout"):
        DirectoryTree(tmp_path)
    (tmp_path / ".git").unlink()
    (tmp_path / ".git").write_text("gitdir: /nonexistent")
    with pytest.raises(TreeError, match="cannot read this checkout"):
        DirectoryTree(tmp_path)
    # A checkout can hold a program of that name.
    (tmp_path / "git").write_text("#!/bin/sh\n")
    (tmp_path / "git").chmod(0o755)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", ".")
    with pytest.raises(TreeError, match="not on the PATH"):
        BareRepoTree(tmp_path)


# --- Hostile repositories -----------------------------------------------------------


def test_links_and_submodules_are_never_followed(tmp_path: Path) -> None:
    outside = write(tmp_path / "out", {"a.yaml": "kind: Ingress", "x/fly.toml": ""})
    root = write(tmp_path / "r", {"a": ""})
    (root / "a.yaml").symlink_to(outside / "a.yaml")
    (root / "dir").symlink_to(outside / "x")
    (root / "loop").symlink_to(".")
    walked = scan(DirectoryTree(root))
    commit(root)
    oid = "1" * 40
    git(root, "update-index", "--add", "--cacheinfo", f"160000,{oid},billing")
    git(root, "commit", "--quiet", "--message=x")
    assert (walked.facts["detected_surfaces"], walked.gaps) == ([], ())
    for source in (DirectoryTree(root), BareRepoTree(root / ".git")):
        result = scan(source)
        assert result.facts["detected_surfaces"] == ["payment"]
        assert result.gaps == ()


@pytest.mark.parametrize("where", ["file", "folder"])
def test_a_link_that_replaced_a_tracked_file_is_not_followed(
    tmp_path: Path, where: str
) -> None:
    outside = write(tmp_path / "out", {"a.yaml": "kind: Ingress"})
    root = write(tmp_path / "r", {"d/a.yaml": ""})
    commit(root)
    (root / "d/a.yaml").unlink()
    if where == "file":
        (root / "d/a.yaml").symlink_to(outside / "a.yaml")
    else:
        (root / "d").rmdir()
        (root / "d").symlink_to(outside)
    result = scan(DirectoryTree(root))
    assert_incomplete(result, ScanGap.UNREADABLE)
    assert result.facts["detected_surfaces"] == []


def test_a_file_that_replaced_a_tracked_link_is_read(tmp_path: Path) -> None:
    root = write(tmp_path / "r", {"b": "kind: Ingress"})
    (root / "d").mkdir()
    (root / "d/a.yaml").symlink_to("../b")
    commit(root)
    assert scan(DirectoryTree(root)).facts["detected_surfaces"] == []
    (root / "d/a.yaml").unlink()
    write(root, {"d/a.yaml": "kind: Ingress"})
    result = scan(DirectoryTree(root))
    assert (result.floor_tier, result.gaps) == ("T2", ())


@pytest.mark.parametrize(
    ("why", "gap"),
    [("depth", ScanGap.TOO_DEEP), ("permission", ScanGap.UNREADABLE)],
)
def test_a_link_that_cannot_be_checked_on_disk_is_a_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, why: str, gap: ScanGap
) -> None:
    root = write(tmp_path / "r", {"fly.toml": ""})
    (root / "a/b").mkdir(parents=True)
    (root / "a/b/migrations").symlink_to("../../fly.toml")
    commit(root)
    assert scan(DirectoryTree(root)).gaps == ()
    if why == "depth":
        monkeypatch.setattr(tree, "MAX_DEPTH", 1)
    else:
        real_open = os.open

        def refuse(path: str, flags: int, *, dir_fd: int | None = None) -> int:
            if path == "b":
                raise PermissionError
            return real_open(path, flags, dir_fd=dir_fd)

        monkeypatch.setattr(os, "open", refuse)
    result = scan(DirectoryTree(root))
    assert_incomplete(result, gap)
    # The rest of the listing and what the name of the link says still count.
    assert result.facts["detected_surfaces"] == ["db_migration", "public_ingress"]


def test_a_link_whose_folder_became_a_link_is_no_gap(tmp_path: Path) -> None:
    root = write(tmp_path / "r", {"b": ""})
    (root / "d").mkdir()
    (root / "d/a.yaml").symlink_to("../b")
    commit(root)
    (root / "d/a.yaml").unlink()
    (root / "d").rmdir()
    assert scan(DirectoryTree(root)).gaps == ()
    (root / "d").symlink_to(".")
    assert scan(DirectoryTree(root)).gaps == ()


def test_no_descriptor_stays_open(tmp_path: Path) -> None:
    names = ("folder.yaml", "pipe.yaml", "link.yaml", "gone.yaml", "good.yaml")
    root = write(tmp_path / "r", dict.fromkeys(names, ""))
    commit(root)
    for name in names[:-1]:
        (root / name).unlink()
    (root / "folder.yaml").mkdir()
    os.mkfifo(root / "pipe.yaml")
    (root / "link.yaml").symlink_to("good.yaml")
    plain = write(tmp_path / "plain", {"a/b/c.yaml": ""})
    os.mkfifo(plain / "a/pipe.yaml")
    for source in (DirectoryTree(root), DirectoryTree(plain)):
        before = len(os.listdir("/dev/fd"))
        assert_incomplete(scan(source), ScanGap.UNREADABLE)
        assert len(os.listdir("/dev/fd")) == before


def test_an_index_cannot_name_a_file_outside(tmp_path: Path) -> None:
    write(tmp_path, {"evil/a.yaml": "kind: Ingress"})
    root = write(tmp_path / "r", {"dd/evil/a.yaml": ""})
    commit(root)
    index = root / ".git/index"
    data = index.read_bytes()
    assert data.count(b"dd/evil/a.yaml") == 1
    git(root, "config", "index.skipHash", "true")
    data = data.replace(b"dd/evil/a.yaml", b"../evil/a.yaml")[:-20] + b"\0" * 20
    index.write_bytes(data)
    listed = DirectoryTree(root).entries(time.monotonic() + HANG_LIMIT_S)
    assert [entry.path for entry in listed] == ["../evil/a.yaml"]
    result = scan(DirectoryTree(root))
    assert_incomplete(result, ScanGap.UNREADABLE)
    assert result.facts["detected_surfaces"] == []


def test_a_named_pipe_does_not_block(tmp_path: Path) -> None:
    root = write(tmp_path / "r", {"b": ""})
    os.mkfifo(root / "a.yaml")
    assert_incomplete(scan(DirectoryTree(root)), ScanGap.UNREADABLE)


@pytest.fixture
def trap(tmp_path: Path) -> Generator[Callable[[], str]]:
    """Make a program that leaves a mark, and check that nobody ran it."""
    mark = tmp_path / "mark"
    count = 0

    def make() -> str:
        nonlocal count
        count += 1
        program = tmp_path / f"trap{count}"
        # A folder, because a scan lets git and what it starts write to no file.
        program.write_text(f"#!/bin/sh\nmkdir '{mark}'\nexit 1\n")
        program.chmod(0o755)
        return str(program)

    yield make
    assert not mark.exists()


def test_a_repository_cannot_make_git_run_a_program(
    tmp_path: Path, trap: Callable[[], str]
) -> None:
    root = write(
        tmp_path / "r",
        {"a.yaml": "kind: Ingress", ".gitattributes": "* filter=x diff=x"},
    )
    commit(root)
    for key in (
        "core.fsmonitor",
        "core.pager",
        "core.sshCommand",
        "core.askPass",
        "core.editor",
        "core.gitProxy",
        "core.alternateRefsCommand",
        "credential.helper",
        "filter.x.smudge",
        "filter.x.process",
        "diff.x.textconv",
        "diff.external",
        "pager.ls-tree",
        "pager.cat-file",
        "pager.ls-files",
        "uploadpack.packObjectsHook",
    ):
        git(root, "config", key, trap())
    git(root, "config", "alias.ls-tree", f"!{trap()}")
    hooks = root / "hooks"
    hooks.mkdir()
    for hook in ("post-index-change", "reference-transaction", "fsmonitor-watchman"):
        os.symlink(trap(), hooks / hook)
    git(root, "config", "core.hooksPath", str(hooks))
    for source in (DirectoryTree(root), BareRepoTree(root / ".git")):
        assert scan(source).facts["detected_surfaces"] == ["public_ingress"]


@pytest.mark.parametrize(
    "url", ["ssh://git@localhost/x", "ext::TRAP", "file:///x", "none::x", "::x", "vcs"]
)
@pytest.mark.parametrize("no_lazy_fetch", [True, False])
def test_a_missing_object_is_not_fetched(
    tmp_path: Path,
    trap: Callable[[], str],
    monkeypatch: pytest.MonkeyPatch,
    url: str,
    no_lazy_fetch: bool,
) -> None:
    """Each of the two walls has to hold alone, without the limit on writing."""
    environment = tree._environment

    def one_wall(search_path: str) -> dict[str, str]:
        env = environment(search_path)
        del env["GIT_ALLOW_PROTOCOL" if no_lazy_fetch else "GIT_NO_LAZY_FETCH"]
        return env

    monkeypatch.setattr(tree, "_environment", one_wall)
    monkeypatch.setattr(tree, "_Git", partial(tree._Git, may_write=True))
    root = write(tmp_path / "r", {"a.yaml": "kind: Ingress", "b.yaml": ""})
    commit(root)
    oid = git(root, "rev-parse", "HEAD:a.yaml")
    (root / ".git/objects" / oid[:2] / oid[2:]).unlink()
    for key, value in {
        "core.repositoryFormatVersion": "1",
        "extensions.partialClone": "origin",
        "remote.origin.promisor": "true",
        "remote.origin.url": url.replace("TRAP", trap()),
        "remote.origin.uploadpack": trap(),
        "core.sshCommand": trap(),
        "alias.remote-none": f"!{trap()}",
        "alias.remote-": f"!{trap()}",
        **({"remote.origin.vcs": "none"} if url == "vcs" else {}),
        "protocol.allow": "always",
        "protocol.ext.allow": "always",
    }.items():
        git(root, "config", key, value)
    assert_incomplete(scan(BareRepoTree(root / ".git")), ScanGap.UNREADABLE)


def test_a_file_that_is_a_folder_in_the_objects_is_a_gap(tmp_path: Path) -> None:
    root = write(tmp_path / "r", {"d/x": "", "b.yaml": "kind: Ingress"})
    head = commit(root)
    for other in (head, git(root, "rev-parse", "HEAD:d")):
        blob = git(root, "rev-parse", "HEAD:b.yaml")
        made = b"".join(
            f"100644 {name}\0".encode() + bytes.fromhex(oid)
            for name, oid in (("a.yaml", other), ("b.yaml", blob))
        )
        forged = git(
            root,
            "hash-object",
            "-t",
            "tree",
            "-w",
            "--stdin",
            "--literally",
            stdin=made,
        )
        result = scan(
            BareRepoTree(root / ".git", git(root, "commit-tree", "-m", "x", forged))
        )
        assert_incomplete(result, ScanGap.UNREADABLE)
        assert result.facts["detected_surfaces"] == ["public_ingress"]


def test_a_forged_object_cannot_answer_for_the_next_file(tmp_path: Path) -> None:
    root = write(tmp_path / "r", {"a.yaml": "a: 1", "b.yaml": "kind: Ingress"})
    commit(root)
    oid = git(root, "rev-parse", "HEAD:a.yaml")
    path = root / ".git/objects" / oid[:2] / oid[2:]
    path.unlink()
    path.write_bytes(zlib.compress(b"blob 4\0a: 1\nx blob 0\n\n"))
    assert_incomplete(scan(BareRepoTree(root / ".git")), ScanGap.UNREADABLE)


def test_a_replaced_commit_does_not_count(tmp_path: Path) -> None:
    root = write(tmp_path / "r", {"fly.toml": ""})
    real = commit(root)
    (root / "fly.toml").unlink()
    fake = commit(root)
    git(root, "replace", real, fake)
    git(root, "reset", "--quiet", "--soft", real)
    source = BareRepoTree(root / ".git")
    assert source.commit == real
    assert scan(source).floor_tier == "T2"


def test_the_environment_and_the_callers_repository_do_not_matter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = write(tmp_path / "r", {"fly.toml": ""})
    commit(root)
    other = write(tmp_path / "o", {"a": ""})
    commit(other)
    monkeypatch.setenv("GIT_DIR", str(other / ".git"))
    monkeypatch.setenv("GIT_INDEX_FILE", str(other / ".git/index"))
    monkeypatch.chdir(other)
    for elsewhere in (other, tmp_path / "missing"):
        git(root, "config", "core.worktree", str(elsewhere))
        assert scan(DirectoryTree(root)).floor_tier == "T2"


def test_git_cannot_write_to_a_file(tmp_path: Path) -> None:
    root = write(tmp_path / "r", {"a": ""})
    commit(root)
    git(write(root, {"d/new": ""}), "add", "d/new")
    before = {path.name for path in (root / ".git/objects").rglob("*")}
    # It would store two directories.
    with tree._Git(
        root / ".git", "write-tree", deadline=time.monotonic() + HANG_LIMIT_S
    ) as writing:
        assert writing.stdout.read() == b""
        assert not writing.succeeded()
    added = [
        path
        for path in (root / ".git/objects").rglob("*")
        if path.name not in before and path.is_file()
    ]
    assert all(path.stat().st_size == 0 for path in added)


@pytest.mark.parametrize("index", ["full", "sparse", "split"])
def test_the_scan_changes_nothing(tmp_path: Path, index: str) -> None:
    root = write(tmp_path / "r", MIXED)
    commit(root)
    if index == "sparse":
        # git would unfold the other directories, and store what the new file changes.
        git(root, "sparse-checkout", "set", "--cone", "--sparse-index", "in")
        git(write(root, {"in/new": "x"}), "add", "in/new")
    elif index == "split":
        git(root, "update-index", "--split-index")

    def state() -> Sequence[tuple[str, int, int]]:
        found = [(p, p.lstat()) for p in sorted(root.rglob("*"))]
        return [
            # git renews the date of this one file.
            (str(p), 0 if "sharedindex" in p.name else s.st_mtime_ns, s.st_size)
            for p, s in found
        ]

    before = state()
    scan(DirectoryTree(root))
    scan(BareRepoTree(root / ".git"))
    assert state() == before
