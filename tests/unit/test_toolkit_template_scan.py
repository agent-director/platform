"""The image scan of a generated toolkit leaves nothing out without saying so."""

import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, NamedTuple

import pytest
import yaml

from tests.unit.test_toolkit_template import COPIER_CONFIG, ROOT, TEMPLATE

RULES = "trivy-image-secrets.yaml"
STARTED = "T\tDEBUG\tstarted\n"

# Records each call. FAKE_LOGS and FAKE_EXITS map an image to its log and exit status.
FAKE_TRIVY = f"""#!{sys.executable}
import json, os, sys
from pathlib import Path

argv = sys.argv[1:]
image = argv[-1]
rules = None
if "--secret-config" in argv:
    rules = Path(argv[argv.index("--secret-config") + 1]).read_text()
call = {{"argv": argv, "rules": rules, "no_color": os.environ.get("NO_COLOR")}}
with open(os.environ["FAKE_CALLS"], "a") as calls:
    calls.write(json.dumps(call) + "\\n")
print("report of", image)
sys.stderr.write(json.loads(os.environ["FAKE_LOGS"]).get(image, {STARTED!r}))
sys.exit(json.loads(os.environ["FAKE_EXITS"]).get(image, 0))
"""


class Scan(NamedTuple):
    proc: subprocess.CompletedProcess[str]
    calls: list[dict[str, Any]]

    @property
    def images(self) -> list[str]:
        return [call["argv"][-1] for call in self.calls]


class Toolkit:
    def __init__(self, base: Path) -> None:
        self.base = base
        self.root = base / "toolkit"
        self.temp = base / "temp"
        self.bin = base / "bin"
        for directory in (self.root / "scripts", self.temp, self.bin):
            directory.mkdir(parents=True)
        shutil.copy(TEMPLATE / "scripts/scan-local.sh", self.root / "scripts")
        # The file is new: without it, only the test of its content should say so.
        if (TEMPLATE / RULES).exists():
            shutil.copy(TEMPLATE / RULES, self.root)
        trivy = self.bin / "trivy"
        trivy.write_text(FAKE_TRIVY)
        trivy.chmod(0o755)

    def scan(
        self,
        *images: str,
        script: str | None = None,
        cwd: Path | None = None,
        env: dict[str, str] | None = None,
        logs: dict[str, str] | None = None,
        exits: dict[str, int] | None = None,
    ) -> Scan:
        calls = self.base / "calls"
        calls.unlink(missing_ok=True)
        proc = subprocess.run(
            ["/bin/bash", script or str(self.root / "scripts/scan-local.sh"), *images],
            cwd=cwd or self.root,
            env={
                "PATH": f"{self.bin}:/usr/bin:/bin",
                "HOME": str(self.base),
                "TMPDIR": str(self.temp),
                "FAKE_CALLS": str(calls),
                "FAKE_LOGS": json.dumps(logs or {}),
                "FAKE_EXITS": json.dumps(exits or {}),
                **(env or {}),
            },
            capture_output=True,
            text=True,
            errors="replace",
            timeout=60,
            check=False,
        )
        lines = calls.read_text().splitlines() if calls.exists() else []
        # Whatever the result, no temporary file stays behind.
        assert list(self.temp.iterdir()) == []
        return Scan(proc, [json.loads(line) for line in lines])


@pytest.fixture
def toolkit(tmp_path: Path) -> Toolkit:
    return Toolkit(tmp_path)


def refused(scan: Scan, reason: str) -> None:
    assert scan.proc.returncode != 0
    assert reason in scan.proc.stderr
    assert scan.calls == []
    assert "All images are clean." not in scan.proc.stdout


def test_the_secret_rules_are_those_of_the_platform() -> None:
    ours, platform = (
        yaml.safe_load((directory / RULES).read_text())
        for directory in (TEMPLATE, ROOT)
    )
    assert ours == platform
    assert ours["skip-patterns"] == []


def test_a_clean_scan_reads_everything(toolkit: Toolkit) -> None:
    scan = toolkit.scan("a:dev", "b:dev")
    assert scan.proc.returncode == 0, scan.proc.stderr
    assert "All images are clean." in scan.proc.stdout
    assert "report of a:dev" in scan.proc.stdout
    assert "DEBUG" not in scan.proc.stderr
    assert scan.images == ["a:dev", "b:dev"]
    for call in scan.calls:
        argv = call["argv"]
        assert argv[0] == "image"
        assert argv[argv.index("--image-src") + 1] == "docker"
        assert argv[argv.index("--cache-backend") + 1] == "memory"
        assert argv[argv.index("--exit-code") + 1] == "1"
        assert argv[argv.index("--scanners") + 1] == "vuln,secret"
        assert argv[argv.index("--pkg-types") + 1] == "os,library"
        assert argv[argv.index("--severity") + 1] == "HIGH,CRITICAL"
        assert "--ignore-unfixed" in argv
        assert "--debug" in argv
        assert argv[-2] == "--"
        assert call["no_color"] == "1"


def test_copier_updates_deliver_secret_rules_and_scan_script() -> None:
    config = yaml.safe_load(COPIER_CONFIG.read_text())
    for key in ("_skip_if_exists", "_exclude"):
        entries = config.get(key, [])
        assert RULES not in entries
        assert f"/{RULES}" not in entries
        assert "scripts/scan-local.sh" not in entries
        assert "/scripts/scan-local.sh" not in entries


@pytest.mark.parametrize(
    "images",
    [("--download-db-only",), ("",), ("a:dev", ""), ("a:dev", "--download-db-only")],
)
def test_an_invalid_image_name_is_refused(
    toolkit: Toolkit, images: tuple[str, ...]
) -> None:
    scan = toolkit.scan(*images)
    assert scan.proc.returncode == 2
    assert "invalid image name" in scan.proc.stderr
    assert scan.calls == []
    assert "All images are clean." not in scan.proc.stdout


@pytest.mark.parametrize(
    ("flag", "log"),
    [
        ("-aE", STARTED),
        (
            "-avE",
            f"{STARTED}T\tWARN\tUsing severities from other vendors for some vulnerabilities.\n",
        ),
    ],
)
def test_a_failing_grep_does_not_pass_the_scan(
    toolkit: Toolkit, flag: str, log: str
) -> None:
    real_grep = shutil.which("grep")
    assert real_grep is not None
    fake_grep = toolkit.bin / "grep"
    fake_grep.write_text(
        "#!/bin/sh\n"
        'case "$*" in\n'
        f"  *{flag}*) exit 2 ;;\n"
        f'  *) exec "{real_grep}" "$@" ;;\n'
        "esac\n"
    )
    fake_grep.chmod(0o755)
    scan = toolkit.scan("a:dev", logs={"a:dev": log})
    assert scan.proc.returncode == 1
    assert "grep exit 2" in scan.proc.stderr
    assert "All images are clean." not in scan.proc.stdout


def test_trivy_reads_the_rules_from_a_randomly_named_copy(toolkit: Toolkit) -> None:
    paths = set()
    for _ in range(2):
        [call] = toolkit.scan("a:dev").calls
        assert "--secret-config" in call["argv"]
        paths.add(call["argv"][call["argv"].index("--secret-config") + 1])
        assert call["rules"] == (toolkit.root / RULES).read_text()
    assert len(paths) == 2
    assert RULES not in {Path(path).name for path in paths}


def test_an_exported_cdpath_does_not_hide_the_secret_rules(toolkit: Toolkit) -> None:
    # The Makefile runs the script by this relative path; cd then prints where CDPATH led it.
    scan = toolkit.scan("a:dev", script="scripts/scan-local.sh", env={"CDPATH": "."})
    assert scan.proc.returncode == 0, scan.proc.stderr
    assert scan.images == ["a:dev"]


def test_a_scan_needs_the_secret_rules(toolkit: Toolkit) -> None:
    (toolkit.root / RULES).unlink(missing_ok=True)
    refused(toolkit.scan("a:dev"), f"{RULES} is missing")


@pytest.mark.parametrize("name", ["TRIVY_SKIP_DIRS", "TRIVY_IMAGE_FLAGS"])
@pytest.mark.parametrize("value", ["x", ""])
def test_a_scan_refuses_exported_trivy_settings(
    toolkit: Toolkit, name: str, value: str
) -> None:
    refused(toolkit.scan("a:dev", env={name: value}), name)


def test_a_scan_accepts_a_cache_directory(toolkit: Toolkit) -> None:
    scan = toolkit.scan("a:dev", env={"TRIVY_CACHE_DIR": "cache"})
    assert scan.proc.returncode == 0, scan.proc.stderr
    assert scan.images == ["a:dev"]


@pytest.mark.parametrize("name", [".trivyignore", "trivy-secret.yaml", "trivy.yaml"])
@pytest.mark.parametrize("kind", ["file", "dangling-link"])
@pytest.mark.parametrize("place", ["root", "working-directory"])
def test_a_scan_refuses_override_files(
    toolkit: Toolkit, name: str, kind: str, place: str
) -> None:
    elsewhere = toolkit.base / "elsewhere"
    elsewhere.mkdir()
    path = (toolkit.root if place == "root" else elsewhere) / name
    if kind == "file":
        path.touch()
    else:
        path.symlink_to("missing")
    refused(toolkit.scan("a:dev", cwd=elsewhere), name)


@pytest.mark.parametrize(
    ("line", "accepted"),
    [
        ("INFO\tDetected OS\tfamily=debian", True),
        ("DEBUG\t[dpkg] Unable to parse the available file\terr=x", True),
        ("WARN\tUsing severities from other vendors for some vulnerabilities.", True),
        ("WARN\t[secret] The size of the scanned file is too large. Use x", True),
        ("WARN\tThird-party SBOM may lead to inaccurate vulnerability detection", True),
        ("WARN\tRecommend using Trivy to generate SBOMs", True),
        ("WARN\tUnsupported os\tfamily=none", False),
        ("WARN\tUnsupported os\tUsing severities from other vendors", False),
        ("ERROR\tUsing severities from other vendors", False),
        ("ERROR\t[secret] Failed to read content during streaming\terr=x", False),
        ("DEBUG\tWalk error\tfile_path=x", False),
        (
            "DEBUG\tWalk error\tfile_path=\tWARN\tUsing severities from other vendors",
            False,
        ),
        ("DEBUG\tAnalysis error\terr=x", False),
        ("DEBUG\t[pkg] Analysis error\terr=x", False),
    ],
)
def test_a_scan_that_logs_trouble_fails(
    toolkit: Toolkit, line: str, accepted: bool
) -> None:
    scan = toolkit.scan("a:dev", "b:dev", logs={"a:dev": f"{STARTED}T\t{line}\n"})
    assert (scan.proc.returncode == 0) is accepted, scan.proc.stderr
    assert ("All images are clean." in scan.proc.stdout) is accepted
    assert scan.images == ["a:dev", "b:dev"]
    # Trouble is shown even where Trivy itself logs it only for debugging.
    assert (line in scan.proc.stderr) is not (accepted and line.startswith("DEBUG"))


def test_a_nul_byte_in_the_log_does_not_hide_a_warning(toolkit: Toolkit) -> None:
    log = f"{STARTED}T\tWARN\tUnsupported os\tblob\x00tail\nT\tDEBUG\tblob\x00tail\n"
    scan = toolkit.scan("a:dev", logs={"a:dev": log})
    assert scan.proc.returncode == 1
    assert "Unsupported os" in scan.proc.stderr
    assert "All images are clean." not in scan.proc.stdout


def test_a_nul_byte_in_the_log_does_not_hide_a_fatal_error(toolkit: Toolkit) -> None:
    log = "T\tDEBUG\tblob\x00tail\nT\tFATAL\tFatal error\n"
    scan = toolkit.scan("a:dev", logs={"a:dev": log}, exits={"a:dev": 1})
    assert scan.proc.returncode == 1
    assert "Fatal error" in scan.proc.stderr
    assert "All images are clean." not in scan.proc.stdout


def test_invalid_utf8_bytes_do_not_hide_a_warning(toolkit: Toolkit) -> None:
    trivy = toolkit.bin / "trivy"
    trivy.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        'sys.stderr.buffer.write(b"T\\tDEBUG\\tstarted\\n\\xffT\\tWARN\\tUnsupported os\\n")\n'
    )
    trivy.chmod(0o755)
    scan = toolkit.scan("a:dev", env={"LC_ALL": "en_US.UTF-8"})
    assert scan.proc.returncode == 1
    assert "Unsupported os" in scan.proc.stderr
    assert "All images are clean." not in scan.proc.stdout


@pytest.mark.parametrize("log", ["", "T\t\033[35mDEBUG\033[0m\tstarted\n"])
def test_a_log_of_an_unknown_format_fails(toolkit: Toolkit, log: str) -> None:
    # The good log of the first image must not vouch for the second one.
    scan = toolkit.scan("a:dev", "b:dev", logs={"b:dev": log})
    assert scan.proc.returncode == 1
    assert "unknown format" in scan.proc.stderr
    assert "All images are clean." not in scan.proc.stdout


def test_every_image_is_scanned_when_the_first_fails(toolkit: Toolkit) -> None:
    log = f"{STARTED}T\tFATAL\tFatal error\n"
    scan = toolkit.scan("a:dev", "b:dev", logs={"a:dev": log}, exits={"a:dev": 1})
    assert scan.proc.returncode == 1
    assert scan.images == ["a:dev", "b:dev"]
    assert "Fatal error" in scan.proc.stderr
    assert "findings or a scan error for a:dev" in scan.proc.stderr
    assert "for b:dev" not in scan.proc.stderr
    assert "1 image(s) failed" in scan.proc.stderr
    assert "All images are clean." not in scan.proc.stdout


def test_a_scan_needs_an_image_and_trivy(toolkit: Toolkit) -> None:
    usage = toolkit.scan()
    assert usage.proc.returncode == 2
    assert "usage: scan-local.sh" in usage.proc.stderr
    (toolkit.bin / "trivy").unlink()
    # Only the empty directory is on PATH: the machine may have a Trivy of its own.
    missing = toolkit.scan("a:dev", env={"PATH": str(toolkit.bin)})
    assert missing.proc.returncode == 2
    assert "trivy is not installed" in missing.proc.stderr
