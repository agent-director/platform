import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from scripts.images import exported_targets, image_definitions
from tests.unit.test_release_contracts import (
    ROOT,
    exported_stage,
    labels,
    logical_lines,
    stage_blocks,
)


def write_dockerfile(root: Path, text: str, name: str = "service") -> Path:
    path = root / "images" / name / "Dockerfile"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def test_multiline_build_keeps_unnamed_runtime(tmp_path: Path) -> None:
    path = write_dockerfile(
        tmp_path,
        "FROM python:3.14 AS builder\n"
        "RUN first-command && \\\n"
        "    second-command\n"
        "FROM scratch\nCOPY --from=builder /app /app\n",
    )
    assert exported_targets(path) == [""]
    assert image_definitions(tmp_path) == [
        {"name": "service", "path": "images/service/Dockerfile", "target": ""}
    ]


def test_named_frontend_runtime_keeps_component_name(tmp_path: Path) -> None:
    path = write_dockerfile(
        tmp_path,
        "FROM pnpm AS package-manager\n"
        "FROM node AS builder\n"
        "COPY --from=package-manager /pnpm /bin/pnpm\n"
        "FROM distroless AS runtime\n"
        "COPY --from=builder /app /app\n",
        "frontend",
    )
    assert exported_targets(path) == ["runtime"]
    assert image_definitions(tmp_path) == [
        {"name": "frontend", "path": "images/frontend/Dockerfile", "target": "runtime"}
    ]


def test_multiple_exports_keep_both_runtime_targets(tmp_path: Path) -> None:
    path = write_dockerfile(
        tmp_path,
        "FROM golang AS builder\n"
        "RUN compile-api && \\\n    compile-controller\n"
        "FROM scratch AS ateapi\nCOPY --from=builder /api /api\n"
        "FROM scratch AS atecontroller\nCOPY --from=builder /controller /controller\n",
        "agent-substrate",
    )
    assert exported_targets(path) == ["ateapi", "atecontroller"]
    assert [image["name"] for image in image_definitions(tmp_path)] == [
        "ateapi",
        "atecontroller",
    ]


def test_from_alias_numeric_copy_and_run_mount_are_dependencies(tmp_path: Path) -> None:
    path = write_dockerfile(
        tmp_path,
        "FROM base AS initial\n"
        "FROM initial AS intermediate\n"
        "FROM other AS runtime\n"
        "COPY --from=0 /base /base\n"
        "RUN --mount=type=bind,from=intermediate,target=/source compile\n",
    )
    assert exported_targets(path) == ["runtime"]


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("RUN nothing\n", "no build stages"),
        ("FROM\n", "invalid FROM"),
        ("FROM base AS same\nFROM other AS same\n", "duplicate stage alias"),
        ("FROM base\nRUN command " + chr(92), "unterminated line continuation"),
        ("FROM base\nRUN <<EOF\nFROM disguised\nEOF\n", "heredoc"),
    ],
)
def test_ambiguous_or_invalid_input_fails(
    tmp_path: Path, text: str, message: str
) -> None:
    path = write_dockerfile(tmp_path, text)
    with pytest.raises(ValueError, match=message):
        exported_targets(path)


def test_duplicate_export_names_fail(tmp_path: Path) -> None:
    write_dockerfile(tmp_path, "FROM base AS api\nFROM other AS worker\n", "multi")
    write_dockerfile(tmp_path, "FROM base\n", "api")
    with pytest.raises(ValueError, match="duplicate exported image"):
        image_definitions(tmp_path)


def test_missing_inventory_fails(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="no Dockerfiles"):
        image_definitions(tmp_path)


def test_repository_inventory_exports_substrate_and_frontend_correctly() -> None:
    images = {image["name"]: image for image in image_definitions()}
    assert images["ateapi"]["target"] == "ateapi"
    assert images["atecontroller"]["target"] == "atecontroller"
    assert images["objectstore-plugin"] == {
        "name": "objectstore-plugin",
        "path": "images/agent-substrate/Dockerfile",
        "target": "objectstore-plugin",
    }
    assert images["db-migrator"]["path"] == "images/db-migrator/Dockerfile"
    assert images["frontend"]["path"] == "images/frontend/Dockerfile"
    assert images["frontend"]["target"] in {"runner", "runtime"}
    assert "agent-substrate" not in images


VIKUNJA_DOCKERFILE = "images/vikunja/Dockerfile"


def vikunja_text() -> str:
    return (ROOT / VIKUNJA_DOCKERFILE).read_text()


def vikunja_stages() -> tuple[str, str]:
    """The builder instructions and the instructions of the exported stage."""
    (image,) = [i for i in image_definitions(ROOT) if i["path"] == VIKUNJA_DOCKERFILE]
    return stage_blocks(vikunja_text())["builder"], exported_stage(image)


def build_args(text: str) -> dict[str, str]:
    """Default value of every ARG that is declared before the first FROM."""
    args: dict[str, str] = {}
    for line in logical_lines(text):
        if line.startswith("FROM "):
            break
        name, _, value = line.removeprefix("ARG ").partition("=")
        args[name] = value
    return args


def instructions(stage: str, keyword: str) -> list[str]:
    return [line for line in logical_lines(stage) if line.startswith(f"{keyword} ")]


def test_repository_inventory_exports_vikunja() -> None:
    assert ("vikunja", VIKUNJA_DOCKERFILE) in {
        (image["name"], image["path"]) for image in image_definitions(ROOT)
    }


def test_vikunja_pins_a_release_commit_and_migrations() -> None:
    args = build_args(vikunja_text())
    assert set(args) == {
        "VIKUNJA_VERSION",
        "VIKUNJA_COMMIT",
        "VIKUNJA_MIGRATION_HEAD",
        "VIKUNJA_MIGRATION_COUNT",
    }
    assert re.fullmatch(r"v\d+\.\d+\.\d+", args["VIKUNJA_VERSION"])
    assert re.fullmatch(r"[0-9a-f]{40}", args["VIKUNJA_COMMIT"])
    assert re.fullmatch(r"\d{14}", args["VIKUNJA_MIGRATION_HEAD"])
    assert int(args["VIKUNJA_MIGRATION_COUNT"]) > 0


def test_vikunja_renovate_tracks_only_the_version() -> None:
    lines = vikunja_text().splitlines()
    tracked = [i for i, line in enumerate(lines) if line.startswith("# renovate:")]
    assert [lines[i] for i in tracked] == [
        "# renovate: datasource=github-tags depName=go-vikunja/vikunja"
    ]
    assert lines[tracked[0] + 1].startswith("ARG VIKUNJA_VERSION=")


def test_vikunja_builder_is_pinned_by_tag_and_digest() -> None:
    builder, _ = vikunja_stages()
    assert re.fullmatch(
        r"FROM \S+:[^@\s]+@sha256:[0-9a-f]{64} AS builder", logical_lines(builder)[0]
    )


def test_vikunja_build_stops_on_the_first_failure() -> None:
    builder, _ = vikunja_stages()
    shell = 'SHELL ["/bin/bash", "-eo", "pipefail", "-c"]'
    assert instructions(builder, "SHELL") == [shell]
    # Under the default /bin/sh, [[ is an unknown command: the if statements below
    # would be false and skip the commit and migration checks without an error.
    lines = logical_lines(builder)
    first_run = next(i for i, line in enumerate(lines) if line.startswith("RUN "))
    assert lines.index(shell) < first_run
    # A clone that fails inside an && list does not stop bash -e: the next command
    # would run and report a missing commit instead of git's own error.
    (clone,) = [line for line in instructions(builder, "RUN") if "git clone" in line]
    assert re.search(r"git clone [^;&|]*;", clone)
    assert "&&" not in clone


def test_vikunja_clone_must_match_the_pinned_commit() -> None:
    builder, _ = vikunja_stages()
    (clone,) = [line for line in instructions(builder, "RUN") if "git clone" in line]
    assert '-b "${VIKUNJA_VERSION}"' in clone
    assert "--depth 1" in clone
    assert '"$(git rev-parse HEAD)"' in clone
    assert re.search(r'\[\[ "\$commit" != "\$VIKUNJA_COMMIT" \]\]', clone)
    assert clone.endswith("; exit 1; fi")


def test_vikunja_build_compares_migration_head_and_count() -> None:
    builder, _ = vikunja_stages()
    (check,) = [
        " ".join(line.split())
        for line in instructions(builder, "RUN")
        if "pkg/migration" in line
    ]
    # The head is the newest ID and the count is the number of IDs, both from the
    # same list of 14-digit migration file names.
    assert "[0-9]{14}" in check
    assert "sort" in check
    assert "tail -n 1" in check
    assert "wc -l" in check
    comparison = re.search(r"if \[\[ (.*?) \]\]; then", check)
    assert comparison
    assert re.fullmatch(
        r'"\$head" != "\$VIKUNJA_MIGRATION_HEAD" \|\| '
        r'"\$count" != "\$VIKUNJA_MIGRATION_COUNT"',
        comparison[1],
    )
    # The message names both values to set, taken from the source tree.
    assert "VIKUNJA_MIGRATION_HEAD=$head" in check
    assert "VIKUNJA_MIGRATION_COUNT=$count" in check
    assert check.endswith("exit 1; fi")


def test_vikunja_compiler_cannot_switch_toolchains() -> None:
    builder, _ = vikunja_stages()
    env = instructions(builder, "ENV")
    assert "ENV GOTOOLCHAIN=local" in env
    # The toolchain is fixed before the first command that runs go.
    first_go = next(
        i for i, line in enumerate(logical_lines(builder)) if "go build" in line
    )
    assert logical_lines(builder).index("ENV GOTOOLCHAIN=local") < first_go


def test_vikunja_binary_keeps_its_version_visible_to_scanners() -> None:
    builder, _ = vikunja_stages()
    (build,) = [line for line in instructions(builder, "RUN") if "go build" in line]
    assert "-buildvcs=false" in build
    assert "-trimpath" not in " ".join(logical_lines(vikunja_text()))
    assert "-X code.vikunja.io/api/pkg/version.Version=${VIKUNJA_VERSION}" in build


def test_vikunja_embeds_no_web_ui() -> None:
    lines = logical_lines(vikunja_text())
    # go:embed needs a file under frontend/dist, and index.html would serve a UI.
    assert [line for line in lines if re.search(r"touch frontend/dist/\.\S+", line)]
    assert not [line for line in lines if "index.html" in line]
    assert not [line for line in lines if "frontend" in line and "dist" not in line]
    assert not [line for line in lines if re.search(r"\b(pnpm|npm|yarn)\b", line)]
    assert not [
        line for line in lines if line.startswith("FROM ") and "node" in line.lower()
    ]


def test_vikunja_runs_as_a_non_root_user_in_an_empty_image() -> None:
    _, final = vikunja_stages()
    assert re.fullmatch(r"FROM scratch( AS \S+)?", logical_lines(final)[0])
    assert instructions(final, "USER") == ["USER 10001:10001"]
    assert instructions(final, "STOPSIGNAL") == ["STOPSIGNAL SIGINT"]


def test_vikunja_can_start_in_an_empty_image() -> None:
    builder, final = vikunja_stages()
    # scratch has no dynamic loader, so a cgo binary must be linked statically.
    (build,) = [line for line in instructions(builder, "RUN") if "go build" in line]
    assert "-linkmode external -extldflags -static" in build
    assert "-o /out/vikunja" in build
    (binary,) = [line for line in instructions(final, "COPY") if "/out/" in line]
    assert binary == "COPY --from=builder /out/vikunja /usr/local/bin/vikunja"
    assert instructions(final, "ENTRYPOINT") == [
        'ENTRYPOINT ["/usr/local/bin/vikunja"]'
    ]
    # The binary embeds time zones but no CA certificates.
    assert (
        "COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/"
        in instructions(final, "COPY")
    )


def test_vikunja_opens_no_mptcp_listener() -> None:
    _, final = vikunja_stages()
    settings = [line for line in instructions(final, "ENV") if "GODEBUG" in line]
    assert settings == ["ENV GODEBUG=multipathtcp=0"]


def test_vikunja_labels_the_upstream_version_source_and_licence() -> None:
    _, final = vikunja_stages()
    assert "ARG VIKUNJA_VERSION" in logical_lines(final)
    expected = {
        "io.agent-director.upstream-version": "${VIKUNJA_VERSION}",
        "org.opencontainers.image.licenses": "AGPL-3.0-or-later",
        "io.agent-director.upstream-source": (
            "https://github.com/go-vikunja/vikunja/tree/${VIKUNJA_VERSION}"
        ),
    }
    # Each label is set once: with two, the last one would win.
    assert sorted(pair for pair in labels(final) if pair[0] in expected) == sorted(
        expected.items()
    )


def test_vikunja_ships_the_licence_it_is_built_under() -> None:
    _, final = vikunja_stages()
    assert (
        "COPY --from=builder /build/LICENSE /licenses/vikunja/LICENSE"
        in instructions(final, "COPY")
    )


def test_uv_dockerfiles_copy_every_workspace_member() -> None:
    root = Path(__file__).resolve().parents[2]
    members = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))[
        "tool"
    ]["uv"]["workspace"]["members"]
    assert members

    dockerfiles = [
        path
        for path in sorted((root / "images").glob("*/Dockerfile"))
        if "uv sync" in path.read_text(encoding="utf-8")
    ]
    assert dockerfiles
    for dockerfile in dockerfiles:
        text = dockerfile.read_text(encoding="utf-8")
        for member in members:
            copied = re.search(
                rf"^COPY\s.*\b{re.escape(member)}/pyproject\.toml\b", text, re.MULTILINE
            )
            assert copied, f"{dockerfile.relative_to(root)} does not copy {member}"


def test_images_never_reference_the_mise_postgresql_test_binaries() -> None:
    root = Path(__file__).resolve().parents[2]
    for dockerfile in sorted((root / "images").glob("*/Dockerfile")):
        text = dockerfile.read_text(encoding="utf-8")
        assert "postgresql-binaries" not in text, dockerfile
        assert "theseus-rs" not in text, dockerfile


def dockerfile_stages(path: Path) -> list[list[str]]:
    """Logical instructions of each stage, comments dropped and continuations joined."""
    stages: list[list[str]] = []
    pending = ""
    for raw in path.read_text(encoding="utf-8").splitlines():
        if not pending and (not raw.strip() or raw.lstrip().startswith("#")):
            continue
        if raw.rstrip().endswith("\\"):
            pending += raw.rstrip()[:-1] + " "
            continue
        line = (pending + raw).strip()
        pending = ""
        if line.upper().startswith("FROM "):
            stages.append([])
        if stages:
            stages[-1].append(line)
    return stages


def copy_sources(stage: list[str], *, from_stage: bool) -> set[str]:
    sources: set[str] = set()
    for line in stage:
        if not line.upper().startswith("COPY "):
            continue
        args = line.split()[1:]
        is_from = any(arg.startswith("--from=") for arg in args)
        if is_from == from_stage:
            sources.update(arg for arg in args[:-1] if not arg.startswith("--"))
    return sources


def test_platform_worker_image_ships_every_core_package_it_imports() -> None:
    root = Path(__file__).resolve().parents[2]
    final = dockerfile_stages(root / "images/platform-worker/Dockerfile")[-1]
    shipped = {
        source
        for source in copy_sources(final, from_stage=False)
        if source.startswith("apps/core/")
    }
    assert shipped == {"apps/core/orchestrator", "apps/core/temporal_access"}

    core_packages = {path.parent.name for path in root.glob("apps/core/*/__init__.py")}
    imported = {
        name.split(".")[0]
        for source in shipped
        for path in (root / source).rglob("*.py")
        for name in re.findall(
            r"^\s*(?:from|import)\s+([\w.]+)", path.read_text("utf-8"), re.MULTILINE
        )
    }
    assert imported & core_packages <= {Path(source).name for source in shipped}

    scan_script = (root / "tools/scripts/scan-images.sh").read_text(encoding="utf-8")
    for source in shipped:
        assert f"|{source}/|" in scan_script, f"scan-images.sh ignores {source}"

    all_copies = copy_sources(final, from_stage=False)
    assert "libs/db/agent_director_db" in all_copies
    assert "libs/db/agent_director_db/" in scan_script
    assert "libs/db/pyproject\\.toml" in scan_script


def test_db_migrator_image_ships_db_and_contracts_sources_only() -> None:
    root = Path(__file__).resolve().parents[2]
    members = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))[
        "tool"
    ]["uv"]["workspace"]["members"]
    stages = dockerfile_stages(root / "images/db-migrator/Dockerfile")
    builder, final = stages[0], stages[-1]
    text = "\n".join(line for stage in stages for line in stage)

    context_sources = {
        source for stage in stages for source in copy_sources(stage, from_stage=False)
    }
    assert context_sources == {
        "pyproject.toml",
        "uv.lock",
        *(f"{member}/pyproject.toml" for member in members),
        "libs/db/agent_director_db/",
        "libs/contracts/contracts/",
        "images/db-migrator/director-db",
    }
    assert copy_sources(final, from_stage=True) == {
        "/pgdg.gpg",
        "/opt/python",
        "/app/.venv",
        "/app/agent_director_db",
        "/app/contracts",
    }

    assert any("--package agent-director-db --extra ops" in line for line in builder)
    assert "agent-director-core" not in text
    installs = [
        command.strip()
        for line in final
        for command in line.split("&&")
        if command.strip().startswith("apt-get install")
    ]
    assert any('"postgresql-client-18=${PG_CLIENT_VERSION}"' in i for i in installs)
    assert any('"libpq5=${LIBPQ_VERSION}"' in i for i in installs)
    assert any('"ca-certificates=${CA_CERTIFICATES_VERSION}"' in i for i in installs)
    for command in installs:
        assert not re.search(r"\b(curl|gpg|gnupg)\b", command)
    assert any("rm -rf /var/lib/apt/lists/*" in line for line in final)

    assert "USER 65532:65532" in final
    assert 'ENTRYPOINT ["python", "-P", "-m", "agent_director_db.cli"]' in final
    assert 'CMD ["upgrade"]' in final

    unified_builder = dockerfile_stages(root / "images/unified-api/Dockerfile")[0][0]
    assert builder[0] == unified_builder
    assert re.fullmatch(r"FROM debian:trixie-slim@sha256:[0-9a-f]{64}", final[0])


DB_MIGRATOR_DOCKERFILE = "images/db-migrator/Dockerfile"


def renovate_dependencies(relative: str) -> list[dict[str, str]]:
    """What the repository's custom regex managers extract from one file."""
    root = Path(__file__).resolve().parents[2]
    config = json.loads((root / "renovate.json").read_text(encoding="utf-8"))
    text = (root / relative).read_text(encoding="utf-8")
    found: list[dict[str, str]] = []
    for manager in config["customManagers"]:
        patterns = [pattern[1:-1] for pattern in manager["managerFilePatterns"]]
        if not any(re.search(pattern, relative) for pattern in patterns):
            continue
        for match_string in manager["matchStrings"]:
            compiled = re.compile(match_string.replace("(?<", "(?P<"))
            found.extend(
                {k: v for k, v in match.groupdict().items() if v is not None}
                for match in compiled.finditer(text)
            )
    return found


def test_every_db_migrator_apt_pin_comes_from_an_annotated_arg() -> None:
    root = Path(__file__).resolve().parents[2]
    final = dockerfile_stages(root / DB_MIGRATOR_DOCKERFILE)[-1]
    pinned: dict[str, str] = {}
    for line in final:
        for command in line.split("&&"):
            command = command.strip()
            if not command.startswith("apt-get install"):
                continue
            for token in command.split():
                token = token.strip('"')
                if "=" in token and not token.startswith("-"):
                    package, _, version = token.partition("=")
                    match = re.fullmatch(r"\$\{([A-Z0-9_]+)\}", version)
                    assert match, f"{package} is pinned to a literal, not an ARG"
                    pinned[package] = match.group(1)
    assert set(pinned) >= {"postgresql-client-18", "libpq5", "ca-certificates"}

    arg_defaults = dict(
        re.findall(r"^ARG ([A-Z0-9_]+)=(\S+)$", "\n".join(final), re.MULTILINE)
    )
    extracted = {
        dependency["depName"]: dependency
        for dependency in renovate_dependencies(DB_MIGRATOR_DOCKERFILE)
        if dependency.get("datasource") == "deb"
    }
    for package, arg in pinned.items():
        assert arg in arg_defaults, f"{package}: no ARG {arg}"
        assert package in extracted, f"{package}: ARG {arg} has no deb annotation"
        assert extracted[package]["currentValue"] == arg_defaults[arg]
        assert extracted[package]["versioning"] == "deb"


def test_db_migrator_apt_pins_have_registries_in_renovate() -> None:
    root = Path(__file__).resolve().parents[2]
    rules = json.loads((root / "renovate.json").read_text(encoding="utf-8"))[
        "packageRules"
    ]
    for package in ("postgresql-client-18", "libpq5", "ca-certificates"):
        assert any(
            "deb" in rule.get("matchDatasources", [])
            and DB_MIGRATOR_DOCKERFILE in rule.get("matchFileNames", [])
            and package in rule.get("matchPackageNames", [])
            and rule.get("registryUrls")
            for rule in rules
        ), package
    pgdg = next(
        rule
        for rule in rules
        if "libpq5" in rule.get("matchPackageNames", [])
        and DB_MIGRATOR_DOCKERFILE in rule.get("matchFileNames", [])
    )
    assert "postgresql-client-18" in pgdg["matchPackageNames"]
    assert pgdg["groupName"]
    assert pgdg["allowedVersions"] == "/^18\\./"
    assert re.search(pgdg["allowedVersions"][1:-1], "18.7-1.pgdg13+5")
    assert not re.search(pgdg["allowedVersions"][1:-1], "19.0-1.pgdg13+1")


def test_db_migrator_ships_a_director_db_wrapper() -> None:
    root = Path(__file__).resolve().parents[2]
    wrapper = root / "images/db-migrator/director-db"
    lines = wrapper.read_text(encoding="utf-8").splitlines()
    assert lines[0] == "#!/bin/sh"
    assert lines[-1] == 'exec /app/.venv/bin/python -P -m agent_director_db.cli "$@"'
    assert wrapper.stat().st_mode & 0o111 == 0o111

    final = dockerfile_stages(root / DB_MIGRATOR_DOCKERFILE)[-1]
    assert (
        "COPY --chmod=0755 images/db-migrator/director-db /usr/local/bin/director-db"
        in final
    )
    assert 'ENTRYPOINT ["python", "-P", "-m", "agent_director_db.cli"]' in final
    # -P drops the current directory from sys.path, so the packages in /app need PYTHONPATH.
    assert any(re.search(r"^ENV .*\bPYTHONPATH=/app\b", line) for line in final)


def _run_isolated_launcher(
    tmp_path: Path,
    *,
    script_relpath: str,
    replacements: dict[str, str],
    args: list[str],
    shadow_module: str,
    pythonpath_poison: bool = False,
) -> subprocess.CompletedProcess[str]:
    root = Path(__file__).resolve().parents[2]
    text = (root / script_relpath).read_text(encoding="utf-8")
    for old, new in replacements.items():
        text = text.replace(old, new)
    wrapper = tmp_path / Path(script_relpath).name
    wrapper.write_text(text, encoding="utf-8")
    wrapper.chmod(0o755)

    shadow = tmp_path / "shadow"
    shadow.mkdir()
    (shadow / shadow_module).write_text(
        "raise SystemExit('imported from current directory')\n", encoding="utf-8"
    )
    env: dict[str, str] = {"PATH": os.defpath}
    if pythonpath_poison:
        poison = tmp_path / "poison"
        poison.mkdir()
        (poison / shadow_module).write_text(
            "raise SystemExit('imported from PYTHONPATH')\n", encoding="utf-8"
        )
        env["PYTHONPATH"] = str(poison)

    return subprocess.run(
        [str(wrapper), *args],
        cwd=shadow,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_the_director_db_wrapper_runs_the_cli_without_the_current_directory(
    tmp_path: Path,
) -> None:
    # The image's interpreter lives at a fixed path; run the same line with this one.
    result = _run_isolated_launcher(
        tmp_path,
        script_relpath="images/db-migrator/director-db",
        replacements={"/app/.venv/bin/python": sys.executable},
        args=["--help"],
        shadow_module="argparse.py",
    )
    assert result.returncode == 0, result.stderr
    assert "upgrade" in result.stdout
    assert "current directory" not in result.stderr


def test_sandbox_image_installs_isolated_helper_without_robyn() -> None:
    root = Path(__file__).resolve().parents[2]
    dockerfile = root / "images/sandbox/Dockerfile"
    text = dockerfile.read_text(encoding="utf-8")
    assert "robyn" not in text.lower()
    assert "maturin" not in text.lower()
    assert "contracts" not in text

    stages = dockerfile_stages(dockerfile)
    assert len(stages) == 2
    builder, final = stages
    assert (
        "COPY apps/sandbox-exec/sandbox_exec /opt/agent-director/lib/sandbox_exec"
        in builder
    )
    assert (
        "COPY apps/sandbox-exec/pyproject.toml /opt/agent-director/lib/pyproject.toml"
        in builder
    )
    assert (
        "COPY --chmod=0755 images/sandbox/sandbox-exec /opt/agent-director/bin/sandbox-exec"
        in builder
    )
    assert "COPY --from=builder /opt/agent-director /opt/agent-director" in final
    assert "USER 65532:65532" in final
    assert 'ENTRYPOINT ["/opt/agent-director/bin/sandbox-exec"]' in final
    assert 'CMD ["version"]' in final

    launcher = root / "images/sandbox/sandbox-exec"
    assert launcher.stat().st_mode & 0o111 == 0o111
    lines = launcher.read_text(encoding="utf-8").splitlines()
    assert lines[0] == "#!/opt/agent-director/bin/python3 -I"


def test_sandbox_exec_launcher_ignores_cwd_and_pythonpath(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parents[2]
    result = _run_isolated_launcher(
        tmp_path,
        script_relpath="images/sandbox/sandbox-exec",
        replacements={
            "/opt/agent-director/bin/python3": sys.executable,
            "/opt/agent-director/lib": str(root / "apps/sandbox-exec"),
        },
        args=["version"],
        shadow_module="json.py",
        pythonpath_poison=True,
    )
    assert result.returncode == 0, result.stderr
    parsed = json.loads(result.stdout)
    assert parsed["name"] == "sandbox-exec"
    assert "imported from" not in result.stderr


def test_sandbox_exec_runs_a_command_with_only_the_files_of_the_image(
    tmp_path: Path,
) -> None:
    """The supervisor starts Python again and has to find the package without the venv."""
    root = Path(__file__).resolve().parents[2]
    lib = tmp_path / "lib"
    shutil.copytree(
        root / "apps/sandbox-exec/sandbox_exec",
        lib / "sandbox_exec",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    shutil.copy(root / "apps/sandbox-exec/pyproject.toml", lib)
    python = Path(sys.base_prefix) / "bin/python3"
    launcher = tmp_path / "sandbox-exec"
    text = (root / "images/sandbox/sandbox-exec").read_text(encoding="utf-8")
    text = text.replace("/opt/agent-director/bin/python3", str(python))
    launcher.write_text(text.replace("/opt/agent-director/lib", str(lib)))
    launcher.chmod(0o755)
    runs = f"--runs={tmp_path / 'runs'}"

    def call(*args: str) -> str:
        result = subprocess.run(
            [str(launcher), *args], capture_output=True, text=True, check=False
        )
        assert result.returncode == 0, result.stderr
        return result.stdout

    call("run", runs, "--id=a", "--group=g", "--timeout=30", "--", "echo", "hello")
    assert call("follow", runs, "--id=a") == "hello\n"
    assert json.loads(call("status", runs, "--id=a"))["status"] == "exited"
