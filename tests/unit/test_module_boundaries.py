"""AST-level module boundary, dependency isolation, and OpenAPI contract verification."""

import ast
import importlib.metadata
import json
import re
import subprocess
import sys
import tomllib
from collections import Counter
from pathlib import Path

from contracts import (
    LEGACY_UNMANIFESTED,
    ROUTES,
    ConfigUpdateRequest,
    ConfigUpdateResponse,
)
from contracts.uids import CUID2_BODY_PATTERN
from unified_api.main import create_app
from unified_api.settings import Settings

REPO_ROOT = Path(__file__).resolve().parents[2]
CONTROL_PLANE_MODULES = {
    "unified_api",
    "orchestrator",
    "director",
    "git_remote",
    "repo_scan",
    "run_state",
    "temporal_access",
}
SANDBOX_MODULES = {"sandbox_exec"}
DB_MODULES = {"agent_director_db"}


def _imported_top_level_modules(py_file: Path) -> set[str]:
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module.split(".")[0])
    return modules


def _python_files_under(rel_dir: str) -> list[Path]:
    root = REPO_ROOT / rel_dir
    if not root.exists():
        return []
    return sorted(root.rglob("*.py"))


def _normalize_dist_name(raw_spec: str) -> str:
    base = re.split(r"[<>=!~;\[\s]", raw_spec.strip(), maxsplit=1)[0]
    return re.sub(r"[-_.]+", "-", base).lower()


def _dist_to_top_level_modules() -> dict[str, set[str]]:
    mapping: dict[str, set[str]] = {}
    for top_module, dist_names in importlib.metadata.packages_distributions().items():
        for dist in dist_names:
            norm = _normalize_dist_name(dist)
            mapping.setdefault(norm, set()).add(top_module)
    mapping.setdefault("agent-director-contracts", set()).add("contracts")
    mapping.setdefault("agent-director-db", set()).add("agent_director_db")
    mapping.setdefault("agent-director-sandbox-exec", set()).add("sandbox_exec")
    mapping.setdefault("agent-director-core", set()).update(CONTROL_PLANE_MODULES)
    # FastAPI re-exports Starlette ASGI types as part of its core surface.
    if "fastapi" in mapping:
        mapping["fastapi"].add("starlette")
    return mapping


def test_contracts_never_imports_app_packages() -> None:
    forbidden = CONTROL_PLANE_MODULES | SANDBOX_MODULES
    files = _python_files_under("libs/contracts")
    assert files, "Expected Python files in libs/contracts"
    for py_file in files:
        overlap = _imported_top_level_modules(py_file) & forbidden
        assert not overlap, (
            f"{py_file.relative_to(REPO_ROOT)} imports forbidden {overlap}"
        )


def test_contracts_and_sandbox_exec_never_import_db_package() -> None:
    for rel_dir in ("libs/contracts", "apps/sandbox-exec"):
        files = _python_files_under(rel_dir)
        assert files, f"Expected Python files in {rel_dir}"
        for py_file in files:
            overlap = _imported_top_level_modules(py_file) & DB_MODULES
            assert not overlap, (
                f"{py_file.relative_to(REPO_ROOT)} imports forbidden {overlap}"
            )


def test_db_package_never_imports_app_packages() -> None:
    forbidden = CONTROL_PLANE_MODULES | SANDBOX_MODULES
    files = _python_files_under("libs/db")
    assert files, "Expected Python files in libs/db"
    for py_file in files:
        overlap = _imported_top_level_modules(py_file) & forbidden
        assert not overlap, (
            f"{py_file.relative_to(REPO_ROOT)} imports forbidden {overlap}"
        )


def test_sandbox_exec_never_imports_control_plane_packages() -> None:
    files = _python_files_under("apps/sandbox-exec")
    assert files, "Expected Python files in apps/sandbox-exec"
    for py_file in files:
        overlap = _imported_top_level_modules(py_file) & CONTROL_PLANE_MODULES
        assert not overlap, (
            f"{py_file.relative_to(REPO_ROOT)} imports forbidden {overlap}"
        )


def test_sandbox_exec_never_imports_contracts() -> None:
    files = _python_files_under("apps/sandbox-exec")
    assert files, "Expected Python files in apps/sandbox-exec"
    for py_file in files:
        assert "contracts" not in _imported_top_level_modules(py_file), (
            f"{py_file.relative_to(REPO_ROOT)} must not import contracts"
        )


def test_temporal_access_imports_no_other_control_plane_package() -> None:
    files = _python_files_under("apps/core/temporal_access")
    assert files, "Expected Python files in apps/core/temporal_access"
    for py_file in files:
        overlap = _imported_top_level_modules(py_file) & (
            CONTROL_PLANE_MODULES - {"temporal_access"}
        )
        assert not overlap, (
            f"{py_file.relative_to(REPO_ROOT)} imports forbidden {overlap}"
        )


def test_run_state_imports_no_other_control_plane_or_db_package() -> None:
    files = _python_files_under("apps/core/run_state")
    assert files, "Expected Python files in apps/core/run_state"
    forbidden = (CONTROL_PLANE_MODULES - {"run_state"}) | DB_MODULES | SANDBOX_MODULES
    for py_file in files:
        overlap = _imported_top_level_modules(py_file) & forbidden
        assert not overlap, (
            f"{py_file.relative_to(REPO_ROOT)} imports forbidden {overlap}"
        )


def test_core_and_scripts_never_import_sandbox_exec() -> None:
    core_files = _python_files_under("apps/core")
    script_files = _python_files_under("tools/scripts")
    assert core_files, "Expected Python files in apps/core"
    assert script_files, "Expected Python files in tools/scripts"
    assert _python_files_under("scripts") == []
    for py_file in core_files + script_files:
        overlap = _imported_top_level_modules(py_file) & SANDBOX_MODULES
        assert not overlap, (
            f"{py_file.relative_to(REPO_ROOT)} imports forbidden {overlap}"
        )


def test_package_unit_tests_never_import_integration_harness() -> None:
    for test_dir in (
        "apps/core/tests/unit",
        "apps/sandbox-exec/tests/unit",
        "libs/contracts/tests/unit",
        "libs/db/tests/unit",
    ):
        files = _python_files_under(test_dir)
        assert files, f"Expected unit test files under {test_dir}"
        for py_file in files:
            assert "tests" not in _imported_top_level_modules(py_file), (
                f"{py_file.relative_to(REPO_ROOT)} must not import from root tests/"
            )


def test_imported_top_level_modules_detects_synthetic_violations(
    tmp_path: Path,
) -> None:
    sample = tmp_path / "synthetic.py"
    sample.write_text(
        "import unified_api.main as api, sandbox_exec\n"
        "from orchestrator.workflows import run\n"
        "from . import relative_helper\n",
        encoding="utf-8",
    )
    imported = _imported_top_level_modules(sample)
    assert imported == {"unified_api", "sandbox_exec", "orchestrator"}
    assert imported & CONTROL_PLANE_MODULES == {"unified_api", "orchestrator"}
    assert imported & SANDBOX_MODULES == {"sandbox_exec"}


def test_ruff_tid251_enforces_banned_imports_across_workspace_packages() -> None:
    for target_file, forbidden_import in (
        ("apps/sandbox-exec/sandbox_exec/cli.py", "unified_api"),
        ("apps/sandbox-exec/sandbox_exec/cli.py", "orchestrator"),
        ("apps/sandbox-exec/sandbox_exec/cli.py", "director"),
        ("apps/sandbox-exec/sandbox_exec/cli.py", "git_remote"),
        ("apps/sandbox-exec/sandbox_exec/cli.py", "repo_scan"),
        ("apps/sandbox-exec/sandbox_exec/cli.py", "run_state"),
        ("apps/sandbox-exec/sandbox_exec/cli.py", "temporal_access"),
        ("apps/sandbox-exec/sandbox_exec/cli.py", "contracts"),
        ("apps/core/unified_api/main.py", "sandbox_exec"),
        ("libs/contracts/contracts/schemas.py", "unified_api"),
        ("libs/contracts/contracts/schemas.py", "git_remote"),
        ("libs/contracts/contracts/schemas.py", "repo_scan"),
        ("libs/contracts/contracts/schemas.py", "run_state"),
        ("libs/contracts/contracts/schemas.py", "sandbox_exec"),
        ("libs/contracts/contracts/schemas.py", "agent_director_db"),
        ("apps/sandbox-exec/sandbox_exec/cli.py", "agent_director_db"),
        ("libs/db/agent_director_db/engine.py", "unified_api"),
        ("libs/db/agent_director_db/engine.py", "orchestrator"),
        ("libs/db/agent_director_db/engine.py", "git_remote"),
        ("libs/db/agent_director_db/engine.py", "repo_scan"),
        ("libs/db/agent_director_db/engine.py", "run_state"),
        ("libs/db/agent_director_db/engine.py", "temporal_access"),
        ("libs/contracts/contracts/schemas.py", "temporal_access"),
    ):
        result = subprocess.run(
            [
                "mise",
                "exec",
                "--",
                "ruff",
                "check",
                "--select",
                "TID251",
                "--stdin-filename",
                target_file,
                "-",
            ],
            input=f"import {forbidden_import}\n\nprint({forbidden_import})\n",
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode != 0, (
            f"Expected TID251 failure for {forbidden_import} in {target_file}"
        )
        assert "TID251" in result.stdout


def test_workspace_packages_only_import_declared_dependencies() -> None:
    """Prevent the shared root .venv from masking undeclared per-package dependencies."""
    dist_map = _dist_to_top_level_modules()
    stdlib = set(sys.stdlib_module_names)
    assert "alembic" in dist_map["alembic"]
    assert "cuid2" in dist_map["cuid2"]
    assert "ruamel" in dist_map["ruamel-yaml"]

    packages = (
        ("libs/contracts", ("libs/contracts/contracts",), {"contracts"}),
        ("libs/db", ("libs/db/agent_director_db",), {"agent_director_db"}),
        (
            "apps/sandbox-exec",
            ("apps/sandbox-exec/sandbox_exec",),
            {"sandbox_exec"},
        ),
        (
            "apps/core",
            (
                "apps/core/director",
                "apps/core/git_remote",
                "apps/core/repo_scan",
                "apps/core/run_state",
                "apps/core/unified_api",
                "apps/core/orchestrator",
                "apps/core/temporal_access",
            ),
            set(CONTROL_PLANE_MODULES),
        ),
    )

    for pkg_dir, source_dirs, own_modules in packages:
        manifest = tomllib.loads((REPO_ROOT / pkg_dir / "pyproject.toml").read_text())
        declared_dists = {
            _normalize_dist_name(dep)
            for dep in [
                *manifest["project"].get("dependencies", []),
                *manifest["project"].get("optional-dependencies", {}).get("ops", []),
            ]
        }
        allowed_modules = set(stdlib) | set(own_modules)
        for dist in declared_dists:
            allowed_modules.update(dist_map.get(dist, set()))

        for src_dir in source_dirs:
            files = _python_files_under(src_dir)
            assert files, f"Expected Python files under {src_dir}"
            for py_file in files:
                imported = _imported_top_level_modules(py_file)
                undeclared = imported - allowed_modules
                assert not undeclared, (
                    f"{py_file.relative_to(REPO_ROOT)} imports {undeclared} not declared in {pkg_dir}/pyproject.toml"
                )


def _resolve_db_module_file(module_name: str) -> Path | None:
    parts = module_name.split(".")
    if not parts or parts[0] != "agent_director_db":
        return None
    base = REPO_ROOT / "libs/db" / Path(*parts)
    if base.with_suffix(".py").is_file():
        return base.with_suffix(".py")
    if (base / "__init__.py").is_file():
        return base / "__init__.py"
    return None


def _imported_db_module_names(py_file: Path, current_module: str | None) -> set[str]:
    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "agent_director_db" or alias.name.startswith(
                    "agent_director_db."
                ):
                    found.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            base: str | None = None
            if node.level > 0 and current_module is not None:
                pkg_parts = current_module.split(".")
                if py_file.name != "__init__.py":
                    pkg_parts = pkg_parts[:-1]
                anchor = pkg_parts[: len(pkg_parts) - (node.level - 1)]
                if anchor:
                    base = ".".join(anchor + ([node.module] if node.module else []))
            elif node.module and (
                node.module == "agent_director_db"
                or node.module.startswith("agent_director_db.")
            ):
                base = node.module
            if base and (
                base == "agent_director_db" or base.startswith("agent_director_db.")
            ):
                found.add(base)
                for alias in node.names:
                    if alias.name != "*":
                        found.add(f"{base}.{alias.name}")
    return found


def _reachable_db_files(seed_files: list[Path]) -> set[Path]:
    db_root = REPO_ROOT / "libs/db"
    queue: list[str] = []
    for py_file in seed_files:
        queue.extend(sorted(_imported_db_module_names(py_file, None)))
    visited_modules: set[str] = set()
    visited_files: set[Path] = set()
    while queue:
        mod = queue.pop()
        if mod in visited_modules:
            continue
        visited_modules.add(mod)
        # Importing a submodule also executes its parent packages' __init__.py.
        parts = mod.split(".")
        for i in range(1, len(parts)):
            parent = ".".join(parts[:i])
            if parent not in visited_modules:
                queue.append(parent)
        resolved = _resolve_db_module_file(mod)
        if resolved is None or resolved in visited_files:
            continue
        visited_files.add(resolved)
        rel = resolved.relative_to(db_root)
        if rel.name == "__init__.py":
            cur_mod = ".".join(rel.parts[:-1])
        else:
            cur_mod = ".".join(rel.with_suffix("").parts)
        for child in _imported_db_module_names(resolved, cur_mod):
            if child not in visited_modules:
                queue.append(child)
    return visited_files


def test_orchestrator_uses_db_base_dependencies_only_never_ops(tmp_path: Path) -> None:
    core_manifest = tomllib.loads((REPO_ROOT / "apps/core/pyproject.toml").read_text())
    db_deps = [
        dep
        for dep in core_manifest["project"].get("dependencies", [])
        if _normalize_dist_name(dep) == "agent-director-db"
    ]
    assert db_deps == ["agent-director-db"], (
        f"apps/core must depend on agent-director-db without [ops] extra, got {db_deps}"
    )

    db_manifest = tomllib.loads((REPO_ROOT / "libs/db/pyproject.toml").read_text())
    core_dists = {
        _normalize_dist_name(dep)
        for dep in core_manifest["project"].get("dependencies", [])
    }
    db_base_dists = {
        _normalize_dist_name(dep)
        for dep in db_manifest["project"].get("dependencies", [])
    }
    ops_dists = {
        _normalize_dist_name(dep)
        for dep in db_manifest["project"]
        .get("optional-dependencies", {})
        .get("ops", [])
    }
    ops_only_dists = ops_dists - core_dists - db_base_dists
    dist_map = _dist_to_top_level_modules()
    ops_only_modules = {
        mod for dist in ops_only_dists for mod in dist_map.get(dist, set())
    }
    assert ops_only_modules, (
        "Expected libs/db [ops]-only modules outside apps/core dependencies"
    )

    worker_allowed = set(sys.stdlib_module_names) | CONTROL_PLANE_MODULES | DB_MODULES
    for dist in core_dists | db_base_dists:
        worker_allowed.update(dist_map.get(dist, set()))

    files = [
        py_file
        for mod in sorted(CONTROL_PLANE_MODULES)
        for py_file in _python_files_under(f"apps/core/{mod}")
    ]
    assert files, "Expected Python files in apps/core"
    reachable_db = _reachable_db_files(files)
    assert reachable_db, "Expected apps/core to import agent_director_db"
    for py_file in sorted([*files, *reachable_db]):
        imported = _imported_top_level_modules(py_file)
        overlap = imported & ops_only_modules
        assert not overlap, (
            f"{py_file.relative_to(REPO_ROOT)} imports forbidden [ops]-only modules {overlap}"
        )
        undeclared = imported - worker_allowed
        assert not undeclared, (
            f"{py_file.relative_to(REPO_ROOT)} imports {undeclared} unavailable in the worker image"
        )

    # Positive control: an indirect import of an [ops] submodule is caught.
    synthetic = tmp_path / "indirect_ops.py"
    synthetic.write_text(
        "from agent_director_db.yamlio import load\n", encoding="utf-8"
    )
    yamlio_closure = _reachable_db_files([synthetic])
    yamlio_imports = {
        mod for path in yamlio_closure for mod in _imported_top_level_modules(path)
    }
    assert yamlio_imports & ops_only_modules, (
        "Expected transitive walker to detect [ops]-only imports from agent_director_db.yamlio.load"
    )


def test_nx_project_graph_enforces_layered_dependency_boundaries() -> None:
    project_files = {
        "contracts": REPO_ROOT / "libs/contracts/project.json",
        "db": REPO_ROOT / "libs/db/project.json",
        "core": REPO_ROOT / "apps/core/project.json",
        "sandbox-exec": REPO_ROOT / "apps/sandbox-exec/project.json",
        "ui": REPO_ROOT / "apps/ui/project.json",
        "charts": REPO_ROOT / "charts/project.json",
        "scripts": REPO_ROOT / "tools/scripts/project.json",
        "repo-tests": REPO_ROOT / "tests/project.json",
        "caddy-plugin": REPO_ROOT / "images/caddy-tailscale/identitytest/project.json",
    }
    projects = {
        name: json.loads(path.read_text(encoding="utf-8"))
        for name, path in project_files.items()
    }

    assert projects["contracts"].get("implicitDependencies", []) == []
    assert projects["db"].get("implicitDependencies") == ["contracts"]
    assert set(projects["db"]["targets"]) >= {
        "lint",
        "format-check",
        "typecheck",
        "test",
    }
    assert projects["core"].get("implicitDependencies") == ["contracts", "db"]
    assert set(projects["core"]["targets"]) >= {"lint", "typecheck", "test"}
    assert projects["ui"].get("implicitDependencies") == ["contracts"]
    assert set(projects["ui"]["targets"]) >= {"lint", "typecheck", "test"}
    assert projects["sandbox-exec"].get("implicitDependencies", []) == []
    assert set(projects["sandbox-exec"]["targets"]) >= {"lint", "typecheck", "test"}

    assert set(projects["contracts"]["targets"]) >= {"lint", "typecheck", "test"}
    assert set(projects["scripts"]["targets"]) >= {"lint", "typecheck"}
    assert set(projects["repo-tests"]["targets"]) >= {"lint", "typecheck", "test"}
    # The Go suite renders the platform chart, so a chart change affects it.
    assert projects["caddy-plugin"].get("implicitDependencies") == ["charts"]
    assert set(projects["caddy-plugin"]["targets"]) == {"lint", "format-check", "test"}


def _msw_routes() -> list[tuple[str, str]]:
    """Return the (METHOD, path) of every MSW handler under apps/ui/src/mocks.

    A handler is only counted when it is written as `http.<method>("<literal>"`.
    Every other use of `http.<name>` fails the test, so a handler cannot escape
    the manifest check by using a template literal, single quotes, a type
    argument or `http.all`.
    """
    routes: list[tuple[str, str]] = []
    for mock in sorted((REPO_ROOT / "apps/ui/src/mocks").rglob("*.ts")):
        if mock.name.endswith(".test.ts"):
            continue
        source = mock.read_text(encoding="utf-8")
        parsed = re.findall(
            r'\bhttp\.(get|post|put|patch|delete)\(\s*"([^"]+)"', source
        )
        calls = re.findall(r"\bhttp\.[A-Za-z]+\b", source)
        assert len(parsed) == len(calls), (
            f"{mock.relative_to(REPO_ROOT)} uses http.<name> {len(calls)} times but "
            f'{len(parsed)} are http.get|post|put|patch|delete("<literal path>"); '
            "write every handler path as a double-quoted string literal"
        )
        routes += [
            (method.upper(), re.sub(r":(\w+)", r"{\1}", route_path))
            for method, route_path in parsed
        ]
    return routes


def test_the_merge_script_recognises_the_ids_of_the_contracts() -> None:
    script = (REPO_ROOT / "apps/ui/scripts/merge-pacts.mjs").read_text(encoding="utf-8")
    assert f'const ID_PATTERN_END = "-{CUID2_BODY_PATTERN}$";' in script


def test_msw_handlers_match_the_route_manifest_and_the_served_api() -> None:
    mocked = _msw_routes()
    assert mocked, "no MSW handler found under apps/ui/src/mocks"
    manifest = {(route.method, route.path): route for route in ROUTES}
    unlisted = [
        route
        for route in mocked
        if route not in manifest and route not in LEGACY_UNMANIFESTED
    ]
    assert not unlisted, (
        f"MSW handlers in neither ROUTES nor LEGACY_UNMANIFESTED: {unlisted}"
    )
    # A planned route needs a mock too: the web interface is built before the backend.
    counts = Counter(mocked)
    unmocked = [route for route in manifest if route not in counts]
    assert not unmocked, (
        f"add an MSW handler in apps/ui/src/mocks/handlers for: {unmocked}"
    )
    repeated = [route for route, count in counts.items() if count > 1]
    assert not repeated, f"more than one MSW handler for: {repeated}"

    app = create_app(Settings(litellm_url="http://localhost:4000"))
    openapi = app.openapi()
    paths = openapi["paths"]
    schemas = openapi["components"]["schemas"]
    served = LEGACY_UNMANIFESTED | {
        key for key, route in manifest.items() if route.status == "implemented"
    }
    for method, route_path in sorted(served):
        assert route_path in paths, f"{method} {route_path} missing from OpenAPI"
        assert method.lower() in paths[route_path], (
            f"HTTP {method} missing on {route_path} in OpenAPI"
        )

    assert "ConfigUpdateRequest" in schemas
    assert "ConfigUpdateResponse" in schemas
    assert (
        schemas["ConfigUpdateRequest"]["properties"].keys()
        == ConfigUpdateRequest.model_json_schema()["properties"].keys()
    )
    assert (
        schemas["ConfigUpdateResponse"]["properties"].keys()
        == ConfigUpdateResponse.model_json_schema()["properties"].keys()
    )


_RAW_RUN_EVENTS_WRITE_RE = re.compile(
    r"\b(?:insert\s+into|copy)\s+(?:public\.)?\"?run_events\"?\b", re.IGNORECASE
)
_RUN_EVENTS_WRITE_ALLOWED_FILES = {
    "libs/db/agent_director_db/run_store.py",
}
_RUN_EVENTS_WRITE_ALLOWED_PREFIXES = ("libs/db/agent_director_db/yamlio/",)


def _is_run_events_table_expr(
    node: ast.AST,
    run_event_names: set[str],
    table_fn_names: set[str],
) -> bool:
    if isinstance(node, ast.Call):
        func = node.func
        is_table_call = (isinstance(func, ast.Name) and func.id in table_fn_names) or (
            isinstance(func, ast.Attribute) and func.attr in {"table", "Table"}
        )
        if (
            is_table_call
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and node.args[0].value == "run_events"
        ):
            return True
    if isinstance(node, ast.Attribute) and node.attr == "__table__":
        if isinstance(node.value, ast.Name) and node.value.id in run_event_names:
            return True
        if isinstance(node.value, ast.Attribute) and node.value.attr in run_event_names:
            return True
    return (
        isinstance(node, ast.Subscript)
        and isinstance(node.slice, ast.Constant)
        and node.slice.value == "run_events"
    )


def _writes_run_events(py_file: Path) -> bool:
    source = py_file.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(py_file))

    run_event_names: set[str] = {"RunEvent"}
    insert_names: set[str] = {"insert", "pg_insert"}
    table_fn_names: set[str] = {"table", "Table"}
    run_events_table_vars: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                local = alias.asname or alias.name
                if alias.name == "RunEvent":
                    run_event_names.add(local)
                elif alias.name == "insert":
                    insert_names.add(local)
                elif alias.name in {"table", "Table"}:
                    table_fn_names.add(local)
        elif isinstance(node, ast.Assign) and _is_run_events_table_expr(
            node.value, run_event_names, table_fn_names
        ):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    run_events_table_vars.add(target.id)
        elif (
            isinstance(node, ast.AnnAssign)
            and node.value is not None
            and isinstance(node.target, ast.Name)
            and _is_run_events_table_expr(node.value, run_event_names, table_fn_names)
        ):
            run_events_table_vars.add(node.target.id)

    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and _RAW_RUN_EVENTS_WRITE_RE.search(node.value)
        ):
            return True
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        # ORM construction: RunEvent(...) or aliased import RE(...)
        if (isinstance(func, ast.Name) and func.id in run_event_names) or (
            isinstance(func, ast.Attribute) and func.attr == "RunEvent"
        ):
            return True
        # Core insert(...) / pg_insert(...) / tbl.insert()
        is_insert_call = (isinstance(func, ast.Name) and func.id in insert_names) or (
            isinstance(func, ast.Attribute) and func.attr == "insert"
        )
        if is_insert_call:
            if (
                isinstance(func, ast.Attribute)
                and isinstance(func.value, ast.Name)
                and func.value.id in run_events_table_vars
            ):
                return True
            if any(
                (
                    isinstance(arg, ast.Name)
                    and arg.id in (run_event_names | run_events_table_vars)
                )
                or _is_run_events_table_expr(arg, run_event_names, table_fn_names)
                for arg in node.args
            ):
                return True
            call_src = ast.get_source_segment(source, node) or ""
            if "RunEvent" in call_src or "run_events" in call_src:
                return True
    return False


def test_only_run_store_and_yamlio_write_run_events(tmp_path: Path) -> None:
    """Every production write to ``run_events`` goes through ``run_store.py`` or ``yamlio/``."""
    offenders: list[str] = []
    for root_dir in ("libs", "apps"):
        for py_file in _python_files_under(root_dir):
            rel = py_file.relative_to(REPO_ROOT).as_posix()
            if "/tests/" in rel:
                continue
            if rel in _RUN_EVENTS_WRITE_ALLOWED_FILES or rel.startswith(
                _RUN_EVENTS_WRITE_ALLOWED_PREFIXES
            ):
                continue
            if _writes_run_events(py_file):
                offenders.append(rel)
    assert not offenders, (
        f"run_events may only be written in run_store.py and yamlio/: {offenders}"
    )

    # Verify the AST guard catches aliased ORM/Core writes, table indirection, and COPY,
    # while allowing read-only selects.
    cases = [
        (
            "alias_orm.py",
            "from agent_director_db.models.runs import RunEvent as RE\nRE()\n",
            True,
        ),
        (
            "table_indirection.py",
            'from sqlalchemy import insert as ins, table\nt = table("run_events")\nins(t)\n',
            True,
        ),
        (
            "sa_table_indirection.py",
            'import sqlalchemy as sa\nt = sa.Table("run_events", sa.MetaData())\nsa.insert(t)\n',
            True,
        ),
        (
            "qualified_table_attr.py",
            "from sqlalchemy import insert\nfrom agent_director_db.models import runs\nt = runs.RunEvent.__table__\ninsert(t)\n",
            True,
        ),
        (
            "copy_sql.py",
            'SQL = "COPY run_events FROM STDIN"\n',
            True,
        ),
        (
            "read_only.py",
            "from sqlalchemy import select\nfrom agent_director_db.models.runs import RunEvent\nselect(RunEvent.__table__)\n",
            False,
        ),
    ]
    for name, content, expected in cases:
        probe = tmp_path / name
        probe.write_text(content, encoding="utf-8")
        assert _writes_run_events(probe) is expected, name
