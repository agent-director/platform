"""The headless Vikunja task tracker, called from the two pods that may reach it.

Every request runs inside the pod of one consumer, with that pod's own token file and
URL. The tokens cannot delete anything, so the projects of a run stay in the database;
their titles are unique. The tests that restart the tracker are the last ones.
"""

import base64
import hashlib
import json
import re
import secrets
import subprocess
import time
from collections.abc import Generator, Mapping
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import psycopg
import pytest

from tests.integration.conftest import (
    REPO_ROOT,
    IntegrationEnvironment,
    Resource,
    connect_role,
    migrator_pod_spec,
    required_value,
    run_one_off_pod,
    secret_data,
)

# A test makes several requests through kubectl, and the first one also waits for the tracker.
pytestmark = pytest.mark.timeout(300)

TRACKER = "vikunja"
# The component whose pod holds the token of each consumer.
CONSUMERS = {"orchestrator": "workers", "dashboard": "unified-api"}
TOKEN_PATTERN = r"tk_[0-9a-f]{40}"
TEMPORARY_USER_PREFIX = "integration-routes-"

REQUEST_SCRIPT = f"""
import json, os, re, sys, urllib.error, urllib.request
job = json.loads(sys.stdin.readline())
token = job["token"]
if token is None:
    with open(os.environ["VIKUNJA_TOKEN_FILE"], encoding="utf-8") as source:
        token = source.read()
if re.fullmatch(r"{TOKEN_PATTERN}", token) is None:
    sys.exit("the token does not have the expected format")
opener = urllib.request.build_opener(urllib.request.ProxyHandler({{}}))
answers = []
for call in job["calls"]:
    headers = dict(call["headers"])
    if call["authenticated"]:
        headers["Authorization"] = "Bearer " + token
    data = None
    if call["body"] is not None:
        data = json.dumps(call["body"]).encode()
        headers.setdefault("Content-Type", "application/json")
    request = urllib.request.Request(
        os.environ["VIKUNJA_URL"] + call["path"], data=data, headers=headers, method=call["method"]
    )
    try:
        with opener.open(request, timeout=10) as response:
            answer = (response.status, response.headers.get("Content-Type"), response.read())
    except urllib.error.HTTPError as error:
        answer = (error.code, error.headers.get("Content-Type"), error.read())
    except OSError as error:
        reason = getattr(error, "reason", error)
        answer = (0, None, f"{{type(error).__name__}}: {{reason}}".encode())
    status, content_type, body = answer
    answers.append(
        {{"status": status, "content_type": content_type or "", "body": body.decode("utf-8", "replace")}}
    )
print(json.dumps(answers))
"""

# Both names resolve before any connection, and the reachable peer answers first: a DNS failure or
# a pod address that the policy engine does not know yet must not look like a blocked connection.
ISOLATION_SCRIPT = """
import json, socket, sys, time
deadline = time.monotonic() + 60
def until(attempt, done):
    while True:
        result = attempt()
        if done(result) or time.monotonic() > deadline:
            return result
        time.sleep(1)
def resolve(host):
    try:
        return socket.gethostbyname(host)
    except OSError:
        return None
def connect(address, port):
    try:
        socket.create_connection((address, port), timeout=5).close()
        return "connected"
    except TimeoutError:
        return "timeout"
    except OSError as error:
        return type(error).__name__
allowed, blocked = [
    (until(lambda: resolve(host), bool), int(port))
    for host, port in (sys.argv[1:3], sys.argv[3:5])
]
results = {"resolved": [bool(allowed[0]), bool(blocked[0])]}
if all(results["resolved"]):
    results["allowed"] = until(lambda: connect(*allowed), lambda result: result == "connected")
    results["blocked"] = connect(*blocked)
    results["allowed_again"] = connect(*allowed)
print("RESULT " + json.dumps(results))
"""


class Hidden(str):
    """Text that must not reach the public test log.

    pytest prints the arguments of each frame of a failed test with ``repr``. Compare
    these values only through a boolean: pytest also prints both sides of a failed ``==``.
    """

    __slots__ = ()

    def __repr__(self) -> str:
        return "<hidden>"


@dataclass(frozen=True)
class Call:
    method: str
    path: str
    body: Mapping[str, object] | None = None
    headers: dict[str, str] = field(default_factory=dict)
    authenticated: bool = True


@dataclass(frozen=True, repr=False)
class Answer:
    """``status`` is 0 when no HTTP response arrived; the body then names the reason."""

    status: int
    content_type: str
    body: str

    def __repr__(self) -> str:
        return f"Answer(status={self.status}, body={self.body[:300]!r})"

    def json(self) -> Any:
        return json.loads(self.body)


class PodRequestError(RuntimeError):
    """The request script did not run to its end inside the consumer's pod."""


def deployment(integration_env: IntegrationEnvironment, app: str) -> Resource:
    (found,) = [
        resource
        for resource in integration_env.platform_manifest
        if resource["kind"] == "Deployment"
        and resource["spec"]["selector"]["matchLabels"].get("app") == app
    ]
    return found


def tracker_container(integration_env: IntegrationEnvironment, name: str) -> Resource:
    pod = deployment(integration_env, TRACKER)["spec"]["template"]["spec"]
    return next(
        item
        for item in [*pod["initContainers"], *pod["containers"]]
        if item["name"] == name
    )


def option(arguments: list[str], name: str) -> str:
    return arguments[arguments.index(name) + 1]


def with_option(arguments: list[str], name: str, value: str) -> list[str]:
    position = arguments.index(name) + 1
    return [*arguments[:position], value, *arguments[position + 1 :]]


def ask(
    integration_env: IntegrationEnvironment,
    consumer: str,
    *calls: Call,
    token: Hidden | None = None,
) -> list[Answer]:
    """Send the calls from the consumer's pod, with the token mounted there unless one is given."""
    contract = integration_env.contract
    workload = deployment(integration_env, CONSUMERS[consumer])
    # One line: the script must not wait for the end of a stream that kubectl may keep open.
    job = Hidden(
        json.dumps({"token": token, "calls": [asdict(call) for call in calls]}) + "\n"
    )
    try:
        result = contract.kubectl(
            "exec",
            "--stdin",
            f"deployment/{workload['metadata']['name']}",
            "--namespace",
            contract.namespace,
            "--container",
            workload["spec"]["template"]["spec"]["containers"][0]["name"],
            "--",
            "python",
            "-c",
            REQUEST_SCRIPT,
            check=False,
            stdin=job,
            timeout=90,
        )
    except subprocess.TimeoutExpired:
        raise PodRequestError(
            f"no answer from the {consumer}'s pod within 90 seconds"
        ) from None
    if result.returncode != 0:
        raise PodRequestError(
            f"request from the {consumer}'s pod ended with exit code "
            f"{result.returncode}: {result.stderr.strip()[-500:]}"
        )
    return [Answer(**item) for item in json.loads(result.stdout)]


def ask_one(
    integration_env: IntegrationEnvironment,
    consumer: str,
    call: Call,
    token: Hidden | None = None,
) -> Answer:
    (answer,) = ask(integration_env, consumer, call, token=token)
    return answer


def wait_for_success(
    integration_env: IntegrationEnvironment, consumer: str, call: Call, timeout: float
) -> None:
    deadline = time.monotonic() + timeout
    while True:
        try:
            last: Answer | PodRequestError = ask_one(integration_env, consumer, call)
        except PodRequestError as error:
            last = error
        if isinstance(last, Answer) and last.status == 200:
            return
        if time.monotonic() > deadline:
            raise TimeoutError(
                f"{call.method} {call.path} from the {consumer}'s pod did not succeed "
                f"within {timeout:.0f} seconds; last result: {last!r}"
            )
        time.sleep(3)


def wait_until_healthy(integration_env: IntegrationEnvironment) -> None:
    """Each consumer reaches a tracker whose database answers."""
    for consumer in CONSUMERS:
        wait_for_success(
            integration_env,
            consumer,
            Call("GET", "/health", authenticated=False),
            timeout=120,
        )


def created(
    integration_env: IntegrationEnvironment, path: str, body: dict[str, object]
) -> int:
    answer = ask_one(integration_env, "orchestrator", Call("PUT", path, body))
    assert answer.status == 201, answer
    return answer.json()["id"]


@contextmanager
def tracker_database(
    integration_env: IntegrationEnvironment,
) -> Generator[psycopg.Connection[tuple[Any, ...]]]:
    """A session as the tracker's own role, over a forward that serves nothing else."""
    contract = integration_env.contract
    env = {
        item["name"]: item
        for item in tracker_container(integration_env, "vikunja-prepare")["env"]
    }
    credentials = secret_data(
        contract,
        contract.namespace,
        env["PGPASSWORD"]["valueFrom"]["secretKeyRef"]["name"],
    )
    with integration_env.forward_manager.scoped_forward(
        contract.namespace,
        required_value(integration_env.lifecycle, "databaseService"),
        required_value(integration_env.lifecycle, "databasePort"),
    ) as port:
        endpoint = replace(
            integration_env.database,
            port=port,
            user=credentials["username"],
            password=credentials["password"],
            database=env["PGDATABASE"]["value"],
        )
        with connect_role(endpoint) as connection:
            yield connection


@dataclass(frozen=True)
class SharedProject:
    """A project that the orchestrator created and shared with the dashboard, read-only."""

    project: int
    task: int
    subtask: int
    # Never shared, for the test that shares it.
    private_project: int
    dashboard_status_before_sharing: int

    def fill(self, path: str) -> str:
        return path.format(
            project=self.project, task=self.task, private=self.private_project
        )


SHARE_WITH_DASHBOARD: dict[str, object] = {"username": "bot-dashboard", "permission": 0}


@pytest.fixture(scope="module", autouse=True)
def tracker_is_healthy(integration_env: IntegrationEnvironment) -> None:
    """An earlier test file can leave the database pod just replaced."""
    wait_until_healthy(integration_env)


@pytest.fixture(scope="module")
def shared(
    integration_env: IntegrationEnvironment, tracker_is_healthy: None
) -> SharedProject:
    run = secrets.token_hex(4)
    project = created(
        integration_env, "/api/v1/projects", {"title": f"integration {run}"}
    )
    private_project = created(
        integration_env, "/api/v1/projects", {"title": f"integration {run} private"}
    )
    tasks = f"/api/v1/projects/{project}/tasks"
    task = created(integration_env, tasks, {"title": "parent"})
    subtask = created(integration_env, tasks, {"title": "child"})
    related = ask_one(
        integration_env,
        "orchestrator",
        Call(
            "PUT",
            f"/api/v1/tasks/{task}/relations",
            {"other_task_id": subtask, "relation_kind": "subtask"},
        ),
    )
    assert related.status == 201, related
    before = ask_one(
        integration_env, "dashboard", Call("GET", f"/api/v1/projects/{project}")
    )
    granted = ask_one(
        integration_env,
        "orchestrator",
        Call("PUT", f"/api/v1/projects/{project}/users", SHARE_WITH_DASHBOARD),
    )
    assert granted.status == 201, granted
    return SharedProject(project, task, subtask, private_project, before.status)


def test_the_tracker_serves_its_api_and_no_web_ui(
    integration_env: IntegrationEnvironment,
) -> None:
    root, login_page, health, info, login, register = ask(
        integration_env,
        "orchestrator",
        *(
            Call(method, path, body, authenticated=False)
            for method, path, body in (
                ("GET", "/", None),
                ("GET", "/login", None),
                ("GET", "/health", None),
                ("GET", "/api/v1/info", None),
                ("POST", "/api/v1/login", {"username": "nobody", "password": "x"}),
                ("POST", "/api/v1/register", {"username": "nobody", "password": "x"}),
            )
        ),
    )
    for page in (root, login_page):
        # 0 would mean that nothing answered, which says nothing about a web UI.
        assert page.status not in {0, 200}, page
        assert "text/html" not in page.content_type, page
        assert "<html" not in page.body.lower(), page
    assert health.status == 200, health
    assert info.status == 200, info
    dockerfile = (REPO_ROOT / "images/vikunja/Dockerfile").read_text(encoding="utf-8")
    version = re.search(r"^ARG VIKUNJA_VERSION=(\S+)$", dockerfile, re.MULTILINE)
    assert version is not None
    assert info.json()["version"] == version.group(1)
    assert info.json()["auth"]["local"]["enabled"] is False
    assert login.status == 404, login
    assert register.status == 404, register


def test_the_orchestrator_relates_tasks_and_updates_one_field(
    integration_env: IntegrationEnvironment, shared: SharedProject
) -> None:
    parent = ask_one(
        integration_env, "orchestrator", Call("GET", f"/api/v1/tasks/{shared.task}")
    )
    assert parent.status == 200, parent
    subtasks = parent.json()["related_tasks"]["subtask"]
    assert [item["id"] for item in subtasks] == [shared.subtask]

    description = "<p>kept by a partial update</p>"
    task = created(
        integration_env,
        f"/api/v1/projects/{shared.project}/tasks",
        {"title": "partial update", "description": description, "priority": 3},
    )
    patched, read = ask(
        integration_env,
        "orchestrator",
        Call(
            "PATCH",
            f"/api/v2/tasks/{task}",
            {"done": True},
            headers={"Content-Type": "application/merge-patch+json"},
        ),
        Call("GET", f"/api/v1/tasks/{task}"),
    )
    assert patched.status == 200, patched
    assert read.status == 200, read
    stored = read.json()
    assert (stored["done"], stored["description"], stored["priority"]) == (
        True,
        description,
        3,
    )


def _delete_temporary_users(connection: psycopg.Connection[tuple[Any, ...]]) -> None:
    connection.execute(
        "DELETE FROM api_tokens WHERE owner_id IN"
        " (SELECT id FROM users WHERE starts_with(username, %s))",
        (TEMPORARY_USER_PREFIX,),
    )
    connection.execute(
        "DELETE FROM users WHERE starts_with(username, %s)", (TEMPORARY_USER_PREFIX,)
    )


def _insert_temporary_user(
    connection: psycopg.Connection[tuple[Any, ...]], token: Hidden
) -> None:
    """An account that provisioning does not manage; its token only lists the routes."""
    now = datetime.now(UTC).replace(tzinfo=None)
    row = connection.execute(
        "INSERT INTO users (username, password, status, issuer, created, updated)"
        " VALUES (%s, '', 0, 'local', %s, %s) RETURNING id",
        (TEMPORARY_USER_PREFIX + secrets.token_hex(4), now, now),
    ).fetchone()
    assert row is not None
    connection.execute(
        "INSERT INTO api_tokens"
        " (title, owner_id, token_sha256, permissions, expires_at, created)"
        " VALUES (%s, %s, %s, %s::json, %s, %s)",
        (
            "integration routes",
            row[0],
            hashlib.sha256(token.encode()).hexdigest(),
            json.dumps({"other": ["routes"]}),
            now + timedelta(minutes=10),
            now,
        ),
    )


def test_every_token_permission_names_a_real_route(
    integration_env: IntegrationEnvironment,
) -> None:
    """Vikunja ignores an unknown permission without a word, so a typo would only show as a 401."""
    token = Hidden(f"tk_{secrets.token_hex(20)}")
    with tracker_database(integration_env) as connection:
        granted: dict[str, dict[str, list[str]]] = dict(
            connection.execute(
                "SELECT u.username, t.permissions FROM api_tokens t"
                " JOIN users u ON u.id = t.owner_id WHERE u.username = ANY(%s)",
                (["bot-dashboard", "bot-orchestrator"],),
            ).fetchall()
        )
        _delete_temporary_users(connection)
        try:
            _insert_temporary_user(connection, token)
            answer = ask_one(
                integration_env,
                "orchestrator",
                Call("GET", "/api/v1/routes"),
                token=token,
            )
        finally:
            _delete_temporary_users(connection)
    assert answer.status == 200, answer
    routes = answer.json()
    assert set(granted) == {"bot-dashboard", "bot-orchestrator"}
    assert all(granted.values())
    unknown = [
        f"{username}: {group}.{verb}"
        for username, permissions in granted.items()
        for group, verbs in permissions.items()
        for verb in verbs
        if verb not in routes.get(group, {})
    ]
    assert not unknown


def test_the_dashboard_reads_only_what_is_shared_with_it(
    integration_env: IntegrationEnvironment, shared: SharedProject
) -> None:
    comment = f"integration {secrets.token_hex(4)}"
    comments = f"/api/v1/tasks/{shared.task}/comments"
    created(integration_env, comments, {"comment": comment})
    project, tasks, task, read_comments = ask(
        integration_env,
        "dashboard",
        *(
            Call("GET", path)
            for path in (
                f"/api/v1/projects/{shared.project}",
                f"/api/v1/projects/{shared.project}/tasks",
                f"/api/v1/tasks/{shared.subtask}",
                comments,
            )
        ),
    )
    assert shared.dashboard_status_before_sharing == 403
    for answer in (project, tasks, task, read_comments):
        assert answer.status == 200, answer
    assert project.json()["id"] == shared.project
    assert shared.task in [item["id"] for item in tasks.json()]
    assert task.json()["id"] == shared.subtask
    assert comment in [item["comment"] for item in read_comments.json()]


# 401 means the token has no scope for the route. A 403 also comes from a project that is only
# shared read-only, which would hide a scope that is too wide, so only the MCP route answers 403.
@pytest.mark.parametrize("consumer", CONSUMERS)
@pytest.mark.parametrize(
    ("method", "path", "denied_status"),
    [
        ("DELETE", "/api/v1/tasks/{task}", 401),
        ("DELETE", "/api/v2/tasks/{task}", 401),
        ("DELETE", "/api/v1/projects/{project}", 401),
        ("DELETE", "/api/v2/projects/{project}", 401),
        ("GET", "/api/v1/tokens", 401),
        ("GET", "/api/v1/user", 401),
        ("GET", "/api/v1/routes", 401),
        ("POST", "/api/v2/mcp", 403),
    ],
)
def test_neither_token_can_delete_or_use_account_routes(
    integration_env: IntegrationEnvironment,
    shared: SharedProject,
    consumer: str,
    method: str,
    path: str,
    denied_status: int,
) -> None:
    body: dict[str, object] | None = (
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        if method == "POST"
        else None
    )
    denied, control = ask(
        integration_env,
        consumer,
        Call(method, shared.fill(path), body),
        Call("GET", f"/api/v1/tasks/{shared.task}"),
    )
    assert denied.status == denied_status, denied
    # The token is valid and the task still exists, so the denial is about this route.
    assert control.status == 200, control


@pytest.mark.parametrize(
    ("method", "path", "body", "success"),
    [
        ("PUT", "/api/v1/projects", {"title": "integration write v1"}, 201),
        ("POST", "/api/v2/projects", {"title": "integration write v2"}, 201),
        ("PUT", "/api/v1/projects/{project}/tasks", {"title": "written v1"}, 201),
        ("POST", "/api/v2/projects/{project}/tasks", {"title": "written v2"}, 201),
        ("POST", "/api/v1/tasks/{task}", {"title": "renamed v1"}, 200),
        ("PATCH", "/api/v2/tasks/{task}", {"title": "renamed v2"}, 200),
        ("PUT", "/api/v1/tasks/{task}/comments", {"comment": "written"}, 201),
        ("PUT", "/api/v1/projects/{private}/users", SHARE_WITH_DASHBOARD, 201),
    ],
)
def test_only_the_orchestrator_writes(
    integration_env: IntegrationEnvironment,
    shared: SharedProject,
    method: str,
    path: str,
    body: dict[str, object],
    success: int,
) -> None:
    headers = (
        {"Content-Type": "application/merge-patch+json"} if method == "PATCH" else {}
    )
    # Neither token can delete, so the projects of earlier runs are still there.
    if path.endswith("/projects"):
        body = {**body, "title": f"{body['title']} {secrets.token_hex(4)}"}
    write = Call(method, shared.fill(path), body, headers)
    denied, control = ask(
        integration_env,
        "dashboard",
        write,
        Call("GET", f"/api/v1/tasks/{shared.task}"),
    )
    # 401 as above: the dashboard token has no write scope on any of these routes.
    assert denied.status == 401, denied
    assert control.status == 200, control
    # The same request succeeds with the other token, so the route exists and the body is valid.
    accepted = ask_one(integration_env, "orchestrator", write)
    assert accepted.status == success, accepted


def test_an_identity_header_is_not_a_login(
    integration_env: IntegrationEnvironment,
) -> None:
    identity = {"Tailscale-User-Login": "platform-owner"}
    forged, control = ask(
        integration_env,
        "dashboard",
        Call("GET", "/api/v1/projects", headers=identity, authenticated=False),
        Call("GET", "/api/v1/projects", headers=identity),
    )
    assert forged.status == 401, forged
    assert control.status == 200, control


def test_other_pods_cannot_connect_to_the_tracker(
    integration_env: IntegrationEnvironment, tmp_path: Path
) -> None:
    """The pod has the release label only, so no egress policy selects it and RustFS admits it."""
    lifecycle = integration_env.lifecycle
    worker = deployment(integration_env, CONSUMERS["orchestrator"])
    tracker_url = next(
        item["value"]
        for item in worker["spec"]["template"]["spec"]["containers"][0]["env"]
        if item["name"] == "VIKUNJA_URL"
    )
    rustfs = urlsplit(required_value(lifecycle, "dbBackupEndpoint"))
    tracker = urlsplit(tracker_url)
    spec = migrator_pod_spec(
        integration_env,
        required_value(lifecycle, "unifiedApiDeployment"),
        "db-migrate",
        command=[
            "python",
            "-c",
            ISOLATION_SCRIPT,
            str(rustfs.hostname),
            str(rustfs.port),
            str(tracker.hostname),
            str(tracker.port),
        ],
        environment=False,
    )
    output = run_one_off_pod(
        integration_env, tmp_path, "tracker-isolation", spec, timeout=180
    )
    match = re.search(r"^RESULT (\{.*\})$", output, re.MULTILINE)
    assert match is not None, output
    assert json.loads(match.group(1)) == {
        "resolved": [True, True],
        "allowed": "connected",
        "blocked": "timeout",
        "allowed_again": "connected",
    }
    # The timeout above did not come from a tracker that was down.
    healthy = ask_one(
        integration_env,
        "orchestrator",
        Call("GET", "/health", authenticated=False),
    )
    assert healthy.status == 200, healthy


def test_the_schema_is_the_one_the_chart_expects(
    integration_env: IntegrationEnvironment,
) -> None:
    arguments = tracker_container(integration_env, "vikunja-prepare")["args"]
    with tracker_database(integration_env) as connection:
        migrations = connection.execute(
            "SELECT max(id), count(*) FROM migration WHERE id ~ '^[0-9]{14}$'"
        ).fetchone()
        role = connection.execute(
            "SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolreplication,"
            " rolbypassrls FROM pg_roles WHERE rolname = current_user"
        ).fetchone()
    assert migrations == (
        option(arguments, "--expected-head"),
        int(option(arguments, "--expected-count")),
    )
    assert role == ("vikunja", False, False, False, False, False)


@pytest.mark.timeout(600)
def test_a_pending_migration_is_backed_up_and_a_downgrade_is_refused(
    integration_env: IntegrationEnvironment, tmp_path: Path
) -> None:
    """The container that the chart runs, with its own Secrets, mounts and database."""
    prepare = "vikunja-prepare"
    arguments = tracker_container(integration_env, prepare)["args"]
    tracker = deployment(integration_env, TRACKER)["metadata"]["name"]
    pending = str(int(option(arguments, "--expected-count")) + 1)
    output = run_one_off_pod(
        integration_env,
        tmp_path,
        "tracker-backup",
        migrator_pod_spec(
            integration_env,
            tracker,
            prepare,
            args=with_option(arguments, "--expected-count", pending),
        ),
        timeout=240,
    )
    stored = re.search(r"backup stored key=(vikunja/\S+)", output)
    assert stored is not None, output
    bucket = required_value(integration_env.lifecycle, "dbBackupBucket")
    # The line that deploy.sh shows to the operator.
    assert re.search(
        rf"^backup s3://{re.escape(bucket)}/{re.escape(stored.group(1))}"
        r" sha256\(cipher\)=[0-9a-f]{64} sha256\(plain\)=[0-9a-f]{64}$",
        output,
        re.MULTILINE,
    ), output

    with pytest.raises(
        RuntimeError, match=r"(?s)ended Failed: .*the image is older than the database"
    ):
        run_one_off_pod(
            integration_env,
            tmp_path,
            "tracker-downgrade",
            migrator_pod_spec(
                integration_env,
                tracker,
                prepare,
                args=with_option(arguments, "--expected-head", "20000101000000"),
            ),
            timeout=180,
        )


def _restart_tracker(integration_env: IntegrationEnvironment) -> None:
    contract = integration_env.contract
    target = (
        f"deployment/{deployment(integration_env, TRACKER)['metadata']['name']}",
        "--namespace",
        contract.namespace,
    )
    contract.kubectl("rollout", "restart", *target)
    rollout = contract.kubectl(
        "rollout", "status", *target, "--timeout=300s", check=False, timeout=330
    )
    if rollout.returncode != 0:
        pods = contract.kubectl(
            "get",
            "pods",
            "--namespace",
            contract.namespace,
            "--selector",
            f"app={TRACKER},app.kubernetes.io/instance={contract.release}",
            check=False,
        )
        raise RuntimeError(
            "The task tracker did not become ready after a restart: "
            f"{rollout.stderr.strip()[-500:]}\n{pods.stdout}"
        )
    wait_until_healthy(integration_env)


def _account_row_versions(
    integration_env: IntegrationEnvironment,
) -> list[tuple[Any, ...]]:
    """Every account and token row with ``xmin``, which changes on each write to the row."""
    with tracker_database(integration_env) as connection:
        return connection.execute(
            "SELECT 'users', id, xmin::text FROM users"
            " UNION ALL SELECT 'api_tokens', id, xmin::text FROM api_tokens"
            " ORDER BY 1, 2"
        ).fetchall()


@pytest.mark.timeout(900)
def test_a_restart_keeps_the_accounts_and_both_tokens(
    integration_env: IntegrationEnvironment, shared: SharedProject
) -> None:
    before = _account_row_versions(integration_env)
    # The owner and the two bots, and one token for each bot.
    assert len(before) >= 5, before
    _restart_tracker(integration_env)
    assert _account_row_versions(integration_env) == before
    for consumer in CONSUMERS:
        answer = ask_one(
            integration_env, consumer, Call("GET", f"/api/v1/projects/{shared.project}")
        )
        assert answer.status == 200, answer


def _pod_uids(integration_env: IntegrationEnvironment, selector_key: str) -> list[str]:
    contract = integration_env.contract
    listing = contract.kubectl(
        "get",
        "pods",
        "--namespace",
        contract.namespace,
        "--selector",
        required_value(integration_env.lifecycle, selector_key),
        "-o",
        "jsonpath={.items[*].metadata.uid}",
    ).stdout
    return sorted(listing.split())


# A failure leaves a valid new token in the Secret, and the next deploy provisions it.
@pytest.mark.timeout(1200)
def test_a_rotated_token_reaches_the_running_consumer(
    integration_env: IntegrationEnvironment, shared: SharedProject, tmp_path: Path
) -> None:
    contract = integration_env.contract
    read = Call("GET", f"/api/v1/projects/{shared.project}")
    consumer = deployment(integration_env, CONSUMERS["dashboard"])
    secret = next(
        volume["secret"]["secretName"]
        for volume in consumer["spec"]["template"]["spec"]["volumes"]
        if volume["name"] == "vikunja-token"
    )
    old = Hidden(secret_data(contract, contract.namespace, secret)["token"])
    new = Hidden(f"tk_{secrets.token_hex(20)}")
    pods = _pod_uids(integration_env, "unifiedApiSelector")
    assert pods
    mounted = ask_one(integration_env, "dashboard", read)
    assert mounted.status == 200, mounted

    patch = tmp_path / "token-patch.json"
    patch.touch(mode=0o600)
    try:
        encoded = base64.b64encode(new.encode()).decode()
        patch.write_text(
            Hidden(json.dumps({"data": {"token": encoded}})), encoding="utf-8"
        )
        # Only the exit code: kubectl can quote the patch in an error.
        patched = contract.kubectl(
            "patch",
            "secret",
            secret,
            "--namespace",
            contract.namespace,
            "--type=merge",
            f"--patch-file={patch}",
            check=False,
        ).returncode
    finally:
        patch.unlink()
    assert patched == 0, f"kubectl could not patch Secret {secret}"
    _restart_tracker(integration_env)

    accepted = ask_one(integration_env, "dashboard", read, token=new)
    assert accepted.status == 200, accepted
    rejected = ask_one(integration_env, "dashboard", read, token=old)
    assert rejected.status == 401, rejected
    # The kubelet refreshes the mounted Secret on its own schedule.
    wait_for_success(integration_env, "dashboard", read, timeout=180)
    assert _pod_uids(integration_env, "unifiedApiSelector") == pods
    unaffected = ask_one(integration_env, "orchestrator", read)
    assert unaffected.status == 200, unaffected
