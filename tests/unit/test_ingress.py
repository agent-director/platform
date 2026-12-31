"""Pure Helm ingress contracts; plugin/container validation belongs to integration."""

import re
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.unit.test_chart_contracts import (
    SCHEMA_ERROR,
    render,
    render_error,
)

Manifest = dict[str, Any]
EMPTY_ITEMS: tuple[object, ...] = ()
EMPTY_MAP: Mapping[str, object] = {}
RELEASE_NAME = "test-release-platform"
RELEASE = "test-release"
NAMESPACE = "ingress-tests"
COMMENT_LINE = re.compile(r"(?m)^[ \t]*#.*$")
TLS_LINE = "tls /etc/caddy/tls/tls.crt /etc/caddy/tls/tls.key"
CONTROL_SERVER = "http://headscale.example.com:8080"


def render_chart(
    chart_dir: str, values: Mapping[str, str | int | bool] | None = None
) -> list[Manifest]:
    cmd = [
        "helm",
        "template",
        "test-release",
        chart_dir,
        "--namespace",
        "ingress-tests",
        # The chart needs a backup recipient to render.
        "--values",
        f"{chart_dir}/ci/test-recipient-values.yaml",
    ]
    for key, value in (values or {}).items():
        rendered = str(value).lower() if isinstance(value, bool) else str(value)
        cmd.extend(["--set", f"{key}={rendered}"])
    result = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return [document for document in yaml.safe_load_all(result.stdout) if document]


@pytest.fixture(scope="module")
def manifests(chart_dir: str) -> list[Manifest]:
    return render_chart(chart_dir, {"caddyTailscale.tailnet": "test.ts.net"})


def find_manifest(manifests: list[Manifest], kind: str, name: str) -> Manifest | None:
    return next(
        (
            document
            for document in manifests
            if document.get("kind") == kind
            and document.get("metadata", EMPTY_MAP).get("name") == name
        ),
        None,
    )


def get_egress_ports(manifest: Manifest) -> list[int]:
    return [
        port["port"]
        for rule in manifest["spec"].get("egress", EMPTY_ITEMS)
        for port in rule.get("ports", EMPTY_ITEMS)
        if "port" in port
    ]


def test_tailscale_deployment(manifests: list[Manifest]) -> None:
    deployment = find_manifest(
        manifests, "Deployment", f"{RELEASE_NAME}-caddy-tailscale"
    )
    assert deployment is not None
    spec = deployment["spec"]["template"]["spec"]
    assert not spec.get("initContainers")
    assert spec["automountServiceAccountToken"] is False
    caddy = next(
        container for container in spec["containers"] if container["name"] == "caddy"
    )
    assert "TS_KUBE_SECRET" not in {variable["name"] for variable in caddy["env"]}
    assert spec["securityContext"]["runAsNonRoot"] is True
    assert caddy["securityContext"]["readOnlyRootFilesystem"] is True
    assert "ALL" in caddy["securityContext"]["capabilities"]["drop"]
    assert deployment["spec"]["strategy"]["type"] == "Recreate"
    assert deployment["spec"]["replicas"] == 1
    ready = {"path": "/ready", "port": "health"}
    assert caddy["startupProbe"] == {
        "httpGet": ready,
        "periodSeconds": 5,
        "timeoutSeconds": 5,
        "failureThreshold": 60,
    }
    assert caddy["readinessProbe"] == {"httpGet": ready, "timeoutSeconds": 5}
    # Losing the tailnet must not restart a running pod.
    assert caddy["livenessProbe"] == {"httpGet": {"path": "/health", "port": "health"}}


@pytest.mark.parametrize("hostname", ["", "edge"], ids=["generated", "configured"])
def test_ready_calls_the_site_through_its_own_node(
    chart_dir: str, hostname: str
) -> None:
    rendered = render_ingress(chart_dir, {"caddyTailscale.hostname": hostname})
    caddyfile = COMMENT_LINE.sub("", caddyfile_of(rendered))
    site = re.search(r"(?m)^(\S+)\.test\.ts\.net \{$", caddyfile)
    assert site is not None
    node = site[1]
    assert re.findall(r"bind tailscale/(\S+)", caddyfile) == [node]
    # The last block, so its end is the end of the file.
    listener = caddyfile[caddyfile.index("\n:8080 {") :]
    assert [line.strip() for line in listener.splitlines() if line.strip()] == [
        ":8080 {",
        "respond /health 200",
        "handle /ready {",
        f"reverse_proxy http://{node}.test.ts.net:80 {{",
        f"header_up Host {node}.test.ts.net",
        f"transport tailscale {node}",
        "handle_response {",
        "respond 200",
        "}",
        "}",
        "}",
        "respond 404",
        "}",
    ]


def test_no_service_exposes_the_ingress_pod(manifests: list[Manifest]) -> None:
    services = [item["spec"] for item in manifests if item["kind"] == "Service"]
    assert services
    for service in services:
        assert service["selector"].get("app") != "caddy-tailscale"
        for port in service["ports"]:
            assert 8080 not in (port["port"], port.get("targetPort"))


def test_caddyfile_structural_contract(manifests: list[Manifest]) -> None:
    """Assert the rendered contract, not binary/plugin compatibility or authentication."""
    config = find_manifest(manifests, "ConfigMap", f"{RELEASE_NAME}-caddy-config")
    assert config is not None
    caddyfile = config["data"]["Caddyfile"]
    assert caddyfile.lstrip().startswith("{")
    for directive in (
        "tailscale {",
        "ephemeral false",
        "read_body 120s",
        "read_header 5s",
        "trusted_proxies static 127.0.0.1/8 ::1/128",
        "bind tailscale/",
        "tailscale_auth",
        "request_header Tailscale-User-Login {http.auth.user.tailscale_user}",
        "request_header Tailscale-Tailnet {http.auth.user.tailscale_tailnet}",
        "order rate_limit before coraza_waf",
        "order request_body before coraza_waf",
        "max_size 10MB",
        '@notChat expression `{http.request.uri.path} != "/v1/chat/completions"`',
        "max_size 1MB",
        "@api path /api /api/* /v1 /v1/*",
        "handle @api {",
        "reverse_proxy test-release-platform-unified-api.ingress-tests.svc.cluster.local:8000",
        "reverse_proxy test-release-platform-frontend.ingress-tests.svc.cluster.local:3000",
        ":8080 {",
        "respond /health 200",
    ):
        assert directive in caddyfile
    assert "handle_path" not in caddyfile, "API paths must not be stripped"
    assert "X-Webauth-User" not in caddyfile
    assert "{http.request.header.Tailscale-User-Login}" not in caddyfile
    assert caddyfile.index("handle @api") < caddyfile.index(
        "reverse_proxy test-release-platform-frontend"
    )


def test_waf_setup_precedes_crs_rules(manifests: list[Manifest]) -> None:
    """CRS rule 901001 answers every request with 500 if its setup is not loaded first."""
    config = find_manifest(manifests, "ConfigMap", f"{RELEASE_NAME}-caddy-config")
    assert config is not None
    caddyfile = config["data"]["Caddyfile"]
    positions = [
        caddyfile.index(directive)
        for directive in (
            "Include @coraza.conf-recommended",
            "Include @crs-setup.conf.example",
            "ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:",
            "ctl:ruleRemoveTargetById=932380;ARGS:json.config_yaml",
            "Include @owasp_crs/",
            "SecArgumentsLimit 2500",
            "SecRuleEngine On",
        )
    ]
    assert positions == sorted(positions)


def test_ingress_port_overrides(chart_dir: str) -> None:
    rendered = render_chart(
        chart_dir,
        {"frontend.service.port": 3339, "unifiedApi.service.port": 8189},
    )
    config = find_manifest(rendered, "ConfigMap", f"{RELEASE_NAME}-caddy-config")
    assert config is not None
    assert (
        "test-release-platform-frontend.ingress-tests.svc.cluster.local:3339"
        in config["data"]["Caddyfile"]
    )
    assert (
        "test-release-platform-unified-api.ingress-tests.svc.cluster.local:8189"
        in config["data"]["Caddyfile"]
    )
    for component, port in (("frontend", 3339), ("unified-api", 8189)):
        deployment = find_manifest(
            rendered, "Deployment", f"{RELEASE_NAME}-{component}"
        )
        service = find_manifest(rendered, "Service", f"{RELEASE_NAME}-{component}")
        assert deployment is not None and service is not None
        container = deployment["spec"]["template"]["spec"]["containers"][0]
        assert container["ports"][0]["containerPort"] == port
        assert service["spec"]["ports"][0]["port"] == port
        assert service["spec"]["ports"][0]["targetPort"] == "http"
        policy = find_manifest(
            rendered, "NetworkPolicy", f"{RELEASE_NAME}-{component}-ingress"
        )
        assert policy is not None
        assert policy["spec"]["ingress"][0]["ports"] == [
            {"protocol": "TCP", "port": port}
        ]
        assert policy["spec"]["ingress"][0]["from"][0]["podSelector"][
            "matchLabels"
        ] == {"app": "caddy-tailscale", "app.kubernetes.io/instance": "test-release"}
    egress = find_manifest(
        rendered, "NetworkPolicy", f"{RELEASE_NAME}-tailscale-egress"
    )
    assert egress is not None
    for component, port in (("frontend", 3339), ("unified-api", 8189)):
        rule = next(
            rule
            for rule in egress["spec"]["egress"]
            if any(
                peer.get("podSelector", EMPTY_MAP)
                .get("matchLabels", EMPTY_MAP)
                .get("app")
                == component
                for peer in rule.get("to", EMPTY_ITEMS)
            )
        )
        assert rule["ports"] == [{"protocol": "TCP", "port": port}]
        assert (
            rule["to"][0]["podSelector"]["matchLabels"]["app.kubernetes.io/instance"]
            == "test-release"
        )


def test_network_policies(manifests: list[Manifest]) -> None:
    ingress = find_manifest(
        manifests, "NetworkPolicy", f"{RELEASE_NAME}-frontend-ingress"
    )
    assert ingress is not None
    labels = ingress["spec"]["ingress"][0]["from"][0]["podSelector"]["matchLabels"]
    assert labels == {
        "app": "caddy-tailscale",
        "app.kubernetes.io/instance": "test-release",
    }
    egress = find_manifest(
        manifests, "NetworkPolicy", f"{RELEASE_NAME}-tailscale-egress"
    )
    assert egress is not None
    assert egress["spec"]["ingress"] == []
    assert set(egress["spec"]["policyTypes"]) == {"Ingress", "Egress"}
    assert {53, 443, 3478, 3000, 8000} <= set(get_egress_ports(egress))
    for rule in egress["spec"]["egress"]:
        for destination in rule.get("to", EMPTY_ITEMS):
            if "ipBlock" in destination:
                assert destination["ipBlock"]["cidr"] == "0.0.0.0/0"
                assert {
                    "10.0.0.0/8",
                    "172.16.0.0/12",
                    "192.168.0.0/16",
                    "169.254.0.0/16",
                } <= set(destination["ipBlock"]["except"])
    api = find_manifest(
        manifests, "NetworkPolicy", f"{RELEASE_NAME}-unified-api-ingress"
    )
    assert api is not None
    callers = api["spec"]["ingress"][0]["from"]
    assert [caller["podSelector"]["matchLabels"] for caller in callers] == [
        {"app": "caddy-tailscale", "app.kubernetes.io/instance": "test-release"},
        {"app": "workers", "app.kubernetes.io/instance": "test-release"},
    ]


def test_tailscale_disabled(chart_dir: str) -> None:
    rendered = render_chart(chart_dir, {"caddyTailscale.enabled": False})
    for kind, suffix in (
        ("Deployment", "caddy-tailscale"),
        ("ConfigMap", "caddy-config"),
        ("NetworkPolicy", "tailscale-egress"),
    ):
        assert find_manifest(rendered, kind, f"{RELEASE_NAME}-{suffix}") is None
    frontend_ingress = find_manifest(
        rendered, "NetworkPolicy", f"{RELEASE_NAME}-frontend-ingress"
    )
    assert frontend_ingress is not None
    assert frontend_ingress["spec"]["ingress"] == []
    assert frontend_ingress["spec"]["egress"] == []


@pytest.mark.parametrize("component,port", [("frontend", 3000), ("unifiedApi", 8000)])
def test_disabled_backend_has_no_caddy_egress(
    chart_dir: str, component: str, port: int
) -> None:
    # The migrator is unified-api's initContainer, and workers and the task tracker both require it.
    rendered = render_chart(
        chart_dir,
        {
            f"{component}.enabled": False,
            "dbMigrator.enabled": False,
            "vikunja.enabled": False,
            "workers.enabled": False,
        },
    )
    egress = find_manifest(
        rendered, "NetworkPolicy", f"{RELEASE_NAME}-tailscale-egress"
    )
    assert egress is not None
    assert port not in get_egress_ports(egress)
    config = find_manifest(rendered, "ConfigMap", f"{RELEASE_NAME}-caddy-config")
    assert config is not None
    assert f":{port}" not in config["data"]["Caddyfile"]


# The listener every override Caddyfile ends with: /health plus a /ready handler that
# calls the site through the tailnet, so the override has the shape of a full config.
READY_LISTENER = """\
:8080 {
    respond /health 200
    handle /ready {
        reverse_proxy http://{{ include "platform.tailscaleHostname" . }}.{{ .Values.caddyTailscale.tailnet }}:80 {
            header_up Host {{ include "platform.tailscaleHostname" . }}.{{ .Values.caddyTailscale.tailnet }}
            transport tailscale {{ include "platform.tailscaleHostname" . }}
            handle_response {
                respond 200
            }
        }
    }
    respond 404
}
"""
NODE = '{{ include "platform.tailscaleHostname" . }}'
SITE_ADDRESS = f"{NODE}.{{{{ .Values.caddyTailscale.tailnet }}}}"
BIND = f"bind tailscale/{NODE}"
CONTROL_URL = "caddyTailscale.controlUrl"
CADDY_CONFIG = "caddyTailscale.caddyConfig"
TLS_SECRET = "caddyTailscale.tls.secretName"
NO_CONTROL_URL = "has no control_url line"
OTHER_CONTROL_URL = "every control_url line must equal"
NO_TLS = f"has no `{TLS_LINE}` line"
OTHER_TLS = "another `tls` directive"
OTHER_CONTROL = "https://controlplane.tailscale.com"


def override_config(
    global_lines: tuple[str, ...] = (),
    site_lines: tuple[str, ...] = (),
    bind_lines: tuple[str, ...] = (BIND,),
) -> str:
    """A minimal Caddyfile; lines go in the tailscale block or at the top of the site block."""
    lines = [
        "{",
        "    tailscale {",
        "        ephemeral false",
        *(f"        {line}" for line in global_lines),
        "    }",
        "}",
        "",
        f"{SITE_ADDRESS} {{",
        *(f"    {line}" for line in (*site_lines, *bind_lines)),
        "    respond 200",
        "}",
        "",
    ]
    return "\n".join(lines) + READY_LISTENER


def caddyfile_of(rendered: list[Manifest]) -> str:
    config = find_manifest(rendered, "ConfigMap", f"{RELEASE_NAME}-caddy-config")
    assert config is not None
    return str(config["data"]["Caddyfile"])


def ingress_pod(rendered: list[Manifest]) -> Manifest:
    deployment = find_manifest(
        rendered, "Deployment", f"{RELEASE_NAME}-caddy-tailscale"
    )
    assert deployment is not None
    return deployment["spec"]["template"]["spec"]


def render_ingress(
    chart_dir: str,
    settings: Mapping[str, str] | None = None,
    json_settings: Mapping[str, object] | None = None,
) -> list[Manifest]:
    return render(
        Path(chart_dir),
        {"caddyTailscale.tailnet": "test.ts.net", **(settings or {})},
        json_settings=json_settings or {},
        release=RELEASE,
        namespace=NAMESPACE,
    )


def ingress_error(
    chart_dir: str,
    settings: Mapping[str, str] | None = None,
    json_settings: Mapping[str, object] | None = None,
) -> str:
    return render_error(
        Path(chart_dir),
        {"caddyTailscale.tailnet": "test.ts.net", **(settings or {})},
        json_settings=json_settings or {},
        release=RELEASE,
        namespace=NAMESPACE,
    )


def test_default_render_has_no_control_url_or_tls(manifests: list[Manifest]) -> None:
    caddyfile = COMMENT_LINE.sub("", caddyfile_of(manifests))
    assert not re.search(r"(?m)^[ \t]*control_url\b", caddyfile)
    assert not re.search(r"(?m)^[ \t]*tls\b", caddyfile)
    pod = ingress_pod(manifests)
    assert "tls" not in {volume["name"] for volume in pod["volumes"]}
    mounts = pod["containers"][0]["volumeMounts"]
    assert "/etc/caddy/tls" not in {mount["mountPath"] for mount in mounts}


def test_control_url_and_tls_secret(chart_dir: str) -> None:
    rendered = render_ingress(
        chart_dir,
        {TLS_SECRET: "ingress-cert"},
        {CONTROL_URL: CONTROL_SERVER},
    )
    caddyfile = caddyfile_of(rendered)
    block = re.search(
        r"(?m)^[ \t]*tailscale \{\n(?P<body>(?:[ \t]+[^}\n]*\n)*)[ \t]*\}", caddyfile
    )
    assert block is not None
    assert f"control_url {CONTROL_SERVER}" in block["body"]
    site = re.search(
        r"(?m)^ingress-tests-platform-[0-9a-f]{4}\.test\.ts\.net \{\n(?P<first>.*)$",
        caddyfile,
    )
    assert site is not None
    assert site["first"].strip() == TLS_LINE
    pod = ingress_pod(rendered)
    assert {"name": "tls", "secret": {"secretName": "ingress-cert"}} in pod["volumes"]
    assert {
        "name": "tls",
        "mountPath": "/etc/caddy/tls",
        "readOnly": True,
    } in pod["containers"][0]["volumeMounts"]


def test_tls_secret_name_is_quoted(chart_dir: str) -> None:
    rendered = render_ingress(chart_dir, {TLS_SECRET: "yes"})
    assert {"name": "tls", "secret": {"secretName": "yes"}} in ingress_pod(rendered)[
        "volumes"
    ]


@pytest.mark.parametrize(
    "url",
    [
        "ftp://x",
        "evil http://x",
        "http://a b",
        'http://x"}',
        "http://x{y}",
        "http://u:p@x",
        "https://headscale.example.com\n",
        "https://x.example.com\ntls internal",
    ],
)
def test_control_url_is_restricted(chart_dir: str, url: str) -> None:
    assert SCHEMA_ERROR in ingress_error(chart_dir, json_settings={CONTROL_URL: url})


@pytest.mark.parametrize("url", ["https://headscale.example.com", CONTROL_SERVER])
def test_control_url_accepts_http_and_https(chart_dir: str, url: str) -> None:
    rendered = render_ingress(chart_dir, json_settings={CONTROL_URL: url})
    assert f"control_url {url}\n" in caddyfile_of(rendered)


@pytest.mark.parametrize(
    ("setting", "config", "message"),
    [
        pytest.param(CONTROL_URL, override_config(), NO_CONTROL_URL, id="no-control"),
        pytest.param(
            CONTROL_URL,
            override_config(global_lines=(f"# control_url {CONTROL_SERVER}",)),
            NO_CONTROL_URL,
            id="commented-control",
        ),
        pytest.param(
            CONTROL_URL,
            override_config(
                global_lines=("control_url https://controlplane.tailscale.com",)
            ),
            OTHER_CONTROL_URL,
            id="other-control",
        ),
        pytest.param(
            CONTROL_URL,
            override_config(
                global_lines=(
                    f"control_url {CONTROL_SERVER}",
                    "control_url https://controlplane.tailscale.com",
                )
            ),
            OTHER_CONTROL_URL,
            id="second-control",
        ),
        pytest.param(
            CONTROL_URL,
            override_config(
                global_lines=("control_url http://headscaleXexample.com:8080",)
            ),
            OTHER_CONTROL_URL,
            id="lookalike-control",
        ),
        pytest.param(TLS_SECRET, override_config(), NO_TLS, id="no-tls"),
        pytest.param(
            TLS_SECRET,
            override_config(site_lines=("tls internal",)),
            NO_TLS,
            id="tls-internal",
        ),
        pytest.param(
            TLS_SECRET,
            override_config(site_lines=("tls admin@example.com",)),
            NO_TLS,
            id="tls-email",
        ),
        pytest.param(
            TLS_SECRET,
            override_config(site_lines=(f"# {TLS_LINE}",)),
            NO_TLS,
            id="commented-tls",
        ),
        pytest.param(
            TLS_SECRET,
            override_config(
                site_lines=(
                    "reverse_proxy https://upstream.example.com {",
                    "    transport http {",
                    "        tls",
                    "    }",
                    "}",
                )
            ),
            NO_TLS,
            id="tls-in-transport",
        ),
        *(
            pytest.param(
                CONTROL_URL,
                override_config(global_lines=(f"control_url {CONTROL_SERVER}", *extra)),
                OTHER_CONTROL_URL,
                id=f"control-{name}",
            )
            for name, extra in {
                "double-quoted": (f'"control_url" {OTHER_CONTROL}',),
                "backtick": (f"`control_url` {OTHER_CONTROL}",),
                "one-line-block": (f"n1 {{ control_url {OTHER_CONTROL} }}",),
                "continuation": ("control_url \\", f"    {OTHER_CONTROL}"),
                "inline-comment-word": (f"control_url {OTHER_CONTROL} # control_url",),
            }.items()
        ),
        pytest.param(
            CONTROL_URL,
            override_config(global_lines=(f'"control_url" {CONTROL_SERVER}',)),
            OTHER_CONTROL_URL,
            id="control-only-quoted",
        ),
        pytest.param(
            CONTROL_URL,
            override_config(global_lines=(f"control_url {OTHER_CONTROL} # x",)),
            OTHER_CONTROL_URL,
            id="control-other-with-comment",
        ),
        pytest.param(
            CONTROL_URL,
            override_config(global_lines=(f"control_url {OTHER_CONTROL}",)).replace(
                "\n", "\r\n"
            ),
            OTHER_CONTROL_URL,
            id="control-other-crlf",
        ),
        pytest.param(
            TLS_SECRET,
            override_config(site_lines=(TLS_LINE.replace("tls.key", "tls.pem"),)),
            NO_TLS,
            id="tls-other-key-file",
        ),
        *(
            pytest.param(
                TLS_SECRET,
                override_config(site_lines=(TLS_LINE, *extra)),
                OTHER_TLS,
                id=f"tls-{name}",
            )
            for name, extra in {
                "second-internal": ("tls internal",),
                "second-email": ("tls admin@example.com",),
                "double-quoted": ('"tls" internal',),
                "backtick": ("`tls` internal",),
                "one-line-block": ("n1 { tls internal }",),
                "continuation": ("tls \\", "    internal"),
                "block": ("tls {", "    protocols tls1.3", "}"),
                "second-ours-with-other-key": (f"{TLS_LINE} /etc/other.key",),
            }.items()
        ),
        pytest.param(
            TLS_SECRET,
            override_config(site_lines=("tls internal",)).replace("\n", "\r\n"),
            NO_TLS,
            id="tls-internal-crlf",
        ),
    ],
)
def test_override_must_use_the_setting(
    chart_dir: str, setting: str, config: str, message: str
) -> None:
    settings = {TLS_SECRET: "ingress-cert"} if setting == TLS_SECRET else {}
    json_settings: dict[str, object] = {CADDY_CONFIG: config}
    if setting == CONTROL_URL:
        json_settings[CONTROL_URL] = CONTROL_SERVER
    assert message in ingress_error(chart_dir, settings, json_settings)


def test_override_with_both_directives_renders(chart_dir: str) -> None:
    config = override_config(
        global_lines=(f"control_url {CONTROL_SERVER}",), site_lines=(TLS_LINE,)
    )
    rendered = render_ingress(
        chart_dir,
        {TLS_SECRET: "ingress-cert"},
        {CONTROL_URL: CONTROL_SERVER, CADDY_CONFIG: config},
    )
    caddyfile = caddyfile_of(rendered)
    assert f"control_url {CONTROL_SERVER}" in caddyfile
    assert TLS_LINE in caddyfile


NO_BIND = "caddyConfig has no `bind tailscale/"


@pytest.mark.parametrize(
    "bind_lines",
    [
        pytest.param((), id="none"),
        pytest.param(("bind tailscale/other",), id="other-node"),
        pytest.param((f"{BIND}-2",), id="longer-node-name"),
        pytest.param((f"# {BIND}",), id="commented"),
        pytest.param((f'"bind" tailscale/{NODE}',), id="quoted"),
        pytest.param((f"{BIND}\\", "    other"), id="continuation"),
        pytest.param((f"n1 {{ {BIND} }}",), id="one-line-block"),
    ],
)
def test_override_must_bind_the_node_of_its_pod(
    chart_dir: str, bind_lines: tuple[str, ...]
) -> None:
    config = override_config(bind_lines=bind_lines)
    assert NO_BIND in ingress_error(chart_dir, json_settings={CADDY_CONFIG: config})


@pytest.mark.parametrize("line_break", ["\n", "\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize(
    "bind_line",
    [BIND, f"{BIND}  ", f"{BIND} # own node"],
    ids=["exact", "space", "comment"],
)
def test_override_that_binds_the_node_of_its_pod_renders(
    chart_dir: str, bind_line: str, line_break: str
) -> None:
    config = override_config(bind_lines=(bind_line,)).replace("\n", line_break)
    rendered = render_ingress(chart_dir, json_settings={CADDY_CONFIG: config})
    assert "bind tailscale/" in caddyfile_of(rendered)


TRANSPORT_TLS = (
    "reverse_proxy https://upstream.example.com {",
    "    transport http {",
    "        tls",
    "    }",
    "}",
    "reverse_proxy https://other.example.com { transport http { tls } }",
)


@pytest.mark.parametrize("line_break", ["\n", "\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize(
    ("global_lines", "site_lines"),
    [
        pytest.param(
            (f"control_url {CONTROL_SERVER} # the mock control server",),
            (f"{TLS_LINE} # served from the Secret",),
            id="inline-comments",
        ),
        pytest.param(
            (f"control_url {CONTROL_SERVER}",),
            (TLS_LINE, *TRANSPORT_TLS),
            id="bare-tls-in-transport",
        ),
        pytest.param(
            (f"control_url {CONTROL_SERVER}   ", f"# control_url {OTHER_CONTROL}"),
            (f"{TLS_LINE}  ", "# tls internal"),
            id="trailing-space-and-comments",
        ),
    ],
)
def test_override_with_harmless_variations_renders(
    chart_dir: str,
    line_break: str,
    global_lines: tuple[str, ...],
    site_lines: tuple[str, ...],
) -> None:
    config = override_config(global_lines, site_lines).replace("\n", line_break)
    rendered = render_ingress(
        chart_dir,
        {TLS_SECRET: "ingress-cert"},
        {CONTROL_URL: CONTROL_SERVER, CADDY_CONFIG: config},
    )
    assert find_manifest(rendered, "ConfigMap", f"{RELEASE_NAME}-caddy-config")


NO_READY = "caddyConfig must contain the shipped `handle /ready` block"
TRANSPORT = f"transport tailscale {NODE}"
READY_OPEN = "    handle /ready {\n"
READY_PROXY = f"reverse_proxy http://{SITE_ADDRESS}:80 {{"
LISTENER_END = "    respond 404\n"
TAILSCALE_PROXY = f"""\
    handle /other {{
        reverse_proxy http://other.test.ts.net:80 {{
            {TRANSPORT}
        }}
    }}
"""


def ready_block(body: str) -> str:
    return f"    handle /ready {{\n{body}\n    }}\n"


def replace_ready_handler(replacement: str) -> str:
    """The override with another handler in place of the one for /ready."""
    config = override_config()
    start = config.index(READY_OPEN)
    end = config.index(LISTENER_END)
    return config[:start] + replacement + config[end:]


def edit_override(old: str, new: str) -> str:
    """The override with one change, which must apply."""
    config = override_config()
    assert config.count(old) == 1
    return config.replace(old, new)


@pytest.mark.parametrize("line_break", ["\n", "\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize(
    "config",
    [
        pytest.param(replace_ready_handler(""), id="no-handler"),
        pytest.param(
            replace_ready_handler("    respond /ready 200\n" + TAILSCALE_PROXY),
            id="respond-and-unrelated-proxy",
        ),
        pytest.param(
            replace_ready_handler(ready_block("        respond 200") + TAILSCALE_PROXY),
            id="handler-without-proxy",
        ),
        *(
            pytest.param(edit_override(old, new), id=name)
            for name, old, new in (
                ("other-path", "handle /ready {", "handle /readyz {"),
                ("commented-handler", "handle /ready {", "# handle /ready {\n{"),
                ("commented-transport", TRANSPORT, f"# {TRANSPORT}"),
                ("other-transport", TRANSPORT, "transport http"),
                ("other-node", TRANSPORT, "transport tailscale other"),
                ("longer-node-name", TRANSPORT, f"{TRANSPORT}-2"),
                ("continuation", TRANSPORT, f"header_up X \\\n{TRANSPORT}"),
                ("quoted", TRANSPORT, f'"transport" tailscale {NODE}'),
                ("inline-comment", TRANSPORT, f"{TRANSPORT} # own node"),
                # Caddy answers these without the proxy, or asks something else than the site.
                (
                    "respond-before-proxy",
                    READY_OPEN,
                    f"{READY_OPEN}        respond 200\n",
                ),
                (
                    "respond-after-proxy",
                    f"        }}\n    }}\n{LISTENER_END}",
                    f"        }}\n        respond 200\n    }}\n{LISTENER_END}",
                ),
                (
                    "proxy-for-another-path",
                    READY_PROXY,
                    READY_PROXY.replace("reverse_proxy", "reverse_proxy /never"),
                ),
                ("redir", READY_OPEN, f"    redir /ready /health\n{READY_OPEN}"),
                ("rewrite", READY_OPEN, f"    rewrite /ready /health\n{READY_OPEN}"),
                ("other-listener", ":8080 {", ":8081 {"),
                # Caddy tries a site address with a path before the one without.
                (
                    "site-for-the-path",
                    ":8080 {\n",
                    ":8080/ready {\n    respond 200\n}\n:8080 {\n",
                ),
                (
                    "regular-expression",
                    READY_OPEN,
                    f"    @r path_regexp ^/ready$\n    respond @r 200\n{READY_OPEN}",
                ),
                (
                    "block-before-the-handler",
                    READY_OPEN,
                    f"    handle /other {{\n        respond 200\n    }}\n{READY_OPEN}",
                ),
                (
                    "other-target-port",
                    READY_PROXY,
                    READY_PROXY.replace(":80 {", ":81 {"),
                ),
            )
        ),
    ],
)
def test_override_needs_the_shipped_ready_block(
    chart_dir: str, config: str, line_break: str
) -> None:
    config = config.replace("\n", line_break)
    assert NO_READY in ingress_error(chart_dir, json_settings={CADDY_CONFIG: config})


@pytest.mark.parametrize("line_break", ["\n", "\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize(
    "transport",
    [TRANSPORT, f"{TRANSPORT}  ", f"\t{TRANSPORT}", f"\n# /ready }}\n{TRANSPORT}"],
    ids=["exact", "trailing-space", "tab", "after-blank-and-comment-line"],
)
def test_override_with_the_shipped_ready_block_renders(
    chart_dir: str, transport: str, line_break: str
) -> None:
    config = edit_override(TRANSPORT, transport)
    rendered = render_ingress(
        chart_dir, json_settings={CADDY_CONFIG: config.replace("\n", line_break)}
    )
    assert "handle /ready {" in caddyfile_of(rendered)


@pytest.mark.parametrize("blank", ["  ", "\t"], ids=["spaces", "tab"])
def test_white_space_between_the_words_of_the_ready_block_may_differ(
    chart_dir: str, blank: str
) -> None:
    config = override_config()
    for words in (
        ":8080 {",
        "handle /ready {",
        "reverse_proxy http://",
        ":80 {",
        "header_up Host ",
        "transport tailscale ",
        "handle_response {",
        "                respond 200",
    ):
        assert config.count(words) == 1
        indent = words[: len(words) - len(words.lstrip())]
        config = config.replace(words, indent + words.lstrip().replace(" ", blank))
    rendered = render_ingress(chart_dir, json_settings={CADDY_CONFIG: config})
    assert f"header_up{blank}Host{blank}" in caddyfile_of(rendered)


@pytest.mark.parametrize(
    ("namespace", "settings"),
    [
        (NAMESPACE, {"caddyTailscale.hostname": "ready-ingress"}),
        ("ready", {}),
        (NAMESPACE, {CONTROL_URL: "https://ready.example.com"}),
        (NAMESPACE, {CONTROL_URL: "https://hs.example.com/ready"}),
    ],
    ids=["hostname", "namespace", "control-host", "control-path"],
)
def test_a_name_that_starts_with_ready_is_no_mention_of_the_path(
    chart_dir: str, namespace: str, settings: dict[str, str]
) -> None:
    rendered = render(
        Path(chart_dir),
        {"caddyTailscale.tailnet": "test.ts.net", **settings},
        release=RELEASE,
        namespace=namespace,
    )
    assert any("Caddyfile" in (item.get("data") or {}) for item in rendered)


@pytest.mark.parametrize(
    "setting",
    # Helm removes a default that is set to null.
    [{"caddyTailscale.tls.unknownKey": "x"}, {TLS_SECRET: None}],
    ids=["unknown-key", "no-secret-name"],
)
def test_tls_rejects_other_keys_and_a_missing_secret_name(
    chart_dir: str, setting: dict[str, object]
) -> None:
    assert SCHEMA_ERROR in ingress_error(chart_dir, json_settings=setting)


def test_disabled_ingress_skips_the_directive_checks(chart_dir: str) -> None:
    rendered = render_ingress(
        chart_dir,
        {"caddyTailscale.enabled": "false"},
        {CONTROL_URL: CONTROL_SERVER, CADDY_CONFIG: replace_ready_handler("")},
    )
    assert find_manifest(rendered, "ConfigMap", f"{RELEASE_NAME}-caddy-config") is None


def test_admin_allowlist_change_restarts_the_api(chart_dir: str) -> None:
    def api_template(allowlist: list[str]) -> Manifest:
        rendered = render_ingress(
            chart_dir, json_settings={"adminAllowlist": allowlist}
        )
        deployment = find_manifest(
            rendered, "Deployment", f"{RELEASE_NAME}-unified-api"
        )
        assert deployment is not None
        return deployment["spec"]["template"]

    first = api_template(["admin@example.com"])
    second = api_template(["admin@example.com", "mock-admin@example.com"])
    checksums = [
        template["metadata"]["annotations"]["checksum/admin-allowlist"]
        for template in (first, second)
    ]
    assert all(checksums)
    assert checksums[0] != checksums[1]
    assert first != second
