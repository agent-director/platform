# ADR 006: Bifrost Model Gateway

## Status
Accepted

This record supersedes the part of [ADR 004](004-shunt-middleware-removal.md) that forwards LLM requests to LiteLLM and relies on LiteLLM for load balancing and retries. The rest of ADR 004 stands: the Shunt and Omnigent components stay removed, the Unified API does not optimize prompts, and response caching stays off.

Number 005 is reserved for the core data model record, so the gap in numbering is intentional.

## Context
Agents and workflows should ask for a logical model such as `code-writer`. The platform should turn that name into a concrete provider and model, and move to the next one when the first fails. Each logical model has an ordered list of deployments, and a deployment is one provider, model, and endpoint. The platform database holds this model catalog and is the canonical source for it, so the gateway has to accept that data from the platform and apply it without a restart.

LiteLLM does not fit that well:

- The chart runs it from a static file, `charts/platform/files/litellm_config.yaml`, so a model change needs a new ConfigMap and a rollout.
- Its alternative, storing models in a database, needs a LiteLLM-owned schema and a master key next to the platform database.
- It does not pass custom request parameters through by default. [An issue](https://github.com/BerriAI/litellm/issues/18039), closed as not planned, reports a 400 for custom `extra_body` parameters unless the client nests them a second time. In-cluster `llama-server` deployments need `cache_prompt` and `lora` to arrive unchanged.
- An earlier project test recorded that it keeps retrying a deployment that answers 403 (quota exhausted), and found no setting to change that.

The LiteLLM points come from that issue and earlier project work, and were not tested again here. Only Bifrost was tested for this record.

Two alternatives were rejected. Staying on LiteLLM with its model database keeps the limits above. Rendering its config file from the platform database and restarting it is not a live change.

## Decision
We replace LiteLLM with [Bifrost](https://github.com/maximhq/bifrost). LiteLLM is not kept as a fallback gateway. The chart keeps LiteLLM, off by default because of CVE-2026-111182 in its `orjson`, until the gateway chart change swaps it out.

Codes such as A16 refer to rows in the tables under [Spike Results](#spike-results).

### Pinned source and image
We build the gateway image ourselves from the Bifrost source, without its web UI. The official image is not used at runtime.

| Item | Pinned value |
|---|---|
| Go module | `github.com/maximhq/bifrost/transports/v2` at `v2.9.2` |
| Commit | `8dd4e5ce78e8571546a0020561ae66b141cc4ceb` |
| Module hash | `h1:Qx4j+3J7eSFbJZUJsidTYiXfJ4lAYe8Mo7C6ZB3Y1JE=` |
| Go | 1.27.5 (upstream uses 1.27.4) |
| `golang.org/x/net` | 0.64.0 (upstream uses 0.63.0) |

There are two reasons to build it:

- The web UI cannot be turned off in the official image (A16). In our build, one empty file replaces the UI files, and every UI path returns 404 (H2).
- The official image fails this repository's vulnerability scan with 6 HIGH findings. So does a build with upstream's own versions. The two newer versions above clear them, measured on arm64 (H7, H8).

No upstream source file is patched, but the dependency set is no longer exactly the one upstream released.

The image also contains filtered copies of the vendor's pricing file and model-parameter file, which Bifrost reads from local paths. This record calls the two files datasheets.

v2.9.2 was the newest v2.9 release on 2026-12-21, 3.4 days after it was published. This repository installs packages only after they are 2 days old, and we applied the same rule here.

### The platform database is canonical
- Bifrost's configuration database is a copy. A reconciler in the Unified API writes providers, keys, routing rules, and the proxy's virtual key through Bifrost's management API. It runs after each catalog change and on a timer that repairs drift.
- Each logical name becomes one Bifrost routing rule: a match on the name, one target, and an ordered list of fallbacks. Names must match a strict pattern of lowercase letters, digits, and hyphens.
- Extra request parameters (`extra_body`) belong to each deployment. Bifrost sends the same parameters to every hop, so the catalog rejects a chain whose deployments differ in `extra_body` or in their effective `cache_enabled`.
- Each distinct combination of provider type, `api_base`, `query_params`, and credential becomes one Bifrost provider with one key (I12). That combination never changes for an existing provider. Bifrost refuses `query_params` in `base_url`, so they go into a path setting on the provider (I6, I7).
- Model and routing changes apply without a restart. A new or changed provider credential, a change to `config.json`, and new datasheets need a rollout of the gateway.
- Bifrost runs as one replica with the `Recreate` strategy and its own PostgreSQL database. A rollout therefore interrupts model calls briefly.
- The Unified API must also run one replica with the `Recreate` strategy, so that only one reconciler writes at a time. The chart does not set that yet. Running more replicas needs a lock first.

### Request path
- All model traffic, including traffic from workers, goes through the Unified API. Workers get no network path to the gateway.
- The Unified API builds the request it sends to Bifrost from an allowlist of headers and body fields. It rewrites `model` to the resolved logical name, and removes `fallbacks` and every client `x-bf-*` header.
- It sets the attribution headers (`x-bf-dim-*`) itself:
  - `principal` is the authenticated caller, a user or a workload.
  - `project` and `user` are set only for human requests: `user` is the platform user, and `project` is sent once the Unified API has checked that user's membership.
  - `claimed_project` and `run` are set only for workload requests. They are the workload's own claims, which the Unified API cannot confirm. `claimed_project` is sent only when it names an existing project.
- Extra parameters come only from the catalog; any the client sends are dropped. They are taken from a copy that the reconciler stores once a revision is fully applied to the gateway for that logical name, not from the newest catalog entry. When the resolved deployments have a non-empty `extra_body`, the Unified API adds those fields, never over one that is already set, and sends `x-bf-passthrough-extra-params: true`. Otherwise it does not send that header.
- The Unified API calls Bifrost's inference routes with a virtual key: Bifrost's own API key for callers, which lists the providers and models it may use. Bifrost generates its value (I3), so the reconciler reads it through the management API and passes it to the proxy in memory.
- The reconciler uses the admin credential. It runs inside the Unified API, so that process holds the credential too. This is not an isolation boundary.

### Hardening settings
Trimmed from the configurations that ran in the tests. `proxy_config` comes from the egress run, and the collector entry in `no_proxy` from a later check (G15). The tests also listed `run` in `prometheus_labels`. It is left out here, because every run id would create new series without limit; it stays available in logs and traces (G6). `logs_store` has the same settings, including the database name, as `config_store`. Host names are placeholders. The login fields are left out: `admin_username` and `admin_password` under `auth_config`, and `user` and `password` under each store's `config`. Both passwords and the admin user name were `env.<NAME>` references.

```json
{
  "version": 2,
  "source_of_truth": "config.json",
  "encryption_key": "env.BIFROST_ENCRYPTION_KEY",
  "client": {
    "enforce_auth_on_inference": true,
    "enable_logging": true,
    "disable_content_logging": true,
    "allow_direct_keys": false,
    "log_retention_days": 7,
    "prometheus_labels": ["project", "user", "principal", "claimed_project"],
    "header_filter_config": {"allowlist": [], "denylist": ["*"]}
  },
  "governance": {"auth_config": {"is_enabled": true}},
  "config_store": {"enabled": true, "type": "postgres", "config": {"host": "<postgres-host>", "port": "5432", "db_name": "bifrost", "ssl_mode": "verify-full", "max_idle_conns": 2, "max_open_conns": 10}},
  "framework": {"pricing": {"pricing_url": "file:///opt/bifrost/pricing.filtered.json", "model_parameters_url": "file:///opt/bifrost/model-parameters.filtered.json", "mcp_library_sync_interval": 0}},
  "proxy_config": {"enabled": true, "type": "http", "url": "http://<egress-proxy>:8888", "enable_for_inference": true, "enable_for_api": true, "no_proxy": "<in-cluster-model-host>,<otel-collector>"},
  "plugins": [{"enabled": true, "name": "otel", "config": {"service_name": "bifrost", "collector_url": "http://<otel-collector>:4318/v1/traces", "trace_type": "genai_extension", "protocol": "http", "disable_content_logging": true}}]
}
```

- `source_of_truth: "config.json"` makes these settings win on every restart. Providers, keys, rules, and virtual keys are left out of the file, so those written by the reconciler survive.
- `denylist: ["*"]` stops callers from adding upstream headers. An empty filter does not.
- PostgreSQL's private CA is supplied through `PGSSLROOTCERT`.
- Provider keys are `env.CRED_<credential id>` references, with the id written as hex digits without hyphens. The Unified API does not handle key values in normal operation.
- `disable_content_logging` is set twice: in `client` for the request log, and in the `otel` plugin for traces. Without the second one, prompts and answers are exported (G14).
- An in-cluster model server with a private CA uses the provider setting `network_config.ca_cert_pem` with the value `env.BIFROST_UPSTREAM_CA`, plus `allow_private_network: true`.

### Prompt caching only
Provider prompt caching is on: the reconciler sets `prompt_cache.auto_inject: true` on each provider except in-cluster model servers. The provider reuses the repeated part of a prompt and still produces a new answer. In-cluster servers are left out because reusing a prefix across different LoRA scales would be wrong.

Gateway response caching is not deployed. That means no `semanticcache` plugin, no vector store, and no `x-bf-cache-key` header. A stored answer would be returned again on a retry or a regenerate.

### No direct egress
NetworkPolicy gives Bifrost no direct route to the internet. That is the control. Bifrost's `proxy_config` only routes traffic, and an admin can change it (G13).

Provider traffic goes through a forward proxy that allows `CONNECT` only to hosts listed in Helm values. Only that proxy may send model traffic to port 443 outside the cluster. The Unified API and the Tailscale ingress keep their own port 443 rules, which this decision does not change.

tinyproxy was the smaller of the two proxies that passed (D10). Whether to build it ourselves or use the tested `ubuntu/squid` image is settled with the gateway chart change.

## Spike Results
The tests ran on 2026-12-21 and 2026-12-22 (UTC) on linux/arm64, with PostgreSQL 18.7 and mock OpenAI-compatible upstreams on a private Docker network. Each request carried a unique id, and claims about what an upstream received come from the mock's own request log.

Two kinds of image were tested:

- **Official image:** `maximhq/bifrost:v2.9.2@sha256:1d0a243bf1d1c3e52c4673e0b8a0fca937774c3172e46023d1b5865cde76352e`. Tables A to G and table I were measured on this image.
- **Source build:** the image we will ship, without the datasheet files, and the same build with upstream's own Go and `golang.org/x/net` versions. Table H covers these. H3 and H4 list the checks that were repeated on them. Everything else in the other tables was not.

Basis is **runtime** (observed by running it) or **source** (read in the release's source, documentation, or published metadata). Result is one of:

- **Pass** or **Fail**: the requirement was met or not met.
- **Control**: a deliberate failure case that failed as it should.
- **Recorded**: a behaviour with no pass condition.
- **Hazard**: a behaviour that a later change must guard against.

### Start, database, and authentication

| # | Requirement | Evidence | Basis | Result |
|---|---|---|---|---|
| A1 | Know the listening ports | One listener on 8080 serves management, inference, `/metrics`, `/health`, and the web UI | runtime, source | Recorded |
| A2 | Start on an empty database without contacting the vendor | With filtered local datasheets and no route out: ready after 8.5 s, `/health` 200 | runtime | Pass |
| A3 | A2 fails without datasheet settings | Exit 1, `failed to resolve hostname: lookup getbifrost.ai` | runtime | Control |
| A4 | A2 fails when the datasheet file is missing | Exit 1, `no such file or directory` | runtime | Control |
| A5 | Start with empty datasheets (`{}` for both) | Ready, `/health` 200 | runtime | Pass |
| A6 | PostgreSQL with `verify-full` and a private CA through `PGSSLROOTCERT` | Ready; `pg_stat_ssl` shows TLSv1.3 | runtime | Pass |
| A7 | The same through `SSL_CERT_FILE` | Ready. Public hosts still verify, because Go also reads `/etc/ssl/certs`. With `SSL_CERT_DIR` pointing at the private CA as well, they fail | runtime | Pass |
| A8 | A6 fails with no CA or the wrong CA | Both exit 1, `certificate signed by unknown authority` | runtime | Control |
| A9 | Explicit pool sizes and log store | Accepted for both stores; 4 connections per database after the load runs | runtime | Pass |
| A10 | Admin authentication active from the first request | Polling began before the container started. The first answers were 401; there was no 200 and no setup-token window | runtime | Pass |
| A11 | Management and inference authenticate separately | See the matrix under Excerpts | runtime | Pass |
| A12 | A credential limited to inference | A virtual key works on `/v1/*` and gets 401 on `/metrics` and every `/api/*` route tried. The admin credential gets 401 on `/v1/*` | runtime | Pass |
| A13 | Inference requires a credential by default | With `enforce_auth_on_inference` left out, the effective value is `true` and chat without a credential is 401 | runtime | Pass |
| A14 | `/metrics` access | 401 without a credential, 200 with the admin credential. Listing it in `whitelisted_routes` opens it to everyone; `/api/providers` stays 401 | runtime | Recorded |
| A15 | A virtual key with `allowed_models: ["*"]` admits every configured model | 403 `model_blocked` for a model that the upstream's `/v1/models` does not list. `allow_all_providers: true` does the same. Explicit model names give 200 | runtime, source | Fail |
| A16 | Turn off the web UI | `/`, `/login`, and `/workspace/providers` return 200 `text/html` without a credential. No switch found in the config schema, environment variables, or documentation. The source build removes the pages (H2) | runtime, source | Fail |
| A17 | Memory with filtered datasheets | Idle 114.5 MiB; 99-103 MiB at 50 requests/s for 60 s; peak RSS 223 MB; 3000 of 3000 answered 200; p99 9.9 ms | runtime | Recorded |
| A18 | Memory with full datasheets | Idle 276 MiB; 275-280 MiB under the same load; peak RSS 343 MB; 3000 of 3000 answered 200; p99 47.9 ms | runtime | Recorded |
| A19 | File settings win on restart | A header filter changed through the API went back to `denylist: ["*"]`; providers, rules, and the virtual key created through the API remained | runtime | Pass |
| A20 | Change the encryption key on an existing database | Exit 1, `failed to decrypt virtual key value` | runtime | Recorded |
| A21 | Rotate the admin password | After container replacement the new password works and the old one gets 401 | runtime | Pass |
| A22 | `/v1/models` lists the configured models | 200 with a virtual key. It lists upstream models such as `adp-primary/m-mock-a`, not logical names | runtime | Recorded |
| A23 | Start without an encryption key | Bifrost logs a warning, starts, and stores secrets in clear | source | Hazard |
| A24 | Start without `config.json` | The path is `$APP_DIR/config.json`, by default `/app/data/config.json`. With no route to the vendor it exits 1. With a route it starts on SQLite files instead of PostgreSQL. Management routes and `/metrics` then return 403, and `/v1/models` returns an empty list without a credential | runtime, source | Recorded |
| A25 | Encrypted listener | Port 8080 is plain HTTP, and the server has no TLS setting | source | Recorded |

### Logical names and fallback

| # | Requirement | Evidence | Basis | Result |
|---|---|---|---|---|
| B1 | An ordered chain per logical name, declared on the server | One routing rule per name; a 4-hop chain ran in order | runtime | Pass |
| B2 | The primary returning 500, 429, or 403 reaches the secondary | All three did, and the client got 200 | runtime | Pass |
| B3 | Other primary failures | 400, 401, 404, 408, 422, 502, 503, 504, and connection refused also fall back, so an invalid client request is sent to every hop | runtime | Recorded |
| B4 | How 403 is treated compared with 429 and 5xx | With `max_retries: 2`, 500 and 429 make 3 attempts on the primary before fallback (about 1.5 s). 403 and 400 make 1 attempt (0.05 s) | runtime | Recorded |
| B5 | Every hop fails | The client gets the primary's status and message, with a `fallback_attempts[]` list | runtime | Recorded |
| B6 | Fallback for streaming requests | A primary 500 or 403 falls back before the first byte. Failure in the middle of a stream was not tested | runtime | Pass |
| B7 | Changes apply live | Six rule changes at about 54 ms each; the first request after each one used the new rule | runtime | Pass |
| B8 | Changes need no restart | `docker inspect` showed the same restart count (0) and start time before and after | runtime | Pass |
| B9 | A client sends its own `fallbacks` | Ignored when the matched rule has fallbacks. When it has none, Bifrost uses the client's list, after a primary 500 and after a 400. An empty list in the rule does not prevent this. A virtual key limited to the primary did | runtime, source | Hazard |
| B10 | A client names `provider/model` directly | The rule is bypassed if the virtual key allows that model. With `regex:.*`, a provider that did not exist was replaced by another granted one | runtime | Hazard |
| B11 | An unknown logical name | With `regex:.*` on the virtual key it is sent to a provider unchanged. With explicit model lists it is 400 `could not auto resolve a provider` | runtime | Recorded |
| B12 | Private-network upstreams need an admin to allow them | Create is 400 without `allow_private_network`. With it, 401 without a credential and 200 with one | runtime | Pass |
| B13 | The primary is not granted on the virtual key | The caller gets 200 from the fallback, with no error. `bifrost_error_requests_total` counts it with `error_type="policy_provider_blocked"` and `fallback_index="0"`. For a model that is not granted, the type is `policy_model_blocked` (source) | runtime, source | Hazard |

### Private CA for model servers

| # | Requirement | Evidence | Basis | Result |
|---|---|---|---|---|
| C1 | Trust a private CA through `network_config.ca_cert_pem` | 200 from a TLS mock | runtime | Pass |
| C2 | The same with an `env.<NAME>` value | 200; a read returns the reference unchanged | runtime | Pass |
| C3 | C1 fails with no CA or the wrong CA | 502 `certificate signed by unknown authority`; nothing reached the upstream | runtime | Control |
| C4 | Compare a literal CA after a read | The value is masked and cannot be compared | runtime | Recorded |

### Egress proxy and datasheets

| # | Requirement | Evidence | Basis | Result |
|---|---|---|---|---|
| D1 | Provider traffic goes through the proxy | `api.openai.com` answered 401 `Incorrect API key provided`, and the proxy log shows the `CONNECT` | runtime | Pass |
| D2 | A provider re-pointed to a host that is not allowed is refused | 502 `proxy refused CONNECT to attacker.example:443: 403 Filtered` | runtime | Pass |
| D3 | A suffix trick is refused | `api.openai.com.attacker.example` got 403 from both proxies | runtime | Pass |
| D4 | D1 fails with the proxy setting removed | 502, name lookup failed (no route) | runtime | Control |
| D5 | In-cluster hosts bypass the proxy | Hosts listed in `no_proxy` were reached directly, by full name or by suffix (`.svc,.svc.cluster.local`). Similar names such as `mock-a.ns.svc.cluster.local.evil.example` still went to the proxy, as did every host with an empty list | runtime | Pass |
| D6 | Proxy setting declared in the config file | Applied at start; turning it off through the API was undone on restart | runtime | Pass |
| D7 | Accepted proxy types | Global: `http` works, `env` is 400 `invalid proxy type`. Per provider: `http` works, and `none` inherits the global proxy, also after a restart. `environment` was tried only without `HTTPS_PROXY` | runtime | Recorded |
| D8 | Per-provider `proxy_config: {"type": "env"}` | Accepted with 200; traffic then goes direct and ignores the global proxy | runtime | Hazard |
| D9 | Clear a per-provider `proxy_config` with `null` | 200, and it applies in memory, but the stored value returns after a restart. `prompt_cache: null` does clear | runtime, source | Hazard |
| D10 | Choose the smaller proxy that passes | tinyproxy 1.11.3: 19.6 MB image, 2.4 MiB memory, ran read-only and non-root. squid 6.13: 333 MB, 11.8 MiB. Both passed every check | runtime | Pass |
| D11 | When `base_url` is resolved | On write. A host the pod cannot resolve is 400 `failed to resolve hostname` | runtime | Recorded |
| D12 | A filtered datasheet is accepted | 29 of 9,025 pricing rows (24 KB) and 35 of 17,295 parameter rows (144 KB). A row was kept when its key, or the part after the last `/`, was exactly one of the chosen model names. The names in the test were stand-ins, not the platform's list. The rule matches across vendors, so `gpt-4o` also keeps `azure/gpt-4o` | runtime | Pass |
| D13 | A self-written datasheet is accepted | A 2-row pricing file and `{}` for parameters started an empty database and gave correct costs, including for a custom provider name | runtime | Pass |
| D14 | LiteLLM's public price file works as `pricing_url` | Exit 1, `failed to unmarshal pricing data` | runtime | Fail |
| D15 | Fetch the datasheets at start through the proxy | The `proxy_config` setting is not used for this. With `HTTPS_PROXY` set and `getbifrost.ai` resolvable, the gateway became ready | runtime | Recorded |
| D16 | Datasheet licence | None is stated for the files. The repository licence and the vendor's site terms could each apply; see [Where the datasheets come from](#where-the-datasheets-come-from) | source | Recorded |

### Extra parameters and caching

| # | Requirement | Evidence | Basis | Result |
|---|---|---|---|---|
| E1 | Extra parameters reach a custom OpenAI provider by default | `cache_prompt` and `lora` are dropped without an error (200) | runtime | Fail |
| E2 | The same with `x-bf-passthrough-extra-params: true` | Both arrive verbatim | runtime | Pass |
| E3 | The second hop receives them after a primary 500 | Both hops carried the fields | runtime | Pass |
| E4 | A request without the fields never carries them | Neither hop carried them | runtime | Control |
| E5 | A server-side passthrough setting for custom providers | None found; the flag is read only from the request header | source | Fail |
| E6 | Server-side passthrough with the built-in `vllm` or `sgl` provider | The fields arrive with no header. Each server is one key (`vllm_key_config.url`, `model_name`), and rules can pin `key_id` | runtime, source | Pass |
| E7 | Fallback from `vllm` to a custom provider | A failed `vllm` primary passes the fields on to the custom provider, without a header | runtime | Recorded |
| E8 | `vllm` or `sgl` as the base type of a custom provider | Not allowed. CA and private-network settings are per provider, so all `vllm` keys share them | source | Recorded |
| E9 | Identify the caching features | The `semanticcache` plugin, which needs a vector store and engages on `x-bf-cache-key` or `default_cache_key`, and the provider setting `prompt_cache` | runtime, source | Recorded |
| E10 | No response cache by default | Two identical requests made two upstream calls, also with `x-bf-cache-key` | runtime | Pass |
| E11 | `prompt_cache.auto_inject` on an Anthropic-type provider | Exactly one marker added; a client's own marker is left alone; none when off | runtime | Pass |
| E12 | `prompt_cache.auto_inject` on a custom OpenAI provider | Nothing added for a local model name. A model named `gpt-5.6` does get `prompt_cache_breakpoint` | runtime | Pass |
| E13 | `max_completion_tokens` reaches the upstream | Unchanged. A client `max_tokens` is converted to `max_completion_tokens`, on custom and `vllm` providers | runtime | Pass |

### Provider keys

| # | Requirement | Evidence | Basis | Result |
|---|---|---|---|---|
| F1 | Point a key at a different environment variable | `env.CRED_A` to `env.CRED_B` through the API; the upstream saw the new key with no restart | runtime | Pass |
| F2 | Reference a variable that was absent at start | 400 `Key value must not be empty`; the old key keeps working | runtime | Recorded |
| F3 | Pick up a new value after the container is replaced | The same key row sent the new value with no API call, and a variable added at that point was accepted | runtime | Pass |
| F4 | Read a key from a mounted file | Not supported, and silent. Five path forms were accepted with 200 and sent as the literal bearer string | runtime, source | Fail |
| F5 | Read a key from Vault | 400; the open-source build has no resolver | runtime, source | Recorded |
| F6 | Set a literal key through the API | Live, with no restart. The literal does not appear in a database dump; `env.` references are stored in clear | runtime | Pass |
| F7 | Key values are redacted in reads | The full value was absent from the 5 routes checked. The first 4 and last 4 characters are shown for values of 9 characters or more | runtime | Pass |
| F8 | Write a redacted value back | The stored secret is kept | runtime | Recorded |
| F9 | Limit which variables a key may reference | No limit. A key set to `env.BIFROST_ENCRYPTION_KEY` sent the encryption key to the upstream | runtime | Hazard |
| F10 | Other fields that accept `env.<NAME>` | In `network_config`: `extra_headers`, whose values are sent to the upstream, and `ca_cert_pem`. In `proxy_config`: `url`, `username`, `password`, and `ca_cert_pem` | source | Hazard |

### Headers, attribution, and operation

| # | Requirement | Evidence | Basis | Result |
|---|---|---|---|---|
| G1 | `denylist: ["*"]` blocks `x-bf-eh-*` | None reached the upstream | runtime | Pass |
| G2 | Other extra-header filters | With both lists empty, `evil` and `openai-organization` were forwarded; `x-api-key` and `cookie` were blocked. With `openai-organization` on the allowlist, only that one was forwarded | runtime | Hazard |
| G3 | `x-bf-eh-authorization` with empty lists | Did not replace the provider key: the upstream got one `Authorization` header. An allowlist that names `authorization` is 400 | runtime | Pass |
| G4 | Client `Authorization`, `Cookie`, and unknown headers | None forwarded | runtime | Pass |
| G5 | Attribution in `/metrics` | `project`, `run`, `user`, `principal`, and `claimed_project` all present when listed in `client.prometheus_labels`; an unlisted one is absent | runtime | Pass |
| G6 | Attribution in OpenTelemetry and request logs | Every `x-bf-dim-*` value appears, including unlisted ones | runtime | Pass |
| G7 | Header spelling for a label with an underscore | `x-bf-dim-claimed-project` does not fill `claimed_project`; `x-bf-dim-claimed_project` does | runtime | Recorded |
| G8 | Cost per request | Empty for a custom provider until its name has a datasheet row or a price override (`PUT /api/models/datasheet/overrides`); then correct in `bifrost_cost_total` and the logs | runtime | Recorded |
| G9 | An ownership marker for managed objects | Rules and virtual keys return `description` in lists. Keys accept it but never return it. Providers have none. Provider and key names are unique (409); rule names are not | runtime | Recorded |
| G10 | More than one admin credential | No: one username and password. `POST /api/session/login` gives a token for the same account | runtime, source | Recorded |
| G11 | Run with a read-only root filesystem | Only `/app/data/logs` is created, on the declared volume `/app/data`. With that read-only too, the entrypoint exits 1 unless `BIFROST_SKIP_WRITE_CHECK=1`; then it ran normally | runtime | Pass |
| G12 | Health endpoint | `GET /health` on 8080, no credential. With PostgreSQL paused it is 503 after 10 s, while inference still answered 200 | runtime | Recorded |
| G13 | What else the admin credential can do | Register a local (`stdio`) MCP server, which runs a command inside the gateway container. Change the egress proxy setting until the next restart (D6) | runtime, source | Hazard |
| G14 | Keep prompts and answers out of traces | `client.disable_content_logging` does not cover the `otel` plugin: the text was exported. With the plugin's own `disable_content_logging: true` it was not, and spans still arrived | runtime | Hazard |
| G15 | Trace export and the egress proxy | With `enable_for_api: true`, traces go through the global proxy. It refused them, and they were lost with only a log line. With the collector in `no_proxy` they arrived | runtime | Hazard |
| G16 | Cost precision | A 64-bit float, stored and returned without rounding, so it carries float noise (`3.0864174999999996`). There is no fixed number of decimals: 22 places were needed in the tests, and one vendor price needs 24 | runtime, source | Recorded |

### Source build

"Ours" is the build with the pinned versions above. "Upstream versions" is the same build with Go 1.27.4 and `golang.org/x/net` 0.63.0.

| # | Requirement | Evidence | Basis | Result |
|---|---|---|---|---|
| H1 | Compile without the UI files | One empty file, `bifrost-http/ui/.keep`, is enough. With no `ui` directory, or an empty one, the build fails | runtime | Pass |
| H2 | No UI pages are served | `/`, `/login`, `/setup`, and `/workspace/providers` return 404 `text/plain` in both builds. The login API behind them still answers: 200 with the right password, 401 with a wrong one | runtime | Pass |
| H3 | Behaviour matches the official image | One script printed 44 lines per image, and only the UI lines differed, for both builds. It covered login, management and inference authentication, fallback on 500, 429, and 403 (streaming and not), C1, C3 (no CA), E1 to E3, G1, and G5. Separate runs repeated A2, A3, A6, and A8 (no CA), with the same results | runtime | Pass |
| H4 | Run locked down | Ready, and fallback works, with `--read-only`, `--cap-drop ALL`, `no-new-privileges`, a read-only `/app/data`, and `BIFROST_SKIP_WRITE_CHECK=1` | runtime | Pass |
| H5 | Fetch the source at a pinned hash | The Go module proxy returned it in 1.1 s. The hash was checked against `sum.golang.org`, and the recorded origin is the commit above | runtime | Pass |
| H6 | Two ways of fetching give the same program | A build from the git commit and one from the module proxy had the same binary SHA-256 (upstream versions) | runtime | Pass |
| H7 | Official image passes the vulnerability scan | Trivy 0.75.0 with this repository's settings: 6 HIGH findings, in `golang.org/x/net` 0.63.0 and the Go 1.27.4 standard library, all with fixes. Upstream versions: the same 6 | runtime | Fail |
| H8 | Our build passes the vulnerability scan | 0 HIGH, 0 CRITICAL, on arm64 | runtime | Pass |
| H9 | Upstream signatures | The tag and commit are unsigned. No signature, attestation, provenance, or SBOM was found for the official image | source | Recorded |
| H10 | Build cost and size | Upstream versions: 2 min 30 s with no cache on a 10-core Mac, 89 s of it compiling. Ours: 121 s compiling. Both are 110 MB compressed; the official image is 121 MB. The times are from separate runs on a machine shared with other work | runtime | Recorded |
| H11 | Image settings match the official image | User, entrypoint, command, environment, volume, port, and health check are identical (upstream versions) | runtime | Pass |

Startup on an empty database took 8.5 s in the first run (A2). In the later run it took 20.1 s for the official image, 22.7 s with upstream versions, and 18.1 s for ours.

### Management API writes

| # | Requirement | Evidence | Basis | Result |
|---|---|---|---|---|
| I1 | Update a provider without `network_config` | 200, and the stored settings are wiped: `base_url`, `ca_cert_pem`, and `allow_private_network` are gone. The next request tried `api.openai.com`. The test network had no route, so nothing left it | runtime | Hazard |
| I2 | Update a virtual key's `provider_configs` | The list replaces every grant. A provider left out loses its grant (403). An entry without `allowed_models` allows none (403). An entry without its `id` is a new one, and without `key_ids` it has no keys (400). An entry with its `id` keeps its keys when `key_ids` is left out. An update without `provider_configs` changes no grants | runtime | Hazard |
| I3 | Choose the virtual key's value | A `value` in the request is ignored with 200. Deleting and recreating the key gives a new `id` and value, and the old value gets 401 | runtime | Recorded |
| I4 | A change is saved, but the running gateway does not take it | 500, with the change already in the database: rule write, virtual key update, provider update, any key write or delete. 200 and only a log: virtual key create, the model lookup after a provider or key write, and deletes of rules, virtual keys, and providers. A provider delete can also leave its database row. Provider, rule, and virtual key lists read the database; key lists read memory | source | Hazard |
| I5 | Rule priority | Lower numbers run first. The default is 0, and each priority can be used once per scope (409) | runtime, source | Recorded |
| I6 | `base_url` with a query string | 400 `base URL must not contain credentials, a query, or a fragment` | runtime | Fail |
| I7 | Send a query string another way | `custom_provider_config.request_path_overrides` works: `{"chat_completion": "/v1/chat/completions?api-version=2026-01-01"}` arrived verbatim. Streaming needs its own `chat_completion_stream` entry, or it uses the default path. The documentation says the `gemini` and `bedrock` base types do not support this setting | runtime, source | Pass |
| I8 | An absolute URL in `request_path_overrides` | The request goes to that URL and ignores `base_url` | runtime | Hazard |
| I9 | `base_url` that ends in `/v1` | The upstream sees `/v1/v1/chat/completions` | runtime | Hazard |
| I10 | Delete an object that does not exist | Provider: 200. Key: 404. Rule or virtual key: 404 (source) | runtime, source | Recorded |
| I11 | How long a provider or key write takes | It also looks up the provider's models, for up to 15 s | source | Recorded |
| I12 | Several credentials or provider types behind one provider | A provider's base type cannot be changed after creation. Bifrost picks among all of a provider's keys that admit the model, and can move to another one on a retry | source | Recorded |

### Answers later changes need

| Question | Answer |
|---|---|
| How do we mark objects we own? | G9: names start with `adp-`, and `description` is `managed-by=agent-director`. Rules and virtual keys return the description; for providers and keys only the name can be checked |
| Can there be more than one admin credential? | G10: no |
| Which paths does Bifrost write? | G11: only `/app/data/logs` |
| Where is the health endpoint? | G12: `/health` on 8080 |
| What do the management calls look like? | Excerpts (routing rule) and the appendix |
| Does `max_completion_tokens` arrive unchanged? | E13: yes |
| Do the attribution labels reach `/metrics`? | G5: all five did in the test. We use four, without `run` |
| Is a response cache on by default? | E10: no |
| What does `prompt_cache.auto_inject` add? | E11 and E12: one marker for Anthropic-type providers, nothing for a custom provider unless the model has an OpenAI name |

### Not tested
- Our image on linux/amd64, which is the only platform this repository's CI builds. A build was started under emulation and did not finish. No amd64 image was run.
- Our image with the datasheet files built in.
- Our image under load. The memory and latency figures (A17, A18) are from the official image.
- Our image with the egress proxy, provider keys, prompt caching, restarts, and anything else that H3 and H4 do not list.
- Bifrost's browser pages for MCP sign-in, which our build would lack according to comments in the source.
- A primary that hangs, failure in the middle of a stream, weighted load balancing across targets, and whether Bifrost skips a failing deployment for a time (cooldown).
- Real model servers: vLLM, SGLang, llama.cpp, and Anthropic. Whether older servers accept `max_completion_tokens`, and whether real providers act on the injected cache markers, is therefore unknown.
- Anything on Kubernetes: NetworkPolicy, a rollout, `fsGroup`, the read-only root filesystem, and probes.
- Refilling an empty database from the reconciler.
- Whether a price override survives a restart.
- Per-provider proxy type `environment` with `HTTPS_PROXY` set.
- Several Bifrost replicas. The vendor documentation says to run one for the open-source build with PostgreSQL.
- Memory limits, longer load, and the `/openai` and `/anthropic` compatibility routes.

### Excerpts
Dockerfile for our build, trimmed. The final stage copies the binary and entrypoint onto a pinned Alpine base and keeps upstream's image settings. The tested build did not contain the datasheet files; the instruction that copies them in is still to be added.

```dockerfile
FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS builder
WORKDIR /app
RUN apk upgrade --no-cache && \
    apk add --no-cache gcc musl-dev sqlite-dev binutils binutils-gold
ENV CGO_ENABLED=1 GOOS=linux GOWORK=off
ARG VERSION=2.9.2
ARG SUM=h1:Qx4j+3J7eSFbJZUJsidTYiXfJ4lAYe8Mo7C6ZB3Y1JE=
RUN go mod download -json "github.com/maximhq/bifrost/transports/v2@v${VERSION}" > /tmp/mod.json && \
    grep -qF "\"Sum\": \"${SUM}\"" /tmp/mod.json && \
    cp -r "$(go env GOMODCACHE)/github.com/maximhq/bifrost/transports/v2@v${VERSION}/." . && \
    chmod -R u+w . && \
    go get golang.org/x/net@v0.64.0 && \
    go mod download && go mod verify
# go:embed needs one file. Without ui/index.html, every UI path is a 404.
RUN mkdir bifrost-http/ui && touch bifrost-http/ui/.keep
RUN go build -ldflags="-w -s -X main.Version=v${VERSION} -extldflags '-static'" \
    -a -trimpath -tags "sqlite_static" -o /app/main ./bifrost-http
```

The remaining excerpts are from the official image. Container host names are shortened and credentials are redacted. `adp-primary` and `adp-secondary` are the two test providers, backed by `mock-a` and `mock-b`.

Authentication (columns trimmed; the other `/api/*` routes tried matched `/api/providers`). `/` is the web UI, which is 404 in our build:

```text
none               | /api/providers=401 | /metrics=401 | /v1/models=401 | chat=401 | /=200 | /health=200
basic(admin)       | /api/providers=200 | /metrics=200 | /v1/models=401 | chat=401 | /=200 | /health=200
bearer b64(admin)  | /api/providers=200 | /metrics=200 | /v1/models=401 | chat=401 | /=200 | /health=200
x-bf-vk            | /api/providers=401 | /metrics=401 | /v1/models=200 | chat=200 | /=200 | /health=200
bearer vk          | /api/providers=401 | /metrics=401 | /v1/models=200 | chat=200 | /=200 | /health=200
bearer garbage     | /api/providers=401 | /metrics=401 | /v1/models=401 | chat=401 | /=200 | /health=200
x-bf-vk wrong      | /api/providers=401 | /metrics=401 | /v1/models=401 | chat=401 | /=200 | /health=200
```

Create the routing rule for `code-writer`, `POST /api/routing/rules`:

```json
{"name": "adp-code-writer", "description": "managed-by=agent-director", "enabled": true, "cel_expression": "model == \"code-writer\"", "targets": [{"provider": "adp-primary", "model": "qwen-coder-local", "weight": 1}], "fallbacks": ["adp-secondary/deepseek-local"], "scope": "global", "priority": 10}
```
```json
{"message": "Routing rule created successfully", "rule": {"id": "<rule-id>", "config_hash": "", "name": "adp-code-writer", "description": "managed-by=agent-director", "enabled": true, "cel_expression": "model == \"code-writer\"", "targets": [{"provider": "adp-primary", "model": "qwen-coder-local", "weight": 1}], "fallbacks": ["adp-secondary/deepseek-local"], "scope": "global", "scope_id": null, "chain_rule": false, "priority": 10, "created_at": "2026-12-21T23:42:16.489029469Z", "updated_at": "2026-12-21T23:42:16.489029469Z"}}
```

Mock upstream log for a 403 fallback, then for extra parameters on both hops (B2, E3):

```json
{"mock": "mock-a", "answered": 403, "headers": {"authorization": "Bearer <MOCK_A_KEY>"}, "body": {"model": "qwen-coder-local", "messages": [{"role": "user", "content": "id=fb403-96b4e466"}]}}
{"mock": "mock-b", "answered": 200, "headers": {"authorization": "Bearer <MOCK_B_KEY>"}, "body": {"model": "deepseek-local", "messages": [{"role": "user", "content": "id=fb403-96b4e466"}]}}
{"mock": "mock-a", "answered": 500, "headers": {"authorization": "Bearer <MOCK_A_KEY>"}, "body": {"model": "qwen-coder-local", "messages": [{"role": "user", "content": "id=pthop2-bbc84d7a"}], "cache_prompt": false, "lora": [{"id": 0, "scale": 0.5}]}}
{"mock": "mock-b", "answered": 200, "headers": {"authorization": "Bearer <MOCK_B_KEY>"}, "body": {"model": "deepseek-local", "messages": [{"role": "user", "content": "id=pthop2-bbc84d7a"}], "cache_prompt": false, "lora": [{"id": 0, "scale": 0.5}]}}
```

`/metrics` for one request that fell back, and for a separate request with a known price (empty labels removed):

```text
bifrost_error_requests_total{claimed_project="cp1",error_type="provider_server_error",fallback_index="0",method="chat_completion",model="qwen-coder-local",principal="svc1",project="p2",provider="adp-primary",routing_engine_used="routing-rule,core",routing_rule_name="adp-code-writer",run="r1",status_code="500",user="u1",virtual_key_name="adp-proxy"} 1
bifrost_success_requests_total{claimed_project="cp1",fallback_index="1",method="chat_completion",model="deepseek-local",principal="svc1",project="p2",provider="adp-secondary",routing_engine_used="routing-rule,core",routing_rule_name="adp-code-writer",run="r1",selected_key_name="adp-secondary-key",user="u1",virtual_key_name="adp-proxy"} 1
bifrost_cost_total{fallback_index="0",method="chat_completion",model="gpt-4o-mini",project="cost-after",provider="adp-primary",selected_key_name="adp-primary-key",virtual_key_name="adp-proxy"} 0.02
```

Request log for the fallback hop, `GET /api/logs/{id}` (shortened). Each hop is its own row. `cost` is present only when a price exists:

```json
{"id": "1f46ab61-...", "parent_request_id": "0ee579f1-...", "provider": "adp-secondary", "model": "deepseek-local", "fallback_index": 1, "selected_key_name": "adp-secondary-key", "virtual_key_name": "adp-proxy", "routing_rule_name": "adp-code-writer", "latency": 4.355708, "upstream_latency": 3.541625, "overhead_latency": 0.814083, "status": "success", "token_usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}, "metadata": {"claimed_project": "cp1", "principal": "svc1", "project": "p2", "run": "r1", "unlisted": "zz", "user": "u1"}}
```

`docker inspect -f '{{.RestartCount}} {{.State.StartedAt}}'`, identical before and after the management calls (B8):

```text
0 2026-12-21T23:41:38.206855465Z
```

`docker stats` and the load script (A17, A18). Each is one 60 s run against a mock upstream, with 2 KB prompts, logging and tracing on, and no memory or CPU limit:

```text
filtered  idle:  114.5MiB cpu=0.01%
filtered  t=40s: 103.2MiB cpu=9.62%
filtered  sent=3000 in 60.0s = 50.0 rps codes={200: 3000} p50=3.0ms p95=5.2ms p99=9.9ms
full      idle:  276.4MiB cpu=0.01%
full      t=40s: 274.5MiB cpu=7.16%
full      sent=3000 in 60.0s = 50.0 rps codes={200: 3000} p50=3.2ms p95=44.3ms p99=47.9ms
```

tinyproxy log and settings (D1, D2):

```text
Request (file descriptor 4): CONNECT api.openai.com:443 HTTP/1.1
Established connection to host "api.openai.com" using file descriptor 5.
Request (file descriptor 6): CONNECT attacker.example:443 HTTP/1.1
Proxying refused on filtered domain "attacker.example"

ConnectPort 443
FilterType ere
FilterDefaultDeny Yes
# filter file: ^api\.openai\.com$
```

## Choices Made After Testing
The tests left four questions with more than one workable answer. The project owner decided each one.

### How Bifrost gets provider keys
**Decision:** environment references. Credentials are listed in Helm values, and adding or rotating one is a Helm upgrade that rolls the gateway pod (F2, F3). With one replica, that is a short interruption for all model traffic. The Unified API does not handle key values in normal operation. Whoever holds the admin credential could still extract them (F9, F10, G13).

**Rejected:** sending literal values through the management API. Changes would be live (F6), but the Unified API would have to read and send the keys. Mounted key files were not an option, because Bifrost does not support them (F4).

### Where the datasheets come from
Bifrost needs a pricing file and a model-parameter file to start on an empty database (A3).

**Decision:** ship the vendor's files, filtered to what the platform uses (D12), in our public gateway image.

No licence is stated for these files. The vendor's site terms prohibit reproducing and distributing site content, while the source repository is Apache-2.0. We found nothing that says which applies, and this is not a legal conclusion. The project owner chose this option knowing that.

If the vendor objects, the tested fallback is a pricing file we write ourselves, with `{}` for the parameters (D13).

**Rejected:** a private image, using self-written files from the start, and downloading the files when the gateway starts (D15).

### How extra parameters reach custom providers
Bifrost drops extra parameters for custom providers unless the request has a header, and no server setting replaces that header (E1, E2, E5).

**Decision:** the Unified API sets the header itself, as described under [Request path](#request-path). The header needs no field of its own on a deployment.

**Rejected:** the built-in `vllm` and `sgl` providers, which need no header but share CA and private-network settings across all servers (E6, E8), and a Bifrost plugin, which was not tested.

### What to do about the web UI
The official image always serves the UI pages, without a login (A16). The data behind them still needs a credential (A11).

**Decision:** leave the UI out, by building the image from source with no UI files (H1, H2).

**Rejected:** serving the UI and relying on NetworkPolicy to limit who can reach it, and blocking its paths with a reverse proxy, which was not tested.

## Consequences

### Positive
- Model and routing changes apply on the next request, without a restart (B7, B8).
- The ordered chain is declared in the gateway, so callers and workflow code need no fallback logic (B1).
- A 403 moves to the next deployment at once instead of being retried (B4).
- Inference and admin credentials are separate even though they share a port (A12).
- Requests carry their caller and project into metrics, logs, and traces, and their run into logs and traces (G5, G6).
- The gateway serves no web pages, and its arm64 image passes the vulnerability scan (H2, H8).

### Negative
- We own the image. When a new vulnerability appears in Go or a module, we have to raise the version, rebuild, and test, whether or not upstream has a release.
- Nothing upstream is signed (H9). The module hash proves that everyone gets the same source, not that the vendor approved it. The official image has the same limit.
- Most results were measured on the official image, and none on linux/amd64.
- Adding or rotating a provider key interrupts all model traffic briefly.
- The public image contains vendor files whose licence is unresolved (D16). They also go out of date, so reported costs can lag behind provider prices.
- There is one admin credential (G10), and the Unified API holds it. Whoever compromises the Unified API can take every provider key, run commands in the gateway container, and send one provider's key to another allowlisted host (F9, F10, G13). Bifrost's records cannot tell the reconciler from a person who uses the credential.
- Bifrost listens on plain HTTP (A25). Prompts, answers, the virtual key, and the admin credential cross the pod network unencrypted between the Unified API and the gateway.
- Management, inference, and metrics share one port, so NetworkPolicy cannot separate them (A1).
- Every primary failure falls back, including a client's own 400. An invalid request costs one call per hop (B3). A provider that answers 403 for an exhausted quota diverts to the next deployment rather than stopping the request.
- Extra parameters reach every hop (E3, E7). A chain that needs `lora` cannot safely include a provider that rejects unknown fields.
- Bifrost adds a database, an encryption key that cannot be changed in place (A20), datasheets, and an egress proxy to operate.
- Without response caching, identical requests are paid for again.

### Mitigations
This is follow-up work. None of it is in the repository yet.

**For the gateway image:**

- Repeat A2, A5, A6, A18, D1 to D5, F1 to F3, E11, H2 to H4, and the scan after the datasheets are added, on the first linux/amd64 image, and on every version bump. Do this on amd64 before the switch from LiteLLM.
- Keep the module hash check in the Dockerfile, so a changed download fails the build.
- Commit the filtered datasheets, or pin their checksums. The vendor's download addresses carry no version. Choose the model names to keep; the ones in the test were stand-ins (D12).
- If the vendor objects to the datasheets, replace them with a self-written pricing file and `{}` (D13).

**For the gateway chart change:**

- Allow egress from the gateway only to the egress proxy, PostgreSQL, in-cluster model servers, DNS, and the trace collector when one is configured. Do not carry over the rule that lets LiteLLM reach port 443 on any public address.
- Test that from the running pod whenever the policy changes: a direct connection to a public host on port 443 must fail, and an allowed `CONNECT` through the proxy must succeed.
- Put only the secrets Bifrost needs in its environment, and mount no Kubernetes token. Do not give Prometheus the admin credential: open `/metrics` through `whitelisted_routes`, and limit who can reach the port with NetworkPolicy (A14).
- Fail the Helm render when the encryption key is missing (A23), and keep a backup of it. Bifrost will not start on an existing database with a different key (A20). The intended recovery is an empty database that the reconciler refills. That also deletes the request log, which is in the same database, so export it first if it matters.
- Mount the config file at `/app/data/config.json` (A24). Mount a writable volume at `/app/data`, with an `fsGroup` that lets user 1000 write to it, and keep the root filesystem read-only (G11).
- Roll the gateway pod when a provider credential is added or rotated. Kubernetes does not restart a pod when a Secret behind an environment variable changes, so add a value or checksum annotation to the pod that changes on rotation. Remove a credential only after no deployment uses it and the reconciler has deleted its key, and roll the pod then too.
- Allow for a slow start: 8.5 to 22.7 s was seen on an empty database.
- Do not use `/health` for the liveness probe: a database outage would restart a gateway that still serves requests (G12). Using it for readiness removes the pod from the Service in the same case, so choose that deliberately.
- Set a memory limit from A17 or A18, according to the datasheet size, and test it on our image. No limit was set in these runs.
- Use `PGSSLROOTCERT` for the database CA. `SSL_CERT_FILE` also works (A7), but it makes Bifrost trust that CA for every connection.
- List the trace collector and in-cluster model servers in `no_proxy`. Suffixes such as `.svc.cluster.local` work (D5, G15).
- If the egress proxy is tinyproxy, use a version newer than 1.11.0, which rejects `FilterType`. The published `vimagick/tinyproxy` image is amd64-only and dates from 2021. Anchor every host pattern with `^` and `$` and escape the dots.

**For the reconciler change:**

First, set the Unified API to one replica with `Recreate`. The chart does not do that yet.

*Identity:*

- Derive a provider's name from its base type, `api_base`, `query_params`, and credential id: a hash after the `adp-` prefix. **Never change any of these on an existing provider.** Keys survive a provider update (source), so changing the host in place could send host A's key to host B. Create a new provider instead, and update in place only for other settings, such as timeouts. The one exception is repair: if a provider's settings no longer match its name, restore them with one full update, which returns the key to its own host.
- Name each key after its provider, not its credential. Key names are unique across all providers (G9), and two providers can share a credential, for example while a host changes.
- Refuse a deployment whose host is not listed for its credential.
- Give every object the name prefix `adp-`, and every object that has a description `managed-by=agent-director` (G9).
- Rule names are not unique (G9), so group owned rules by name on each run. If there are several, keep the one with the lowest priority number, which is the one Bifrost uses (I5), and delete the others. Use its `id` for calls. Delete owned rules that are not in the catalog.
- Give each rule its own priority when it is created, and keep it (I5). The value does not affect routing, because each rule matches one exact name.

*Write order and failures:*

- Write in this order: new providers, their keys, the virtual key with old and new grants together, the rules, the virtual key with only the grants still needed, and then delete unused keys and providers. Grants are one list that each update replaces (I2). A grant, key, or provider is still needed while any rule in Bifrost refers to it, including an old rule kept because a change failed, so work that out from Bifrost's rules and not from the catalog. A rule whose provider or model is not granted answers from its fallback without an error (B13), so alert on `policy_provider_blocked` and `policy_model_blocked`.
- If a provider or key write fails, skip every grant and rule change that depends on it, and leave the old rule and provider in place. Report the logical model as not applied, and continue with unrelated objects.
- After any 500, repeat the write even if the lists already match, as an update if the object exists (I4). After every write and delete, list the objects and repeat what does not match. `GET /api/governance/virtual-keys?from_memory=true` shows the running virtual keys. On the first run after the Unified API starts, write the rules and the virtual key once even if they match, before storing a revision or deleting anything: an earlier 500 may have been lost in the restart.
- Never restart the gateway from the reconciler. Report "gateway restart required" when repeating a write fails, or when a key needs a variable that the gateway does not have. A new key is then refused (F2). An existing one keeps its reference but reads back with an empty value, and Bifrost skips it (source).
- After a logical name's rule write succeeds, or once everything already matches, store its catalog revision and the `extra_body` that goes with it in the platform database. The proxy reads that copy (see [Request path](#request-path)), so a restart or a failed change does not send new fields to old deployments.
- Set the HTTP timeout for provider and key writes above 15 s (I11). Treat a 404 on any delete as success (I10).

*Values that are easy to get wrong:*

- **Send `network_config` in full on every provider update.** Leaving it out makes an OpenAI-type provider send its requests, prompts included, to `api.openai.com` (I1). Only the egress controls stop that, and only if that host is not itself allowed. Send `custom_provider_config` in full too, because leaving out `request_path_overrides` removes the query parameters (source). `concurrency_and_buffer_size` is also required.
- Set `default_request_timeout_in_seconds` on every provider. The default is 300 s for each attempt (source).
- Leave out a trailing `/v1` in `base_url` (I9). The Bifrost pod must be able to resolve the host when it is written (D11).
- Percent-encode a deployment's `query_params` into `request_path_overrides`, once for `chat_completion` and once for `chat_completion_stream` (I7). An override replaces the whole path, so start from the base type's own path: `/v1/chat/completions` for `openai`, `/v1/messages` for `anthropic` (source). Only `openai` was tested. Never write a full URL, which would bypass the host allowlist (I8).
- In `provider_configs`, send each entry with `allowed_models` and `key_ids`, and with its `id` if it already exists (I2). List explicit model names: `["*"]` blocks models that the upstream does not list (A15), and `regex:.*` lets unknown names through to a provider (B11).
- Read the virtual key's value after creating the key, and again if inference returns 401 (I3). Do not store it or log virtual key lists: the API returns the value in clear.
- Check the logical name against its pattern again before building `cel_expression`. Bifrost only checks that the expression compiles, so a quote in a name could make the rule match every request (source).
- Write only `env.CRED_<credential id>` as a key value and only `env.BIFROST_UPSTREAM_CA` as `ca_cert_pem`. Reject every other `env.` reference in any field (F9, F10), and any key value that is not a reference (F4). Compare keys and CA certificates by that reference, because redacted values cannot show drift (F7, C2, C4).
- Never write a per-provider `proxy_config` other than `{"type": "none"}`. The `env` type bypasses the egress proxy (D8), and `null` comes back after a restart (D9).
- Treat a missing `fallbacks` field and a `null` virtual key list as empty.

**For the chat proxy change:**

- Apply the rules under [Request path](#request-path) to every request. Otherwise a client's `fallbacks` are used when a rule has none (B9), `provider/model` bypasses the rule (B10), and unlisted dimensions are stored in logs and traces (G6). Limiting the virtual key does not close this, because the shared key grants every deployment.
- Never use the admin credential while serving a request, and never build a gateway URL path from client input.
- Spell attribution headers with underscores: `x-bf-dim-claimed_project` (G7).
- Allowlist responses too, including each stream chunk and errors. Drop every `x-bifrost-*` header, forwarded provider headers, all of `extra_fields`, and `fallback_attempts[]`. They name the providers and models behind a logical name. Return a fixed message for each error status, and log only the status code: upstream error text can repeat parts of a key or a prompt.
- Set the timeout for model calls above the sum of all hops, retries included. `CHAT_TIMEOUT` in `apps/core/unified_api/main.py` is sized for LiteLLM's retries and fallbacks, so work it out again for Bifrost.

**For the model catalog and usage changes:**

- Reject an `extra_body` that sets a field Bifrost reads itself: at least `model`, `messages`, `fallbacks`, `stream`, `stream_options`, and `store` (source).
- Reject `query_params` on `gemini` and `bedrock` deployments (I7).
- Do not give an in-cluster model an OpenAI model name. If prompt caching were on for it by mistake, Bifrost would add a field the server may not accept (E12).
- Join fallback rows by `parent_request_id`; each hop is logged separately.
- The logical name is not a metrics label. Use `routing_rule_name`, and derive it from the logical name.
- Give each custom provider a price override (`PUT /api/models/datasheet/overrides`), or its cost stays empty (G8). A datasheet row cannot be prepared, because the provider's name is a hash. The reconciler writes the override before the rule and checks it on every run. Where the price comes from is decided with that change.
- Round costs where they are stored. A consumer with a fixed number of decimals has to choose that number itself, because Bifrost has none (G16).

### Requirements that change
The current gateway setup assumes LiteLLM. With Bifrost:

- Logical models are written to the gateway through its management API. No gateway config file is generated from them, and `litellm_config.yaml` goes away.
- Fallback order lives in one Bifrost routing rule per logical name.
- A per-model setting that turns response caching off has no effect at the gateway, because response caching is not deployed.
- `extra_body` reaches in-cluster model servers through a request header, not through a gateway setting per model.
- A deployment that answers 403 is tried once, and then the next one is used. Limits based on a provider's quota have to be designed for that, because an exhausted quota does not stop the request.
- `litellm_config.yaml` sets `num_retries: 3` and no cooldown. The retry setting moves to `max_retries` on each Bifrost provider, and its value has to be chosen again (B4). Whether Bifrost has a cooldown was not tested.
- `litellm_config.yaml` sets `request_timeout: 60`. In Bifrost the timeout is set on each provider and applies to each attempt.

## Appendix: Management API Calls
Runtime output from the official v2.9.2 image, with ids and key values replaced. Every call sent `Authorization: Bearer <base64 of user:password>`. The routing rule create call is under Excerpts.

**Create a provider:** `POST /api/providers`. The request field is `provider`; the response field is `name`. A provider that already exists is 409.

```json
{"provider": "adp-primary", "network_config": {"default_request_timeout_in_seconds": 20, "max_retries": 0, "allow_private_network": true, "base_url": "http://mock-a:9000"}, "concurrency_and_buffer_size": {"concurrency": 50, "buffer_size": 200}, "custom_provider_config": {"base_provider_type": "openai", "is_key_less": false}}
```
```json
{"name": "adp-primary", "network_config": {"base_url": "http://mock-a:9000", "default_request_timeout_in_seconds": 20, "max_retries": 0, "retry_backoff_initial": 0, "retry_backoff_max": 0, "allow_private_network": true}, "concurrency_and_buffer_size": {"concurrency": 50, "buffer_size": 200}, "proxy_config": null, "send_back_raw_request": false, "send_back_raw_response": false, "store_raw_request_response": false, "ignore_provider_cost": false, "raw_request_response_mode": "all", "custom_provider_config": {"is_key_less": false, "base_provider_type": "openai", "does_not_send_done_marker": false, "wait_for_usage": false}, "provider_status": "active"}
```

**Update a provider:** `PUT /api/providers/{provider}`. This is not partial: send `network_config`, `custom_provider_config`, and `concurrency_and_buffer_size` in full every time (I1).

```json
{"network_config": {"default_request_timeout_in_seconds": 30, "max_retries": 0, "allow_private_network": true, "base_url": "http://mock-a:9000"}, "concurrency_and_buffer_size": {"concurrency": 50, "buffer_size": 200}, "custom_provider_config": {"base_provider_type": "openai", "is_key_less": false}}
```
```json
{"name": "adp-primary", "network_config": {"base_url": "http://mock-a:9000", "default_request_timeout_in_seconds": 30, "max_retries": 0, "retry_backoff_initial": 0, "retry_backoff_max": 0, "allow_private_network": true}, "concurrency_and_buffer_size": {"concurrency": 50, "buffer_size": 200}, "proxy_config": null, "send_back_raw_request": false, "send_back_raw_response": false, "store_raw_request_response": false, "ignore_provider_cost": false, "raw_request_response_mode": "all", "custom_provider_config": {"is_key_less": false, "base_provider_type": "openai", "does_not_send_done_marker": false, "wait_for_usage": false}, "provider_status": "active"}
```

**List providers:** `GET /api/providers`

```json
{"providers": [{"name": "adp-primary", "network_config": {"base_url": "http://mock-a:9000", "default_request_timeout_in_seconds": 30, "max_retries": 0, "retry_backoff_initial": 0, "retry_backoff_max": 0, "allow_private_network": true}, "concurrency_and_buffer_size": {"concurrency": 50, "buffer_size": 200}, "proxy_config": null, "send_back_raw_request": false, "send_back_raw_response": false, "store_raw_request_response": false, "ignore_provider_cost": false, "raw_request_response_mode": "all", "custom_provider_config": {"is_key_less": false, "base_provider_type": "openai", "does_not_send_done_marker": false, "wait_for_usage": false}, "provider_status": "active", "status": "unknown"}], "total": 1}
```

**Delete a provider:** `DELETE /api/providers/{provider}`. Returns 200, also when the provider does not exist.

```json
{"name": "adp-tmp", "network_config": {"default_request_timeout_in_seconds": 0, "max_retries": 0, "retry_backoff_initial": 0, "retry_backoff_max": 0}, "concurrency_and_buffer_size": {"concurrency": 0, "buffer_size": 0}, "proxy_config": null, "send_back_raw_request": false, "send_back_raw_response": false, "store_raw_request_response": false, "ignore_provider_cost": false, "raw_request_response_mode": "", "provider_status": ""}
```

**Create a key:** `POST /api/providers/{provider}/keys`. `description` is accepted but not returned.

```json
{"name": "adp-primary-key", "value": "env.MOCK_A_KEY", "models": ["*"], "weight": 1, "enabled": true, "description": "managed-by=agent-director;deployment=d1"}
```
```json
{"id": "<key-id>", "name": "adp-primary-key", "value": {"value": "<redacted>", "ref": "env.MOCK_A_KEY", "type": "env"}, "models": ["*"], "blacklisted_models": [], "weight": 1, "enabled": true, "use_for_batch_api": false, "use_anthropic_endpoints": false, "use_openai_endpoints": false, "status": "success"}
```

**Update a key:** `PUT /api/providers/{provider}/keys/{id}`. This is partial: sending `{"weight": 2}` alone changed only `weight`.

```json
{"name": "adp-primary-key", "value": "env.MOCK_B_KEY", "models": ["*"], "weight": 1, "enabled": true}
```
```json
{"id": "<key-id>", "name": "adp-primary-key", "value": {"value": "<redacted>", "ref": "env.MOCK_B_KEY", "type": "env"}, "models": ["*"], "blacklisted_models": [], "weight": 1, "enabled": true, "use_for_batch_api": false, "use_anthropic_endpoints": false, "use_openai_endpoints": false, "status": "success"}
```

**List keys:** `GET /api/providers/{provider}/keys`, after the `weight` change:

```json
{"keys": [{"id": "<key-id>", "name": "adp-primary-key", "value": {"value": "<redacted>", "ref": "env.MOCK_B_KEY", "type": "env"}, "models": ["*"], "blacklisted_models": [], "weight": 2, "enabled": true, "use_for_batch_api": false, "use_anthropic_endpoints": false, "use_openai_endpoints": false, "status": "success"}], "total": 1}
```

**Delete a key:** `DELETE /api/providers/{provider}/keys/{id}`. Returns 200 with the deleted key object. A missing key is 404 `Provider key not found: not found`.

**Update a routing rule:** `PUT /api/routing/rules/{id}`. This is partial: fields left out stay as they were. A rule with no fallbacks has no `fallbacks` field in the response.

```json
{"description": "managed-by=agent-director", "targets": [{"provider": "adp-primary", "model": "qwen-coder-local-2", "weight": 1}], "fallbacks": []}
```
```json
{"message": "Routing rule updated successfully", "rule": {"id": "<rule-id>", "config_hash": "", "name": "adp-code-writer", "description": "managed-by=agent-director", "enabled": true, "cel_expression": "model == \"code-writer\"", "targets": [{"provider": "adp-primary", "model": "qwen-coder-local-2", "weight": 1}], "scope": "global", "scope_id": null, "chain_rule": false, "priority": 10, "created_at": "2026-12-22T00:19:12.902136Z", "updated_at": "2026-12-22T00:19:16.78617451Z"}}
```

**List routing rules:** `GET /api/routing/rules`

```json
{"count": 1, "limit": 1, "offset": 0, "rules": [{"id": "<rule-id>", "config_hash": "", "name": "adp-code-writer", "description": "managed-by=agent-director", "enabled": true, "cel_expression": "model == \"code-writer\"", "targets": [{"provider": "adp-primary", "model": "qwen-coder-local-2", "weight": 1}], "scope": "global", "scope_id": null, "chain_rule": false, "priority": 10, "created_at": "2026-12-22T00:19:12.902136Z", "updated_at": "2026-12-22T00:19:16.786174Z"}], "total_count": 1}
```

**Delete a routing rule:** `DELETE /api/routing/rules/{id}`

```json
{"message": "Routing rule deleted successfully"}
```

**Routing rule errors:** a priority already used in the scope is 409 `routing rule with priority 10 already exists for scope 'global'; use a different priority`. An unknown fallback provider is 400. A fallback may also be an object: `{"provider": "vllm", "model": "served-b", "key_id": "<key-id>"}`.

**Create a virtual key:** `POST /api/governance/virtual-keys`. The `["*"]` value is what the test sent; see A15 for why the reconciler must list model names. The test sent two entries in `provider_configs`; one is shown.

```json
{"name": "adp-proxy", "description": "managed-by=agent-director", "is_active": true, "provider_configs": [{"provider": "adp-primary", "weight": 1, "allowed_models": ["*"], "key_ids": ["*"]}]}
```
```json
{"message": "Virtual key created successfully", "virtual_key": {"agent_grants": [], "allow_all_providers": false, "calendar_aligned": false, "config_hash": "", "created_at": "2026-12-21T23:42:16.54528Z", "description": "managed-by=agent-director", "id": "<virtual-key-id>", "is_active": true, "mcp_configs": [], "name": "adp-proxy", "provider_configs": [{"id": 1, "virtual_key_id": "<virtual-key-id>", "provider": "adp-primary", "weight": 1, "allow_all_keys": true, "keys": [], "allowed_models": ["*"], "blacklisted_models": []}], "relay_configs": [], "relay_grants": [], "updated_at": "2026-12-21T23:42:16.54528Z", "value": "<redacted>"}}
```

**List virtual keys:** `GET /api/governance/virtual-keys`. Bifrost returns `value` in clear; it is redacted here. This was a later test key. With no keys, `virtual_keys` is `null`.

```json
{"count": 1, "limit": 1, "offset": 0, "total_count": 1, "virtual_keys": [{"id": "<virtual-key-id>", "name": "vk", "description": "managed-by=agent-director", "is_active": true, "provider_configs": [{"id": 1, "virtual_key_id": "<virtual-key-id>", "provider": "adp-primary", "weight": 1, "allow_all_keys": true, "keys": [], "allowed_models": ["regex:.*"], "blacklisted_models": []}], "mcp_configs": [], "agent_grants": [], "relay_configs": [], "relay_grants": [], "calendar_aligned": false, "allow_all_providers": false, "assigned_user": null, "config_hash": "", "created_at": "2026-12-22T00:19:12.990564Z", "updated_at": "2026-12-22T00:19:16.902968Z", "value": "<redacted>"}]}
```

**Update a virtual key:** `PUT /api/governance/virtual-keys/{id}` with `{"description": "..."}` returned 200, the message `Virtual key updated successfully`, and the same object as create. `provider_configs` replaces the whole list when it is sent (I2).

**Delete a virtual key:** `DELETE /api/governance/virtual-keys/{id}` returned 200.

```json
{"message": "Virtual key deleted successfully"}
```

**Set the egress proxy:** `PUT /api/proxy-config`. The request is the `proxy_config` object from the Decision section, and `GET` returns that object.

```json
{"message": "proxy configuration updated successfully", "status": "success"}
```
