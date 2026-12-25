// Package identitytest checks that the ingress plugin and the chart's identity directives
// give the upstream the caller's real tailnet identity. Everything runs in this process:
// a fake control server, a local relay, Caddy with the plugin, and the tailnet clients.
package identitytest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
	_ "github.com/tailscale/caddy-tailscale"
	"tailscale.com/envknob"
	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/logger"
)

const (
	chartDir  = "../../../charts/platform"
	tailnet   = "kind.test.ts.net"
	ingress   = "ingress"
	clientTag = "tag:ci-client"

	// The fake control server accepts only this value, so a node that picked up another key cannot join.
	dummyAuthKey = "not-a-secret"

	loginHeader   = "Tailscale-User-Login"
	tailnetHeader = "Tailscale-Tailnet"

	timeout = 60 * time.Second
)

func TestMain(m *testing.M) {
	// Without these, every run asks the router for a port mapping and may upload logs.
	if !envknob.Bool("TS_DISABLE_PORTMAPPER") || !envknob.NoLogsNoSupport() {
		fmt.Fprintln(os.Stderr, "set TS_DISABLE_PORTMAPPER=1 and TS_NO_LOGS_NO_SUPPORT=1 to run this suite")
		os.Exit(1)
	}
	// A developer's real credentials or control server must not reach a test node.
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		switch {
		case strings.HasPrefix(name, "TS_AUTHKEY"),
			slices.Contains([]string{
				"TS_AUTH_KEY", "TS_CONTROL_URL", "TS_CLIENT_ID", "TS_CLIENT_SECRET", "TS_ID_TOKEN", "TS_AUDIENCE",
			}, name):
			if err := os.Unsetenv(name); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
		}
	}
	os.Exit(m.Run())
}

func TestIdentity(t *testing.T) {
	directives := chartDirectives(t)
	if len(directives) < 3 {
		t.Fatalf("the chart's site block has %d top-level identity directives, want at least 3: %q", len(directives), directives)
	}

	netns.SetEnabled(false) // Test nodes reach each other over loopback.
	t.Cleanup(func() { netns.SetEnabled(true) })
	controlURL := startControl(t)
	api := startUpstream(t)
	startIngress(t, controlURL, api.server.Listener.Addr().String(), directives)

	person, login := startClient(t, controlURL, "person")
	personURL := ingressURL(t, person)

	expectPerson := func(t *testing.T, status int, received http.Header) {
		t.Helper()
		if status != http.StatusOK {
			t.Fatalf("status %d, want 200", status)
		}
		expectHeader(t, received, loginHeader, login)
		expectHeader(t, received, tailnetHeader, tailnet)
	}

	t.Run("person", func(t *testing.T) {
		status, received := send(t, person, personURL, http.Header{})
		expectPerson(t, status, received)
	})

	const forgedLogin, forgedTailnet = "admin@evil.example", "evil.example"
	for name, forged := range map[string]http.Header{
		"single": {
			loginHeader:   {forgedLogin},
			tailnetHeader: {forgedTailnet},
		},
		"repeated": {
			loginHeader:   {forgedLogin, "second@evil.example"},
			tailnetHeader: {forgedTailnet, "second.example"},
		},
		"lower case": {
			strings.ToLower(loginHeader):   {forgedLogin},
			strings.ToLower(tailnetHeader): {forgedTailnet},
		},
		"both spellings": {
			loginHeader:                    {forgedLogin},
			strings.ToLower(loginHeader):   {"second@evil.example"},
			tailnetHeader:                  {forgedTailnet},
			strings.ToLower(tailnetHeader): {"second.example"},
		},
	} {
		t.Run("forged "+name, func(t *testing.T) {
			status, received := send(t, person, personURL, forged)
			expectPerson(t, status, received)
		})
	}

	// Connection names headers that a proxy must drop, which can also drop the login the ingress just set.
	// A missing login is safe because the API rejects it; a forged one is not.
	t.Run("login listed in Connection", func(t *testing.T) {
		// The probe arrives unless Connection lists it, which proves that Connection reached the ingress.
		const probe = "X-Connection-Probe"
		_, received := send(t, person, personURL, http.Header{probe: {"sent"}})
		expectHeader(t, received, probe, "sent")

		status, received := send(t, person, personURL, http.Header{
			"Connection": {loginHeader + ", " + probe},
			loginHeader:  {forgedLogin},
			probe:        {"sent"},
		})
		if status != http.StatusOK {
			t.Fatalf("status %d, want 200", status)
		}
		if got := received.Values(probe); got != nil {
			t.Errorf("the upstream received %s %q, so Connection did not reach the ingress", probe, got)
		}
		if received.Values(loginHeader) != nil {
			expectHeader(t, received, loginHeader, login)
		}
		expectHeader(t, received, tailnetHeader, tailnet)
	})

	t.Run("tagged node", func(t *testing.T) {
		tagged, _ := startClient(t, controlURL, "tagged", clientTag)
		url := ingressURL(t, tagged)
		before := api.requests.Load()
		status, _ := send(t, tagged, url, http.Header{loginHeader: {login}, tailnetHeader: {tailnet}})
		if status != http.StatusUnauthorized {
			t.Errorf("status %d, want 401", status)
		}
		if got := api.requests.Load() - before; got != 0 {
			t.Errorf("the upstream received %d requests, want none", got)
		}
	})
}

// chartDirectives returns the identity directives at the top level of the rendered chart's site block, in order.
// It fails on any other line that touches the identity, because the suite would not run that line.
func chartDirectives(t *testing.T) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	var stderr bytes.Buffer
	// The chart refuses to render without a backup recipient, so the public test recipient comes first.
	helm := exec.CommandContext(ctx, "helm", "template", "identity", chartDir,
		"--values", filepath.Join(chartDir, "ci", "test-recipient-values.yaml"),
		"--set", "caddyTailscale.hostname="+ingress,
		"--set", "caddyTailscale.tailnet="+tailnet,
		"--show-only", "templates/caddy-tailscale.yaml")
	helm.Stderr = &stderr
	rendered, err := helm.Output()
	if err != nil {
		t.Fatalf("helm template: %v\n%s", err, stderr.String())
	}

	lines := strings.Split(string(rendered), "\n")
	address := ingress + "." + tailnet + " {"
	start := slices.IndexFunc(lines, func(line string) bool { return strings.TrimSpace(line) == address })
	if start < 0 {
		t.Fatalf("the rendered chart has no site block %q", address)
	}
	indent, _, _ := strings.Cut(lines[start], address)
	var directives []string
	for _, line := range lines[start+1:] {
		if line == indent+"}" {
			return directives
		}
		directive, topLevel := strings.CutPrefix(line, indent+"    ")
		if topLevel && (strings.HasPrefix(directive, "tailscale_") || strings.HasPrefix(directive, "request_header")) {
			directives = append(directives, directive)
			continue
		}
		// Every header name of this family starts with "tailscale-", also in a wildcard such as Tailscale-*.
		text := strings.ToLower(strings.TrimSpace(line))
		if !strings.HasPrefix(text, "#") &&
			(strings.HasPrefix(strings.TrimLeft(text, "\"`"), "tailscale_") || strings.Contains(text, "tailscale-")) {
			t.Fatalf("this suite does not run the identity line %q: identity directives moved in the chart, "+
				"so chartDirectives must follow and extract them from their new place", strings.TrimSpace(line))
		}
	}
	t.Fatalf("the site block %q is not closed", address)
	return nil
}

func startControl(t *testing.T) string {
	t.Helper()
	control := &testcontrol.Server{
		DERPMap:        integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1"),
		DNSConfig:      &tailcfg.DNSConfig{Proxied: true},
		MagicDNSDomain: tailnet,
		RequireAuthKey: dummyAuthKey,
		// Without this map the server ignores tags, and a tagged node looks like a person.
		TagOwners: map[string][]string{clientTag: nil},
		Logf:      logger.Discard,
	}
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	control.HTTPTestServer.Start()
	t.Cleanup(control.HTTPTestServer.Close)
	return control.HTTPTestServer.URL
}

type upstream struct {
	server   *httptest.Server
	requests atomic.Int64
}

// startUpstream stands in for the API. It answers with the request headers it received.
func startUpstream(t *testing.T) *upstream {
	t.Helper()
	api := &upstream{}
	api.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		api.requests.Add(1)
		if err := json.NewEncoder(w).Encode(r.Header); err != nil {
			t.Errorf("upstream response: %v", err)
		}
	}))
	t.Cleanup(api.server.Close)
	return api
}

func startIngress(t *testing.T, controlURL, upstreamAddress string, directives []string) {
	t.Helper()
	dir := stateDir(t)
	config, _, err := caddyconfig.GetAdapter("caddyfile").Adapt(fmt.Appendf(nil, `{
	admin off
	auto_https off
	persist_config off
	storage file_system %q
	tailscale {
		auth_key %s
		control_url %s
		state_dir %q
		ephemeral
	}
}
http://:8080 {
	bind tailscale/%s
	%s
	reverse_proxy %s
}
`, filepath.Join(dir, "caddy"), dummyAuthKey, controlURL, filepath.Join(dir, "tailscale"),
		ingress, strings.Join(directives, "\n\t"), upstreamAddress), nil)
	if err != nil {
		t.Fatalf("Caddyfile with the chart's directives %q: %v", directives, err)
	}
	if err := caddy.Load(config, true); err != nil {
		t.Fatalf("starting Caddy: %v", err)
	}
	t.Cleanup(func() {
		if err := caddy.Stop(); err != nil {
			t.Errorf("stopping Caddy: %v", err)
		}
	})
}

// startClient joins a node to the tailnet and returns it with the login the control server assigned to it.
func startClient(t *testing.T, controlURL, name string, tags ...string) (*tsnet.Server, string) {
	t.Helper()
	node := &tsnet.Server{
		Dir:           stateDir(t),
		ControlURL:    controlURL,
		AuthKey:       dummyAuthKey,
		Hostname:      name,
		Ephemeral:     true,
		AdvertiseTags: tags,
		Logf:          logger.Discard,
	}
	t.Cleanup(func() { _ = node.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	status, err := node.Up(ctx)
	if err != nil {
		t.Fatalf("%s did not join the tailnet: %v", name, err)
	}
	login := status.User[status.Self.UserID].LoginName
	if login == "" {
		t.Fatalf("the control server assigned no login to %s", name)
	}
	return node, login
}

// ingressURL waits until the node sees the ingress as a peer. Caddy starts serving before its node has joined.
func ingressURL(t *testing.T, node *tsnet.Server) string {
	t.Helper()
	client, err := node.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	for {
		status, err := client.Status(ctx)
		if err != nil {
			t.Fatalf("waiting for the ingress node: %v", err)
		}
		for _, peer := range status.Peer {
			if peer.HostName == ingress && len(peer.TailscaleIPs) > 0 {
				return "http://" + netip.AddrPortFrom(peer.TailscaleIPs[0], 8080).String() + "/"
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// send makes one request with exactly the given header spellings. For a 200 it returns the headers the upstream received.
func send(t *testing.T, from *tsnet.Server, url string, header http.Header) (int, http.Header) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header = header
	response, err := from.HTTPClient().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK {
		return response.StatusCode, nil
	}
	var received http.Header
	if err := json.Unmarshal(body, &received); err != nil {
		t.Fatalf("the response is not from the upstream: %v\n%s", err, body)
	}
	return response.StatusCode, received
}

func expectHeader(t *testing.T, received http.Header, name, want string) {
	t.Helper()
	if got := received.Values(name); !slices.Equal(got, []string{want}) {
		t.Errorf("the upstream received %s %q, want exactly %q", name, got, want)
	}
}

// stateDir replaces t.TempDir, which fails the test when a file appears during removal:
// a node can still write its state shortly after it was closed.
func stateDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "identitytest")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for deadline := time.Now().Add(5 * time.Second); os.RemoveAll(dir) != nil && time.Now().Before(deadline); {
			time.Sleep(50 * time.Millisecond)
		}
	})
	return dir
}
