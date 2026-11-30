package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/boring-registry/boring-registry/pkg/core"
	"github.com/boring-registry/boring-registry/pkg/discovery"
	"github.com/go-kit/kit/auth/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type flappingIssuer struct {
	*httptest.Server
	up          atomic.Bool
	noEndpoints bool
}

func newFlappingIssuer(t *testing.T, up bool) *flappingIssuer {
	t.Helper()
	f := &flappingIssuer{}
	f.up.Store(up)
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" || !f.up.Load() {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		doc := map[string]any{
			"issuer":                                f.URL,
			"authorization_endpoint":                f.URL + "/auth",
			"token_endpoint":                        f.URL + "/token",
			"jwks_uri":                              f.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		}
		if f.noEndpoints {
			delete(doc, "authorization_endpoint")
			delete(doc, "token_endpoint")
		}
		_ = json.NewEncoder(w).Encode(doc)
	}))
	t.Cleanup(f.Close)
	return f
}

func setOidcFlags(t *testing.T, configs ...string) {
	t.Helper()
	flagAuthOidcIssuer, flagAuthOidcClientId, flagAuthOktaIssuer = "", "", ""
	flagAuthOidc = configs
	t.Cleanup(func() { flagAuthOidc = nil })
}

func discoveryFetcher(t *testing.T, login loginSource) func() discovery.Discovery {
	t.Helper()
	mux := http.NewServeMux()
	registerDiscovery(mux, login)
	return func() discovery.Discovery {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/terraform.json", nil))
		require.Equal(t, http.StatusOK, rec.Code)
		var d discovery.Discovery
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &d))
		return d
	}
}

func TestAuthMiddlewareStartsWithAllIssuersDown(t *testing.T) {
	first := newFlappingIssuer(t, false)
	second := newFlappingIssuer(t, false)
	setOidcFlags(t,
		fmt.Sprintf("client_id=first;issuer=%s", first.URL),
		fmt.Sprintf("client_id=second;issuer=%s", second.URL),
	)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	start := time.Now()
	mw, login, _, err := authMiddleware(ctx)
	require.NoError(t, err)
	require.NotNil(t, mw)
	assert.Less(t, time.Since(start), time.Second)

	d := discoveryFetcher(t, login)()
	assert.Nil(t, d.LoginV1)
	assert.NotEmpty(t, d.ModulesV1)

	ctx = context.WithValue(ctx, jwt.JWTContextKey, "aaa.bbb.ccc")
	_, err = mw(func(context.Context, any) (any, error) { return nil, nil })(ctx, nil)
	assert.ErrorIs(t, err, core.ErrInvalidToken)
}

func TestAuthMiddlewareIssuersRecoverWhileRunning(t *testing.T) {
	first := newFlappingIssuer(t, false)
	second := newFlappingIssuer(t, false)
	setOidcFlags(t,
		fmt.Sprintf("client_id=first;issuer=%s", first.URL),
		fmt.Sprintf("client_id=second;issuer=%s", second.URL),
	)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, login, _, err := authMiddleware(ctx)
	require.NoError(t, err)
	fetch := discoveryFetcher(t, login)
	assert.Nil(t, fetch().LoginV1)

	first.up.Store(true)
	require.Eventually(t, func() bool {
		d := fetch()
		return d.LoginV1 != nil && d.LoginV1.Client == "first" && d.LoginV1.Authz == first.URL+"/auth"
	}, 10*time.Second, 50*time.Millisecond)
}

func TestAuthMiddlewareInvalidConfigFailsStartup(t *testing.T) {
	issuer := newFlappingIssuer(t, true)

	tests := []struct {
		name    string
		oidc    []string
		setup   func(t *testing.T)
		wantErr string
	}{
		{
			name:    "one-element login ports",
			oidc:    []string{fmt.Sprintf("client_id=first;issuer=%s;login_ports=123", issuer.URL)},
			wantErr: "ports",
		},
		{
			name:    "missing client id",
			oidc:    []string{fmt.Sprintf("issuer=%s", issuer.URL)},
			wantErr: "client_id is required",
		},
		{
			name:    "missing issuer",
			oidc:    []string{"client_id=first"},
			wantErr: "must be an absolute URL",
		},
		{
			name:    "relative issuer",
			oidc:    []string{"client_id=first;issuer=idp.example.com"},
			wantErr: "must be an absolute URL",
		},
		{
			name: "global login flags with invalid ports",
			oidc: []string{fmt.Sprintf("client_id=first;issuer=%s", issuer.URL)},
			setup: func(t *testing.T) {
				setGlobalLoginFlags(t)
				setPorts(t, []int{5})
			},
			wantErr: "ports",
		},
		{
			name: "additional issuer is validated too",
			oidc: []string{
				fmt.Sprintf("client_id=first;issuer=%s", issuer.URL),
				"client_id=second;issuer=not-a-url",
			},
			wantErr: "must be an absolute URL",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			setOidcFlags(t, test.oidc...)
			if test.setup != nil {
				test.setup(t)
			}

			_, _, _, err := authMiddleware(context.Background())
			assert.ErrorContains(t, err, test.wantErr)
		})
	}
}

func TestAuthMiddlewareInvalidOktaLoginFailsStartup(t *testing.T) {
	setOidcFlags(t)
	flagAuthOktaIssuer, flagAuthOktaClientId, flagAuthOktaAuthz, flagAuthOktaToken = "https://idp.example.com", "client", "", ""
	t.Cleanup(func() { flagAuthOktaIssuer, flagAuthOktaClientId = "", "" })

	_, _, _, err := authMiddleware(context.Background())
	assert.ErrorContains(t, err, "invalid login configuration")
}

func TestAuthMiddlewareDiscoveredLoginWithoutEndpointsIsOmitted(t *testing.T) {
	issuer := newFlappingIssuer(t, true)
	issuer.noEndpoints = true
	setOidcFlags(t, fmt.Sprintf("client_id=first;issuer=%s", issuer.URL))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, login, ready, err := authMiddleware(ctx)
	require.NoError(t, err)

	require.Eventually(t, ready, 5*time.Second, 10*time.Millisecond)
	d := discoveryFetcher(t, login)()
	assert.Nil(t, d.LoginV1)
	assert.NotEmpty(t, d.ModulesV1)
}

func setGlobalLoginFlags(t *testing.T) {
	t.Helper()
	flagAuthOktaClientId, flagAuthOktaAuthz, flagAuthOktaToken = "client", "https://idp.example.com/auth", "https://idp.example.com/token"
	t.Cleanup(func() { flagAuthOktaClientId, flagAuthOktaAuthz, flagAuthOktaToken = "", "", "" })
}

func setPorts(t *testing.T, ports []int) {
	t.Helper()
	old := flagLoginPorts
	flagLoginPorts = ports
	t.Cleanup(func() { flagLoginPorts = old })
}

func readyzStatus(mux *http.ServeMux) int {
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	return rec.Code
}

func TestReadinessWaitsForFirstDiscoveryAttemptOnly(t *testing.T) {
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	t.Cleanup(slow.Close)
	down := newFlappingIssuer(t, false)
	setOidcFlags(t,
		fmt.Sprintf("client_id=first;issuer=%s", down.URL),
		fmt.Sprintf("client_id=second;issuer=%s", slow.URL),
	)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, _, ready, err := authMiddleware(ctx)
	require.NoError(t, err)
	mux := http.NewServeMux()
	registerReadiness(mux, ready)

	assert.Equal(t, http.StatusServiceUnavailable, readyzStatus(mux), "an issuer is still being attempted")

	close(release)
	require.Eventually(t, func() bool { return readyzStatus(mux) == http.StatusOK }, 5*time.Second, 10*time.Millisecond,
		"failed attempts must still make the server ready")
}

func TestReadinessWithoutOidcIsImmediate(t *testing.T) {
	setOidcFlags(t)
	flagAuthStaticTokens = []string{"token"}
	t.Cleanup(func() { flagAuthStaticTokens = nil })

	_, _, ready, err := authMiddleware(context.Background())
	require.NoError(t, err)
	mux := http.NewServeMux()
	registerReadiness(mux, ready)
	assert.Equal(t, http.StatusOK, readyzStatus(mux))
}
