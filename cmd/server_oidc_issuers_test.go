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
	up atomic.Bool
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
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                f.URL,
			"authorization_endpoint":                f.URL + "/auth",
			"token_endpoint":                        f.URL + "/token",
			"jwks_uri":                              f.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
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

func TestAuthMiddlewareInvalidLoginConfigDoesNotFailStartup(t *testing.T) {
	issuer := newFlappingIssuer(t, true)
	setOidcFlags(t, fmt.Sprintf("client_id=first;issuer=%s;login_ports=123", issuer.URL))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mw, login, _, err := authMiddleware(ctx)
	require.NoError(t, err)
	require.NotNil(t, mw)

	require.Eventually(t, func() bool { return login() != nil }, 5*time.Second, 10*time.Millisecond)
	d := discoveryFetcher(t, login)()
	assert.Nil(t, d.LoginV1)
	assert.NotEmpty(t, d.ModulesV1)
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
