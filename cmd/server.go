package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/pprof"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/boring-registry/boring-registry/pkg/audit"
	"github.com/boring-registry/boring-registry/pkg/auth"
	"github.com/boring-registry/boring-registry/pkg/core"
	"github.com/boring-registry/boring-registry/pkg/discovery"
	"github.com/boring-registry/boring-registry/pkg/mirror"
	"github.com/boring-registry/boring-registry/pkg/module"
	o11y "github.com/boring-registry/boring-registry/pkg/observability"
	"github.com/boring-registry/boring-registry/pkg/provider"
	"github.com/boring-registry/boring-registry/pkg/proxy"
	"github.com/boring-registry/boring-registry/pkg/storage"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/go-kit/kit/endpoint"
	httptransport "github.com/go-kit/kit/transport/http"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/spf13/cobra"
	"golang.org/x/sync/errgroup"
)

const (
	apiVersion = "v1"
)

var (
	prefix          = fmt.Sprintf("/%s", apiVersion)
	prefixModules   = fmt.Sprintf("%s/modules", prefix)
	prefixProviders = fmt.Sprintf("%s/providers", prefix)
	prefixMirror    = fmt.Sprintf("%s/mirror", prefix)
	prefixProxy     = fmt.Sprintf("%s/proxy", prefix)
)

var (
	// Proxy options
	flagProxy bool

	// General server options
	flagTLSCertFile         string
	flagTLSKeyFile          string
	flagListenAddr          string
	flagTelemetryListenAddr string
	flagModuleArchiveFormat string

	// Login options
	flagLoginGrantTypes []string
	flagLoginPorts      []int

	// Static auth
	flagAuthStaticTokens []string

	// OIDC auth
	flagAuthOidc         []string
	flagAuthOidcIssuer   string
	flagAuthOidcClientId string
	flagAuthOidcScopes   []string

	// Okta auth
	flagAuthOktaIssuer   string
	flagAuthOktaClientId string
	flagAuthOktaClaims   []string
	flagAuthOktaAuthz    string
	flagAuthOktaToken    string
	flagLoginScopes      []string

	// Provider Network Mirror
	flagProviderNetworkMirrorEnabled            bool
	flagProviderNetworkMirrorPullThroughEnabled bool
)

var serverCmd = &cobra.Command{
	Use:   "server",
	Short: "Starts the server component",
	RunE: func(cmd *cobra.Command, args []string) error {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		group, ctx := errgroup.WithContext(ctx)

		mux, err := serveMux(ctx)
		if err != nil {
			return fmt.Errorf("failed to setup server: %w", err)
		}

		server := &http.Server{
			Addr:         flagListenAddr,
			ReadTimeout:  5 * time.Second,
			WriteTimeout: 5 * time.Second,
			Handler:      mux,
		}

		telemetryServer := &http.Server{
			Addr:         flagTelemetryListenAddr,
			ReadTimeout:  5 * time.Second,
			WriteTimeout: 5 * time.Second,
			Handler:      mux,
		}

		sigint := make(chan os.Signal, 1)
		signal.Notify(sigint, os.Interrupt, syscall.SIGTERM, syscall.SIGINT)

		// Signal handler.
		group.Go(func() error {
			select {
			case <-sigint:
				cancel()
			case <-ctx.Done():
				return ctx.Err()
			}
			return nil
		})

		// Server handler.
		group.Go(func() error {
			<-ctx.Done()

			if err := server.Shutdown(ctx); err != nil {
				if err != context.Canceled {
					slog.Error("failed to terminate server", slog.String("error", err.Error()))
				}
			}

			if err := telemetryServer.Shutdown(ctx); err != nil {
				if err != context.Canceled {
					slog.Error("failed to terminate telemetry server", slog.String("error", err.Error()))
				}
			}

			return nil
		})

		// Main server.
		group.Go(func() error {
			logger := slog.Default().With(slog.String("listen", flagListenAddr))
			logger.Info("starting server")
			defer logger.Info("shutting down server")

			if flagTLSCertFile != "" || flagTLSKeyFile != "" {
				if err := server.ListenAndServeTLS(flagTLSCertFile, flagTLSKeyFile); err != nil {
					if err != http.ErrServerClosed {
						return err
					}
				}
			} else {
				if err := server.ListenAndServe(); err != nil {
					if err != http.ErrServerClosed {
						return err
					}
				}
			}
			return nil
		})

		// Telemetry server.
		group.Go(func() error {
			logger := slog.Default().With(slog.String("listen", flagTelemetryListenAddr))
			logger.Info("starting telemetry server")
			defer logger.Info("shutting down telemetry server")

			if err := telemetryServer.ListenAndServe(); err != nil {
				if err != http.ErrServerClosed {
					return err
				}
			}
			return nil
		})

		return group.Wait()
	},
}

func init() {
	rootCmd.AddCommand(serverCmd)

	// General options.
	serverCmd.Flags().StringVar(&flagTLSKeyFile, "tls-key-file", "", "TLS private key to serve")
	serverCmd.Flags().StringVar(&flagTLSCertFile, "tls-cert-file", "", "TLS certificate to serve")
	serverCmd.Flags().StringVar(&flagListenAddr, "listen-address", ":5601", "Address to listen on")
	serverCmd.Flags().StringVar(&flagTelemetryListenAddr, "listen-telemetry-address", ":7801", "Telemetry address to listen on")
	serverCmd.Flags().StringVar(&flagModuleArchiveFormat, "storage-module-archive-format", storage.DefaultModuleArchiveFormat, "Archive file format for modules, specified without the leading dot")

	// Proxy options.
	serverCmd.PersistentFlags().BoolVar(&flagProxy, "download-proxy", false, "Enable proxying download request to remote storage")

	// Static auth options.
	serverCmd.Flags().StringSliceVar(&flagAuthStaticTokens, "auth-static-token", nil, "Static API token to protect the boring-registry")

	// Okta auth options.
	serverCmd.Flags().StringVar(&flagAuthOktaIssuer, "auth-okta-issuer", "", "Okta issuer")
	serverCmd.Flags().StringSliceVar(&flagAuthOktaClaims, "auth-okta-claims", nil, "Okta claims to validate")
	serverCmd.Flags().StringSliceVar(&flagLoginScopes, "login-scopes", nil, "List of scopes")

	// OIDC auth options
	serverCmd.Flags().StringSliceVar(&flagAuthOidc, "auth-oidc", []string{}, "Enable multiple OIDC authentication methods. Format: client_id=...;issuer=...;scopes=...;login_grants=...;login_ports=...;accept_non_jwt_tokens=true/false")
	serverCmd.Flags().StringVar(&flagAuthOidcIssuer, "auth-oidc-issuer", "", "OIDC issuer URL")
	serverCmd.Flags().StringVar(&flagAuthOidcClientId, "auth-oidc-clientid", "", "OIDC client identifier")
	serverCmd.Flags().StringSliceVar(&flagAuthOidcScopes, "auth-oidc-scopes", nil, "List of OAuth2 scopes")

	// Terraform Login Protocol options.
	serverCmd.Flags().StringVar(&flagAuthOktaClientId, "login-client", "", "The client_id value to use when making requests")
	serverCmd.Flags().StringSliceVar(&flagLoginGrantTypes, "login-grant-types", []string{"authz_code"}, "An array describing a set of OAuth 2.0 grant types")
	serverCmd.Flags().StringVar(&flagAuthOktaAuthz, "login-authz", "", "The server's authorization endpoint")
	serverCmd.Flags().StringVar(&flagAuthOktaToken, "login-token", "", "The server's token endpoint")
	serverCmd.Flags().IntSliceVar(&flagLoginPorts, "login-ports", []int{10000, 10010}, "Inclusive range of TCP ports that Terraform/OpenTofu CLI may use")

	// Provider Network Mirror options
	serverCmd.Flags().BoolVar(&flagProviderNetworkMirrorEnabled, "network-mirror", true, "Enable the provider network mirror")
	serverCmd.Flags().BoolVar(&flagProviderNetworkMirrorPullThroughEnabled, "network-mirror-pull-through", false, "Enable the pull-through provider network mirror. This setting takes no effect if network-mirror is disabled")
}

func serveMux(ctx context.Context) (*http.ServeMux, error) {
	mux := http.NewServeMux()

	authMiddleware, login, ready, err := authMiddleware(ctx)
	if err != nil {
		return nil, err
	}

	auditConfig := buildAuditConfig()
	auditLogger, err := setupAuditLogger(ctx, auditConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to setup audit logger: %w", err)
	}

	metrics := o11y.NewMetrics(nil)
	instrumentation := o11y.NewMiddleware(metrics.Http)

	registerMetrics(mux)
	registerDiscovery(mux, login)
	registerReadiness(mux, ready)

	s, err := setupStorage(ctx)
	if err != nil {
		return nil, err
	}

	proxyUrlService := core.NewProxyUrlService(flagProxy, prefixProxy)

	if err := registerModule(mux, s, authMiddleware, metrics.Module, instrumentation, proxyUrlService, auditLogger); err != nil {
		return nil, err
	}

	if err := registerProvider(mux, s, authMiddleware, metrics.Provider, instrumentation, proxyUrlService, auditLogger); err != nil {
		return nil, err
	}

	if flagProxy {
		if err := registerProxy(mux, s, metrics.Proxy, instrumentation); err != nil {
			return nil, err
		}
	}

	if flagProviderNetworkMirrorEnabled {
		var svc mirror.Service
		if flagProviderNetworkMirrorPullThroughEnabled {
			copier := mirror.NewCopier(ctx, s)
			svc = mirror.NewPullThroughMirror(s, copier)
		} else {
			svc = mirror.NewMirror(s)
		}

		if err := registerMirror(mux, s, svc, authMiddleware, metrics.Mirror, instrumentation, auditLogger); err != nil {
			return nil, err
		}
	}

	return mux, nil
}

func setupAuditLogger(ctx context.Context, auditConfig audit.Config) (audit.Logger, error) {
	var s3Client audit.S3ClientInterface

	if auditConfig.Enabled && auditConfig.S3.Bucket != "" {
		awsConfig, err := config.LoadDefaultConfig(ctx)
		if err != nil {
			return nil, fmt.Errorf("failed to load AWS config: %w", err)
		}

		s3Client = s3.NewFromConfig(awsConfig)
	}

	return audit.CreateS3AuditLogger(ctx, s3Client, auditConfig)
}

func setFieldByKey(config *auth.OidcConfig, key string, value interface{}) error {
	keyToSetter := map[string]func(*auth.OidcConfig, interface{}) error{
		"client_id": func(c *auth.OidcConfig, v interface{}) error {
			str, ok := v.(string)
			if !ok {
				return fmt.Errorf("invalid type for client_id: expected string")
			}
			c.ClientID = str
			return nil
		},
		"issuer": func(c *auth.OidcConfig, v interface{}) error {
			str, ok := v.(string)
			if !ok {
				return fmt.Errorf("invalid type for issuer: expected string")
			}
			c.Issuer = str
			return nil
		},
		"scopes": func(c *auth.OidcConfig, v interface{}) error {
			scopes, ok := v.([]string)
			if !ok {
				return fmt.Errorf("invalid type for scopes: expected []string")
			}
			c.Scopes = scopes
			return nil
		},
		"login_grants": func(c *auth.OidcConfig, v interface{}) error {
			grants, ok := v.([]string)
			if !ok {
				return fmt.Errorf("invalid type for login_grants: expected []string")
			}
			c.LoginGrants = grants
			return nil
		},
		"login_ports": func(c *auth.OidcConfig, v interface{}) error {
			ports, ok := v.([]int)
			if !ok {
				return fmt.Errorf("invalid type for login_ports: expected []int")
			}
			c.LoginPorts = ports
			return nil
		},
	}

	setter, ok := keyToSetter[key]
	if !ok {
		return fmt.Errorf("no mapping found for key: %s", key)
	}

	return setter(config, value)
}

func parseOidc(ctx context.Context) ([]auth.OidcConfig, error) {
	parsedList := []auth.OidcConfig{}

	if len(flagAuthOidc) != 0 {
		slog.Debug("flagAuthOidc", "value", flagAuthOidc)
		for _, oidcConfig := range flagAuthOidc {
			parsed := &auth.OidcConfig{
				ClientID:    "",
				Issuer:      "",
				Scopes:      []string{},
				LoginGrants: flagLoginGrantTypes,
				LoginPorts:  flagLoginPorts,
			}

			pairs := strings.Split(oidcConfig, ";")

			for _, pair := range pairs {
				if pair == "" {
					continue
				}
				kv := strings.SplitN(pair, "=", 2)
				if len(kv) != 2 {
					return nil, fmt.Errorf("invalid key-value pair: %s", pair)
				}
				key := strings.TrimSpace(kv[0])
				value := strings.TrimSpace(kv[1])

				if key == "scopes" || key == "login_grants" {
					err := setFieldByKey(parsed, key, strings.Split(value, ","))
					if err != nil {
						return nil, fmt.Errorf("invalid OIDC configuration %s: %w", key, err)
					}
				} else if key == "login_ports" {
					ports := strings.Split(value, ",")
					intPorts := []int{}
					for _, port := range ports {
						intPort, err := strconv.Atoi(strings.TrimSpace(port))
						if err != nil {
							return nil, fmt.Errorf("invalid port value: %s", port)
						}
						intPorts = append(intPorts, intPort)
					}
					err := setFieldByKey(parsed, key, intPorts)
					if err != nil {
						return nil, fmt.Errorf("invalid OIDC configuration %s: %w", key, err)
					}
				} else if key == "accept_non_jwt_tokens" {
					boolValue, err := strconv.ParseBool(value)
					if err != nil {
						return nil, fmt.Errorf("invalid boolean value for accept_non_jwt_tokens: %s", value)
					}
					err = setFieldByKey(parsed, key, boolValue)
					if err != nil {
						return nil, fmt.Errorf("invalid OIDC configuration %s: %w", key, err)
					}
				} else {
					err := setFieldByKey(parsed, key, value)
					if err != nil {
						return nil, fmt.Errorf("invalid OIDC configuration %s: %w", key, err)
					}
				}
			}
			parsedList = append(parsedList, *parsed)
		}
	} else {
		slog.Debug("setting up oidc auth",
			slog.String("client-id", flagAuthOidcClientId),
			slog.String("issuer", flagAuthOidcIssuer),
			slog.Any("login-grant", flagLoginGrantTypes),
			slog.Any("login-ports", flagLoginPorts),
			slog.Any("scopes", flagAuthOidcScopes),
		)

		parsed := &auth.OidcConfig{
			ClientID:    flagAuthOidcClientId,
			Issuer:      flagAuthOidcIssuer,
			Scopes:      flagAuthOidcScopes,
			LoginGrants: flagLoginGrantTypes,
			LoginPorts:  flagLoginPorts,
		}
		parsedList = append(parsedList, *parsed)
	}

	return parsedList, nil
}

func setupOidc(ctx context.Context) ([]auth.Provider, loginSource, error) {
	oidcConfigs, err := parseOidc(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse OIDC configuration: %w", err)
	}

	providers := []auth.Provider{}
	var login loginSource

	// Check if global login flags are provided
	hasGlobalLoginFlags := flagAuthOktaAuthz != "" && flagAuthOktaToken != "" && flagAuthOktaClientId != ""

	for i, config := range oidcConfigs {
		slog.Debug("setting up oidc auth", slog.Any("config", config))
		provider := auth.NewOidcProvider(ctx, config.Issuer, config.ClientID, config.AcceptNonJWTTokens)

		// The discovery document only advertises login for the first provider
		if i == 0 {
			if hasGlobalLoginFlags {
				login = staticLogin(&discovery.LoginV1{
					Client:     flagAuthOktaClientId,
					GrantTypes: flagLoginGrantTypes,
					Authz:      flagAuthOktaAuthz,
					Token:      flagAuthOktaToken,
					Ports:      flagLoginPorts,
					Scopes:     flagLoginScopes,
				})
			} else {
				login = func() *discovery.LoginV1 {
					authURL, tokenURL, ok := provider.Endpoints()
					if !ok {
						return nil
					}
					return &discovery.LoginV1{
						Client:     config.ClientID,
						GrantTypes: config.LoginGrants,
						Authz:      authURL,
						Token:      tokenURL,
						Ports:      config.LoginPorts,
						Scopes:     config.Scopes,
					}
				}
			}
		}

		providers = append(providers, provider)
	}

	return providers, login, nil
}

func setupOkta() ([]auth.Provider, loginSource) {
	slog.Debug("setting up okta auth", slog.String("issuer", flagAuthOktaIssuer), slog.String("client-id", flagAuthOktaClientId))
	slog.Warn("Okta auth is deprecated, please migrate to OIDC auth")
	p := []auth.Provider{auth.NewOktaProvider(flagAuthOktaIssuer, flagAuthOktaClaims...)}
	login := staticLogin(&discovery.LoginV1{
		Client:     flagAuthOktaClientId,
		GrantTypes: flagLoginGrantTypes,
		Authz:      flagAuthOktaAuthz,
		Token:      flagAuthOktaToken,
		Ports:      flagLoginPorts,
		Scopes:     flagLoginScopes,
	})

	return p, login
}

// readiness reports whether the server should receive traffic.
type readiness func() bool

// providersReady is true once every provider that performs discovery has finished its first attempt.
// An unreachable issuer counts as attempted, so readiness never depends on issuer health.
func providersReady(providers []auth.Provider) readiness {
	return func() bool {
		for _, p := range providers {
			if d, ok := p.(interface{ DiscoveryAttempted() bool }); ok && !d.DiscoveryAttempted() {
				return false
			}
		}
		return true
	}
}

func registerReadiness(mux *http.ServeMux, ready readiness) {
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if !ready() {
			http.Error(w, "oidc discovery in progress", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok"))
	})
}

// loginSource returns the login configuration to advertise, or nil if it is not available (yet).
type loginSource func() *discovery.LoginV1

func staticLogin(login *discovery.LoginV1) loginSource {
	return func() *discovery.LoginV1 { return login }
}

func authMiddleware(ctx context.Context) (endpoint.Middleware, loginSource, readiness, error) {
	providers := []auth.Provider{}

	if flagAuthStaticTokens != nil {
		providers = append(providers, auth.NewStaticProvider(flagAuthStaticTokens...))
	}

	// Check if OIDC or Okta are configured, we only want to allow one at a time.
	// OIDC is recommended, we want to deprecate our Okta-specific implementation and use our OIDC implementation instead, which Okta also supports.
	if (flagAuthOidcIssuer != "" || len(flagAuthOidc) > 0) && flagAuthOktaIssuer != "" {
		return nil, nil, nil, errors.New("both OIDC and Okta are configured, only one is allowed at a time")
	}

	// The login configuration is resolved per request, as the OIDC providers look up the
	// authorization and token endpoints in the background
	var login loginSource
	if flagAuthOidcIssuer != "" || len(flagAuthOidc) > 0 || flagAuthOktaIssuer != "" {
		var ps []auth.Provider
		if flagAuthOidcIssuer != "" || len(flagAuthOidc) > 0 {
			var err error
			ps, login, err = setupOidc(ctx)
			if err != nil {
				return nil, nil, nil, err
			}
		} else if flagAuthOktaIssuer != "" {
			ps, login = setupOkta()
		}
		providers = append(providers, ps...)
	}

	return auth.Middleware(providers...), login, providersReady(providers), nil
}

func registerMetrics(mux *http.ServeMux) {
	mux.Handle("/metrics", promhttp.Handler())
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	mux.Handle("/debug/pprof/block", pprof.Handler("block"))
	mux.Handle("/debug/pprof/goroutine", pprof.Handler("goroutine"))
	mux.Handle("/debug/pprof/heap", pprof.Handler("heap"))
	mux.Handle("/debug/pprof/mutex", pprof.Handler("mutex"))
	mux.Handle("/debug/pprof/threadcreate", pprof.Handler("threadcreate"))
}

func registerDiscovery(mux *http.ServeMux, login loginSource) {
	mux.HandleFunc("/.well-known/terraform.json", func(w http.ResponseWriter, r *http.Request) {
		options := []discovery.Option{
			discovery.WithModulesV1(fmt.Sprintf("%s/", prefixModules)),
			discovery.WithProvidersV1(fmt.Sprintf("%s/", prefixProviders)),
		}

		if login != nil {
			if l := login(); l != nil {
				if err := l.Validate(); err != nil {
					slog.Warn("omitting invalid login configuration from service discovery", slog.String("err", err.Error()))
				} else {
					options = append(options, discovery.WithLoginV1(l))
				}
			}
		}

		terraformJSON, err := json.Marshal(discovery.NewDiscovery(options...))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		w.Header().Add("Content-type", "application/json")
		w.Write(terraformJSON)
	})
}

func registerModule(mux *http.ServeMux, s storage.Storage, auth endpoint.Middleware, metrics *o11y.ModuleMetrics, instrumentation o11y.Middleware, proxyUrlService core.ProxyUrlService, auditLogger audit.Logger) error {
	service := module.NewService(s, proxyUrlService)
	{
		service = module.LoggingMiddleware()(service)
	}

	opts := []httptransport.ServerOption{
		httptransport.ServerErrorEncoder(module.ErrorEncoder),
		httptransport.ServerBefore(
			httptransport.PopulateRequestContext,
		),
	}

	mux.Handle(
		fmt.Sprintf(`%s/`, prefixModules),
		http.StripPrefix(
			prefixModules,
			module.MakeHandler(
				service,
				auth,
				metrics,
				instrumentation,
				auditLogger,
				opts...,
			),
		),
	)

	return nil
}

func registerProvider(mux *http.ServeMux, s storage.Storage, authMiddleware endpoint.Middleware, metrics *o11y.ProviderMetrics, instrumentation o11y.Middleware, proxyUrlService core.ProxyUrlService, auditLogger audit.Logger) error {
	service := provider.NewService(s, proxyUrlService)
	{
		service = provider.LoggingMiddleware()(service)
	}

	opts := []httptransport.ServerOption{
		httptransport.ServerErrorEncoder(provider.ErrorEncoder),
		httptransport.ServerBefore(
			httptransport.PopulateRequestContext,
		),
	}

	mux.Handle(
		fmt.Sprintf(`%s/`, prefixProviders),
		http.StripPrefix(
			prefixProviders,
			provider.MakeHandler(
				service,
				authMiddleware,
				metrics,
				instrumentation,
				auditLogger,
				opts...,
			),
		),
	)

	return nil
}

func registerMirror(mux *http.ServeMux, _ storage.Storage, svc mirror.Service, authMiddleware endpoint.Middleware, metrics *o11y.MirrorMetrics, instrumentation o11y.Middleware, auditLogger audit.Logger) error {
	service := mirror.LoggingMiddleware()(svc)

	opts := []httptransport.ServerOption{
		httptransport.ServerErrorEncoder(mirror.ErrorEncoder),
		httptransport.ServerBefore(
			httptransport.PopulateRequestContext,
		),
	}

	mux.Handle(
		fmt.Sprintf(`%s/`, prefixMirror),
		http.StripPrefix(
			prefixMirror,
			mirror.MakeHandler(
				service,
				authMiddleware,
				metrics,
				instrumentation,
				auditLogger,
				opts...,
			),
		),
	)

	return nil
}

func registerProxy(mux *http.ServeMux, storage storage.Storage, metrics *o11y.ProxyMetrics, instrumentation o11y.Middleware) error {
	opts := []httptransport.ServerOption{
		httptransport.ServerErrorEncoder(proxy.ErrorEncoder),
		httptransport.ServerBefore(
			httptransport.PopulateRequestContext,
		),
	}

	mux.Handle(
		fmt.Sprintf(`%s/`, prefixProxy),
		http.StripPrefix(
			prefixProxy,
			proxy.MakeHandler(
				storage,
				metrics,
				instrumentation,
				opts...,
			),
		),
	)

	return nil
}
