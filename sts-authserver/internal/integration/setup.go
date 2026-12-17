//go:build integration_test

package integration

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5/pgxpool"
	stsapi "github.com/nais/sts/api"
	"github.com/nais/sts/internal/database/sqlgen"
	"github.com/nais/sts/internal/ioconvenience"
	"github.com/nais/sts/internal/jwk"
	"github.com/nais/sts/internal/jwt"
	"github.com/nais/sts/internal/oauth"
	stsserver "github.com/nais/sts/internal/sts"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
	"golang.org/x/crypto/chacha20poly1305"
)

var signer = func() *jwk.Signer {
	s, err := jwk.GenerateSigner(jose.ES256)
	if err != nil {
		panic(err)
	}
	return s
}()

type testFixtures struct {
	Client1          clientFixture
	Client2          clientFixture
	Client3          clientFixture
	RegisteredTarget clientFixture
	Impersonator     string
	Role             string
	TokenExpiry      time.Duration
}

type clientFixture struct {
	Environment string
	Namespace   string
	Name        string
	ID          string
}

func newClientFixture(environment, namespace, name string) clientFixture {
	return clientFixture{
		Environment: environment,
		Namespace:   namespace,
		Name:        name,
		ID:          string(oauth.NewClientID(oauth.Name(environment), oauth.Name(namespace), oauth.Name(name))),
	}
}

func (c clientFixture) apiClient() stsapi.Client {
	return stsapi.Client{Namespace: c.Namespace, Name: c.Name}
}

var fixtures = testFixtures{
	Client1:          newClientFixture("env1", "namespace1", "workload1"),
	Client2:          newClientFixture("env1", "namespace1", "workload2"),
	Client3:          newClientFixture("env1", "namespace1", "workload3"),
	RegisteredTarget: newClientFixture("env1", "namespace1", "registered-workload"),
	Impersonator:     "person1",
	Role:             "reader",
	TokenExpiry:      time.Hour,
}

type (
	testServer       string
	testServerConfig struct {
		Address          testServer
		InternalAddress  testServer
		AuthServerConfig oauth.AuthorizationServerConfig
	}
)

func (s testServer) Endpoint(paths ...string) string {
	return (&url.URL{Scheme: "http", Host: string(s)}).JoinPath(paths...).String()
}

func startMockOAuthServer(t testing.TB) testServer {
	t.Helper()
	ctx := t.Context()

	container, err := testcontainers.Run(ctx,
		"ghcr.io/navikt/mock-oauth2-server:latest",
		testcontainers.WithExposedPorts("8080/tcp"),
		testcontainers.WithEnv(map[string]string{
			"JSON_CONFIG_PATH": "/config/mock-oauth2-server.json",
		}),
		testcontainers.WithFiles(testcontainers.ContainerFile{
			HostFilePath:      "../../mock-oauth2-server.json",
			ContainerFilePath: "/config/mock-oauth2-server.json",
			FileMode:          0o644,
		}),
		testcontainers.WithWaitStrategy(wait.ForListeningPort("8080/tcp")),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := container.Terminate(context.Background()); err != nil {
			t.Errorf("terminate mock OAuth2 container: %v", err)
		}
	})

	addr, err := container.PortEndpoint(ctx, "8080/tcp", "")
	if err != nil {
		t.Fatal(err)
	}
	return testServer(addr)
}

// testIssuer is an OIDC issuer for signing algorithms the mock OAuth server lacks.
type testIssuer struct {
	issuer jwt.Issuer
	signer *jwk.Signer
}

func startTestIssuer(t testing.TB, alg jose.SignatureAlgorithm) testIssuer {
	t.Helper()
	signer, err := jwk.GenerateSigner(alg)
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                server.URL,
			"jwks_uri":                              server.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{signer.Algorithm()},
		})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(signer.PublicKeySet())
	})
	return testIssuer{issuer: jwt.Issuer(server.URL), signer: signer}
}

// subjectToken returns a signed token and its claims as verified by STS's verifier.
func (i testIssuer) subjectToken(t testing.TB) (string, *jwt.AccessTokenClaims) {
	t.Helper()
	now := time.Now()
	token, err := i.signer.SignJWT(map[string]any{
		"iss": i.issuer, "sub": "subject", "aud": "some-audience", "jti": rand.Text(),
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		"custom": "value",
	})
	if err != nil {
		t.Fatal(err)
	}

	verifier, err := jwt.NewTokenVerifier(t.Context(), jwt.WithIssuer(i.issuer))
	if err != nil {
		t.Fatal(err)
	}
	claims, err := verifier.Verify(t.Context(), token)
	if err != nil {
		t.Fatal(err)
	}
	return token, claims
}

func startSts(t testing.TB, oauthServer testServer, opts ...func(*oauth.AuthorizationServerConfig)) testServerConfig {
	t.Helper()

	dsn := setupPostgres(t)

	addr := fmt.Sprintf("localhost:%d", getFreePort(t))
	internalAddr := fmt.Sprintf("localhost:%d", getFreePort(t))
	server := testServer(addr)

	registratorServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		contentType := "application/jwk-set+json"
		if r.Header.Get("Accept") == "application/json" {
			contentType = "application/json"
		}

		w.Header().Set("Content-Type", contentType)
		w.Header().Add("Vary", "Accept")

		if err := json.NewEncoder(w).Encode(signer.PublicKeySet()); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	}))

	authCfg := oauth.DefaultAuthorizationServerConfig()
	authCfg.Issuer = stsapi.STSIssuer(server.Endpoint())
	authCfg.ClientAuthIssuers = oauth.ClientAuthIssuers{
		"cluster-env1": {
			Issuer: jwt.Issuer(oauthServer.Endpoint("env1")), Alias: "kubernetes", Mode: oauth.ClientAuthWorkload,
			ClaimMappings:    oauth.ClaimMappings{Client: oauth.ClientClaims{Namespace: "kubernetes.io.namespace", Name: "kubernetes.io.serviceaccount.name"}},
			ExpectedAudience: "nais", MaxTokenLifetime: time.Hour,
		},
		"cluster-env2": {
			Issuer: jwt.Issuer(oauthServer.Endpoint("env2")), Alias: "kubernetes", Mode: oauth.ClientAuthWorkload,
			ClaimMappings:    oauth.ClaimMappings{Client: oauth.ClientClaims{Namespace: "kubernetes.io.namespace", Name: "kubernetes.io.serviceaccount.name"}},
			ExpectedAudience: "nais", MaxTokenLifetime: time.Hour,
		},
		"people": {
			Issuer: jwt.Issuer(oauthServer.Endpoint("people")), Alias: "people", Mode: oauth.ClientAuthImpersonation, ClaimMappings: oauth.ClaimMappings{Impersonator: &oauth.ImpersonatorClaims{Subject: "sub"}},
			ExpectedAudience: "nais", MaxTokenLifetime: time.Hour,
		},
		"people-mapped": {
			Issuer: jwt.Issuer(oauthServer.Endpoint("people-mapped")), Alias: "people", Mode: oauth.ClientAuthImpersonation, ClaimMappings: oauth.ClaimMappings{Impersonator: &oauth.ImpersonatorClaims{Subject: "person.ident"}},
			ExpectedAudience: "nais", MaxTokenLifetime: time.Hour,
		},
	}
	authCfg.Environments = oauth.Environments{
		{
			Name:              "env1",
			ClientAuthIssuers: []string{"cluster-env1", "people", "people-mapped"},
			Registrator: oauth.RegistratorConfig{
				IssuerRef:          "cluster-env1",
				Subject:            "system:serviceaccount:namespace1:registrator1",
				RegistratorJwksUri: registratorServer.URL,
				SigningAlg:         signer.Algorithm(),
			},
		},
		{
			Name:              "env2",
			ClientAuthIssuers: []string{"cluster-env2"},
			Registrator: oauth.RegistratorConfig{
				IssuerRef:          "cluster-env2",
				Subject:            "system:serviceaccount:namespace1:registrator2",
				RegistratorJwksUri: registratorServer.URL,
				SigningAlg:         signer.Algorithm(),
			},
		},
	}
	authCfg.ExternalIssuers = oauth.IssuerAliases{
		"name1": {Issuer: jwt.Issuer(oauthServer.Endpoint("subject1"))},
		"name2": {Issuer: jwt.Issuer(oauthServer.Endpoint("subject2"))},
		"name3": {Issuer: jwt.Issuer(oauthServer.Endpoint("subject3"))},
	}
	authCfg.TokenExpiry = fixtures.TokenExpiry

	keyPath := filepath.Join(t.TempDir(), "encryption.key")
	if err := os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(newEncryptionKey())), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := stsserver.Config{
		BindAddress:               addr,
		DatabaseURL:               dsn,
		EncryptionKeyFile:         keyPath,
		InternalBindAddress:       internalAddr,
		LogLevel:                  slog.LevelDebug,
		LogFormat:                 "text",
		AuthorizationServerConfig: authCfg,
	}
	for _, opt := range opts {
		opt(&cfg.AuthorizationServerConfig)
	}

	ctx := t.Context()
	done := make(chan error, 1)
	go func() { done <- stsserver.Run(ctx, cfg) }()
	// t.Context is cancelled before cleanups run, so this waits for shutdown.
	t.Cleanup(func() {
		if err := <-done; err != nil {
			t.Errorf("sts run: %v", err)
		}
	})

	deadline := time.Now().Add(10 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		resp, err := http.Get(fmt.Sprintf("http://%s/readyz", internalAddr))
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				ready = true
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !ready {
		t.Fatal("timeout waiting for STS readiness")
	}

	seedSts(t, dsn, oauthServer)
	return testServerConfig{
		Address:          server,
		InternalAddress:  testServer(internalAddr),
		AuthServerConfig: cfg.AuthorizationServerConfig,
	}
}

func setupPostgres(t testing.TB) string {
	t.Helper()
	ctx := t.Context()

	container, err := postgres.Run(
		ctx,
		"postgres:18",
		postgres.WithDatabase("sts"),
		postgres.WithUsername("postgres"),
		postgres.WithPassword("postgres"),
		postgres.BasicWaitStrategies(),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := container.Terminate(context.Background()); err != nil {
			t.Errorf("terminate Postgres container: %v", err)
		}
	})

	dsn, err := container.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	return dsn
}

func seedSts(t testing.TB, dsn string, oauthServer testServer) {
	t.Helper()

	pool, err := pgxpool.New(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	queries := sqlgen.New(pool)
	impersonators := []oauth.ImpersonatorSubject{fixtures.Impersonator}
	policies := map[clientFixture]oauth.AuthorizationPolicy{
		fixtures.Client1: {AllowedImpersonators: impersonators},
		fixtures.Client2: {
			Clients:              []oauth.AuthorizedClient{{ClientID: oauth.ClientID(fixtures.Client1.ID), Roles: oauth.Roles{fixtures.Role}}},
			AllowedImpersonators: impersonators,
		},
		fixtures.Client3: {Clients: []oauth.AuthorizedClient{{ClientID: oauth.ClientID(fixtures.Client2.ID), Roles: oauth.Roles{fixtures.Role}}}},
	}
	for _, client := range []clientFixture{fixtures.Client1, fixtures.Client2, fixtures.Client3} {
		if _, err := queries.UpsertClient(t.Context(), sqlgen.UpsertClientParams{
			ID:                  oauth.ClientID(client.ID),
			Environment:         client.Environment,
			Namespace:           client.Namespace,
			Name:                client.Name,
			Issuer:              oauthServer.Endpoint(client.Environment),
			AuthorizationPolicy: policies[client],
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func getFreePort(t testing.TB) int {
	t.Helper()

	addr, err := net.ResolveTCPAddr("tcp", "localhost:0")
	if err != nil {
		t.Fatalf("failed to resolve TCP address: %v", err)
	}

	l, err := net.ListenTCP("tcp", addr)
	if err != nil {
		t.Fatalf("failed to listen on TCP address: %v", err)
	}
	defer ioconvenience.Close(l)
	return l.Addr().(*net.TCPAddr).Port
}

func newEncryptionKey() []byte {
	key := make([]byte, chacha20poly1305.KeySize)
	_, _ = rand.Read(key)
	return key
}
