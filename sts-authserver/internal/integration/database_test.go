//go:build integration_test

package integration

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nais/sts/internal/database"
	"github.com/nais/sts/internal/database/sqlgen"
	"github.com/nais/sts/internal/oauth"
	"github.com/nais/sts/internal/store/clientstore"
	"github.com/nais/sts/internal/store/keystore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"golang.org/x/crypto/chacha20poly1305"
)

func TestNewPoolMigratesPostgres(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()

	dsn := setupPostgres(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	const runners = 4
	pools := make(chan *pgxpool.Pool, runners)
	errs := make(chan error, runners)
	var group sync.WaitGroup
	for range runners {
		group.Add(1)
		go func() {
			defer group.Done()
			pool, err := database.NewPool(ctx, dsn, log, otel.Meter("integration-test"))
			if err != nil {
				errs <- err
				return
			}
			pools <- pool
		}()
	}
	group.Wait()
	close(errs)
	close(pools)
	for err := range errs {
		t.Fatal(err)
	}
	for pool := range pools {
		pool.Close()
	}

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
}

func TestDatabase(t *testing.T) {
	pool := newTestPool(t)

	t.Run("transactions", func(t *testing.T) {
		testWithTx(t, pool)
	})
	t.Run("key store", func(t *testing.T) {
		resetDatabase(t, pool)
		testPostgresKeyStore(t, pool)
	})
	t.Run("client cache", func(t *testing.T) {
		resetDatabase(t, pool)
		testCachedClientStore(t, pool)
	})
	t.Run("registration store", func(t *testing.T) {
		resetDatabase(t, pool)
		testClientRegistrationStore(t, pool)
	})
}

func testWithTx(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()

	queries := sqlgen.New(pool)

	params := func(workload string) sqlgen.UpsertClientParams {
		return sqlgen.UpsertClientParams{
			ID:                  oauth.ClientID("environment:namespace:" + workload),
			Environment:         "environment",
			Namespace:           "namespace",
			Name:                workload,
			Issuer:              "https://issuer.example",
			AuthorizationPolicy: oauth.AuthorizationPolicy{AllowedScopes: []string{"scope"}},
		}
	}
	get := func(workload string) (sqlgen.Client, error) {
		return queries.GetClient(t.Context(), sqlgen.GetClientParams{
			Issuer:    "https://issuer.example",
			Namespace: "namespace",
			Name:      workload,
		})
	}

	t.Run("commits on success", func(t *testing.T) {
		err := database.WithTx(t.Context(), pool, func(ctx context.Context, queries *sqlgen.Queries) error {
			_, err := queries.UpsertClient(ctx, params("committed"))
			return err
		})
		require.NoError(t, err)

		_, err = get("committed")
		require.NoError(t, err)
	})

	t.Run("rolls back on error", func(t *testing.T) {
		wantErr := errors.New("fail transaction")
		err := database.WithTx(t.Context(), pool, func(ctx context.Context, queries *sqlgen.Queries) error {
			_, err := queries.UpsertClient(ctx, params("rolled-back"))
			require.NoError(t, err)
			return wantErr
		})
		require.ErrorIs(t, err, wantErr)

		_, err = get("rolled-back")
		require.ErrorIs(t, err, pgx.ErrNoRows)
	})

	t.Run("read-only snapshot applies transaction options", func(t *testing.T) {
		result, err := database.WithReadOnlySnapshot(t.Context(), pool, func(ctx context.Context, _ *sqlgen.Queries) (string, error) {
			tx, ok := database.Tx(ctx)
			require.True(t, ok)

			var isolation, readOnly string
			require.NoError(t, tx.QueryRow(ctx, "SHOW transaction_isolation").Scan(&isolation))
			require.NoError(t, tx.QueryRow(ctx, "SHOW transaction_read_only").Scan(&readOnly))
			require.Equal(t, "repeatable read", isolation)
			require.Equal(t, "on", readOnly)
			return "snapshot", nil
		})
		require.NoError(t, err)
		require.Equal(t, "snapshot", result)
	})

	t.Run("read-only snapshot rejects nesting", func(t *testing.T) {
		err := database.WithTx(t.Context(), pool, func(ctx context.Context, _ *sqlgen.Queries) error {
			_, err := database.WithReadOnlySnapshot(ctx, pool, func(context.Context, *sqlgen.Queries) (struct{}, error) {
				return struct{}{}, nil
			})
			return err
		})
		require.EqualError(t, err, "read-only snapshot cannot run inside an existing transaction")
	})

	t.Run("nested calls reuse outer transaction", func(t *testing.T) {
		wantErr := errors.New("fail outer transaction")
		err := database.WithTx(t.Context(), pool, func(ctx context.Context, queries *sqlgen.Queries) error {
			outerTx, ok := database.Tx(ctx)
			require.True(t, ok)
			_, err := queries.UpsertClient(ctx, params("outer"))
			require.NoError(t, err)

			require.NoError(t, database.WithTx(ctx, pool, func(ctx context.Context, queries *sqlgen.Queries) error {
				innerTx, ok := database.Tx(ctx)
				require.True(t, ok)
				require.Same(t, outerTx, innerTx)
				_, err := queries.UpsertClient(ctx, params("inner"))
				return err
			}))
			return wantErr
		})
		require.ErrorIs(t, err, wantErr)

		_, err = get("outer")
		require.ErrorIs(t, err, pgx.ErrNoRows)
		_, err = get("inner")
		require.ErrorIs(t, err, pgx.ErrNoRows)
	})
}

func testPostgresKeyStore(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()

	ctx := t.Context()
	key := newEncryptionKey()
	st, err := keystore.New(ctx, pool, jose.ES256, time.Minute, key)
	require.NoError(t, err)
	assertEncryptedSigningKeys(t, pool)

	_, err = st.Signer()
	require.NoError(t, err)
	keys, err := st.PublicKeys()
	require.NoError(t, err)
	require.Len(t, keys.Keys, 3)
	for _, jwk := range keys.Keys {
		publicKey, ok := jwk.Key.(*ecdsa.PublicKey)
		require.True(t, ok, "public key type = %T", jwk.Key)
		require.Equal(t, elliptic.P256(), publicKey.Curve)
		require.Equal(t, string(jose.ES256), jwk.Algorithm)
		require.True(t, jwk.IsPublic())
	}

	// A second replica must load the existing keys instead of creating another set.
	second, err := keystore.New(ctx, pool, jose.ES256, time.Minute, key)
	require.NoError(t, err)
	secondKeys, err := second.PublicKeys()
	require.NoError(t, err)
	require.Equal(t,
		[]string{keys.Keys[0].KeyID, keys.Keys[1].KeyID, keys.Keys[2].KeyID},
		[]string{secondKeys.Keys[0].KeyID, secondKeys.Keys[1].KeyID, secondKeys.Keys[2].KeyID},
	)

	// A replica with another encryption key must fail without replacing the stored keys.
	before := readSigningKeyRow(t, pool)
	_, err = keystore.New(ctx, pool, jose.ES256, time.Minute, newEncryptionKey())
	require.ErrorContains(t, err, "decrypt")
	require.Equal(t, before, readSigningKeyRow(t, pool))

	// Force expiry and rotate concurrently. The advisory lock must allow exactly
	// one rotation while both replicas refresh to the same three-key snapshot.
	_, err = pool.Exec(ctx, "UPDATE rotatable_signing_keys SET expires_at = $1", time.Now().Add(-time.Hour))
	require.NoError(t, err)

	var group sync.WaitGroup
	errs := make(chan error, 2)
	for _, keyStore := range []*keystore.Store{st, second} {
		group.Go(func() {
			errs <- keyStore.RotateSigningKeys(ctx)
		})
	}
	group.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}

	rotatedKeys, err := st.PublicKeys()
	require.NoError(t, err)
	secondRotatedKeys, err := second.PublicKeys()
	require.NoError(t, err)
	require.Len(t, rotatedKeys.Keys, 3)
	for _, jwk := range rotatedKeys.Keys {
		require.Equal(t, string(jose.ES256), jwk.Algorithm)
	}
	require.Equal(t,
		[]string{rotatedKeys.Keys[0].KeyID, rotatedKeys.Keys[1].KeyID, rotatedKeys.Keys[2].KeyID},
		[]string{secondRotatedKeys.Keys[0].KeyID, secondRotatedKeys.Keys[1].KeyID, secondRotatedKeys.Keys[2].KeyID},
	)
	require.Equal(t, keys.Keys[1].KeyID, rotatedKeys.Keys[0].KeyID)
	require.Equal(t, keys.Keys[2].KeyID, rotatedKeys.Keys[1].KeyID)

	assertEncryptedSigningKeys(t, pool)

	var rows int
	require.NoError(t, pool.QueryRow(ctx, "SELECT COUNT(*) FROM rotatable_signing_keys").Scan(&rows))
	require.Equal(t, 1, rows)

	testKeyStoreAlgorithmSwitch(t, pool, st, key)
}

// testKeyStoreAlgorithmSwitch changes signingAlg on existing ES256 keys and checks
// that tokens from before and after the switch verify throughout.
func testKeyStoreAlgorithmSwitch(t *testing.T, pool *pgxpool.Pool, old *keystore.Store, encryptionKey []byte) {
	t.Helper()
	ctx := t.Context()

	st, err := keystore.New(ctx, pool, jose.MLDSA44, time.Minute, encryptionKey)
	require.NoError(t, err)

	sign := func() (*jose.JSONWebSignature, string) {
		signer, err := st.Signer()
		require.NoError(t, err)
		token, err := signer.SignJWT(map[string]string{"sub": "test"})
		require.NoError(t, err)
		jws, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.ES256, jose.MLDSA44})
		require.NoError(t, err)
		return jws, signer.Algorithm()
	}
	rotate := func() {
		_, err := pool.Exec(ctx, "UPDATE rotatable_signing_keys SET expires_at = $1", time.Now().Add(-time.Hour))
		require.NoError(t, err)
		require.NoError(t, st.RotateSigningKeys(ctx))
	}

	before, alg := sign()
	require.Equal(t, string(jose.ES256), alg)

	rotate()
	middle, alg := sign()
	require.Equal(t, string(jose.ES256), alg)

	rotate()
	after, alg := sign()
	require.Equal(t, string(jose.MLDSA44), alg)

	// The old replica still has the pre-switch snapshot and must refresh on a key miss.
	for _, verifier := range []*keystore.Store{st, old} {
		for _, jws := range []*jose.JSONWebSignature{middle, after} {
			_, err := verifier.VerifySignature(ctx, jws)
			require.NoError(t, err)
		}
	}
	// The first ES256 signer has rotated out after two rotations.
	_, err = st.VerifySignature(ctx, before)
	require.Error(t, err)

	rotate()
	keys, err := st.PublicKeys()
	require.NoError(t, err)
	for _, key := range keys.Keys {
		require.Equal(t, string(jose.MLDSA44), key.Algorithm)
	}
}

func readSigningKeyRow(t *testing.T, pool *pgxpool.Pool) sqlgen.RotatableSigningKey {
	t.Helper()
	row, err := sqlgen.New(pool).GetSigningKeySet(t.Context())
	require.NoError(t, err)
	return row
}

func assertEncryptedSigningKeys(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	row := readSigningKeyRow(t, pool)
	for _, value := range [][]byte{row.PreviousKey, row.CurrentKey, row.NextKey} {
		require.False(t, json.Valid(value), "signing key is stored as plaintext JSON")
		require.Greater(t, len(value), chacha20poly1305.NonceSizeX+chacha20poly1305.Overhead)
	}
}

func testCachedClientStore(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()

	t.Run("miss returns client not found", func(t *testing.T) {
		resetClients(t, pool)
		cached, err := clientstore.New(t.Context(), pool, time.Hour)
		require.NoError(t, err)
		defer cached.Close()

		_, err = sqlgen.New(pool).UpsertClient(t.Context(), testClientParams("scope"))
		require.NoError(t, err)

		_, err = cached.Get("https://issuer.example", "namespace", "workload")
		assert.ErrorIs(t, err, oauth.ErrClientNotFound)
	})

	t.Run("refreshes after notification", func(t *testing.T) {
		resetClients(t, pool)
		queries := sqlgen.New(pool)
		_, err := queries.UpsertClient(t.Context(), testClientParams("old-scope"))
		require.NoError(t, err)

		cached, err := clientstore.New(t.Context(), pool, time.Hour)
		require.NoError(t, err)

		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			cached.Run(ctx)
		}()
		defer func() {
			cancel()
			<-done
		}()

		_, err = queries.UpsertClient(t.Context(), testClientParams("new-scope"))
		require.NoError(t, err)
		require.Eventually(t, func() bool {
			client, err := cached.Get("https://issuer.example", "namespace", "workload")
			return err == nil && len(client.AuthorizationPolicy.AllowedScopes) == 1 && client.AuthorizationPolicy.AllowedScopes[0] == "new-scope"
		}, 5*time.Second, 10*time.Millisecond)
	})
}

func testClientRegistrationStore(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()

	clients, err := clientstore.New(t.Context(), pool, time.Hour)
	require.NoError(t, err)
	defer clients.Close()
	queries := sqlgen.New(pool)
	consumer := oauth.NewClientID("environment", "namespace", "consumer")

	run := func(name string, test func(*testing.T)) {
		t.Run(name, func(t *testing.T) {
			resetClients(t, pool)
			test(t)
		})
	}

	run("updates issuer", func(t *testing.T) {
		client := testClient("scope")
		_, err := clients.Save(t.Context(), client, client.Issuer)
		require.NoError(t, err)

		client.Issuer = "https://new-issuer.example"
		_, err = clients.Save(t.Context(), client, client.Issuer)
		require.NoError(t, err)

		stored, err := queries.GetClientByIDForUpdate(t.Context(), client.ID)
		require.NoError(t, err)
		require.Equal(t, client.Issuer, stored.Issuer)
	})

	run("reports and notifies only registration changes", func(t *testing.T) {
		// A fresh connection avoids notifications queued on reused pool connections.
		listener, err := pgx.ConnectConfig(t.Context(), pool.Config().ConnConfig.Copy())
		require.NoError(t, err)
		defer func(listener *pgx.Conn, ctx context.Context) {
			_ = listener.Close(ctx)
		}(listener, context.Background())
		_, err = listener.Exec(t.Context(), "LISTEN sts_cache_changed")
		require.NoError(t, err)

		client := testClient()
		client.AuthorizationPolicy.AllowedScopes = []string{} // Matches HTTP registration.
		policy := &client.AuthorizationPolicy
		steps := []struct {
			name   string
			change func()
			want   int
		}{
			{name: "initial registration", want: 1},
			{name: "identical registration without policy"},
			{name: "adds policy", want: 1, change: func() {
				policy.Clients = []oauth.AuthorizedClient{{ClientID: consumer, Roles: oauth.Roles{"reader"}}}
				policy.AllowedNamespaces = []string{"team-a"}
				policy.AllowAll = true
			}},
			{name: "identical registration with policy"},
			{name: "changes issuer", want: 1, change: func() {
				client.Issuer = "https://new-issuer.example"
			}},
			{name: "removes policy", want: 1, change: func() {
				*policy = oauth.AuthorizationPolicy{AllowedScopes: []string{}}
			}},
			{name: "identical registration after removing policy"},
		}
		for _, step := range steps {
			// These steps intentionally build on the preceding registration.
			if step.change != nil {
				step.change()
			}
			before, err := queries.GetClientByIDForUpdate(t.Context(), client.ID)
			if step.name != "initial registration" {
				require.NoError(t, err)
			}
			changed, err := clients.Save(t.Context(), client, client.Issuer)
			require.NoError(t, err, step.name)
			require.Equal(t, step.want == 1, changed, step.name)

			// This marker commits after Save. Reading through it checks for absent
			// or duplicate notifications without relying on a timeout for silence.
			_, err = listener.Exec(t.Context(), "SELECT pg_notify('sts_cache_changed', 'barrier')")
			require.NoError(t, err)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			count := 0
			for {
				notification, err := listener.WaitForNotification(ctx)
				require.NoError(t, err, step.name)
				if notification.Payload == "barrier" {
					break
				}
				count++
			}
			cancel()
			require.Equal(t, step.want, count, step.name)
			if step.want == 0 {
				after, err := queries.GetClientByIDForUpdate(t.Context(), client.ID)
				require.NoError(t, err)
				require.Equal(t, before.UpdatedAt, after.UpdatedAt, step.name)
			}
		}
	})

	run("rejects issuer outside authority", func(t *testing.T) {
		client := testClient("scope")
		_, err := clients.Save(t.Context(), client, "https://other.example")
		require.ErrorIs(t, err, oauth.ErrRegistrationUnauthorized)

		_, err = queries.GetClientByIDForUpdate(t.Context(), client.ID)
		require.ErrorIs(t, err, pgx.ErrNoRows)
	})
}

func resetDatabase(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	_, err := pool.Exec(t.Context(), "TRUNCATE clients, rotatable_signing_keys")
	require.NoError(t, err)
}

func resetClients(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	_, err := pool.Exec(t.Context(), "TRUNCATE clients")
	require.NoError(t, err)
}

func testClient(scopes ...string) *oauth.Client {
	return &oauth.Client{
		ID:                  oauth.NewClientID("environment", "namespace", "workload"),
		Environment:         "environment",
		Namespace:           "namespace",
		Name:                "workload",
		Issuer:              "https://issuer.example",
		AuthorizationPolicy: oauth.AuthorizationPolicy{AllowedScopes: scopes},
	}
}

func testClientParams(scopes ...string) sqlgen.UpsertClientParams {
	client := testClient(scopes...)
	return sqlgen.UpsertClientParams{
		ID:                  client.ID,
		Environment:         client.Environment,
		Namespace:           client.Namespace,
		Name:                client.Name,
		Issuer:              client.Issuer,
		AuthorizationPolicy: client.AuthorizationPolicy,
	}
}

func newTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	ctx := t.Context()
	dsn := setupPostgres(t)
	pool, err := database.NewPool(ctx, dsn, slog.New(slog.NewTextHandler(io.Discard, nil)), otel.Meter("integration-test"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}
