package jwt

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/nais/sts/internal/jwa"
	"github.com/zitadel/oidc/v3/pkg/oidc"
)

type issuerMetadata struct {
	Issuer             Issuer   `json:"issuer"`
	JWKSURI            string   `json:"jwks_uri"`
	IDTokenSigningAlgs []string `json:"id_token_signing_alg_values_supported"`
}

// The returned key set fetches keys in the background until ctx is cancelled.
func discoverRemoteKeySet(ctx context.Context, issuer Issuer, client *http.Client) (oidc.KeySet, []string, error) {
	base := strings.TrimSuffix(string(issuer), "/")
	metadata, found, err := fetchIssuerMetadata(ctx, client, base+oidc.DiscoveryEndpoint)
	if err == nil && !found {
		metadata, found, err = fetchIssuerMetadata(ctx, client, base+oidc.AuthorizationServerMetadataEndpoint)
	}
	if err != nil {
		return nil, nil, err
	}
	if !found {
		return nil, nil, fmt.Errorf("no OIDC or OAuth metadata found for issuer %q", issuer)
	}
	if metadata.Issuer != issuer {
		return nil, nil, fmt.Errorf("configured issuer does not match issuer in discovery document: got %q, want %q", metadata.Issuer, issuer)
	}
	if metadata.JWKSURI == "" {
		return nil, nil, fmt.Errorf("discovery document has no jwks_uri")
	}

	algorithms := jwa.SupportedAlgorithms()
	if len(metadata.IDTokenSigningAlgs) > 0 {
		algorithms = jwa.FilterSupportedAlgorithms(metadata.IDTokenSigningAlgs)
		if len(algorithms) == 0 {
			return nil, nil, fmt.Errorf("issuer advertises no supported asymmetric signing algorithms: %q", metadata.IDTokenSigningAlgs)
		}
	}
	return NewRemoteKeySet(ctx, client, metadata.JWKSURI, DefaultRefresh), algorithms, nil
}

func fetchIssuerMetadata(ctx context.Context, client *http.Client, endpoint string) (issuerMetadata, bool, error) {
	var metadata issuerMetadata
	found, err := getJSON(ctx, client, endpoint, &metadata)
	return metadata, found, err
}

// getJSON decodes the JSON response from endpoint into v.
// It returns false without an error if the endpoint responds 404.
func getJSON(ctx context.Context, client *http.Client, endpoint string, v any) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return false, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, fmt.Errorf("fetch %q: %w", endpoint, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("fetch %q: unexpected status %d", endpoint, resp.StatusCode)
	}
	if err := json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 1<<20)).Decode(v); err != nil {
		return false, fmt.Errorf("decode %q: %w", endpoint, err)
	}
	return true, nil
}
