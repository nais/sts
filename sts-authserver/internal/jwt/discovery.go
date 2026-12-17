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
// If discoveryURL is set, metadata is fetched from it instead of the issuer.
func discoverRemoteKeySet(ctx context.Context, issuer Issuer, discoveryURL string, client *http.Client) (oidc.KeySet, []string, error) {
	metadata, err := fetchIssuerMetadata(ctx, client, issuer, discoveryURL)
	if err != nil {
		return nil, nil, err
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

// fetchIssuerMetadata fetches metadata from discoveryURL if set. Otherwise it
// tries the issuer's OIDC discovery endpoint, then its OAuth metadata endpoint.
func fetchIssuerMetadata(ctx context.Context, client *http.Client, issuer Issuer, discoveryURL string) (issuerMetadata, error) {
	var metadata issuerMetadata
	if discoveryURL != "" {
		found, err := getJSON(ctx, client, discoveryURL, &metadata)
		if err == nil && !found {
			err = fmt.Errorf("no metadata found at %q for issuer %q", discoveryURL, issuer)
		}
		return metadata, err
	}

	base := strings.TrimSuffix(string(issuer), "/")
	for _, path := range []string{oidc.DiscoveryEndpoint, oidc.AuthorizationServerMetadataEndpoint} {
		found, err := getJSON(ctx, client, base+path, &metadata)
		if err != nil || found {
			return metadata, err
		}
	}
	return metadata, fmt.Errorf("no OIDC or OAuth metadata found for issuer %q", issuer)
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
