package sts

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/nais/sts/internal/ioconvenience"
	"github.com/nais/sts/internal/oauth"
)

// Overrides holds the config fields that may be overridden by an externally
// managed file. Fields mirror the main config layout; unknown fields are
// rejected, so this struct is the whitelist.
type Overrides struct {
	AuthorizationServer struct {
		// Replaces the base map when set. An empty map removes all external issuers.
		ExternalIssuers oauth.IssuerAliases `yaml:"externalIssuers"`
	} `yaml:"authorizationServer"`
}

// loadOverrides reads the overrides file. A missing or empty file means no overrides.
func loadOverrides(path string) (Overrides, error) {
	var o Overrides
	// #nosec G304,G703 -- CONFIG_OVERRIDES_FILE is an operator-controlled bootstrap path, not request input.
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return o, nil
	}
	if err != nil {
		return o, fmt.Errorf("open config overrides file: %w", err)
	}
	defer ioconvenience.Close(file)

	if err := decodeSingleDocument(file, &o); err != nil && err != io.EOF {
		return o, fmt.Errorf("decode config overrides file: %w", err)
	}
	return o, nil
}

func (o Overrides) apply(c *Config) {
	if o.AuthorizationServer.ExternalIssuers != nil {
		c.AuthorizationServerConfig.ExternalIssuers = o.AuthorizationServer.ExternalIssuers
	}
}
