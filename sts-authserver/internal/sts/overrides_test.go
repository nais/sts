package sts

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/nais/sts/internal/oauth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadFileOverrides(t *testing.T) {
	base := testConfig + "  externalIssuers:\n    base:\n      issuer: https://base.example\n"
	baseIssuers := oauth.IssuerAliases{"base": {Issuer: "https://base.example"}}

	for _, tt := range []struct {
		name      string
		overrides *string // nil means no file
		want      oauth.IssuerAliases
		wantErr   string
	}{
		{name: "missing file", want: baseIssuers},
		{name: "empty file", overrides: new(""), want: baseIssuers},
		{name: "unset field", overrides: new("authorizationServer: {}\n"), want: baseIssuers},
		{
			name:      "replaces map",
			overrides: new("authorizationServer:\n  externalIssuers:\n    other:\n      issuer: https://other.example\n      discoveryUrl: https://metadata.example/.well-known/openid-configuration\n"),
			want:      oauth.IssuerAliases{"other": {Issuer: "https://other.example", DiscoveryURL: "https://metadata.example/.well-known/openid-configuration"}},
		},
		{name: "empty map clears", overrides: new("authorizationServer:\n  externalIssuers: {}\n"), want: oauth.IssuerAliases{}},
		{name: "rejects non-whitelisted field", overrides: new("logLevel: debug\n"), wantErr: "field logLevel not found"},
		{name: "validates merged config", overrides: new("authorizationServer:\n  externalIssuers:\n    kubernetes:\n      issuer: https://other.example\n"), wantErr: "overlaps client auth issuer"},
		{name: "validates discoveryUrl", overrides: new("authorizationServer:\n  externalIssuers:\n    other:\n      issuer: https://other.example\n      discoveryUrl: http://metadata.example\n"), wantErr: "discoveryUrl"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "overrides.yaml")
			if tt.overrides != nil {
				require.NoError(t, os.WriteFile(path, []byte(*tt.overrides), 0o600))
			}
			t.Setenv("CONFIG_OVERRIDES_FILE", path)

			cfg, err := loadFile(writeConfig(t, base))
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, cfg.AuthorizationServerConfig.ExternalIssuers)
		})
	}
}
