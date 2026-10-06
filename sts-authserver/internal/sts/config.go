package sts

import (
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/nais/sts/internal/config"
	"github.com/nais/sts/internal/ioconvenience"
	"github.com/nais/sts/internal/oauth"
	"go.yaml.in/yaml/v3"
)

type Config struct {
	BindAddress               string                          `yaml:"bindAddress" default:":8080"`
	DatabaseURL               string                          `yaml:"databaseUrl"`
	EncryptionKeyFile         string                          `yaml:"encryptionKeyFile"`
	InternalBindAddress       string                          `yaml:"internalBindAddress" default:":8081"`
	LogLevel                  slog.Level                      `yaml:"logLevel" default:"info"`
	LogFormat                 string                          `yaml:"logFormat" default:"text"`
	AdditionalCAFile          string                          `yaml:"additionalCAFile"`
	AuthorizationServerConfig oauth.AuthorizationServerConfig `yaml:"authorizationServer"`
}

func LoadConfig() (Config, error) {
	path := os.Getenv("CONFIG_FILE")
	if path == "" {
		path = "config.yaml"
	}
	return loadFile(path)
}

func loadFile(path string) (Config, error) {
	// #nosec G304,G703 -- CONFIG_FILE is an operator-controlled bootstrap path, not request input.
	file, err := os.Open(path)
	if err != nil {
		return Config{}, fmt.Errorf("open config file: %w", err)
	}
	defer ioconvenience.Close(file)

	var cfg Config
	if err := config.Apply(&cfg); err != nil {
		return Config{}, fmt.Errorf("apply config defaults: %w", err)
	}

	decoder := yaml.NewDecoder(file)
	decoder.KnownFields(true)
	if err := decoder.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("decode config file: %w", err)
	}

	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return Config{}, fmt.Errorf("decode config file: multiple YAML documents are not supported")
		}
		return Config{}, fmt.Errorf("decode config file: %w", err)
	}

	if databaseURL := os.Getenv("DATABASE_URL"); databaseURL != "" {
		cfg.DatabaseURL = databaseURL
	}

	if err := cfg.validate(); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

func (c Config) validate() error {
	if c.BindAddress == "" || c.InternalBindAddress == "" {
		return fmt.Errorf("bind addresses must not be empty")
	}
	if c.DatabaseURL == "" {
		return fmt.Errorf("database URL must not be empty")
	}
	if c.EncryptionKeyFile == "" {
		return fmt.Errorf("encryption key file must not be empty")
	}
	if c.LogFormat != "text" && c.LogFormat != "json" {
		return fmt.Errorf("log format must be text or json")
	}
	return c.AuthorizationServerConfig.Validate()
}

func (c Config) readEncryptionKey() ([]byte, error) {
	contents, err := os.ReadFile(c.EncryptionKeyFile)
	if err != nil {
		return nil, fmt.Errorf("read encryption key file: %w", err)
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(contents)))
	if err != nil {
		return nil, fmt.Errorf("decode encryption key file: %w", err)
	}
	return key, nil
}
