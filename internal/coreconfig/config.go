// Package coreconfig shares the existing v2 project configuration codec.
// It does not publish files or authorize cutover.
package coreconfig

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"path/filepath"

	"github.com/ajadi/quipu3/internal/domain"
)

const Version = 2

type Connection struct {
	Mode     string `json:"mode"`
	CoreID   string `json:"core_id"`
	Database string `json:"database,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
}

type Config struct {
	Version    int        `json:"version"`
	ProjectID  string     `json:"project_id"`
	Connection Connection `json:"connection"`
}

// Decode checks the bounded v2 wire shape; callers validate project identity and
// connection semantics separately. Legacy v1 still requires explicit cutover.
func Decode(raw []byte, c *Config) error {
	if len(raw) == 0 || len(raw) > 4096 {
		return domain.Invalid("invalid project configuration")
	}
	if err := rejectDuplicateObjectKeys(raw); err != nil {
		return domain.Invalid("invalid project configuration")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(c); err != nil {
		return domain.Invalid("invalid project configuration")
	}
	if decoder.Decode(new(any)) != io.EOF {
		return domain.Invalid("invalid project configuration")
	}
	if c.Version == 1 {
		return domain.Fail("not_initialized", "legacy project configuration requires canonical Core cutover")
	}
	if c.Version != Version {
		return domain.Invalid("invalid project configuration")
	}
	return nil
}

// rejectDuplicateObjectKeys prevents a configuration from expressing two
// identities for the same field. encoding/json otherwise keeps the final value.
func rejectDuplicateObjectKeys(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := scanJSONValue(decoder); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("trailing JSON value")
	}
	return nil
}

func scanJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		keys := make(map[string]struct{})
		for decoder.More() {
			keyToken, tokenErr := decoder.Token()
			if tokenErr != nil {
				return tokenErr
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("non-string JSON object key")
			}
			if _, exists := keys[key]; exists {
				return errors.New("duplicate JSON object key")
			}
			keys[key] = struct{}{}
			if err := scanJSONValue(decoder); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
		return err
	case '[':
		for decoder.More() {
			if err := scanJSONValue(decoder); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
		return err
	default:
		return errors.New("unexpected JSON delimiter")
	}
}

// ValidateConnection permits an empty local Core ID only for init preparation.
// Persisted configuration callers must additionally require a canonical Core ID.
func ValidateConnection(connection Connection) error {
	if err := domain.ValidateID(connection.CoreID); err != nil && connection.CoreID != "" {
		return domain.Invalid("invalid core identity in configuration")
	}
	switch connection.Mode {
	case "local":
		if connection.Database == "" || !filepath.IsAbs(connection.Database) {
			return domain.Invalid("local Core configuration requires an absolute database path")
		}
		if connection.Endpoint != "" {
			return domain.Invalid("local Core configuration cannot include an endpoint")
		}
	case "remote":
		if connection.CoreID == "" || connection.Database != "" || !validRemoteEndpoint(connection.Endpoint) {
			return domain.Invalid("invalid remote Core configuration")
		}
	default:
		return domain.Invalid("invalid Core connection mode")
	}
	return nil
}

func validRemoteEndpoint(raw string) bool {
	u, err := url.ParseRequestURI(raw)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == ""
}
