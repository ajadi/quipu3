package cli

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/ajadi/quipu3/internal/api"
	"github.com/ajadi/quipu3/internal/coreconfig"
	"github.com/ajadi/quipu3/internal/domain"
)

const configVersion = coreconfig.Version

type configConnection = coreconfig.Connection
type config = coreconfig.Config

type location struct {
	scope              domain.Scope
	dbPath, configPath string
	connection         configConnection
	newConfig          *config
}

func resolve(project, mode, dbOverride string, init bool) (location, error) {
	var result location
	if mode == "global" {
		if project != "" {
			return result, domain.Invalid("global scope cannot be combined with --project")
		}
		result.scope = domain.Scope{Mode: "global"}
		path, err := localDatabasePath(dbOverride)
		if err != nil {
			return result, err
		}
		result.dbPath = path
		return result, nil
	}
	if mode != "project" {
		return result, domain.Invalid("scope must be project or global")
	}

	explicit := project != ""
	if !explicit {
		var err error
		project, err = os.Getwd()
		if err != nil {
			return result, err
		}
	}
	root, err := filepath.Abs(project)
	if err != nil {
		return result, err
	}
	info, err := os.Stat(root)
	if err != nil {
		return result, err
	}
	if !info.IsDir() {
		return result, domain.Invalid("project must be a directory")
	}
	for {
		result.configPath = filepath.Join(root, ".quipu3", "config.json")
		if _, err = os.Stat(result.configPath); err == nil {
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			return result, err
		}
		if init || explicit || filepath.Dir(root) == root {
			break
		}
		root = filepath.Dir(root)
	}

	var c config
	raw, err := os.ReadFile(result.configPath)
	if errors.Is(err, os.ErrNotExist) {
		if !init {
			return result, domain.Fail("not_initialized", "project configuration is missing; run init")
		}
		id, idErr := api.NewID()
		if idErr != nil {
			return result, idErr
		}
		path, pathErr := localDatabasePath(dbOverride)
		if pathErr != nil {
			return result, pathErr
		}
		c = config{Version: configVersion, ProjectID: id, Connection: configConnection{Mode: "local", Database: path}}
		result.newConfig = &c
	} else if err != nil {
		return result, err
	} else if err = coreconfig.Decode(raw, &c); err != nil {
		return result, err
	}

	result.scope = domain.Scope{Mode: "project", ProjectID: c.ProjectID}
	if err = result.scope.Validate(); err != nil {
		return result, domain.Invalid("invalid project identity in configuration")
	}
	if err = coreconfig.ValidateConnection(c.Connection); err != nil {
		return result, err
	}
	if result.newConfig == nil && c.Connection.CoreID == "" {
		return result, domain.Invalid("project configuration is missing a canonical Core identity")
	}
	result.connection = c.Connection
	switch c.Connection.Mode {
	case "local":
		path := c.Connection.Database
		if dbOverride != "" {
			path = dbOverride
		}
		result.dbPath, err = absolutePath(path)
		if err != nil {
			return result, err
		}
	case "remote":
		// Recognize remote configuration so it cannot silently become a second local
		// Core. This build deliberately has no remote worker or credential transport.
		result.dbPath = ""
	}
	return result, nil
}

func localDatabasePath(override string) (string, error) {
	if override != "" {
		return absolutePath(override)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", domain.Fail("not_available", "home directory is unavailable for the local Core")
	}
	return absolutePath(filepath.Join(home, ".quipu3", "core", "quipu.db"))
}

func absolutePath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return filepath.Clean(abs), nil
}

// publishConfig never overwrites an existing identity, including concurrent init.
func publishConfig(loc location) error {
	if loc.newConfig == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(loc.configPath), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(loc.newConfig, "", "  ")
	if err != nil {
		return err
	}
	file, err := os.OpenFile(loc.configPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		return domain.Invalid("project configuration was created concurrently; retry init")
	}
	if err != nil {
		return err
	}
	err = writeConfigFile(file, append(data, '\n'))
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		// This call created the file exclusively; remove the partial identity so
		// init stays retryable. Close came first: Windows cannot remove open files.
		if removeErr := os.Remove(loc.configPath); removeErr != nil {
			return errors.Join(err, removeErr)
		}
	}
	return err
}

// writeConfigFile is the write and sync step of publishConfig; tests replace it
// to inject a failure after the exclusive create.
var writeConfigFile = func(file *os.File, data []byte) error {
	if _, err := file.Write(data); err != nil {
		return err
	}
	return file.Sync()
}
