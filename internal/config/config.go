// Package config reads .tfscout.yaml and applies its ignore rules.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/maheshbhatiya73/tfscout/internal/model"
)

// DefaultPath is read when --config is not given. It may be absent.
const DefaultPath = ".tfscout.yaml"

// Config is the content of .tfscout.yaml.
type Config struct {
	Region string `yaml:"region"`
	// IncludeDefaultSecurityGroups makes "unmanaged" report the default
	// security group that AWS creates in every VPC.
	IncludeDefaultSecurityGroups bool   `yaml:"include_default_security_groups"`
	Ignore                       Ignore `yaml:"ignore"`
}

// Ignore lists resources that are left out of every report.
type Ignore struct {
	IDs   []string  `yaml:"ids"`
	Types []string  `yaml:"types"`
	Tags  []TagRule `yaml:"tags"`
}

// TagRule matches a tag key, and its value if one is given.
type TagRule struct {
	Key   string  `yaml:"key"`
	Value *string `yaml:"value"`
}

// Load reads the config file. A missing file is only an error if required,
// which is when the user named it.
func Load(path string, required bool) (Config, error) {
	data, err := os.ReadFile(path) //nolint:gosec // The user chooses the path.
	if errors.Is(err, fs.ErrNotExist) && !required {
		return Config{}, nil
	}
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}
	cfg, err := parse(data)
	if err != nil {
		return Config{}, fmt.Errorf("config %s: %w", path, err)
	}
	return cfg, nil
}

func parse(data []byte) (Config, error) {
	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true) // A mistyped key must not silently do nothing.
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return Config{}, err
	}
	for _, t := range cfg.Ignore.Types {
		if !model.Supported(t) {
			return Config{}, fmt.Errorf("ignore.types: unsupported type %q (supported: %s)", t, strings.Join(model.Types(), ", "))
		}
	}
	for i, t := range cfg.Ignore.Tags {
		if t.Key == "" {
			return Config{}, fmt.Errorf("ignore.tags[%d]: key is required", i)
		}
	}
	return cfg, nil
}

// MatchType reports whether the whole type is ignored.
func (ig Ignore) MatchType(resourceType string) bool {
	for _, t := range ig.Types {
		if t == resourceType {
			return true
		}
	}
	return false
}

// Match reports whether the resource is ignored.
func (ig Ignore) Match(r model.Resource) bool {
	if ig.MatchType(r.Type) {
		return true
	}
	for _, id := range ig.IDs {
		if id == r.ID {
			return true
		}
	}
	for _, t := range ig.Tags {
		if v, ok := r.Tags[t.Key]; ok && (t.Value == nil || *t.Value == v) {
			return true
		}
	}
	return false
}
