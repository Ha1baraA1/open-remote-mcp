package config

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	SearchEngineAuto   = "auto"
	SearchEngineNative = "native"
	SearchEngineRG     = "rg"

	SearchIgnoreRespect = "respect"
	SearchIgnoreSkip    = "skip"

	maxSearchConfigBytes = 32 << 10
)

// SearchConfig controls search routing and filtering inside the existing file
// policy. Empty settings use automatic routing and repository ignore files.
type SearchConfig struct {
	Engine      string             `json:"engine,omitempty"`
	IgnoreFiles []SearchIgnoreFile `json:"ignore_files,omitempty"`
	IgnoreRules []SearchIgnoreRule `json:"ignore_rules,omitempty"`
}

type SearchIgnoreFile struct {
	Root string `json:"root"`
	File string `json:"file"`
}

type SearchIgnoreRule struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
}

func (c SearchConfig) Clone() SearchConfig {
	c.IgnoreFiles = slices.Clone(c.IgnoreFiles)
	c.IgnoreRules = slices.Clone(c.IgnoreRules)
	return c
}

func (c SearchConfig) Validate() error {
	switch c.Engine {
	case "", SearchEngineAuto, SearchEngineNative:
	case SearchEngineRG:
		if len(c.IgnoreFiles) != 0 || len(c.IgnoreRules) != 0 {
			return errors.New("search engine rg cannot use scoped ignore configuration")
		}
	default:
		return errors.New("search engine must be auto, native, or rg")
	}
	paths := make(map[string]bool, len(c.IgnoreRules))
	for _, rule := range c.IgnoreRules {
		if !validSearchPath(rule.Path) || paths[rule.Path] ||
			rule.Mode != SearchIgnoreRespect && rule.Mode != SearchIgnoreSkip {
			return errors.New("search ignore_rules require unique paths and a respect or skip mode")
		}
		paths[rule.Path] = true
	}
	for _, file := range c.IgnoreFiles {
		if !validSearchPath(file.Root) || !validSearchPath(file.File) {
			return errors.New("search ignore_files require a root and a relative file path")
		}
	}
	encoded, err := json.Marshal(c)
	if err != nil || len(encoded) > maxSearchConfigBytes {
		return errors.New("search configuration exceeds 32 KiB")
	}
	return nil
}

func validSearchPath(name string) bool {
	return strings.TrimSpace(name) != "" && len(name) <= 4096 &&
		utf8.ValidString(name) && !strings.ContainsRune(name, 0)
}
