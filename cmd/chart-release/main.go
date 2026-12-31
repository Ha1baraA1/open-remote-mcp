package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/agentrelease"
	"go.yaml.in/yaml/v3"
)

var (
	imageRepositoryPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*(:[0-9]+)?(/[a-z0-9][a-z0-9._-]*)+$`)
	imageTagPattern        = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	imageDigestPattern     = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

type packageOptions struct {
	chart, out, version, appVersion, repository, tag, metadata string
}

func main() {
	var options packageOptions
	flag.StringVar(&options.chart, "chart", "deploy/charts/ha1bara-remote-mcp", "source chart directory")
	flag.StringVar(&options.out, "out", "chart-release", "package output directory")
	flag.StringVar(&options.version, "version", "", "chart SemVer without the v prefix")
	flag.StringVar(&options.appVersion, "app-version", "", "Hub source release tag")
	flag.StringVar(&options.repository, "image-repository", "", "published Hub image repository")
	flag.StringVar(&options.tag, "image-tag", "", "published Hub image tag")
	flag.StringVar(&options.metadata, "metadata", "", "BuildKit metadata JSON from the image publication")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "chart-release: unexpected positional arguments")
		os.Exit(1)
	}
	if err := packageChart(options); err != nil {
		fmt.Fprintln(os.Stderr, "chart-release:", err)
		os.Exit(1)
	}
}

func packageChart(options packageOptions) error {
	if !agentrelease.ValidVersion("v" + options.version) {
		return errors.New("version must be a SemVer without the v prefix")
	}
	if strings.TrimPrefix(options.appVersion, "hub/") != "v"+options.version {
		return errors.New("app-version must be the matching v-prefixed Hub release tag")
	}
	metadata, err := os.ReadFile(options.metadata)
	if err != nil {
		return fmt.Errorf("read image metadata: %w", err)
	}
	digest, err := publishedDigest(metadata)
	if err != nil {
		return err
	}
	values, err := os.ReadFile(filepath.Join(options.chart, "values.yaml"))
	if err != nil {
		return fmt.Errorf("read chart values: %w", err)
	}
	values, err = pinImage(values, options.repository, options.tag, digest)
	if err != nil {
		return err
	}

	staging, err := os.MkdirTemp("", "remote-mcp-chart-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	chartCopy := filepath.Join(staging, "ha1bara-remote-mcp")
	if err := os.CopyFS(chartCopy, os.DirFS(options.chart)); err != nil {
		return fmt.Errorf("copy chart: %w", err)
	}
	if err := os.WriteFile(filepath.Join(chartCopy, "values.yaml"), values, 0644); err != nil {
		return fmt.Errorf("write release values: %w", err)
	}
	if err := os.MkdirAll(options.out, 0755); err != nil {
		return err
	}
	command := exec.Command("helm", "package", chartCopy,
		"--destination", options.out, "--version", options.version, "--app-version", options.appVersion)
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("package release chart: %w", err)
	}
	return nil
}

func publishedDigest(metadata []byte) (string, error) {
	var published struct {
		Digest string `json:"containerimage.digest"`
	}
	if err := json.Unmarshal(metadata, &published); err != nil {
		return "", fmt.Errorf("decode image metadata: %w", err)
	}
	if !imageDigestPattern.MatchString(published.Digest) {
		return "", errors.New("image metadata must contain a valid containerimage.digest")
	}
	return published.Digest, nil
}

func pinImage(values []byte, repository, tag, digest string) ([]byte, error) {
	if !imageRepositoryPattern.MatchString(repository) || !imageTagPattern.MatchString(tag) || !imageDigestPattern.MatchString(digest) {
		return nil, errors.New("published image repository, tag or digest is invalid")
	}
	var document yaml.Node
	decoder := yaml.NewDecoder(bytes.NewReader(values))
	if err := decoder.Decode(&document); err != nil {
		return nil, fmt.Errorf("decode chart values: %w", err)
	}
	if len(document.Content) != 1 || decoder.Decode(new(yaml.Node)) != io.EOF {
		return nil, errors.New("chart values must contain one mapping")
	}
	root := mappingFields(document.Content[0])
	image := mappingFields(root["image"])
	if image == nil {
		return nil, errors.New("chart values must contain a unique image mapping without duplicate keys")
	}
	for _, setting := range []struct{ key, value string }{
		{"repository", repository}, {"tag", tag}, {"digest", digest},
	} {
		node := image[setting.key]
		if node == nil || node.Kind != yaml.ScalarNode {
			return nil, fmt.Errorf("chart values must contain image.%s as a scalar", setting.key)
		}
		node.Tag, node.Value, node.Style = "!!str", setting.value, yaml.DoubleQuotedStyle
	}
	var output bytes.Buffer
	encoder := yaml.NewEncoder(&output)
	encoder.SetIndent(2)
	if err := encoder.Encode(&document); err != nil {
		return nil, fmt.Errorf("encode release values: %w", err)
	}
	if err := encoder.Close(); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func mappingFields(node *yaml.Node) map[string]*yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	fields := make(map[string]*yaml.Node)
	for i := 0; i+1 < len(node.Content); i += 2 {
		key := node.Content[i].Value
		if fields[key] != nil {
			return nil
		}
		fields[key] = node.Content[i+1]
	}
	return fields
}
