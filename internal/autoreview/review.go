// Package autoreview adapts one Hub approval request to a configured upstream.
package autoreview

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/Ha1baraA1/open-remote-mcp/internal/egress"
	"github.com/Ha1baraA1/open-remote-mcp/internal/limits"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

const (
	OpenAIChatCompletions = "openai_chat_completions"
	OpenAIResponses       = "openai_responses"
	AnthropicMessages     = "anthropic_messages"
)

// Only these local error codes may leave the adapter. SDK errors may include
// credentials, network addresses, or the full upstream response.
type failure string

func (e failure) Error() string { return string(e) }

// Verdict actions and reason codes returned by an auto-review upstream.
const (
	ActionApprove  = "approve"
	ActionDeny     = "deny"
	ActionEscalate = "escalate"

	ReasonWithinPolicy        = "within_policy"
	ReasonOutsideScope        = "outside_scope"
	ReasonDestructiveAction   = "destructive_action"
	ReasonAmbiguousEffect     = "ambiguous_effect"
	ReasonInjectionSuspected  = "injection_suspected"
	ReasonInsufficientContext = "insufficient_context"
)

const (
	ErrInvalidInput        failure = "input_restricted"
	ErrInvalidOutput       failure = "invalid_output"
	errUnavailable         failure = "upstream_unavailable"
	errUpstreamTLS         failure = "upstream_tls"
	errUpstreamConnection  failure = "upstream_connection"
	errUpstreamAuth        failure = "upstream_auth"
	errUpstreamForbidden   failure = "upstream_forbidden"
	errUpstreamNotFound    failure = "upstream_not_found"
	errUpstreamRateLimited failure = "upstream_rate_limited"
	errUpstreamBadRequest  failure = "upstream_bad_request"
	errUpstreamServerError failure = "upstream_server_error"
)

func FailureReason(err error) string {
	if reason, ok := errors.AsType[failure](err); ok {
		return string(reason)
	}
	return string(errUnavailable)
}

type Config struct {
	Protocol               string
	BaseURL                string
	APIKey                 string `json:"-"`
	AdditionalInstructions string `json:"-"`
	Model                  string
	TimeoutSeconds         int
	Revision               string
}

func NormalizeBaseURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 4096 || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil ||
		strings.ContainsAny(raw, "?#") || strings.Contains(u.Hostname(), "%") || strings.HasSuffix(u.Host, ":") {
		return "", ErrInvalidInput
	}
	host := strings.ToLower(strings.TrimRight(u.Hostname(), ".\u3002\uff0e\uff61"))
	if host == "" || egress.MetadataHost(host) {
		return "", ErrInvalidInput
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if egress.BlockedIP(ip) || u.Scheme == "http" && !egress.PrivateIP(ip) {
			return "", ErrInvalidInput
		}
	}
	if port := u.Port(); port != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return "", ErrInvalidInput
		}
	}
	path := strings.ToLower(strings.TrimRight(u.Path, "/"))
	for _, part := range strings.Split(path, "/") {
		if part == "." || part == ".." || part == "v1" {
			return "", ErrInvalidInput
		}
	}
	if strings.Contains(path, "\\") || strings.HasSuffix(path, "/chat/completions") ||
		strings.HasSuffix(path, "/responses") || strings.HasSuffix(path, "/messages") {
		return "", ErrInvalidInput
	}
	return strings.TrimRight(u.String(), "/"), nil
}

type Input struct {
	Instructions string
	Text         string
	Images       []Image
}

type Image struct {
	MediaType string
	Data      []byte
}

func (i Image) dataURL() string {
	return "data:" + i.MediaType + ";base64," + base64.StdEncoding.EncodeToString(i.Data)
}

type Verdict struct {
	Action     string `json:"decision"`
	ReasonCode string `json:"reason_code"`
}

type Gate interface {
	Review(context.Context, Input) (Verdict, error)
}

type upstream struct {
	config Config
	client *http.Client
}

// New requires the Hub's guarded client for live DNS and dial checks, redirect
// rejection, and bounded responses. The review context carries the deadline.
func New(cfg Config, client *http.Client) Gate {
	return &upstream{config: cfg, client: client}
}

func (u *upstream) Review(ctx context.Context, input Input) (Verdict, error) {
	if input.Instructions == "" || input.Text == "" {
		return Verdict{}, ErrInvalidInput
	}
	remaining := limits.ImageOutputBytes
	for _, img := range input.Images {
		if len(img.Data) == 0 || len(img.Data) > remaining ||
			(img.MediaType != "image/png" && img.MediaType != "image/jpeg" && img.MediaType != "image/webp") {
			return Verdict{}, ErrInvalidInput
		}
		remaining -= len(img.Data)
	}
	text, err := u.request(ctx, input)
	if ctx.Err() != nil {
		return Verdict{}, ctx.Err()
	}
	if err != nil {
		return Verdict{}, err
	}
	var verdict Verdict
	if err := strictjson.DecodeBytes([]byte(text), &verdict, strictjson.Options{RequireExactFieldNames: true}); err != nil {
		return Verdict{}, ErrInvalidOutput
	}
	switch verdict.Action {
	case ActionApprove:
		if verdict.ReasonCode == ReasonWithinPolicy {
			return verdict, nil
		}
	case ActionDeny:
		if verdict.ReasonCode == ReasonOutsideScope {
			return verdict, nil
		}
	case ActionEscalate:
		switch verdict.ReasonCode {
		case ReasonDestructiveAction, ReasonAmbiguousEffect, ReasonInjectionSuspected, ReasonInsufficientContext:
			return verdict, nil
		}
	}
	return Verdict{}, ErrInvalidOutput
}
