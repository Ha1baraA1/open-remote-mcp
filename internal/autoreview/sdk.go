package autoreview

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	anthropic "github.com/anthropics/anthropic-sdk-go/v2"
	anthropicopt "github.com/anthropics/anthropic-sdk-go/v2/option"
	"github.com/openai/openai-go/v4"
	openaiopt "github.com/openai/openai-go/v4/option"
	"github.com/openai/openai-go/v4/responses"

	"github.com/Ha1baraA1/open-remote-mcp/internal/egress"
	"github.com/Ha1baraA1/open-remote-mcp/internal/strictjson"
)

func (u *upstream) request(ctx context.Context, input Input) (string, error) {
	cfg := u.config
	var response *http.Response
	var raw []byte
	var err error
	// SDK service constructors bypass the clients' environment and profile defaults.
	switch cfg.Protocol {
	case OpenAIChatCompletions, OpenAIResponses:
		opts := []openaiopt.RequestOption{
			openaiopt.WithBaseURL(cfg.BaseURL + "/v1"),
			openaiopt.WithAPIKey(cfg.APIKey),
			openaiopt.WithHTTPClient(u.client),
			openaiopt.WithMaxRetries(0),
			openaiopt.WithResponseInto(&response),
			openaiopt.WithResponseBodyInto(&raw),
		}
		if cfg.Protocol == OpenAIChatCompletions {
			content := []openai.ChatCompletionContentPartUnionParam{openai.TextContentPart(input.Text)}
			for _, img := range input.Images {
				content = append(content, openai.ImageContentPart(openai.ChatCompletionContentPartImageImageURLParam{URL: img.dataURL()}))
			}
			params := openai.ChatCompletionNewParams{
				Model: cfg.Model, Store: openai.Bool(false),
				Messages: []openai.ChatCompletionMessageParamUnion{
					openai.SystemMessage(input.Instructions), openai.UserMessage(content),
				},
			}
			if strings.HasPrefix(cfg.BaseURL, "http://") {
				return u.privateOpenAI(ctx, "/v1/chat/completions", params)
			}
			chat := openai.NewChatService(opts...)
			_, err = chat.Completions.New(ctx, params)
		} else {
			content := responses.ResponseInputMessageContentListParam{responses.ResponseInputContentParamOfInputText(input.Text)}
			for _, img := range input.Images {
				part := responses.ResponseInputContentParamOfInputImage("auto")
				part.OfInputImage.ImageURL = openai.String(img.dataURL())
				content = append(content, part)
			}
			params := responses.ResponseNewParams{
				Model: cfg.Model, Store: openai.Bool(false), Instructions: openai.String(input.Instructions),
				Input: responses.ResponseNewParamsInputUnion{OfInputItemList: responses.ResponseInputParam{
					responses.ResponseInputItemParamOfMessage(content, "user"),
				}},
			}
			if strings.HasPrefix(cfg.BaseURL, "http://") {
				return u.privateOpenAI(ctx, "/v1/responses", params)
			}
			service := responses.NewResponseService(opts...)
			_, err = service.New(ctx, params)
		}
	case AnthropicMessages:
		opts := []anthropicopt.RequestOption{
			anthropicopt.WithBaseURL(cfg.BaseURL),
			anthropicopt.WithHTTPClient(u.client),
			anthropicopt.WithMaxRetries(0),
			anthropicopt.WithoutOpenTelemetry(),
			anthropicopt.WithResponseInto(&response),
			anthropicopt.WithResponseBodyInto(&raw),
		}
		if cfg.APIKey != "" {
			opts = append(opts, anthropicopt.WithHeader("x-api-key", cfg.APIKey))
		}
		messages := anthropic.NewMessageService(opts...)
		content := []anthropic.ContentBlockParamUnion{anthropic.NewTextBlock(input.Text)}
		for _, img := range input.Images {
			content = append(content, anthropic.NewImageBlockBase64(img.MediaType, base64.StdEncoding.EncodeToString(img.Data)))
		}
		_, err = messages.New(ctx, anthropic.MessageNewParams{
			Model: cfg.Model, MaxTokens: 256,
			System:   []anthropic.TextBlockParam{{Text: input.Instructions}},
			Messages: []anthropic.MessageParam{anthropic.NewUserMessage(content...)},
		})
	default:
		return "", ErrInvalidInput
	}
	if err := requestFailure(response, err); err != nil {
		return "", err
	}
	return finalText(cfg.Protocol, raw)
}

// The SDK also reports non-2xx responses as errors. Classify the status before
// discarding the untrusted error and body, even for non-JSON proxy responses.
func requestFailure(resp *http.Response, err error) error {
	if resp == nil {
		switch {
		case errors.Is(err, egress.ErrTLS):
			return errUpstreamTLS
		case errors.Is(err, egress.ErrConnection):
			return errUpstreamConnection
		default:
			return errUnavailable
		}
	}
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		return errUpstreamAuth
	case http.StatusForbidden:
		return errUpstreamForbidden
	case http.StatusNotFound:
		return errUpstreamNotFound
	case http.StatusTooManyRequests:
		return errUpstreamRateLimited
	case http.StatusBadRequest, http.StatusMethodNotAllowed, http.StatusRequestEntityTooLarge,
		http.StatusUnsupportedMediaType, http.StatusUnprocessableEntity:
		return errUpstreamBadRequest
	}
	if resp.StatusCode >= 500 && resp.StatusCode < 600 {
		return errUpstreamServerError
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return errUnavailable
	}
	if err != nil {
		return ErrInvalidOutput
	}
	return nil
}

// The OpenAI SDK supports authenticated HTTP only on loopback. For explicitly
// configured private HTTP gateways, reuse its request schema with the Hub transport.
func (u *upstream) privateOpenAI(ctx context.Context, path string, params json.Marshaler) (string, error) {
	body, err := params.MarshalJSON()
	if err != nil {
		return "", ErrInvalidInput
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.config.BaseURL+path, bytes.NewReader(body))
	if err != nil {
		return "", ErrInvalidInput
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if u.config.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+u.config.APIKey)
	}
	resp, err := u.client.Do(req)
	if err == nil {
		defer resp.Body.Close()
	}
	if err := requestFailure(resp, err); err != nil {
		return "", err
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", errUnavailable
	}
	return finalText(u.config.Protocol, raw)
}

type contentBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// Decode the SDK's raw body once so duplicate keys, wrong field types and
// trailing objects cannot be silently accepted by a permissive SDK decoder.
func finalText(protocol string, raw []byte) (string, error) {
	opts := strictjson.Options{AllowUnknownFields: true, RequireExactFieldNames: true}
	switch protocol {
	case OpenAIChatCompletions:
		var envelope struct {
			Choices []struct {
				FinishReason string `json:"finish_reason"`
				Message      struct {
					Role         string            `json:"role"`
					Content      string            `json:"content"`
					Refusal      *string           `json:"refusal"`
					ToolCalls    []json.RawMessage `json:"tool_calls"`
					FunctionCall *json.RawMessage  `json:"function_call"`
				} `json:"message"`
			} `json:"choices"`
		}
		if strictjson.DecodeBytes(raw, &envelope, opts) != nil || len(envelope.Choices) != 1 || envelope.Choices[0].FinishReason != "stop" {
			return "", ErrInvalidOutput
		}
		msg := envelope.Choices[0].Message
		if msg.Role != "assistant" || msg.Refusal != nil || len(msg.ToolCalls) > 0 || msg.FunctionCall != nil {
			return "", ErrInvalidOutput
		}
		return msg.Content, nil
	case OpenAIResponses:
		var envelope struct {
			Status string `json:"status"`
			Output []struct {
				Type    string         `json:"type"`
				Role    string         `json:"role"`
				Status  string         `json:"status"`
				Phase   string         `json:"phase"`
				Content []contentBlock `json:"content"`
			} `json:"output"`
		}
		if strictjson.DecodeBytes(raw, &envelope, opts) != nil || envelope.Status != "completed" {
			return "", ErrInvalidOutput
		}
		var text strings.Builder
		for _, item := range envelope.Output {
			if item.Type == "reasoning" {
				continue
			}
			if item.Type != "message" || item.Role != "assistant" || item.Status != "" && item.Status != "completed" ||
				item.Phase != "" && item.Phase != "final_answer" || text.Len() > 0 || len(item.Content) == 0 {
				return "", ErrInvalidOutput
			}
			for _, part := range item.Content {
				if part.Type != "output_text" || part.Text == "" {
					return "", ErrInvalidOutput
				}
				text.WriteString(part.Text)
			}
		}
		return text.String(), nil
	case AnthropicMessages:
		var envelope struct {
			Role       string         `json:"role"`
			StopReason string         `json:"stop_reason"`
			Content    []contentBlock `json:"content"`
		}
		if strictjson.DecodeBytes(raw, &envelope, opts) != nil || envelope.Role != "assistant" || envelope.StopReason != "end_turn" {
			return "", ErrInvalidOutput
		}
		var text strings.Builder
		for _, part := range envelope.Content {
			switch part.Type {
			case "thinking", "redacted_thinking":
				continue
			case "text":
				text.WriteString(part.Text)
			default:
				return "", ErrInvalidOutput
			}
		}
		return text.String(), nil
	default:
		return "", ErrInvalidOutput
	}
}
