package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// The model APIs used here all speak OpenAI's chat completions format:
// Workers AI (directly or through an AI Gateway), DeepSeek and others.

type chatTool struct {
	Type     string       `json:"type"`
	Function toolFunction `json:"function"`
}

type toolFunction struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Parameters  any    `json:"parameters"`
}

type chatRequest struct {
	Model          string            `json:"model"`
	Messages       []json.RawMessage `json:"messages"`
	Tools          []chatTool        `json:"tools,omitempty"`
	ToolChoice     any               `json:"tool_choice,omitempty"`
	ResponseFormat any               `json:"response_format,omitempty"`
	MaxTokens      int               `json:"max_tokens,omitempty"`
	Temperature    *float64          `json:"temperature,omitempty"`
}

type chatResponse struct {
	Choices []struct {
		Message      json.RawMessage `json:"message"`
		FinishReason string          `json:"finish_reason"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
	} `json:"usage"`
}

// assistantMessage is the part of a reply the agent reads. The reply is
// sent back to the model as it came, so fields not listed here (such as
// reasoning_content, which some models need again) survive.
type assistantMessage struct {
	Content   *string    `json:"content"`
	ToolCalls []toolCall `json:"tool_calls"`
}

type toolCall struct {
	ID       string `json:"id"`
	Function struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	} `json:"function"`
}

// args decodes a tool call's arguments, which most APIs send as a JSON
// string and some as an object.
func (c toolCall) args(v any) error {
	raw := bytes.TrimSpace(c.Function.Arguments)
	if len(raw) > 0 && raw[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return err
		}

		raw = []byte(s)
	}

	if len(raw) == 0 {
		raw = []byte("{}")
	}

	return json.Unmarshal(raw, v)
}

func message(role, content string) json.RawMessage {
	b, _ := json.Marshal(map[string]string{"role": role, "content": content})
	return b
}

func toolMessage(id, content string) json.RawMessage {
	b, _ := json.Marshal(map[string]string{"role": "tool", "tool_call_id": id, "content": content})
	return b
}

// llmClient calls a model's provider.
type llmClient struct {
	http    *http.Client
	timeout time.Duration
}

// endpoint returns the URL to post to and the model name to send.
func endpoint(m *ModelConfig) (string, string) {
	p := m.provider

	switch p.Type {
	case "workers-ai":
		if p.Gateway != "" {
			return fmt.Sprintf("https://gateway.ai.cloudflare.com/v1/%s/%s/compat/chat/completions", p.AccountID, p.Gateway),
				"workers-ai/" + m.ID
		}

		return fmt.Sprintf("https://api.cloudflare.com/client/v4/accounts/%s/ai/v1/chat/completions", p.AccountID), m.ID
	default:
		return p.BaseURL + "/chat/completions", m.ID
	}
}

// httpError is a reply with an error status.
type httpError struct {
	status int
	msg    string
}

func (e *httpError) Error() string { return e.msg }

func (c *llmClient) chat(ctx context.Context, m *ModelConfig, req *chatRequest) (*chatResponse, error) {
	url, model := endpoint(m)
	req.Model = model

	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}

	var last error

	for attempt, wait := range []time.Duration{0, 2 * time.Second, 6 * time.Second} {
		if attempt > 0 {
			select {
			case <-time.After(wait):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}

		resp, err := c.post(ctx, m, url, body)
		if err == nil {
			return resp, nil
		}

		last = err

		var he *httpError
		if ctx.Err() != nil || (errors.As(err, &he) && he.status != http.StatusTooManyRequests && he.status < 500) {
			break
		}
	}

	return nil, last
}

func (c *llmClient) post(ctx context.Context, m *ModelConfig, url string, body []byte) (*chatResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+m.provider.APIKey)

	if m.provider.Type == "workers-ai" && m.provider.Gateway != "" {
		// An authenticated gateway takes a token in its own header.
		req.Header.Set("cf-aig-authorization", "Bearer "+m.provider.APIKey)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", m.provider.name, err)
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}

	if resp.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(data))
		if len(msg) > 500 {
			msg = msg[:500] + "…"
		}

		return nil, &httpError{status: resp.StatusCode, msg: fmt.Sprintf("%s %s: %s", m.provider.name, resp.Status, msg)}
	}

	out := &chatResponse{}
	if err := json.Unmarshal(data, out); err != nil {
		return nil, fmt.Errorf("%s: unreadable response: %w", m.provider.name, err)
	}

	if len(out.Choices) == 0 {
		return nil, fmt.Errorf("%s: response has no choices: %.300s", m.provider.name, data)
	}

	return out, nil
}
