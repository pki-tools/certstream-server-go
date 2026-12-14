package main

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// AIConfig is the ai: section of the config: the Ask page.
type AIConfig struct {
	Enabled bool `yaml:"enabled"`

	// Providers are the APIs models are called through, by name.
	Providers map[string]*ProviderConfig `yaml:"providers"`

	// Models are offered in the drop-down, in this order.
	Models       []*ModelConfig `yaml:"models"`
	DefaultModel string         `yaml:"default_model"`

	// MaxSteps is how many model calls one question may take.
	MaxSteps int `yaml:"max_steps"`

	// RequestTimeout bounds each model call.
	RequestTimeout time.Duration `yaml:"request_timeout"`

	// QueryTimeout is max_execution_time for queries the model writes.
	QueryTimeout time.Duration `yaml:"query_timeout"`

	// MaxRowsEstimate refuses a query ClickHouse estimates will read more
	// rows than this.
	MaxRowsEstimate int64 `yaml:"max_rows_estimate"`

	// PanelRows caps the rows of each dashboard panel.
	PanelRows int `yaml:"panel_rows"`

	// SendRows lets the model see up to 20 rows of each query it runs, so
	// it can check its work. Off, it sees only columns, row counts and
	// errors.
	SendRows *bool `yaml:"send_rows"`

	DailyQuestionsPerUser int     `yaml:"daily_questions_per_user"`
	DailyBudgetUSD        float64 `yaml:"daily_budget_usd"`

	// AllowBroadGrants lets the Ask page run although the ClickHouse user
	// can do more than SELECT on the database. For test setups only.
	AllowBroadGrants bool `yaml:"allow_broad_grants"`
}

// ProviderConfig is an OpenAI-compatible chat completions API.
type ProviderConfig struct {
	// Type is "workers-ai" (Cloudflare) or "openai" (any OpenAI-compatible
	// API, such as DeepSeek's).
	Type string `yaml:"type"`

	APIKey     string `yaml:"api_key"`
	APIKeyFile string `yaml:"api_key_file"`

	// workers-ai: the account, and optionally an AI Gateway to route
	// through.
	AccountID string `yaml:"account_id"`
	Gateway   string `yaml:"gateway"`

	// openai: the API's base URL, e.g. https://api.deepseek.com
	BaseURL string `yaml:"base_url"`

	name string
}

// ModelConfig is one model in the drop-down.
type ModelConfig struct {
	ID       string `yaml:"id"`
	Provider string `yaml:"provider"`
	Label    string `yaml:"label"`

	// Mode is "tools" (the model calls tools step by step) or "json" (one
	// JSON answer, for models without tool calling).
	Mode string `yaml:"mode"`

	// Prices in US dollars per million tokens, for the budget and reports.
	PriceIn  float64 `yaml:"price_in"`
	PriceOut float64 `yaml:"price_out"`

	MaxTokens int `yaml:"max_tokens"`

	provider *ProviderConfig
}

// Key identifies a model across providers.
func (m *ModelConfig) Key() string { return m.Provider + ":" + m.ID }

func (m *ModelConfig) cost(in, out int) float64 {
	return float64(in)/1e6*m.PriceIn + float64(out)/1e6*m.PriceOut
}

func (a *AIConfig) sendRows() bool { return a.SendRows == nil || *a.SendRows }

// model finds a model by key; "" is the default.
func (a *AIConfig) model(key string) *ModelConfig {
	if key == "" {
		key = a.DefaultModel
	}

	for _, m := range a.Models {
		if m.Key() == key || m.ID == key {
			return m
		}
	}

	return nil
}

func (a *AIConfig) setDefaults() error {
	if !a.Enabled {
		return nil
	}

	if a.MaxSteps <= 0 {
		a.MaxSteps = 8
	}

	if a.RequestTimeout <= 0 {
		a.RequestTimeout = 2 * time.Minute
	}

	if a.QueryTimeout <= 0 {
		a.QueryTimeout = 30 * time.Second
	}

	if a.MaxRowsEstimate <= 0 {
		a.MaxRowsEstimate = 2_000_000_000
	}

	if a.PanelRows <= 0 {
		a.PanelRows = 5000
	}

	if a.DailyQuestionsPerUser <= 0 {
		a.DailyQuestionsPerUser = 50
	}

	if a.DailyBudgetUSD <= 0 {
		a.DailyBudgetUSD = 2.20
	}

	if len(a.Providers) == 0 {
		return errors.New("ai.providers: at least one provider is needed")
	}

	for name, p := range a.Providers {
		if p == nil {
			return fmt.Errorf("ai.providers.%s is empty", name)
		}

		p.name = name

		if p.APIKeyFile != "" {
			k, err := readSecret(p.APIKeyFile)
			if err != nil {
				return fmt.Errorf("ai.providers.%s.api_key_file: %w", name, err)
			}

			p.APIKey = k
		}

		if p.APIKey == "" {
			return fmt.Errorf("ai.providers.%s: api_key or api_key_file is required", name)
		}

		switch p.Type {
		case "workers-ai":
			if p.AccountID == "" {
				return fmt.Errorf("ai.providers.%s.account_id is required for workers-ai", name)
			}
		case "openai":
			u, err := url.Parse(p.BaseURL)
			if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
				return fmt.Errorf("ai.providers.%s.base_url %q is not an http(s) URL", name, p.BaseURL)
			}

			p.BaseURL = strings.TrimRight(p.BaseURL, "/")
		default:
			return fmt.Errorf("ai.providers.%s.type must be workers-ai or openai, not %q", name, p.Type)
		}
	}

	if len(a.Models) == 0 {
		return errors.New("ai.models: at least one model is needed")
	}

	seen := map[string]bool{}

	for i, m := range a.Models {
		if m.ID == "" {
			return fmt.Errorf("ai.models[%d].id is required", i)
		}

		if m.Provider == "" && len(a.Providers) == 1 {
			for name := range a.Providers {
				m.Provider = name
			}
		}

		p, ok := a.Providers[m.Provider]
		if !ok {
			return fmt.Errorf("ai.models[%d] (%s): unknown provider %q", i, m.ID, m.Provider)
		}

		m.provider = p

		if seen[m.Key()] {
			return fmt.Errorf("ai.models: %s is listed twice", m.Key())
		}

		seen[m.Key()] = true

		if m.Label == "" {
			m.Label = m.ID[strings.LastIndexByte(m.ID, '/')+1:]
		}

		switch m.Mode {
		case "":
			m.Mode = "tools"
		case "tools", "json":
		default:
			return fmt.Errorf("ai.models[%d].mode must be tools or json, not %q", i, m.Mode)
		}

		if m.MaxTokens <= 0 {
			m.MaxTokens = 4096
		}
	}

	if a.DefaultModel == "" {
		a.DefaultModel = a.Models[0].Key()
	}

	if a.model(a.DefaultModel) == nil {
		return fmt.Errorf("ai.default_model %q is not in ai.models", a.DefaultModel)
	}

	a.DefaultModel = a.model(a.DefaultModel).Key()

	return nil
}
