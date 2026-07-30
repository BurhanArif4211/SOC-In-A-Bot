package llm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
	"strings"
)

type Enricher struct {
	apiKey string
	model  string
	client *http.Client

}

type Enrichment struct {
    Summary        string    `json:"summary"`
    Mitigation     FlexString `json:"mitigation"`
    Classification string    `json:"classification"`
}
func NewEnricher(apiKey, model string) *Enricher {
	return &Enricher{
		apiKey: apiKey,
		model:  model,
		client: &http.Client{Timeout: 30 * time.Second},
	}
}

// FlexString can be unmarshaled from a string or an array of strings.
type FlexString string

func (fs *FlexString) UnmarshalJSON(b []byte) error {
    // Try string first
    var s string
    if err := json.Unmarshal(b, &s); err == nil {
        *fs = FlexString(s)
        return nil
    }
    // Try array of strings
    var arr []string
    if err := json.Unmarshal(b, &arr); err == nil {
        *fs = FlexString(strings.Join(arr, "\n"))
        return nil
    }
    return fmt.Errorf("cannot unmarshal %s into FlexString", string(b))
}

func (e *Enricher) Enrich(alertJSON string) (*Enrichment, error) {
	prompt := fmt.Sprintf(`You are a cybersecurity assistant. Analyze the following Suricata alert and provide:
1. A one-sentence summary for non-experts.
2. Concise mitigation steps (max 4).
3. A classification: "malicious", "false positive", or "informational".
Respond ONLY with a JSON object containing "summary", "mitigation", "classification". No other text.

Alert: %s`, alertJSON)

	payload := map[string]interface{}{
		"model": e.model,
		"messages": []map[string]string{
			{"role": "user", "content": prompt},
		},
		"response_format": map[string]string{"type": "json_object"},
		"max_tokens":      500,
	}

	body, _ := json.Marshal(payload)
	req, _ := http.NewRequest("POST", "https://openrouter.ai/api/v1/chat/completions", bytes.NewBuffer(body))
	req.Header.Set("Authorization", "Bearer "+e.apiKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := e.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("OpenRouter request failed: %w", err)
	}
	defer resp.Body.Close()

	var result struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	if len(result.Choices) == 0 {
		return nil, fmt.Errorf("no choices in response")
	}

	var enrichment Enrichment
	if err := json.Unmarshal([]byte(result.Choices[0].Message.Content), &enrichment); err != nil {
		// Fallback: try to parse as plain text?
		return nil, fmt.Errorf("failed to parse enrichment JSON: %w", err)
	}
	return &enrichment, nil
}
