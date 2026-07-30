package watcher

import (
	"encoding/json"
	"log/slog"

	"github.com/hpcloud/tail"
)

type Alert struct {
	Raw       map[string]interface{}
	Signature string
	Severity  int
	Timestamp string
}

func Start(logPath string, minSeverity int) (<-chan Alert, error) {
	t, err := tail.TailFile(logPath, tail.Config{
		Follow:    true,
		ReOpen:    true,
		MustExist: true,
		Location:  &tail.SeekInfo{Offset: 0, Whence: 2}, // start at end
	})
	if err != nil {
		return nil, err
	}

	alertCh := make(chan Alert, 100) // buffered

	go func() {
		for line := range t.Lines {
			var raw map[string]interface{}
			if err := json.Unmarshal([]byte(line.Text), &raw); err != nil {
				slog.Warn("failed to parse log line", "error", err)
				continue
			}
			if eventType, _ := raw["event_type"].(string); eventType != "alert" {
				continue
			}
			// Extract severity
			sev := 3
			if alertObj, ok := raw["alert"].(map[string]interface{}); ok {
				if s, ok := alertObj["severity"].(float64); ok {
					sev = int(s)
				}
			}
			if sev > minSeverity && minSeverity > 0 {
				continue
			}
			// Extract signature
			sig := ""
			if alertObj, ok := raw["alert"].(map[string]interface{}); ok {
				if s, ok := alertObj["signature"].(string); ok {
					sig = s
				}
			}
			alertCh <- Alert{
				Raw:       raw,
				Signature: sig,
				Severity:  sev,
				Timestamp: raw["timestamp"].(string),
			}
		}
	}()

	return alertCh, nil
}
