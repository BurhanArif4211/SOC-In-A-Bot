package config

import (
	"os"

	"gopkg.in/yaml.v2"
)

type Config struct {
	SuricataLogPath      string `yaml:"suricata_log_path"`
	DiscordToken         string `yaml:"discord_token"`
	OpenRouterAPIKey     string `yaml:"openrouter_api_key"`
	OpenRouterModel      string `yaml:"openrouter_model"`
	DatabasePath         string `yaml:"database_path"`
	LogLevel             string `yaml:"log_level"`
	MinSeverity          int    `yaml:"min_severity"`
	AggregationWindowSec int    `yaml:"aggregation_window_sec"`
}

func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var cfg Config
	decoder := yaml.NewDecoder(f)
	if err := decoder.Decode(&cfg); err != nil {
		return nil, err
	}

	// Override with env vars if set (for secrets)
	if tok := os.Getenv("DISCORD_TOKEN"); tok != "" {
		cfg.DiscordToken = tok
	}
	if key := os.Getenv("OPENROUTER_API_KEY"); key != "" {
		cfg.OpenRouterAPIKey = key
	}
	return &cfg, nil
}
