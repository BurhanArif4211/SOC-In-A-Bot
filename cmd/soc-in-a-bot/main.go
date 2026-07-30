package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/burhanarif4211/soc-in-a-bot/internal/config"
	"github.com/burhanarif4211/soc-in-a-bot/internal/db"
	"github.com/burhanarif4211/soc-in-a-bot/internal/discord"
	"github.com/burhanarif4211/soc-in-a-bot/internal/llm"
	"github.com/burhanarif4211/soc-in-a-bot/internal/pipeline"
	"github.com/burhanarif4211/soc-in-a-bot/internal/watcher"
)

func main() {
	// Load config
	cfg, err := config.Load("config.yaml")
	if err != nil {
		slog.Error("failed to load config", "error", err)
		os.Exit(1)
	}

	// Setup logger
	var level slog.Level
	switch cfg.LogLevel {
	case "debug":
		level = slog.LevelDebug
	case "info":
		level = slog.LevelInfo
	default:
		level = slog.LevelInfo
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: level})))

	// Init database
	database, err := db.New(cfg.DatabasePath)
	if err != nil {
		slog.Error("failed to initialize database", "error", err)
		os.Exit(1)
	}

	// Start watcher
	alertCh, err := watcher.Start(cfg.SuricataLogPath, cfg.MinSeverity)
	if err != nil {
		slog.Error("failed to start log watcher", "error", err)
		os.Exit(1)
	}

	// Init enricher
	enr := llm.NewEnricher(cfg.OpenRouterAPIKey, cfg.OpenRouterModel)

	// Init Discord bot
	bot, err := discord.NewBot(cfg.DiscordToken, database)
	if err != nil {
		slog.Error("failed to create Discord bot", "error", err)
		os.Exit(1)
	}
	if err := bot.Open(); err != nil {
		slog.Error("failed to connect to Discord", "error", err)
		os.Exit(1)
	}
	defer bot.Session.Close()

	slog.Info("SOC Bot is running. Press Ctrl+C to stop.")

	// Start pipeline in a goroutine
	_, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		pipeline.Run(alertCh, enr, bot, database)
	}()

	// Wait for shutdown signal
	sc := make(chan os.Signal, 1)
	signal.Notify(sc, syscall.SIGINT, syscall.SIGTERM)
	<-sc
	slog.Info("Shutting down...")
	cancel()
}
