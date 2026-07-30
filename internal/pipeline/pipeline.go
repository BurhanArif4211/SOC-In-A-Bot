package pipeline

import (
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/burhanarif4211/soc-in-a-bot/internal/db"
	"github.com/burhanarif4211/soc-in-a-bot/internal/discord"
	"github.com/burhanarif4211/soc-in-a-bot/internal/llm"
	"github.com/burhanarif4211/soc-in-a-bot/internal/watcher"
	"github.com/bwmarrin/discordgo"
)

func Run(alertCh <-chan watcher.Alert, enr *llm.Enricher, bot *discord.Bot, db *db.DB) {
	for alert := range alertCh {
		// Convert raw alert to JSON string for LLM
		alertBytes, err := json.Marshal(alert.Raw)
		if err != nil {
			slog.Error("failed to marshal alert", "error", err)
			continue
		}
		alertJSON := string(alertBytes)

		// Enrich via LLM
		enrichment, err := enr.Enrich(alertJSON)
		if err != nil {
			slog.Warn("LLM enrichment failed", "error", err)
			// Create a basic embed even without enrichment
			enrichment = &llm.Enrichment{
				Summary:        "LLM enrichment failed; see raw alert.",
				Mitigation:     "N/A",
				Classification: "informational",
			}
		}

		// Build Discord embed
		embed := &discordgo.MessageEmbed{
			Title:       fmt.Sprintf("🚨 Suricata Alert: %s", alert.Signature),
			Description: enrichment.Summary,
			Color:       colorForClassification(enrichment.Classification),
			Fields: []*discordgo.MessageEmbedField{
				{
					Name:   "Mitigation",
					Value:  enrichment.Mitigation,
					Inline: false,
				},
				{
					Name:   "Classification",
					Value:  enrichment.Classification,
					Inline: true,
				},
				{
					Name:   "Severity",
					Value:  fmt.Sprintf("%d", alert.Severity),
					Inline: true,
				},
				{
					Name:   "Raw Alert",
					Value:  fmt.Sprintf("```json\n%s\n```", alertJSON),
					Inline: false,
				},
			},
			Footer:    &discordgo.MessageEmbedFooter{Text: "Suricata SOC Bot"},
			Timestamp: alert.Timestamp,
		}

		// Send to all configured guilds
		guildChannels, err := db.GetAllAlertChannels()
		if err != nil {
			slog.Error("failed to get guild channels", "error", err)
			continue
		}
		for guildID, channels := range guildChannels {
			for _, ch := range channels {
				msg, err := bot.Session.ChannelMessageSendEmbed(ch, embed)
				if err != nil {
					slog.Error("failed to send alert", "guild", guildID, "channel", ch, "error", err)
					continue
				}
				// Log to DB
				db.LogAlert(guildID, ch, msg.ID, alertJSON, enrichment.Summary, enrichment.Mitigation, enrichment.Classification)
			}
		}
	}
}

func colorForClassification(class string) int {
	switch class {
	case "malicious":
		return 0xFF0000 // red
	case "false positive":
		return 0x00FF00 // green
	default:
		return 0xFFA500 // orange (informational)
	}
}
