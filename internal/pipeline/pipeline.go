package pipeline

import (
    "encoding/json"
    "fmt"
    "log/slog"
    "sync"
    "time"
    "github.com/burhanarif4211/soc-in-a-bot/internal/db"

    "github.com/burhanarif4211/soc-in-a-bot/internal/llm"
    "github.com/burhanarif4211/soc-in-a-bot/internal/watcher"
    "github.com/burhanarif4211/soc-in-a-bot/internal/discord"
    "github.com/bwmarrin/discordgo"
)

var (
    enrichmentCooldown = struct {
        sync.Mutex
        m map[string]time.Time
    }{m: make(map[string]time.Time)}
    cooldownDuration = 1 * time.Hour
)

func shouldEnrich(signature string) bool {
    enrichmentCooldown.Lock()
    defer enrichmentCooldown.Unlock()
    last, ok := enrichmentCooldown.m[signature]
    if ok && time.Since(last) < cooldownDuration {
        return false
    }
    enrichmentCooldown.m[signature] = time.Now()
    return true
}

func truncate(s string, max int) string {
    if len(s) <= max {
        return s
    }
    return s[:max-3] + "..."
}

func Run(alertCh <-chan watcher.Alert, enr *llm.Enricher, bot *discord.Bot, db *db.DB) {
    for alert := range alertCh {
        alertBytes, err := json.Marshal(alert.Raw)
        if err != nil {
            slog.Error("failed to marshal alert", "error", err)
            continue
        }
        alertJSON := string(alertBytes)

        var enrichment *llm.Enrichment
        if alert.Severity == 1 && shouldEnrich(alert.Signature) {
            enrichment, err = enr.Enrich(alertJSON)
            if err != nil {
                slog.Warn("LLM enrichment failed", "error", err)
                enrichment = &llm.Enrichment{
                    Summary:        "LLM enrichment failed; see raw alert.",
                    Mitigation:     llm.FlexString("N/A"),
                    Classification: "informational",
                }
            }
        } else {
            enrichment = &llm.Enrichment{
                Summary:        fmt.Sprintf("Alert: %s (LLM enrichment skipped to conserve tokens)", alert.Signature),
                Mitigation:     llm.FlexString("Review raw alert details."),
                Classification: "informational",
            }
        }

        embed := &discordgo.MessageEmbed{
            Title:       fmt.Sprintf("🚨 Suricata Alert: %s", alert.Signature),
            Description: enrichment.Summary,
            Color:       colorForClassification(enrichment.Classification),
            Fields: []*discordgo.MessageEmbedField{
                {
                    Name:   "Mitigation",
                    Value:  string(enrichment.Mitigation),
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
                    Name:   "Raw Alert (truncated)",
                    Value:  fmt.Sprintf("```json\n%s\n```", truncate(alertJSON, 1000)),
                    Inline: false,
                },
            },
            Footer:    &discordgo.MessageEmbedFooter{Text: "Suricata SOC Bot"},
            Timestamp: alert.Timestamp,
        }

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
                db.LogAlert(guildID, ch, msg.ID, alertJSON, enrichment.Summary, string(enrichment.Mitigation), enrichment.Classification)
            }
        }
    }
}

func colorForClassification(class string) int {
    switch class {
    case "malicious":
        return 0xFF0000
    case "false positive":
        return 0x00FF00
    default:
        return 0xFFA500
    }
}
