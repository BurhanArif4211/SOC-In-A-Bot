package pipeline

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/burhanarif4211/soc-in-a-bot/internal/aggregator"
	"github.com/burhanarif4211/soc-in-a-bot/internal/db"

	"github.com/burhanarif4211/soc-in-a-bot/internal/discord"
	"github.com/burhanarif4211/soc-in-a-bot/internal/llm"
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

func Run(aggOutput <-chan aggregator.AggregatedAlert, enr *llm.Enricher, bot *discord.Bot, db *db.DB) {

	for aggAlert := range aggOutput {
		// Use the first alert's raw data for enrichment (all similar)
		alert := aggAlert.FirstAlert
		alertBytes, _ := json.Marshal(alert.Raw)
		alertJSON := string(alertBytes)

		// Enrich via LLM (only once per group)
		enrichment, err := enr.Enrich(alertJSON)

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

		// Extract metadata
		sigID := getString(alert.Raw, "alert", "signature_id")
		if sigID == "" {
			sigID = "N/A"
		}
		srcIP := getString(alert.Raw, "src_ip")
		if srcIP == "" {
			srcIP = "unknown"
		}
		destIP := getString(alert.Raw, "dest_ip")
		if destIP == "" {
			destIP = "unknown"
		}

		// srcPort := getInt(alert.Raw, "src_port")
		// destPort := getInt(alert.Raw, "dest_port")
		// proto := getString(alert.Raw, "proto")
		// category := getString(alert.Raw, "alert", "category")

		// Build metadata string (compact one-liner)
		meta := fmt.Sprintf(
			"**ID:** %s | **Proto:** %s | **Category:** %s\n**Source:** %s:%d → **Dest:** %s:%d",
			aggAlert.SignatureID, getString(alert.Raw, "proto"), getString(alert.Raw, "alert", "category"),
			getString(alert.Raw, "src_ip"), getInt(alert.Raw, "src_port"),
			getString(alert.Raw, "dest_ip"), getInt(alert.Raw, "dest_port"),
		)
		// Add repetition info
		repeatInfo := ""
		if aggAlert.Count > 1 {
			repeatInfo = fmt.Sprintf("\n⚠️ This alert repeated **%d times** in the last %.0f seconds.", aggAlert.Count, time.Since(aggAlert.FirstTime).Seconds())
		}
		// mitigation := string(enrichment.Mitigation)

		// Build embed
		embed := &discordgo.MessageEmbed{
			Title:       fmt.Sprintf("🚨 %s", alert.Signature),
			Description: enrichment.Summary + repeatInfo,
			Color:       colorForClassification(enrichment.Classification),
			Fields: []*discordgo.MessageEmbedField{
				{Name: "📋 Metadata", Value: meta, Inline: false},
				{Name: "🛡️ Mitigation", Value: string(enrichment.Mitigation), Inline: false},
				{Name: "🏷️ Classification", Value: enrichment.Classification, Inline: true},
				{Name: "⚠️ Severity", Value: fmt.Sprintf("%d", alert.Severity), Inline: true},
			},
			Footer:    &discordgo.MessageEmbedFooter{Text: "Suricata SOC Bot"},
			Timestamp: aggAlert.LastTime.Format(time.RFC3339),
		}

		// File attachment (use first alert JSON)
		alertJSONBytes, _ := json.MarshalIndent(alert.Raw, "", "  ")
		fileName := fmt.Sprintf("alert_%s_%d.json", strings.ReplaceAll(alert.Signature, " ", "_"), time.Now().Unix())
		reader := bytes.NewReader(alertJSONBytes)

		guildChannels, err := db.GetAllAlertChannels()
		if err != nil { /* log and continue */
		}

		enrichData := &discord.EnrichmentData{
			Summary:        enrichment.Summary,
			Mitigation:     string(enrichment.Mitigation),
			Classification: enrichment.Classification,
		}

		_ = bot.SendAlertWithFile(guildChannels, embed, reader, fileName, alertJSON, enrichData)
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
