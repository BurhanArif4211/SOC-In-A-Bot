package discord

import (
	"fmt"
	"log/slog"

	"github.com/bwmarrin/discordgo"
)

type Bot struct {
	Session *discordgo.Session
	db      AlertChannelDB // interface for DB functions
}

type AlertChannelDB interface {
	SetAlertChannel(guildID, channelID string) error
	RemoveAlertChannel(guildID, channelID string) error
	GetAlertChannels(guildID string) ([]string, error)
	LogAlert(guildID, channelID, messageID, alertJSON, summary, mitigation, classification string) error
}

func NewBot(token string, db AlertChannelDB) (*Bot, error) {
	sess, err := discordgo.New("Bot " + token)
	if err != nil {
		return nil, err
	}
	bot := &Bot{Session: sess, db: db}
	// Register slash command
	sess.AddHandler(func(s *discordgo.Session, i *discordgo.InteractionCreate) {
		if i.Type == discordgo.InteractionApplicationCommand {
			switch i.ApplicationCommandData().Name {
			case "setalertchannel":
				bot.handleSetAlertChannel(s, i)
			}
		}
	})
	return bot, nil
}

func (b *Bot) Open() error {
	err := b.Session.Open()
	if err != nil {
		return err
	}
	// Create global slash command (or register per guild)
	cmd := &discordgo.ApplicationCommand{
		Name:        "setalertchannel",
		Description: "Set this channel to receive Suricata alerts",
	}
	_, err = b.Session.ApplicationCommandCreate(b.Session.State.User.ID, "", cmd)
	return err
}

func (b *Bot) SendAlert(guildID string, embed *discordgo.MessageEmbed, rawAlert string, enrichment *EnrichmentData) error {
	channels, err := b.db.GetAlertChannels(guildID)
	if err != nil || len(channels) == 0 {
		slog.Warn("no alert channel configured for guild", "guild_id", guildID)
		return fmt.Errorf("no channel configured")
	}
	for _, ch := range channels {
		msg, err := b.Session.ChannelMessageSendEmbed(ch, embed)
		if err != nil {
			slog.Error("failed to send alert", "channel", ch, "error", err)
			continue
		}
		// Log the alert
		if enrichment != nil {
			b.db.LogAlert(guildID, ch, msg.ID, rawAlert, enrichment.Summary, enrichment.Mitigation, enrichment.Classification)
		}
	}
	return nil
}

func (b *Bot) handleSetAlertChannel(s *discordgo.Session, i *discordgo.InteractionCreate) {
	// Only allow admins (or you can check permissions)
	err := b.db.SetAlertChannel(i.GuildID, i.ChannelID)
	if err != nil {
		s.InteractionRespond(i.Interaction, &discordgo.InteractionResponse{
			Type: discordgo.InteractionResponseChannelMessageWithSource,
			Data: &discordgo.InteractionResponseData{Content: "Failed to set channel."},
		})
		return
	}
	s.InteractionRespond(i.Interaction, &discordgo.InteractionResponse{
		Type: discordgo.InteractionResponseChannelMessageWithSource,
		Data: &discordgo.InteractionResponseData{Content: "This channel will now receive Suricata alerts."},
	})
}

// EnrichmentData is a struct to pass around
type EnrichmentData struct {
	Summary        string
	Mitigation     string
	Classification string
}
