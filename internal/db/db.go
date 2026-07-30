package db

import (
	"database/sql"

	_ "github.com/mattn/go-sqlite3"
)

type DB struct {
	conn *sql.DB
}

func New(path string) (*DB, error) {
	conn, err := sql.Open("sqlite3", path)
	if err != nil {
		return nil, err
	}
	// Create tables
	_, err = conn.Exec(`
        CREATE TABLE IF NOT EXISTS guild_channels (
            guild_id TEXT NOT NULL,
            channel_id TEXT NOT NULL,
            PRIMARY KEY (guild_id, channel_id)
        );
        CREATE TABLE IF NOT EXISTS alert_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            alert_json TEXT,
            summary TEXT,
            mitigation TEXT,
            classification TEXT,
            guild_id TEXT,
            channel_id TEXT,
            discord_message_id TEXT
        );
    `)
	if err != nil {
		return nil, err
	}
	return &DB{conn: conn}, nil
}

func (d *DB) SetAlertChannel(guildID, channelID string) error {
	_, err := d.conn.Exec(
		"INSERT OR REPLACE INTO guild_channels (guild_id, channel_id) VALUES (?, ?)",
		guildID, channelID,
	)
	return err
}

func (d *DB) RemoveAlertChannel(guildID, channelID string) error {
	_, err := d.conn.Exec(
		"DELETE FROM guild_channels WHERE guild_id = ? AND channel_id = ?",
		guildID, channelID,
	)
	return err
}

func (d *DB) GetAlertChannels(guildID string) ([]string, error) {
	rows, err := d.conn.Query(
		"SELECT channel_id FROM guild_channels WHERE guild_id = ?",
		guildID,
	)
	if rows.Err() != nil {
		return nil, err
	}
	defer rows.Close()
	var channels []string
	for rows.Next() {
		var ch string
		if err := rows.Scan(&ch); err != nil {
			return nil, err
		}
		channels = append(channels, ch)
	}
	return channels, nil
}
func (d *DB) GetAllAlertChannels() (map[string][]string, error) {
	rows, err := d.conn.Query("SELECT guild_id, channel_id FROM guild_channels")
	if rows.Err() != nil {
		return nil, err
	}
	defer rows.Close()
	guildMap := make(map[string][]string)
	for rows.Next() {
		var guildID, channelID string
		if err := rows.Scan(&guildID, &channelID); err != nil {
			return nil, err
		}
		guildMap[guildID] = append(guildMap[guildID], channelID)
	}
	return guildMap, nil
}

func (d *DB) LogAlert(guildID, channelID, messageID, alertJSON, summary, mitigation, classification string) error {
	_, err := d.conn.Exec(
		"INSERT INTO alert_log (guild_id, channel_id, discord_message_id, alert_json, summary, mitigation, classification) VALUES (?, ?, ?, ?, ?, ?, ?)",
		guildID, channelID, messageID, alertJSON, summary, mitigation, classification,
	)
	return err
}
