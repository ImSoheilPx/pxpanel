package model

import (
	"encoding/json"
	"testing"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestSyncMtprotoHealedClientSecrets(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("CREATE TABLE clients (id integer primary key autoincrement, email text, secret text, created_at integer default 0, updated_at integer default 0)").Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Exec("INSERT INTO clients (email, secret) VALUES ('hgqx3p5vfm', '00112233445566778899aabbccddeef1')").Error; err != nil {
		t.Fatal(err)
	}
	settings := `{"clients":[{"email":"hgqx3p5vfm","secret":"ee00112233445566778899aabbccddeef17777772e636c6f7564666c6172652e636f6d","enable":true}]}`
	var probe struct {
		Clients []struct {
			Email  string `json:"email"`
			Secret string `json:"secret"`
		} `json:"clients"`
	}
	if err := json.Unmarshal([]byte(settings), &probe); err != nil {
		t.Fatal(err)
	}
	if len(probe.Clients) != 1 || probe.Clients[0].Email == "" {
		t.Fatalf("settings parse produced %v", probe)
	}
	// The production flow heals the settings first, then mirrors the healed
	// values into the table: heal → sync.
	healed, ok := HealMtprotoClientSecrets(settings)
	if !ok {
		t.Fatalf("the blob settings must heal, got %q", settings)
	}
	if err := SyncMtprotoHealedClientSecrets(db, healed); err != nil {
		t.Fatalf("sync error: %v", err)
	}
	var got string
	if err := db.Raw("select secret from clients where email = 'hgqx3p5vfm'").Scan(&got).Error; err != nil {
		t.Fatal(err)
	}
	if got != "ee00112233445566778899aabbccddee" {
		t.Fatalf("table row not healed to the canonical 32-char ee form, got %q", got)
	}
}
