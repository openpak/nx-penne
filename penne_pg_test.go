package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// testDSN is a scratch database for the persistence tests (NX_PENNE_TEST_DATABASE_URL); the
// state table is emptied first. Unset skips, unless NX_PENNE_TEST_REQUIRE_DB is set.
func testDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("NX_PENNE_TEST_DATABASE_URL")
	if dsn == "" {
		if os.Getenv("NX_PENNE_TEST_REQUIRE_DB") != "" {
			t.Fatal("NX_PENNE_TEST_DATABASE_URL is required")
		}
		t.Skip("NX_PENNE_TEST_DATABASE_URL not set")
	}
	s, err := connectPenneStore(context.Background(), dsn, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.pg.Exec(context.Background(), `TRUNCATE penne_state, penne_tickets, penne_tokens, penne_outbox, penne_delivered`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	return dsn
}

func testPenneStore(t *testing.T, dsn, legacy string) *penneStore {
	t.Helper()
	s, err := connectPenneStore(context.Background(), dsn, legacy)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func TestNormalizedTablesMigrateAndPersistAcrossRestart(t *testing.T) {
	dsn := testDSN(t)
	now := time.Now().Truncate(time.Second)

	// Seed a legacy monolithic penne_state row containing tickets, tokens, outbox and delivered.
	seed := newPenneStore()
	id, pw := seed.Register("dev1", "user1", "", now)
	tok, err := seed.NotificationToken(id, pw, "user1", "dev1", now)
	if err != nil {
		t.Fatal(err)
	}
	_, ticket, err := seed.IssueTicket(id, pw, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	seed.Submit(PenneDelivery{ID: "ev1", UserID: "user1", Kind: "presence_updated", Payload: map[string]any{"friendId": "f1"}}, now)
	seed.MarkDelivered("user1", "ev1", now)
	seed.Submit(PenneDelivery{ID: "ev2", UserID: "user1", Kind: "friend_request", Payload: map[string]any{"from": "f2"}}, now)

	legacyJSON, err := json.Marshal(seed.d)
	if err != nil {
		t.Fatal(err)
	}
	s0 := testPenneStore(t, dsn, "")
	if _, err := s0.pg.Exec(context.Background(), `INSERT INTO penne_state (id, doc) VALUES (1, $1) ON CONFLICT (id) DO UPDATE SET doc = EXCLUDED.doc`, legacyJSON); err != nil {
		t.Fatal(err)
	}
	s0.Close()

	// Reopen: must migrate high-churn sections out of penne_state.doc into keyed tables.
	s1 := testPenneStore(t, dsn, "")
	if _, err := s1.ValidateTicket(ticket, "dev1", now); err != nil {
		t.Fatalf("migrated ticket did not validate: %v", err)
	}
	if s1.d.Tokens[tok] == nil {
		t.Fatal("migrated token missing")
	}
	if !s1.SeenRecently("user1", "ev1", now) {
		t.Fatal("migrated delivered entry missing")
	}
	if len(s1.ClaimDue("user1", "", now, 10)) != 1 {
		t.Fatal("migrated outbox entry missing")
	}
	// Verify penne_state.doc no longer stores those 4 sections.
	var docBytes []byte
	if err := s1.pg.QueryRow(context.Background(), `SELECT doc FROM penne_state WHERE id = 1`).Scan(&docBytes); err != nil {
		t.Fatal(err)
	}
	var rawMap map[string]any
	_ = json.Unmarshal(docBytes, &rawMap)
	for _, k := range []string{"tickets", "tokens", "outbox", "delivered"} {
		if rawMap[k] != nil {
			t.Fatalf("expected %s cleared from penne_state.doc after migration, got %v", k, rawMap[k])
		}
	}
	// Idle sweep must not touch penne_state.updated_at.
	var before time.Time
	_ = s1.pg.QueryRow(context.Background(), `SELECT updated_at FROM penne_state WHERE id = 1`).Scan(&before)
	time.Sleep(15 * time.Millisecond)
	s1.Sweep(now)
	var after time.Time
	_ = s1.pg.QueryRow(context.Background(), `SELECT updated_at FROM penne_state WHERE id = 1`).Scan(&after)
	if !after.Equal(before) {
		t.Fatalf("idle Sweep rewrote penne_state (before=%v after=%v)", before, after)
	}

	// New mutations after migration survive a restart.
	_, ticket2, err := s1.IssueTicket(id, pw, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	s2 := testPenneStore(t, dsn, "")
	if _, err := s2.ValidateTicket(ticket2, "dev1", now); err != nil {
		t.Fatalf("post-migration ticket lost across restart: %v", err)
	}
}

// The old penne.json is imported once, only into an empty database, and left in place.
func TestLegacyFileImportedOnceAndKept(t *testing.T) {
	dsn := testDSN(t)
	legacy := filepath.Join(t.TempDir(), "penne.json")
	id, pw := func() (string, string) {
		old := newPenneStore()
		id, pw := old.Register("dev1", "user1", "", time.Now())
		b, _ := json.Marshal(old.d)
		os.WriteFile(legacy, b, 0o600)
		return id, pw
	}()
	a := testPenneStore(t, dsn, legacy)
	if _, err := a.CheckAssoc(id, pw, time.Now()); err != nil {
		t.Fatalf("imported registration does not verify: %v", err)
	}
	a.Register("dev2", "user2", "", time.Now())
	b := testPenneStore(t, dsn, legacy) // second start: must keep dev2, not re-import
	if b.AssocForDevice("dev2") == nil || b.AssocForDevice("dev1") == nil {
		t.Fatal("a restart lost or re-imported state")
	}
	if len(b.d.Assocs) != 2 {
		t.Fatalf("assocs = %d, want 2", len(b.d.Assocs))
	}
	if _, err := os.Stat(legacy); err != nil {
		t.Fatal("legacy file was removed")
	}
}
