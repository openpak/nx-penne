package main

// penne_pg.go: Postgres is the store of the Penne state (owner rule 2026-11-03: player and
// account state lives in Postgres, not in files on a volume). Rare-write identity maps stay
// in penne_state (id=1); high-churn tables (tickets, tokens, outbox, delivered) live in
// keyed tables so each mutation writes a single small row instead of rewriting a multi-MB
// JSONB document.

import (
	"context"
	"encoding/json"
	"log"
	"os"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"nx-penne/redact"
)

const penneSchema = `
CREATE TABLE IF NOT EXISTS penne_state (
	id         int PRIMARY KEY CHECK (id = 1),
	doc        jsonb NOT NULL,
	updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS penne_tickets (
	ticket_hash text PRIMARY KEY,
	data        jsonb NOT NULL
);
CREATE TABLE IF NOT EXISTS penne_tokens (
	token text PRIMARY KEY,
	data  jsonb NOT NULL
);
CREATE TABLE IF NOT EXISTS penne_outbox (
	user_id text PRIMARY KEY,
	data    jsonb NOT NULL
);
CREATE TABLE IF NOT EXISTS penne_delivered (
	user_id      text NOT NULL,
	event_id     text NOT NULL,
	delivered_at bigint NOT NULL,
	PRIMARY KEY (user_id, event_id)
);
CREATE INDEX IF NOT EXISTS penne_delivered_at_idx ON penne_delivered (delivered_at);
`

// openPenneStore connects (small pool), creates the tables and loads state. When the
// database holds none yet, legacyFile (the old penne.json, if it exists) is imported once; the
// file is left in place. A failure is fatal: there is no memory fallback.
func openPenneStore(dsn, legacyFile string) *penneStore {
	if dsn == "" {
		log.Fatalf("%s NX_PENNE_DATABASE_URL is required (Postgres is the Penne store)", logPrefix)
	}
	s, err := connectPenneStore(context.Background(), dsn, legacyFile)
	if err != nil {
		log.Fatalf("%s postgres: %v", logPrefix, redact.Err(err))
	}
	d := s.d
	log.Printf("%s penne state in Postgres: %d associations, %d console users, %d tokens, %d tickets, %d subscription users, %d outbox users",
		logPrefix, len(d.Assocs), len(d.ConsoleUsers), len(d.Tokens), len(d.Tickets), len(d.Subs), len(d.Outbox))
	return s
}

func connectPenneStore(ctx context.Context, dsn, legacyFile string) (*penneStore, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	cfg.MaxConns = 2
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if _, err := pool.Exec(ctx, penneSchema); err != nil {
		pool.Close()
		return nil, err
	}
	s := newPenneStore()
	s.pg = pool
	var raw []byte
	err = pool.QueryRow(ctx, `SELECT doc FROM penne_state WHERE id = 1`).Scan(&raw)
	switch {
	case err == nil:
		if err := json.Unmarshal(raw, s.d); err != nil {
			pool.Close()
			return nil, err
		}
		s.d.fill()
		hadLegacyHighChurn := len(s.d.Tickets) > 0 || len(s.d.Tokens) > 0 || len(s.d.Outbox) > 0 || len(s.d.Delivered) > 0
		if err := s.loadNormalizedTables(ctx); err != nil {
			pool.Close()
			return nil, err
		}
		if hadLegacyHighChurn {
			// One-time migration: move legacy tickets/tokens/outbox/delivered out of the
			// monolithic penne_state JSONB document into the keyed tables.
			if err := s.persistAllTx(ctx, s.d); err != nil {
				pool.Close()
				return nil, err
			}
			log.Printf("%s migrated penne_state high-churn sections into keyed tables (%d tickets, %d tokens, %d outbox users, %d delivered users)",
				logPrefix, len(s.d.Tickets), len(s.d.Tokens), len(s.d.Outbox), len(s.d.Delivered))
		}
		if pruned := s.d.pruneSharedSentinels(); pruned > 0 {
			if err := s.persist(); err != nil {
				pool.Close()
				return nil, err
			}
			log.Printf("%s pruned %d shared/sentinel device mapping(s) on startup", logPrefix, pruned)
		}
		if removedAssocs, rmTickets, rmTokens := s.d.pruneContaminatedAssocs(time.Now()); removedAssocs > 0 {
			if err := s.persist(); err != nil {
				pool.Close()
				return nil, err
			}
			s.deleteTicketsAndTokensLocked(rmTickets, rmTokens, 0)
			log.Printf("%s pruned %d contaminated shared association(s) (%d tickets, %d tokens) on startup",
				logPrefix, removedAssocs, len(rmTickets), len(rmTokens))
		}
		if healedAssocs, updatedTickets := s.d.healStaleAssocUsers(); healedAssocs > 0 || len(updatedTickets) > 0 {
			if err := s.persist(); err != nil {
				pool.Close()
				return nil, err
			}
			if len(updatedTickets) > 0 {
				var batch pgx.Batch
				for _, t := range updatedTickets {
					tb, err := json.Marshal(t)
					if err != nil {
						pool.Close()
						return nil, err
					}
					batch.Queue(`INSERT INTO penne_tickets (ticket_hash, data) VALUES ($1, $2) ON CONFLICT (ticket_hash) DO UPDATE SET data = EXCLUDED.data`, t.TicketHash, tb)
				}
				br := pool.SendBatch(ctx, &batch)
				for range batch.Len() {
					if _, err := br.Exec(); err != nil {
						br.Close()
						pool.Close()
						return nil, err
					}
				}
				if err := br.Close(); err != nil {
					pool.Close()
					return nil, err
				}
			}
			log.Printf("%s healed %d stale association user(s) and %d ticket(s) on startup", logPrefix, healedAssocs, len(updatedTickets))
		}
	default:
		// No row (pgx.ErrNoRows): first start on this database. Import the old file once.
		if b, rerr := os.ReadFile(legacyFile); legacyFile != "" && rerr == nil {
			if err := json.Unmarshal(b, s.d); err != nil {
				pool.Close()
				return nil, err
			}
			s.d.fill()
			log.Printf("%s imported %s (%d bytes) into Postgres; the file is kept", logPrefix, legacyFile, len(b))
		}
		s.mu.Lock()
		perr := s.persistAllTx(ctx, s.d)
		s.mu.Unlock()
		if perr != nil {
			pool.Close()
			return nil, perr
		}
	}
	return s, nil
}

func (s *penneStore) loadNormalizedTables(ctx context.Context) error {
	rows, err := s.pg.Query(ctx, `SELECT ticket_hash, data FROM penne_tickets`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var k string
		var raw []byte
		if err := rows.Scan(&k, &raw); err != nil {
			rows.Close()
			return err
		}
		var rec penneTicketRec
		if err := json.Unmarshal(raw, &rec); err != nil {
			rows.Close()
			return err
		}
		s.d.Tickets[k] = &rec
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	rows, err = s.pg.Query(ctx, `SELECT token, data FROM penne_tokens`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var k string
		var raw []byte
		if err := rows.Scan(&k, &raw); err != nil {
			rows.Close()
			return err
		}
		var rec penneTokenRec
		if err := json.Unmarshal(raw, &rec); err != nil {
			rows.Close()
			return err
		}
		s.d.Tokens[k] = &rec
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	rows, err = s.pg.Query(ctx, `SELECT user_id, data FROM penne_outbox`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var uid string
		var raw []byte
		if err := rows.Scan(&uid, &raw); err != nil {
			rows.Close()
			return err
		}
		var q []*penneOutRec
		if err := json.Unmarshal(raw, &q); err != nil {
			rows.Close()
			return err
		}
		if len(q) > 0 {
			s.d.Outbox[uid] = q
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	rows, err = s.pg.Query(ctx, `SELECT user_id, event_id, delivered_at FROM penne_delivered`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var uid, evID string
		var at int64
		if err := rows.Scan(&uid, &evID, &at); err != nil {
			rows.Close()
			return err
		}
		m := s.d.Delivered[uid]
		if m == nil {
			m = map[string]int64{}
			s.d.Delivered[uid] = m
		}
		m[evID] = at
	}
	rows.Close()
	return rows.Err()
}

// fill makes every map non-nil (records predating a schema change can lack them).
func (d *penneData) fill() {
	if d.Assocs == nil {
		d.Assocs = map[string]*penneAssoc{}
	}
	if d.ByDevice == nil {
		d.ByDevice = map[string]string{}
	}
	if d.ByUser == nil {
		d.ByUser = map[string]string{}
	}
	if d.ConsoleUsers == nil {
		d.ConsoleUsers = map[string]string{}
	}
	if d.AccountUsers == nil {
		d.AccountUsers = map[string]string{}
	}
	if d.AccountProven == nil {
		d.AccountProven = map[string]bool{}
	}
	if d.Tokens == nil {
		d.Tokens = map[string]*penneTokenRec{}
	}
	if d.Tickets == nil {
		d.Tickets = map[string]*penneTicketRec{}
	}
	if d.Subs == nil {
		d.Subs = map[string][]*penneSubRec{}
	}
	if d.PushChannels == nil {
		d.PushChannels = map[string]*pennePushChan{}
	}
	if d.Outbox == nil {
		d.Outbox = map[string][]*penneOutRec{}
	}
	if d.Delivered == nil {
		d.Delivered = map[string]map[string]int64{}
	}
}

func marshalCoreDoc(d *penneData) ([]byte, error) {
	slim := *d
	slim.Tokens = nil
	slim.Tickets = nil
	slim.Outbox = nil
	slim.Delivered = nil
	return json.Marshal(&slim)
}

// persist upserts the slim core document (associations, subs, push channels); mu is held.
func (s *penneStore) persist() error { return s.persistCoreDoc(s.d) }

func (s *penneStore) persistCoreDoc(d *penneData) error {
	b, err := marshalCoreDoc(d)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err = s.pg.Exec(ctx, `INSERT INTO penne_state (id, doc) VALUES (1, $1)
		ON CONFLICT (id) DO UPDATE SET doc = EXCLUDED.doc, updated_at = now()`, b)
	return err
}

// persistAllTx writes the slim core doc and all normalized tables atomically (used by
// startup migration and legacy import).
func (s *penneStore) persistAllTx(ctx context.Context, d *penneData) error {
	b, err := marshalCoreDoc(d)
	if err != nil {
		return err
	}
	tx, err := s.pg.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `INSERT INTO penne_state (id, doc) VALUES (1, $1)
		ON CONFLICT (id) DO UPDATE SET doc = EXCLUDED.doc, updated_at = now()`, b); err != nil {
		return err
	}
	var batch pgx.Batch
	for k, rec := range d.Tickets {
		tb, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		batch.Queue(`INSERT INTO penne_tickets (ticket_hash, data) VALUES ($1, $2) ON CONFLICT (ticket_hash) DO UPDATE SET data = EXCLUDED.data`, k, tb)
	}
	for k, rec := range d.Tokens {
		tb, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		batch.Queue(`INSERT INTO penne_tokens (token, data) VALUES ($1, $2) ON CONFLICT (token) DO UPDATE SET data = EXCLUDED.data`, k, tb)
	}
	for uid, q := range d.Outbox {
		if len(q) == 0 {
			continue
		}
		qb, err := json.Marshal(q)
		if err != nil {
			return err
		}
		batch.Queue(`INSERT INTO penne_outbox (user_id, data) VALUES ($1, $2) ON CONFLICT (user_id) DO UPDATE SET data = EXCLUDED.data`, uid, qb)
	}
	for uid, seen := range d.Delivered {
		for evID, at := range seen {
			batch.Queue(`INSERT INTO penne_delivered (user_id, event_id, delivered_at) VALUES ($1, $2, $3) ON CONFLICT (user_id, event_id) DO UPDATE SET delivered_at = EXCLUDED.delivered_at`, uid, evID, at)
		}
	}
	if batch.Len() > 0 {
		br := tx.SendBatch(ctx, &batch)
		for range batch.Len() {
			if _, err := br.Exec(); err != nil {
				br.Close()
				return err
			}
		}
		if err := br.Close(); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// persistEraseTx atomically persists an account erasure across penne_state and the keyed tables.
func (s *penneStore) persistEraseTx(d *penneData, userID string, rmTokens, rmTickets []string) error {
	b, err := marshalCoreDoc(d)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := s.pg.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `INSERT INTO penne_state (id, doc) VALUES (1, $1)
		ON CONFLICT (id) DO UPDATE SET doc = EXCLUDED.doc, updated_at = now()`, b); err != nil {
		return err
	}
	if len(rmTokens) > 0 {
		if _, err := tx.Exec(ctx, `DELETE FROM penne_tokens WHERE token = ANY($1)`, rmTokens); err != nil {
			return err
		}
	}
	if len(rmTickets) > 0 {
		if _, err := tx.Exec(ctx, `DELETE FROM penne_tickets WHERE ticket_hash = ANY($1)`, rmTickets); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM penne_outbox WHERE user_id = $1`, userID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM penne_delivered WHERE user_id = $1`, userID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *penneStore) saveTokenLocked(rec *penneTokenRec) {
	if s.pg == nil {
		return
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := s.pg.Exec(ctx, `INSERT INTO penne_tokens (token, data) VALUES ($1, $2) ON CONFLICT (token) DO UPDATE SET data = EXCLUDED.data`, rec.Token, b); err != nil {
		log.Printf("[nx-penne] penne store: save token: %v", redact.Err(err))
	}
}

func (s *penneStore) saveTicketLocked(rec *penneTicketRec) {
	if s.pg == nil {
		return
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := s.pg.Exec(ctx, `INSERT INTO penne_tickets (ticket_hash, data) VALUES ($1, $2) ON CONFLICT (ticket_hash) DO UPDATE SET data = EXCLUDED.data`, rec.TicketHash, b); err != nil {
		log.Printf("[nx-penne] penne store: save ticket: %v", redact.Err(err))
	}
}

func (s *penneStore) saveOutboxLocked(userID string) {
	if s.pg == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	q := s.d.Outbox[userID]
	if len(q) == 0 {
		if _, err := s.pg.Exec(ctx, `DELETE FROM penne_outbox WHERE user_id = $1`, userID); err != nil {
			log.Printf("[nx-penne] penne store: delete outbox: %v", redact.Err(err))
		}
		return
	}
	b, err := json.Marshal(q)
	if err != nil {
		return
	}
	if _, err := s.pg.Exec(ctx, `INSERT INTO penne_outbox (user_id, data) VALUES ($1, $2) ON CONFLICT (user_id) DO UPDATE SET data = EXCLUDED.data`, userID, b); err != nil {
		log.Printf("[nx-penne] penne store: save outbox: %v", redact.Err(err))
	}
}

func (s *penneStore) saveDeliveredAndOutboxLocked(userID, eventID string, at int64) {
	if s.pg == nil {
		return
	}
	s.saveOutboxLocked(userID)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := s.pg.Exec(ctx, `INSERT INTO penne_delivered (user_id, event_id, delivered_at) VALUES ($1, $2, $3) ON CONFLICT (user_id, event_id) DO UPDATE SET delivered_at = EXCLUDED.delivered_at`, userID, eventID, at); err != nil {
		log.Printf("[nx-penne] penne store: save delivered: %v", redact.Err(err))
	}
}

func (s *penneStore) deleteTicketsAndTokensLocked(tickets, tokens []string, deliveredCutoff int64) {
	if s.pg == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if len(tickets) > 0 {
		if _, err := s.pg.Exec(ctx, `DELETE FROM penne_tickets WHERE ticket_hash = ANY($1)`, tickets); err != nil {
			log.Printf("[nx-penne] penne store: sweep tickets: %v", redact.Err(err))
		}
	}
	if len(tokens) > 0 {
		if _, err := s.pg.Exec(ctx, `DELETE FROM penne_tokens WHERE token = ANY($1)`, tokens); err != nil {
			log.Printf("[nx-penne] penne store: sweep tokens: %v", redact.Err(err))
		}
	}
	if deliveredCutoff > 0 {
		if _, err := s.pg.Exec(ctx, `DELETE FROM penne_delivered WHERE delivered_at <= $1`, deliveredCutoff); err != nil {
			log.Printf("[nx-penne] penne store: sweep delivered: %v", redact.Err(err))
		}
	}
}

// Close releases the pool.
func (s *penneStore) Close() {
	if s.pg != nil {
		s.pg.Close()
	}
}
