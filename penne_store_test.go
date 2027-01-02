package main

// penne_store_test.go: durable registration and delivery behavior (NTF-01,
// NTF-05). These are the persistence/idempotency outcomes the semantic
// delivery contract promises: durable across restart, idempotent by event id,
// bounded under overload, converging on presence.

import (
	"fmt"
	"testing"
	"time"
)

func TestSweepWakesFailedDeliveryWhenRetryBecomesDue(t *testing.T) {
	s := newPenneStore()
	now := time.Now()
	res := s.Submit(PenneDelivery{ID: "retry-event", UserID: "u1", Kind: EventFriendDeleted}, now)
	if !res.Accepted {
		t.Fatalf("submit: %+v", res)
	}
	s.MarkFailed("u1", "retry-event", "connection lost", now)
	if got := s.Sweep(now); len(got) != 0 {
		t.Fatalf("retry woke before backoff elapsed: %v", got)
	}
	if got := s.Sweep(now.Add(retryBase)); len(got) != 1 || got[0] != "u1" {
		t.Fatalf("due retry did not wake recipient: %v", got)
	}
	if got := s.ClaimDue("u1", "", now.Add(retryBase), 1); len(got) != 1 || got[0].ID != "retry-event" {
		t.Fatalf("retry was not retained: %+v", got)
	}
}

func TestRegistrationPersistsAcrossRestart(t *testing.T) {
	dsn := testDSN(t)
	s := testPenneStore(t, dsn, "")
	id, pw := s.Register("dev1", "user1", "nsa1", time.Now())
	if _, err := testPenneStore(t, dsn, "").CheckAssoc(id, pw, time.Now()); err != nil {
		t.Fatalf("registration did not survive a restart: %v", err)
	}
}

// A supplied id must not authorize its own registration (NTF-01): made-up
// credentials fail, and a registration cannot be minted or claimed by naming
// an id.
func TestSuppliedIDAuthorizesNothing(t *testing.T) {
	s := newPenneStore()
	if _, err := s.CheckAssoc("p0123456789abcdef0123456789abcdef", "whatever", time.Now()); err == nil {
		t.Fatal("unknown id+password accepted")
	}
	if _, err := s.CheckAssoc("", "", time.Now()); err == nil {
		t.Fatal("empty credentials accepted")
	}
	// The mint path takes no client id at all: the store mints its own.
	id, _ := s.Register("dev1", "", "", time.Now())
	if id == "p0123456789abcdef0123456789abcdef" {
		t.Fatal("minted id equals a client-chosen value")
	}
}

func TestTicketExpiryRevocationAndWrongDevice(t *testing.T) {
	s := newPenneStore()
	id, pw := s.Register("dev1", "user1", "", time.Now())

	_, expired, err := s.IssueTicket(id, pw, time.Now().Add(-2*time.Hour), time.Hour)
	if err != nil {
		t.Fatalf("issue expired: %v", err)
	}
	if _, err := s.ValidateTicket(expired, "dev1", time.Now()); err != errTicketExpired {
		t.Fatalf("expired ticket: %v", err)
	}

	_, live, err := s.IssueTicket(id, pw, time.Now(), time.Hour)
	if err != nil {
		t.Fatalf("issue live: %v", err)
	}
	if _, err := s.ValidateTicket(live, "other-device", time.Now()); err != errTicketDevice {
		t.Fatalf("wrong device: %v", err)
	}

	s.Revoke(id, time.Now())
	if _, err := s.ValidateTicket(live, "dev1", time.Now()); err != errTicketRevoked {
		t.Fatalf("revoked: %v", err)
	}
	if _, err := s.CheckAssoc(id, pw, time.Now()); err == nil {
		t.Fatal("revoked registration still authenticates")
	}
}

func TestSubmitIsIdempotentByEventID(t *testing.T) {
	s := newPenneStore()
	now := time.Now()
	d := PenneDelivery{ID: "ev1", UserID: "u1", Kind: EventFriendRequestReceived, Payload: map[string]any{}}
	if r := s.Submit(d, now); !r.Accepted {
		t.Fatalf("first submit: %+v", r)
	}
	if r := s.Submit(d, now); !r.Duplicate {
		t.Fatalf("second submit: %+v, want duplicate", r)
	}
	if len(s.d.Outbox["u1"]) != 1 {
		t.Fatalf("outbox holds %d copies", len(s.d.Outbox["u1"]))
	}
}

func TestPresenceUpdatesCoalescePerFriend(t *testing.T) {
	s := newPenneStore()
	now := time.Now()
	for i, state := range []string{"ONLINE", "PLAYING", "OFFLINE"} {
		if r := s.Submit(PenneDelivery{
			UserID: "u1", Kind: EventPresenceUpdated,
			Payload: map[string]any{"friendId": "aaaa", "state": state},
		}, now.Add(time.Duration(i)*time.Second)); !r.Accepted {
			t.Fatalf("submit %d: %+v", i, r)
		}
	}
	// A different friend does not coalesce.
	if r := s.Submit(PenneDelivery{
		UserID: "u1", Kind: EventPresenceUpdated,
		Payload: map[string]any{"friendId": "bbbb", "state": "ONLINE"},
	}, now); !r.Accepted {
		t.Fatal("other friend rejected")
	}
	due := s.ClaimDue("u1", "", now.Add(time.Minute), 100)
	if len(due) != 2 {
		t.Fatalf("%d pending, want 2 (one per friend)", len(due))
	}
	for _, e := range due {
		if e.Payload["friendId"] == "aaaa" && e.Payload["state"] != "OFFLINE" {
			t.Fatalf("coalesced state = %v, want the latest", e.Payload["state"])
		}
	}
}

func TestQueueOverflowPolicy(t *testing.T) {
	s := newPenneStore()
	now := time.Now()
	// Fill the queue with social events, which never coalesce.
	for i := 0; i < maxPendingPerUser; i++ {
		r := s.Submit(PenneDelivery{
			ID: fmt.Sprintf("ev%d", i), UserID: "u1", Kind: EventFriendDeleted,
			Payload: map[string]any{"n": i},
		}, now)
		if !r.Accepted {
			t.Fatalf("event %d rejected before the bound: %+v", i, r)
		}
	}
	// One more social event: refused (nothing sheddable).
	if r := s.Submit(PenneDelivery{ID: "ev-extra", UserID: "u1", Kind: EventFriendDeleted}, now); r.Outcome != penneRejectFull {
		t.Fatalf("overflow: %+v, want %s", r, penneRejectFull)
	}
	// A presence event is sheddable: it makes room by dropping the oldest
	// coalescable presence... none here, so it is still refused — presence for
	// a *queued* friend is shed only when one exists. Verify the explicit rule:
	// expired entries make room first.
	s.d.Outbox["u1"][0].ExpiresAt = now.Add(-time.Minute).Unix()
	if r := s.Submit(PenneDelivery{ID: "ev-extra", UserID: "u1", Kind: EventFriendDeleted}, now); !r.Accepted {
		t.Fatalf("expired room not reclaimed: %+v", r)
	}
}

func TestRetryBackoffAndExpiry(t *testing.T) {
	s := newPenneStore()
	now := time.Now()
	s.Submit(PenneDelivery{ID: "ev1", UserID: "u1", Kind: EventFriendRequestReceived}, now)

	s.MarkFailed("u1", "ev1", "conn lost", now)
	due := s.ClaimDue("u1", "", now, 10)
	if len(due) != 0 {
		t.Fatal("failed event immediately due again")
	}
	if got := s.d.Outbox["u1"][0].NextAt; got != now.Add(retryBase).Unix() {
		t.Fatalf("first retry at %d, want +5s", got)
	}
	s.MarkFailed("u1", "ev1", "conn lost", now)
	s.MarkFailed("u1", "ev1", "conn lost", now)
	if got := s.d.Outbox["u1"][0].NextAt; got != now.Add(retryBase<<2).Unix() {
		t.Fatalf("third retry at %d, want +20s", got)
	}

	// Past expiry a failed event is dropped, not retried forever.
	s.d.Outbox["u1"][0].ExpiresAt = now.Add(-time.Second).Unix()
	s.MarkFailed("u1", "ev1", "conn lost", now)
	if len(s.d.Outbox["u1"]) != 0 {
		t.Fatal("expired event not dropped")
	}
}

func TestDeliveredRetentionDeduplicatesReplays(t *testing.T) {
	s := newPenneStore()
	now := time.Now()
	s.Submit(PenneDelivery{ID: "ev1", UserID: "u1", Kind: EventFriendDeleted}, now)
	s.MarkDelivered("u1", "ev1", now)

	if !s.SeenRecently("u1", "ev1", now.Add(time.Hour)) {
		t.Fatal("delivered id forgotten inside the retention window")
	}
	if s.SeenRecently("u1", "ev1", now.Add(deliveredRetention+time.Hour)) {
		t.Fatal("delivered id remembered beyond the retention window")
	}
	// And a resubmission after retention is accepted again (not stuck).
	if r := s.Submit(PenneDelivery{ID: "ev1", UserID: "u1", Kind: EventFriendDeleted}, now.Add(deliveredRetention+2*time.Hour)); !r.Accepted {
		t.Fatalf("resubmission after retention: %+v", r)
	}
}

func TestSweepExpiresAndPrunes(t *testing.T) {
	s := newPenneStore()
	now := time.Now()
	s.Submit(PenneDelivery{ID: "ev-old", UserID: "u1", Kind: EventFriendRequestReceived}, now.Add(-time.Hour))
	s.d.Outbox["u1"][0].ExpiresAt = now.Add(-time.Second).Unix()
	s.Submit(PenneDelivery{ID: "ev-new", UserID: "u1", Kind: EventFriendDeleted}, now)
	s.MarkDelivered("u1", "ev-x", now.Add(-deliveredRetention-time.Hour))

	kicked := s.Sweep(now)
	found := false
	for _, u := range kicked {
		if u == "u1" {
			found = true
		}
	}
	if !found {
		t.Fatal("sweep did not report the changed queue")
	}
	for _, e := range s.d.Outbox["u1"] {
		if e.ID == "ev-old" {
			t.Fatal("expired event survived the sweep")
		}
	}
	if _, ok := s.d.Delivered["u1"]["ev-x"]; ok {
		t.Fatal("retention window not pruned")
	}
}

func TestTicketDenialRecordsSurviveSweep(t *testing.T) {
	// Expired tickets stay a week for denial audits; older ones are purged.
	s := newPenneStore()
	id, pw := s.Register("dev1", "user1", "", time.Now())
	_, recent, err := s.IssueTicket(id, pw, time.Now().Add(-3*24*time.Hour), time.Hour)
	if err != nil {
		t.Fatalf("issue recent: %v", err)
	}
	_, ancient, err := s.IssueTicket(id, pw, time.Now().Add(-9*24*time.Hour), time.Hour)
	if err != nil {
		t.Fatalf("issue ancient: %v", err)
	}
	s.Sweep(time.Now())
	if _, err := s.ValidateTicket(recent, "dev1", time.Now()); err != errTicketExpired {
		t.Fatalf("recently-expired ticket wrong error: %v", err)
	}
	if _, err := s.ValidateTicket(ancient, "dev1", time.Now()); err != errTicketUnknown {
		t.Fatalf("ancient ticket survived: %v", err)
	}
}

func TestPushChannelsAndLinksPersist(t *testing.T) {
	dsn := testDSN(t)
	s := testPenneStore(t, dsn, "")
	s.RecordPushChannel("user1", "devacct1", "npns", "tok123", time.Now())
	s.LinkNSA(func() string { id, _ := s.Register("dev1", "user1", "", time.Now()); return id }(), "nsa1", time.Now())
	reloaded := testPenneStore(t, dsn, "")
	if reloaded.d.PushChannels["user1/npns"] == nil || reloaded.d.PushChannels["user1/npns"].DeviceTok != "tok123" {
		t.Fatal("push channel not persisted")
	}
}

// Consoles that registered against the permissive build hold ids this store
// never minted; they retry a 401 forever rather than re-register, so the
// account token they already present adopts the pair. It must not become a way
// to take over an id that exists, or to register without an account.
func TestAdoptsAPreExistingIDOnlyForAProvenAccount(t *testing.T) {
	s := &server{}
	store := s.notifStore()
	now := time.Now()
	old := map[string]any{"id": "pzxi59slaemjyhqvc6ecv6yyerka74wdc", "password": "4f37li22zp0e79vnzthn9ed195pug1bh"}

	if _, ok := s.penneAuthedAssoc(store, old, "", "device-a", now); ok {
		t.Error("adopted an id with no account behind the request")
	}
	a, ok := s.penneAuthedAssoc(store, old, "user-a", "device-a", now)
	if !ok {
		t.Fatal("a console with a valid account token could not adopt its own id")
	}
	if a.UserID != "user-a" || a.DeviceID != "device-a" {
		t.Errorf("adopted association bound to %s/%s", a.UserID, a.DeviceID)
	}
	// Adopted once, it authenticates like any other registration...
	if _, err := store.CheckAssoc(old["id"].(string), old["password"].(string), now); err != nil {
		t.Errorf("adopted credentials do not authenticate: %v", err)
	}
	// ...and nobody else can claim it with a password of their own.
	thief := map[string]any{"id": old["id"], "password": "not-the-password"}
	if _, ok := s.penneAuthedAssoc(store, thief, "user-b", "device-b", now); ok {
		t.Error("a wrong password took over an existing id")
	}
	if _, err := store.CheckAssoc(old["id"].(string), old["password"].(string), now); err != nil {
		t.Errorf("the original credentials stopped working: %v", err)
	}
}

// Penne only ever sees the console's device token, whose subject is the device
// certificate — so a registration adopted from it is bound to something the
// outbox is not keyed by, and the console is told there is nothing for it
// while its events expire. The BAAS login knows both halves and binds them.
func TestConsoleCertificateBindsToTheAccountItSignsInAs(t *testing.T) {
	s := &server{}
	store := s.notifStore()
	now := time.Now()
	const cert, user = "cert-dddddddddddd0001", "aaaaaaaaaaaa0001"

	creds := map[string]any{"id": "pzxi59slaemjyhqvc6ecv6yyerka74wdc", "password": "4f37li22zp0e79vnzthn9ed195pug1bh"}
	a, ok := s.penneAuthedAssoc(store, creds, cert, "device-a", now)
	if !ok || a.UserID != cert {
		t.Fatalf("adopted association = %+v, ok=%v", a, ok)
	}
	rec, _, err := store.IssueTicketFor(a, now, time.Hour)
	if err != nil {
		t.Fatalf("issue ticket: %v", err)
	}
	if rec.UserID != cert {
		t.Fatalf("ticket bound to %s before the login", rec.UserID)
	}

	store.BindConsole(cert, user)

	if got := store.ResolveUser(cert); got != user {
		t.Errorf("ResolveUser(cert) = %s, want %s", got, user)
	}
	if got := store.AssocByID(a.ID); got == nil || got.UserID != user {
		t.Errorf("association not healed: %+v", got)
	}
	// The ticket the console is already holding has to move with it, or the
	// connection it opens next is still bound to the certificate.
	for _, tk := range store.d.Tickets {
		if tk.PenneID == a.ID && tk.UserID != user {
			t.Errorf("ticket still bound to %s", tk.UserID)
		}
	}
	// A real account id is left alone, and nothing binds a cert to itself.
	if got := store.ResolveUser(user); got != user {
		t.Errorf("ResolveUser(account) = %s", got)
	}
}

// The friends module discards an event that does not arrive addressed to a
// console account id, so the id the console puts in its own Penne paths is
// recorded rather than derived — one console can hold several accounts.
func TestConsoleAccountIDsAreRecordedNotDerived(t *testing.T) {
	if got := penneAccountID("/v1/accounts/1000000000a100010000000000000001/notification_tokens"); got != "1000000000a100010000000000000001" {
		t.Errorf("account id = %q", got)
	}
	for _, p := range []string{"/v1/accounts//links", "/v1/accounts/short/links", "/v1/penne_ids", "/v1/accounts/zzzzbedda24cc7670000000000000001/links"} {
		if got := penneAccountID(p); got != "" {
			t.Errorf("penneAccountID(%q) = %q, want empty", p, got)
		}
	}

	s := &server{}
	store := s.notifStore()
	id, _ := store.Register("device-a", "", "", time.Now())
	const accountA, accountB = "1000000000a100010000000000000001", "1000000000b200020000000000000001"
	store.NoteAccount(id, accountA, "aaaaaaaaaaaa0001")
	store.NoteAccount(id, accountB, "aaaaaaaaaaaa0002")
	store.NoteAccount(id, accountA, "aaaaaaaaaaaa0001") // repeats do not duplicate

	if a := store.AssocByID(id); a == nil || len(a.AccountIDs) != 2 {
		t.Fatalf("association accounts = %+v", a)
	}
	if got := store.AccountsFor("aaaaaaaaaaaa0001"); len(got) != 1 || got[0] != accountA {
		t.Errorf("AccountsFor(A) = %v", got)
	}
	if got := store.AccountsFor("aaaaaaaaaaaa0002"); len(got) != 1 || got[0] != accountB {
		t.Errorf("AccountsFor(B) = %v; two accounts on one console must not collapse", got)
	}
	if got := store.AccountsFor("nobody"); len(got) != 0 {
		t.Errorf("AccountsFor(unknown) = %v", got)
	}
}

// Deliveries are addressed through AccountsFor, which matches on the BAAS
// account the outbox is keyed by. An address recorded while only the device
// certificate was known (the console's own token subject) is keyed by that
// certificate and no delivery can ever find it — so the bind has to move
// those too, including on a login where the console was already bound.
func TestBindConsoleHealsAccountAddressesRecordedUnderTheCertificate(t *testing.T) {
	s := &server{}
	store := s.notifStore()
	now := time.Now()
	const cert, user = "cert-dddddddddddd0001", "aaaaaaaaaaaa0002"
	const account = "1000000000a100010000000000000001"

	id, _ := store.Register("device-a", cert, "", now)
	store.NoteAccount(id, account, cert) // recorded from the device token alone
	if got := store.AccountsFor(user); len(got) != 0 {
		t.Fatalf("AccountsFor(%s) = %v before the bind, want nothing", user, got)
	}

	store.BindConsole(cert, user)
	store.BindConsole(cert, user) // already bound: the heal must still have happened

	if got := store.AccountsFor(user); len(got) != 1 || got[0] != account {
		t.Fatalf("AccountsFor(%s) = %v after the bind, want [%s]", user, got, account)
	}
}

// A ticket minted before the console signed in to BAAS names the device
// certificate; once the login records which account is on that console, a
// connection opened with the old ticket must still deliver to the account.
func TestSessionResolvesACertificateTicketToItsAccount(t *testing.T) {
	s := &server{}
	store := s.notifStore()
	const cert, user = "cert-dddddddddddd0001", "aaaaaaaaaaaa0001"
	rec := &penneTicketRec{PenneID: "p1", UserID: cert, DeviceID: "device-a"}

	if got := s.sessionUser(rec); got != cert {
		t.Errorf("before the login the session is the ticket's own subject, got %s", got)
	}
	store.BindConsole(cert, user)
	if got := s.sessionUser(rec); got != user {
		t.Errorf("session user = %s, want the account %s", got, user)
	}
	if got := s.sessionUser(&penneTicketRec{UserID: user}); got != user {
		t.Errorf("an account ticket must be left alone, got %s", got)
	}
}

// Regression (openpak/prds#707): non-unique sentinel device identities ("openpak-device"
// and blanked-PRODINFO all-zero dids) must never enter ConsoleUsers/ByDevice/ByUser,
// resolve onto another console's registration, or survive startup pruning.
func TestSharedSentinelDeviceIDsIsolatedAndPruned(t *testing.T) {
	if got := deviceIDFromUA("NintendoSDK Firmware/23.0.1 (platform:NX; did:0000000000000000; eid:lp1)"); got != "" {
		t.Fatalf("all-zero UA did = %q, want empty", got)
	}
	if got := deviceIDFromUA("NintendoSDK Firmware/23.0.1 (platform:NX; did:6265ca40780b1c0d; eid:lp1)"); got != "6265ca40780b1c0d" {
		t.Fatalf("real UA did = %q", got)
	}

	s := newPenneStore()
	now := time.Now()
	id1, _ := s.Register("0000000000000000", "openpak-device", "", now)
	if a := s.AssocByID(id1); a == nil || a.DeviceID != "" || a.UserID != "" {
		t.Fatalf("sentinel Register stored %+v, want empty DeviceID and UserID", a)
	}
	if got := s.AssocForDevice("0000000000000000"); got != nil {
		t.Fatalf("AssocForDevice(all-zero) = %+v, want nil", got)
	}
	if got := s.AssocIDForUser("openpak-device"); got != "" {
		t.Fatalf("AssocIDForUser(openpak-device) = %q, want empty", got)
	}

	s.BindConsole("openpak-device", "user-a")
	s.BindConsole("0000000000000000", "user-b")
	if got := s.ResolveUser("openpak-device"); got != "" {
		t.Fatalf("ResolveUser(openpak-device) = %q, want empty", got)
	}
	if got := s.ConsoleAssoc("openpak-device"); got != "" {
		t.Fatalf("ConsoleAssoc(openpak-device) = %q, want empty", got)
	}
	if _, ok := s.Adopt("p-adopt", "pw", "0000000000000000", "openpak-device", now); ok {
		t.Fatal("Adopt with sentinel user succeeded, want false")
	}

	// Simulate legacy poisoned state from Postgres and verify pruneSharedSentinels cleans it,
	// including cross-console AccountIDs attached to sentinel-keyed associations.
	id2, _ := s.Register("real-dev-2", "user-cert-a", "", now)
	idClean, _ := s.Register("real-dev-clean", "user-clean", "", now)
	s.d.Assocs[idClean].AccountIDs = []string{"acct-clean"}
	s.d.AccountUsers["acct-clean"] = "user-clean"

	s.d.ByDevice["0000000000000000"] = id2
	s.d.ByDevice["real-dev"] = "p-real"
	s.d.ByUser["openpak-device"] = id1
	s.d.ConsoleUsers["openpak-device"] = "user-a"
	s.d.ConsoleUsers["cert-real"] = "user-real"
	s.d.Assocs[id1].DeviceID = "0000000000000000"
	s.d.Assocs[id1].UserID = "user-a" // simulates legacy BindConsole("openpak-device", "user-a")
	s.d.Assocs[id1].AccountIDs = []string{"acct-a", "acct-b"}
	s.d.Assocs[id2].DeviceID = "0000000000000000"
	s.d.Assocs[id2].AccountIDs = []string{"acct-a", "acct-b"}
	s.d.AccountUsers["acct-poison"] = "openpak-device"
	s.d.AccountProven["acct-poison"] = true
	s.d.AccountUsers["acct-a"] = "user-a"
	s.d.AccountUsers["acct-b"] = "user-b"
	s.d.AccountUsers["acct-real"] = "user-real"

	if n := s.d.pruneSharedSentinels(); n == 0 {
		t.Fatal("pruneSharedSentinels pruned 0 entries, want > 0")
	}
	if _, ok := s.d.ByDevice["0000000000000000"]; ok {
		t.Error("all-zero ByDevice survived prune")
	}
	if s.d.ByDevice["real-dev"] != "p-real" {
		t.Error("real ByDevice was removed")
	}
	if _, ok := s.d.ConsoleUsers["openpak-device"]; ok {
		t.Error("openpak-device ConsoleUsers survived prune")
	}
	if s.d.ConsoleUsers["cert-real"] != "user-real" {
		t.Error("real ConsoleUsers was removed")
	}
	if s.d.Assocs[id1].DeviceID != "" || s.d.Assocs[id1].UserID != "" || len(s.d.Assocs[id1].AccountIDs) != 0 {
		t.Errorf("sentinel-user assoc survived prune: %+v", s.d.Assocs[id1])
	}
	if s.d.Assocs[id2].DeviceID != "" || s.d.Assocs[id2].UserID != "user-cert-a" || len(s.d.Assocs[id2].AccountIDs) != 0 {
		t.Errorf("sentinel-device assoc prune mismatch: %+v", s.d.Assocs[id2])
	}
	if got := s.UsersOn(id2); len(got) != 0 {
		t.Errorf("UsersOn(sentinel-device assoc) = %v, want empty", got)
	}
	if got := s.UsersOn(idClean); len(got) != 1 || got[0] != "user-clean" {
		t.Errorf("UsersOn(clean assoc) = %v, want [user-clean]", got)
	}
	if _, ok := s.d.AccountUsers["acct-poison"]; ok {
		t.Error("sentinel AccountUsers survived prune")
	}
	if s.d.AccountUsers["acct-real"] != "user-real" {
		t.Error("real AccountUsers was removed")
	}
}

func TestHealStaleAssocUsersAndLinkNSAAfterFederation(t *testing.T) {
	s := newPenneStore()
	now := time.Now()
	const certID = "cert-48fe8aa35603f381"
	const preFed = "bde1931780c2c19b"
	const realUser = "d7052e8f3396bbbe"
	const acctID = "1000000000510e1de1a4abc71a3d31be"

	assocID, pw := s.Register("dev1", certID, "", now)
	s.BindConsole(certID, preFed)
	_, ticket, err := s.IssueTicket(assocID, pw, now, time.Hour)
	if err != nil {
		t.Fatalf("issue ticket: %v", err)
	}
	if rec, err := s.ValidateTicket(ticket, "dev1", now); err != nil || rec.UserID != preFed {
		t.Fatalf("pre-fed ticket = %+v err=%v, want user %s", rec, err, preFed)
	}

	// Federation rebinds the profile and calls LinkNSA: assoc.UserID, ByUser,
	// and live tickets must all migrate from the stale pre-fed user.
	s.NoteAccount(assocID, acctID, preFed)
	s.BindAccount(acctID, realUser)
	s.LinkNSA(assocID, realUser, now)

	if got := s.AssocByID(assocID).UserID; got != realUser {
		t.Fatalf("assoc.UserID = %q, want %q", got, realUser)
	}
	if got := s.AssocIDForUser(realUser); got != assocID {
		t.Fatalf("ByUser[%s] = %q, want %q", realUser, got, assocID)
	}
	if rec, err := s.ValidateTicket(ticket, "dev1", now); err != nil || rec.UserID != realUser {
		t.Fatalf("post-LinkNSA ticket = %+v err=%v, want user %s", rec, err, realUser)
	}

	// Multi-profile safety: linking a second profile on the same console must
	// not clobber assoc.UserID while the first user still owns a profile on it.
	const secondAcct = "1000000000510e1de1a4abc71a3d31bf"
	const secondUser = "d41c1198b1d5d7dc"
	s.NoteAccount(assocID, secondAcct, "")
	s.BindAccount(secondAcct, secondUser)
	s.LinkNSA(assocID, secondUser, now)
	if got := s.AssocByID(assocID).UserID; got != realUser {
		t.Fatalf("multi-profile LinkNSA clobbered assoc.UserID = %q, want %q", got, realUser)
	}

	// Startup migration heals pre-existing stale associations and tickets.
	legacyID, legacyPw := s.Register("dev2", "old-prefed-user", "", now)
	_, legacyTicket, _ := s.IssueTicket(legacyID, legacyPw, now, time.Hour)
	s.d.Assocs[legacyID].NsaID = "real-user-2"
	s.d.Assocs[legacyID].AccountIDs = []string{"10000000000000000000000000000002"}
	s.d.AccountUsers["10000000000000000000000000000002"] = "real-user-2"

	healedAssocs, healedTickets := s.d.healStaleAssocUsers()
	if healedAssocs != 1 || len(healedTickets) != 1 {
		t.Fatalf("healStaleAssocUsers = (%d, %d), want (1, 1)", healedAssocs, len(healedTickets))
	}
	if got := s.AssocByID(legacyID).UserID; got != "real-user-2" {
		t.Fatalf("healed assoc.UserID = %q, want real-user-2", got)
	}
	if rec, err := s.ValidateTicket(legacyTicket, "dev2", now); err != nil || rec.UserID != "real-user-2" {
		t.Fatalf("healed ticket = %+v err=%v, want real-user-2", rec, err)
	}
}

func TestPruneContaminatedAssocs(t *testing.T) {
	s := newPenneStore()
	now := time.Now()
	badID, badPw := s.Register("dev-bad", "u-bad", "", now)
	_, _, _ = s.IssueTicket(badID, badPw, now, time.Hour)
	_, _ = s.NotificationToken(badID, badPw, "u-bad", "dev-bad", now)
	for i := 0; i < maxAccountsPerConsoleAssoc+1; i++ {
		s.d.Assocs[badID].AccountIDs = append(s.d.Assocs[badID].AccountIDs, fmt.Sprintf("%032x", i+1))
	}
	goodID, goodPw := s.Register("dev-good", "u-good", "", now)
	_, goodTicket, _ := s.IssueTicket(goodID, goodPw, now, time.Hour)
	s.d.Assocs[goodID].AccountIDs = []string{"000000000000000000000000000000aa"}

	removed, rmTickets, rmTokens := s.d.pruneContaminatedAssocs(now)
	if removed != 1 || len(rmTickets) != 1 || len(rmTokens) != 1 {
		t.Fatalf("pruneContaminatedAssocs = (%d, %d, %d), want (1, 1, 1)", removed, len(rmTickets), len(rmTokens))
	}
	// Tombstoned association blocks Adopt and login_tickets while allowing
	// POST /v1/penne_ids rotation (HasPasswordAssoc == false).
	if s.AssocIfLive(badID) != nil {
		t.Fatal("contaminated assoc is still live after tombstone")
	}
	if s.HasPasswordAssoc(badID) {
		t.Fatal("tombstoned assoc still reports HasPasswordAssoc=true")
	}
	if _, ok := s.Adopt(badID, badPw, "dev-other", "u-other", now); ok {
		t.Fatal("Adopt re-adopted a tombstoned contaminated assoc")
	}
	if _, err := s.CheckAssoc(badID, badPw, now); err == nil {
		t.Fatal("CheckAssoc accepted a tombstoned contaminated assoc")
	}
	if removed2, _, _ := s.d.pruneContaminatedAssocs(now); removed2 != 0 {
		t.Fatalf("second pruneContaminatedAssocs = %d, want 0", removed2)
	}
	if _, err := s.ValidateTicket(goodTicket, "dev-good", now); err != nil {
		t.Fatalf("clean assoc ticket broken: %v", err)
	}
}

func TestMarkDeliveredIsIdempotent(t *testing.T) {
	s := newPenneStore()
	now := time.Now()
	s.Submit(PenneDelivery{ID: "ev-idem", UserID: "u1", Kind: "presence_updated"}, now)
	s.MarkDelivered("u1", "ev-idem", now)
	s.MarkDelivered("u1", "ev-idem", now)
	if got := s.delivered.Load(); got != 1 {
		t.Fatalf("delivered counter = %d, want 1", got)
	}
}
