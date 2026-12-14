package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/openpak/nx-common/nxapi"

	"nx-penne/internal/penne"
)

// An answer the console is blocking on goes out before anything queued, and
// is dropped rather than sent late: a late Ack is compared against the next
// request's string and aborts npns.
func TestAckTakesThePriorityPathAndIsNeverQueued(t *testing.T) {
	sess := &penneSession{prio: make(chan []byte, 1), send: make(chan penneOutbound, 4)}
	sess.ack("topic.subscription")
	sess.ack("aaaaaaaaaaaa0001/cccccccccccc0001") // would be late: dropped
	if len(sess.prio) != 1 {
		t.Fatalf("priority queue holds %d answers, want exactly the first", len(sess.prio))
	}
	if len(sess.send) != 0 {
		t.Fatalf("an answer was queued behind the notifications: %d", len(sess.send))
	}
	env, err := penne.DecodeEnvelope(<-sess.prio)
	if err != nil || env.Type() != penne.TypeAck {
		t.Fatalf("not an Ack: %v %v", env.TypeName(), err)
	}
	payload, _ := env.Payload()
	if got, _ := payload.String(0); got != "topic.subscription" {
		t.Fatalf("ack names %q", got)
	}
	sess.ack("") // nothing to answer
	if len(sess.prio) != 0 {
		t.Fatal("an empty name was answered")
	}
}

func buildPowerStateFrame(state string) []byte {
	b := penne.NewBuilder(64 + len(state))
	s := b.CreateString(state)
	b.StartTable(1)
	b.PrependUOffsetSlot(0, s)
	payload := b.EndTable()
	return b.FinishEnvelope(penne.TypePowerState, payload)
}

func buildDAPresenceFrame(device, user string, stateByte uint8, appID string) []byte {
	doc := fmt.Sprintf(`{"self":{},"favoriteFriends":{},"friends":{"appField":"{}","appInfo:appId":%q,"appInfo:acdIndex":0,"appInfo:presenceGroupId":%q},"foaf":{},"everyone":{}}`, appID, appID)
	b := penne.NewBuilder(256 + len(doc))
	docOff := b.CreateString(doc)
	b.StartTable(3)
	b.PrependU8Slot(2, 0)
	b.PrependUOffsetSlot(1, docOff)
	b.PrependU8Slot(0, stateByte)
	inner := b.EndTable()

	devOff := b.CreateString(device)
	userOff := b.CreateString(user)
	b.StartTable(3)
	b.PrependUOffsetSlot(2, inner)
	b.PrependUOffsetSlot(1, userOff)
	b.PrependUOffsetSlot(0, devOff)
	payload := b.EndTable()
	return b.FinishEnvelope(penne.TypeDAPresence, payload)
}

func frontlineDialWithHeaders(t *testing.T, ts *httptest.Server, ticket string, headers map[string]string, hello []byte) (*http.Response, io.WriteCloser, *penne.FrameReader) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL, pr)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Host = "fro-3.hac.lp1.penne.srv.nintendo.net"
	req.Header.Set("Authorization", "Bearer "+ticket)
	req.Header.Set("User-Agent", "NintendoSDK Firmware/22.5.0 (platform:NX; did:"+frontlineDevice+"; eid:lp1)")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if hello != nil {
		go pw.Write(hello) //nolint:errcheck -- test: reader side fails loudly
	}
	res, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { res.Body.Close() })
	return res, pw, penne.NewFrameReader(res.Body, penne.MaxFrameSize)
}

func expectAck(t *testing.T, fr *penne.FrameReader, want string) {
	t.Helper()
	frame, err := fr.Next()
	if err != nil {
		t.Fatalf("read ack %q: %v", want, err)
	}
	env, err := penne.DecodeEnvelope(frame)
	if err != nil {
		t.Fatalf("decode ack %q: %v", want, err)
	}
	if env.Type() != penne.TypeAck {
		t.Fatalf("frame = %s, want Ack(%q)", env.TypeName(), want)
	}
	payload, _ := env.Payload()
	if got, _ := payload.String(0); got != want {
		t.Fatalf("ack = %q, want %q", got, want)
	}
}

// A real Switch uses the bidirectional chunked frontlineStream path; it must
// periodically renew published presence so quiet games do not lapse every 120 s
// into fragmented play sessions.
func TestFrontlineStreamRenewsPresenceWhileAwake(t *testing.T) {
	prev := frontlineKeepalive
	frontlineKeepalive = 20 * time.Millisecond
	t.Cleanup(func() { frontlineKeepalive = prev })

	s, ticket := liveServer(t)
	withPresenceWorker(s)
	c := testCore(s)
	const user, dev, appID = "aaaaaaaaaaaa0001", "cccccccccccc0001", "01006f8002326000"
	c.users[user] = &nxapi.User{ID: user}

	ts := httptest.NewServer(s)
	defer ts.Close()

	hello := penne.AppendFrame(nil, buildDAPresenceFrame(dev, user, 2, appID))
	res, pw, fr := frontlineDialWithHeaders(t, ts, ticket, map[string]string{"X-Power-State": "awake"}, hello)
	defer pw.Close()
	if res.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", res.StatusCode)
	}
	expectGreeting(t, fr)
	expectAck(t, fr, user+"/"+dev)

	eventually(t, "initial presence and periodic stream renewals", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		if len(c.presence) != 1 || c.presence[0].AppID != appID || c.presence[0].State != "ONLINE" {
			return false
		}
		pairRenewals := 0
		for _, r := range c.renewals {
			if r.UserID == user && r.Device == dev {
				pairRenewals++
			}
		}
		return pairRenewals >= 2
	})
}

// PowerState("Sleep") must end live presence, suppress renewals and suspended-game
// DAPresence publishes while still Acking every request frame, and PowerState("Awake")
// must restore presence if the console wakes on the same stream.
func TestFrontlineStreamPowerStateSleepEndsAndSuppressesPresence(t *testing.T) {
	prev := frontlineKeepalive
	frontlineKeepalive = 25 * time.Millisecond
	t.Cleanup(func() { frontlineKeepalive = prev })

	s, ticket := liveServer(t)
	withPresenceWorker(s)
	c := testCore(s)
	const user, dev, appID = "aaaaaaaaaaaa0001", "cccccccccccc0001", "0100152000022000"
	c.users[user] = &nxapi.User{ID: user}

	ts := httptest.NewServer(s)
	defer ts.Close()

	hello := penne.AppendFrame(nil, buildDAPresenceFrame(dev, user, 2, appID))
	res, pw, fr := frontlineDialWithHeaders(t, ts, ticket, map[string]string{"X-Power-State": "awake"}, hello)
	defer pw.Close()
	if res.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", res.StatusCode)
	}
	expectGreeting(t, fr)
	expectAck(t, fr, user+"/"+dev)

	eventually(t, "awake presence reaches core", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return len(c.presence) == 1 && c.presence[0].State == "ONLINE"
	})

	if _, err := pw.Write(penne.AppendFrame(nil, buildPowerStateFrame("Sleep"))); err != nil {
		t.Fatalf("write Sleep: %v", err)
	}
	expectAck(t, fr, "Sleep")

	eventually(t, "sleep marks device offline", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return len(c.presence) == 2 && c.presence[1].State == "OFFLINE" && c.presence[1].UserID == user && c.presence[1].Device == dev
	})

	// While asleep, another DAPresence for the suspended game must still be Acked
	// (else the console aborts) but must not be forwarded to the core.
	if _, err := pw.Write(penne.AppendFrame(nil, buildDAPresenceFrame(dev, user, 2, appID))); err != nil {
		t.Fatalf("write asleep DAPresence: %v", err)
	}
	expectAck(t, fr, user+"/"+dev)

	c.mu.Lock()
	renewalsBefore := len(c.renewals)
	c.mu.Unlock()
	time.Sleep(80 * time.Millisecond)
	c.mu.Lock()
	renewalsAfter := len(c.renewals)
	presenceCount := len(c.presence)
	c.mu.Unlock()
	if presenceCount != 2 {
		t.Fatalf("asleep DAPresence reached core: got %d presence reports, want 2", presenceCount)
	}
	if renewalsAfter != renewalsBefore {
		t.Fatalf("asleep session renewed presence: %d -> %d", renewalsBefore, renewalsAfter)
	}

	// Waking on the same connection restores the suspended game's presence.
	if _, err := pw.Write(penne.AppendFrame(nil, buildPowerStateFrame("Awake"))); err != nil {
		t.Fatalf("write Awake: %v", err)
	}
	expectAck(t, fr, "Awake")
	eventually(t, "wake restores presence", func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return len(c.presence) == 3 && c.presence[2].State == "ONLINE" && c.presence[2].AppID == appID
	})
}

// A Switch reconnecting in sleep mode sends X-Power-State: sleep and immediately
// republishes DAPresence for any suspended game. Those frames must be Acked and
// suppressed so overnight sleep reconnects never create phantom play sessions.
func TestFrontlineStreamXPowerStateSleepSuppressesFromConnect(t *testing.T) {
	prev := frontlineKeepalive
	frontlineKeepalive = 20 * time.Millisecond
	t.Cleanup(func() { frontlineKeepalive = prev })

	s, ticket := liveServer(t)
	withPresenceWorker(s)
	c := testCore(s)
	const user, dev, appID = "aaaaaaaaaaaa0001", "cccccccccccc0001", "0100c2500fc20000"
	c.users[user] = &nxapi.User{ID: user}

	ts := httptest.NewServer(s)
	defer ts.Close()

	hello := penne.AppendFrame(nil, buildDAPresenceFrame(dev, user, 2, appID))
	res, pw, fr := frontlineDialWithHeaders(t, ts, ticket, map[string]string{"X-Power-State": "sleep"}, hello)
	defer pw.Close()
	if res.StatusCode != 200 {
		t.Fatalf("status = %d, want 200", res.StatusCode)
	}
	expectGreeting(t, fr)
	expectAck(t, fr, user+"/"+dev)

	time.Sleep(80 * time.Millisecond)
	c.mu.Lock()
	gotPresence := len(c.presence)
	gotRenewals := len(c.renewals)
	c.mu.Unlock()
	if gotPresence != 0 || gotRenewals != 0 {
		t.Fatalf("sleeping reconnect leaked presence=%d renewals=%d, want 0/0", gotPresence, gotRenewals)
	}
}
