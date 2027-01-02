# Changelog: nx-penne

## Unreleased

- Switch friends presence & Penne frontline reliability (`openpak/prds#905`):
  - Heal stale pre-federation `assoc.UserID` and `penne_tickets.UserID` entries on `BindConsole`, `LinkNSA` (binding the profile account before `LinkNSA`), `sessionUser`, and startup migration (`healStaleAssocUsers`), persisting updated tickets to `penne_tickets`, and renew presence for every linked user in `UsersOn(sess.penneID)` (skipping `cert-...` IDs) so consoles do not lapse to offline or flood `presence for unknown user` 404s.
  - Prune legacy shared/contaminated associations carrying more than 16 `account_ids` (and delete their tickets/tokens) on startup (`pruneContaminatedAssocs`), and target `penneMarkDelivered` / `penneMarkFailed` to the delivery's actual recipient user instead of looping over all `UsersOn(sess.penneID)`, eliminating multi-hundred-query `penneStore.mu` stalls and duplicate `penne_delivered` writes.
  - Hold outbound `PutRecord` notifications on real console streams (`X-System-Version`) until `SyncComplete` (or the first steady-state frame) arrives so notifications cannot abort `npns` in sync state, acknowledge `SubscribeTopic` before persisting to Postgres, evict superseded sessions for the same `penneID` on `attach`, and cancel bidirectional streams on uplink `EOF`.
- Isolate and prune shared sentinel device identities (`openpak/prds#707`): ignore `openpak-device` and all-zero blanked-PRODINFO `did` values in `deviceIDFromUA`, `Register`, `NoteAccount`, `BindConsole`, `Adopt`, `ConsoleAssoc`, `ResolveUser`, `AssocForDevice`, and `AssocIDForUser`, and automatically prune any legacy sentinel entries (including `AccountIDs` on associations previously linked to a shared sentinel) from `penne_state` on startup so unrelated consoles cannot cross-link accounts or inherit each other's `pushmo` tasks.

## v0.3.7 — 2026-12-18

- Decode inbound `PowerState` (`0x0e`) payload field 0 as a `uint16` enum (`0`/omitted = `"Awake"`, `1` = `"Sleep"`, matching Horizon `npns`) instead of a string, so real Switch consoles receive `Ack("Awake")` / `Ack("Sleep")` and sleep suppression actually engages on sleep transitions (`openpak/prds#611`).
- Log `asleep=<bool>` on frontline open (`X-Power-State`).

## v0.3.6 — 2026-12-17

- Normalize high-churn Penne sections (`penne_tickets`, `penne_tokens`, `penne_outbox`, `penne_delivered`) out of the monolithic `penne_state` (`id=1`) JSONB document with automatic one-time migration on startup, and stop `Sweep()` from writing to Postgres when nothing expired or changed (eliminates continuous multi-MB TOAST rewrites and autovacuum I/O churn).

## v0.3.5 — 2026-12-14

- Handle termination during service restarts. Allow active requests up to six seconds to finish. Long-lived connections can close at the deadline.

## 0.3.4 - 2026-12-14

- Bidirectional `frontlineStream` connections now run the presence-renewal ticker (and renew on awake open) so real Switch consoles do not lose their 120 s presence lease every two minutes into fragmented play sessions (`openpak/prds#388`).
- Respect console sleep power state (`X-Power-State: sleep` header and `PowerState` `"Sleep"`/`"Awake"` frames): entering sleep immediately sends `OFFLINE` for published `(user, device)` pairs and halts renewals; `DAPresence` frames received while asleep are still immediately Acked so `npns` stays healthy, while non-`OFFLINE` presence is suppressed until `"Awake"` restores it.

## 0.3.0 - 2026-11-04

- Account erasure (card #120): `DELETE /internal/accounts/{account_id}/data` with `Authorization: Bearer $ACCOUNT_ERASE_KEY` on the internal listener (`NX_API_ADDR`, default `:20070`, container network; console hosts never reach it). Unset key = 503, bad key = 401, non-UUID = 400. Reply `{"service":"nx-penne","rows":N}`, one `account erased` log line.
- The OpenPak account is mapped to its BAAS user id through nx-baas's identity API (read-only, `NX_CORE_URL`). Erased from `penne_state`: push registrations (and their device/user/console/profile mappings), notification tokens, frontline tickets, topic subscriptions, push channels, the delivery outbox, the delivered-event window and the in-memory record store. The document is written on a copy and swapped in only after the write succeeded; a failed write deletes nothing.
- Kept: nothing of that account. Console device ids are not account data and only lose their pointer to the erased registration.

## 0.2.1 - 2026-11-03

- Every HTTP request now writes one access line to stderr: `http <method> <host> <path> -> <status> <ms>ms ua=...` (shared `nx-common/httplog`, vendored; ids in the path are tagged). The query string, headers and bodies are never logged. `/healthz` is skipped. The vendored copy now matches `vendor/modules.txt`.

## 0.2.0 - 2026-11-03

- The Penne state (registrations, tokens, login tickets, subscriptions, push channels, delivery outbox, delivered ids) now lives in Postgres (table `penne_state`, small pool of 2) instead of `$NX_DATA/penne.json`. `NX_PENNE_DATABASE_URL` is required; the service refuses to start without it and there is no memory fallback.
- On the first start against an empty database the old `penne.json` is imported once (counts are logged); the file is left in place.
- Removed the `NX_PENNE_IMPORT` nx-baas file import and its mount.
