# Protocol: nx-penne

It owns Penne's hostnames and state:

- **god** (`god.hac.lp1.penne.srv.nintendo.net`): registrations (`/v1/penne_ids`), notification
  tokens, NSA links, revocation;
- **val** (`val.hac[.lp1].penne.srv.nintendo.net`): the frontline lookup and login tickets;
- **fro-** (`fro-3.hac.lp1.penne.srv.nintendo.net`): the persistent frontline, one connection
  per console, carrying FlatBuffers frames both ways (hijacked HTTP/1.1, see
  `penne_conn.go`): sync, subscriptions, DAPresence, acks, and the notifications;
- Postgres table `penne_state` (was `$NX_DATA/penne.json`): registrations, tickets, subscriptions and the delivery outbox.

The identity core (nx-baas) decides what to tell whom — friend events, presence fan-out,
invitations, news, bans, parental-control pushes — and submits it through the penne API
below; this service persists, delivers, retries and deduplicates it. Protocol and delivery
notes: [`docs/`](.).

## Who talks to it

The penne API on the internal listener (`X-Internal-Key`, strict), contract in nx-common
`nxapi` and nx-baas `docs/service-split.md`:

| route | caller |
|---|---|
| `GET /internal/penne/registrations/{penne_id}` | nx-shop (pushmo `/p/`) |
| `POST /internal/penne/consoles` | nx-baas (`/1.0.0/login`, NA token refresh) |
| `POST /internal/penne/push-channels` | nx-baas (`/1.0.0/push_channels`) |
| `POST /internal/penne/notifications` | nx-baas (friend events, presence, invitations) |
| `POST /internal/penne/topic-messages` | nx-baas (news push) |
| `POST /internal/penne/token-bindings` | nx-baas (olsc token upload) |
| `POST /internal/penne/users/{id}/close` | nx-baas (a ban) |
| `POST /internal/penne/device-messages` | nx-pctl (setting changed) |

And it asks nx-baas (`ident.go`): an account's lock for the frontline, a viewer's
online-notification preference, and it hands over the presence a console publishes
(DAPresence) and its lease renewals, in order, without making the frontline wait.
Both frontline shapes (`frontlineStream` and `frontlineHeldOpen`) periodically renew
published presence while the console is awake. When a console reports sleep mode
(`X-Power-State: sleep` on connect or an inbound `PowerState` `uint16(1)` Sleep frame;
`0`/omitted is Awake), the frontline acknowledges `PowerState` with `"Sleep"` / `"Awake"`,
still acknowledges every other request frame immediately, marks published
devices `OFFLINE` on sleep transition, stops renewing, and suppresses non-`OFFLINE`
`DAPresence` frames until Awake (or a fresh awake connection) so suspended games
do not accrue play sessions overnight. With the core away, a frontline still connects
(lock unknown) and alerts are allowed.

Non-unique sentinel device identities (`openpak-device` from certless `dauth` fallbacks and
all-zero `did` values from blanked PRODINFO User-Agents) are ignored by `Register`,
`BindConsole`, `Adopt`, `ConsoleAssoc`, `ResolveUser`, `AssocForDevice`, and `AssocIDForUser`
so unrelated consoles can never collide onto one Penne registration or cross-contaminate
`nx-shop` `pushmo` lookups; any previously persisted sentinel entries (and the `AccountIDs`
lists on associations previously linked to a shared sentinel) as well as legacy shared
associations with more than 16 accumulated `AccountIDs` are permanently tombstoned (revoked
and passwordless) on startup along with deleting their tickets and tokens so `Adopt` cannot
re-adopt them and affected consoles rotate to clean per-console registrations.

Registrations and live login tickets still bound to a device certificate or pre-federation
account are healed automatically on `BindConsole`, `LinkNSA`, frontline session open, and
startup (`healStaleAssocUsers`), and periodic keepalives renew presence for every linked
profile on the console (`UsersOn(penneID)`). On real Switch streams (`X-System-Version`),
outbound `PutRecord` notifications wait for `SyncComplete` (or the first steady-state frame)
before dispatch, `SubscribeTopic` is acknowledged prior to Postgres persistence, superseded
sessions for the same `penneID` are evicted on `attach`, bidirectional streams cancel on
uplink `EOF`, and delivery settlement targets the event's recipient user directly.
