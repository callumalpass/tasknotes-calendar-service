# Google provider readiness checklist

Implementation and fake-provider tests may proceed without live credentials. An isolated LAB Worker
and empty D1 database are deployed for `https://tasknotes-calendar-lab.callumalpass.workers.dev`,
but its public trigger is disabled between supervised acceptance runs. The Google Calendar API, LAB
Web OAuth client, consent configuration, listed test user, and Wrangler-held secret are configured
in the dedicated `tasknotes-calendar-lab` Google Cloud project. A supervised live-provider
acceptance run of the read slice passed on 2026-09-08:

- a Web application OAuth client dedicated to LAB;
- the exact callback URI
  `https://tasknotes-calendar-lab.callumalpass.workers.dev/oauth/google/callback`;
- OAuth consent branding, homepage, privacy policy, terms, and authorized domains;
- `openid email profile` for sign-in;
- the then read-only Calendar scope for explicit connection;
- listed test users while the project remains in Testing;
- a client secret installed only through Wrangler secret storage.

The run completed separate Google identity and Calendar grants, discovered live calendars, read and
normalized a bounded live event range, exercised concurrent stable identifiers, disconnected the
provider, deleted the account, and verified that only the keyed deletion fence remained. No event
contents or provider event identifiers were persisted. The LAB public and preview routes were then
disabled.

ADR 0005 replaced that scope with `calendar.events` (sensitive) and `calendar.calendarlist.readonly`
(non-sensitive), and both are on the LAB consent screen. A supervised run on 2026-11-06 passed
sign-in confirmation, connect over an old-scope grant, discovery and paged reads across 13 calendars
with nothing omitted, the change feed, event create, replay, patch, delete, conflict, boundary-kind
and cross-zone writes, recurring series edits, a second device reusing the grant, rate limiting,
disconnect, and account deletion. It left no test events.

Still unproven live: deleting one recurring instance with a current `etag`, Workspace `hd`
callbacks, and one unexplained `sync_reset_required` (410) from a change read after a burst of
edits, which did not recur when each edit was followed by a change read.

## Production

The production project `tasknotes-calendar-prod` holds the client for
`https://calendar.tasknotes.dev/oauth/google/callback`, with the same scopes on its consent screen.
`calendar.events` is sensitive and `calendar.calendarlist.readonly` is non-sensitive. Google
approved data-access verification for `calendar.events` on 2026-11-12, after a resubmission that
added data protection disclosures to the [privacy policy](https://tasknotes.dev/privacy/). The app
is published, so sign-in is not limited to listed test users. Verification approves the current
consent screen: adding a scope or changing the consent screen configuration needs a new verification
request.

The staging client for `https://calendar-staging.tasknotes.dev/oauth/google/callback` is a second
client in the LAB project, which remains in Testing.

The TaskNotes web app has used production since 2026-11-08, and the Obsidian plugin since 5.0.0 on
2026-11-18. Production sessions come from web, iOS, Android and Obsidian clients, so one backend Web
OAuth client serves all of them.

Settled by verification and production use:

- `calendar.events` and `calendar.calendarlist.readonly` cover every shipped endpoint.
- `calendar.events` is sensitive, not restricted, so it needs verification but no CASA security
  assessment.
- Google's verification review accepted the privacy policy, including its data protection
  disclosures.
- Production refresh tokens outlast Testing's seven-day expiry: accounts created before 2026-11-16
  were still active on 2026-11-30, and 1 of 540 connections needed reconnecting.
- Google's usage tiers leave production's limits unchanged. Google moved Calendar to Standard and
  Scaled usage tiers on 2026-11-24 and throttles projects at Standard limits from 2027-04-01.
  Standard for the Calendar REST API is 10,000 requests a minute per project and 600 a minute per
  user, with no daily cap or charge, the same as the production project's quota. In the week to
  2026-11-30 the busiest minute had 77 requests, and `Events.List` made 96% of calls. Scaled is
  needed only to raise those limits.

Still open:

- Workspace `hd` callbacks and Workspace admin restrictions, which no live run has exercised.
- Provider revocation semantics when a person removes TaskNotes from their Google account.

## Reading production usage

Google quota limits come from the Service Usage consumer quota metrics for
`calendar-json.googleapis.com` in `tasknotes-calendar-prod`, and request counts from the Cloud
Monitoring metric `serviceruntime.googleapis.com/api/request_count` filtered on that service.
Adoption comes from aggregate queries against the production D1 database, for example:

```bash
pnpm exec wrangler d1 execute tasknotes-calendar-production --env production --remote \
  --command "SELECT client_kind, COUNT(DISTINCT principal_id) FROM device_sessions GROUP BY 1"
```

D1 timestamps are Unix seconds. `principals.last_active_at` advances whenever a session is used,
including a client's background refresh, so it measures connected clients rather than people viewing
a calendar. Query aggregates only, never rows that identify a person.

Never treat seven-day Testing-mode refresh-token expiry as production behavior. Never work around
provider verification by using a personal client registration in a public build.
