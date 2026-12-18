# http-pot

HTTP honeypot in Rust (axum). It serves convincing fake login portals and bait files, records every
request and every submitted credential in Postgres, and wastes as much of a bot's time and resources
as it can.

## Run

Every push to `main` is tested, built and pushed to `ghcr.io/umyeshihello/http-pot`
(`latest`, `YYYY.MM.DD-N`, `sha-xxxxxxx`) and published as a GitHub release.

```sh
cp .env.example .env          # set POSTGRES_PASSWORD (and tune knobs)
docker compose pull && docker compose up -d   # use the prebuilt image
# or: docker compose up -d --build            # build from source
# app on 127.0.0.1:8080, db internal-only
docker compose --profile tunnel up -d   # + cloudflared, once TUNNEL_TOKEN is set
```

Stats: `docker compose exec -T db psql -U pot pot < queries/stats.sql`
Local smoke test: `python3 scripts/attack-sim.py http://127.0.0.1:8080`

## What bots get

| Thing | Where | What it does |
|---|---|---|
| Fake SSO login | `/`, `/login`, `/admin`, `/owa`, `/vpn`, ... | Corporate "Northwind Logistics" sign-in page. POSTs are logged, answered after a realistic 0.6–2.5 s auth delay with "Incorrect password", sometimes "account locked", and 8% of the time a fake *success* that redirects into the maze. |
| WordPress / phpMyAdmin logins | `/wp-login.php`, `/wp-admin*`, `*phpmyadmin*`, `/pma*` | Same idea, with portal-accurate field names (`log`/`pwd`, `pma_username`/`pma_password`). |
| Credential capture anywhere | any POST | Any POST body (urlencoded or JSON) with a password-like field is saved to `credentials`, e.g. `/api/login` or `/xmlrpc.php`. |
| Bait files with honeytokens | `/.env`, `/.git/config`, `wp-config*`, `/.aws/credentials`, `phpinfo.php`, `*.sql`, `*.bak` | Realistic fake secrets. If a planted credential is later typed into a login form, the row gets `canary_hit = true`. Touching bait flags the IP. |
| Gzip bomb | bait paths, `BOMB_PROBABILITY` of the time, only if the client sent `Accept-Encoding: gzip` | 10 MiB on the wire inflates to 10 GiB. Built once at startup (~1 min). |
| Drip tarpit | any path, `TARPIT_PROBABILITY` (25%; 60% once flagged) | `200 OK`, then an endless document trickled out a few bytes every 1–10 s (sometimes 1 byte/s), staying under typical idle timeouts. Variants are endless HTML babble, an endless JSON user list (APIs) and an endless "Index of /backup" listing (bait/trap paths). Capped at `TARPIT_MAX_SECS` (15 min). |
| Silent hang | 20% of tarpits | No response at all for 60–95 s, then a 504. That stays under Cloudflare's 100 s origin timeout. |
| robots.txt traps | `/robots.txt` → `/internal/`, `/admin-backup/`, `/db-dumps/`, ... | Only rule-breaking crawlers visit `Disallow` paths, and doing so flags the IP. |
| Infinite link maze | `/m/*`, `/sitemap.xml`, trap paths, unknown paths | Deterministic fake "internal wiki" pages, each linking to 20–40 more, served slowly (5–30 s). Same idea as Nepenthes/iocaine. |
| Redirect chains | `/r/*`, some unknown paths | 302 → 302 → … with 0.5–3 s per hop. |
| Fake 200s and latency | unknown paths | Mix of Apache 404s, fake 200s (vuln-scanner false positives) and 0–1.5 s jitter on everything. |
| Old-LAMP disguise | every response | `Server: Apache/2.4.41 (Ubuntu)`, `X-Powered-By: PHP/7.4.3`, `PHPSESSID` cookies. |

Held connections are capped (`TARPIT_MAX_CONCURRENT`, default 4096) so the pot can't exhaust itself.
When a held connection ends, `held_secs` and `held_bytes` record how much bot time was wasted.

## Data

- `requests`: IP (from `CF-Connecting-IP` when `TRUST_PROXY_HEADERS=true`), country (`CF-IPCountry`),
  method/path/query, all headers (jsonb), body (16 KiB cap), tactic served, flagged, held_secs/bytes.
- `credentials`: portal, username, password, full form (jsonb), user agent, `canary_hit`.

## Cloudflare notes

- Point the tunnel's public hostname at `http://app:8080` (service name inside the compose network).
- Turn **off** Bot Fight Mode and set Security Level low for the honeypot hostname, or Cloudflare eats
  the interesting traffic before it arrives.
- The real client IP comes from `CF-Connecting-IP`. Only trust proxy headers when the app is reachable
  through the tunnel alone (it is published on 127.0.0.1 only).
- Cloudflare may re-encode or cap compressed responses, so the gzip bomb is less reliable through the
  tunnel than direct. Tarpits work fine because the drip interval stays below Cloudflare's 100 s idle timeout.

## Safety

The app container is read-only, runs as a non-root user with all capabilities dropped and a 768 MiB
memory limit, and executes nothing it receives. Postgres sits on an internal-only network. Every secret
in the bait files is fake.
