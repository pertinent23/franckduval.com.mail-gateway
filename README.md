# Mail Gateway

Mail Gateway is a stateless Go mail protocol gateway and external mailbox synchronization engine. It exposes **SMTP**, **SMTP Submission / SMTPS**, **IMAP / IMAPS**, **POP3 / POP3S**, and an internal **HTTP API**.

It has two complementary operating modes:

1. **Multi-tenant Hosted Domain Subscriptions (`/v1/subscriptions`)**: Mail Gateway stores no mailboxes or message bodies. Incoming SMTP mail, outgoing SMTP submissions, IMAP/POP3 sessions, and user authentication are dynamically routed by regular expression on the email address to HTTP webhook endpoints owned by your backend services.
2. **External Mailbox Observers (`/v1/observers`)**: Mail Gateway acts as a managed IMAP (`IDLE`) or POP3 polling client plus external SMTP relay on behalf of existing third-party mailboxes (Gmail, Outlook, iCloud, custom IMAP/POP3 providers). Credentials are encrypted at rest with AES-256-GCM (`OBSERVER_CREDENTIALS_KEY`), while Mail Gateway emits mailbox sync events and executes on-demand async operations back to your service.

It also provides a unified `POST /v1/send` API that delivers mail through either a matching active Observer's external SMTP server, **OCI Email Delivery SMTP (`STARTTLS` on port `587`)**, or the signed **OCI Email Delivery HTTP API (`SubmitEmail` / `SubmitRawEmail`)**—with full multi-recipient (`To`/`Cc`/`Bcc`), MIME attachment (regular and inline `cid:`), and raw RFC 5322 passthrough support.

---

## Table of contents

- [Architecture](#architecture)
- [Protocol Listeners & Ports](#protocol-listeners--ports)
- [Requirements](#requirements)
- [Run Locally](#run-locally)
- [Configuration](#configuration)
  - [Environment Variables](#environment-variables)
  - [Automatic TLS (Cloudflare DNS-01 & Let's Encrypt)](#automatic-tls-cloudflare-dns-01--lets-encrypt)
  - [Recommended DNS Records](#recommended-dns-records)
  - [Mail Client Setup (Gmail, Outlook, Thunderbird, Apple Mail)](#mail-client-setup-gmail-outlook-thunderbird-apple-mail)
- [HTTP API Reference](#http-api-reference)
  - [Endpoint Summary](#endpoint-summary)
  - [Subscription Management (`/v1/subscriptions`)](#subscription-management-v1subscriptions)
  - [External Mailbox Observers (`/v1/observers`)](#external-mailbox-observers-v1observers)
  - [Outbound Email API (`POST /v1/send`)](#outbound-email-api-post-v1send)
- [Subscriber Callback Contracts](#subscriber-callback-contracts)
  - [1. Authentication Callback (`auth_url`)](#1-authentication-callback-auth_url)
  - [2. SMTP Inbound Delivery (`inbound_url`)](#2-smtp-inbound-delivery-inbound_url)
  - [3. SMTP Outbound Submission (`outbound_url`)](#3-smtp-outbound-submission-outbound_url)
  - [4. IMAP Mailbox Operations (`mailbox_url`)](#4-imap-mailbox-operations-mailbox_url)
  - [5. POP3 Mailbox Operations (`mailbox_url`)](#5-pop3-mailbox-operations-mailbox_url)
- [Observability, Logging & Healthchecks](#observability-logging--healthchecks)
- [Build, Test & Code Quality](#build-test--code-quality)
- [Docker Compose & Docker Swarm Deployment](#docker-compose--docker-swarm-deployment)
- [Security Boundaries & Checklist](#security-boundaries--checklist)
- [Project Layout](#project-layout)

---

## Architecture

```text
───────────────────────── Hosted Domain Mode (Subscriptions) ─────────────────────────

External MTA ──────SMTP :25 (+STARTTLS)──────────> Mail Gateway ──POST DELIVER──────> subscriber inbound_url

Mail Client ───────SMTP :587 (STARTTLS) / :465───> Mail Gateway
                                                     ├── POST AUTHENTICATE ─────────> subscriber auth_url
                                                     └── POST SEND ─────────────────> subscriber outbound_url

Mail Client ───────IMAP :143 (STARTTLS) / :993───> Mail Gateway
Mail Client ───────POP3 :110 (STLS)     / :995───> Mail Gateway
                                                     ├── POST AUTHENTICATE ─────────> subscriber auth_url
                                                     └── POST mailbox operation ────> subscriber mailbox_url

──────────────────────── External Mailbox Mode (Observers) ───────────────────────────

Gmail / Outlook / External Mail Server <──IMAP IDLE / POP3 Poll── Mail Gateway
                                                                    ├── POST OBSERVER_STATE ──> service_url
                                                                    └── POST events/results ──> mailbox_url

──────────────────────────── Unified Outbound Send API ─────────────────────────────────

Internal Service ──POST /v1/send──> Mail Gateway
                                      ├── If From matches active Observer ──> External SMTP (PLAIN / XOAUTH2)
                                      └── Otherwise ──> OCI Email Delivery (SMTP :587 STARTTLS or HTTP SDK)
```

### Key Architectural Properties

- **Stateless Mail Proxying for Subscriptions**: Subscriptions are kept in `SUBSCRIPTIONS_FILE` (`subscriptions.json`). Incoming messages, IMAP folders, and POP3 spools are never stored on disk by the gateway.
- **Regex Routing & RFC 5321 Normalization**: When multiple subscriptions match an address, the **earliest registered subscription wins**. Email domains are normalized case-insensitively and across IDNA/Punycode vs. Unicode forms before matching (with a lowercase local-part fallback for mobile clients that auto-capitalize usernames). There is no hard cap on subscription count.
- **Persistent Encrypted Observer State**: Observers store connection endpoints, sync cursors (`UIDValidity`/`LastUID` for IMAP, `UIDLs` list for POP3), and **AES-256-GCM encrypted credentials** in `OBSERVERS_FILE` (`0600` atomic writes). Message bodies and attachments are never persisted to disk.
- **25 MiB Protocol Limit**: Inbound SMTP (`:25`), SMTP Submission (`:587`/`:465`), IMAP `APPEND`, and `/v1/send` attachments enforce a 25 MiB raw/attachment ceiling.

---

## Protocol Listeners & Ports

| Protocol | Default Host Port | Docker Container Port | Encryption | Auth Mechanism | Notes |
|---|---:|---:|---|---|---|
| **SMTP Inbound** | `:25` | `:2525` | Optional `STARTTLS` | Disabled (no `AUTH`) | Receives inbound mail from external MTAs; rejects >25 MiB with `552 5.3.4`; supports `SMTPUTF8` |
| **SMTP Submission** | `:587` | `:2587` | Mandatory `STARTTLS` | `PLAIN`, `LOGIN` (over TLS) | Disabled if TLS is unconfigured; requires subscription with `outbound_url` |
| **SMTPS** | `:465` | `:2465` | Implicit TLS 1.2+ | `PLAIN`, `LOGIN` | Disabled if TLS is unconfigured; 15s TLS handshake protection |
| **IMAP** | `:143` | `:2143` | `STARTTLS` | `LOGIN`, SASL `PLAIN` | When TLS is configured, login before `STARTTLS` fails with `[PRIVACYREQUIRED]` |
| **IMAPS** | `:993` | `:2993` | Implicit TLS 1.2+ | `LOGIN`, SASL `PLAIN` | Disabled if TLS is unconfigured; advertises `UIDPLUS`, `ESEARCH`, `LIST-EXTENDED`, `LIST-STATUS`, `SPECIAL-USE`, `CHILDREN`, `STATUS=SIZE`, `BINARY`, `LITERAL+`, `APPENDLIMIT` |
| **POP3** | `:110` | `:2110` | `STLS` | `USER` / `PASS` | When TLS is configured, `PASS` before `STLS` fails with `-ERR TLS required`; rejects pipelining during `STLS`; clears pre-TLS `USER` state |
| **POP3S** | `:995` | `:2995` | Implicit TLS 1.2+ | `USER` / `PASS` | Disabled if TLS is unconfigured; supports `CAPA`, `UIDL`, `TOP`, `RETR`, `DELE`, `RSET`, `STAT`, `NOOP`, `QUIT` |
| **HTTP API** | `:8080` | `:8080` | Plain HTTP (internal network only) | None (network-isolated) | Never publish to the Internet |

---

## Requirements

- **Go** `1.26.8` or compatible later release (when building/running outside Docker)
- **TLS Certificate/Key** (`TLS_CERT_FILE` + `TLS_KEY_FILE`) **or** a **Cloudflare API Token** (`DNS_API_FILE`) if SMTPS, IMAPS, POP3S, SMTP Submission (`:587`), `STARTTLS`, or `STLS` are needed
- **32-byte Encryption Key** (`OBSERVER_CREDENTIALS_KEY`, e.g. `openssl rand -base64 32`) when using External Mailbox Observers with stored credentials
- **OCI Email Delivery** SMTP credentials or API signing key + pre-approved sender (when sending outbound mail via OCI — Mail Gateway uses only OCI data-plane submission APIs and never creates or modifies Approved Senders)
- **Docker** (with Swarm initialized for Swarm stack overlays) if deploying containers

---

## Run Locally

TLS is optional for local development. Provide either a certificate/key pair (`TLS_CERT_FILE` + `TLS_KEY_FILE`) or `DNS_API_FILE` to enable `:587`, `:465`, `:993`, `:995`, `STARTTLS`, and `STLS`. Without either TLS source, secure listeners are skipped, cleartext auth is permitted on `:143` and `:110`, and a startup warning is logged.

For local unprivileged testing with existing certificates and encrypted observers:

```sh
export TLS_CERT_FILE="$PWD/certs/server.crt"
export TLS_KEY_FILE="$PWD/certs/server.key"
export SUBSCRIPTIONS_FILE="$PWD/subscriptions.json"
export OBSERVERS_FILE="$PWD/observers.json"
export OBSERVER_CREDENTIALS_KEY="$(openssl rand -base64 32)"
export HTTP_API_ADDR=":8080"
export SMTP_ADDR=":2525"
export SMTP_SUBMISSION_ADDR=":2587"
export SMTPS_ADDR=":2465"
export IMAP_ADDR=":2143"
export IMAPS_ADDR=":2993"
export POP3_ADDR=":2110"
export POP3S_ADDR=":2995"
export SMTP_DOMAIN="mail.example.com"
export GIN_MODE=release

go run ./cmd/mail-gateway
```

Alternatively, copy `.env.example` to `.env`, customize it, and use the `Makefile`:

```sh
cp .env.example .env
set -a
. ./.env
set +a
make run
```

**Startup validation rules**:
- Supplying only `TLS_CERT_FILE` or only `TLS_KEY_FILE` fails immediately at startup.
- Invalid certificates/keys, malformed `SUBSCRIPTIONS_FILE`/`OBSERVERS_FILE`, stored observer credentials without `OBSERVER_CREDENTIALS_KEY`, or invalid `OBSERVER_CREDENTIALS_KEY` length (`!= 32` decoded bytes) fail startup cleanly.
- Missing or 0-byte `subscriptions.json` / `observers.json` files initialize empty registries and are created atomically (`0600`) on first write.

---

## Configuration

### Environment Variables

| Environment variable | Default | Docker default | Description |
|---|---|---|---|
| `TLS_CERT_FILE` | unset | `/run/secrets/tls.crt` | Path to PEM TLS certificate |
| `TLS_KEY_FILE` | unset | `/run/secrets/tls.key` | Path to PEM TLS private key |
| `DNS_API_FILE` | unset | unset (`/run/secrets/cloudflare_dns_api_token` in CF overlay) | File containing a Cloudflare API token for automatic Let's Encrypt DNS-01 TLS |
| `TLS_CERT_DIR` | `certs` | `/var/lib/mail-gateway/certs` | Persistent directory for ACME account JSON, certs, and private keys (`0700`) |
| `ACME_EMAIL` | unset | `${ACME_EMAIL:-}` | Optional contact email for Let's Encrypt account registration |
| `ACME_DIRECTORY_URL` | Let's Encrypt production | `${ACME_DIRECTORY_URL:-}` | Optional ACME CA directory URL (set Let's Encrypt staging URL for tests) |
| `SUBSCRIPTIONS_FILE` | `subscriptions.json` | `/var/lib/mail-gateway/subscriptions.json` | Atomic JSON persistence path for subscriptions |
| `OBSERVERS_FILE` | `observers.json` | `/var/lib/mail-gateway/observers.json` (recommended) | Atomic JSON persistence path for observers, sync cursors, and encrypted secrets |
| `OBSERVER_CREDENTIALS_KEY` | unset | unset | Base64-encoded 32-byte AES-256-GCM key for observer `password`/`access_token` |
| `HTTP_API_ADDR` | `:8080` | `:8080` | Internal HTTP API bind address |
| `SUBSCRIPTION_API_ADDR` | — | — | Legacy fallback env var used if `HTTP_API_ADDR` is unset |
| `SMTP_ADDR` | `:25` | `:2525` | Inbound MTA SMTP (+ `STARTTLS`) listener address |
| `SMTP_SUBMISSION_ADDR` | `:587` | `:2587` | Authenticated SMTP Submission (`STARTTLS`) listener address |
| `SMTPS_ADDR` | `:465` | `:2465` | Authenticated SMTPS (implicit TLS) listener address |
| `IMAP_ADDR` | `:143` | `:2143` | IMAP (+ `STARTTLS`) listener address |
| `IMAPS_ADDR` | `:993` | `:2993` | IMAPS (implicit TLS) listener address |
| `POP3_ADDR` | `:110` | `:2110` | POP3 (+ `STLS`) listener address |
| `POP3S_ADDR` | `:995` | `:2995` | POP3S (implicit TLS) listener address |
| `SMTP_DOMAIN` | `mail-gateway` | `mail-gateway` | ESMTP `220` greeting hostname (set public FQDN like `mail.example.com` in production) |
| `SMTP_MAX_CONNS` | `128` | `128` | Max concurrent connections per SMTP, Submission, and SMTPS listener (`netutil.LimitListener`) |
| `MAIL_MAX_CONNS` | `512` | `512` | Max concurrent connections per IMAP, IMAPS, POP3, and POP3S listener |
| `GIN_MODE` | `release` | `release` | Gin HTTP framework logging mode (`release`, `debug`, `test`) |

### Automatic TLS (Cloudflare DNS-01 & Let's Encrypt)

When `DNS_API_FILE` is set:
- At startup, every existing subscription pattern must identify **one fixed literal email domain** (`^...$`, e.g., `^[^@]+@example\.com$`, optionally `(?i)`).
- On `POST /v1/subscriptions` and `PUT /v1/subscriptions/{id}`, Mail Gateway calls `EnsureCertificate(domain)` **before persisting the change**.
- It requests a **SAN certificate covering both `<domain>` and `*.<domain>`** (so `mail.<domain>`, `smtp.<domain>`, `imap.<domain>`, `pop.<domain>`, `pop3.<domain>` all validate cleanly), falling back to `<domain>` alone only if the ACME CA disallows wildcards.
- On `PUT` or `DELETE /v1/subscriptions/{id}`, `RetainDomains` evicts cached certificates for domains no longer referenced by any active subscription.
- Certificates are checked daily (`24h` ticker) and renewed whenever `NotAfter` is within **30 days**. If renewal transiently fails while the existing certificate is still unexpired, Mail Gateway logs the error and continues serving the valid certificate.
- Switching `ACME_DIRECTORY_URL` (for example from Let's Encrypt Staging to Production) automatically re-registers the ACME account and replaces staging certificates because `ca_dir_url` is stored alongside the account and certificate state.
- **Required Cloudflare API Token permissions**: `Zone: DNS: Edit` and `Zone: Zone: Read` on each managed domain zone. Keep `DNS_API_FILE` readable at runtime for renewals.
- **Important DNS-01 proxy rule**: Mail protocols (`25`, `465`, `587`, `143`, `993`, `110`, `995`) are TCP protocols that Cloudflare's orange-cloud proxy does **not** forward. All mail DNS records must be set to **DNS only**.

### Recommended DNS Records

Assuming your server public IP is `<SERVER_IP>` and your domain is `example.com`:

| Type | Name | Target / Value | Priority | Proxy | Purpose |
|---|---|---|---:|---|---|
| `A` | `mail.example.com` | `<SERVER_IP>` | — | **DNS only** | Primary mail server host (also set `SMTP_DOMAIN=mail.example.com`) |
| `MX` | `example.com` | `mail.example.com` | `10` | DNS only | Routes inbound Internet SMTP to port `25` |
| `CNAME` | `smtp.example.com` | `mail.example.com` | — | **DNS only** | Standard SMTP host alias (`*.example.com` SAN covers it) |
| `CNAME` | `imap.example.com` | `mail.example.com` | — | **DNS only** | Standard IMAP host alias |
| `CNAME` | `pop.example.com` | `mail.example.com` | — | **DNS only** | Standard POP3 host alias |
| `SRV` | `_imaps._tcp.example.com` | `1 993 mail.example.com` | `0` | DNS only | RFC 6186 IMAPS auto-discovery |
| `SRV` | `_pop3s._tcp.example.com` | `1 995 mail.example.com` | `10` | DNS only | RFC 6186 POP3S auto-discovery |
| `SRV` | `_submissions._tcp.example.com` | `1 465 mail.example.com` | `0` | DNS only | RFC 8314 SMTPS auto-discovery |
| `SRV` | `_submission._tcp.example.com` | `1 587 mail.example.com` | `10` | DNS only | RFC 6186 SMTP Submission auto-discovery |
| `TXT` | `example.com` | `v=spf1 include:eu.rp.oracleemaildelivery.com ~all` | — | DNS only | OCI SPF authorization (use your OCI region's include) |
| `CNAME` | `<selector>._domainkey.example.com` | `<oci-dkim-target>` | — | DNS only | OCI DKIM signing record |

> **Tip (`mail.example.com` Reverse DNS / PTR)**: If sending directly, ensure PTR aligns; when relaying through OCI Email Delivery, OCI handles outbound MX/PTR/DKIM reputation.

### Mail Client Setup (Gmail, Outlook, Thunderbird, Apple Mail)

- **Username**: Always enter the **full email address** (e.g., `contact@example.com`).
- **Incoming Mail**:
  - **IMAP (recommended for Gmail App, Thunderbird, Outlook, Apple Mail)**: Server `imap.example.com` (or `mail.example.com`), Port **`993` (`SSL/TLS`)** or Port **`143` (`STARTTLS`)**.
  - **POP3 (Gmail Web *"Check mail from other accounts"*)**: Server `pop.example.com` (or `mail.example.com`), Port **`995` (`SSL/TLS` checked)** — Gmail Web POP3 does not negotiate `STLS` on port `110`.
- **Outgoing Mail (*Gmail "Send mail as"*, Mobile Apps, Desktop Clients)**:
  - Server `smtp.example.com` (or `mail.example.com`), Port **`465` (`SSL/TLS`)** or Port **`587` (`TLS / STARTTLS`)**.
  - Ensure your subscription defines `outbound_url`, and your `auth_url` accepts `"protocol": "smtp"` in addition to `"imap"` and `"pop3"`.
  - If using Gmail Web *"Send mail as"*, Gmail does not `APPEND` sent copies to IMAP `Sent` automatically—have your subscriber `outbound_url` archive sent messages into the `Sent` folder (deduplicating on `Message-ID` so mobile clients that also send IMAP `APPEND` do not create duplicates).

---

## HTTP API Reference

The internal HTTP API (`HTTP_API_ADDR`, default `:8080`) intentionally has **no bearer-token authentication** because it is designed to run exclusively on a private Docker overlay / internal VPC network. **Never expose port `8080` to the public Internet.**

All JSON endpoints enforce:
- `DisallowUnknownFields()` (unknown JSON keys fail with `400 Bad Request`)
- Exactly one JSON value per request body (trailing garbage or multiple objects are rejected with `400`)
- Explicit per-endpoint body size caps (`16 KiB`, `64 KiB`, or `36 MiB`)

### Endpoint Summary

| Method | Path | Max Body | Success Code | Purpose |
|---|---|---:|---:|---|
| `GET` | `/healthz` | — | `204` | Liveness check (`make` / Docker `HEALTHCHECK`) |
| `GET` | `/v1/subscriptions` | — | `200` | List all configured subscriptions |
| `POST` | `/v1/subscriptions` | `64 KiB` | `201` | Validate, provision TLS (if DNS-01 enabled), and register a subscription |
| `PUT` | `/v1/subscriptions/{id}` | `64 KiB` | `200` | Replace an existing subscription atomically (provisions new TLS cert & prunes unused domains) |
| `DELETE` | `/v1/subscriptions/{id}` | — | `204` | Delete a subscription and prune unused TLS certificates |
| `POST` | `/v1/send` | `36 MiB` | `200` | Send an email via active Observer SMTP or OCI Email Delivery |
| `GET` | `/v1/observers` | — | `200` | List configured external mailbox observers (without decrypted secrets) |
| `POST` | `/v1/observers` | `64 KiB` | `201` | Register an observer in `waiting_credentials` state and notify `service_url` |
| `GET` | `/v1/observers/{id}` | — | `200` | Read one observer's metadata, state, and sync cursors |
| `DELETE` | `/v1/observers/{id}` | — | `204` | Stop background worker and delete an observer |
| `PUT` | `/v1/observers/{id}/credentials` | `16 KiB` | `200` | Encrypt credentials, immediately test mailbox login, activate watcher, and notify `service_url` |
| `POST` | `/v1/observers/{id}/requests` | `16 KiB` | `202` | Enqueue an async `count`, `folders`, `list`, or `fetch` request (result delivered to `mailbox_url`) |

---

### Subscription Management (`/v1/subscriptions`)

#### Schema (`Subscription`)

| Field | Required | Description |
|---|---:|---|
| `id` | Yes | Unique identifier for the subscription |
| `pattern` | Yes | Go regular expression matched against email addresses (e.g. `^[^@]+@example\.com$`, optionally `(?i)`) |
| `inbound_url` | Yes | Absolute `http://` or `https://` URL (no embedded userinfo) receiving `DELIVER` callbacks |
| `outbound_url` | Optional | Absolute `http://` or `https://` URL enabling SMTP Submission (`:587`/`:465`) and receiving `SEND` callbacks |
| `auth_url` | Yes | Absolute `http://` or `https://` URL receiving `AUTHENTICATE` callbacks (`imap`, `pop3`, `smtp`) |
| `mailbox_url` | Yes | Absolute `http://` or `https://` URL receiving IMAP and POP3 operations |

#### Examples

Create a subscription:

```sh
curl -X POST http://127.0.0.1:8080/v1/subscriptions \
  -H 'Content-Type: application/json' \
  -d '{
    "id": "billing",
    "pattern": "^[^@]+@example\\.com$",
    "inbound_url": "http://billing.internal/mail/inbound",
    "outbound_url": "http://billing.internal/mail/outbound",
    "auth_url": "http://billing.internal/mail/auth",
    "mailbox_url": "http://billing.internal/mailbox"
  }'
```

Replace an existing subscription:

```sh
curl -X PUT http://127.0.0.1:8080/v1/subscriptions/billing \
  -H 'Content-Type: application/json' \
  -d '{
    "pattern": "^[^@]+@example\\.com$",
    "inbound_url": "http://billing.internal/mail/inbound",
    "outbound_url": "http://billing.internal/mail/outbound",
    "auth_url": "http://billing.internal/mail/auth",
    "mailbox_url": "http://billing.internal/mailbox"
  }'
```

- On `PUT /v1/subscriptions/{id}`, the URL path `id` is authoritative; if `id` is included in the JSON body, it must match `{id}`. Omitting `outbound_url` clears it (disabling SMTP submission for that subscription).
- **Regex pitfalls**: The pattern uses Go `regexp` syntax—`^*.@example\.com$` is invalid because `*` requires a preceding atom. Use `^[^@]+@example\.com$` (non-empty local part) or `^.*@example\.com$`.
- **Error codes**: `400` (validation error, invalid regex, non-fixed domain when DNS-01 is active, ID mismatch), `404` (`subscription ID not found` on `PUT`/`DELETE`), `409` (`subscription ID already exists` on `POST`), `502` (Cloudflare DNS-01 or ACME failure—nothing is saved), `500` (persistence error).

---

### External Mailbox Observers (`/v1/observers`)

An observer links an external third-party mailbox (IMAP or POP3 + external SMTP) to your backend service so Mail Gateway continuously monitors folders/messages and sends replies using the external provider's SMTP server.

#### Observer State Machine

```text
POST /v1/observers
       │ (persists config, sets empty cursors, async POST OBSERVER_STATE)
       ▼
[ waiting_credentials ] ◄──(created; NO background worker or network dial yet)
       │
       │ PUT /v1/observers/{id}/credentials
       │ (AES-256-GCM encrypt + live IMAP SELECT INBOX or POP3 STAT test)
       ├── Auth rejected (401) ───────► [ credentials_required ] ──(async OBSERVER_STATE)
       ├── Network/TLS error (502) ───► [ unavailable ]          ──(async OBSERVER_STATE)
       └── Test OK (200) ─────────────► [ active ]               ──(async OBSERVER_STATE + starts Watch worker)
                                             │
                                             ├── Watch auth fails / /v1/send SMTP auth fails ──► [ credentials_required ]
                                             └── Watch transport/callback retries exhausted  ──► [ unavailable ]
```

> Re-submitting valid credentials via `PUT /v1/observers/{id}/credentials` recovers an observer from `credentials_required` or `unavailable` back to `active` and restarts its background watcher.

#### Step 1: Create the Observer (`POST /v1/observers`)

What happens concretely on `POST /v1/observers`:
1. Validates the schema (ID characters, valid email, `protocol` = `imap` or `pop3`, `mailbox` & `smtp` endpoints, `service_url` & `mailbox_url`, and `poll_interval_seconds`). Any client-supplied `state`, `state_message`, `updated_at`, or `cursors` are stripped/reset.
2. Enforces uniqueness on both `id` and normalized `email` (`409 Conflict` if duplicated).
3. Persists the observer in `waiting_credentials` state to `OBSERVERS_FILE` (mode `0600`).
4. Asynchronously sends `OBSERVER_STATE` (`state: "waiting_credentials"`) to `service_url` (up to 4 HTTP attempts).
5. Returns `201 Created`. **No TCP/IMAP/POP3/SMTP connection is opened yet**, and no background `watch` worker runs until credentials are uploaded.

```sh
curl -X POST http://127.0.0.1:8080/v1/observers \
  -H 'Content-Type: application/json' \
  -d '{
    "id": "alice-gmail",
    "email": "alice@gmail.com",
    "protocol": "imap",
    "mailbox": {"host": "imap.gmail.com", "port": 993, "security": "implicit_tls"},
    "smtp": {"host": "smtp.gmail.com", "port": 465, "security": "implicit_tls"},
    "service_url": "https://mail-service.internal/observer-events",
    "mailbox_url": "https://mail-service.internal/mailbox-events"
  }'
```

**Endpoint & POP3 rules**:
- `security` must be `implicit_tls` or `starttls` (TLS 1.2+ enforced).
- For `protocol: "pop3"`, `poll_interval_seconds` is **required** and must be `10..86400`.
- For `protocol: "imap"`, `poll_interval_seconds` **must be omitted / `0`**.

#### Step 2: Upload & Verify Credentials (`PUT /v1/observers/{id}/credentials`)

Requires `OBSERVER_CREDENTIALS_KEY` (32 decoded bytes) to be configured on Mail Gateway. Supply `username` and **exactly one** of `password` (SASL `PLAIN` / POP3 `USER`+`PASS`) or `access_token` (`XOAUTH2`):

```sh
curl -X PUT http://127.0.0.1:8080/v1/observers/alice-gmail/credentials \
  -H 'Content-Type: application/json' \
  -d '{"username": "alice@gmail.com", "access_token": "provider-access-token"}'
```

- **Important**: Mail Gateway does **not** refresh OAuth2 `access_token` values. Your application should refresh tokens before expiry and push updated credentials via this endpoint (calling `PUT .../credentials` gracefully restarts the active watcher with the new secret).
- Encrypts the JSON payload with AES-256-GCM (random 12-byte nonce) before writing `encrypted_credentials` to disk.
- Runs a live connection test (IMAP authenticate + `SELECT INBOX` read-only, or POP3 authenticate + `STAT`).
- Returns `200 OK` (status `active`), `401 Unauthorized` (`credentials_required`), or `502 Bad Gateway` (`unavailable`).

#### Step 3: Submit Async Mailbox Operations (`POST /v1/observers/{id}/requests`)

The observer must be in `active` state (`409 Conflict` otherwise). `request_id` is echoed back verbatim in `REQUEST_RESULT` (it is a correlation ID, not a deduplication key). Immediately returns `202 Accepted`:

```sh
curl -X POST http://127.0.0.1:8080/v1/observers/alice-gmail/requests \
  -H 'Content-Type: application/json' \
  -d '{"request_id": "page-1", "operation": "list", "mailbox": "INBOX", "limit": 50}'
```

Immediate HTTP `202` response:

```json
{
  "accepted": true,
  "request_id": "page-1"
}
```

| Operation | Request Fields | Notes |
|---|---|---|
| `count` | `request_id`, `operation`, optional `mailbox` (defaults to `INBOX`) | IMAP `SELECT` `NumMessages` or POP3 `STAT` count |
| `folders` | `request_id`, `operation` | Sorted selectable IMAP folders; POP3 always returns `["INBOX"]` |
| `list` | `request_id`, `operation`, `mailbox`, `limit` (`1..100`), optional `cursor` | Paginated `MessageSummary` list, `next_cursor`, `has_more` |
| `fetch` | `request_id`, `operation`, `mailbox`, `message_id` | Downloads full raw RFC 5322 message (up to 64 MiB), base64-encoded as `content` |

**Pagination & `message_id` semantics**:
- Start `list` with no `cursor`. When `has_more: true`, pass `next_cursor` verbatim with the same `mailbox` and `limit`. Cursors are opaque base64url tokens.
- On POP3, if a cursor message was deleted between pages, `list` fails and pagination should restart without a cursor.
- On IMAP, `message_id` embeds `{mailbox, uid_validity, uid}`; if `UIDVALIDITY` rotates, `fetch` fails and your service should re-list the folder.

#### Observer Outbound Callbacks

All observer HTTP POST callbacks use `{"operation": "...", "data": {...}}`, disallow redirects, time out after 15 seconds, and retry up to **4 attempts** with exponential backoff (`250ms`, `500ms`, `1s`, `2s`). Any `2xx` status acknowledges receipt (response body is ignored).

##### A. Lifecycle State Callbacks (`service_url`)

Sent whenever an observer transitions state (`POST` with `operation: "OBSERVER_STATE"`):

```json
{
  "operation": "OBSERVER_STATE",
  "data": {
    "observer_id": "alice-gmail",
    "state": "active"
  }
}
```

On failure transitions (`credentials_required` or `unavailable`), `data.message` explains the reason without exposing secrets.

##### B. Sync Events (`mailbox_url`)

- **IMAP** performs initial discovery across all selectable folders (`LIST`), emitting `FOLDER_DISCOVERED` and batched `MESSAGE_CREATED` (`50` per fetch, updating persistent `UIDValidity`/`LastUID` cursors), then maintains an `IDLE` loop on `INBOX` with 30-second periodic re-syncs across all folders (emitting `FOLDER_DELETED` when folders vanish, plus `INBOX` `MESSAGE_DELETED` / `MESSAGE_FLAGS_CHANGED` unilateral updates).
- **POP3** polls every `poll_interval_seconds`, tracking `INBOX` `UIDL` sets and using `TOP <n> 0` for headers (gracefully falling back to ID + size if a POP3 server rejects `TOP`).

Example `MESSAGE_CREATED` callback:

```json
{
  "operation": "MESSAGE_CREATED",
  "data": {
    "event_id": "YWxpY2UtZ21haWw6...",
    "observer_id": "alice-gmail",
    "event_type": "MESSAGE_CREATED",
    "initial_sync": true,
    "mailbox": "INBOX",
    "uid": 105,
    "uid_validity": 3051026902,
    "occurred_at": "2026-12-15T12:00:00Z",
    "message": {
      "id": "eyJtYWlsYm94IjoiSU5CT1gi...",
      "mailbox": "INBOX",
      "uid_validity": 3051026902,
      "uid": 105,
      "from": ["sender@example.com"],
      "to": ["alice@gmail.com"],
      "subject": "Welcome",
      "internal_date": "2026-12-15T11:58:00Z",
      "size": 4812,
      "flags": ["\\Seen"],
      "has_attachments": false
    }
  }
}
```

Supported `event_type` values: `FOLDER_DISCOVERED`, `FOLDER_DELETED`, `MESSAGE_CREATED`, `MESSAGE_DELETED`, `MESSAGE_FLAGS_CHANGED`.

##### C. Async Operation Results (`mailbox_url`)

Top-level `"operation"` is always `"REQUEST_RESULT"`; `"data.operation"` is `"count"`, `"folders"`, `"list"`, or `"fetch"`:

```json
{
  "operation": "REQUEST_RESULT",
  "data": {
    "observer_id": "alice-gmail",
    "request_id": "count-inbox-1",
    "operation": "count",
    "success": true,
    "result": {
      "count": 42
    }
  }
}
```

Failure payload (`success: false`):

```json
{
  "operation": "REQUEST_RESULT",
  "data": {
    "observer_id": "alice-gmail",
    "request_id": "fetch-message-1",
    "operation": "fetch",
    "success": false,
    "error": "message not found"
  }
}
```

> **Note on zero counts / empty arrays**: Go `omitempty` omits zero `count`, `has_more: false`, or empty `messages`/`folders` inside `result`. On `"success": true`, interpret a missing `"count"` inside `"result": {}` as `0`.

#### Sending via an Observer's External SMTP (`RoutingSender`)

When `POST /v1/send` receives a request whose `data.from` email address matches a configured Observer (`alice@gmail.com` or `"Alice <alice@gmail.com>"`):
1. If that observer's state is not `active`, `/v1/send` fails immediately with `502` (`"sender observer is not active"`).
2. Otherwise, Mail Gateway delivers the message using the observer's `smtp` endpoint (`implicit_tls` or `starttls`) and decrypted credentials (`PLAIN` or `XOAUTH2`).
3. If the remote SMTP server rejects authentication, the observer is transitioned to `credentials_required` and `OBSERVER_STATE` is posted to `service_url`.
4. **No fallback to OCI occurs** when `from` matches an observer.

---

### Outbound Email API (`POST /v1/send`)

Accepts up to a `36 MiB` JSON body with a `60s` delivery timeout.

#### Message Fields (`data`)

| Field | Mode | Type | Required | Rules & Behavior |
|---|---|---|---:|---|
| `from` | All | `string` | Yes | Single RFC 5322 address (`user@domain` or `"Name <user@domain>"`); checked against active Observers first |
| `to` | All | `string` or `[]string` | At least 1 recipient across `to`+`cc`+`bcc` | Supports comma-separated strings and UTF-8 display names; **max 50 total recipients** across `to` + `cc` + `bcc` (duplicates across groups are deduplicated on the SMTP envelope) |
| `cc` | All | `string` or `[]string` | Optional | Carbon copy header + SMTP/OCI recipients (counted in the 50-recipient cap) |
| `bcc` | All | `string` or `[]string` | Optional | Blind carbon copy: **strictly envelope-only**, never written to any MIME header; counted in the 50-recipient cap |
| `reply_to` | Structured | `string` or `[]string` | Optional | Validated `Reply-To` address list |
| `subject` | Structured | `string` | Yes (structured) | Encoded as UTF-8 Q-encoding; line breaks/NUL rejected (`400`) |
| `text` | Structured | `string` | `text` or `html` required | `text/plain; charset=UTF-8`, `quoted-printable`, CRLF-normalized |
| `html` | Structured | `string` | `text` or `html` required | `text/html; charset=UTF-8`, `quoted-printable` (`multipart/alternative` if paired with `text`) |
| `date` | Structured | `string` | Optional | RFC 3339 or RFC 5322 timestamp (defaults to current UTC time) |
| `message_id` | Structured | `string` | Optional | RFC 5322 `<local@domain>` token (auto-generated scoped to `from` domain if omitted) |
| `in_reply_to` | Structured | `string` or `[]string` | Optional | Parent `<local@domain>` Message-IDs (space-separated tokens also split cleanly) |
| `references` | Structured | `string` or `[]string` | Optional | Thread `<local@domain>` Message-ID chain |
| `headers` | Structured | `map[string]string` | Optional | Custom headers (Q-encoded UTF-8, folded around 78 octets, max 998 octets). Injection (`\r`, `\n`, `\x00`) and reserved structural/DKIM headers rejected with `400` |
| `attachments` | Structured | `[]Attachment` | Optional | Multiple files; total raw attachment + body size bounded to **25 MiB** (`25 << 20` bytes) |
| `raw_message` | Raw | base64 `string` / `[]byte` | Mutual exclusion | Pre-built RFC 5322 message (up to **25 MiB**). Cannot be combined with `subject`, `text`, `html`, `reply_to`, `date`, `message_id`, `in_reply_to`, `references`, `headers`, or `attachments`. Bare `\n`/`\r` line endings are normalized to `\r\n`, and every line is verified `<= 998` octets |

#### `Attachment` Object Fields

| Field | Type | Required | Notes |
|---|---|---:|---|
| `filename` | `string` | Yes | Cannot contain `/`, `\`, `\r`, `\n`, `\x00`, `.` or `..` |
| `content` | base64 `string` | Yes | Non-empty binary payload; encoded on wire in 76-char RFC 2045 base64 lines |
| `content_type` | `string` | Optional | Validated MIME media type (e.g. `application/pdf`, `image/png`); auto-inferred from extension or bytes if omitted |
| `disposition` | `string` | Optional | `"attachment"` or `"inline"` (defaults to `"inline"` if `content_id` is set, else `"attachment"`) |
| `content_id` | `string` | Optional | Inline Content-ID (e.g. `"logo@example.com"`, automatically wrapped in `<...>`); builds nested `multipart/related` for `<img src="cid:...">` |

#### Reserved Custom Headers (Rejected in `data.headers`)

`From`, `Sender`, `To`, `Cc`, `Bcc`, `Reply-To`, `Subject`, `Date`, `Message-ID`, `In-Reply-To`, `References`, `MIME-Version`, `Content-Type`, `Content-Transfer-Encoding`, `Content-Disposition`, `Content-ID`, `DKIM-Signature`, `DomainKey-Signature`, `Received`, `Return-Path`. Use dedicated `data` fields instead.

#### Response Codes (`POST /v1/send`)

The response JSON contains **only** a `success` boolean (to avoid leaking upstream transport secrets or internal messages):

- `200 {"success": true}` — accepted by external Observer SMTP or OCI Email Delivery.
- `400 {"success": false}` — invalid JSON, validation error (missing recipients, >50 recipients, reserved/overlong headers, invalid attachment, non-OCI SMTP host, invalid OCI key).
- `502 {"success": false}` — upstream connection, authentication, timeout, or delivery failure (or inactive Observer sender).

#### OCI SMTP Transport (`method: "smtp"`)

Restricted to OCI Email Delivery endpoints matching `smtp.email.<region>.oci.oraclecloud.com` on port `587`, requiring `STARTTLS` (TLS 1.2+) and `AUTH PLAIN`. Automatically constructs `multipart/alternative`, `multipart/related`, or `multipart/mixed` MIME trees and folds all headers strictly within RFC 5321's 998-octet physical line limit:

```json
{
  "method": "smtp",
  "config": {
    "smtp": {
      "host": "smtp.email.eu-frankfurt-1.oci.oraclecloud.com",
      "port": 587,
      "username": "OCI SMTP username",
      "password": "OCI SMTP credential"
    }
  },
  "data": {
    "from": "Franck Duval <notifications@example.com>",
    "to": ["Alice <alice@example.net>", "bob@example.net"],
    "cc": ["team@example.net"],
    "bcc": ["audit@example.net"],
    "reply_to": "support@example.com",
    "subject": "Order #42 Confirmation",
    "text": "Plain-text content",
    "html": "<p>HTML content <img src=\"cid:logo@example.com\"></p>",
    "in_reply_to": "<prev-msg@example.net>",
    "references": ["<root-msg@example.net>", "<prev-msg@example.net>"],
    "headers": {
      "X-Entity-Ref-ID": "order-42",
      "List-Unsubscribe": "<mailto:unsubscribe@example.com>"
    },
    "attachments": [
      {
        "filename": "logo.png",
        "content_type": "image/png",
        "disposition": "inline",
        "content_id": "logo@example.com",
        "content": "iVBORw0KGgo..."
      },
      {
        "filename": "invoice.pdf",
        "content_type": "application/pdf",
        "content": "JVBERi0xLjQK..."
      }
    ]
  }
}
```

#### OCI HTTP Transport (`method: "http"`)

Uses the official OCI Go SDK `emaildataplane` service:
- Calls **`SubmitEmail`** for simple structured messages (`to`, `cc`, `bcc`, `reply_to`, `subject`, `text`, `html`, `in_reply_to`, `references`, custom `headers`) when no attachments, `raw_message`, custom `date`, or custom `message_id` are supplied.
- Automatically switches to **`SubmitRawEmail` (`message/rfc822`)** whenever `attachments`, `raw_message`, `date`, or `message_id` are present, preserving full MIME, inline CIDs, threading, and envelope `Bcc`.
- Never performs automatic retries to prevent duplicate deliveries on uncertain network errors, and uses a shared pooled HTTPS client (`checkRedirect` disabled).

```json
{
  "method": "http",
  "config": {
    "http": {
      "tenancy_ocid": "ocid1.tenancy.oc1..example",
      "user_ocid": "ocid1.user.oc1..example",
      "region": "eu-frankfurt-1",
      "fingerprint": "00:11:22:33:44:55:66:77",
      "private_key": "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----",
      "private_key_passphrase": "",
      "compartment_ocid": "ocid1.compartment.oc1..example"
    }
  },
  "data": {
    "from": "notifications@example.com",
    "to": "alice@example.net",
    "subject": "Hello",
    "text": "Plain-text content",
    "html": "<p>HTML content</p>",
    "attachments": [
      {
        "filename": "invoice.pdf",
        "content_type": "application/pdf",
        "content": "JVBERi0xLjQK..."
      }
    ]
  }
}
```

> Encode PEM newlines as `\n` in JSON. `private_key_passphrase` is required only if the private key is encrypted. `from` must match an Approved Sender pre-configured in `compartment_ocid`.

---

## Subscriber Callback Contracts

Every webhook call from Mail Gateway to a subscriber service is an HTTP `POST` with `Content-Type: application/json`, 30-second client timeout (`internal/backend`), **no HTTP redirect following**, and a 64 MiB response limit. All payloads share this two-field outer envelope:

```json
{
  "operation": "<OPERATION_NAME>",
  "data": { ... }
}
```

### 1. Authentication Callback (`auth_url`)

Triggered by IMAP (`LOGIN` / `AUTH PLAIN`), POP3 (`USER`+`PASS` verified atomically at `PASS` to prevent user enumeration), and SMTP Submission (`:587`/`:465` `AUTH PLAIN` / `AUTH LOGIN`):

```json
{
  "operation": "AUTHENTICATE",
  "data": {
    "protocol": "imap",
    "email": "alice@example.com",
    "username": "alice@example.com",
    "password": "secret"
  }
}
```

- `data.protocol`: `"imap"`, `"pop3"`, or `"smtp"`.
- **Expected Response**:
  - Accept: HTTP `200` with `{"authenticated": true}`.
  - Reject credentials: `{"authenticated": false}` or HTTP `401`/`403` (mapped to IMAP `[AUTHENTICATIONFAILED]`, POP3 `-ERR authentication failed`, SMTP `535 5.7.8`).
  - Temporary backend errors (e.g. `500`/`503`/timeout): mapped to SMTP `454 4.7.0` / IMAP temporary error.

### 2. SMTP Inbound Delivery (`inbound_url`)

Triggered once per unique accepted `RCPT TO` recipient when `DATA` finishes on port `:25`:

```json
{
  "operation": "DELIVER",
  "data": {
    "protocol": "smtp",
    "message_id": "a9c8f10d...",
    "sender": "sender@example.net",
    "recipient": "alice@example.com",
    "raw_message": "U3ViamVjdDogSGVsbG8NCg0K..."
  }
}
```

- `message_id`: Deterministic 128-bit hex SHA-256 digest of the canonicalized envelope sender + raw message bytes. Identical across all recipients in the same transaction and across remote MTA retries—subscribers should deduplicate by `(message_id, recipient)`.
- **Expected Response**:
  - Accept: HTTP `200` with `{"accepted": true}` → SMTP `250 2.0.0`.
  - Application reject: `{"accepted": false, "message": "reason"}` → SMTP `550 5.7.1 <sanitized reason>`.
  - Non-408/429 HTTP `4xx` → SMTP `550 5.7.1`; HTTP `408`/`429`/`5xx`/network error → SMTP `451 4.4.2` so the sending MTA retries.

### 3. SMTP Outbound Submission (`outbound_url`)

Triggered after authenticated `DATA` completes on `:587` or `:465`:

```json
{
  "operation": "SEND",
  "data": {
    "protocol": "smtp",
    "email": "alice@example.com",
    "message_id": "7b2e91f0...",
    "sender": "alice@example.com",
    "recipients": ["bob@example.net", "carol@example.org"],
    "raw_message": "U3ViamVjdDogSGVsbG8NCg0K..."
  }
}
```

- Enforces that the SASL `MAIL FROM` matches the authenticated address (IDN/case-normalized).
- **Expected Response**: HTTP `200` with `{"accepted": true}` (or `{"accepted": false, "message": "reason"}`). Same `550`/`451` status mapping as `DELIVER`.

### 4. IMAP Mailbox Operations (`mailbox_url`)

Every IMAP operation includes `"protocol": "imap"` and `"email": "<authenticated user>"` inside `data`.

**Standard Response Wrapper**:
- Success: HTTP `200` with `{"ok": true, "data": {...}}` (`data` may be omitted on void operations like `STORE`, `CREATE`, `DELETE`, `RENAME`, `SUBSCRIBE`, `UNSUBSCRIBE`, `APPEND`, `POLL`).
- Application Rejection: HTTP `200` with `{"ok": false, "error": "reason"}` → translated into IMAP `NO` with automatic RFC 5530 response codes:
  - `[TRYCREATE]` on `APPEND`/`COPY` when `error` mentions `"no such mailbox"`, `"not found"`, `"does not exist"`, `"nonexistent"`, or `"trycreate"`
  - `[ALREADYEXISTS]` on `CREATE`/`RENAME` when `error` mentions `"already exists"`
  - `[NONEXISTENT]` on other commands when `error` mentions missing mailbox
  - `[NOPERM]` when `error` mentions `"read-only"` or `"readonly"`
  - `[OVERQUOTA]` when `error` mentions `"quota"`

#### Operations Table

| Operation | Request `data` Fields | Response `data` Fields |
|---|---|---|
| `LIST` | `reference`, `patterns`, `options` (`select_subscribed`, `select_remote`, `select_recursive_match`, `select_special_use`, `return_subscribed`, `return_children`, `return_status`, `return_special_use`) | `mailboxes`: `[{name, delimiter, attributes, status}]` |
| `SELECT` | `mailbox`, `read_only` | `flags`, `permanent_flags`, `num_messages`, `first_unseen_seq_num`, `num_recent`, `uid_next`, `uid_validity`, `read_only` |
| `STATUS` | `mailbox`, `options` (`num_messages`, `num_recent`, `uid_next`, `uid_validity`, `num_unseen`, `num_deleted`, `size`, `append_limit`, `deleted_storage`, `highest_mod_seq`) | Same snake_case status fields; omitted pointers/zero UIDs are automatically normalized (`0` counts, `1` `uid_next`/`uid_validity`) |
| `CREATE`, `DELETE`, `SUBSCRIBE`, `UNSUBSCRIBE` | `mailbox` | Omitted (`ok: true`) |
| `RENAME` | `mailbox`, `new_name` | Omitted (`ok: true`) |
| `APPEND` | `mailbox`, `flags`, `internal_date`, `raw_message` (base64) | Optional `uid_validity`, `uid` (emits `[APPENDUID]` if non-zero) |
| `SEARCH` | `mailbox`, `criteria`, `options` (`return_min`, `return_max`, `return_all`, `return_count`, `return_save`), `uid` (`bool`) | `numbers` (`[]uint32` — **must be UIDs when `uid: true`, else sequence numbers**), optional `min`, `max`, `count` (computed from `numbers` if omitted), `mod_seq` |
| `FETCH` | `mailbox`, `number_set`, `uid`, `options` (`body_structure`, `envelope`, `flags`, `internal_date`, `rfc822_size`, `uid`, `body_section`, `binary_section`, `binary_section_size`, `mod_seq`, `changed_since`) | `messages`: `[{sequence_number, uid, flags, internal_date, rfc822_size, raw_message}]` |
| `STORE` | `mailbox`, `number_set`, `uid`, `operation` (`"set"`\|`"add"`\|`"delete"`), `silent`, `flags`, `unchanged_since` | Omitted (`ok: true`); for non-silent `STORE`, Mail Gateway automatically runs `FETCH` to emit untagged `FLAGS` |
| `COPY` | `mailbox`, `destination`, `number_set`, `uid` | Optional `uid_validity`, `source_uids`, `dest_uids` (emits `[COPYUID]` if complete) |
| `EXPUNGE` | `mailbox`, `uids` (optional UID set for `UID EXPUNGE`) | `sequence_numbers` (`[]uint32` of expunged 1-based sequence numbers) |
| `POLL` | `mailbox`, `allow_expunge` | `updates`: `[{type, sequence_number, uid, flags, count}]` (`type` is `expunge`, `flags`, `exists`, `recent`, or `mailbox_flags`) |

#### Important Subscriber Implementation Notes for IMAP Clients (Gmail, Thunderbird, Apple Mail)

- **Always include `\\Sent`, `\\Trash`, `\\Drafts` in `LIST.mailboxes[].attributes`** when applicable so clients know which folder holds Sent mail / Trash (`SPECIAL-USE`).
- **`SEARCH` with `criteria.seq_num` & `uid: true`**: Modern clients routinely issue `UID SEARCH 1:6 NOT DELETED` or `UID SEARCH 1:* SINCE ...`. That sets `data.uid = true` **and** populates `criteria.seq_num = ["1:*"]` or `["1:6"]`. Handle sequence ranges (`A:B`, `A:*`, comma-lists) against 1-based message positions sorted by UID, while returning UIDs in `numbers` because `data.uid == true`.
- **`SEARCH` date criteria**: Unset date bounds (`since`, `before`, `sent_since`, `sent_before`) are omitted from JSON rather than sent as `0001-01-01`.
- **`FETCH` `raw_message`**: Mail Gateway parses `raw_message` to generate `ENVELOPE`, `BODYSTRUCTURE` (with empty-multipart crash protection), and partial/MIME sections (`BODY.PEEK[...]`, `BINARY[...]`). Always populate `raw_message` when envelope, body structure, or body sections are requested, and use CRLF (bare LF is also normalized automatically).

### 5. POP3 Mailbox Operations (`mailbox_url`)

Every POP3 operation includes `"protocol": "pop3"` and `"email": "<authenticated user>"` inside `data`:

| Operation | Request `data` Fields | Response `data` Fields |
|---|---|---|
| `STAT` | None | `count` (`int`), `size` (`int64`) |
| `LIST`, `UIDL` | Optional `id` (`int`, 1-based) | `messages`: `[{id, uid, size}]` |
| `RETR` | `id` (`int`) | `message`: `{id, uid, size, raw}` (`raw` is base64 RFC 5322) |
| `TOP` | `id` (`int`), `lines` (`int`) | `message`: `{id, uid, size, raw}` (headers + CRLF + first `lines` body lines) |
| `RSET`, `NOOP` | None | Omitted (`ok: true`) |
| `QUIT` | `deleted_ids` (`[]int`, sorted 1-based IDs) | Omitted (`ok: true`) — **atomic commit of `DELE` marks** |

- `DELE` is session-local in Mail Gateway: it verifies existence via `LIST`, adjusts `STAT`/`LIST`/`UIDL`/`RETR`/`TOP` responses within the session, restores them on `RSET` (or disconnect without `QUIT`), and commits them all together on `QUIT`.
- `RETR` and `TOP` streams apply RFC 1939 dot-stuffing automatically; UIDs containing whitespace or control bytes are sanitized to `"-"`.

---

## Observability, Logging & Healthchecks

### Structured Wire & Protocol Logs

All protocol listeners write sanitized command/response traces to stdout/stderr with monotonically increasing per-connection IDs, peer/local endpoints, TLS status, and strict **credential & message-body redaction**:

```text
[SMTP #1 198.51.100.10:49102] session opened (local=":2525" helo="mail.sender.net" tls=true)
[SMTP #1 198.51.100.10:49102] C: MAIL FROM:<sender@sender.net> -> S: 250 2.0.0 OK
[SMTP #1 198.51.100.10:49102] C: RCPT TO:<alice@example.com> -> S: 250 2.0.0 OK
[SMTP #1 198.51.100.10:49102] C: DATA (2410 bytes, from="sender@sender.net", rcpts=[alice@example.com]) -> S: 250 2.0.0 OK: queued (msg_id="8f12c4...")

[SMTP-SUB #3 209.85.220.65:39104] C: AUTH PLAIN user="alice@example.com" [REDACTED] -> S: 235 2.0.0 Authentication succeeded (sub="main")
[IMAP #12 209.85.220.41:48212] C: LOGIN "alice@example.com" [REDACTED] -> S: OK Logged in (sub="main" tls=true)
[IMAP #12 209.85.220.41:48212] C: UID SEARCH mailbox="INBOX" return=(ALL) criteria={"seq_num":["1:*"]} -> S: OK UID SEARCH completed (matches=6 set="1:6" count=6 min=1 max=6)
[POP3 #4 209.85.220.41:55100] C: PASS [REDACTED] -> S: +OK authentication successful
```

- Passwords (`PASS`, `LOGIN`, `AUTH PLAIN`, `AUTH LOGIN`, `XOAUTH2`) and raw message payloads are **never** logged.
- Auth failures log safe high-level diagnostics (e.g., `no matching subscription`, `subscription missing outbound_url`, `rejected by subscriber auth_url`).

### Healthcheck

- HTTP endpoint: `GET /healthz` returns `204 No Content`.
- Binary flag: `mail-gateway -healthcheck` probes `http://127.0.0.1:<port>/healthz` derived from `HTTP_API_ADDR` (used by the Docker `HEALTHCHECK` every 30s).

---

## Build, Test & Code Quality

Available `Makefile` targets:

| Target | Command | Description |
|---|---|---|
| `make fmt` | `go fmt ./...` | Format all Go sources |
| `make vet` | `go vet ./...` | Run static analysis checks |
| `make test` | `go test -race ./...` | Run full unit and integration suite across all 10 packages with the race detector enabled |
| `make build` | `go build -trimpath -o bin/mail-gateway ./cmd/mail-gateway` | Compile stripped standalone binary |
| `make run` | `go run ./cmd/mail-gateway` | Start locally on unprivileged ports (`2525`, `2587`, `2465`, `2143`, `2993`, `2110`, `2995`, `8080`) |
| `make tidy` | `go mod tidy` | Synchronize `go.mod` and `go.sum` |
| `make docker-build` | `docker build -t $(IMAGE) -t $(LOCAL_IMAGE) .` | Build multi-stage Alpine container image |
| `make publish` | `docker buildx build --platform linux/arm64 --push` | Build and push multi-arch/ARM64 release image to GHCR |
| `make clean` | `rm -f bin/mail-gateway coverage.out` | Clean build artifacts |

Direct equivalents: `gofmt -w cmd internal && go vet ./... && go test -race -count=1 ./...`.

---

## Docker Compose & Docker Swarm Deployment

Build locally:

```sh
make docker-build
```

The Dockerfile produces a minimal non-root (`UID/GID 10001`) `alpine:3.23` image exposing `2525 2587 2465 2143 2993 2110 2995 8080` and running `/usr/local/bin/mail-gateway -healthcheck`.

### 1. Base Swarm Stack (Ports 25, 587, 143, 110 + Private HTTP API)

```sh
docker stack deploy -c compose.yaml mail-gateway
```

*(For single-node `docker compose -f compose.yaml up -d`, initialize Swarm first via `docker swarm init` so the attachable `mail-gateway-private` overlay network exists.)*

- Publishes host ports `25 -> 2525`, `587 -> 2587`, `143 -> 2143`, `110 -> 2110`.
- Does **not** publish `:8080`. Subscriber services on the `mail-gateway-private` overlay reach the API at `http://mail-gateway:8080`.
- Configure `OBSERVERS_FILE=/var/lib/mail-gateway/observers.json` and `OBSERVER_CREDENTIALS_KEY` in production if using observers so `observers.json` shares the persistent `mail-gateway-data` volume alongside `subscriptions.json`.
- Graceful shutdown drains active SMTP, Submission, IMAP, POP3, HTTP, and Observer connections for up to `15s` (`stop_grace_period: 20s` in Compose).

### 2. Static TLS Secret Overlay (`compose.tls.yaml`)

Place `certs/server.crt` and `certs/server.key`, then deploy:

```sh
docker stack deploy -c compose.yaml -c compose.tls.yaml mail-gateway
```

Mounts `./certs/server.crt` and `./certs/server.key` as Docker secrets (`/run/secrets/tls.crt`, `/run/secrets/tls.key`) and publishes implicit TLS ports `465 -> 2465`, `993 -> 2993`, `995 -> 2995` alongside `587` (`STARTTLS`).

### 3. Automatic Cloudflare DNS-01 TLS Overlay (`compose.cloudflare.yaml`)

Store a narrowly scoped Cloudflare token on disk, then deploy:

```sh
DNS_API_FILE=/secure/path/cloudflare-token \
  docker stack deploy -c compose.yaml -c compose.cloudflare.yaml mail-gateway
```

- Mounts `cloudflare-dns-api-token` as `/run/secrets/cloudflare_dns_api_token`, sets `TLS_CERT_DIR=/var/lib/mail-gateway/certs`, and publishes `465`, `993`, and `995`.
- Keep the named `mail-gateway-data` volume persistent on a pinned node (or shared storage driver) so ACME account keys, certificates, `subscriptions.json`, and `observers.json` survive task restarts.

---

## Security Boundaries & Checklist

1. **Isolate `:8080`**: Never publish HTTP `:8080` to the Internet; it carries subscriber URLs, OCI private keys, and plaintext credentials during `/v1/send` or `PUT /v1/observers/{id}/credentials`.
2. **Guard `OBSERVER_CREDENTIALS_KEY` & `OBSERVERS_FILE`**: Keep the 32-byte encryption key stable across restarts; losing it renders stored observer secrets undecryptable.
3. **SSRF & Redirect Protection**: Outbound callback clients (`internal/backend`, `internal/observer`, OCI HTTP client) refuse HTTP redirects (`http.ErrUseLastResponse`), and all subscription/observer callback URLs reject embedded credentials and non-HTTP schemes.
4. **TLS 1.2+**: All TLS listeners, STARTTLS/STLS upgrades, observer IMAP/POP3/SMTP clients, and OCI clients enforce TLS 1.2 minimum.
5. **Approved Senders**: OCI outbound calls only use `emaildataplane` (`SubmitEmail` / `SubmitRawEmail`); pre-create your Approved Senders in OCI Identity/Email Delivery beforehand.

---

## Project Layout

```text
cmd/mail-gateway/      Process entry point, config/TLS loading, listener limits, -healthcheck, graceful shutdown
internal/api/          Gin router, strict JSON decoding, subscription/observer/send HTTP handlers
internal/autotls/      Cloudflare DNS-01 ACME issuance, wildcard SAN provisioning, and daily renewal
internal/backend/      Pooled HTTP client for subscriber AUTHENTICATE, DELIVER, SEND, and mailbox callbacks
internal/delivery/     OCI Email Delivery (HTTP SDK & SMTP STARTTLS), external SMTP/XOAUTH2, MIME assembly & 998-octet folding
internal/imap/         IMAP4rev1 + extensions server, protocol logging, zero-UID/pointer safety, and callback mapping
internal/observer/     External mailbox observer manager, AES-256-GCM registry, IMAP IDLE / POP3 workers, RoutingSender
internal/pop3/         POP3 / POP3S / STLS server, session-local deletion commits, dot-stuffing, and protocol logging
internal/registry/     Subscription regex matching (case-insensitive & IDNA/Unicode), validation, atomic JSON storage
internal/smtp/         Inbound SMTP (:25) and authenticated Submission/SMTPS (:587/:465) servers and SASL PLAIN/LOGIN
```

### Code Conventions

- Named Go `struct` types are kept in dedicated files within their package; methods and helpers remain grouped by responsibility.
- Public and private functions are documented directly above their declaration.
