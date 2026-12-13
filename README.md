# Mail Gateway

Mail Gateway is a Go service that exposes SMTP, IMAP, POP3, and an internal
HTTP API. It does not store mailboxes or messages: each email address is routed
to a subscribed service, which owns the mailbox data and implements the
authentication, mailbox, and outgoing-mail operations.

The HTTP API also sends outgoing messages through OCI Email Delivery. Each
outgoing API request contains its own SMTP or OCI HTTP configuration and is
restricted to one recipient.

## Architecture

```text
Inbound SMTP server ──SMTP/STARTTLS────> Mail Gateway ──DELIVER──> subscriber inbound_url

Mail client ──SMTP submission 587/465──> Mail Gateway
                                             ├── AUTHENTICATE ───────> subscriber auth_url
                                             └── SEND ───────────────> subscriber outbound_url

IMAP client ──IMAP/STARTTLS or IMAPS──> Mail Gateway
                                             ├── POST AUTHENTICATE ─────> subscriber auth_url
                                             └── POST mailbox operation ─> subscriber mailbox_url

POP3 client ──POP3/STLS or POP3S──────> Mail Gateway
                                             ├── POST AUTHENTICATE ─────> subscriber auth_url
                                             └── POST mailbox operation ─> subscriber mailbox_url

Internal service ──HTTP API───────────> Mail Gateway ──OCI SMTP or signed OCI HTTP──> recipient
```

Subscriptions are kept in a local JSON file. The first registered matching
Go regular expression wins when patterns overlap. Email domains are normalized
case-insensitively per RFC 5321 before matching. The gateway has no fixed
subscription-count limit.

## Requirements

- Go `1.26.8` or a compatible later release
- A TLS certificate/key pair or Cloudflare API token if SMTPS, IMAPS, POP3S,
  STARTTLS, or STLS are required
- An OCI Email Delivery account and an approved sender for outbound mail
- Docker only if building or running the container image

## Run locally

TLS is optional. Provide either a certificate/key pair or `DNS_API_FILE` to
enable secure listeners and STARTTLS/STLS. With `DNS_API_FILE`, the gateway
obtains certificates from Let's Encrypt using Cloudflare DNS validation as
domains are registered. Without either TLS option, the secure listeners are
disabled and a warning is logged. A partial certificate/key configuration or
an invalid certificate is an error. For local testing with existing
certificates, configure non-privileged ports:

```sh
export TLS_CERT_FILE="$PWD/certs/server.crt"
export TLS_KEY_FILE="$PWD/certs/server.key"
export SUBSCRIPTIONS_FILE="$PWD/subscriptions.json"
export HTTP_API_ADDR=":8080"
export SMTP_ADDR=":2525"
export SMTP_SUBMISSION_ADDR=":2587"
export SMTPS_ADDR=":2465"
export IMAP_ADDR=":2143"
export IMAPS_ADDR=":2993"
export POP3_ADDR=":2110"
export POP3S_ADDR=":2995"
export GIN_MODE=release

go run ./cmd/mail-gateway
```

The service fails at startup if only one TLS file exists, either supplied file
is invalid, or the subscriptions file cannot be read. An absent or empty
subscriptions file starts an empty registry; the file is created when the first
subscription is added.
Alternatively, copy `.env.example` to `.env`, edit the paths, and export the
values before running `make run`:

```sh
cp .env.example .env
set -a
. ./.env
set +a
make run
```

## Configuration

| Environment variable | Default | Description |
|---|---:|---|
| `TLS_CERT_FILE` | unset | Optional TLS certificate; Docker image default: `/run/secrets/tls.crt` |
| `TLS_KEY_FILE` | unset | Optional TLS private key; Docker image default: `/run/secrets/tls.key` |
| `DNS_API_FILE` | unset | File containing a Cloudflare API token for automatic Let's Encrypt DNS-01 certificates |
| `TLS_CERT_DIR` | `certs`; Docker image: `/var/lib/mail-gateway/certs` | Persistent directory for the ACME account, certificates, and private keys |
| `ACME_EMAIL` | unset | Optional contact email for the ACME account |
| `ACME_DIRECTORY_URL` | Let's Encrypt production | Optional ACME directory URL; use the Let's Encrypt staging URL for testing |
| `SUBSCRIPTIONS_FILE` | `subscriptions.json` | JSON file used to persist subscriptions |
| `HTTP_API_ADDR` | `:8080` | Plain HTTP API bind address |
| `SUBSCRIPTION_API_ADDR` | — | Legacy fallback for `HTTP_API_ADDR` |
| `SMTP_ADDR` | `:25` | SMTP with STARTTLS |
| `SMTP_SUBMISSION_ADDR` | `:587` | Authenticated SMTP submission with STARTTLS; Docker image default: `:2587` |
| `SMTPS_ADDR` | `:465` | SMTP over implicit TLS |
| `IMAP_ADDR` | `:143` | IMAP with STARTTLS |
| `IMAPS_ADDR` | `:993` | IMAP over implicit TLS |
| `POP3_ADDR` | `:110` | POP3 with STLS |
| `POP3S_ADDR` | `:995` | POP3 over implicit TLS |
| `SMTP_DOMAIN` | `mail-gateway` | SMTP server greeting domain (set a public FQDN such as `mail.example.com` in production) |
| `SMTP_MAX_CONNS` | `128` | Maximum concurrent connections per SMTP, submission, and SMTPS listener |
| `MAIL_MAX_CONNS` | `512` | Maximum concurrent connections per IMAP/IMAPS/POP3/POP3S listener |
| `GIN_MODE` | `release` | Gin logging mode |

When automatic TLS is enabled, each subscription's pattern must be anchored
(`^...$`) and end with one literal domain suffix such as
`^[^@]+@example\.com$`. Before the subscription is saved, the service obtains a
SAN certificate covering both `<domain>` and `*.<domain>` (so mail hostnames
such as `mail.example.com`, `smtp.example.com`, `imap.example.com`, and
`pop3.example.com` are valid alongside `example.com`) if it does not already
have one for that domain. A Cloudflare API token needs **Zone: DNS: Edit** and
**Zone: Zone: Read** on the relevant zone(s). The token file must remain
available at runtime; certificate and account state are stored in the persistent
`TLS_CERT_DIR` with private-file permissions. Certificates are renewed
automatically, and switching `ACME_DIRECTORY_URL` (for example from staging to
production) automatically re-registers and replaces staging certificates.

The DNS-01 challenge does not require inbound HTTP access. The mail host still
needs to resolve to the gateway for mail clients; Cloudflare's standard proxy
does not proxy SMTP, IMAP, or POP3, so those mail host records (for example
`mail.example.com`) should be DNS only.

The management and send APIs deliberately have no authentication. Bind the
HTTP API only on the private service network and enforce that boundary with
network security rules. Do not publish it to the Internet: outbound send
requests carry OCI private-key material or SMTP passwords. The protocol
listeners use TLS independently of the HTTP API.

## HTTP API

All API routes use plain HTTP and require no bearer token:

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/healthz` | Liveness check; returns `204` |
| `GET` | `/v1/subscriptions` | List configured subscriptions |
| `POST` | `/v1/subscriptions` | Register a subscription |
| `PUT` | `/v1/subscriptions/{id}` | Replace an existing subscription |
| `DELETE` | `/v1/subscriptions/{id}` | Remove a subscription |
| `POST` | `/v1/send` | Send one outgoing email |

JSON request bodies are size-limited, reject unknown fields, and must contain
exactly one JSON value.

### Subscription management

Create a subscription with the callback URLs. `outbound_url` is optional and
enables authenticated SMTP submission for the subscription when provided. With
automatic TLS enabled, the pattern's fixed email domain is also used to
provision the TLS certificate:

```sh
curl -X POST http://127.0.0.1:8080/v1/subscriptions \
  -H 'Content-Type: application/json' \
  -d '{
    "id": "billing",
    "pattern": "^[^@]+@test\\.com$",
    "inbound_url": "http://billing.internal/mail/inbound",
    "outbound_url": "http://billing.internal/mail/outbound",
    "auth_url": "http://billing.internal/mail/auth",
    "mailbox_url": "http://billing.internal/mailbox"
  }'
```

The pattern is a Go regular expression, so `^*.@test\.com$` is invalid: `*`
must follow an expression. Use `^[^@]+@test\.com$` for addresses at
`test.com`, or `^.*@test\.com$` if empty local parts should also match.
When automatic TLS is enabled, a pattern without one fixed domain is rejected
with `400`; DNS or ACME failures return `502` and the subscription is not saved.
Subscription IDs must be unique. Callback URLs must be absolute HTTP or HTTPS
URLs. Changes are persisted atomically.

`GET /v1/subscriptions` returns the subscription list as JSON.
`PUT /v1/subscriptions/billing` replaces the complete `billing` subscription.
The path ID is authoritative; if the request body includes an `id`, it must
match. Include all required callback URLs in the replacement. Omitting the
optional `outbound_url` clears it.
`DELETE /v1/subscriptions/billing` removes the subscription with ID `billing`.
The registry chooses the earliest registered matching subscription.

SMTP submission clients use port `587` with STARTTLS or port `465` with
implicit TLS. Both require SMTP AUTH over TLS and accept PLAIN and LOGIN.
The authenticated username must match a subscription with `outbound_url`, and
the envelope sender must match that username. Port `25` remains the inbound
mail listener and does not advertise SMTP AUTH. The gateway forwards a
submission to the subscription's `outbound_url`; the subscriber is responsible
for sending it onward to external recipients.

### Outbound email

Send one outgoing message with up to 50 total recipients across `to`, `cc`, and
`bcc` (each accepting either a single address string or an array of strings,
with optional UTF-8 display names such as `"Alice <alice@example.net>"`).

In structured mode, provide `subject` and at least one of `text` or `html`, plus
any optional email fields:
- `reply_to` (string or array of strings)
- `date` (RFC 3339 or RFC 5322 timestamp; defaults to current UTC time)
- `message_id`, `in_reply_to`, `references` (RFC 5322 Message-IDs for threading)
- `headers` (map of custom headers such as `List-Unsubscribe` or `X-*`)
- `attachments` (array of `{filename, content, content_type, disposition, content_id}` up to 25 MiB total; `disposition` may be `"attachment"` or `"inline"` with `content_id` for embedded HTML images)

Alternatively, pass `raw_message` (base64-encoded RFC 5322 bytes, e.g. from the
`outbound_url` SMTP submission callback) together with `from` and `to`/`cc`/`bcc`
to relay a pre-built MIME message unchanged.

The response body contains only a `success` boolean:

- `200 {"success": true}`: accepted by OCI Email Delivery.
- `400 {"success": false}`: invalid JSON or message/configuration.
- `502 {"success": false}`: sending failed or timed out.

The API accepts `method` values `smtp` and `http`. The `config` object contains
the corresponding `smtp` or `http` settings; `data` contains the message.

#### SMTP transport

The SMTP transport only connects to an OCI Email Delivery endpoint of the
form `smtp.email.<region>.oci.oraclecloud.com`, on port `587`, requires
STARTTLS before SMTP authentication, and serializes RFC 5322 messages with
`Date`, `Message-ID`, and `quoted-printable` bodies:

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
    "subject": "Hello",
    "text": "Plain-text content",
    "html": "<p>HTML content <img src=\"cid:logo@example.com\"></p>",
    "in_reply_to": "<prev-msg@example.net>",
    "references": ["<root-msg@example.net>", "<prev-msg@example.net>"],
    "headers": {
      "X-Entity-Ref-ID": "order-42"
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

#### OCI HTTP transport

The HTTP transport uses the OCI Email Delivery Submission API and the official
OCI Go SDK (`SubmitEmail` for structured messages without attachments, and
`SubmitRawEmail` when `attachments`, `raw_message`, `date`, or `message_id` are
supplied). The SDK signs the request with the API key described by the
tenancy, user, region, fingerprint, and PEM private key. The `from` address
must be an approved sender in `compartment_ocid`.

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

The private key is PEM text. In JSON, encode each newline as `\n`; the JSON
decoder converts those escapes to newlines before the OCI SDK reads the key.
Use `private_key_passphrase` only for an encrypted private key. Credentials
are supplied per request and are not written to the subscription file.
OCI submissions are not automatically retried, to avoid duplicate messages
when the result of a previous submission is uncertain.

## Subscriber callback contract

Every callback is an HTTP `POST` with exactly two top-level fields:
`operation` and `data`. Redirects are not followed. The selected subscription
determines which URL receives the callback. Subscriber services should use HTTPS
where available, validate input, and never log authentication passwords or
message content.

### Authentication callback

The gateway sends `operation: "AUTHENTICATE"` to `auth_url`:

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

`protocol` is `imap`, `pop3`, or `smtp`. SMTP submissions use the full email
address as both `email` and `username`. Return HTTP `200` and
`{"authenticated": true}` to accept the credentials. Return
`{"authenticated": false}` or HTTP `401`/`403` to reject them. Other
non-2xx statuses are treated as backend failures.

### SMTP inbound callback

For each recipient, the gateway sends `operation: "DELIVER"` to
`inbound_url`:

```json
{
  "operation": "DELIVER",
  "data": {
    "protocol": "smtp",
    "message_id": "gateway-generated-id",
    "sender": "sender@example.net",
    "recipient": "alice@example.com",
    "raw_message": "U3ViamVjdDogSGVsbG8NCg0K..."
  }
}
```

`raw_message` contains the RFC 5322 message bytes, base64-encoded by JSON
(maximum 25 MiB raw; larger messages are rejected with SMTP `552`).
Return HTTP `200` with `{"accepted": true}` to accept the message. Reject it
with `{"accepted": false, "message": "reason"}`. An explicit rejection maps to
SMTP `550`; permanent HTTP 4xx callback errors map to SMTP `550`; temporary
backend failures map to SMTP `451`.

One deterministic `message_id` (derived from the envelope sender and raw message
bytes) is shared across all recipients in the same SMTP transaction and remains
stable across remote MTA retries of the same message. Subscribers should
deduplicate by `(message_id, recipient)`: an earlier recipient may already have
accepted the message when a later recipient fails and the sending client retries.

### SMTP outbound callback

For an authenticated submission, the gateway sends one `SEND` operation to the
matching subscription's `outbound_url`:

```json
{
  "operation": "SEND",
  "data": {
    "protocol": "smtp",
    "email": "alice@example.com",
    "message_id": "gateway-generated-id",
    "sender": "alice@example.com",
    "recipients": ["bob@example.net"],
    "raw_message": "U3ViamVjdDogSGVsbG8NCg0K..."
  }
}
```

`raw_message` contains the complete RFC 5322 message, base64-encoded by JSON.
The callback must return HTTP `200` with `{"accepted": true}` after accepting
the message. A rejection can return `{"accepted": false, "message": "reason"}`;
permanent HTTP 4xx errors map to SMTP `550`, while temporary callback failures
receive SMTP `451` so the client can retry.
Subscribers should deduplicate retries by `message_id`.

### IMAP and POP3 mailbox callbacks

Mailbox operations go to `mailbox_url`. The operation name is at the top
level; protocol, email identity, and operation-specific parameters are inside
`data`:

```json
{
  "operation": "SELECT",
  "data": {
    "protocol": "imap",
    "email": "alice@example.com",
    "mailbox": "INBOX",
    "read_only": false
  }
}
```

For a successful operation, return HTTP `200` with
`{"ok": true, "data": {...}}`. If an operation has no result, `data` may be
omitted. For an application-level failure, return
`{"ok": false, "error": "reason"}` (mapped to IMAP `NO` with standard response
codes such as `[TRYCREATE]`, `[ALREADYEXISTS]`, or `[NONEXISTENT]`). Non-2xx
HTTP responses are treated as backend errors.

All model keys use `snake_case`; binary message fields are base64-encoded
byte slices. IMAP option and criteria keys use the names below.

#### IMAP operations

| Operation | Request `data` | Response `data` |
|---|---|---|
| `LIST` | `reference`, `patterns`, `options` | `mailboxes`: `{name, delimiter, attributes, status}` |
| `SELECT` | `mailbox`, `read_only` | `flags`, `permanent_flags`, `num_messages`, `first_unseen_seq_num`, `num_recent`, `uid_next`, `uid_validity`, `read_only` |
| `STATUS` | `mailbox`, `options` | Requested status fields, including `num_messages`, `uid_next`, `uid_validity`, `num_unseen`, `size` |
| `CREATE`, `DELETE`, `SUBSCRIBE`, `UNSUBSCRIBE` | `mailbox` | No result |
| `RENAME` | `mailbox`, `new_name` | No result |
| `APPEND` | `mailbox`, `flags`, `internal_date`, `raw_message` | `uid_validity`, `uid` |
| `SEARCH` | `mailbox`, `criteria`, `options`, `uid` | `numbers`, `min`, `max`, `count`, `mod_seq` |
| `FETCH` | `mailbox`, `number_set`, `uid`, `options` | `messages`: `{sequence_number, uid, flags, internal_date, rfc822_size, raw_message}` |
| `STORE` | `mailbox`, `number_set`, `uid`, `operation`, `silent`, `flags`, `unchanged_since` | No result |
| `COPY` | `mailbox`, `destination`, `number_set`, `uid` | `uid_validity`, `source_uids`, `dest_uids` |
| `EXPUNGE` | `mailbox`, `uids` | `sequence_numbers` |
| `POLL` | `mailbox`, `allow_expunge` | `updates` |

`number_set` and `uids` use IMAP number-set syntax, for example `"1:4"` or
`"2,5"`; `uid` indicates whether `number_set` contains UIDs (`true`) or sequence
numbers (`false`). `STORE.operation` is `set`, `add`, or `delete`; for
non-silent `STORE` commands, the gateway automatically fetches and emits the
updated `FLAGS` to the IMAP client. `FETCH` computes `RFC822.SIZE` from
`rfc822_size` when provided, falling back to `len(raw_message)`. `POLL` updates
use type `expunge`, `flags`, `exists`, `recent`, or `mailbox_flags`, with
corresponding `sequence_number`, `uid`, `flags`, or `count` fields.

Search criteria include `seq_num`, `uid`, `since`, `before`, `sent_since`,
`sent_before`, `header`, `body`, `text`, `flag`, `not_flag`, `larger`,
`smaller`, `not`, and `or`. Fetch options include `envelope`, `flags`,
`internal_date`, `rfc822_size`, `uid`, `body_structure`, and body-section
selectors.

#### POP3 operations

| Operation | Request `data` | Response `data` |
|---|---|---|
| `STAT` | No operation-specific fields | `count`, `size` |
| `LIST`, `UIDL` | Optional `id` | `messages`: `{id, uid, size}` |
| `RETR` | `id` | `message`: `{id, uid, size, raw}` |
| `TOP` | `id`, `lines` | `message`: `{id, uid, size, raw}` |
| `RSET`, `NOOP` | No operation-specific fields | No result |
| `QUIT` | `deleted_ids` | No result |

Deletion marks are local to the POP3 session. The gateway sends them together
on `QUIT`, so the subscriber can apply the deletions as one transaction.
`RSET` clears the pending marks. The `raw` message content is base64-encoded.

## Build, test, and code quality

```sh
make fmt
make test
make vet
make build
```

Equivalent Go commands are `gofmt -w cmd internal`, `go test -race ./...`,
`go vet ./...`, and `go build -o bin/mail-gateway ./cmd/mail-gateway`.
`make tidy` runs `go mod tidy`.
`make run` uses non-privileged local ports by default (`2525`, `2587`, `2465`,
`2143`, `2993`, `2110`, `2995`, and `8080`); set the corresponding environment
variables to override them.

## Docker Compose and Swarm

Build the image (which tags both the release image and `mail-gateway:local`):

```sh
make docker-build
```

For Docker Swarm, deploy the stack:

```sh
docker stack deploy -c compose.yaml mail-gateway
```

(When using `docker compose -f compose.yaml up -d` on a single node, ensure
Swarm mode is initialized with `docker swarm init` so the attachable `overlay`
network can be created.)

The base Compose file publishes SMTP on ports 25 and 587, IMAP, and POP3, but
does not publish the HTTP API. The API is available to services attached to the `mail-gateway-private`
overlay network at `http://mail-gateway:8080`. Attach subscriber services to
that network; do not publish the API to the Internet. In Swarm, the named
subscription volume is local to the node running the task. Use a shared volume
driver or constrain the service to a node with persistent storage if it must
survive rescheduling to another node.

Without certificate files or `DNS_API_FILE`, the secure listeners, authenticated
SMTP submission, and TLS upgrades are disabled; IMAP/POP3 credentials are then
unencrypted, so only use those listeners on a trusted network.
To provide TLS in Swarm, place the certificate and key at
`certs/server.crt` and `certs/server.key`, then deploy with the optional
overlay:

```sh
docker stack deploy -c compose.yaml -c compose.tls.yaml mail-gateway
```

The overlay provisions the files as Swarm secrets and publishes SMTPS, IMAPS,
and POP3S. Port `587` is published by the base Compose file and uses STARTTLS.
Do not publish port `8080`; the container runs as UID/GID `10001`.
For a multi-node Swarm, build and push the image to a registry, then set
`MAIL_GATEWAY_IMAGE` to that registry image before deploying.

For automatic Cloudflare/Let's Encrypt certificates, set `DNS_API_FILE` to a
local file containing a narrowly scoped Cloudflare API token, then deploy with
the automatic-TLS overlay instead:

```sh
DNS_API_FILE=/secure/path/cloudflare-token \
  docker stack deploy -c compose.yaml -c compose.cloudflare.yaml mail-gateway
```

The overlay mounts the token as a Swarm secret and publishes the secure mail
ports. Keep the existing named volume persistent so the ACME account and
per-domain certificate keys survive restarts and rescheduling. Patterns that
do not identify one fixed domain are rejected when automatic TLS is enabled.

## Project layout

```text
cmd/mail-gateway/      Process entry point, health probe, and listener setup
internal/api/          Gin routes and request validation
internal/autotls/      Cloudflare DNS-01 certificate issuance and renewal
internal/backend/      HTTP client for subscriber callbacks
internal/delivery/     OCI HTTP and SMTP outbound delivery
internal/imap/         IMAP server and subscriber operation mapping
internal/pop3/         POP3 server and subscriber operation mapping
internal/registry/     Subscription models, matching, and JSON persistence
internal/smtp/         SMTP inbound server and subscriber delivery
```

Named data structures are kept in separate Go files, while methods and
helpers remain grouped by responsibility within their package. Public and
private functions are documented at their declaration.
