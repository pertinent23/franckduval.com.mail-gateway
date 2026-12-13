FROM golang:1.26.8-alpine AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/mail-gateway ./cmd/mail-gateway

FROM alpine:3.23

RUN apk add --no-cache ca-certificates \
    && addgroup -S -g 10001 mailgateway \
    && adduser -S -D -H -u 10001 -G mailgateway mailgateway \
    && mkdir -p /var/lib/mail-gateway /run/secrets \
    && chown -R mailgateway:mailgateway /var/lib/mail-gateway

COPY --from=build /out/mail-gateway /usr/local/bin/mail-gateway

ENV TLS_CERT_FILE=/run/secrets/tls.crt \
    TLS_KEY_FILE=/run/secrets/tls.key \
    TLS_CERT_DIR=/var/lib/mail-gateway/certs \
    SUBSCRIPTIONS_FILE=/var/lib/mail-gateway/subscriptions.json \
    HTTP_API_ADDR=:8080 \
    SMTP_ADDR=:2525 \
    SMTP_SUBMISSION_ADDR=:2587 \
    SMTPS_ADDR=:2465 \
    IMAP_ADDR=:2143 \
    IMAPS_ADDR=:2993 \
    POP3_ADDR=:2110 \
    POP3S_ADDR=:2995 \
    SMTP_DOMAIN=mail-gateway \
    GIN_MODE=release

EXPOSE 2525 2587 2465 2143 2993 2110 2995 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/mail-gateway", "-healthcheck"]

USER 10001:10001
ENTRYPOINT ["/usr/local/bin/mail-gateway"]
