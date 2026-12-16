GO ?= go
DOCKER ?= docker
BINARY ?= bin/mail-gateway

IMAGE ?= ghcr.io/pertinent23/franckduval.com.mail-gateway:v0.4
LOCAL_IMAGE ?= mail-gateway:local
PLATFORM ?= linux/arm64
BUILDER ?= mail-gateway-builder

.PHONY: build test vet fmt tidy run docker-build publish clean

build:
	mkdir -p bin
	$(GO) build -trimpath -o $(BINARY) ./cmd/mail-gateway

test:
	$(GO) test -race ./...

vet:
	$(GO) vet ./...

fmt:
	$(GO) fmt ./...

tidy:
	$(GO) mod tidy

run:
	SMTP_ADDR=$${SMTP_ADDR:-:2525} \
	SMTP_SUBMISSION_ADDR=$${SMTP_SUBMISSION_ADDR:-:2587} \
	SMTPS_ADDR=$${SMTPS_ADDR:-:2465} \
	IMAP_ADDR=$${IMAP_ADDR:-:2143} \
	IMAPS_ADDR=$${IMAPS_ADDR:-:2993} \
	POP3_ADDR=$${POP3_ADDR:-:2110} \
	POP3S_ADDR=$${POP3S_ADDR:-:2995} \
	HTTP_API_ADDR=$${HTTP_API_ADDR:-:8080} \
	$(GO) run ./cmd/mail-gateway

publish:
	@docker buildx inspect $(BUILDER) >/dev/null 2>&1 || docker buildx create --name $(BUILDER) --driver docker-container --use
	docker buildx use $(BUILDER)
	docker buildx build \
		--platform $(PLATFORM) \
		-t $(IMAGE) \
		--push .

docker-build:
	$(DOCKER) build -t $(IMAGE) -t $(LOCAL_IMAGE) .

clean:
	rm -f $(BINARY) coverage.out
