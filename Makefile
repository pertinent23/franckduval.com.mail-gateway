GO ?= go
DOCKER ?= docker
BINARY ?= bin/mail-gateway
IMAGE ?= mail-gateway:local

.PHONY: build test vet fmt tidy run docker-build clean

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
	$(GO) run ./cmd/mail-gateway

docker-build:
	$(DOCKER) build -t $(IMAGE) .

clean:
	rm -f $(BINARY) coverage.out
