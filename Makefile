# Copyright 2026 OpenVPN Admin Authors
# SPDX-License-Identifier: MIT

.PHONY: all fmt fmt-check vet lint test build package images preflight healthcheck deploy-init compose-up compose-down clean

GO ?= go
COMPOSE_FILE := deployments/docker-compose.yml
RACE_FLAG := $(shell [ "$$($(GO) env CGO_ENABLED)" = "1" ] && echo "-race")

all: lint test build

fmt:
	gofmt -s -w .

fmt-check:
	@unformatted="$$(gofmt -s -l .)"; \
	if [ -n "$$unformatted" ]; then \
		echo "The following Go files are not formatted with 'gofmt -s':"; \
		echo "$$unformatted"; \
		exit 1; \
	fi

vet:
	$(GO) vet ./...

lint: fmt-check vet
	bash -n build/build.sh scripts/openvpn-admin-wrapper.sh
	sh -n deployments/openvpn/auth_verify deployments/openvpn/docker-entrypoint.sh

test:
	$(GO) test -v $(RACE_FLAG) ./...

build:
	./build/build.sh build

package:
	./build/build.sh package

images:
	./build/build.sh images

preflight: build
	./bin/openvpn-admin -config deployments/configs/config.example.yaml -preflight

healthcheck: build
	./bin/openvpn-admin -healthcheck

deploy-init:
	mkdir -p deployments/data/admin deployments/data/logs \
		deployments/data/openvpn/server deployments/data/openvpn/scripts deployments/data/openvpn/run
	[ -f deployments/configs/config.yaml ] || cp deployments/configs/config.example.yaml deployments/configs/config.yaml

compose-up: deploy-init
	docker compose -f $(COMPOSE_FILE) up -d openvpn openvpn-admin

compose-down:
	docker compose -f $(COMPOSE_FILE) down

clean:
	rm -rf bin dist coverage.out coverage.html
