# Copyright 2026 OpenVPN Admin Authors
# SPDX-License-Identifier: MIT

.PHONY: all fmt fmt-check vet lint test build package images preflight healthcheck clean

GO ?= go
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
	./bin/openvpn-admin -preflight

healthcheck: build
	./bin/openvpn-admin -healthcheck

clean:
	rm -rf bin dist coverage.out coverage.html
