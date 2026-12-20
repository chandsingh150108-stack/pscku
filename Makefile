SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := build

GO ?= go
GOFMT ?= gofmt
GO_PACKAGES := ./...

.PHONY: test vet fmt-check build release clean

## Run the full test suite without caching results.
test:
	$(GO) test -count=1 $(GO_PACKAGES)

## Run go vet across all packages.
vet:
	$(GO) vet $(GO_PACKAGES)

## Fail if any tracked Go source file is not gofmt-clean.
fmt-check:
	@unformatted="$$(git ls-files -z -- '*.go' | xargs -0 -r $(GOFMT) -l)"; \
	if [ -n "$$unformatted" ]; then \
		printf 'gofmt required for:\n%s\n' "$$unformatted" >&2; \
		exit 1; \
	fi

## Build static-ish binaries and checksums into dist/.
build:
	CGO_ENABLED=0 bash scripts/build-release.sh

## Run checks, build, and verify the generated SHA256SUMS in dist/.
release: test vet fmt-check build
	cd dist && sha256sum -c SHA256SUMS

## Remove local build artifacts (dist/ only).
clean:
	rm -rf -- dist
