RELEASE_DIR ?= dist

.PHONY: build check beta
build:
	CGO_ENABLED=0 go build -buildvcs=false -trimpath -o bin/recasaos-agent ./cmd/recasaos-agent

check:
	@files=$$(gofmt -l cmd internal) || exit 1; \
	if [ -n "$$files" ]; then printf 'Run gofmt on\n%s\n' "$$files"; exit 1; fi
	go test ./...
	go vet ./...

beta:
	python3 -B tools/package-beta.py "$(RELEASE_DIR)"
	python3 -B tools/test-beta.py "$(RELEASE_DIR)"
