set shell := ["bash", "-euo", "pipefail", "-c"]
set positional-arguments := true

# The race detector otherwise makes every process sleep for a second on exit
export GORACE := "atexit_sleep_ms=0"

# List available recipes
default:
    @just --list

# Build the plugin into the current directory
build:
    go build -trimpath .

# Install the plugin into Go's bin directory
install:
    go install -trimpath .

# Run the tests, e.g. just test -run TestRoundTrip -v
test *args:
    go test -race "$@" ./...

# Check formatting, go.mod, and vet
lint:
    test -z "$(gofmt -l . | tee /dev/stderr)"
    go mod tidy -diff
    go vet ./...

# Run everything that CI does
check: lint test

# Format the code and tidy go.mod
fmt:
    gofmt -w .
    go mod tidy

# Build release archives into dist/, without publishing them
snapshot:
    goreleaser check
    goreleaser release --snapshot --clean

# Remove build outputs
clean:
    rm -rf dist age-plugin-1password

# Tag a release and push the tag, which makes CI publish it, e.g. just release v0.1.0
release version: check
    #!/usr/bin/env bash
    set -euo pipefail
    die() { echo "error: $1" >&2; exit 1; }
    [[ $1 =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || die "invalid version: $1 (expected e.g. v1.2.3)"
    [[ $(git branch --show-current) == main ]] || die "not on main"
    [[ -z $(git status --porcelain) ]] || die "the working tree has uncommitted changes"
    git fetch --quiet --tags origin main
    [[ $(git rev-parse HEAD) == $(git rev-parse origin/main) ]] || die "main is not in sync with origin"
    git tag -a "$1" -m "$1"
    git push origin "refs/tags/$1"
