default:
    @just --list

# build the binary into ./mudanza
build:
    go build -o mudanza ./cmd/mudanza

# run the tests with the race detector and coverage; the gopass test needs gopass and gpg
test:
    go test -race -covermode=atomic -coverprofile=coverage.out ./...

# run golangci-lint with the repository's config
lint:
    golangci-lint run -c .golangci.yml

# fail when go.mod or go.sum is not tidy
tidy-check:
    go mod tidy -diff

# check the release config
release-check:
    goreleaser check

# what CI runs
ci: lint test tidy-check build release-check

tidy:
    go mod tidy

update:
    go get -u ./... && go mod tidy

# build a release locally into ./dist without publishing
snapshot:
    goreleaser release --snapshot --clean
