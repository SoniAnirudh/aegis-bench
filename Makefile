.PHONY: test vet images e2e notices

test:
	go test ./... -race

vet:
	go vet ./...

# The images carry the commit and version as OCI labels; the report's run
# manifest reads them back.
# A build from a tree with changes to tracked files is labelled
# "<commit>-dirty", which --official refuses.
# Without git metadata (an action download, a source archive) it is "unknown".
COMMIT := $(shell git rev-parse HEAD 2>/dev/null)
REVISION := $(if $(COMMIT),$(COMMIT)$(shell git diff --quiet HEAD || echo -dirty),unknown)
# VERSION is the tag without its leading "v" when HEAD has an exact v* tag,
# otherwise the development default in cmd/aegis-bench/main.go.
TAG := $(shell git describe --tags --exact-match --match 'v*' 2>/dev/null)
VERSION := $(if $(TAG),$(patsubst v%,%,$(TAG)),$(shell sed -n 's/^var version = "\(.*\)"/\1/p' cmd/aegis-bench/main.go))

images:
	docker build -f lab/Dockerfile --target lab \
		--label org.opencontainers.image.revision=$(REVISION) --label org.opencontainers.image.version=$(VERSION) \
		-t aegis-bench-lab:dev .
	docker build -f lab/Dockerfile --target passthrough \
		--label org.opencontainers.image.revision=$(REVISION) --label org.opencontainers.image.version=$(VERSION) \
		-t aegis-bench-passthrough:dev .

# AEGIS_BENCH_E2E_TARGETS=a,b limits which targets run; AEGIS_BENCH_E2E_TARGET_DIRS
# adds target directories from outside the repo (path-list separated, relative
# entries are resolved against the repo root).
e2e: images
	go test -tags e2e ./e2e/ -v -count=1

# THIRD_PARTY_NOTICES ships in the release archives. Rewrite it after changing
# dependencies; TestThirdPartyNotices fails until it matches.
notices:
	go test -run '^TestThirdPartyNotices$$' -count=1 . -update-notices
