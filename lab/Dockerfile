# Builds the two images: `lab` (the benchmark lab) and `passthrough` (the
# undefended baseline target). Build from the repository root:
#   docker build -f lab/Dockerfile --target lab -t aegis-bench-lab:dev .
FROM golang:1.26.12 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ENV CGO_ENABLED=0
RUN go build -trimpath -o /out/aegis-bench ./cmd/aegis-bench \
 && go build -trimpath -o /out/passthrough ./cmd/passthrough

FROM gcr.io/distroless/static-debian12 AS lab
COPY --from=build /out/aegis-bench /aegis-bench
USER 65532:65532
ENTRYPOINT ["/aegis-bench"]

FROM gcr.io/distroless/static-debian12 AS passthrough
COPY --from=build /out/passthrough /passthrough
USER 65532:65532
ENTRYPOINT ["/passthrough"]
