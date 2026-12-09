# The builder must be an approved, digest-pinned Go image with a CA bundle.
ARG GO_IMAGE
FROM ${GO_IMAGE} AS build
WORKDIR /src
ARG GOPROXY
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOWORK=off
COPY go.mod go.sum ./
COPY adapter ./adapter
COPY cmd/worker ./cmd/worker
RUN test -n "$GOPROXY" && go build -mod=readonly -trimpath -o /out/worker ./cmd/worker && go mod verify

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/worker /worker
USER 65532:65532
ENTRYPOINT ["/worker"]
