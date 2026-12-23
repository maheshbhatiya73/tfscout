FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG TARGETOS TARGETARCH VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o /out/tfscout ./cmd/tfscout

# No shell and no root user; CA certificates are included.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/tfscout /usr/local/bin/tfscout
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/tfscout"]
