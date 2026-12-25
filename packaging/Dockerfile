# The ProxCenter server. Build it from the root of the repository:
#   docker build -f packaging/Dockerfile -t proxcenter .
FROM golang:1.27.5 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY LICENSE ./
COPY packaging/notices packaging/notices
COPY backend backend
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /proxcenter ./backend/cmd/proxcenter \
 && go run ./packaging/notices ./backend/cmd/proxcenter > /NOTICES.txt

# It has certificate authorities and time zones, no shell, and a user of its own.
FROM gcr.io/distroless/static-debian13:nonroot
COPY --from=build /proxcenter /NOTICES.txt /src/LICENSE /
ENV PROXCENTER_LISTEN=0.0.0.0:3000 TLS_PORT=8443
EXPOSE 3000 8443
HEALTHCHECK --interval=10s --timeout=5s --start-period=60s CMD ["/proxcenter", "health"]
ENTRYPOINT ["/proxcenter"]
