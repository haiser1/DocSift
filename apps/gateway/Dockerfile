FROM golang:1.27-alpine AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/gateway ./cmd/server

FROM alpine:3.22

RUN apk add --no-cache ca-certificates \
    && addgroup -g 10001 app \
    && adduser -D -u 10001 -G app app \
    && mkdir -p /data/docsift-storage \
    && chown -R app:app /data/docsift-storage \
    && chmod 700 /data/docsift-storage

COPY --from=build /out/gateway /usr/local/bin/gateway

USER app
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/gateway"]
