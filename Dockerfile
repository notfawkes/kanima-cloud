# syntax=docker/dockerfile:1

FROM golang:1.27-alpine AS builder

WORKDIR /src

RUN apk add --no-cache ca-certificates tzdata

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/kanima-api ./cmd/api
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/kanima-migrate ./cmd/migrate
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/kanima-keygen ./cmd/keygen

FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata && \
    addgroup -S kanima && \
    adduser -S -G kanima kanima

WORKDIR /app

COPY --from=builder /out/kanima-api /usr/local/bin/kanima-api
COPY --from=builder /out/kanima-migrate /usr/local/bin/kanima-migrate
COPY --from=builder /out/kanima-keygen /usr/local/bin/kanima-keygen

USER kanima

EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/kanima-api"]
