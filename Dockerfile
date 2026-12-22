# syntax=docker/dockerfile:1

FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/panel .

FROM teddysun/xray:latest
LABEL org.opencontainers.image.source="https://github.com/hongdou9022/xray-lite-panel" \
      org.opencontainers.image.description="Lightweight web panel for Xray: VLESS Reality / VMess clients, subscriptions, expiry & traffic quota"
COPY --from=build /out/panel /app/panel
ENTRYPOINT ["/app/panel"]