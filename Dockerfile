# Servidor de Gravity SOC
FROM golang:1-alpine AS compilar
WORKDIR /src
COPY gravity-soc-comun gravity-soc-comun
COPY gravity-soc-server gravity-soc-server
RUN cd gravity-soc-server && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /gravity-server .

FROM alpine:3
RUN apk add --no-cache ca-certificates tzdata && adduser -S -D -H gravity && mkdir -p /app/data && chown gravity /app/data
COPY --from=compilar /gravity-server /usr/local/bin/gravity-server
USER gravity
WORKDIR /app/data
ENV GRAVITY_PORT=:8443 GRAVITY_DB_PATH=/app/data/gravity-soc.db GRAVITY_MODE=personal
EXPOSE 8443
VOLUME ["/app/data"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --start-interval=2s CMD wget -q --no-check-certificate -O /dev/null https://127.0.0.1:8443/api/v1/health || exit 1
CMD ["gravity-server"]
