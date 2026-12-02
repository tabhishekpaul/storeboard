# syntax=docker/dockerfile:1
FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/storeboard ./cmd/storeboard

FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /data
COPY --from=build /out/storeboard /usr/local/bin/storeboard
ENV STOREBOARD_DB=/data/storeboard.db \
    STOREBOARD_ADDR=:3000
EXPOSE 3000
VOLUME ["/data"]
USER nonroot:nonroot
ENTRYPOINT ["storeboard"]
CMD ["serve", "-config", "/data/config.json"]
