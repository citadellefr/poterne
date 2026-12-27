FROM golang:1.26.12-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# VERSION is written next to the sources by whoever deploys them; without it
# the binary says "dev"
RUN CGO_ENABLED=0 go build -ldflags "-X main.version=$(cat VERSION 2>/dev/null || echo dev)" -o /out/gateway .
# :80 and :443 without root: docker gives a non-root process no ambient
# capability, only a file can carry this one
RUN apk add --no-cache libcap-setcap && setcap cap_net_bind_service=+ep /out/gateway

FROM alpine:3.22@sha256:5291449c3df73caf6ed85e649dec1b9e818b39a5d8c871e97afc13e9cd5e8fa8
RUN apk add --no-cache ca-certificates tzdata
COPY --from=build /out/gateway /usr/local/bin/gateway
ENTRYPOINT ["gateway"]
