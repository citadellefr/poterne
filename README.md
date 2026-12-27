# Poterne

Poterne is a small public relay for servers that sit behind a NAT or a firewall. Each server dials out and keeps a tunnel open; Poterne reads the SNI of every incoming HTTPS connection and copies its bytes into the tunnel of the right server. TLS ends on that server, never on the relay: Poterne has no key to read the traffic.

It is the relay [Citadelle](https://macitadelle.fr) runs for its customers' servers.

```
browser ── HTTPS ──▶ :443  Poterne  :7000 ◀── mTLS tunnel (yamux) ── private server
                      reads the SNI, copies the bytes              terminates TLS
```

## How it works

- **Routing.** With `DOMAIN=example.org`, `tenant1.example.org` goes to the tunnel of `tenant1`. `partage-tenant1.example.org`, the name for shared links, goes there too. An unknown name, or a tenant whose tunnel is down, gets a TLS alert.
- **Tunnels.** A server connects to the control port with an Ed25519 client certificate signed by your CA. The common name of the certificate is the tenant; `tenants.json` holds the id of its key. A refusal never says why.
- **Client addresses.** Each stream starts with a PROXY protocol v2 header, so the private server knows who connects. The logs of the relayed traffic only keep the network of a client, not its full address.
- **Limits.** Streams per tenant, streams per client address and bandwidth per tenant are capped.

What the relay can still do: whoever controls it controls where the names lead, so they could obtain a certificate for one of them and impersonate a server. Restrict issuance with CAA records (`accounturi`) and watch the Certificate Transparency logs.

## Run it

```sh
docker build -t poterne .
docker run --net=host \
  -e DOMAIN=example.org \
  -e TLS_CERT=/etc/poterne/control.crt -e TLS_KEY=/etc/poterne/control.key \
  -e CONTROL_CLIENT_CA=/etc/poterne/ca.crt \
  -e TENANTS_FILE=/etc/poterne/tenants.json \
  -v /etc/poterne:/etc/poterne:ro poterne
```

`--net=host` keeps the real address of the clients. Point `*.example.org` at the machine.

| Variable | Default | |
| --- | --- | --- |
| `DOMAIN` | required | parent domain of the tenants |
| `TLS_CERT`, `TLS_KEY` | required | certificate of the control port |
| `CONTROL_CLIENT_CA` | required | CA that signs the client certificates |
| `TENANTS_FILE` | required | see below |
| `CONTROL_ADDR` | `:7000` | tunnels of the servers |
| `PROXY_ADDR` | `:443` | public HTTPS |
| `HTTP_ADDR` | `:80` | redirect to HTTPS |
| `HEALTH_ADDR` | `127.0.0.1:7001` | `/healthz`: tunnels and counters, keep it local |
| `TENANT_MAX_STREAMS` | `1024` | open streams per tenant |
| `MAX_STREAMS_PER_ADDRESS` | `128` | open streams per client address |
| `TENANT_MAX_MBPS` | `0` | bandwidth per tenant, `0` for no limit |
| `CONTROL_MTLS` | `require` | any other value is refused |
| `LOG_CLIENT_IP` | masked | `full` logs whole client addresses |
| `TURN_HOST`, `TURN_TLS_ADDR` | none | name served by a local service instead of a tenant |
| `CONSEIL_HOST`, `CONSEIL_TLS_ADDR` | none | same |
| `SITE_HOSTS`, `SITE_ADDR` | none | same, with a PROXY header |

### Tenants

`tenants.json` binds each tenant to its key ([example](tenants.json.example)). The id is the SHA-256 of the raw Ed25519 public key, in hexadecimal:

```sh
openssl x509 -in tenant1.crt -noout -pubkey | openssl pkey -pubin -outform DER | tail -c 32 | sha256sum
```

The file is read again when it changes or on `SIGHUP`. Remove a tenant or change its key and its tunnel closes: this is how access is revoked.

## Tests

```sh
go vet ./... && go test ./...
go test -run=Fuzz -fuzz=FuzzPeekClientHello -fuzztime=2m
```

`e2e_test.go` runs the whole path, from the client to the private server through a real tunnel.

## License

Copyright 2026 Citadelle. Licensed under the [Apache License, Version 2.0](LICENSE).
