# VCall Asterisk Adapter

An authenticated edge gateway for a local Asterisk. It exposes a small HTTP and
WebSocket surface for a remote call controller while keeping Asterisk ARI, AMI
and media on loopback.

This project is the standalone open-source Adapter. It is intentionally
independent from the VCall application and can be used by another controller as
long as it speaks the endpoints below.

## Features

- `Authorization: Bearer <SECRET>` authentication
- Per-source failure limit: three failures in one hour, then a one-hour block
- ARI REST proxy (`/ari/*`) and ARI event WebSocket proxy (`/ari/events`)
- AMI originate and DTMF endpoints (`/ami/originate`, `/ami/digit`)
- Asterisk media WebSocket relay (`/media`) with the `media` subprotocol
- Trusts Cloudflare/Nginx client-IP headers only when the TCP peer is loopback
- Small single binary, no database required

## Requirements

- Asterisk 22 with ARI enabled and the PJSIP endpoints used by your dialplan
- AMI enabled locally
- chan_websocket for media (the shipped HT813 setup uses it)
- A controller that can reach the Adapter over HTTPS or a private network

## Download

Download the latest Linux x86_64 binary from
[GitHub Releases](https://github.com/WealthyV/vcall-asterisk-adapter/releases/latest):

```sh
curl -L -O https://github.com/WealthyV/vcall-asterisk-adapter/releases/latest/download/vcall-asterisk-adapter-linux-x86_64.tar.gz
tar xzf vcall-asterisk-adapter-linux-x86_64.tar.gz
sudo install -m 0755 vcall-adapter /usr/local/bin/vcall-adapter
```

Other platforms can build from source with the instructions below.

## Configuration

Use the environment variables listed in `.env.example`.

| Variable | Required | Default | Meaning |
| --- | --- | --- | --- |
| `VCALL_ADAPTER_SECRET` | yes | | Bearer secret expected from the controller |
| `VCALL_ADAPTER_BIND` | no | `127.0.0.1:18768` | Adapter listen address |
| `VCALL_ADAPTER_ARI_BASE` | yes | | Asterisk ARI base, ending in `/ari/` |
| `VCALL_ADAPTER_ARI_USER` | yes | | ARI username |
| `VCALL_ADAPTER_ARI_PASSWORD` | yes | | ARI password |
| `VCALL_ADAPTER_AMI_ADDRESS` | no | `127.0.0.1:5038` | Asterisk AMI address (loopback) |
| `VCALL_ADAPTER_AMI_SECRET` | yes | | AMI secret |
| `VCALL_ADAPTER_AMI_INBOUND_ENDPOINT` | no | `ht813-fxo-in` | Inbound PJSIP endpoint |
| `VCALL_ADAPTER_AMI_OUTBOUND_ENDPOINT` | no | `ht813` | Outbound PJSIP endpoint |
| `VCALL_ADAPTER_AMI_FXO_SIP` | no | `192.168.0.140:5062` | HT813 SIP dial target |
| `VCALL_ADAPTER_APP_MEDIA` | yes | | Controller media WebSocket, e.g. `ws://127.0.0.1:18766/media` |

The Adapter is usually bound to loopback and published through a TLS reverse
proxy. Binding a public interface directly is supported, but `/media` has no
authentication; use a reverse proxy or firewall if you do that.

## Docker

```sh
cp .env.example .env
# edit .env
docker build -t vcall-asterisk-adapter:0.1.0 .
docker run --rm --network host --env-file .env \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true \
  vcall-asterisk-adapter:0.1.0
```

With Compose:

```sh
docker compose --env-file .env up -d
```

The Adapter must share a network namespace with Asterisk if it uses loopback
ARI/AMI and media.

## Endpoints

| Method/path | Auth | Purpose |
| --- | --- | --- |
| `GET /health` | no | Liveness JSON |
| `/ari/*` | Bearer | ARI REST proxy |
| `/ari/events` | Bearer | ARI event WebSocket proxy |
| `POST /ami/originate` | Bearer | Originate through AMI |
| `POST /ami/digit` | Bearer | Send DTMF through AMI |
| `GET /media` | no | Asterisk media WebSocket relay |

`/ami/originate` accepts:

```json
{
  "number": "0223456789",
  "channel_id": "00000000-0000-4000-8000-000000000001",
  "call_id": "00000000-0000-4000-8000-000000000002",
  "context": "outbound-ai"
}
```

`/ami/digit` accepts the trusted channel snapshot and one digit:

```json
{
  "channel_id": "channel-id",
  "channel_name": "PJSIP/ht813-0000abcd",
  "channel_state": "Up",
  "digit": "1"
}
```

## Authentication behavior

- Every `/ari/*`, `/ari/events`, `/ami/originate` and `/ami/digit` request needs
  `Authorization: Bearer <VCALL_ADAPTER_SECRET>`.
- The first three bad secrets in one hour return `401`; the fourth and later
  return `429` with `Retry-After` and block that source for one hour.
- Successful requests do not reset the failure count.
- When the Adapter is behind Cloudflare and Nginx, it uses `CF-Connecting-IP`
  (or `X-Real-IP`/`X-Forwarded-For`) for the source only if the TCP peer is
  loopback. Nginx should preserve the header.

## Asterisk setup

Point Asterisk's media client at the Adapter:

```ini
[media_connection1]
type=websocket_client
uri=ws://127.0.0.1:18768/media
protocols=media
connection_type=per_call_config
connection_timeout=3000
reconnect_attempts=0
tls_enabled=no
```

See `asterisk/websocket_client.conf` and `nginx/adapter.conf` for examples. The
Adapter expects the HT813 PJSIP endpoints `ht813-fxo-in` and `ht813` unless the
endpoint environment variables are changed.

## Reverse proxy example

`nginx/adapter.conf` proxies HTTPS to the Adapter, preserves WebSocket upgrades,
and forwards Cloudflare's client IP. Put the public HTTPS URL and the same
`VCALL_ADAPTER_SECRET` into the controller's SIP source settings.

## Development

```sh
cargo test
cargo build --release
```

The binary is `target/release/vcall-adapter`.

## License

MIT. See [LICENSE](LICENSE).
