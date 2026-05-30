# Secure IoT Communication PoC

This project is a runnable proof-of-concept for a custom two-stage secure IoT communication protocol built with Python and Docker.

It models two roles:

- `iot_device`: a client that authenticates with the hub, receives a session key, and sends encrypted telemetry.
- `rpi_hub`: a TCP server that validates device identity, verifies a challenge signature, issues a session key, and decrypts telemetry packets.
- `rpi_hub` also serves a live dashboard on port `8080` so you can watch each stage activity in the browser.

## What The Demo Shows

The protocol is split into two phases:

1. Stage 1, connection establishment
   - The device sends its `DEVICE_ID`.
   - The hub looks up the device in an approved registry.
   - The hub sends a cryptographically secure 32-byte nonce.
   - The device signs the nonce with its RSA private key.
   - The hub verifies the signature with the registered RSA public key.
   - The hub generates a fresh 256-bit AES session key and encrypts it to the device.

2. Stage 2, secure data transmission
   - The device encrypts telemetry with the session key using AES-CBC and a fresh IV per packet.
   - The device adds SHA-256 integrity metadata, a UTC timestamp, and a monotonically increasing counter.
   - The hub checks freshness, sequence order, integrity, and then decrypts the payload.

## Repository Layout

- [docker-compose.yml](docker-compose.yml)
- [provision.py](provision.py)
- [hub/Dockerfile](hub/Dockerfile)
- [hub/hub_server.py](hub/hub_server.py)
- [hub/dashboard.html](hub/dashboard.html)
- [device/Dockerfile](device/Dockerfile)
- [device/device_client.py](device/device_client.py)
- [attacker/templates/attack_console.html](attacker/templates/attack_console.html)
- [shared_registry/approved_keys.json](shared_registry/approved_keys.json)

## Requirements

- Docker and Docker Compose
- Python 3.11+ on the host for provisioning
- `pycryptodome` installed in the host Python environment for `provision.py`

The container images install `pycryptodome` automatically.

## Architecture

The stack runs on a private bridge network named `secure_iot_net`.

- `rpi_hub` listens on TCP port `5000` inside the Docker network.
- `rpi_hub` exposes a dashboard on host port `8080`.
- `iot_device` connects to `rpi_hub` using the internal Compose service name.
- `shared_registry/approved_keys.json` acts as the out-of-band device registry.
- `device/device_private.pem` stores the provisioned private key for the device.

## Provisioning Flow

Before starting the containers, provision the device on the host:

```bash
python provision.py device_01
```

This command:

- generates a distinct RSA-2048 keypair for `device_01`
- writes the private key to [device/device_private.pem](device/device_private.pem)
- registers the device public key in [shared_registry/approved_keys.json](shared_registry/approved_keys.json)

You can provision a different device ID by passing another name, for example:

```bash
python provision.py device_02
```

If you provision a new device ID, set the same `DEVICE_ID` for the device container before starting the stack.

## Run The Demo

1. Provision the device key material.
2. Start the containers.

```bash
docker compose up --build
```

The hub starts first, then the device connects, performs the handshake, and begins sending telemetry every 5 seconds.
The hub port is not published on the host, so this avoids local port 5000 conflicts while keeping the protocol reachable inside `secure_iot_net`.

Open the dashboard in a browser at:

```text
http://localhost:8080
```

The dashboard shows a live timeline of stage 1 and stage 2 events recorded by the hub.

An attacker dashboard is also available at:

```text
http://localhost:9000
```

Use the attacker UI to provision a controlled device identity and run simulated attacks from an explicit attack list, including MITM registry injection, replay, tamper, stale timestamp, counter rollback, and a connection-storm DDoS burst. The console records each action and labels it as defended or blocked so you can compare attack behavior with the hub's response.

The attacker console also shows:

- attack cards with one-click actions
- active attack sessions and handshake state
- an outcomes feed that highlights defended and blocked runs

The dashboard HTML is stored separately from the Python handlers now, which keeps the UI easier to maintain and update without touching the protocol logic.

Security hardening added:

- Registry signing: `provision.py` now signs device public keys with a root signing key. The hub verifies those signatures via `shared_registry/root_public.pem`. The root private key remains on the host (`.root_private.pem`) and is not exposed to containers. This prevents unauthorized provisioning or registry tampering.
- Attacker isolation: the attacker dashboard now mounts `shared_registry` read-only so it cannot successfully register itself on a secure setup. The attacker UI will still show attempted registrations to test defenses.
- MITM protections: the session AES key is encrypted with the device's RSA public key and the public key is validated against the signed registry entry — preventing an attacker from injecting a false key into the registry.
- Replay and freshness: the hub enforces timestamp drift and monotonic counters and will reject replayed or stale packets (visible in the hub dashboard).
- Basic DDoS mitigation: the hub enforces a per-IP connection rate limit and temporary bans for repeated failures. This is a lightweight protection for the PoC; a production deployment should use more robust network controls and upstream filtering.

## Expected Console Flow

You should see log messages in both containers similar to these:

- Challenge sent
- Challenge received
- Signature sent
- Signature verified
- Session key exchanged
- Encrypted packet transmitted
- Encrypted packet received
- Counter validated
- Decrypted successfully

The dashboard mirrors the same milestones as timeline cards, so you can visually track the protocol flow without tailing the container logs.

## Packet Structure

The device sends each telemetry packet as JSON in this form:

```json
{
  "type": "telemetry_packet",
  "device_id": "device_01",
  "encrypted_payload": "...",
  "iv": "...",
  "hash": "...",
  "timestamp": "2026-05-30T12:00:00.123456Z",
  "counter": 1
}
```

## Security Checks Implemented

The hub validates every packet in order:

1. Freshness check
   - Rejects packets whose timestamp drifts by more than 5 seconds from the hub clock.

2. Sequence control
   - Rejects packets whose counter is not strictly greater than the last accepted counter for that device.

3. Integrity check
   - Recomputes SHA-256 over the encrypted payload and compares it to the attached hash.

4. Decryption
   - Decrypts the payload only after all checks pass.

## Files Created At Runtime

- [device/device_private.pem](device/device_private.pem) is generated by `provision.py`.
- [shared_registry/approved_keys.json](shared_registry/approved_keys.json) is updated by `provision.py`.

## Configuration

The device container accepts these environment variables:

- `DEVICE_ID`: required identity for the device
- `HUB_HOST`: optional hub hostname, defaults to `rpi_hub`
- `HUB_PORT`: optional hub port, defaults to `5000`
- `DASHBOARD_PORT`: optional hub dashboard port, defaults to `8080`

The provided Compose file sets `DEVICE_ID=device_01`.

## Troubleshooting

If the device reports that the private key is missing, run the provisioning script again before starting Docker.

If the containers cannot connect, make sure Docker is running and the Compose network is up.

If you change the device ID, update both the provisioning command and the `DEVICE_ID` environment variable in [docker-compose.yml](docker-compose.yml).

If the hub rejects packets for freshness, the system clock may be skewed or the container may have been paused.

## Notes

This is a proof-of-concept intended for protocol demonstration and validation. It is not a production-hardening template.