# Secure-communication-System
A secure chat system in Python combining X25519 key exchange, Ed25519 identity signatures, and AES-256-GCM encryption. Provides forward secrecy and MITM resistance over a raw TCP socket. Includes client, server, key generation, and an automated test suite covering round trip delivery, tamper detection, and impersonation rejection.
## Requirements

- Python 3.10 or later
- The `cryptography` package

Install the dependency:

```bash
pip install cryptography
```

## Files

| File | Purpose |
|---|---|
| `crypto_core.py` | Core crypto logic: key exchange, signing, encryption, framing |
| `genkeys.py` | Generates identity keys for Alice and Bob |
| `server.py` | Runs Bob as the listener |
| `client.py` | Runs Alice as the connecting party |
| `test_handshake.py` | Automated tests for the handshake and channel |

## Setup

1. Clone the repo and enter the folder.

```bash
git clone https://github.com/your-username/Secure-communication-System.git
cd Secure-communication-System
```

2. Install dependencies.

```bash
pip install cryptography
```

3. Generate identity keys for Alice and Bob.

```bash
python3 genkeys.py
```

This creates a `keys/` folder with four files:

- `alice_identity.pem` and `alice_identity_pub.pem`
- `bob_identity.pem` and `bob_identity_pub.pem`

Keep the `_identity.pem` files private. Never commit them to GitHub. Add `keys/` to your `.gitignore`.

## Running on one machine

Open two terminals in the project folder.

**Terminal 1, start Bob:**

```bash
python3 server.py
```

**Terminal 2, start Alice:**

```bash
python3 client.py
```

Alice connects to Bob at `127.0.0.1:9000` by default. Once the handshake completes, both sides can type messages and press Enter to send them. Type `/quit` to leave the chat.

## Running across two machines (same LAN)

1. Generate keys on one machine with `genkeys.py`, then copy the whole `keys/` folder to the other machine. Both sides need the same four key files so they can verify each other.
2. On Bob's machine, find its LAN IP address and start the server.

```bash
python3 server.py --host 0.0.0.0 --port 9000
```

3. On Alice's machine, connect using Bob's IP address.

```bash
python3 client.py --host <bob-lan-ip> --port 9000
```

## Running the tests

```bash
python3 test_handshake.py
```

This checks four things:

- Messages round trip correctly in both directions
- A tampered ciphertext gets rejected
- An attacker with the wrong identity key gets rejected at the handshake
- Each session uses a fresh ephemeral key

## How it works

1. **Key exchange**: Alice and Bob each generate a fresh X25519 key pair for the session. They exchange public keys to derive a shared secret. This gives forward secrecy, since the ephemeral keys are thrown away after the session.
2. **Authentication**: Each side signs their ephemeral public key with their long-term Ed25519 identity key. The other side verifies the signature against the known identity key, which stops a man-in-the-middle from swapping in their own ephemeral key.
3. **Encryption**: The shared secret runs through HKDF-SHA256 to derive two separate AES-256-GCM keys, one per direction. Every message is encrypted and authenticated individually, with a counter-based nonce so no nonce repeats.

## Troubleshooting

- `Missing keys. Run: python3 genkeys.py` means the `keys/` folder doesn't exist yet in that directory. Run `genkeys.py` first.
- `could not connect to <host>:<port>` means the server isn't running yet, or a firewall is blocking the port. Start `server.py` first and check the port is open.
- `peer identity signature failed -- possible MITM` means the public key file doesn't match the identity that signed the handshake. Make sure both machines are using the exact same `keys/` folder.
