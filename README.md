# Secure-IM-Moving-Target-Defense
Implemented a small Instant Messaging (IM) system in which users can find one another through a central server, establish private chat sessions, and communicate directly. The server never relays chat content. Client-to-client conversations are cryptographically protected.
--- 

## Requirements

- Python 3.11 or newer
- Dependencies listed in `requirements.txt`

--- 

## Setup

1. Create and activate a virtual environment:

```bash
python -m venv .venv

# On Mac:
source .venv/bin/activate     

# On Windows:
.venv\Scripts\activate
```

2. Install dependencies:

```bash
pip install -r requirements.txt
```

3. Generate the RSA key pairs (one-time, before first run). Each user gets a long-term public/private key pair in `keys/` (gitignored, never committed):
```bash
python tools/genkeys.py alice bob carol tom
```

--- 

## Running

Open separate terminals for the server and each client.

```bash
python main.py server          # Terminal 1
python main.py client alice    # Terminal 2
python main.py client bob      # Terminal 3

# more clients
python main.py client carol    # Terminal 4
python main.py client tom      # Terminal 5
```

> Note: `settings.py` has a `DEBUG` flag (default `True`) that prints what the security layer is doing — signed login, key agreement, and the ciphertext that actually goes on the wire. Set it to `False` for clean output.

### Usage

Commands available once logged in:

| Command           | Action                             |
|-------------------|------------------------------------|
| `/list`           | Show available users               |
| `/chat <user>`    | Request a chat with a user         |
| `/accept <user>`  | Accept an incoming invitation      |
| `/decline <user>` | Decline an incoming invitation     |
| `/msg <text>`     | Send a message in the current chat |
| `/end`            | End the current chat               |
| `/migrate`        | Move the chat to a new port (MTD)  |
| `/quit`           | Log out and exit                   |
| `/help`           | List commands                      |

The server coordinates the chat setup, but messages are sent **directly** between the two clients — the server never relays chat content and never learns the session key.

### Demonstrating the security

**Attack tests** — run the attack demonstrations (no server needed, but run
`python tools/genkeys.py alice bob` first so the keys exist). They test the
security modules directly. Detailed/narrated output is the default:

```bash
python tools/test_attacks.py                 # all attacks, narrated
python tools/test_attacks.py --brief         # short PASS/FAIL summary

# Or can also run one attack at a time in the following ways:
python tools/test_attacks.py --case impersonate       # pretend to be another user
python tools/test_attacks.py --case login_replay      # replay a recorded login
python tools/test_attacks.py --case observe           # read a message off the wire
python tools/test_attacks.py --case modify            # tamper with a message
python tools/test_attacks.py --case fabricate         # forge a fake message
python tools/test_attacks.py --case replay            # resend an old message
python tools/test_attacks.py --case session           # replay into another session
python tools/test_attacks.py --case forced_migration  # risk logic: burst triggers a move, cooldown resists spam
```

They cover impersonation, login-replay, observe, modify, fabricate, replay, and cross-session replay — each shown on both the client-server and client-to-client channels.

The **live** versions of these attacks on the running system — impersonation
(`--key`), message modification (`/modify`), and replay (`/replay`) — are shown step
by step in the **Example Demo flow** below.

| Command          | Action                                                                 |
|------------------|------------------------------------------------------------------------|
| `/modify [text]` | Send a message with a corrupted byte; the peer rejects it (integrity)  |
| `/replay`        | Re-send the last message; the peer rejects it (freshness)              |

### Example Demo flow

The full demo, stage by stage, in order. Keep `DEBUG = True` so the `[secure]` /
`[wire]` log lines show.

**Prep (once):**
```bash
python tools/genkeys.py alice bob carol tom
```

**Stage 1 — Set up**
```bash
python main.py server            # Terminal 1
```

**Stage 2 — Working application** — login, discovery, chat setup, direct messaging,
termination (run 3+ clients):
```bash
python main.py client alice      # Terminal 2
python main.py client bob        # Terminal 3
python main.py client carol      # Terminal 4
```
```
alice>  /list            # discovery (shows bob, carol)
alice>  /chat bob
bob>    /accept alice     # chat setup; note the [secure] key-exchange line (server never saw the key)
alice>  /msg hello        # direct messaging; note the [wire] ct=... line (ciphertext on the wire)
bob>    /msg hi
carol>  /list            # "(no one else online)" -- alice & bob are busy, not READY
carol>  /chat bob        # "bob is busy." -- session management: can't join a peer who's in a chat
alice>  /end              # termination
```

**Stage 3 — Security** — show where auth / session / confidentiality / integrity /
freshness are handled (point at the `[secure]` and `[wire]` log lines from Stage 2),
then show attacks being rejected. In an active alice<->bob chat:
```
alice>  /msg hey bob
alice>  /modify transfer money   # peer rejects -> integrity check failed   (integrity)
alice>  /msg see you at 5
alice>  /replay                  # peer rejects -> stale or replayed message (freshness)
alice>  /msg still here          # normal message still delivered -> channel not broken
```
Live impersonation (separate terminal) + the automated attack suite:
```bash
python main.py client alice --key bob    # REJECTED (bad signature)
python main.py client alice              # a normal login works
python tools/test_attacks.py             # full suite, ALL PASSED  (no server needed)
```

**Stage 4 — Moving-Target Defense** — trigger a migration, show the endpoint moved,
the chat continues, and the old endpoint no longer serves. In an active chat:
```
alice>  /msg before the move
bob>    /msg before the move
alice>  /migrate                 # endpoint moves -> prints the new port (chat continues, same session)
alice>  /msg after the move
bob>    /msg after the move
```

The `[mtd]` log shows the new port, the chat has moved, so the old port no longer carries it. 

It also migrates on its own via the periodic timer and on abnormal traffic (risk trigger).

**Shut down**
```
alice>  /quit
bob>    /quit
```

---

## Security

- **Authentication** — users log in with a signed challenge-response (RSA
  signatures over a fresh-nonce transcript); no passwords. A recorded login
  cannot be replayed.
- **Session establishment** — the two clients run an authenticated Diffie-Hellman
  handshake directly, so each proves it is the intended peer for that session and
  the server never sees the shared key.
- **Confidentiality** — messages are protected with an HMAC-SHA256 keystream
  (no banned ciphers such as AES/RSA encryption).
- **Integrity** — every message carries an HMAC tag, verified before decryption.
- **Freshness** — per-direction sequence numbers reject replayed or stale messages;
  the session id binds each message to its conversation.

Keys are provisioned up front with `tools/genkeys.py` and stored as PEM files in
`keys/`, which is gitignored.

---

## Moving-Target Defense

### Moving-Target Defense (MTD)

Implements dynamic port migration to reduce network exposure during active peer-to-peer communication. Supports manual, periodic, and risk-triggered migration while preserving the existing secure channel. Uses randomized ports, HMAC verification, and weighted risk monitoring to protect connections.

---

## Tech stack & allowed primitives

The only third-party dependency is **`cryptography`** (used for RSA only). Everything
else is the Python standard library.

| Security need                   | What we use                                 | Library / function used                                                                        |
|---------------------------------|---------------------------------------------|------------------------------------------------------------------------------------------------|
| Authentication (signing)        | RSA signatures, PKCS#1 v1.5 over SHA-256    | `cryptography`: `private_key.sign` / `public_key.verify` (`padding.PKCS1v15`, `hashes.SHA256`) |
| Key provisioning                | RSA-2048 key-pair generation, PEM files     | `cryptography`: `rsa.generate_private_key`, `serialization` (PEM load/save)                    |
| Key exchange                    | Diffie-Hellman, RFC 3526 2048-bit group     | built-in `pow(g, x, p)` — modular exponentiation                                               |
| Confidentiality                 | HMAC-SHA256 keystream, XOR'd with plaintext | stdlib `hmac` + `hashlib` (`hmac.new(..., hashlib.sha256)`)                                    |
| Integrity                       | HMAC-SHA256 tag (verified before decrypt)   | stdlib `hmac` (`hmac.compare_digest` for the check)                                            |
| Freshness                       | sequence numbers + fresh nonces             | app logic + `random`                                                                           |
| Randomness                      | standard PRNG                               | stdlib `random` (`random.getrandbits`)                                                         |
| Transport                       | plain TCP sockets                           | stdlib `socket`                                                                                |
| Concurrency (multi-client)      | one thread per client                       | stdlib `threading`                                                                             |
| Message framing / serialization | length-prefixed frames, JSON, base64        | stdlib `struct`, `json`, `base64`                                                              |
| Paths / CLI args                | key paths, launcher arguments               | stdlib `os`, `sys`                                                                             |

So `cryptography` is used **only** for RSA (signing, verification, key generation, and PEM serialization) — not its symmetric ciphers (AES/Fernet), its Diffie-Hellman module, or its RNG.

**Deliberately not used** (per the project restrictions): no passwords; no RSA transport of the session key; no AES / DES / ChaCha20 / RSA encryption for confidentiality; no CSPRNGs (`secrets`, `os.urandom`); no TLS / SSL / SSH or other secure-transport library. The authentication, key exchange, message protection, and freshness logic are our own design.

---

## Requirement → code map

Mapping of requirement to code: To show where each requirement was implemented.

**Section 3 — Functional IM**

| Requirement | Implemented in |
|---|---|
| 3.1 Server & client operation (multiple clients, connect/disconnect) | `server/server.py` (threaded accept loop), `server/coordinator.py` |
| 3.2 User discovery & chat establishment | `server/coordinator.py` (`available_users`, `start_invite`, `confirm_session`); `server/server.py` (LIST / REQUEST / ACCEPT handlers) |
| 3.3 Direct client-to-client communication | `client/chat.py` (`ChatConnection`); `client/client.py` (`_start_chat`) |
| 3.4 Session management | `server/coordinator.py` + `common/state.py` (state machine); `client/client.py` (`/end`, `/quit`) |

**Section 4 — Security**

| Requirement | Implemented in |
|---|---|
| 4.1 Authentication & authorization | `client/auth.py`, `server/auth.py` (signed challenge-response); `server/coordinator.py` (authorization) |
| 4.2 Secure session establishment | `client/handshake.py` (authenticated Diffie-Hellman) |
| 4.3 Confidentiality | `common/secure_channel.py` (`seal`/`open`) + `common/crypto.py` (`keystream`) |
| 4.4 Integrity | `common/secure_channel.py` (HMAC tag, verified before decrypt) |
| 4.5 Freshness & protocol state | `common/secure_channel.py` (sequence numbers + session id); `common/state.py` + `server/coordinator.py` (state machine) |

**Section 5 — Moving-Target Defense**

| Requirement | Implemented in |
|---|---|
| 5.1 Port migration (move endpoint, reuse the same secure session) | `client/migration.py` (new random port, listener, token + HMAC proof); `client/chat.py` (`migrate` / `_handle_migrate`, same SecureChannel) |
| 5.2. Migration trigger (manual / periodic / risk-responsive) | `client/client.py` (`/migrate`); `client/chat.py` (`_risk_monitor_loop`); `client/risk.py` (`RiskMonitor`) |
| 5.3 Resist forced migration | `client/risk.py` (rolling-window score, cooldown, max-moves); tuned in `settings.py` |

**Supporting modules** (used across the requirements above, not tied to a single one)

| File | Role |
|---|---|
| `main.py` | Launcher / CLI entry point; also parses the `--key` impersonation-demo flag |
| `settings.py` | Shared configuration (host, ports, `KEYS_DIR`, `DEBUG`, MTD knobs) |
| `common/framing.py` | Length-prefixed framing under every TCP message |
| `common/messages.py` | Message-type constants + `encode`/`decode` (including the sealed message frame) |
| `client/migration.py` | MTD: new-port selection, listener, migration token + HMAC proof |
| `client/risk.py` | MTD: `RiskMonitor` (risk scoring, threshold, cooldown, max-moves) |
| `tools/genkeys.py` | One-time RSA-2048 key provisioning (see Setup) |
| `tools/test_attacks.py` | Attack demonstrations; plus the risk-logic test |

Each package's `__init__.py` is an empty marker that makes the directory importable.

---

## Project Structure

Current layout:

```
Secure-IM-Moving-Target-Defense/
├── main.py                  # Launcher: python main.py server | client <user>
├── settings.py              # Shared constants (host, ports, KEYS_DIR, DEBUG)
├── requirements.txt
├── keys/                    # RSA key pairs (generated by genkeys.py; gitignored)
├── common/                  # Shared by server and client
│   ├── __init__.py
│   ├── framing.py           # Length-prefixed message framing over TCP
│   ├── messages.py          # Message types + encode/decode helpers
│   ├── state.py             # Client states (READY / PENDING / CHATTING)
│   ├── crypto.py            # RSA signing, Diffie-Hellman, HMAC, KDF, keystream
│   └── secure_channel.py    # seal()/open(): confidentiality + integrity + freshness
├── server/
│   ├── __init__.py
│   ├── coordinator.py       # User table, availability, chat setup
│   ├── auth.py              # Server-side signed-login verification + authorization
│   └── server.py            # Accept loop + per-client dispatch (sealed control loop)
├── client/
│   ├── __init__.py
│   ├── client.py            # Command-line client (prompt + sealed server connection)
│   ├── chat.py              # Direct client-to-client chat (handshake + sealed messages)
│   ├── auth.py              # Client-side signed login
│   ├── handshake.py         # Authenticated client-to-client key exchange
│   ├── migration.py         # MTD: port move, token + HMAC proof
│   └── risk.py              # MTD: risk-responsive migration monitor
└── tools/
    ├── __init__.py
    ├── genkeys.py           # One-time RSA key provisioning
    └── test_attacks.py      # Attack demonstrations (observe/modify/fabricate/replay/risk)

```
