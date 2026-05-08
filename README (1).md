# SDPMS — Secure Distributed Pacemaker Monitoring System

> **Course:** EGEN 5202 — Secure System Engineering, Carleton University  
> **Author:** Maitry Dharmeshbhai Vyas (101363456)  
> **Phase:** 2 — Implementation, Testing & Reliability Analysis

---

## Overview

SDPMS is a three-node distributed cluster that monitors telemetry from implantable pacemakers. It is designed to be resilient against node crashes, network partitions, packet loss, and adversarial attacks. All inter-node communication is protected by three independent cryptographic layers, and a Raft-based consensus protocol keeps data consistent across nodes even under failure conditions.

---

## Project Structure

```
sdpms/
├── node.py                  # Core Node class — security, Raft, replication
├── main.py                  # Demo runner with CLI flags
├── failure_injection.py     # Fault injection (crash, partition, loss, delay, replay)
├── metrics.py               # Reliability metrics harness + matplotlib charts
├── certs/
│   ├── ca_cert.pem          # Self-signed CA certificate
│   ├── ca_key.pem
│   ├── node1_cert.pem       # Per-node TLS certificate (CN=Node1)
│   ├── node1_key.pem
│   ├── node2_cert.pem
│   ├── node2_key.pem
│   ├── node3_cert.pem
│   └── node3_key.pem
├── tests/
│   ├── test_sdpms.py        # Full unit + integration test suite
│   └── config/
│       └── sdpms.json       # Cluster configuration
├── logs/
│   ├── node1.log
│   ├── node2.log
│   └── node3.log
├── reliability_chart.png    # MTTR & availability bar chart
└── recovery_timeline.png    # Per-run recovery time scatter plot
```

---

## Requirements

- **Python 3.11+**
- **cryptography** library (`pip install cryptography`)
- **matplotlib** and **numpy** (for metrics only — `pip install matplotlib numpy`)
- OpenSSL (for certificate generation)

---

## Setup

### 1. Install dependencies

```bash
pip install cryptography matplotlib numpy
```

### 2. Generate TLS certificates

The `certs/` directory is included in the repository with pre-generated certificates. To regenerate them from scratch:

```bash
# Create CA
openssl genrsa -out certs/ca_key.pem 2048
openssl req -new -x509 -key certs/ca_key.pem -out certs/ca_cert.pem -days 365 \
    -subj "/CN=SDPMS-CA"

# Create per-node certificates (repeat for node2, node3)
openssl genrsa -out certs/node1_key.pem 2048
openssl req -new -key certs/node1_key.pem -out certs/node1_csr.pem -subj "/CN=Node1"
openssl x509 -req -in certs/node1_csr.pem -CA certs/ca_cert.pem \
    -CAkey certs/ca_key.pem -CAcreateserial -out certs/node1_cert.pem -days 365
```

---

## Running the Demo

```bash
cd sdpms

# Basic 3-node cluster demo (leader election + broadcast + replication)
python main.py --demo

# 25% packet loss injection on Node1
python main.py --test-loss

# Network partition: Node3 isolated for 5 seconds
python main.py --test-partition

# Node3 crash and leader re-election
python main.py --test-crash

# Security rejection tests (replay attack + bad certificate)
python main.py --test-security
```

---

## Running Tests

```bash
cd sdpms
python -m pytest tests/test_sdpms.py -v
# or
python tests/test_sdpms.py
```

The test suite includes:

| Test Class | What It Covers |
|---|---|
| `TestSessionContextCrypto` | AES-256-GCM encrypt/decrypt roundtrip, nonce uniqueness, tamper rejection |
| `TestSignatureVerification` | Ed25519 valid/invalid/wrong-key signature verification |
| `TestMessageInterceptor` | 100% loss drops all packets; 0% loss delivers all; 200 ms delay is measurable |
| `TestLogIntegrity` | SHA-256 hash chain correctness and determinism |
| `TestNodeStatus` | Initial FOLLOWER state; anti-replay sequence counter rejects stale frames |
| `TestIntegration` | Full two-node TLS handshake, ECDH key exchange, end-to-end DATA delivery, replay rejection |

> **Note:** `TestLogIntegrity`, `TestNodeStatus`, and `TestIntegration` require the `certs/` directory to be present and will be skipped automatically if certificates are missing.

---

## Architecture

### Cluster Topology

SDPMS runs as a three-node cluster on loopback (`127.0.0.1`) using ports `10001`–`10003`. Each node is a peer; connections are maintained bidirectionally with exponential back-off reconnect logic.

```
Node1 (10001) ──── Node2 (10002)
    \                  /
     ──── Node3 (10003)
```

### Raft Consensus

| Parameter | Value |
|---|---|
| Heartbeat interval | 0.5 s |
| Election timeout | 1.5 – 3.0 s (randomised) |
| Cluster size | 3 nodes (majority = 2) |

- The leader broadcasts `RAFT_HEARTBEAT` every 0.5 s.  
- A follower that receives no heartbeat within its randomised election timeout transitions to `CANDIDATE`, increments its term, votes for itself, and sends `RAFT_VOTE_REQ` to peers.  
- A `CANDIDATE` that receives votes from a majority becomes `LEADER`.

### Log Replication

Every `DATA` message received by the leader is appended to a SHA-256 hash-chained log and broadcast to followers via `REPLICATE` messages. When a node reconnects after a crash or partition, it sends a `SYNC_REQUEST` with its current log length; the leader responds with `SYNC_ENTRY` messages for each missing entry in order.

---

## Security Architecture

SDPMS implements **defence-in-depth** across three independent cryptographic layers:

### Layer 1 — SSL/TLS Mutual Authentication (Transport)

- **Protocol:** TLS 1.2 minimum (`ssl.TLSVersion.TLSv1_2`)
- **Mode:** `ssl.CERT_REQUIRED` on both server and client contexts
- **Extra check:** After the TLS handshake, the peer certificate's Common Name (CN) is verified to match the expected `Node<id>` identity — preventing a valid-but-wrong certificate from being used for impersonation

**Relevant code:** `_make_ssl_context()`, `_verify_peer_cert()` in `node.py`

### Layer 2 — ECDH Key Exchange + AES-256-GCM Encryption (Application)

Immediately after TLS, each connection performs an independent application-level key exchange:

1. Connecting node sends a JSON `hello` containing its `node_id`, X25519 ephemeral public key (`dh_pub`), and Ed25519 signing public key (`sign_pub`).
2. Accepting node replies with its own keys.
3. Both sides compute the ECDH shared secret and derive a 256-bit AES key via `HKDF-SHA-256` with label `sdpms-session-key`.
4. All subsequent messages are encrypted with `AES-256-GCM` using a fresh 12-byte random nonce per message.

**Wire format:** `[12-byte nonce] || [GCM ciphertext + tag]`

This layer provides **perfect forward secrecy** at the application level — each connection generates a fresh ephemeral X25519 key pair.

**Relevant code:** `_handle_incoming()`, `_do_connect()`, `SessionContext.encrypt()` / `decrypt()` in `node.py`

### Layer 3 — Ed25519 Digital Signatures (Message Authenticity)

Every outgoing message is signed before encryption:

- The canonical JSON serialisation (sorted keys, no spaces) of the full payload — including `seq`, `ts`, `type`, `from`, and `data` — is signed with the sender's Ed25519 private key.
- The hex-encoded signature is appended as a `sig` field.
- The receiver verifies the signature using the sender's Ed25519 public key obtained during the ECDH handshake.
- Messages with a missing or invalid signature are silently dropped.

**Relevant code:** `_send_to()`, `_message_loop()`, `SessionContext.verify_signature()` in `node.py`

### Anti-Replay Protection

A per-peer monotonic sequence counter (`_peer_seq`) rejects any message whose `seq` value is not strictly greater than the last observed value for that peer. Replayed messages are logged as `Replay detected` and discarded.

**Relevant code:** `_message_loop()` seq check in `node.py`

### Data Integrity — SHA-256 Hash Chaining

Each log entry contains:

| Field | Description |
|---|---|
| `index` | Position in the log |
| `term` | Raft term at creation time |
| `data` | Application payload |
| `ts` | Creation timestamp |
| `prev` | SHA-256 hash of the preceding entry |
| `hash` | SHA-256 hash of this entry |

Any alteration of a log entry invalidates all subsequent `prev` pointers.

**Relevant code:** `_append_log()` in `node.py`

---

## Fault Injection

`failure_injection.py` provides the `FailureInjector` class with the following capabilities:

| Method | Effect |
|---|---|
| `crash_node(node, after_s)` | Calls `node.shutdown()` after an optional delay |
| `inject_loss(node, loss_rate)` | Installs a `MessageInterceptor` that randomly drops outgoing messages |
| `remove_loss(node)` | Uninstalls the loss interceptor |
| `inject_delay(node, delay_ms)` | Installs a `MessageInterceptor` that adds a fixed delay to each send |
| `partition(group_a, group_b, duration_s)` | Blocks all sends between two node groups; auto-heals after `duration_s` if provided |
| `heal_partition()` | Manually heals a partition |
| `setup_replay_test(node, delay_s)` | Captures outgoing packets and replays them after a delay |

---

## Configuration

`tests/config/sdpms.json` documents the cluster parameters:

```json
{
  "nodes": [
    { "node_id": 1, "host": "127.0.0.1", "port": 10001, "certfile": "certs/node1_cert.pem", "keyfile": "certs/node1_key.pem" },
    { "node_id": 2, "host": "127.0.0.1", "port": 10002, "certfile": "certs/node2_cert.pem", "keyfile": "certs/node2_key.pem" },
    { "node_id": 3, "host": "127.0.0.1", "port": 10003, "certfile": "certs/node3_cert.pem", "keyfile": "certs/node3_key.pem" }
  ],
  "ca_certfile": "certs/ca_cert.pem",
  "raft": {
    "election_timeout_min_s": 1.5,
    "election_timeout_max_s": 3.0,
    "heartbeat_interval_s": 0.5
  },
  "security": {
    "min_tls_version": "TLSv1.2",
    "require_client_cert": true,
    "key_exchange": "X25519-ECDH",
    "symmetric_cipher": "AES-256-GCM",
    "signing": "Ed25519",
    "anti_replay": "monotonic_sequence"
  }
}
```

---

## Reliability Results

Four failure scenarios were measured over 10 runs each using `metrics.py`:

| Scenario | Failures | MTTR (s) | ±σ (s) | Availability |
|---|---|---|---|---|
| S1 — Node crash | 1/10 | 1.329 | 0.021 | 88.92% |
| S2 — Network partition | 0/10 | 1.023 | 0.015 | 91.48% |
| S3 — 30% packet loss | 0/10 | 1.024 | 0.008 | 91.46% |
| S4 — Combined (crash + 20% loss) | 1/10 | 1.332 | 0.027 | 88.90% |

Charts are saved to `reliability_chart.png` (MTTR & availability bars) and `recovery_timeline.png` (per-run scatter plot).

---

## Message Types

| Type | Direction | Description |
|---|---|---|
| `DATA` | Any → Any | Application telemetry payload |
| `REPLICATE` | Leader → Followers | Replicates a log entry |
| `RAFT_VOTE_REQ` | Candidate → Peers | Requests a vote for an election term |
| `RAFT_VOTE` | Peer → Candidate | Vote grant/deny response |
| `RAFT_HEARTBEAT` | Leader → Followers | Keeps followers from timing out |
| `SYNC_REQUEST` | Recovering node → Peers | Sends current log length to request missing entries |
| `SYNC_ENTRY` | Leader → Recovering node | Delivers one missing log entry |
| `DISCOVER` | Node → Peers | Announces presence for dynamic peer discovery |
| `ROUTE` | Relay node → Target | Routes a message through an intermediate peer |

---

## Known Limitations & Future Work

- **Fire-and-forget replication:** The leader does not wait for majority write acknowledgement before considering an entry committed. Adding explicit ACKs would provide linearisability at the cost of higher write latency.
- **In-memory log:** The replicated log is not persisted to disk. Adding a write-ahead log (WAL) would allow nodes to recover their state after a process restart without relying on `SYNC_REQUEST`.
- **Pre-vote phase:** A partitioned node rejoining with a stale high term can disrupt an established leader. Implementing the Raft pre-vote extension would prevent this and reduce the S4 failure spikes.
- **Election timeout floor:** Lowering `ELECTION_TIMEOUT_MIN` from 1.5 s to 0.5 s would cut MTTR for crash scenarios at the cost of more false elections on high-latency networks.

---

## References

- D. Ongaro and J. Ousterhout, "In search of an understandable consensus algorithm," USENIX ATC 2014. https://raft.github.io/raft.pdf
- CA Cryptography Project, `cryptography` library. https://cryptography.io/en/latest/
- NIST FIPS 180-4, Secure Hash Standard (SHS). https://doi.org/10.6028/NIST.FIPS.180-4
- D. J. Bernstein, "Curve25519: New Diffie-Hellman speed records," PKC 2006.
- NIST SP 800-38D, Recommendation for GCM and GMAC. https://doi.org/10.6028/NIST.SP.800-38D
