"""
SDPMS - Secure Distributed Pacemaker Monitoring System
EGEN 5202 - Secure System Engineering, Carleton University
Author: Maitry Dharmeshbhai Vyas (101363456)

node.py  — Core Node implementation
Provides:
  - SSL/TLS mutual authentication with CA-signed certificates
  - ECDH key exchange → per-session AES-256-GCM symmetric encryption
  - ECDSA digital signatures for message authenticity
  - Raft-style leader election & heartbeat
  - Data replication across peers
  - Fault-tolerant reconnection with exponential back-off
  - Dynamic peer discovery & message routing
  - State synchronization on node recovery (SYNC_REQUEST / SYNC_ENTRY)
  - Comprehensive structured logging
"""

import socket
import threading
import ssl
import json
import time
import logging
import hashlib
import os
import struct
import random
from enum import Enum
from typing import Dict, Optional, Tuple, Callable

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend
from cryptography.x509 import load_pem_x509_certificate
from cryptography.exceptions import InvalidSignature


# ─────────────────────────────────────────────
#  Logging
# ─────────────────────────────────────────────
def setup_logger(name: str, log_file: str, level=logging.DEBUG) -> logging.Logger:
    os.makedirs("logs", exist_ok=True)
    fmt = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    handler_file = logging.FileHandler(log_file)
    handler_file.setFormatter(fmt)
    handler_con = logging.StreamHandler()
    handler_con.setFormatter(fmt)
    logger = logging.getLogger(name)
    logger.setLevel(level)
    if not logger.handlers:
        logger.addHandler(handler_file)
        logger.addHandler(handler_con)
    return logger


# ─────────────────────────────────────────────
#  Raft state
# ─────────────────────────────────────────────
class RaftState(Enum):
    FOLLOWER  = "FOLLOWER"
    CANDIDATE = "CANDIDATE"
    LEADER    = "LEADER"


# ─────────────────────────────────────────────
#  Session crypto context (per peer connection)
# ─────────────────────────────────────────────
class SessionContext:
    """
    Holds the AES-256-GCM symmetric key derived via ECDH for one peer session.
    Also holds the peer's Ed25519 public key for signature verification.
    """

    def __init__(self, symmetric_key: bytes, peer_signing_pub: Ed25519PublicKey):
        self.aesgcm = AESGCM(symmetric_key)
        self.peer_signing_pub = peer_signing_pub
        self._lock = threading.Lock()

    def encrypt(self, plaintext: bytes) -> bytes:
        nonce = os.urandom(12)
        ct = self.aesgcm.encrypt(nonce, plaintext, None)
        # Wire format: 12-byte nonce || ciphertext
        return nonce + ct

    def decrypt(self, data: bytes) -> bytes:
        nonce, ct = data[:12], data[12:]
        return self.aesgcm.decrypt(nonce, ct, None)

    def verify_signature(self, message: bytes, signature: bytes) -> bool:
        try:
            self.peer_signing_pub.verify(signature, message)
            return True
        except InvalidSignature:
            return False


# ─────────────────────────────────────────────
#  Wire protocol helpers
# ─────────────────────────────────────────────
MSG_HEADER = struct.Struct("!I")   # 4-byte big-endian length prefix


def send_msg(sock: ssl.SSLSocket, payload: bytes):
    """Length-prefix framing: 4-byte length header then payload."""
    sock.sendall(MSG_HEADER.pack(len(payload)) + payload)


def recv_msg(sock: ssl.SSLSocket) -> Optional[bytes]:
    """Receive one framed message, return None on EOF."""
    raw = _recv_exact(sock, 4)
    if raw is None:
        return None
    (length,) = MSG_HEADER.unpack(raw)
    return _recv_exact(sock, length)


def _recv_exact(sock: ssl.SSLSocket, n: int) -> Optional[bytes]:
    buf = b""
    while len(buf) < n:
        try:
            chunk = sock.recv(n - len(buf))
        except (OSError, ssl.SSLError):
            return None
        if not chunk:
            return None
        buf += chunk
    return buf


# ─────────────────────────────────────────────
#  Node
# ─────────────────────────────────────────────
class Node:
    """
    A node in the Secure Distributed Pacemaker Monitoring System.

    Security layers
    ───────────────
    1. SSL/TLS 1.3  – mutual certificate auth (CA-verified), channel encryption.
    2. ECDH (X25519) – application-layer session key exchange; each connection
       derives an independent AES-256-GCM key so forward secrecy holds even if
       the TLS session key is compromised.
    3. Ed25519 signatures – every application message is signed; receivers verify
       the signature before trusting content (authenticates the logical node
       identity beyond the TLS certificate).

    Why both TLS and the application crypto layer?
    ───────────────────────────────────────────────
    TLS protects the transport channel; the ECDH+AES layer protects the payload
    independently (defence-in-depth). TLS termination at a load-balancer or proxy
    would strip TLS protection, but the application-layer encryption survives.
    Signatures authenticate the sending *node identity* (not just the connection),
    preventing a compromised intermediate node from injecting forged messages.

    State synchronization on recovery
    ───────────────────────────────────
    When a node reconnects after a crash or partition it sends a SYNC_REQUEST
    containing its current log length. The leader responds with one SYNC_ENTRY
    message per missing log entry. The recovering node applies each entry in
    order before resuming normal operation, preventing stale or inconsistent
    data from being served.
    """

    ELECTION_TIMEOUT_MIN = 1.5   # seconds
    ELECTION_TIMEOUT_MAX = 3.0
    HEARTBEAT_INTERVAL   = 0.5
    RECONNECT_MAX_DELAY  = 30.0
    RECV_TIMEOUT         = 10.0

    def __init__(
        self,
        node_id: int,
        host: str,
        port: int,
        certfile: str,
        keyfile: str,
        ca_certfile: str,
        peers_config: list,          # [{"node_id": 2, "host": ..., "port": ...}, ...]
        on_message: Optional[Callable] = None,
    ):
        self.node_id      = node_id
        self.host         = host
        self.port         = port
        self.certfile     = certfile
        self.keyfile      = keyfile
        self.ca_certfile  = ca_certfile
        self.peers_config: list = peers_config
        self.on_message   = on_message   # callback(node_id, msg_dict)

        self.logger = setup_logger(
            f"Node{node_id}", f"logs/node{node_id}.log"
        )

        # ── Signing key (Ed25519) ──────────────────────────────────────────
        self._signing_key = Ed25519PrivateKey.generate()
        self._signing_pub_bytes = self._signing_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

        # ── SSL context ────────────────────────────────────────────────────
        self._ssl_server_ctx = self._make_ssl_context(server_side=True)
        self._ssl_client_ctx = self._make_ssl_context(server_side=False)

        # ── Peer state ─────────────────────────────────────────────────────
        self._peer_conns:    Dict[int, ssl.SSLSocket]  = {}
        self._peer_sessions: Dict[int, SessionContext] = {}
        self._peer_lock = threading.Lock()

        # ── Replicated log ────────────────────────────────────────────────
        self._log:      list = []   # list of {"term": int, "data": str, "hash": str}
        self._log_lock  = threading.Lock()

        # ── Raft state ────────────────────────────────────────────────────
        self._raft_state     = RaftState.FOLLOWER
        self._current_term   = 0
        self._voted_for:     Optional[int] = None
        self._votes_received: set = set()
        self._leader_id:     Optional[int] = None
        self._last_heartbeat = time.time()
        self._raft_lock      = threading.Lock()

        # ── Sequence counter (anti-replay) ────────────────────────────────
        self._seq = 0
        self._peer_seq: Dict[int, int] = {}   # last seen seq per peer

        self._running = False
        self.logger.info(
            "Node %d initialised at %s:%d", node_id, host, port
        )

    # ── SSL context factory ──────────────────────────────────────────────

    def _make_ssl_context(self, server_side: bool) -> ssl.SSLContext:
        ctx = ssl.SSLContext(
            ssl.PROTOCOL_TLS_SERVER if server_side else ssl.PROTOCOL_TLS_CLIENT
        )
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=self.certfile, keyfile=self.keyfile)
        ctx.load_verify_locations(cafile=self.ca_certfile)
        if server_side:
            ctx.verify_mode = ssl.CERT_REQUIRED
        else:
            ctx.verify_mode    = ssl.CERT_REQUIRED
            ctx.check_hostname = False
        return ctx

    # ── Certificate CN verification ──────────────────────────────────────

    def _verify_peer_cert(self, conn: ssl.SSLSocket, expected_cn: str) -> bool:
        """
        Extra identity check: verify the peer's Common Name matches
        what we expect. The SSL context already verified the cert chain
        against the CA. This prevents misuse of another valid cert.
        """
        der = conn.getpeercert(binary_form=True)
        if der is None:
            self.logger.warning("No peer certificate received")
            return False
        cert = load_pem_x509_certificate(
            ssl.DER_cert_to_PEM_cert(der).encode(), default_backend()
        )
        cn = cert.subject.get_attributes_for_oid(
            __import__(
                "cryptography.x509.oid",
                fromlist=["NameOID"],
            ).NameOID.COMMON_NAME
        )[0].value
        fp = hashlib.sha256(der).hexdigest()
        self.logger.debug("Peer cert CN=%s  SHA-256=%s…", cn, fp[:16])
        if cn != expected_cn:
            self.logger.error(
                "CN mismatch: expected %s got %s", expected_cn, cn
            )
            return False
        return True

    # ── Server side ──────────────────────────────────────────────────────

    def start_server(self):
        self._running = True
        raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        raw.bind((self.host, self.port))
        raw.listen(10)
        self.logger.info("Listening on %s:%d", self.host, self.port)

        threading.Thread(target=self._raft_timer, daemon=True).start()

        while self._running:
            try:
                raw.settimeout(1.0)
                try:
                    client_raw, addr = raw.accept()
                except socket.timeout:
                    continue
                conn = self._ssl_server_ctx.wrap_socket(
                    client_raw, server_side=True
                )
                threading.Thread(
                    target=self._handle_incoming,
                    args=(conn, addr),
                    daemon=True,
                ).start()
            except Exception as exc:
                if self._running:
                    self.logger.error("Accept error: %s", exc)
        raw.close()

    def _handle_incoming(self, conn: ssl.SSLSocket, addr):
        """
        Handshake protocol (server side):
          1. Receive peer's node_id + X25519 pub key + Ed25519 signing pub key
          2. Verify TLS cert CN matches Node<id>
          3. Send our X25519 pub + Ed25519 signing pub
          4. Derive shared AES-256-GCM key via HKDF(ECDH secret)
          5. Request log sync so peer can catch up if recovering
          6. Enter message loop
        """
        self.logger.info("Incoming connection from %s", addr)
        peer_id = None
        try:
            conn.settimeout(self.RECV_TIMEOUT)

            # ── Step 1: receive peer hello ─────────────────────────────
            hello_raw = recv_msg(conn)
            if hello_raw is None:
                raise ConnectionError("No hello received")
            hello = json.loads(hello_raw)
            peer_id             = hello["node_id"]
            peer_dh_pub_bytes   = bytes.fromhex(hello["dh_pub"])
            peer_sign_pub_bytes = bytes.fromhex(hello["sign_pub"])

            # ── Step 2: CN check ────────────────────────────────────────
            if not self._verify_peer_cert(conn, f"Node{peer_id}"):
                raise PermissionError(
                    f"CN verification failed for peer {peer_id}"
                )

            # ── Step 3: send our hello ──────────────────────────────────
            our_dh_priv = X25519PrivateKey.generate()
            our_dh_pub  = our_dh_priv.public_key().public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
            reply = json.dumps({
                "node_id":  self.node_id,
                "dh_pub":   our_dh_pub.hex(),
                "sign_pub": self._signing_pub_bytes.hex(),
            }).encode()
            send_msg(conn, reply)

            # ── Step 4: derive session key ──────────────────────────────
            from cryptography.hazmat.primitives.asymmetric.x25519 import (
                X25519PublicKey,
            )
            peer_dh_pub   = X25519PublicKey.from_public_bytes(peer_dh_pub_bytes)
            shared_secret = our_dh_priv.exchange(peer_dh_pub)
            key = HKDF(
                algorithm=hashes.SHA256(), length=32,
                salt=None, info=b"sdpms-session-key",
            ).derive(shared_secret)
            peer_sign_pub = Ed25519PublicKey.from_public_bytes(
                peer_sign_pub_bytes
            )
            session = SessionContext(key, peer_sign_pub)

            with self._peer_lock:
                self._peer_conns[peer_id]    = conn
                self._peer_sessions[peer_id] = session
                self._peer_seq[peer_id]      = -1

            self.logger.info(
                "Session established with Node%d (ECDH+AES-256-GCM+Ed25519)",
                peer_id,
            )

            # ── Step 5: trigger state sync ──────────────────────────────
            # Ask the peer for any log entries they have that we are missing.
            # If we are the recovering node this fills our log gaps before
            # we start processing new messages.
            self._request_log_sync(peer_id)

            self._message_loop(conn, peer_id, session)

        except Exception as exc:
            self.logger.error("Incoming handler error: %s", exc)
        finally:
            try:
                conn.close()
            except Exception:
                pass
            if peer_id is not None:
                with self._peer_lock:
                    self._peer_conns.pop(peer_id, None)
                    self._peer_sessions.pop(peer_id, None)
                self.logger.info("Connection closed with Node%d", peer_id)

    # ── Client side ──────────────────────────────────────────────────────

    def connect_to_peer(self, peer_id: int, peer_host: str, peer_port: int):
        """Attempt connection with exponential back-off. Runs in its own thread."""
        delay = 1.0
        while self._running:
            try:
                self._do_connect(peer_id, peer_host, peer_port)
                delay = 1.0   # reset on success
            except Exception as exc:
                self.logger.warning(
                    "Could not connect to Node%d: %s  (retry in %.1fs)",
                    peer_id, exc, delay,
                )
                time.sleep(delay)
                delay = min(delay * 2, self.RECONNECT_MAX_DELAY)

    def _do_connect(self, peer_id: int, peer_host: str, peer_port: int):
        """
        Client-side handshake (mirror of _handle_incoming):
          1. Send our hello (node_id + X25519 pub + Ed25519 signing pub)
          2. Receive peer's hello
          3. Verify peer cert CN
          4. Derive shared key
          5. Request log sync so we can catch up if recovering
          6. Enter message loop
        """
        raw  = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        conn = self._ssl_client_ctx.wrap_socket(
            raw, server_hostname=f"Node{peer_id}"
        )
        conn.connect((peer_host, peer_port))
        conn.settimeout(self.RECV_TIMEOUT)

        our_dh_priv = X25519PrivateKey.generate()
        our_dh_pub  = our_dh_priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        hello = json.dumps({
            "node_id":  self.node_id,
            "dh_pub":   our_dh_pub.hex(),
            "sign_pub": self._signing_pub_bytes.hex(),
        }).encode()
        send_msg(conn, hello)

        reply_raw = recv_msg(conn)
        if reply_raw is None:
            raise ConnectionError("No hello reply")
        reply               = json.loads(reply_raw)
        peer_dh_pub_bytes   = bytes.fromhex(reply["dh_pub"])
        peer_sign_pub_bytes = bytes.fromhex(reply["sign_pub"])

        if not self._verify_peer_cert(conn, f"Node{peer_id}"):
            raise PermissionError(f"CN mismatch for Node{peer_id}")

        from cryptography.hazmat.primitives.asymmetric.x25519 import (
            X25519PublicKey,
        )
        peer_dh_pub   = X25519PublicKey.from_public_bytes(peer_dh_pub_bytes)
        shared_secret = our_dh_priv.exchange(peer_dh_pub)
        key = HKDF(
            algorithm=hashes.SHA256(), length=32,
            salt=None, info=b"sdpms-session-key",
        ).derive(shared_secret)
        peer_sign_pub = Ed25519PublicKey.from_public_bytes(peer_sign_pub_bytes)
        session = SessionContext(key, peer_sign_pub)

        with self._peer_lock:
            self._peer_conns[peer_id]    = conn
            self._peer_sessions[peer_id] = session
            self._peer_seq[peer_id]      = -1

        self.logger.info(
            "Connected to Node%d (ECDH+AES-256-GCM+Ed25519)", peer_id
        )

        # ── Trigger state sync ──────────────────────────────────────────
        # Tell the peer our current log size so they can send anything
        # we missed while we were disconnected / crashed.
        self._request_log_sync(peer_id)

        self._message_loop(conn, peer_id, session)

    # ── Message loop ─────────────────────────────────────────────────────

    def _message_loop(
        self, conn: ssl.SSLSocket, peer_id: int, session: SessionContext
    ):
        """Receive, decrypt, verify, dispatch messages from one peer."""
        while self._running:
            try:
                raw = recv_msg(conn)
                if raw is None:
                    break
                plain = session.decrypt(raw)
                frame = json.loads(plain)

                # ── Signature verification ──────────────────────────────
                sig_hex = frame.pop("sig", None)
                if sig_hex is None:
                    self.logger.warning(
                        "Missing signature from Node%d", peer_id
                    )
                    continue
                payload_bytes = json.dumps(
                    frame, separators=(",", ":"), sort_keys=True
                ).encode()
                if not session.verify_signature(
                    payload_bytes, bytes.fromhex(sig_hex)
                ):
                    self.logger.error(
                        "INVALID SIGNATURE from Node%d — message dropped",
                        peer_id,
                    )
                    continue

                # ── Anti-replay: monotonic sequence check ───────────────
                seq = frame.get("seq", -1)
                with self._peer_lock:
                    last_seq = self._peer_seq.get(peer_id, -1)
                    if seq <= last_seq:
                        self.logger.warning(
                            "Replay detected from Node%d (seq %d ≤ %d)",
                            peer_id, seq, last_seq,
                        )
                        continue
                    self._peer_seq[peer_id] = seq

                self._dispatch(peer_id, frame)

            except Exception as exc:
                self.logger.debug(
                    "Message loop error (Node%d): %s", peer_id, exc
                )
                break

    # ── Dispatch ─────────────────────────────────────────────────────────

    def _dispatch(self, peer_id: int, frame: dict):
        mtype = frame.get("type")
        if   mtype == "DATA":           self._handle_data(peer_id, frame)
        elif mtype == "REPLICATE":      self._handle_replicate(peer_id, frame)
        elif mtype == "RAFT_VOTE_REQ":  self._handle_vote_request(peer_id, frame)
        elif mtype == "RAFT_VOTE":      self._handle_vote(peer_id, frame)
        elif mtype == "RAFT_HEARTBEAT": self._handle_heartbeat(peer_id, frame)
        elif mtype == "DISCOVER":       self._handle_discover(peer_id, frame)
        elif mtype == "ROUTE":          self._handle_route(frame)
        elif mtype == "SYNC_REQUEST":   self._handle_sync_request(peer_id, frame)
        elif mtype == "SYNC_ENTRY":     self._handle_sync_entry(peer_id, frame)
        else:
            self.logger.debug(
                "Unknown message type '%s' from Node%d", mtype, peer_id
            )

    # ── Data & replication handlers ───────────────────────────────────────

    def _handle_data(self, peer_id: int, frame: dict):
        data = frame.get("data")
        self.logger.info("DATA from Node%d: %s", peer_id, data)
        if self.on_message:
            self.on_message(peer_id, frame)
        with self._raft_lock:
            is_leader = self._raft_state == RaftState.LEADER
        if is_leader:
            self._append_log(data)
            self._replicate_to_peers(data)

    def _handle_replicate(self, peer_id: int, frame: dict):
        entry = frame.get("entry")
        self._append_log_entry(entry)
        self.logger.info("Replicated log entry from Node%d", peer_id)

    # ── State synchronization on recovery ────────────────────────────────

    def _request_log_sync(self, peer_id: int):
        """
        Send our current log length to peer_id.  If they are the leader
        (or have entries we lack) they will respond with SYNC_ENTRY messages
        for each missing entry.  Called immediately after every (re)connect
        so a recovering node fills its log gap before processing new traffic.
        """
        with self._log_lock:
            my_index = len(self._log)
        self._send_to(peer_id, {
            "type":       "SYNC_REQUEST",
            "from_index": my_index,
        })
        self.logger.info(
            "SYNC_REQUEST sent to Node%d (local log has %d entries)",
            peer_id, my_index,
        )

    def _handle_sync_request(self, peer_id: int, frame: dict):
        """
        A peer is catching up after a crash or partition.
        Only the current leader responds authoritatively; followers skip.
        Sends one SYNC_ENTRY per missing log entry in order.
        """
        with self._raft_lock:
            is_leader = (self._raft_state == RaftState.LEADER)
        if not is_leader:
            # Only the leader has the authoritative log
            return

        from_index = frame.get("from_index", 0)
        with self._log_lock:
            missing = list(self._log[from_index:])

        if not missing:
            self.logger.info(
                "SYNC_REQUEST from Node%d — already up to date (index=%d)",
                peer_id, from_index,
            )
            return

        self.logger.info(
            "Sending %d missing log entries to Node%d (from index %d)",
            len(missing), peer_id, from_index,
        )
        for entry in missing:
            self._send_to(peer_id, {"type": "SYNC_ENTRY", "entry": entry})

    def _handle_sync_entry(self, peer_id: int, frame: dict):
        """
        Receive a single missing log entry from the leader during recovery.
        Only accepted if the entry's index is exactly the next expected index,
        preventing duplicates and out-of-order application.
        Recovery complete criterion: log_size converges with leader's log_size.
        """
        entry = frame.get("entry")
        if entry is None:
            return
        with self._log_lock:
            expected = len(self._log)
            entry_index = entry.get("index", -1)
            if entry_index == expected:
                self._log.append(entry)
                self.logger.info(
                    "SYNC_ENTRY applied — index=%d term=%d data='%s'",
                    entry_index,
                    entry.get("term", -1),
                    str(entry.get("data", ""))[:60],
                )
            elif entry_index < expected:
                self.logger.debug(
                    "SYNC_ENTRY duplicate skipped — got index=%d already have %d",
                    entry_index, expected,
                )
            else:
                self.logger.warning(
                    "SYNC_ENTRY out of order — got index=%d expected=%d, "
                    "requesting full sync",
                    entry_index, expected,
                )
                # Re-request sync from this peer to recover ordering
                threading.Thread(
                    target=self._request_log_sync,
                    args=(peer_id,),
                    daemon=True,
                ).start()

    # ── Send helpers ─────────────────────────────────────────────────────

    def _next_seq(self) -> int:
        self._seq += 1
        return self._seq

    def _send_to(self, peer_id: int, payload: dict):
        """Sign + encrypt + frame-send a message to one peer."""
        with self._peer_lock:
            conn    = self._peer_conns.get(peer_id)
            session = self._peer_sessions.get(peer_id)
        if conn is None or session is None:
            self.logger.debug("No connection to Node%d", peer_id)
            return
        try:
            payload["seq"] = self._next_seq()
            payload["ts"]  = time.time()
            canonical = json.dumps(
                payload, separators=(",", ":"), sort_keys=True
            ).encode()
            sig = self._signing_key.sign(canonical).hex()
            payload["sig"] = sig
            encrypted = session.encrypt(
                json.dumps(payload, separators=(",", ":")).encode()
            )
            send_msg(conn, encrypted)
        except Exception as exc:
            self.logger.warning("Send to Node%d failed: %s", peer_id, exc)

    def send_data(self, data: str, target_id: Optional[int] = None):
        """
        Send a DATA message.  If target_id is None, broadcast to all peers.
        If the target is not directly connected, route through a known peer.
        """
        payload = {"type": "DATA", "from": self.node_id, "data": data}
        if target_id is None:
            with self._peer_lock:
                peer_ids = list(self._peer_conns.keys())
            for pid in peer_ids:
                self._send_to(pid, dict(payload))
            self.logger.info("Broadcast: %s", data)
        else:
            with self._peer_lock:
                direct    = target_id in self._peer_conns
                relay_ids = list(self._peer_conns.keys())
            if direct:
                self._send_to(target_id, payload)
            else:
                if relay_ids:
                    relay  = relay_ids[0]
                    routed = {
                        "type":   "ROUTE",
                        "target": target_id,
                        "inner":  payload,
                    }
                    self._send_to(relay, routed)
                    self.logger.info(
                        "Routed message to Node%d via Node%d", target_id, relay
                    )
                else:
                    self.logger.warning("No path to Node%d", target_id)

    def _handle_route(self, frame: dict):
        target = frame.get("target")
        inner  = frame.get("inner")
        with self._peer_lock:
            direct = target in self._peer_conns
        if direct:
            self._send_to(target, inner)
        else:
            self.logger.warning(
                "Cannot route to Node%d — not connected", target
            )

    # ── Replicated log ────────────────────────────────────────────────────

    def _append_log(self, data: str) -> dict:
        with self._raft_lock:
            term = self._current_term
        with self._log_lock:
            prev_hash = self._log[-1]["hash"] if self._log else "0" * 64
            entry = {
                "index": len(self._log),
                "term":  term,
                "data":  data,
                "ts":    time.time(),
                "prev":  prev_hash,
            }
            entry["hash"] = hashlib.sha256(
                json.dumps(entry, sort_keys=True).encode()
            ).hexdigest()
            self._log.append(entry)
            self.logger.debug("Log entry appended (index=%d)", entry["index"])
            return entry

    def _append_log_entry(self, entry: dict):
        with self._log_lock:
            self._log.append(entry)

    def _replicate_to_peers(self, data: str):
        entry = self._append_log(data)
        payload = {"type": "REPLICATE", "entry": entry}
        with self._peer_lock:
            peer_ids = list(self._peer_conns.keys())
        for pid in peer_ids:
            self._send_to(pid, dict(payload))

    # ── Raft ─────────────────────────────────────────────────────────────

    def _raft_timer(self):
        while self._running:
            time.sleep(0.1)
            with self._raft_lock:
                state = self._raft_state
            if state == RaftState.LEADER:
                self._send_heartbeats()
                time.sleep(self.HEARTBEAT_INTERVAL)
            else:
                timeout = random.uniform(
                    self.ELECTION_TIMEOUT_MIN, self.ELECTION_TIMEOUT_MAX
                )
                elapsed = time.time() - self._last_heartbeat
                if elapsed >= timeout:
                    self._start_election()

    def _start_election(self):
        with self._raft_lock:
            self._raft_state     = RaftState.CANDIDATE
            self._current_term  += 1
            self._voted_for      = self.node_id
            self._votes_received = {self.node_id}
            term = self._current_term
        self._last_heartbeat = time.time()
        self.logger.info("Starting election for term %d", term)
        req = {
            "type":      "RAFT_VOTE_REQ",
            "term":      term,
            "candidate": self.node_id,
        }
        with self._peer_lock:
            peer_ids = list(self._peer_conns.keys())
        for pid in peer_ids:
            self._send_to(pid, dict(req))

    def _handle_vote_request(self, peer_id: int, frame: dict):
        term      = frame["term"]
        candidate = frame["candidate"]
        with self._raft_lock:
            grant = False
            if term > self._current_term:
                self._current_term = term
                self._raft_state   = RaftState.FOLLOWER
                self._voted_for    = None
            if term >= self._current_term and (
                self._voted_for is None or self._voted_for == candidate
            ):
                self._voted_for  = candidate
                grant            = True
                self._last_heartbeat = time.time()
        self._send_to(
            peer_id,
            {"type": "RAFT_VOTE", "term": term, "granted": grant},
        )

    def _handle_vote(self, peer_id: int, frame: dict):
        with self._raft_lock:
            if (
                self._raft_state == RaftState.CANDIDATE
                and frame.get("granted")
                and frame["term"] == self._current_term
            ):
                self._votes_received.add(peer_id)
                total    = len(self.peers_config) + 1
                majority = total // 2 + 1
                if len(self._votes_received) >= majority:
                    self._raft_state = RaftState.LEADER
                    self._leader_id  = self.node_id
                    self.logger.info(
                        "Elected LEADER for term %d (%d/%d votes)",
                        self._current_term,
                        len(self._votes_received),
                        total,
                    )

    def _send_heartbeats(self):
        with self._raft_lock:
            term = self._current_term
        hb = {
            "type":   "RAFT_HEARTBEAT",
            "term":   term,
            "leader": self.node_id,
        }
        with self._peer_lock:
            peer_ids = list(self._peer_conns.keys())
        for pid in peer_ids:
            self._send_to(pid, dict(hb))

    def _handle_heartbeat(self, peer_id: int, frame: dict):
        term   = frame["term"]
        leader = frame["leader"]
        with self._raft_lock:
            if term >= self._current_term:
                self._current_term = term
                self._raft_state   = RaftState.FOLLOWER
                self._leader_id    = leader
        self._last_heartbeat = time.time()
        self.logger.debug(
            "Heartbeat from leader Node%d (term %d)", leader, term
        )

    # ── Dynamic discovery ─────────────────────────────────────────────────

    def announce_discovery(self):
        """Broadcast our presence to all connected peers."""
        msg = {
            "type":    "DISCOVER",
            "node_id": self.node_id,
            "host":    self.host,
            "port":    self.port,
        }
        with self._peer_lock:
            peer_ids = list(self._peer_conns.keys())
        for pid in peer_ids:
            self._send_to(pid, dict(msg))

    def _handle_discover(self, peer_id: int, frame: dict):
        nid  = frame["node_id"]
        host = frame["host"]
        port = frame["port"]
        self.logger.info(
            "Discovered Node%d at %s:%d (via Node%d)", nid, host, port, peer_id
        )
        with self._peer_lock:
            already = nid in self._peer_conns
        if not already and nid != self.node_id:
            threading.Thread(
                target=self.connect_to_peer,
                args=(nid, host, port),
                daemon=True,
            ).start()

    # ── Status helpers ────────────────────────────────────────────────────

    def get_status(self) -> dict:
        with self._raft_lock:
            raft_state = self._raft_state.value
            term       = self._current_term
            leader     = self._leader_id
        with self._peer_lock:
            connected = list(self._peer_conns.keys())
        with self._log_lock:
            log_len = len(self._log)
        return {
            "node_id":  self.node_id,
            "raft":     raft_state,
            "term":     term,
            "leader":   leader,
            "peers":    connected,
            "log_size": log_len,
        }

    def shutdown(self):
        self._running = False
        with self._peer_lock:
            for conn in self._peer_conns.values():
                try:
                    conn.close()
                except Exception:
                    pass
        self.logger.info("Node%d shut down", self.node_id)