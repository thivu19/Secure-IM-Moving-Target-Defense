"""
    File: client/chat.py
    
    Description:
    - Direct client-to-client chat, secured.
    - After SESSION_START the two clients talk DIRECTLY here; nothing goes back
      through the server. One side listens (responder), the other connects
      (initiator) -- the server told each which role it has.
    - SECURE: once the direct socket is up, both sides run an
      authenticated DH handshake, then every message is sealed/opened through a
      SecureChannel. The key is wiped when the chat ends.

    MTD HOOK (Section 5): the listener socket created here is the stable endpoint
    that migration moves. A migration opens a NEW listener on a new random port and
    re-points the peer there, REUSING this same SecureChannel (keys + sequence
    numbers carry over), so the conversation continues as one logical session.
"""
import socket
import threading
import time

import settings
from common import crypto
from common import messages as M
from common.framing import send_msg, recv_msg
from common.secure_channel import SecureChannel, SecurityError
from client.handshake import peer_handshake
from client.risk import RiskMonitor
from client.migration import (
    create_listener,
    generate_token,
    migration_proof,
    verify_migration_proof,
)

class ChatConnection:
    def __init__(self, session_id, me, peer, role, my_private_key, peer_public_key):
        self.session_id = session_id
        self.me = me
        self.peer = peer
        self.role = role                      # "initiator" or "responder" (from server)
        self.my_private_key = my_private_key
        self.peer_public_key = peer_public_key
        self.sock = None
        self.alive = False
        self.chan = None                      # SecureChannel once the handshake completes
        self._on_message = None
        self._on_close = None
        self._last_frame = None               # last sealed message sent (for the /replay demo)

        self.migration_key = None
        self.migration_epoch = 0
        self.migration_count = 0

        # Configures the monitor for risk events
        self.risk_monitor = RiskMonitor(
            threshold=settings.RISK_THRESHOLD,
            window_sec=10,
            cooldown_sec=settings.RISK_COOLDOWN_SEC,
            max_moves=settings.MAX_MOVES
        )

        self._socket_lock = threading.RLock()
        self._send_lock = threading.Lock()

        # MTD synchronization
        self._recv_lock = threading.Lock()
        self._migration_lock = threading.Lock()
        self._migrating = False
        self._old_socket_drained = threading.Event()
        self._migration_old_sock = None
        self._migration_complete = threading.Event()
        self._migration_complete.set()

    # ---- establishing the direct link ----
    def listen_and_accept(self, bind_host, bind_port):
        """Responder side: wait for the initiator to connect, then handshake.

        MTD HOOK (Section 5): migration re-runs this on a NEW random port.
        """
        lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        lsock.bind((bind_host, bind_port))
        lsock.listen(1)

        self.sock, _ = lsock.accept()
        lsock.close()

        try:
            self._do_handshake()
        except Exception:
            self.risk_monitor.record("non_peer")
            self.sock.close()
            self.sock = None
            raise

        self.alive = True

    def connect(self, host, port):
        """Initiator side: dial the responder's listener, then handshake."""
        self.sock = socket.create_connection((host, port))
        self._do_handshake()                  # SECURE
        self.alive = True

    def _do_handshake(self):
        """Authenticated DH with the peer, then build the per-session SecureChannel."""
        secret = peer_handshake(
            self.sock,
            self.me,
            self.peer,
            self.session_id,
            is_initiator=(self.role == "initiator"),
            my_private_key=self.my_private_key,
            peer_public_key=self.peer_public_key
        )

        self.chan = SecureChannel(
            secret,
            self.session_id,
            is_initiator=(self.role == "initiator"),
            me=self.me
        )

        self.migration_key = crypto.derive_key(
            secret,
            "mtd:migration-proof"
        )

        self.risk_monitor.record("connection")

        if settings.DEBUG:
            print(f"\n[secure] authenticated key exchange with {self.peer} done -- "
                  f"session key derived directly (server never saw it)")

    # ---- messaging ----
    def start_receiver(self, on_message, on_close=None):
        self._on_message = on_message
        self._on_close = on_close

        # Start the message receiver.
        threading.Thread(
            target=self._recv_loop,
            daemon=True
        ).start()

        # Start the automatic risk monitor.
        threading.Thread(
            target=self._risk_monitor_loop,
            daemon=True
        ).start()

    
    def _handle_migrate(self, msg, old_sock):
        """
        Peer side: connect to the new port and acknowledge migration.
        Reuses the existing SecureChannel.
        """

        # Prevent overlapping migrations.
        with self._migration_lock:
            if self._migrating:
                raise RuntimeError("A migration is already in progress")

            if self.migration_count >= settings.MAX_MOVES:
                raise RuntimeError("Maximum number of migrations reached")

            self._migrating = True

        new_sock = None

        try:
            new_port = msg.get("new_port")
            token_hex = msg.get("token")
            epoch = msg.get("epoch")

            # Validate migration information.
            if not isinstance(new_port, int) or not (
                settings.P2P_PORT_MIN <= new_port <= settings.P2P_PORT_MAX
            ):
                raise ValueError("Invalid migration port")

            if not isinstance(token_hex, str):
                raise ValueError("Invalid migration token")

            if not isinstance(epoch, int) or epoch != self.migration_epoch + 1:
                raise ValueError("Invalid migration epoch")

            try:
                token = bytes.fromhex(token_hex)
            except ValueError:
                raise ValueError("Invalid migration token encoding")

            if len(token) != 32:
                raise ValueError("Invalid migration token length")

            if self.migration_key is None:
                raise SecurityError("Migration key is unavailable")

            # Determine the peer's address from the existing connection.
            peer_host = old_sock.getpeername()[0]

            # Connect to the peer's new listening port.
            new_sock = socket.create_connection(
                (peer_host, new_port),
                timeout=10
            )
            new_sock.settimeout(None)

            # Generate proof using the original handshake-derived key.
            proof = migration_proof(
                self.migration_key,
                token,
                epoch
            )

            ack = {
                "type": M.MIGRATE_ACK,
                "proof": proof.hex()
            }

            # Send ACK through the existing SecureChannel.
            with self._send_lock:
                sealed = self.chan.seal(M.encode(ack))
                send_msg(new_sock, M.encode(sealed))

            # Switch to the new socket.
            with self._socket_lock:
                self.sock = new_sock
                self.migration_epoch = epoch
                self.migration_count += 1

            self.risk_monitor.mark_migrated()    

            new_sock = None  # Ownership transferred to the chat connection.

            # Close the old connection after sending the ACK.
            try:
                old_sock.close()
            except OSError:
                pass

            if settings.DEBUG:
                print(f"\n[mtd] migrated connection to port {new_port}")

        except Exception:
            if new_sock is not None:
                try:
                    new_sock.close()
                except OSError:
                    pass
            raise

        finally:
            # Always allow the peer to send messages again.
            with self._migration_lock:
                self._migrating = False


    def is_migrating(self):
        """
        Check if a migration is currently in progress.
        """
        with self._migration_lock:
            return self._migrating

    
    def migrate(self, bind_host=settings.SERVER_HOST):
        """
        Initiate a port migration while preserving the existing SecureChannel.
        """
        if not self.alive or self.chan is None:
            raise ConnectionError("Chat connection is not active")

        # Prevent multiple migrations from running simultaneously.
        with self._migration_lock:
            if self._migrating:
                raise RuntimeError("A migration is already in progress")

            if self.migration_count >= settings.MAX_MOVES:
                raise RuntimeError("Maximum number of migrations reached")

            self._migrating = True

        listener = None
        new_sock = None
        migration_request_sent = False

        try:
            new_epoch = self.migration_epoch + 1

            # Create a new listener on a random available port.
            with self._socket_lock:
                old_sock = self.sock

            if old_sock is None:
                raise ConnectionError("Chat socket is not available")

            listener, new_port = create_listener(
                bind_host,
                old_sock.getsockname()[1]
            )

            token = generate_token()

            # Prepare to track the old socket until it is fully drained.
            with self._socket_lock:
                self._migration_old_sock = old_sock

            self._old_socket_drained.clear()
            self._migration_complete.clear()

            migrate_msg = {
                "type": M.MIGRATE,
                "new_port": new_port,
                "token": token.hex(),
                "epoch": new_epoch
            }

            # Send MIGRATE through the existing secure channel.
            with self._send_lock:
                sealed = self.chan.seal(M.encode(migrate_msg))
                send_msg(old_sock, M.encode(sealed))
                migration_request_sent = True
            if settings.DEBUG:
                print(f"\n[mtd] requesting migration to port {new_port}")

            # Wait for the peer to reconnect.
            listener.settimeout(15)
            new_sock, _ = listener.accept()
            new_sock.settimeout(None)

            # Receive MIGRATE_ACK from the new socket.
            raw_ack = M.decode(recv_msg(new_sock))

            # Wait until the receive thread has drained the old socket.
            if not self._old_socket_drained.wait(timeout=15):
                raise ConnectionError(
                    "Timed out waiting for the old socket to drain"
                )

            # Now it is safe to advance the receive sequence.
            with self._recv_lock:
                inner_ack = self.chan.open(raw_ack)

            ack = M.decode(inner_ack)

            if ack.get("type") != M.MIGRATE_ACK:
                raise SecurityError("Expected MIGRATE_ACK")

            proof_hex = ack.get("proof")
            if not isinstance(proof_hex, str):
                raise SecurityError("Missing migration proof")

            try:
                proof = bytes.fromhex(proof_hex)
            except ValueError:
                raise SecurityError("Invalid migration proof encoding")

            if not verify_migration_proof(
                self.migration_key,
                token,
                new_epoch,
                proof
            ):
                raise SecurityError("Invalid migration proof")

            # Switch to the new socket.
            with self._socket_lock:
                self.sock = new_sock
                self.migration_epoch = new_epoch
                self.migration_count += 1
                self._migration_old_sock = None

            self.risk_monitor.mark_migrated()

            new_sock = None     # Ownership transferred to the chat connection.

            # Release the receive thread onto the new socket.
            self._migration_complete.set()  

            try:
                old_sock.close()
            except OSError:
                pass

            if settings.DEBUG:
                print(
                    f"\n[mtd] migration successful; "
                    f"now listening on port {new_port}"
                )

        except Exception:
            if new_sock is not None:
                try:
                    new_sock.close()
                except OSError:
                    pass

            if migration_request_sent:
                # The peer may already have switched sockets.
                # The existing connection can no longer be trusted.
                with self._socket_lock:
                    self._migration_old_sock = None

                try:
                    old_sock.close()
                except OSError:
                    pass

                self._migration_complete.set()

            raise

        finally:
            if listener is not None:
                try:
                    listener.close()
                except OSError:
                    pass

            # Clear migration socket tracking.
            with self._socket_lock:
                self._migration_old_sock = None

            # Ensure the receive thread cannot remain blocked.
            self._migration_complete.set()

            # Allow normal chat messages and future migrations again.
            with self._migration_lock:
                self._migrating = False

    def _recv_loop(self):
        try:
            while self.alive:

                # Always read from the current socket
                with self._socket_lock:
                    current_sock = self.sock

                try:
                    raw = M.decode(recv_msg(current_sock))
                except (ConnectionError, OSError):
                    # Check whether this is the old socket being closed for migration.
                    with self._socket_lock:
                        is_migration_socket = (
                            current_sock is self._migration_old_sock
                        )

                        if current_sock is not self.sock and not is_migration_socket:
                            continue

                    if is_migration_socket:
                        # All messages from the old socket have now been consumed.
                        self._old_socket_drained.set()

                        # Wait until the migration thread switches to the new socket.
                        self._migration_complete.wait()

                        continue

                    raise

                try:
                    with self._recv_lock:
                        inner = self.chan.open(raw)
                except SecurityError as e:
                    self.risk_monitor.record("integrity_fail")

                    if settings.DEBUG:
                        self._on_message(
                            f"[secure] dropped a message that failed a "
                            f"security check -- {e}"
                        )
                    continue

                try:
                    msg = M.decode(inner)
                except (ValueError, TypeError):
                    self.risk_monitor.record("unparseable")

                    if settings.DEBUG:
                        print("\n[mtd] dropped an unparseable message")

                    continue

                t = msg.get("type")

                # Handle incoming migration
                if t == M.MIGRATE:
                    self._handle_migrate(msg, current_sock)
                    continue

                if t == M.CHAT_END:
                    self._on_message(f"[{self.peer} ended the chat]")
                    break

                elif t == M.CHAT_MSG:
                    self._on_message(
                        f"{self.peer}: {msg.get('text', '')}"
                    )

        except (ConnectionError, ValueError, OSError) as e:
            if self.alive:
                self._on_message(f"[connection to {self.peer} lost: {e}]")

        finally:
            self.alive = False
            self.chan = None
            self.migration_key = None

            with self._socket_lock:
                current_sock = self.sock
                self.sock = None

            if current_sock:
                try:
                    current_sock.close()
                except OSError:
                    pass

            if self._on_close:
                self._on_close()

    def _risk_monitor_loop(self):
        """
        Periodically check risk and trigger scheduled migrations.
        """
        last_periodic_migration = time.monotonic()

        while self.alive:
            try:
                risk_triggered = (
                    self.role == "initiator"
                    and self.risk_monitor.should_migrate()
                )

                periodic_triggered = (
                    self.role == "initiator"
                    and time.monotonic() - last_periodic_migration
                    >= settings.MIGRATION_INTERVAL_SEC
                )

                if risk_triggered or periodic_triggered:
                    if settings.DEBUG:
                        reason = (
                            "risk threshold reached"
                            if risk_triggered
                            else "periodic migration interval reached"
                        )
                        print(f"\n[mtd] {reason}; starting automatic migration")

                    self.migrate()

                    # Update the timer only after a successful migration.
                    last_periodic_migration = time.monotonic()

            except Exception as e:
                if settings.DEBUG:
                    print(f"\n[mtd] automatic migration failed: {e}")

            time.sleep(1)
            
    def send_text(self, text):
        """
        Send an encrypted chat message using the current socket.
        """

        inner = M.encode({
            "type": M.CHAT_MSG,
            "text": text
        })

        with self._send_lock:
            if self.is_migrating():
                raise ConnectionError("Cannot send message while port migration is in progress")
            
            with self._socket_lock:
                current_sock = self.sock

            if not self.alive or current_sock is None or self.chan is None:
                raise ConnectionError("Chat connection is not active")

            sealed = self.chan.seal(inner)
            self._last_frame = sealed            # remember it for the /replay demo

            if settings.DEBUG:
                print(
                    f"[wire] ct={sealed['ct'][:24]}... "
                    f"tag={sealed['tag'][:16]}..."
                )

            send_msg(current_sock, M.encode(sealed))

    # ---- live attack demos (Section 4): make the SENDER misbehave so the peer
    #      visibly rejects it on the running chat. Both hit the same open() path a
    #      real attacker would. Harmless to normal operation; only used on demand.
    def replay_last(self):
        """DEMO (replay): re-send the previous message frame unchanged. Its sequence
        number is no longer fresh, so the peer rejects it (freshness / 4.6)."""
        with self._send_lock:
            if self.is_migrating():
                print("[demo] can't replay during a migration -- try again after it finishes.")
                return
            with self._socket_lock:
                current_sock = self.sock
            if not (self.alive and current_sock and self.chan and self._last_frame):
                print("[demo] nothing to replay yet -- send a /msg first.")
                return
            if settings.DEBUG:
                print(f"[demo] re-sending the previous frame unchanged "
                      f"(seq={self._last_frame['seq']}) -- peer should reject it as a replay")
            send_msg(current_sock, M.encode(self._last_frame))

    def send_modified(self, text):
        """DEMO (modify): seal a message, then corrupt part of the ciphertext before
        sending. The HMAC no longer matches, so the peer rejects it before it ever
        decrypts (integrity / 4.5). We keep the ciphertext valid base64 so the failure
        is a clean integrity error, not a parse error."""
        inner = M.encode({"type": M.CHAT_MSG, "text": text})
        with self._send_lock:
            if self.is_migrating():
                print("[demo] can't modify during a migration -- try again after it finishes.")
                return
            with self._socket_lock:
                current_sock = self.sock
            if not (self.alive and current_sock and self.chan):
                print("[demo] no active chat to modify in.")
                return
            sealed = self.chan.seal(inner)
            before = sealed["ct"]
            sealed["ct"] = before[:-2] + ("AA" if not before.endswith("AA") else "BB")
            if settings.DEBUG:
                print(f"[demo] corrupting ciphertext {before[:16]}... -> {sealed['ct'][:16]}... "
                      f"-- peer should reject it (integrity)")
            send_msg(current_sock, M.encode(sealed))
            # note: we deliberately do NOT update self._last_frame here, so /replay
            # still points at the last *valid* message.

    def end(self):
        if self.alive and self.chan:
            try:
                inner = M.encode({"type": M.CHAT_END})
                send_msg(self.sock, M.encode(self.chan.seal(inner)))
                self.sock.shutdown(socket.SHUT_WR)       # flush CHAT_END before close
            except OSError:
                pass
        self.alive = False
        self.chan = None                                 # key erasure on chat end
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass

def pick_p2p_port():
    """A listening port for this client's direct chats."""
    import random
    return random.randint(settings.P2P_PORT_MIN, settings.P2P_PORT_MAX)
