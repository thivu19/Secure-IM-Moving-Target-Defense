"""
    File: migration.py
    
    Description:
    - Utilities for Section 5: Moving-Target Defense.
    - Selects random successor ports.
    - Creates new listening sockets.
    - Generates migration tokens.
    - Creates and verifies migration acknowledgment proofs.
"""

import socket

import settings
from common import crypto

def pick_new_port(old_port):
    """Select a random port different from the current listening port."""
    import random

    for _ in range(100):  # try 100 times to find a new port
        port = random.randint(settings.P2P_PORT_MIN, settings.P2P_PORT_MAX)
        if port != old_port:
            return port
        
    raise RuntimeError("Could not select a new migration port")

def create_listener(bind_host, old_port):
    """
    Create a listener on a randomly selected successor port.

    Returns:
        listener: The new listening socket.
        new_port: The port it successfully bound to.
    """
    for _ in range(100):  # try 100 times to find a new port
        new_port = pick_new_port(old_port)

        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

        try:
            listener.bind((bind_host, new_port))
            listener.listen(1)  # allow one incoming connection
            return listener, new_port
        
        except OSError:
            listener.close()

    raise RuntimeError("Could not open a successor listener")

def generate_token():
    """Generate a migration token using the assignment-approved PRNG."""
    return crypto.gen_nonce(32)  # 32 bytes of randomness

def migration_proof(migration_key, token, epoch):
    """
    Generate HMAC-SHA256 proof over the migration token and epoch.

    Token is represented as bytes.
    Epoch is encoded as an unsigned 64-bit big-endian integer.
    """
    if not isinstance(token, bytes) or len(token) != 32:
        raise ValueError("Invalid migration token: must be 32 bytes")

    if not isinstance(epoch, int) or not 0 <= epoch < 2**64:
        raise ValueError("Invalid migration epoch: must be a non-negative integer < 2^64")

    data = (
        b"MTC-MIGRATE-ACK-v1|"
        + epoch.to_bytes(8, "big")
        + token
    )

    return crypto.hmac_sha256(migration_key, data)


def verify_migration_proof(migration_key, token, epoch, proof):
    """Verify the peer's migration acknowledgment."""
    try:
        expected = migration_proof(migration_key, token, epoch)
        return crypto.hmac_verify(
            migration_key,
            _proof_data(token, epoch),
            proof
        ) and proof == expected
    except (ValueError, TypeError, OverflowError):
        return False

def _proof_data(token, epoch):
    """Canonical encoding shared by both sides."""
    if not isinstance(token, bytes) or len(token) != 32:
        raise ValueError("Invalid migration token: must be 32 bytes")

    if not isinstance(epoch, int) or not 0 <= epoch < 2**64:
        raise ValueError("Invalid migration epoch: must be a non-negative integer < 2^64")

    return (
        b"MTC-MIGRATE-ACK-v1|"
        + epoch.to_bytes(8, "big")
        + token
    )