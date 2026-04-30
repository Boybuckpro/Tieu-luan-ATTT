"""
signature.py - Digital Signature using RSA + SHA-256 (Implemented from scratch)
No external cryptography libraries are used.
"""

from sha256 import SHA256
from rsa import RSA
from typing import Tuple


class DigitalSignature:
    """
    RSA + SHA-256 Digital Signature Scheme.

    Signing flow:
        1. Compute hash = SHA256(message)
        2. Convert hash (hex string) to integer
        3. Sign with RSA private key: signature = hash_int^d mod n

    Verification flow:
        1. Compute hash = SHA256(message)
        2. Recover hash from signature: recovered = signature^e mod n
        3. Compare: hash_int == recovered
    """

    def __init__(self):
        self._sha256 = SHA256()
        self._rsa = RSA()

    def _hash_to_int(self, hex_hash: str) -> int:
        """Convert a SHA-256 hex string to an integer for RSA signing."""
        return int(hex_hash, 16)

    def sign(self, message: str, private_key: Tuple[int, int]) -> int:
        """
        Create a digital signature for the given message.

        Steps:
            1. Hash the message using SHA-256
            2. Convert the hash to an integer
            3. Apply RSA private-key operation (decrypt) to produce the signature

        Args:
            message:     The plaintext message string to sign.
            private_key: RSA private key as (d, n).

        Returns:
            Integer signature value.
        """
        # Step 1: Compute SHA-256 hash of the message
        hash_hex = self._sha256.hash(message)

        # Step 2: Convert hash hex string to integer
        hash_int = self._hash_to_int(hash_hex)

        # Step 3: Ensure hash fits within RSA modulus
        # SHA-256 produces 256-bit hashes; RSA-1024 modulus is ~1024 bits
        # So hash_int < n is always satisfied here
        _, n = private_key
        if hash_int >= n:
            raise ValueError("Hash value exceeds RSA modulus — this should not happen with RSA-1024.")

        # Step 4: Sign using RSA private key (RSA decrypt operation on hash)
        # signature = hash_int^d mod n
        signature = self._rsa.decrypt(hash_int, private_key)

        return signature

    def verify(self, message: str, signature: int, public_key: Tuple[int, int]) -> bool:
        """
        Verify a digital signature for the given message.

        Steps:
            1. Hash the message using SHA-256 (same as during signing)
            2. Apply RSA public-key operation (encrypt) to recover hash from signature
            3. Compare recovered hash with computed hash

        Args:
            message:    The plaintext message string to verify.
            signature:  The integer signature to check.
            public_key: RSA public key as (e, n).

        Returns:
            True if signature is valid, False otherwise.
        """
        # Step 1: Compute SHA-256 hash of the (potentially modified) message
        hash_hex = self._sha256.hash(message)
        hash_int = self._hash_to_int(hash_hex)

        # Step 2: Recover the original hash from the signature using RSA public key
        # recovered_hash = signature^e mod n
        recovered_hash_int = self._rsa.encrypt(signature, public_key)

        # Step 3: Compare recovered hash with computed hash
        return recovered_hash_int == hash_int