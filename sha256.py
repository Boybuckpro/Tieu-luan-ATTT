"""
sha256.py - SHA-256 Hash Function (Implemented from scratch)
No external cryptography libraries are used.
"""

import math


class SHA256:
    """
    SHA-256 hash algorithm implemented from scratch.
    Follows the FIPS 180-4 specification.
    """

    # -------------------------------------------------------------------------
    # SHA-256 Constants
    # First 32 bits of the fractional parts of the cube roots of the
    # first 64 prime numbers.
    # -------------------------------------------------------------------------
    K = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
        0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
        0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
        0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
        0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ]

    # -------------------------------------------------------------------------
    # Initial hash values (H0..H7):
    # First 32 bits of fractional parts of square roots of first 8 primes.
    # -------------------------------------------------------------------------
    H0 = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ]

    # ------------------------------------------------------------------
    # Bitwise helper operations (all operate on 32-bit words)
    # ------------------------------------------------------------------

    @staticmethod
    def _rotr(x: int, n: int) -> int:
        """Rotate right: circular right shift of a 32-bit word."""
        return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF

    @staticmethod
    def _shr(x: int, n: int) -> int:
        """Logical right shift of a 32-bit word."""
        return (x >> n) & 0xFFFFFFFF

    def _sigma0(self, x: int) -> int:
        """SHA-256 small sigma 0 (used in message schedule)."""
        return self._rotr(x, 7) ^ self._rotr(x, 18) ^ self._shr(x, 3)

    def _sigma1(self, x: int) -> int:
        """SHA-256 small sigma 1 (used in message schedule)."""
        return self._rotr(x, 17) ^ self._rotr(x, 19) ^ self._shr(x, 10)

    def _Sigma0(self, x: int) -> int:
        """SHA-256 big sigma 0 (used in compression function)."""
        return self._rotr(x, 2) ^ self._rotr(x, 13) ^ self._rotr(x, 22)

    def _Sigma1(self, x: int) -> int:
        """SHA-256 big sigma 1 (used in compression function)."""
        return self._rotr(x, 6) ^ self._rotr(x, 11) ^ self._rotr(x, 25)

    @staticmethod
    def _Ch(x: int, y: int, z: int) -> int:
        """Choice function: for each bit, choose y if x=1, else z."""
        return (x & y) ^ (~x & z)

    @staticmethod
    def _Maj(x: int, y: int, z: int) -> int:
        """Majority function: majority vote of x, y, z bits."""
        return (x & y) ^ (x & z) ^ (y & z)

    # ------------------------------------------------------------------
    # Step 1: Pre-processing (Padding)
    # ------------------------------------------------------------------

    def _pad(self, message: bytes) -> bytes:
        """
        Pad the message so its length is congruent to 448 mod 512 bits.
        Append a '1' bit, then zeros, then the 64-bit big-endian length.
        """
        msg_len_bits = len(message) * 8  # original message length in bits

        # Append 0x80 byte (binary: 10000000) — the '1' padding bit
        message += b'\x80'

        # Append 0x00 bytes until length ≡ 56 mod 64 (bytes)
        while len(message) % 64 != 56:
            message += b'\x00'

        # Append the original length as a 64-bit big-endian integer
        message += msg_len_bits.to_bytes(8, 'big')

        return message

    # ------------------------------------------------------------------
    # Step 2: Process each 512-bit block
    # ------------------------------------------------------------------

    def _process_block(self, block: bytes, h: list) -> list:
        """
        Core SHA-256 compression function for a single 512-bit (64-byte) block.
        Updates and returns the 8 hash values (h0..h7).
        """
        assert len(block) == 64, "Block must be exactly 64 bytes"

        # --- Parse block into 16 x 32-bit words (W[0..15]) ---
        W = []
        for i in range(16):
            word = int.from_bytes(block[i * 4:(i + 1) * 4], 'big')
            W.append(word)

        # --- Extend to 64 words using the message schedule ---
        for i in range(16, 64):
            w = (self._sigma1(W[i - 2]) + W[i - 7] +
                 self._sigma0(W[i - 15]) + W[i - 16]) & 0xFFFFFFFF
            W.append(w)

        # --- Initialize working variables from current hash values ---
        a, b, c, d, e, f, g, hh = h[:]

        # --- 64 rounds of compression ---
        for i in range(64):
            T1 = (hh + self._Sigma1(e) + self._Ch(e, f, g) +
                  self.K[i] + W[i]) & 0xFFFFFFFF
            T2 = (self._Sigma0(a) + self._Maj(a, b, c)) & 0xFFFFFFFF

            hh = g
            g = f
            f = e
            e = (d + T1) & 0xFFFFFFFF
            d = c
            c = b
            b = a
            a = (T1 + T2) & 0xFFFFFFFF

        # --- Add compressed chunk to current hash values ---
        return [
            (h[0] + a) & 0xFFFFFFFF,
            (h[1] + b) & 0xFFFFFFFF,
            (h[2] + c) & 0xFFFFFFFF,
            (h[3] + d) & 0xFFFFFFFF,
            (h[4] + e) & 0xFFFFFFFF,
            (h[5] + f) & 0xFFFFFFFF,
            (h[6] + g) & 0xFFFFFFFF,
            (h[7] + hh) & 0xFFFFFFFF,
        ]

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def hash(self, message: str) -> str:
        """
        Compute the SHA-256 hash of a UTF-8 string.
        Returns a 64-character lowercase hex string.
        """
        # Encode the string to bytes
        data = message.encode('utf-8')

        # Step 1: Pad the message
        padded = self._pad(data)

        # Step 2: Initialize hash values
        h = list(self.H0)

        # Step 3: Process each 512-bit (64-byte) block
        for i in range(0, len(padded), 64):
            block = padded[i:i + 64]
            h = self._process_block(block, h)

        # Step 4: Produce the final hash by concatenating h0..h7
        digest = ''.join(f'{word:08x}' for word in h)
        return digest

    def hash_bytes(self, data: bytes) -> str:
        """
        Compute the SHA-256 hash of raw bytes.
        Returns a 64-character lowercase hex string.
        """
        padded = self._pad(data)
        h = list(self.H0)
        for i in range(0, len(padded), 64):
            block = padded[i:i + 64]
            h = self._process_block(block, h)
        return ''.join(f'{word:08x}' for word in h)