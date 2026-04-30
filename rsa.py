"""
rsa.py - RSA-1024 Asymmetric Encryption (Implemented from scratch)
No external cryptography libraries are used.
"""

import random
import math
from typing import Tuple


class RSA:
    """
    RSA-1024 public-key cryptosystem implemented from scratch.
    Supports key generation, encryption, and decryption.
    """

    # Standard RSA public exponent (Fermat prime, widely used)
    E = 65537

    # ------------------------------------------------------------------
    # Miller-Rabin Probabilistic Primality Test
    # ------------------------------------------------------------------

    def _miller_rabin(self, n: int, k: int = 10) -> bool:
        """
        Miller-Rabin probabilistic primality test.
        Returns True if n is probably prime, False if definitely composite.
        k: number of test rounds (higher = more accurate, k=10 is standard).
        """
        # Handle small cases
        if n < 2:
            return False
        if n == 2 or n == 3:
            return True
        if n % 2 == 0:
            return False

        # Write n-1 as 2^r * d (factor out powers of 2)
        r, d = 0, n - 1
        while d % 2 == 0:
            r += 1
            d //= 2

        # Perform k rounds of testing
        for _ in range(k):
            # Choose a random witness a in [2, n-2]
            a = random.randrange(2, n - 1)

            # Compute a^d mod n
            x = pow(a, d, n)

            # If x == 1 or x == n-1, this round passes
            if x == 1 or x == n - 1:
                continue

            # Square x up to r-1 times
            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                # No break occurred — n is composite
                return False

        # Passed all rounds — probably prime
        return True

    def _generate_prime(self, bits: int) -> int:
        """
        Generate a random prime number of the specified bit length.
        Uses Miller-Rabin to test primality.
        """
        while True:
            # Generate a random odd number of the correct bit length
            # Set the top bit to ensure exact bit length
            # Set the bottom bit to ensure it's odd
            candidate = random.getrandbits(bits)
            candidate |= (1 << (bits - 1))  # Set MSB
            candidate |= 1                  # Ensure odd

            # Test for primality
            if self._miller_rabin(candidate):
                return candidate

    # ------------------------------------------------------------------
    # Extended Euclidean Algorithm (for modular inverse)
    # ------------------------------------------------------------------

    def _extended_gcd(self, a: int, b: int) -> Tuple[int, int, int]:
        """
        Extended Euclidean Algorithm.
        Returns (gcd, x, y) such that a*x + b*y = gcd(a, b).
        """
        if a == 0:
            return b, 0, 1
        gcd, x1, y1 = self._extended_gcd(b % a, a)
        x = y1 - (b // a) * x1
        y = x1
        return gcd, x, y

    def _mod_inverse(self, e: int, phi: int) -> int:
        """
        Compute the modular inverse of e modulo phi.
        Returns d such that (e * d) % phi == 1.
        Raises ValueError if no inverse exists (e and phi not coprime).
        """
        gcd, x, _ = self._extended_gcd(e % phi, phi)
        if gcd != 1:
            raise ValueError(f"Modular inverse does not exist: gcd({e}, {phi}) = {gcd}")
        return x % phi

    # ------------------------------------------------------------------
    # Key Generation
    # ------------------------------------------------------------------

    def generate_keys(self) -> Tuple[Tuple[int, int], Tuple[int, int]]:
        """
        Generate a 1024-bit RSA key pair.
        Returns:
            public_key  = (e, n)
            private_key = (d, n)
        Where:
            n = p * q          (1024-bit modulus)
            phi = (p-1)*(q-1)  (Euler's totient)
            e = 65537          (public exponent)
            d = e^-1 mod phi   (private exponent)
        """
        print("  [RSA] Generating 512-bit primes p and q...")

        # Generate two distinct 512-bit primes (together they form 1024-bit n)
        while True:
            p = self._generate_prime(512)
            q = self._generate_prime(512)

            # Ensure p != q and n has proper 1024-bit length
            if p != q and abs(p - q) > (1 << 256):
                n = p * q
                if n.bit_length() >= 1020:  # Accept ~1024-bit
                    break

        print(f"  [RSA] Prime p ({p.bit_length()} bits) generated.")
        print(f"  [RSA] Prime q ({q.bit_length()} bits) generated.")

        # Compute Euler's totient: phi(n) = (p-1)(q-1)
        phi = (p - 1) * (q - 1)

        # Public exponent e = 65537 (standard, must be coprime with phi)
        e = self.E
        if math.gcd(e, phi) != 1:
            raise ValueError("e and phi are not coprime — regenerate primes.")

        # Compute private exponent d = e^-1 mod phi
        d = self._mod_inverse(e, phi)

        print(f"  [RSA] Modulus n ({n.bit_length()} bits) computed.")
        print(f"  [RSA] Public exponent e = {e}")
        print(f"  [RSA] Private exponent d computed.")

        public_key = (e, n)
        private_key = (d, n)

        return public_key, private_key

    # ------------------------------------------------------------------
    # RSA Encrypt / Decrypt (raw integer operations)
    # ------------------------------------------------------------------

    def encrypt(self, message: int, public_key: Tuple[int, int]) -> int:
        """
        RSA encryption: cipher = message^e mod n
        message must be a non-negative integer less than n.
        """
        e, n = public_key
        if message >= n:
            raise ValueError("Message integer must be less than modulus n.")
        return pow(message, e, n)

    def decrypt(self, cipher: int, private_key: Tuple[int, int]) -> int:
        """
        RSA decryption: message = cipher^d mod n
        Uses Python's built-in pow() with three arguments for fast modular exponentiation.
        """
        d, n = private_key
        return pow(cipher, d, n)