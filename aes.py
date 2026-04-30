"""
aes.py - AES-256 Encryption (Implemented from scratch, ECB mode)
No external cryptography libraries are used.
"""


class AES256:
    """
    AES-256 symmetric encryption/decryption implemented from scratch.
    Uses ECB (Electronic Code Book) mode for simplicity.
    Key size: 256 bits (32 bytes), Block size: 128 bits (16 bytes).
    """

    # ------------------------------------------------------------------
    # AES S-Box (SubBytes forward lookup table)
    # Pre-computed for performance; mathematically derived from GF(2^8).
    # ------------------------------------------------------------------
    SBOX = [
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
        0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
        0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
        0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
        0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc,
        0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
        0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a,
        0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
        0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
        0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
        0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b,
        0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
        0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85,
        0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
        0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
        0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
        0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17,
        0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
        0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88,
        0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
        0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
        0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
        0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9,
        0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
        0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6,
        0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
        0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
        0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
        0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94,
        0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
        0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68,
        0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
    ]

    # ------------------------------------------------------------------
    # AES Inverse S-Box (InvSubBytes lookup table for decryption)
    # ------------------------------------------------------------------
    INV_SBOX = [
        0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38,
        0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
        0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87,
        0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
        0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d,
        0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
        0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2,
        0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
        0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16,
        0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
        0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda,
        0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
        0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a,
        0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
        0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02,
        0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
        0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea,
        0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
        0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85,
        0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
        0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89,
        0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
        0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20,
        0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
        0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31,
        0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
        0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d,
        0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
        0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0,
        0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
        0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26,
        0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
    ]

    # AES Round Constants for key expansion
    RCON = [
        0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36,
        0x6c, 0xd8, 0xab, 0x4d, 0x9a, 0x2f, 0x5e, 0xbc, 0x63, 0xc6,
        0x97, 0x35, 0x6a, 0xd4, 0xb3, 0x7d, 0xfa, 0xef, 0xc5,
    ]

    def __init__(self):
        # Number of rounds for AES-256 is 14
        self.Nr = 14
        # Number of 32-bit words in the key (256-bit = 8 words)
        self.Nk = 8
        # Block size in 32-bit words (always 4 for AES = 128 bits)
        self.Nb = 4

    # ------------------------------------------------------------------
    # GF(2^8) Galois Field arithmetic (used in MixColumns)
    # ------------------------------------------------------------------

    def _xtime(self, a: int) -> int:
        """Multiply by 2 in GF(2^8) — left shift with XOR reduction."""
        if a & 0x80:
            return ((a << 1) ^ 0x1b) & 0xFF
        return (a << 1) & 0xFF

    def _gmul(self, a: int, b: int) -> int:
        """
        Multiply two bytes in GF(2^8) using Russian peasant multiplication.
        """
        result = 0
        for _ in range(8):
            if b & 1:
                result ^= a
            a = self._xtime(a)
            b >>= 1
        return result & 0xFF

    # ------------------------------------------------------------------
    # AES Core Operations
    # ------------------------------------------------------------------

    def _sub_bytes(self, state: list) -> list:
        """SubBytes: replace each byte with its S-Box value."""
        return [[self.SBOX[state[r][c]] for c in range(4)] for r in range(4)]

    def _inv_sub_bytes(self, state: list) -> list:
        """InvSubBytes: replace each byte with its inverse S-Box value."""
        return [[self.INV_SBOX[state[r][c]] for c in range(4)] for r in range(4)]

    def _shift_rows(self, state: list) -> list:
        """
        ShiftRows: cyclically shift each row to the left.
        Row 0: no shift, Row 1: 1, Row 2: 2, Row 3: 3 positions.
        """
        new_state = [row[:] for row in state]
        for r in range(1, 4):
            new_state[r] = state[r][r:] + state[r][:r]
        return new_state

    def _inv_shift_rows(self, state: list) -> list:
        """
        InvShiftRows: cyclically shift each row to the RIGHT.
        Row 0: no shift, Row 1: 1, Row 2: 2, Row 3: 3 positions.
        """
        new_state = [row[:] for row in state]
        for r in range(1, 4):
            new_state[r] = state[r][4 - r:] + state[r][:4 - r]
        return new_state

    def _mix_columns(self, state: list) -> list:
        """
        MixColumns: multiply each column by the AES MixColumns matrix
        using GF(2^8) arithmetic.
        """
        new_state = [[0] * 4 for _ in range(4)]
        for c in range(4):
            col = [state[r][c] for r in range(4)]
            new_state[0][c] = (self._gmul(col[0], 2) ^ self._gmul(col[1], 3) ^
                               col[2] ^ col[3])
            new_state[1][c] = (col[0] ^ self._gmul(col[1], 2) ^
                               self._gmul(col[2], 3) ^ col[3])
            new_state[2][c] = (col[0] ^ col[1] ^ self._gmul(col[2], 2) ^
                               self._gmul(col[3], 3))
            new_state[3][c] = (self._gmul(col[0], 3) ^ col[1] ^
                               col[2] ^ self._gmul(col[3], 2))
        return new_state

    def _inv_mix_columns(self, state: list) -> list:
        """
        InvMixColumns: multiply each column by the inverse AES MixColumns matrix.
        """
        new_state = [[0] * 4 for _ in range(4)]
        for c in range(4):
            col = [state[r][c] for r in range(4)]
            new_state[0][c] = (self._gmul(col[0], 0x0e) ^ self._gmul(col[1], 0x0b) ^
                               self._gmul(col[2], 0x0d) ^ self._gmul(col[3], 0x09))
            new_state[1][c] = (self._gmul(col[0], 0x09) ^ self._gmul(col[1], 0x0e) ^
                               self._gmul(col[2], 0x0b) ^ self._gmul(col[3], 0x0d))
            new_state[2][c] = (self._gmul(col[0], 0x0d) ^ self._gmul(col[1], 0x09) ^
                               self._gmul(col[2], 0x0e) ^ self._gmul(col[3], 0x0b))
            new_state[3][c] = (self._gmul(col[0], 0x0b) ^ self._gmul(col[1], 0x0d) ^
                               self._gmul(col[2], 0x09) ^ self._gmul(col[3], 0x0e))
        return new_state

    def _add_round_key(self, state: list, round_key: list) -> list:
        """AddRoundKey: XOR state with the current round key."""
        new_state = [[0] * 4 for _ in range(4)]
        for r in range(4):
            for c in range(4):
                new_state[r][c] = state[r][c] ^ round_key[r][c]
        return new_state

    # ------------------------------------------------------------------
    # Key Expansion (AES-256: 60 words = 15 round keys)
    # ------------------------------------------------------------------

    def _key_expansion(self, key: bytes) -> list:
        """
        Expand a 256-bit key into 15 round keys (each 4x4 bytes).
        Returns a list of 15 round keys, each as a 4x4 matrix.
        """
        assert len(key) == 32, "AES-256 requires a 32-byte key"

        # Convert key bytes to 4-byte words
        W = []
        for i in range(self.Nk):
            W.append(list(key[i * 4:(i + 1) * 4]))

        # Expand to 60 words total (15 round keys × 4 words each)
        for i in range(self.Nk, self.Nb * (self.Nr + 1)):
            temp = W[i - 1][:]

            if i % self.Nk == 0:
                # RotWord: rotate left by one byte
                temp = temp[1:] + temp[:1]
                # SubWord: apply S-Box to each byte
                temp = [self.SBOX[b] for b in temp]
                # XOR with round constant
                temp[0] ^= self.RCON[(i // self.Nk) - 1]

            elif i % self.Nk == 4:
                # For AES-256, extra SubWord step at every 4th word
                temp = [self.SBOX[b] for b in temp]

            # XOR with word Nk positions earlier
            new_word = [W[i - self.Nk][j] ^ temp[j] for j in range(4)]
            W.append(new_word)

        # Convert words to round key matrices (4x4)
        round_keys = []
        for rnd in range(self.Nr + 1):
            # Extract 4 words for this round
            words = W[rnd * 4:(rnd + 1) * 4]
            # Arrange as column-major 4x4 state matrix
            rk = [[words[c][r] for c in range(4)] for r in range(4)]
            round_keys.append(rk)

        return round_keys

    # ------------------------------------------------------------------
    # State <-> Bytes helpers
    # ------------------------------------------------------------------

    def _bytes_to_state(self, block: bytes) -> list:
        """Convert a 16-byte block to a 4x4 column-major state matrix."""
        state = [[0] * 4 for _ in range(4)]
        for r in range(4):
            for c in range(4):
                state[r][c] = block[r + 4 * c]
        return state

    def _state_to_bytes(self, state: list) -> bytes:
        """Convert a 4x4 state matrix back to 16 bytes (column-major)."""
        result = []
        for c in range(4):
            for r in range(4):
                result.append(state[r][c])
        return bytes(result)

    # ------------------------------------------------------------------
    # PKCS#7 Padding
    # ------------------------------------------------------------------

    def _pad_pkcs7(self, data: bytes) -> bytes:
        """
        PKCS#7 pad data to a multiple of 16 bytes.
        Padding value equals the number of bytes added.
        """
        pad_len = 16 - (len(data) % 16)
        return data + bytes([pad_len] * pad_len)

    def _unpad_pkcs7(self, data: bytes) -> bytes:
        """Remove PKCS#7 padding."""
        pad_len = data[-1]
        return data[:-pad_len]

    # ------------------------------------------------------------------
    # Encrypt / Decrypt a single 16-byte block
    # ------------------------------------------------------------------

    def _encrypt_block(self, block: bytes, round_keys: list) -> bytes:
        """Encrypt a single 128-bit block using AES-256."""
        state = self._bytes_to_state(block)

        # Initial AddRoundKey (round 0)
        state = self._add_round_key(state, round_keys[0])

        # Rounds 1 to Nr-1: SubBytes → ShiftRows → MixColumns → AddRoundKey
        for rnd in range(1, self.Nr):
            state = self._sub_bytes(state)
            state = self._shift_rows(state)
            state = self._mix_columns(state)
            state = self._add_round_key(state, round_keys[rnd])

        # Final round (no MixColumns)
        state = self._sub_bytes(state)
        state = self._shift_rows(state)
        state = self._add_round_key(state, round_keys[self.Nr])

        return self._state_to_bytes(state)

    def _decrypt_block(self, block: bytes, round_keys: list) -> bytes:
        """Decrypt a single 128-bit block using AES-256."""
        state = self._bytes_to_state(block)

        # Initial AddRoundKey (final round key used first in decryption)
        state = self._add_round_key(state, round_keys[self.Nr])

        # Rounds Nr-1 down to 1: InvShiftRows → InvSubBytes → AddRoundKey → InvMixColumns
        for rnd in range(self.Nr - 1, 0, -1):
            state = self._inv_shift_rows(state)
            state = self._inv_sub_bytes(state)
            state = self._add_round_key(state, round_keys[rnd])
            state = self._inv_mix_columns(state)

        # Final round (no InvMixColumns)
        state = self._inv_shift_rows(state)
        state = self._inv_sub_bytes(state)
        state = self._add_round_key(state, round_keys[0])

        return self._state_to_bytes(state)

    # ------------------------------------------------------------------
    # Public API: encrypt / decrypt full messages (ECB mode)
    # ------------------------------------------------------------------

    def encrypt(self, plaintext: bytes, key: bytes) -> bytes:
        """
        Encrypt plaintext bytes using AES-256 in ECB mode.
        Applies PKCS#7 padding before encrypting.
        """
        assert len(key) == 32, "AES-256 requires a 32-byte key"

        # Expand the key into round keys
        round_keys = self._key_expansion(key)

        # Pad plaintext to block boundary
        padded = self._pad_pkcs7(plaintext)

        # Encrypt each 16-byte block independently (ECB mode)
        ciphertext = b''
        for i in range(0, len(padded), 16):
            block = padded[i:i + 16]
            ciphertext += self._encrypt_block(block, round_keys)

        return ciphertext

    def decrypt(self, ciphertext: bytes, key: bytes) -> bytes:
        """
        Decrypt ciphertext bytes using AES-256 in ECB mode.
        Removes PKCS#7 padding after decrypting.
        """
        assert len(key) == 32, "AES-256 requires a 32-byte key"
        assert len(ciphertext) % 16 == 0, "Ciphertext length must be multiple of 16"

        # Expand the key into round keys
        round_keys = self._key_expansion(key)

        # Decrypt each 16-byte block independently (ECB mode)
        plaintext = b''
        for i in range(0, len(ciphertext), 16):
            block = ciphertext[i:i + 16]
            plaintext += self._decrypt_block(block, round_keys)

        # Remove PKCS#7 padding
        return self._unpad_pkcs7(plaintext)