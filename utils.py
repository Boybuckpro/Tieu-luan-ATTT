"""
utils.py - Utility / Helper Functions for the Secure Message System
No external cryptography libraries are used.
"""


# ------------------------------------------------------------------
# String / Bytes Conversions
# ------------------------------------------------------------------

def string_to_bytes(text: str, encoding: str = 'utf-8') -> bytes:
    """
    Convert a string to its byte representation.

    Args:
        text:     The input string.
        encoding: Character encoding (default: UTF-8).

    Returns:
        Byte representation of the string.
    """
    return text.encode(encoding)


def bytes_to_string(data: bytes, encoding: str = 'utf-8') -> str:
    """
    Convert bytes back to a string.

    Args:
        data:     The input bytes.
        encoding: Character encoding (default: UTF-8).

    Returns:
        Decoded string.
    """
    return data.decode(encoding)


# ------------------------------------------------------------------
# Integer / Bytes Conversions
# ------------------------------------------------------------------

def bytes_to_int(data: bytes) -> int:
    """
    Convert bytes to a big-endian integer.

    Args:
        data: Input bytes.

    Returns:
        Integer representation (big-endian).
    """
    return int.from_bytes(data, byteorder='big')


def int_to_bytes(value: int, length: int = None) -> bytes:
    """
    Convert an integer to bytes (big-endian).

    Args:
        value:  The integer to convert.
        length: Desired byte length; if None, uses minimum required.

    Returns:
        Big-endian byte representation.
    """
    if value == 0:
        return b'\x00'

    # Calculate minimum number of bytes needed
    byte_length = (value.bit_length() + 7) // 8

    if length is not None:
        if length < byte_length:
            raise ValueError(
                f"Length {length} is too small to represent value "
                f"({byte_length} bytes required)."
            )
        byte_length = length

    return value.to_bytes(byte_length, byteorder='big')


# ------------------------------------------------------------------
# Hex String Conversions
# ------------------------------------------------------------------

def hex_to_bytes(hex_str: str) -> bytes:
    """Convert a hexadecimal string to bytes."""
    return bytes.fromhex(hex_str)


def bytes_to_hex(data: bytes) -> str:
    """Convert bytes to a lowercase hexadecimal string."""
    return data.hex()


def hex_to_int(hex_str: str) -> int:
    """Convert a hexadecimal string to an integer."""
    return int(hex_str, 16)


def int_to_hex(value: int) -> str:
    """Convert an integer to a lowercase hexadecimal string."""
    return hex(value)[2:]  # Strip '0x' prefix


# ------------------------------------------------------------------
# AES Key Padding / Derivation
# ------------------------------------------------------------------

def derive_aes_key_from_hash(hash_hex: str) -> bytes:
    """
    Derive a 32-byte AES-256 key from a SHA-256 hex string.

    SHA-256 produces a 64-character hex string = 32 bytes.
    This directly serves as an AES-256 key.

    Args:
        hash_hex: 64-character SHA-256 hex string.

    Returns:
        32-byte AES key.
    """
    return bytes.fromhex(hash_hex)


def pad_to_length(data: bytes, length: int, pad_byte: int = 0) -> bytes:
    """
    Pad data on the RIGHT to a specific length with a given byte value.

    Args:
        data:     Input bytes.
        length:   Target length in bytes.
        pad_byte: Byte value to pad with (default: 0x00).

    Returns:
        Padded bytes of exactly `length` bytes.
    """
    if len(data) > length:
        raise ValueError(
            f"Data length ({len(data)}) exceeds target length ({length})."
        )
    return data + bytes([pad_byte] * (length - len(data)))


def truncate_or_pad(data: bytes, length: int, pad_byte: int = 0) -> bytes:
    """
    Truncate or pad data to exactly `length` bytes.

    Args:
        data:     Input bytes.
        length:   Target length.
        pad_byte: Byte to pad with if data is too short.

    Returns:
        Exactly `length` bytes.
    """
    if len(data) >= length:
        return data[:length]
    return pad_to_length(data, length, pad_byte)


# ------------------------------------------------------------------
# Display / Formatting Helpers
# ------------------------------------------------------------------

def format_hex_block(hex_str: str, line_width: int = 64) -> str:
    """
    Format a long hex string into multiple lines for readability.

    Args:
        hex_str:    Hex string to format.
        line_width: Characters per line (default: 64).

    Returns:
        Multi-line formatted hex string.
    """
    lines = []
    for i in range(0, len(hex_str), line_width):
        lines.append('    ' + hex_str[i:i + line_width])
    return '\n'.join(lines)


def print_section(title: str, width: int = 60) -> None:
    """Print a formatted section header."""
    print()
    print('=' * width)
    print(f'  {title}')
    print('=' * width)


def print_value(label: str, value: str, truncate: int = 0) -> None:
    """
    Print a labeled value, optionally truncating long values.

    Args:
        label:    Label for the value.
        value:    The string value to print.
        truncate: If > 0, show only first `truncate` chars + '...'
    """
    display = value
    if truncate > 0 and len(value) > truncate:
        display = value[:truncate] + f'...  [{len(value)} chars total]'
    print(f'  {label}:')
    print(f'    {display}')