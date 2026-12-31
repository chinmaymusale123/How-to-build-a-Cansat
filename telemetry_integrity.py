"""Small HMAC-SHA256 helper compatible with MicroPython and CPython."""

try:
    import uhashlib as hashlib
except ImportError:
    import hashlib

try:
    import ubinascii as binascii
except ImportError:
    import binascii


def decode_hex_key(value):
    """Decode a hexadecimal key and require at least 256 bits of key material."""
    if isinstance(value, bytes):
        value = value.decode("ascii")
    value = value.strip()
    if len(value) < 64 or len(value) % 2:
        raise ValueError("HMAC key must contain at least 64 hexadecimal characters")

    try:
        return binascii.unhexlify(value.encode("ascii"))
    except (ValueError, TypeError):
        raise ValueError("HMAC key must contain only hexadecimal characters")


def hmac_sha256(key, message):
    """Return the HMAC-SHA256 digest as lowercase hexadecimal."""
    if isinstance(key, str):
        key = key.encode("utf-8")
    if isinstance(message, str):
        message = message.encode("utf-8")

    if len(key) > 64:
        digest = hashlib.sha256()
        digest.update(key)
        key = digest.digest()

    key = key + (b"\x00" * (64 - len(key)))
    inner_key = bytes(byte ^ 0x36 for byte in key)
    outer_key = bytes(byte ^ 0x5C for byte in key)

    inner = hashlib.sha256()
    inner.update(inner_key)
    inner.update(message)

    outer = hashlib.sha256()
    outer.update(outer_key)
    outer.update(inner.digest())
    return binascii.hexlify(outer.digest()).decode("ascii")


def verify_hmac_sha256(key, message, signature):
    """Compare an HMAC-SHA256 signature without an early-exit byte comparison."""
    if isinstance(signature, bytes):
        signature = signature.decode("ascii")

    expected = hmac_sha256(key, message)
    if len(expected) != len(signature):
        return False

    difference = 0
    for expected_byte, actual_byte in zip(expected, signature):
        difference |= ord(expected_byte) ^ ord(actual_byte)
    return difference == 0
