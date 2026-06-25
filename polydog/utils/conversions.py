import binascii

class Hex:
    @staticmethod
    def bytes_to_hex(data: bytes) -> str:
        """Convert bytes to hex string."""
        return binascii.hexlify(data).decode('ascii')

    @staticmethod
    def hex_to_bytes(hex_str: str) -> bytes:
        """Convert hex string to bytes."""
        return binascii.unhexlify(hex_str)

class Bytes:
    @staticmethod
    def hex_to_bytes(hex_str: str) -> bytes:
        return Hex.hex_to_bytes(hex_str)