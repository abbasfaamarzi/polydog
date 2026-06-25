import hashlib

class Hash:
    @staticmethod
    def hasher(data: str) -> str:
        """Generate SHA-256 hash of a string."""
        return hashlib.sha256(data.encode()).hexdigest()