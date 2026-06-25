import logging
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

logger = logging.getLogger(__name__)


class PemToKeyCaster:
    """Convert between PEM strings and RSA keys."""

    @staticmethod
    def public_key_to_pem(public_key: rsa.RSAPublicKey) -> str:
        """Convert public key to PEM format."""
        pem_bytes = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return pem_bytes.decode('utf-8')

    @staticmethod
    def private_key_to_pem(private_key: rsa.RSAPrivateKey, password: str = None) -> str:
        """Convert private key to PEM format, optionally encrypted."""
        if password:
            encryption_algorithm = serialization.BestAvailableEncryption(password.encode())
        else:
            encryption_algorithm = serialization.NoEncryption()

        pem_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption_algorithm
        )
        return pem_bytes.decode('utf-8')

    @staticmethod
    def pem_to_private_key(pem_str: str, password: str = None) -> rsa.RSAPrivateKey:
        """Convert PEM string to private key."""
        password_bytes = password.encode() if password else None
        return serialization.load_pem_private_key(
            pem_str.encode('utf-8'),
            password=password_bytes,
            backend=default_backend()
        )


class EncryptToDecryptCaster:
    """Encrypt and decrypt private keys with password."""

    @staticmethod
    def encrypt_private_key(private_key: rsa.RSAPrivateKey, password: str) -> bytes:
        """Encrypt private key with password and return PEM bytes."""
        if password:
            encryption = serialization.BestAvailableEncryption(password.encode())
        else:
            encryption = serialization.NoEncryption()

        encrypted_key = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption
        )
        return encrypted_key

    @staticmethod
    def decrypt_private_key(encrypted_key_bytes: bytes, password: str) -> rsa.RSAPrivateKey:
        """Decrypt private key from PEM bytes using password."""
        password_bytes = password.encode() if password else None
        try:
            private_key = serialization.load_pem_private_key(
                encrypted_key_bytes,
                password=password_bytes,
                backend=default_backend()
            )
            return private_key
        except Exception as e:
            logger.error(f"Failed to decrypt private key: {e}")
            raise