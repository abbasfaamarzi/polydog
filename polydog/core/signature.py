import logging
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature

logger = logging.getLogger(__name__)


class Signature:
    """RSA signature creation and verification using PSS padding."""

    @staticmethod
    def sign_data(private_key: rsa.RSAPrivateKey, data: str) -> bytes:
        """Sign data with private key."""
        try:
            signature = private_key.sign(
                data.encode(),
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return signature
        except Exception as e:
            logger.error(f"Error signing data: {e}")
            raise

    @staticmethod
    def verify_signature(public_key: rsa.RSAPublicKey, signature: bytes, data: str) -> bool:
        """Verify signature with public key."""
        try:
            public_key.verify(
                signature,
                data.encode(),
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return True
        except InvalidSignature:
            logger.warning("Invalid signature")
            return False
        except Exception as e:
            logger.error(f"Error verifying signature: {e}")
            return False