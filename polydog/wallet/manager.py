import json
import logging
import re
from typing import Dict, Any, Tuple
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from polydog.core.base import Base
from polydog.core.caster import PemToKeyCaster, EncryptToDecryptCaster
from polydog.core.signature import Signature
from polydog.utils.conversions import Hex, Bytes
from polydog.utils.hasher import Hash

logger = logging.getLogger(__name__)

class PasswordBase:
    """Password strength checker."""

    @staticmethod
    def check_password_strength(password: str = None) -> tuple:
        """
        Check password strength.

        Returns:
            (is_strong, reason_code)
            reason_code:
                0: empty or None
                1: no lowercase
                2: no digit
                3: no uppercase
                4: no special char
                5: length < 8
                6: strong
        """
        if not password:
            return False, 0
        if re.search('[a-z]', password) is None:
            return False, 1
        if re.search('[0-9]', password) is None:
            return False, 2
        if re.search('[A-Z]', password) is None:
            return False, 3
        if re.search('[^a-zA-Z0-9]', password) is None:
            return False, 4
        if len(password) < 8:
            return False, 5
        return True, 6

class KeyMaker:
    """Manage RSA key pairs and account creation."""

    @staticmethod
    def new_account(password: str) -> Dict[str, Any]:
        """
        Generate a new account with encrypted private key and public key.

        Args:
            password: Password to encrypt the private key.

        Returns:
            Dictionary containing account information.
        """
        private_key, public_key = Base.generate_rsa_keypair()

        public_key_pem = PemToKeyCaster.public_key_to_pem(public_key)
        encrypted_private_key = EncryptToDecryptCaster.encrypt_private_key(private_key, password)
        encrypted_private_key_hex = Hex.bytes_to_hex(encrypted_private_key)

        wallet_id = Hash.hasher(public_key_pem)

        account = {
            "private_key": encrypted_private_key_hex,
            "public_key": public_key_pem,
            "wallet_id": wallet_id,
            "user_name": wallet_id,
            "avatar": "",
            "phone_number": "",
            "api_token": "",
            "role": "user",
            "profile_id": None,
            "profile_name": wallet_id,
            "user_token_salt": "",
            "status": "genesis",
            "phone_number_token_salt": "",
            "phone_number_token": "",
            "token": "0000",
            "auth_token_hash": ""
        }
        logger.info(f"New account created with wallet_id: {wallet_id}")
        return account

    @staticmethod
    def change_password(account: Dict[str, Any], old_password: str, new_password: str) -> Dict[str, Any]:
        """
        Change the password of an existing account.

        Args:
            account: Account dictionary containing 'private_key' (hex encrypted).
            old_password: Current password to decrypt.
            new_password: New password to encrypt.

        Returns:
            Updated account dictionary.
        """
        encrypted_key_bytes = Bytes.hex_to_bytes(account["private_key"])
        private_key = EncryptToDecryptCaster.decrypt_private_key(encrypted_key_bytes, old_password)

        new_encrypted_key = EncryptToDecryptCaster.encrypt_private_key(private_key, new_password)
        account["private_key"] = Hex.bytes_to_hex(new_encrypted_key)
        logger.info(f"Password changed for wallet_id: {account.get('wallet_id')}")
        return account

class TransactionSignature:
    """Sign and verify transactions using RSA keys."""

    @staticmethod
    def get_private_key(encrypted_key_hex: str, password: str) -> Tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
        """
        Decrypt and return private key and its public key.

        Args:
            encrypted_key_hex: Hex string of encrypted private key.
            password: Password to decrypt.

        Returns:
            Tuple of (private_key, public_key).
        """
        encrypted_key_bytes = Bytes.hex_to_bytes(encrypted_key_hex)
        private_key = EncryptToDecryptCaster.decrypt_private_key(encrypted_key_bytes, password)
        return private_key, private_key.public_key()

    @staticmethod
    def sign_transaction(
        encrypted_key_hex: str,
        password: str,
        data: dict,
        transaction_type: str = "transaction",
        http_event: str = "POST"
    ) -> Dict[str, Any]:
        """
        Sign transaction data with private key.

        Args:
            encrypted_key_hex: Hex string of encrypted private key.
            password: Password to decrypt private key.
            data: Transaction data (dict or string). If dict, sorted JSON is used.
            transaction_type: Type of transaction.
            http_event: HTTP method (e.g., POST, GET).

        Returns:
            Dictionary containing signature, public key, data, transaction_type, http_event.
        """
        private_key, public_key = TransactionSignature.get_private_key(encrypted_key_hex, password)

        # Convert data to string if dict
        if isinstance(data, dict):
            data_str = json.dumps(data, sort_keys=True)
        else:
            data_str = str(data)

        signature_bytes = Signature.sign_data(private_key, data_str)

        public_key_der = public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        public_key_hex = Hex.bytes_to_hex(public_key_der)

        result = {
            "signature": Hex.bytes_to_hex(signature_bytes),
            "public_key": public_key_hex,
            "data": data,
            "transaction_type": transaction_type,
            "http_event": http_event
        }
        logger.info("Transaction signed")
        return result

    @staticmethod
    def verify_transaction(transaction_data: Dict[str, Any]) -> bool:
        """
        Verify a signed transaction.

        Args:
            transaction_data: Dictionary containing 'signature', 'public_key', and 'data'.

        Returns:
            True if valid, False otherwise.
        """
        try:
            signature_hex = transaction_data.get("signature")
            public_key_hex = transaction_data.get("public_key")
            data = transaction_data.get("data")

            if not all([signature_hex, public_key_hex, data]):
                logger.error("Incomplete transaction data")
                return False

            signature_bytes = Bytes.hex_to_bytes(signature_hex)
            public_key_bytes = Bytes.hex_to_bytes(public_key_hex)

            public_key = serialization.load_der_public_key(
                public_key_bytes,
                backend=default_backend()
            )

            if isinstance(data, dict):
                data_str = json.dumps(data, sort_keys=True)
            else:
                data_str = str(data)

            return Signature.verify_signature(public_key, signature_bytes, data_str)

        except Exception as e:
            logger.error(f"Error verifying transaction: {e}")
            return False