# 🐕 Polydog

![Polydog Logo](polydog.png)

**Polydog** is a lightweight cryptographic toolkit for **RSA key management**, **digital signatures**, and **secure account handling** – built on top of `cryptography` and designed for simplicity and reliability.

---

## ✨ Features

- 🔑 **RSA key pair generation** (2048/4096 bits)
- 🔐 **Password‑protected private keys** (PKCS#8 with AES encryption)
- ✍️ **Sign & verify** arbitrary data (PSS padding, SHA‑256)
- 🧾 **Transaction signing** – ready for blockchain or API requests
- 👤 **Account creation** with encrypted keys, wallet ID, and status fields
- 🔄 **Password change** without losing the private key
- 🧪 **Password strength checker** included
- 🛠️ **Hex / PEM / DER conversions** built‑in

---

## 📦 Installation

```bash
pip install polydog
```

> Requires Python 3.7+ and the `cryptography` library (installed automatically).

---

## 🚀 Quick Start

### 1. Generate a new account

```python
from polydog.manager import KeyMaker

account = KeyMaker.new_account(password="MySecureP@ssw0rd")
print(account["wallet_id"])          # SHA‑256 of the public key
print(account["public_key"])         # PEM string
print(account["private_key"])        # hex‑encoded encrypted private key
```

### 2. Sign a transaction

```python
from polydog.manager import TransactionSignature

tx_data = {"amount": 100, "to": "0x123..."}
signed = TransactionSignature.sign_transaction(
    encrypted_key_hex=account["private_key"],
    password="MySecureP@ssw0rd",
    data=tx_data,
    transaction_type="transfer"
)

# signed contains: signature, public_key (hex), data, transaction_type, http_event
```

### 3. Verify a signed transaction

```python
is_valid = TransactionSignature.verify_transaction(signed)
print("Valid signature?", is_valid)
```

### 4. Change password

```python
updated_account = KeyMaker.change_password(
    account=account,
    old_password="MySecureP@ssw0rd",
    new_password="NewStr0ngP@ss!"
)
```

---

## 📚 Core Modules

| Module | Description |
|--------|-------------|
| `core.base` | RSA key generation |
| `core.caster` | PEM ↔ key conversions, encryption/decryption of private keys |
| `core.signature` | Sign & verify using PSS + SHA‑256 |
| `utils.conversions` | Hex ↔ bytes helpers |
| `utils.hasher` | SHA‑256 hashing |
| `manager` | Account creation, password change, transaction signing & verification |

---

## 🔒 Password Strength

The built‑in checker enforces:

- At least one lowercase letter
- At least one uppercase letter
- At least one digit
- At least one special character
- Minimum length of 8 characters

```python
from polydog.manager import PasswordBase

strong, code = PasswordBase.check_password_strength("MyP@ssw0rd")
# strong = True, code = 6
```

---

## 🧪 Example: Full flow

```python
from polydog.manager import KeyMaker, TransactionSignature

# 1. Create account
acc = KeyMaker.new_account("secret123")

# 2. Sign some data
signed = TransactionSignature.sign_transaction(
    acc["private_key"],
    "secret123",
    {"hello": "world"},
    "test"
)

# 3. Verify
assert TransactionSignature.verify_transaction(signed) is True
```

---

## 🤝 Contributing

Contributions, issues, and feature requests are welcome!  
Feel free to open a pull request or an issue on [GitHub](https://github.com/yourusername/polydog) (replace with actual repo URL).

---

## 📄 License

Distributed under the **MIT License**. See the `LICENSE` file for more details.

---

## 📧 Contact

**Abbas Faramarzi** – [abbasfaramarzi068@gmail.com](mailto:abbasfaramarzi068@gmail.com)

---

*Built with ❤️ for secure and simple cryptographic operations in Python.*