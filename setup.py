from setuptools import setup, find_packages

setup(
    name="plidog",
    version="0.1.0",
    description="Cryptographic toolkit for RSA key management, signing and verification",
    author="Your Name",
    author_email="abbasfaramarzi068@gmail.com",
    packages=find_packages(),
    install_requires=[
        "cryptography>=3.4",
    ],
    python_requires=">=3.7",
)