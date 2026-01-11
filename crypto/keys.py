from typing import Tuple
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey


def generate_rsa_key_pair() -> Tuple[RSAPrivateKey, RSAPublicKey]:
    """
    Generate an RSA key pair
    :return: tuple (private_key, public_key) containing generated keys
    """
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    public_key = private_key.public_key()
    return private_key, public_key


def load_public_key_from_string(public_key_str: str) -> RSAPublicKey:
    """
    Load a public key object from PEM string
    :param public_key_str: Public key in PEM format
    :return: Public key object
    """
    return serialization.load_pem_public_key(public_key_str.encode('utf-8'))

def public_key_to_pem(encryption_key: RSAPublicKey):
    """
    Convert cryptographic key for PEM format
    :param encryption_key: Public ket
    :return:
    """
    pem_public = encryption_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return pem_public
