import os

from typing import Tuple
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey



def encrypt_message(client_public_key: RSAPublicKey, plaintext: bytes) -> tuple[bytes, bytes]:
    """
    Encrypt a message for a specific contact
    :param client_public_key: contact's public ket
    :param plaintext: Plaintext message to encrypt
    :return: tupple (encrypted_key, cipher_text) containing encrypted key and ciphertext
    """
    try:
        # Generate random AES Key
        aes_key = os.urandom(32)
        nonce = os.urandom(12)

        # Encrypt message with AES-CGM
        cipher_text = AESGCM(aes_key).encrypt(nonce, plaintext, None)

        encrypted_key = client_public_key.encrypt(
            aes_key + nonce,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        return encrypted_key, cipher_text
    except Exception:
        return b"", b""

def decrypt_message(private_key: RSAPrivateKey, encrypted_key_hex: str , cipher_text_hex: str) -> Tuple[bool, bytes]:
    """
    Decrypt a message
    :param private_key: Enccrypted AES key
    :param encrypted_key_hex: Server(s private key
    :param cipher_text_hex: Ciphertext
    :return: Decrypted message or None on error
    """
    try:
        encrypted_key = bytes.fromhex(encrypted_key_hex)
        cipher_text = bytes.fromhex(cipher_text_hex)

        key_data = private_key.decrypt(
            encrypted_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        aes_key = key_data[:32]
        nonce = key_data[32:44]

        plaintext = AESGCM(aes_key).decrypt(nonce, cipher_text, None)
        return True, plaintext
    except InvalidTag:
        return False, b'Invalid tag'
    except Exception as exc:
        return False, f"{str(exc)}".encode()
