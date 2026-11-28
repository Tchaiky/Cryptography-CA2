from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from src.protocol import derive_encryption_key

# Deliberate vulnerability:
# Reusing nonce.
FIXED_NONCE = b"\x00" * 12


def flawed_encrypt(master_key: bytes, plaintext: bytes) -> dict:
    """
    Demonstrates insecure AES-GCM encryption through nonce reuse.
    DO NOT USE IN PRODUCTION.
    """

    encryption_key = derive_encryption_key(master_key)

    aesgcm = AESGCM(encryption_key)

    ciphertext = aesgcm.encrypt(
        FIXED_NONCE,
        plaintext,
        None
    )

    return {
        "nonce": FIXED_NONCE.hex(),
        "ciphertext": ciphertext.hex()
    }


