import sys
import json
import tempfile
from pathlib import Path
import argparse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from src.flawed import flawed_encrypt
from src.protocol import encrypt_record
import src.protocol as protocol_module


def xor_bytes(first, second):
    return bytes(a ^ b for a, b in zip(first, second))


def recover_plaintext(ciphertext1, ciphertext2, known_plaintext):
    body1 = ciphertext1[:-16]
    body2 = ciphertext2[:-16]

    return xor_bytes(xor_bytes(body1, body2), known_plaintext)


def attack_flawed(master_key, known, secret):
    first = flawed_encrypt(master_key, known)
    second = flawed_encrypt(master_key, secret)

    recovered = recover_plaintext(
        bytes.fromhex(first["ciphertext"]),
        bytes.fromhex(second["ciphertext"]),
        known
    )

    print("=== FLAWED IMPLEMENTATION ===")
    print("Actual secret:   ", secret.decode())
    print("Recovered secret:", recovered.decode(errors="replace"))

    if recovered != secret:
        raise SystemExit("FAILED: Attack unsuccessful.")

    print("RESULT: Attack successful")


def attack_correct(master_key, known, secret):
    with tempfile.TemporaryDirectory() as temp_dir:
        protocol_module.STATE_DIR = Path(temp_dir)

        known_record = {"data": known.decode()}
        secret_record = {"data": secret.decode()}

        known_json = json.dumps(
            known_record, sort_keys=True, separators=(",", ":")
        ).encode()

        secret_json = json.dumps(
            secret_record, sort_keys=True, separators=(",", ":")
        ).encode()

        first = encrypt_record(
            master_key, known_record,
            "Hospital", "GP", "REC-1", "PAT-1234"
        )

        second = encrypt_record(
            master_key, secret_record,
            "Hospital", "GP", "REC-2", "PAT-1234"
        )

        recovered = recover_plaintext(
            bytes.fromhex(first["ciphertext"]),
            bytes.fromhex(second["ciphertext"]),
            known_json
        )

        print("=== CORRECT IMPLEMENTATION ===")
        print("Actual secret:   ", secret_json.decode())
        print("Recovered bytes: ", recovered)

        if recovered == secret_json:
            raise SystemExit("FAILED: Secret was recovered.")

        print("RESULT: Attack failed")


def main():
    parser = argparse.ArgumentParser(
        description="Demonstrate the AES-GCM nonce-reuse attack."
    )

    parser.add_argument(
        "--target",
        choices=["flawed", "correct", "both"],
        default="both",
        help="Select which implementation to attack."
    )

    args = parser.parse_args()

    master_key = AESGCM.generate_key(bit_length=256)

    known = b"PATIENT=PAT-1234;DIAGNOSIS=HEALTHY"
    secret = b"PATIENT=PAT-1234;DIAGNOSIS=ASTHMA"

    if args.target in ("flawed", "both"):
        attack_flawed(master_key, known, secret)

    if args.target in ("correct", "both"):
        attack_correct(master_key, known, secret)


if __name__ == "__main__":
    main()

