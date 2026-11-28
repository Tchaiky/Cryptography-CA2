import json
import secrets
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.exceptions import InvalidTag

# Protocol configuration
KEY_SIZE = 32          # 256 bits
NONCE_SIZE = 12        # 96 bits
TAG_SIZE = 16          # 128 bits

PROTOCOL_SALT = b"health-record-exchange-v1"

KEY_INFO = b"hospital-to-gp/aes-256-gcm/v1"

STATE_DIR = Path(__file__).resolve().parent.parent / "state"


def derive_encryption_key(master_key: bytes) -> bytes:
    """
    Derive a 256-bit AES encryption key from the shared master key.
    """

    if len(master_key) < 32:
        raise ValueError("Master key must contain at least 32 bytes.")

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=PROTOCOL_SALT,
        info=KEY_INFO,
    )

    return hkdf.derive(master_key)


def generate_nonce(counter: int, sender_prefix: bytes) -> bytes:
    """
    Construct a 96-bit nonce from a 4-byte sender prefix
    and an 8-byte message counter.
    """

    if len(sender_prefix) != 4:
        raise ValueError("Sender prefix must be exactly 4 bytes.")

    if not 0 <= counter < 2**64:
        raise ValueError("Nonce counter is out of range.")

    return sender_prefix + counter.to_bytes(8, byteorder="big")


def get_next_nonce() -> tuple[bytes, int]:
    """
    Retrieve and persist the next nonce before encryption.
    """

    STATE_DIR.mkdir(parents=True, exist_ok=True)
    state_file = STATE_DIR / "sender_state.json"

    if state_file.exists():
        state = json.loads(state_file.read_text(encoding="utf-8"))
        sender_prefix = bytes.fromhex(state["sender_prefix"])
        counter = state["next_counter"]
    else:
        sender_prefix = secrets.token_bytes(4)
        counter = 0

    if counter >= 2**64:
        raise OverflowError("Nonce counter exhausted.")

    nonce = generate_nonce(counter, sender_prefix)

    updated_state = {
        "sender_prefix": sender_prefix.hex(),
        "next_counter": counter + 1,
    }

    temp_file = state_file.with_suffix(".tmp")
    temp_file.write_text(
        json.dumps(updated_state),
        encoding="utf-8",
    )
    temp_file.replace(state_file)

    return nonce, counter


def create_header(
    sender: str,
    recipient: str,
    record_id: str,
    patient_pseudonym: str,
    key_version: int,
    sequence_number: int,
) -> dict[str, Any]:
    """
    Create the public metadata associated with an encrypted record.
    """

    return {
        "sender": sender,
        "recipient": recipient,
        "record_id": record_id,
        "patient_pseudonym": patient_pseudonym,
        "key_version": key_version,
        "sequence_number": sequence_number,
    }


def serialize_header(header: dict[str, Any]) -> bytes:
    """
    Convert the header into a deterministic byte representation
    for AES-GCM Additional Authenticated Data.
    """

    return json.dumps(
        header,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def encrypt_record(
    master_key: bytes,
    patient_record: dict[str, Any],
    sender: str,
    recipient: str,
    record_id: str,
    patient_pseudonym: str,
    key_version: int = 1,
) -> dict[str, Any]:
    """
    Encrypt a patient record and authenticate its public header.
    """

    encryption_key = derive_encryption_key(master_key)

    nonce, sequence_number = get_next_nonce()

    header = create_header(
        sender=sender,
        recipient=recipient,
        record_id=record_id,
        patient_pseudonym=patient_pseudonym,
        key_version=key_version,
        sequence_number=sequence_number,
    )

    aad = serialize_header(header)

    plaintext = json.dumps(
        patient_record,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    aesgcm = AESGCM(encryption_key)

    ciphertext = aesgcm.encrypt(
        nonce,
        plaintext,
        aad,
    )

    return {
        "header": header,
        "nonce": nonce.hex(),
        "ciphertext": ciphertext.hex(),
    }


def get_last_sequence(sender: str) -> int:
    """
    Retrieve the highest sequence number accepted from a sender.
    """

    STATE_DIR.mkdir(parents=True, exist_ok=True)
    state_file = STATE_DIR / "receiver_state.json"

    if not state_file.exists():
        return -1

    state = json.loads(state_file.read_text(encoding="utf-8"))

    return state.get(sender, -1)


def save_last_sequence(sender: str, sequence_number: int) -> None:
    """
    Persist the highest successfully authenticated sequence number.
    """

    STATE_DIR.mkdir(parents=True, exist_ok=True)
    state_file = STATE_DIR / "receiver_state.json"

    if state_file.exists():
        state = json.loads(state_file.read_text(encoding="utf-8"))
    else:
        state = {}

    state[sender] = sequence_number

    temp_file = state_file.with_suffix(".tmp")
    temp_file.write_text(
        json.dumps(state),
        encoding="utf-8",
    )
    temp_file.replace(state_file)


def decrypt_record(
    master_key: bytes,
    envelope: dict[str, Any],
    expected_recipient: str,
) -> dict[str, Any]:
    """
    Authenticate and decrypt a received patient-record envelope.
    """

    try:
        header = envelope["header"]
        nonce = bytes.fromhex(envelope["nonce"])
        ciphertext = bytes.fromhex(envelope["ciphertext"])

        if len(nonce) != NONCE_SIZE:
            raise ValueError("Invalid message.")

        if header["recipient"] != expected_recipient:
            raise ValueError("Invalid message.")

        sender = header["sender"]
        sequence_number = header["sequence_number"]

        if type(sequence_number) is not int or sequence_number < 0:
            raise ValueError("Invalid message.")

        if header["key_version"] != 1:
            raise ValueError("Invalid message.")

        last_sequence = get_last_sequence(sender)

        if sequence_number <= last_sequence:
            raise ValueError("Invalid message.")

        encryption_key = derive_encryption_key(master_key)
        aad = serialize_header(header)

        aesgcm = AESGCM(encryption_key)

        plaintext = aesgcm.decrypt(
            nonce,
            ciphertext,
            aad,
        )

        patient_record = json.loads(plaintext.decode("utf-8"))

        save_last_sequence(sender, sequence_number)

        return patient_record

    except (
        KeyError,
        TypeError,
        ValueError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        InvalidTag,
    ):
        raise ValueError("Message authentication or validation failed.") from None






