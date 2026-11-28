from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from src.protocol import encrypt_record, decrypt_record
import pytest
import src.protocol as protocol_module


@pytest.fixture(autouse=True)
def isolate_protocol_state(tmp_path, monkeypatch):
    monkeypatch.setattr(
        protocol_module,
        "STATE_DIR",
        tmp_path
    )


def test_encryption_and_decryption():
    master_key = AESGCM.generate_key(bit_length=256)

    patient_record = {
        "patient_name": "Test Patient",
        "diagnosis": "Example condition",
        "treatment": "Example treatment"
    }

    envelope = encrypt_record(
        master_key=master_key,
        patient_record=patient_record,
        sender="Hospital-A",
        recipient="GP-B",
        record_id="REC-001",
        patient_pseudonym="PAT-1234"
    )

    decrypted_record = decrypt_record(
        master_key=master_key,
        envelope=envelope,
        expected_recipient="GP-B"
    )

    assert decrypted_record == patient_record


def test_tampered_ciphertext_is_rejected():
    master_key = AESGCM.generate_key(bit_length=256)

    patient_record = {
        "patient_name": "Test Patient",
        "diagnosis": "Example condition"
    }

    envelope = encrypt_record(
        master_key=master_key,
        patient_record=patient_record,
        sender="Hospital-A",
        recipient="GP-B",
        record_id="REC-002",
        patient_pseudonym="PAT-1234"
    )

    # Modify one byte of the ciphertext.
    ciphertext = bytearray.fromhex(envelope["ciphertext"])
    ciphertext[0] ^= 1
    envelope["ciphertext"] = ciphertext.hex()

    # The receiver must reject the modified message.
    with pytest.raises(ValueError):
        decrypt_record(
            master_key=master_key,
            envelope=envelope,
            expected_recipient="GP-B"
        )


def test_replayed_message_is_rejected():
    master_key = AESGCM.generate_key(bit_length=256)

    patient_record = {
        "patient_name": "Test Patient",
        "diagnosis": "Example condition"
    }

    envelope = encrypt_record(
        master_key=master_key,
        patient_record=patient_record,
        sender="Hospital-A",
        recipient="GP-B",
        record_id="REC-003",
        patient_pseudonym="PAT-1234"
    )

    # First delivery should succeed.
    decrypt_record(
        master_key=master_key,
        envelope=envelope,
        expected_recipient="GP-B"
    )

    # Second delivery of the same message should fail.
    with pytest.raises(ValueError):
        decrypt_record(
            master_key=master_key,
            envelope=envelope,
            expected_recipient="GP-B"
        )


def test_tampered_header_is_rejected():
    master_key = AESGCM.generate_key(bit_length=256)

    patient_record = {
        "patient_name": "Test Patient",
        "diagnosis": "Example condition"
    }

    envelope = encrypt_record(
        master_key=master_key,
        patient_record=patient_record,
        sender="Hospital-A",
        recipient="GP-B",
        record_id="REC-004",
        patient_pseudonym="PAT-1234"
    )

    # Attacker changes the intended recipient.
    envelope["header"]["recipient"] = "GP-Evil"

    with pytest.raises(ValueError):
        decrypt_record(
            master_key=master_key,
            envelope=envelope,
            expected_recipient="GP-Evil"
        )


def test_wrong_key_is_rejected():
    correct_key = AESGCM.generate_key(bit_length=256)
    wrong_key = AESGCM.generate_key(bit_length=256)

    patient_record = {
        "patient_name": "Test Patient",
        "diagnosis": "Example condition"
    }

    envelope = encrypt_record(
        master_key=correct_key,
        patient_record=patient_record,
        sender="Hospital-A",
        recipient="GP-B",
        record_id="REC-005",
        patient_pseudonym="PAT-1234"
    )

    with pytest.raises(ValueError):
        decrypt_record(
            master_key=wrong_key,
            envelope=envelope,
            expected_recipient="GP-B"
        )


def test_nonce_is_unique_for_each_message():
    master_key = AESGCM.generate_key(bit_length=256)

    patient_record = {
        "patient_name": "Test Patient",
        "diagnosis": "Example condition"
    }

    message1 = encrypt_record(
        master_key=master_key,
        patient_record=patient_record,
        sender="Hospital-A",
        recipient="GP-B",
        record_id="REC-006",
        patient_pseudonym="PAT-1234"
    )

    message2 = encrypt_record(
        master_key=master_key,
        patient_record=patient_record,
        sender="Hospital-A",
        recipient="GP-B",
        record_id="REC-007",
        patient_pseudonym="PAT-1234"
    )

    assert message1["nonce"] != message2["nonce"]


def test_nonce_counter_persists():
    from src.protocol import get_next_nonce

    nonce1, counter1 = get_next_nonce()

    # Simulate obtaining another nonce after a restart.
    nonce2, counter2 = get_next_nonce()

    assert nonce1 != nonce2
    assert counter2 == counter1 + 1


def test_wrong_recipient_is_rejected():
    master_key = AESGCM.generate_key(bit_length=256)

    patient_record = {
        "patient_name": "Test Patient",
        "diagnosis": "Example condition"
    }

    envelope = encrypt_record(
        master_key=master_key,
        patient_record=patient_record,
        sender="Hospital-A",
        recipient="GP-B",
        record_id="REC-008",
        patient_pseudonym="PAT-1234"
    )

    with pytest.raises(ValueError):
        decrypt_record(
            master_key=master_key,
            envelope=envelope,
            expected_recipient="GP-C"
        )











        













