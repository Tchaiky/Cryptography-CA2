import json
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import src.protocol as protocol


def main():
    master_key = AESGCM.generate_key(bit_length=256)

    record = {
        "patient_id": "PAT-1234",
        "diagnosis": "ASTHMA",
        "hospital": "Hospital",
    }

    with tempfile.TemporaryDirectory() as temp_dir:
        protocol.STATE_DIR = Path(temp_dir)

        envelope = protocol.encrypt_record(
            master_key,
            record,
            "Hospital",
            "GP",
            "REC-001",
            "PAT-1234",
        )

        recovered = protocol.decrypt_record(
            master_key,
            envelope,
            "GP",
        )

    print("=== CORRECT PROTOCOL ===")
    print("Original record: ", json.dumps(record, sort_keys=True))
    print("Recovered record:", json.dumps(recovered, sort_keys=True))

    if recovered != record:
        raise SystemExit(1)

    print("RESULT: ENCRYPTION AND DECRYPTION SUCCESSFUL")


if __name__ == "__main__":
    main()
