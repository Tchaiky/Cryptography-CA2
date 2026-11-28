HEALTHCARE RECORD EXCHANGE PROTOCOL.

1. Project Overview

This project implements a secure healthcare record exchange protocol in Python. It demonstrates authenticated encryption, key derivation, message authentication, replay protection and nonce management.

It also includes a deliberately vulnerable implementation demonstrating the security consequences of reusing an AES-GCM nonce.

All patient information used in this project is fictional test data.


2. Cryptographic Design

The secure implementation uses:

AES-256-GCM: Provides confidentiality, integrity and authentication.

HKDF-SHA256: Derives a 256-bit encryption key from a shared master key.

96-bit nonces: Constructed from a 4-byte sender prefix and an 8-byte message counter.

Additional Authenticated Data (AAD): Authenticates message metadata, including sender, recipient and record identifier.

Sequence numbers: Support replay detection through persistent receiver state.

The implementation uses the Python cryptography library rather than implementing cryptographic primitives manually.


3. Project Structure

Cryptography CA2/
├── src/
│   ├── protocol.py
│   ├── flawed.py
│   └── demo.py
├── attack/
│   └── attack.py
├── tests/
│   └── test_protocol.py
├── state/
├── Makefile
├── requirements.txt
├── README.md
└── .gitignore

The state/ directory is created at runtime to store sender nonce and receiver replay information. It is excluded from version control.


4. Requirements and Installation

Requirements

Python 3.14.7

GNU Make 3.81 or compatible version

Windows (tested using PowerShell)

Dependencies listed in requirements.txt

Installation

Create a virtual environment:

python -m venv .venv

Activate it using PowerShell:

.\.venv\Scripts\Activate.ps1

Alternatively, use Windows Command Prompt:

.venv\Scripts\activate.bat

Install the pinned dependencies:

python -m pip install -r requirements.txt

GNU Make must also be installed and available in the system PATH to use the Makefile commands.


5. Running the Project

Run commands from the project root directory.

Demonstrate the correct protocol

make run

This executes the secure implementation, encrypts a fictional healthcare record and decrypts it.

Expected result:

=== CORRECT PROTOCOL ===
RESULT: ENCRYPTION AND DECRYPTION SUCCESSFUL

Attack against the flawed implementation

make attack

This demonstrates successful plaintext recovery caused by AES-GCM nonce reuse.

Expected result:

=== FLAWED IMPLEMENTATION ===
RESULT: Attack successful

Attack against the correct implementation

make attack-correct

This runs the same recovery attempt against the secure implementation, which uses fresh nonces.

Expected result:

=== CORRECT IMPLEMENTATION ===
RESULT: Attack failed

The attack failing is the expected secure outcome.

Run both attack demonstrations

python attack/attack.py

This executes both demonstrations in sequence. It exits with code 0 when both expected outcomes occur and code 1 if either demonstration fails unexpectedly.


6. Automated Security Tests

Run the complete test suite:

make test

Alternatively:

python -m pytest -v

The automated test suite contains 11 tests covering:

Protocol functionality and security

Successful encryption and decryption.

Rejection of modified ciphertext.

Replay protection.

Header authentication.

Rejection of an incorrect encryption key.

Nonce uniqueness.

Nonce counter persistence across calls.

Rejection of messages addressed to another recipient.

Cryptographic verification and attack testing

AES-256-GCM known-answer test vector.

Successful plaintext recovery against the deliberately flawed implementation.

Failure of the same plaintext recovery attack against the correct implementation.

Verified test result: 11 passed in 0.82 seconds.

The tests use isolated temporary directories for protocol state, preventing test executions from interfering with one another or modifying the project's runtime state.


7. Vulnerability Demonstration

The deliberately vulnerable implementation is located in src/flawed.py.

It reuses a fixed AES-GCM nonce with the same encryption key. This causes keystream reuse, allowing an attacker with knowledge of one plaintext to recover corresponding bytes of another plaintext using XOR operations.

The demonstration recovers the fictional secret:

PATIENT=PAT-1234;DIAGNOSIS=ASTHMA

The attack demonstrates plaintext recovery, not encryption-key recovery.

The correct implementation uses fresh nonces, preventing this particular recovery attack.

The complete attack demonstration, including both the vulnerable and correct implementations, was executed successfully in approximately 0.249 seconds (248.72 milliseconds) on the test environment (Python 3.14.7, Windows PowerShell). This demonstrates that the proof-of-concept attack is computationally inexpensive.

Warning: flawed.py is intentionally insecure and must never be used in production.


8. Security Limitations

This is an educational prototype. It assumes secure master-key provisioning and a single sender/receiver process. Its file-based state management does not provide concurrency protection or rollback resistance.

A production deployment would require stronger key management, protected persistent state, concurrency control and operational security measures.




