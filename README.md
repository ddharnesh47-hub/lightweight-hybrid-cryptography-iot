# Lightweight Hybrid Cryptography for Secure IoT Communication Using AES and ECC

An ESP32-based secure IoT communication prototype implementing hybrid cryptography for encrypted and authenticated data transmission between an embedded device and a laptop.

## Overview

This project demonstrates a lightweight hybrid cryptographic approach for securing IoT communication using Elliptic Curve Diffie-Hellman (ECDH), HKDF-SHA256, and AES-256-GCM.

The ESP32 operates as a portable Wi-Fi access point and TCP server, while a Python-based laptop application performs key exchange, session key derivation, authentication verification, and decryption.

## System Architecture

**ESP32 → Wi-Fi → TCP → Python Receiver**

### Cryptographic Workflow

1. **Wi-Fi and TCP Communication:** ESP32 establishes a Wi-Fi access point and TCP server.
2. **ECDH Key Exchange:** Both devices generate P-256 elliptic curve key pairs and exchange public keys.
3. **Shared Secret Generation:** Both devices independently calculate an identical shared secret.
4. **HKDF-SHA256:** The shared secret is used to derive a 256-bit AES session key.
5. **AES-256-GCM Encryption:** ESP32 encrypts the demonstration message and generates an authentication tag.
6. **Secure Transmission:** The nonce, authentication tag, and ciphertext are transmitted to the laptop.
7. **Authentication and Decryption:** Python verifies the authentication tag and recovers the original plaintext.

## Technologies Used

| Component | Technology |
|---|---|
| Microcontroller | ESP32 |
| Embedded Programming | C/C++ |
| Laptop Application | Python |
| Cryptographic Library | Mbed TLS |
| Python Cryptography | cryptography |
| Communication | Wi-Fi, TCP/IP |
| Key Exchange | ECDH P-256 |
| Key Derivation | HKDF-SHA256 |
| Authenticated Encryption | AES-256-GCM |
| Hashing | SHA-256 |
| Development Environment | Arduino IDE |

## Repository Structure

```text
lightweight-hybrid-cryptography-iot/
│
├── README.md
├── LICENSE
├── requirements.txt
│
├── esp32/
│   └── secure_iot_esp32.ino
│
└── python/
    ├── secure_iot.py
    ├── ecdh_test.py
    └── test_connection.py
```

## Demonstration Features

- ECDH P-256 key exchange.
- Shared secret fingerprint comparison.
- HKDF-SHA256 session key derivation.
- AES-256-GCM authenticated encryption.
- Secure message transmission over TCP.
- Successful decryption of the original message.
- Ciphertext tampering simulation and authentication failure detection.
- Execution-time measurements for selected cryptographic operations.

## Setup and Execution

### 1. ESP32 Setup

- Open `esp32/secure_iot_esp32.ino` in Arduino IDE.
- Select the appropriate ESP32 board and COM port.
- Upload the firmware.
- Open Serial Monitor at 115200 baud.
- Connect the laptop to the ESP32 Wi-Fi access point.

### 2. Python Setup

Install the required dependency:

```bash
pip install -r requirements.txt
```

### 3. Run the Secure Communication Demonstration

Navigate to the Python directory:

```bash
cd python
```

Run:

```bash
python secure_iot.py
```

Select either the untampered or tampered message demonstration when prompted.

## Security Demonstration

**Untampered Message**

The original ciphertext and authentication tag are passed to AES-GCM verification. Successful authentication allows the original plaintext to be recovered.

**Tampered Message**

One bit of the ciphertext is modified while retaining the original authentication tag. AES-GCM authentication fails, and the modified message is rejected.

## Limitations

- The transmitted demonstration payload is currently a predefined temperature string rather than a live sensor reading.
- The ECDH public keys are not authenticated, so the implementation does not independently prevent man-in-the-middle attacks.
- Wi-Fi credentials are intended only for demonstration and should be configured securely before deployment.
- This implementation is an academic proof-of-concept, not a production-ready IoT security solution.

## Future Improvements

- Integrate physical sensors for real-time data acquisition.
- Implement authenticated key exchange.
- Introduce secure credential and key management.
- Evaluate computational overhead, latency, and communication performance.
- Extend the system to multiple IoT devices.

## License

This project is licensed under the MIT License. See the `LICENSE` file for details.
