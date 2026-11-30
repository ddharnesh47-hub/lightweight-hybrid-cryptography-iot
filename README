# Lightweight Hybrid Cryptography for Secure IoT Communication Using AES and ECC

## Overview

An ESP32-based secure IoT communication system implementing hybrid cryptography to establish encrypted and authenticated communication between an embedded device and a laptop.

The system combines Elliptic Curve Diffie-Hellman (ECDH) for secure key exchange, HKDF-SHA256 for session key derivation, and AES-256-GCM for authenticated encryption.

## Objectives

- Establish secure communication between an ESP32 and a laptop.
- Implement cryptographic key exchange using ECDH (P-256).
- Derive session keys using HKDF-SHA256.
- Encrypt and authenticate transmitted data using AES-256-GCM.
- Demonstrate message integrity verification and tampering detection.

## System Architecture

**ESP32 → TCP Communication → Python Receiver**

1. ESP32 establishes a Wi-Fi access point.
2. A TCP connection is established between the ESP32 and laptop.
3. ECDH P-256 is used to establish a shared secret.
4. HKDF-SHA256 derives a 256-bit session key.
5. AES-256-GCM encrypts and authenticates the transmitted data.
6. The Python receiver decrypts and verifies the received message.

## Technologies Used

| Component | Technology |
|---|---|
| Microcontroller | ESP32 |
| Programming | Embedded C/C++, Python |
| Communication | Wi-Fi, TCP/IP |
| Key Exchange | ECDH P-256 |
| Key Derivation | HKDF-SHA256 |
| Encryption | AES-256-GCM |
| Development Environment | Arduino IDE |

## Demonstration

The project demonstrates:

- Successful cryptographic key exchange.
- Secure session key generation.
- Successful encrypted data transmission and decryption.
- Detection of modified or tampered ciphertext through AES-GCM authentication failure.

## Project Structure

- `esp32/` – ESP32 firmware.
- `python/` – Python receiver and decryption implementation.
- `docs/` – Architecture and project documentation.
- `screenshots/` – Demonstration outputs.
- `results/` – Experimental and demonstration results.

## Future Improvements

- Integrate hardware-based secure key storage.
- Evaluate communication latency and computational overhead.
- Extend the implementation to multiple IoT devices.
- Explore lightweight cryptographic optimizations for resource-constrained devices.

## Disclaimer

This project is an academic proof-of-concept demonstrating hybrid cryptographic techniques for IoT communication. It is not intended as a production-ready security implementation.

## License

MIT License
