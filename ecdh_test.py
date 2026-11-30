import socket
import hashlib

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


ESP32_IP = "192.168.4.1"
PORT = 5000


# =====================================================
# Receive exactly N bytes
# =====================================================

def recv_exact(sock, length):

    data = b""

    while len(data) < length:

        chunk = sock.recv(
            length - len(data)
        )

        if not chunk:
            raise ConnectionError(
                "Connection closed before receiving all data."
            )

        data += chunk

    return data


# =====================================================
# START
# =====================================================

print("================================")
print(" ECDH + HKDF + AES-GCM - LAPTOP")
print("================================")


# =====================================================
# Generate P-256 key pair
# =====================================================

print(
    "Generating laptop ECDH key pair..."
)


private_key = ec.generate_private_key(
    ec.SECP256R1()
)


public_key = private_key.public_key()


laptop_public_key = public_key.public_bytes(

    encoding=serialization.Encoding.X962,

    format=serialization.PublicFormat.UncompressedPoint
)


print(
    "Laptop public key length:",
    len(laptop_public_key)
)


# =====================================================
# Add TLS length byte
# =====================================================

laptop_public_key_tls = (
    bytes([len(laptop_public_key)])
    + laptop_public_key
)


# =====================================================
# Connect
# =====================================================

print()
print(
    "Connecting to ESP32..."
)


sock = socket.socket(
    socket.AF_INET,
    socket.SOCK_STREAM
)


sock.settimeout(10)


sock.connect(
    (ESP32_IP, PORT)
)


print(
    "Connected!"
)


# =====================================================
# Send laptop public key
# =====================================================

sock.sendall(
    laptop_public_key_tls
)


print(
    "Laptop public key sent."
)


# =====================================================
# Receive ESP32 public key
# =====================================================

print()
print(
    "Waiting for ESP32 public key..."
)


esp_public_key_tls = recv_exact(
    sock,
    66
)


print(
    "ESP32 public key received."
)


if esp_public_key_tls[0] != 65:

    raise ValueError(
        "Invalid ESP32 public key length."
    )


esp_public_key = (
    esp_public_key_tls[1:]
)


# =====================================================
# Import ESP32 public key
# =====================================================

peer_public_key = (

    ec.EllipticCurvePublicKey.from_encoded_point(

        ec.SECP256R1(),

        esp_public_key
    )
)


print(
    "ESP32 public key imported."
)


# =====================================================
# ECDH
# =====================================================

print()
print(
    "Calculating ECDH shared secret..."
)


shared_secret = private_key.exchange(

    ec.ECDH(),

    peer_public_key
)


print(
    "ECDH shared secret calculated."
)


print(
    "Shared secret length:",
    len(shared_secret)
)


# =====================================================
# HKDF
# =====================================================

print()
print(
    "Deriving AES-256 key using HKDF..."
)


info = b"SecureIoT_AES256_GCM_v1"


aes_key = HKDF(

    algorithm=hashes.SHA256(),

    length=32,

    salt=None,

    info=info

).derive(shared_secret)


print(
    "AES-256 session key generated."
)


print(
    "AES key length:",
    len(aes_key)
)


# =====================================================
# Receive encrypted packet
#
# [12 bytes nonce]
# [16 bytes tag]
# [N bytes ciphertext]
# =====================================================

print()
print(
    "Waiting for encrypted IoT message..."
)


nonce = recv_exact(
    sock,
    12
)


tag = recv_exact(
    sock,
    16
)


# The ESP32's plaintext is currently:
# "Temperature = 28.5 C"
# length = 19 bytes

ciphertext = recv_exact(
    sock,
    20
)


print(
    "Encrypted message received."
)


print(
    "Nonce length:",
    len(nonce)
)


print(
    "Ciphertext length:",
    len(ciphertext)
)


print(
    "Authentication tag length:",
    len(tag)
)


# =====================================================
# AES-GCM DECRYPTION
# =====================================================

print()
print(
    "Decrypting AES-GCM message..."
)


# Python AESGCM expects:
#
# ciphertext + authentication_tag
#
# combined together.

encrypted_data = (
    ciphertext + tag
)


try:

    plaintext = AESGCM(
        aes_key
    ).decrypt(

        nonce,

        encrypted_data,

        None
    )


    print(
        "AES-GCM authentication: SUCCESS"
    )


    print(
        "Decrypted message:",
        plaintext.decode()
    )


except Exception as e:

    print(
        "AES-GCM authentication: FAILED"
    )

    print(
        "Error:",
        e
    )


# =====================================================
# Close
# =====================================================

sock.close()


print()
print(
    "Connection closed."
)
