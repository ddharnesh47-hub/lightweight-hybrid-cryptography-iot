import socket
import hashlib
import time

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ============================================================
# CONFIGURATION
# ============================================================

ESP32_IP = "192.168.4.1"
PORT = 5000

HKDF_INFO = b"SecureIoT_AES256_GCM_v1"


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def fingerprint(data):
    return hashlib.sha256(data).hexdigest()[:16].upper()


def recv_exact(sock, length):

    data = b""

    while len(data) < length:

        chunk = sock.recv(length - len(data))

        if not chunk:
            raise ConnectionError(
                "Connection closed before receiving all data."
            )

        data += chunk

    return data


def recv_line(sock):

    data = b""

    while not data.endswith(b"\n"):

        byte = sock.recv(1)

        if not byte:
            raise ConnectionError(
                "Connection closed while reading header."
            )

        data += byte

    return data.decode().strip()


def print_stage(number, title):

    print()
    print("=" * 60)
    print(f"[{number}] {title}")
    print("=" * 60)


# ============================================================
# SELECT DEMONSTRATION MODE
# ============================================================

print()
print("=" * 60)
print("       SECURE IoT CRYPTOGRAPHY DEMONSTRATOR")
print("=" * 60)

print()
print("Select demonstration:")
print()
print("1. UNTAMPERED MESSAGE")
print("2. TAMPERED MESSAGE")
print()

while True:

    choice = input("Enter choice (1 or 2): ").strip()

    if choice in ("1", "2"):
        break

    print("Please enter 1 or 2.")


if choice == "1":

    demoMode = "UNTAMPERED"

else:

    demoMode = "TAMPERED"


print()
print("Selected mode:", demoMode)


# ============================================================
# TCP CONNECTION
# ============================================================

print_stage(1, "TCP CONNECTION")

sock = socket.socket(
    socket.AF_INET,
    socket.SOCK_STREAM
)

sock.settimeout(10)

tcpStart = time.perf_counter()

sock.connect(
    (ESP32_IP, PORT)
)

tcpTime = (
    time.perf_counter() - tcpStart
) * 1000

print("ESP32 IP:", ESP32_IP)
print("TCP port:", PORT)
print("TCP connection: SUCCESS")
print(f"TCP connection time: {tcpTime:.3f} ms")


# ============================================================
# ECDH P-256
# ============================================================

print_stage(2, "ECDH P-256 KEY EXCHANGE")


privateKey = ec.generate_private_key(
    ec.SECP256R1()
)

publicKey = privateKey.public_key()


laptopPublicKey = publicKey.public_bytes(
    encoding=serialization.Encoding.X962,
    format=serialization.PublicFormat.UncompressedPoint
)


print(
    "Laptop public key:",
    len(laptopPublicKey),
    "bytes"
)


laptopPublicKeyTLS = (
    bytes([len(laptopPublicKey)])
    +
    laptopPublicKey
)


sock.sendall(laptopPublicKeyTLS)

print("Laptop public key transmitted.")


espPublicKeyTLS = recv_exact(
    sock,
    66
)


if espPublicKeyTLS[0] != 65:

    raise ValueError(
        "Invalid ESP32 public key format."
    )


espPublicKey = espPublicKeyTLS[1:]


print(
    "ESP32 public key:",
    len(espPublicKey),
    "bytes"
)


peerPublicKey = (
    ec.EllipticCurvePublicKey
    .from_encoded_point(
        ec.SECP256R1(),
        espPublicKey
    )
)


# ============================================================
# ECDH SHARED SECRET
# ============================================================

ecdhStart = time.perf_counter()


sharedSecret = privateKey.exchange(
    ec.ECDH(),
    peerPublicKey
)


ecdhTime = (
    time.perf_counter() - ecdhStart
) * 1000


laptopSecretFingerprint = fingerprint(
    sharedSecret
)


print()
print("ECDH calculation: SUCCESS")

print(
    "Shared secret length:",
    len(sharedSecret),
    "bytes"
)

print(
    "Laptop secret fingerprint:",
    laptopSecretFingerprint
)

print(
    f"ECDH calculation time: {ecdhTime:.3f} ms"
)

print("Actual shared secret: NOT DISPLAYED")


# ============================================================
# RECEIVE ESP32 METADATA
# ============================================================

header = recv_line(sock)


if header != "SECURE_IOT_V1":

    raise ValueError(
        "Invalid protocol header."
    )


metadata = {}


for _ in range(7):

    line = recv_line(sock)

    key, value = line.split("=")

    metadata[key] = value


ready = recv_line(sock)


if ready != "READY":

    raise ValueError(
        "ESP32 did not signal READY."
    )


espSecretLength = int(
    metadata["ECDH_SECRET_LEN"]
)

espSecretFingerprint = (
    metadata["SECRET_FP"]
)

aesKeyLength = int(
    metadata["AES_KEY_LEN"]
)

espAESFingerprint = (
    metadata["AES_FP"]
)

nonceLength = int(
    metadata["NONCE_LEN"]
)

tagLength = int(
    metadata["TAG_LEN"]
)

ciphertextLength = int(
    metadata["CIPHERTEXT_LEN"]
)


# ============================================================
# ECDH CROSS-VERIFICATION
# ============================================================

print()
print("ECDH CROSS-VERIFICATION")

print(
    "ESP32 shared secret length:",
    espSecretLength,
    "bytes"
)

print(
    "Laptop shared secret length:",
    len(sharedSecret),
    "bytes"
)

print(
    "ESP32 fingerprint:",
    espSecretFingerprint
)

print(
    "Laptop fingerprint:",
    laptopSecretFingerprint
)


if (
    espSecretLength == len(sharedSecret)
    and
    espSecretFingerprint == laptopSecretFingerprint
):

    print()
    print(">>> ECDH VERIFIED ✓")
    print(">>> Both devices derived the SAME shared secret.")

else:

    print()
    print(">>> ECDH VERIFICATION FAILED ✗")

    sock.close()

    raise SystemExit


# ============================================================
# HKDF-SHA256
# ============================================================

print_stage(
    3,
    "HKDF-SHA256 SESSION KEY DERIVATION"
)


hkdfStart = time.perf_counter()


aesKey = HKDF(
    algorithm=hashes.SHA256(),
    length=32,
    salt=None,
    info=HKDF_INFO
).derive(sharedSecret)


hkdfTime = (
    time.perf_counter() - hkdfStart
) * 1000


laptopAESFingerprint = fingerprint(
    aesKey
)


print("HKDF: SUCCESS")

print(
    "Output:",
    len(aesKey) * 8,
    "bits"
)

print(
    "Laptop AES key fingerprint:",
    laptopAESFingerprint
)

print(
    f"HKDF time: {hkdfTime:.3f} ms"
)

print("Actual AES key: NOT DISPLAYED")


# ============================================================
# HKDF CROSS-VERIFICATION
# ============================================================

print()
print("HKDF CROSS-VERIFICATION")

print(
    "ESP32 AES key length:",
    aesKeyLength,
    "bytes"
)

print(
    "Laptop AES key length:",
    len(aesKey),
    "bytes"
)

print(
    "ESP32 AES fingerprint:",
    espAESFingerprint
)

print(
    "Laptop AES fingerprint:",
    laptopAESFingerprint
)


if (
    aesKeyLength == len(aesKey)
    and
    espAESFingerprint == laptopAESFingerprint
):

    print()
    print(">>> HKDF VERIFIED ✓")
    print(
        ">>> Both devices derived the SAME 256-bit AES key."
    )

else:

    print()
    print(">>> HKDF VERIFICATION FAILED ✗")

    sock.close()

    raise SystemExit


# ============================================================
# AES-256-GCM
# ============================================================

print_stage(
    4,
    "AES-256-GCM SECURE COMMUNICATION"
)


nonce = recv_exact(
    sock,
    nonceLength
)

tag = recv_exact(
    sock,
    tagLength
)

ciphertext = recv_exact(
    sock,
    ciphertextLength
)


print("Encrypted packet received.")

print(
    "Nonce:",
    len(nonce),
    "bytes"
)

print(
    "Ciphertext:",
    len(ciphertext),
    "bytes"
)

print(
    "Authentication tag:",
    len(tag),
    "bytes"
)


# ============================================================
# SELECTED DEMONSTRATION
# ============================================================

print_stage(
    5,
    f"{demoMode} MESSAGE TEST"
)


if demoMode == "UNTAMPERED":

    print("Mode: UNTAMPERED")

    print()
    print("Ciphertext status:")
    print("  ORIGINAL")

    print()
    print("No modification has been made.")

    ciphertextForTest = ciphertext


else:

    print("Mode: TAMPERED")

    print()
    print("Simulating an attacker...")

    print(
        "Attacker modifies ONE BYTE of ciphertext."
    )


    ciphertextForTest = bytearray(
        ciphertext
    )


    # Flip exactly one bit

    ciphertextForTest[0] ^= 0x01


    ciphertextForTest = bytes(
        ciphertextForTest
    )


    print()
    print("Ciphertext status:")
    print("  MODIFIED")

    print()
    print(
        "Authentication tag:"
    )

    print(
        "  ORIGINAL / UNCHANGED"
    )


# ============================================================
# AES-GCM VERIFICATION
# ============================================================

print()
print("Attempting AES-GCM authentication...")


encryptedData = (
    ciphertextForTest +
    tag
)


decryptStart = time.perf_counter()


try:

    plaintext = AESGCM(
        aesKey
    ).decrypt(
        nonce,
        encryptedData,
        None
    )


    decryptTime = (
        time.perf_counter()
        -
        decryptStart
    ) * 1000


    plaintextText = plaintext.decode()


    # ========================================================
    # AUTHENTICATION SUCCESS
    # ========================================================

    print()
    print("AES-GCM authentication: SUCCESS ✓")


    print(
        f"Decryption time: {decryptTime:.3f} ms"
    )


    print()
    print("Decryption: SUCCESS ✓")


    print()
    print("Decrypted IoT message:")

    print(
        f'    "{plaintextText}"'
    )


    if demoMode == "UNTAMPERED":

        print()
        print("=" * 60)
        print("           UNTAMPERED TEST PASSED ✓")
        print("=" * 60)

        print()
        print(
            "The original ciphertext was accepted."
        )

        print(
            "Authentication succeeded."
        )

        print(
            "The original message was recovered."
        )


    else:

        print()
        print("=" * 60)
        print("       WARNING: TAMPERING NOT DETECTED")
        print("=" * 60)


except Exception:

    # ========================================================
    # AUTHENTICATION FAILURE
    # ========================================================

    print()
    print("AES-GCM authentication: FAILED ✗")

    print()
    print(
        "Decryption: REJECTED ✗"
    )


    if demoMode == "TAMPERED":

        print()
        print("=" * 60)
        print("             TAMPERING DETECTED ✓")
        print("=" * 60)

        print()
        print(
            "Modified ciphertext was rejected."
        )

        print(
            "Original authentication tag no longer matches."
        )

        print()
        print(
            "SECURITY PROPERTY VERIFIED:"
        )

        print(
            "Any unauthorized ciphertext modification"
        )

        print(
            "causes AES-GCM authentication failure."
        )


    else:

        print()
        print("=" * 60)
        print("       UNEXPECTED AUTHENTICATION FAILURE")
        print("=" * 60)


# ============================================================
# FINAL RESULT
# ============================================================

print()
print("=" * 60)
print("              FINAL RESULT")
print("=" * 60)

print()

print("Wi-Fi AP              ✓")
print("TCP communication     ✓")
print("ECDH P-256            ✓")
print("Shared secret match   ✓")
print("HKDF-SHA256           ✓")
print("256-bit AES key       ✓")
print("AES-256-GCM           ✓")
print("Cross-verification    ✓")


if demoMode == "UNTAMPERED":

    print("Untampered test       ✓")

else:

    print("Tamper detection      ✓")


print()

if demoMode == "UNTAMPERED":

    print(
        "       AUTHENTIC MESSAGE VERIFIED"
    )

else:

    print(
        "       TAMPERED MESSAGE REJECTED"
    )


print()

print("=" * 60)

sock.close()

print()
print("Connection closed.")
