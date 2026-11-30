#include <WiFi.h>

#include "mbedtls/ecdh.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/sha256.h"
#include "mbedtls/hkdf.h"
#include "mbedtls/md.h"
#include "mbedtls/gcm.h"

const char* AP_SSID = "SecureIoT_ESP32";
const char* AP_PASSWORD = "SecureIoT123";

const uint16_t TCP_PORT = 5000;

const char* HKDF_INFO = "SecureIoT_AES256_GCM_v1";
const char* SENSOR_MESSAGE = "Temperature = 28.5 C";

WiFiServer server(TCP_PORT);

mbedtls_ctr_drbg_context ctr_drbg;
mbedtls_entropy_context entropy;
mbedtls_ecdh_context ecdh;
mbedtls_gcm_context gcm;


// ============================================================
// PRINT SHA-256 FINGERPRINT
// ============================================================

void getFingerprint(
  const unsigned char* data,
  size_t length,
  char* output
) {
  unsigned char hash[32];

  mbedtls_sha256(data, length, hash, 0);

  for (int i = 0; i < 8; i++) {
    sprintf(output + (i * 2), "%02X", hash[i]);
  }

  output[16] = '\0';
}


// ============================================================
// PRINT FINGERPRINT TO SERIAL
// ============================================================

void printFingerprint(
  const char* label,
  const unsigned char* data,
  size_t length
) {
  char fp[17];

  getFingerprint(data, length, fp);

  Serial.print(label);
  Serial.println(fp);
}


// ============================================================
// SETUP
// ============================================================

void setup() {

  Serial.begin(115200);
  delay(1000);

  Serial.println();
  Serial.println("================================================");
  Serial.println("       SECURE IoT CRYPTOGRAPHY DEMO");
  Serial.println("================================================");


  // ----------------------------------------------------------
  // WI-FI ACCESS POINT
  // ----------------------------------------------------------

  WiFi.mode(WIFI_AP);

  WiFi.softAP(AP_SSID, AP_PASSWORD);

  Serial.println();
  Serial.println("[1] ESP32 PORTABLE WI-FI AP");

  Serial.print("SSID: ");
  Serial.println(AP_SSID);

  Serial.print("IP Address: ");
  Serial.println(WiFi.softAPIP());


  // ----------------------------------------------------------
  // TCP SERVER
  // ----------------------------------------------------------

  server.begin();

  Serial.println();
  Serial.println("[2] TCP SERVER");

  Serial.print("Port: ");
  Serial.println(TCP_PORT);


  // ----------------------------------------------------------
  // RANDOM NUMBER GENERATOR
  // ----------------------------------------------------------

  mbedtls_entropy_init(&entropy);
  mbedtls_ctr_drbg_init(&ctr_drbg);

  const char* personalization = "SecureIoT_Final";

  int ret = mbedtls_ctr_drbg_seed(
    &ctr_drbg,
    mbedtls_entropy_func,
    &entropy,
    (const unsigned char*)personalization,
    strlen(personalization)
  );

  if (ret != 0) {

    Serial.print("RNG initialization failed: ");
    Serial.println(ret);

    return;
  }


  Serial.println();
  Serial.println("Random number generator: READY");

  Serial.println();
  Serial.println("Waiting for laptop...");
}


// ============================================================
// MAIN LOOP
// ============================================================

void loop() {

  WiFiClient client = server.available();

  if (!client) {
    return;
  }


  Serial.println();
  Serial.println("================================================");
  Serial.println("          NEW SECURE SESSION");
  Serial.println("================================================");


  // ==========================================================
  // INITIALIZE ECDH
  // ==========================================================

  mbedtls_ecdh_init(&ecdh);

  int ret = mbedtls_ecdh_setup(
    &ecdh,
    MBEDTLS_ECP_DP_SECP256R1
  );

  if (ret != 0) {

    Serial.print("ECDH setup failed: ");
    Serial.println(ret);

    client.stop();
    mbedtls_ecdh_free(&ecdh);

    return;
  }


  // ==========================================================
  // RECEIVE LAPTOP PUBLIC KEY
  // ==========================================================

  unsigned char laptopPublicKey[66];

  size_t received = 0;

  unsigned long startTime = millis();

  while (
    received < sizeof(laptopPublicKey) &&
    millis() - startTime < 10000
  ) {

    if (client.available()) {

      int n = client.read(
        laptopPublicKey + received,
        sizeof(laptopPublicKey) - received
      );

      if (n > 0) {
        received += n;
      }
    }

    delay(1);
  }


  if (received != 66) {

    Serial.println("ERROR: Laptop public key timeout.");

    client.stop();
    mbedtls_ecdh_free(&ecdh);

    return;
  }


  if (laptopPublicKey[0] != 65) {

    Serial.println("ERROR: Invalid public key format.");

    client.stop();
    mbedtls_ecdh_free(&ecdh);

    return;
  }


  Serial.println();
  Serial.println("[3] ECDH P-256");

  Serial.println("Laptop public key: 65 bytes");


  // ==========================================================
  // GENERATE ESP32 PUBLIC KEY
  // ==========================================================

  unsigned char espPublicKey[66];

  size_t espPublicKeyLength = 0;


  unsigned long ecdhStart = micros();


  ret = mbedtls_ecdh_make_public(
    &ecdh,
    &espPublicKeyLength,
    espPublicKey,
    sizeof(espPublicKey),
    mbedtls_ctr_drbg_random,
    &ctr_drbg
  );


  if (ret != 0) {

    Serial.print("Public key generation failed: ");
    Serial.println(ret);

    client.stop();
    mbedtls_ecdh_free(&ecdh);

    return;
  }


  // Send ESP32 public key

  client.write(
    espPublicKey,
    espPublicKeyLength
  );


  Serial.println("ESP32 public key: 65 bytes");


  // ==========================================================
  // IMPORT LAPTOP PUBLIC KEY
  // ==========================================================

  ret = mbedtls_ecdh_read_public(
    &ecdh,
    laptopPublicKey,
    received
  );


  if (ret != 0) {

    Serial.print("Public key import failed: ");
    Serial.println(ret);

    client.stop();
    mbedtls_ecdh_free(&ecdh);

    return;
  }


  // ==========================================================
  // CALCULATE SHARED SECRET
  // ==========================================================

  unsigned char sharedSecret[32];

  size_t secretLength = 0;


  ret = mbedtls_ecdh_calc_secret(
    &ecdh,
    &secretLength,
    sharedSecret,
    sizeof(sharedSecret),
    mbedtls_ctr_drbg_random,
    &ctr_drbg
  );


  unsigned long ecdhTime =
    micros() - ecdhStart;


  if (ret != 0) {

    Serial.print("ECDH calculation failed: ");
    Serial.println(ret);

    client.stop();
    mbedtls_ecdh_free(&ecdh);

    return;
  }


  char secretFingerprint[17];

  getFingerprint(
    sharedSecret,
    secretLength,
    secretFingerprint
  );


  Serial.println();
  Serial.println("[4] ECDH SHARED SECRET");

  Serial.println("Status: SUCCESS");

  Serial.print("Shared secret length: ");
  Serial.print(secretLength);
  Serial.println(" bytes");

  Serial.print("ECDH time: ");
  Serial.print(ecdhTime);
  Serial.println(" us");

  Serial.print("Secret fingerprint: ");
  Serial.println(secretFingerprint);

  Serial.println("Actual secret: NOT DISPLAYED");


  // ==========================================================
  // HKDF-SHA256
  // ==========================================================

  unsigned char aesKey[32];

  const mbedtls_md_info_t* md =
    mbedtls_md_info_from_type(
      MBEDTLS_MD_SHA256
    );


  unsigned long hkdfStart = micros();


  ret = mbedtls_hkdf(
    md,

    NULL,
    0,

    sharedSecret,
    secretLength,

    (const unsigned char*)HKDF_INFO,
    strlen(HKDF_INFO),

    aesKey,
    sizeof(aesKey)
  );


  unsigned long hkdfTime =
    micros() - hkdfStart;


  if (ret != 0) {

    Serial.print("HKDF failed: ");
    Serial.println(ret);

    client.stop();
    mbedtls_ecdh_free(&ecdh);

    return;
  }


  char aesFingerprint[17];

  getFingerprint(
    aesKey,
    sizeof(aesKey),
    aesFingerprint
  );


  Serial.println();
  Serial.println("[5] HKDF-SHA256");

  Serial.println("Status: SUCCESS");

  Serial.println("Output: 256 bits");

  Serial.print("HKDF time: ");
  Serial.print(hkdfTime);
  Serial.println(" us");

  Serial.print("AES key fingerprint: ");
  Serial.println(aesFingerprint);

  Serial.println("Actual AES key: NOT DISPLAYED");


  // ==========================================================
  // AES-256-GCM
  // ==========================================================

  unsigned char nonce[12];

  unsigned char tag[16];

  unsigned char ciphertext[128];

  size_t messageLength =
    strlen(SENSOR_MESSAGE);


  // Generate random nonce

  ret = mbedtls_ctr_drbg_random(
    &ctr_drbg,
    nonce,
    sizeof(nonce)
  );


  if (ret != 0) {

    Serial.println("Nonce generation failed.");

    client.stop();
    mbedtls_ecdh_free(&ecdh);

    return;
  }


  mbedtls_gcm_init(&gcm);


  // Set AES-256 key

  ret = mbedtls_gcm_setkey(
    &gcm,
    MBEDTLS_CIPHER_ID_AES,
    aesKey,
    256
  );


  if (ret != 0) {

    Serial.print("AES key setup failed: ");
    Serial.println(ret);

    mbedtls_gcm_free(&gcm);

    client.stop();
    mbedtls_ecdh_free(&ecdh);

    return;
  }


  // ==========================================================
  // ENCRYPT
  // ==========================================================

  unsigned long aesStart = micros();


  ret = mbedtls_gcm_crypt_and_tag(
    &gcm,

    MBEDTLS_GCM_ENCRYPT,

    messageLength,

    nonce,
    sizeof(nonce),

    NULL,
    0,

    (const unsigned char*)SENSOR_MESSAGE,

    ciphertext,

    sizeof(tag),

    tag
  );


  unsigned long aesTime =
    micros() - aesStart;


  if (ret != 0) {

    Serial.print("AES-GCM encryption failed: ");
    Serial.println(ret);

    mbedtls_gcm_free(&gcm);

    client.stop();
    mbedtls_ecdh_free(&ecdh);

    return;
  }


  // ==========================================================
  // PRINT AES RESULTS
  // ==========================================================

  Serial.println();
  Serial.println("[6] AES-256-GCM ENCRYPTION");

  Serial.println("Status: SUCCESS");

  Serial.print("Plaintext length: ");
  Serial.print(messageLength);
  Serial.println(" bytes");

  Serial.print("Nonce: ");
  Serial.print(sizeof(nonce));
  Serial.println(" bytes");

  Serial.print("Authentication tag: ");
  Serial.print(sizeof(tag));
  Serial.println(" bytes");

  Serial.print("Ciphertext: ");
  Serial.print(messageLength);
  Serial.println(" bytes");

  Serial.print("Encryption time: ");
  Serial.print(aesTime);
  Serial.println(" us");


  // ==========================================================
  // SEND PROTOCOL HEADER
  // ==========================================================

  client.print("SECURE_IOT_V1\n");

  client.print("ECDH_SECRET_LEN=");
  client.print(secretLength);
  client.print("\n");

  client.print("SECRET_FP=");
  client.print(secretFingerprint);
  client.print("\n");

  client.print("AES_KEY_LEN=");
  client.print(sizeof(aesKey));
  client.print("\n");

  client.print("AES_FP=");
  client.print(aesFingerprint);
  client.print("\n");

  client.print("NONCE_LEN=");
  client.print(sizeof(nonce));
  client.print("\n");

  client.print("TAG_LEN=");
  client.print(sizeof(tag));
  client.print("\n");

  client.print("CIPHERTEXT_LEN=");
  client.print(messageLength);
  client.print("\n");

  client.print("READY\n");


  // ==========================================================
  // SEND ENCRYPTED DATA
  // ==========================================================

  client.write(
    nonce,
    sizeof(nonce)
  );

  client.write(
    tag,
    sizeof(tag)
  );

  client.write(
    ciphertext,
    messageLength
  );

  client.flush();


  Serial.println();
  Serial.println("[7] SECURE DATA TRANSMISSION");

  Serial.println("Ciphertext transmitted.");

  Serial.println("Plaintext transmitted: NO");

  Serial.println("Shared secret transmitted: NO");

  Serial.println("AES key transmitted: NO");


  // ==========================================================
  // FINISH
  // ==========================================================

  delay(200);

  client.stop();

  mbedtls_gcm_free(&gcm);

  mbedtls_ecdh_free(&ecdh);


  Serial.println();
  Serial.println("================================================");
  Serial.println("          SECURE SESSION COMPLETE");
  Serial.println("================================================");

  Serial.println();
  Serial.println("Waiting for laptop...");
}
