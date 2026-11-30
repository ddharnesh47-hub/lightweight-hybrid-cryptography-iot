import socket

ESP32_IP = "192.168.4.1"
PORT = 5000

client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

print("Connecting to ESP32...")

client.connect((ESP32_IP, PORT))

print("Connected!")

# Treat the TCP connection as a line-based stream
reader = client.makefile("r", encoding="utf-8")

print("\nESP32 says:")
print(reader.readline().strip())
print(reader.readline().strip())

# Send a message to ESP32
client.sendall(b"Hello from laptop!\n")

# Read ESP32 response
response = reader.readline().strip()

print("\nESP32 replied:")
print(response)

reader.close()
client.close()

print("\nConnection closed.")
