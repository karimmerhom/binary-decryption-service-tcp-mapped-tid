import socket
import struct
import time

HOST = "127.0.0.1"
PORT = 8081


def get_timestamp_bytes():
    return struct.pack(">Q", int(time.time() * 1000))  # 8-byte timestamp in big-endian


def print_bytes(label, data):
    print(f"[Client] {label}:")
    if isinstance(data, bytes):
        print(f"  Raw: {data}")
        print(f"  Hex: {data.hex()}")
    else:
        print(f"  Raw: {data}")
    print("")


def test_login():
    fixed_sync = b"\xab\xcd"
    timestamp = get_timestamp_bytes()
    user = b"testuser"
    password = b"testpass"
    reader_id = b"reader01"

    print("\n============================")
    print("[Client] STEP 1: Sending login request...")
    print("============================\n")
    print_bytes("Fixed sync bytes", fixed_sync)
    print_bytes("Timestamp (8-byte, ms)", timestamp)
    print_bytes("Username (8-byte)", user)
    print_bytes("Password (8-byte)", password)
    print_bytes("Reader ID (8-byte)", reader_id)

    request = struct.pack(
        ">2s8s8s8s8s", fixed_sync, timestamp, user, password, reader_id
    )

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        print("[Client] Connecting to server for login...")
        s.connect((HOST, PORT))
        s.sendall(request)
        print("[Client] Login request sent, waiting for response...")

        response = s.recv(1024)
        print_bytes("Login response (raw bytes)", response)

        if len(response) >= 27:
            received_fixed_sync = response[:2]
            token = response[2:18].rstrip(b"\x00")  # Strip padding
            status_code = response[18]
            response_timestamp = response[19:27]

            print("\n[Client] === Login Response Parsed ===")
            print_bytes("Received fixed sync", received_fixed_sync)
            print_bytes("Authentication token (16-byte max)", token)
            print(f"[Client] Status code: {status_code} (hex: {hex(status_code)})")
            print_bytes("Response timestamp", response_timestamp)
            print("[Client] =================================\n")

            return received_fixed_sync, token, reader_id
        else:
            print("[Client] Invalid login response length.")
            return None, None, None


def test_process_tag(fixed_sync, token, reader_id):
    msg_id = b"\x00\x00\x00\x01"
    timestamp = get_timestamp_bytes()
    tag_id = bytes.fromhex(
        "7AEA1F6AD63032C6E930D72B6B0B4189AF23A892C5FDD3698DCF887E8C544466"
    )  # Will be padded to 32 bytes

    print("\n===============================")
    print("[Client] STEP 2: Sending tag processing request...")
    print("===============================\n")
    print_bytes("Fixed sync bytes", fixed_sync)
    print_bytes("Message ID (4-byte)", msg_id)
    print_bytes("Timestamp (8-byte, ms)", timestamp)
    print_bytes("Token (will be padded to 16 bytes)", token)
    print_bytes("Tag ID (original, will be padded to 32 bytes)", tag_id)
    print_bytes("Reader ID (8-byte)", reader_id)

    request = struct.pack(
        ">2s4s8s16s32s8s",
        fixed_sync,
        msg_id,
        timestamp,
        token.ljust(16, b"\x00"),  # Pad token to 16 bytes
        tag_id.ljust(32, b"\x00"),  # Pad tag ID to 32 bytes
        reader_id,
    )

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        print("[Client] Connecting to server for tag processing...")
        s.connect((HOST, PORT))
        s.sendall(request)
        print("[Client] Tag processing request sent, waiting for response...")

        response = s.recv(1024)
        print_bytes("Tag process response (raw bytes)", response)

        if len(response) >= 31:
            res_fixed_sync = response[:2]
            res_msg_id = response[2:6]
            decrypted_tag = response[6:22]
            status_code = response[22]
            res_timestamp = response[23:31]

            print("\n[Client] === Tag Processing Response Parsed ===")
            print_bytes("Response fixed sync", res_fixed_sync)
            print_bytes("Response message ID", res_msg_id)
            print_bytes("Decrypted tag ID (16-byte)", decrypted_tag)
            print(f"[Client] Status code: {status_code} (hex: {hex(status_code)})")
            print_bytes("Response timestamp", res_timestamp)
            print("[Client] ========================================\n")
        else:
            print("[Client] Invalid tag process response length.")


if __name__ == "__main__":
    print("\n[Client] ===============================")
    print("[Client] STARTING CLIENT SIMULATION")
    print("[Client] ===============================\n")

    fixed_sync, token, reader_id = test_login()
    if token:
        test_process_tag(fixed_sync, token, reader_id)
    else:
        print("\n[Client] Login failed. Cannot proceed to tag processing.")
