from datetime import datetime, timezone, timedelta
import socket
import struct
import threading
import time
import jwt
import uuid
import os
from constants import TESTING
from user_credentials import user_credentials

if TESTING:
    from AES_decryption_service import AESDecryptionService
else:
    from HSM_decryption_service import HSMDecryptionService

from tid_mapping_service import get_tid_mapping_service


HOST = os.getenv("HOST")
PORT = int(os.getenv("PORT", 8081))
SECRET_KEY = os.getenv("SECRET_KEY")
HEX_KEY = os.getenv("HEX_KEY")
HEX_IV = os.getenv("HEX_IV")
app_name = os.getenv("app_name")
ident = os.getenv("ident")

sessions = {}  # Store session IDs and their associated tokens


def hex_str(data):
    return data.hex()


def str_or_bytes(data):
    return (
        data.decode("utf-8", errors="ignore") if isinstance(data, bytes) else str(data)
    )


def get_current_timestamp_bytes():
    ts = int(time.time() * 1000)
    print(f"[Timestamp] Current Time: {ts} ms")
    return struct.pack(">Q", ts)  # 8-byte timestamp in big-endian


def generate_token(user, reader_id):
    decoded_user = user.decode("utf-8", errors="ignore")
    decoded_reader_id = reader_id.decode("utf-8", errors="ignore")
    payload = {
        "user": decoded_user,
        "reader_id": decoded_reader_id,
        "exp": datetime.now(tz=timezone.utc) + timedelta(hours=1),
    }
    token = jwt.encode(payload, SECRET_KEY, algorithm="HS256")
    token_bytes = token.encode("utf-8") if isinstance(token, str) else token

    print(
        f"[JWT] Generated token for user '{decoded_user}' & reader '{decoded_reader_id}':"
    )
    print(f"      JWT: {token}")
    print(f"      Hex: {token_bytes.hex()}")
    return token_bytes


def store_session(session_id, token):
    print(f"[Session] Stored session ID: {session_id.hex()}")
    sessions[session_id] = token


def generate_session_id():
    session_id = uuid.uuid4().bytes[:16]
    print(f"[Session] Generated session ID: {session_id.hex()}")
    return session_id


def decode_token(token_bytes):
    try:
        token_str = (
            token_bytes.decode("utf-8")
            if isinstance(token_bytes, bytes)
            else token_bytes
        )
        print(f"[JWT] Decoding token:")
        print(f"      String: {token_str}")
        print(f"      Hex: {token_bytes.hex()}")

        if len(token_str.split(".")) != 3:
            print("[JWT] Invalid token format!")
            return None, 0x03

        payload = jwt.decode(token_str, SECRET_KEY, algorithms=["HS256"])
        print(f"[JWT] Decoded payload: {payload}")
        return payload, None

    except jwt.ExpiredSignatureError:
        print("[JWT] Token expired!")
        return None, 0x02
    except jwt.DecodeError:
        print("[JWT] Token decoding error!")
        return None, 0x03
    except Exception as e:
        print(f"[JWT] Unexpected error: {e}")
        return None, 0x03


def handle_login(data):
    if len(data) < 34:
        return b""

    try:
        fixed_sync, timestamp, user, password, reader_id = struct.unpack(
            ">2s8s8s8s8s", data[:34]
        )
        username = user.decode(errors="ignore")
        password_input = password.decode(errors="ignore")

        print(f"[Login] Fixed Sync: {fixed_sync.hex()}")
        print(
            f"[Login] Timestamp: {timestamp.hex()} -> {int.from_bytes(timestamp, 'big')} ms"
        )
        print(f"[Login] User: {user.hex()} ({user.decode(errors='ignore')})")
        print(
            f"[Login] Password: {password.hex()} ({password.decode(errors='ignore')})"
        )
        print(
            f"[Login] Reader ID: {reader_id.hex()} ({reader_id.decode(errors='ignore')})"
        )

        # Authenticate user based on the plain text password from the imported dictionary
        stored_password = user_credentials.get(username)
        if stored_password and stored_password == password_input:
            # Authentication successful, generate token and session
            token = generate_token(user, reader_id)
            session_id = generate_session_id()
            store_session(session_id, token)

            timestamp_bytes = struct.pack(
                ">Q", int(time.time() * 1000)
            )  # current timestamp
            response = struct.pack(
                ">2s16sB8s", fixed_sync, session_id, 0x00, timestamp_bytes
            )
            return response
        else:
            print(f"[Login] Authentication failed for user: {username}")

            failure_response = struct.pack(
                ">2s16sB8s", fixed_sync, b"\x00" * 16, 0x01, timestamp
            )
            return failure_response

    except Exception as e:
        print(f"[Login] Error: {e}")
        error_response = struct.pack(
            ">2s16sB8s", fixed_sync, b"\x00" * 16, 0x02, timestamp
        )
        return error_response


def handle_process_tag(data):
    print(f"[Tag] Raw Data ({len(data)} bytes): {data.hex()}")
    if len(data) < 70:
        return b"", 0x04

    try:
        fixed_sync, msg_id, timestamp, session_id, tag_id, reader_id = struct.unpack(
            ">2s4s8s16s32s8s", data[:70]
        )

        print(f"[Tag] Fixed Sync: {fixed_sync.hex()}")
        print(f"[Tag] Message ID: {msg_id.hex()}")
        print(
            f"[Tag] Timestamp: {timestamp.hex()} -> {int.from_bytes(timestamp, 'big')} ms"
        )
        print(f"[Tag] Session ID: {session_id.hex()}")
        print(f"[Tag] Tag ID: {tag_id.hex()}")
        print(
            f"[Tag] Reader ID: {reader_id.hex()} ({reader_id.decode(errors='ignore')})"
        )

        token = sessions.get(session_id)
        if not token:
            print("[Tag] Session not found!")
            return build_tag_response(fixed_sync, msg_id, b"\x00" * 16, 0x04), 0x04

        payload, error_code = decode_token(token)

        if error_code is not None:
            return (
                build_tag_response(fixed_sync, msg_id, b"\x00" * 16, error_code),
                error_code,
            )
        try:
            decrypted_tag_id, valid_decryption = aes_service.decrypt(tag_id.hex())
            print(f"[Tag] Decrypted Tag ID: {decrypted_tag_id}")

            if not valid_decryption:
                print(f"[Tag] Invalid Decryption")
                return build_tag_response(fixed_sync, msg_id, b"\x00" * 16, 0x01), 0x01

            # Convert decrypted_tag_id to hex string if it's bytes
            if isinstance(decrypted_tag_id, bytes):
                tid_hex = decrypted_tag_id.hex().upper()
                print(f"[Tag] Converted TID to hex: {tid_hex}")
            else:
                tid_hex = str(decrypted_tag_id).upper()
                print(f"[Tag] Using TID as hex: {tid_hex}")

            # Map the decrypted TID to mapped_id
            tid_mapping_service = get_tid_mapping_service()
            mapping_result = tid_mapping_service.map_tid_to_mapped_id(tid_hex)
            
            if mapping_result['is_error']:
                print(f"[Tag] TID mapping error: {mapping_result['mapping_error']}")
                return build_tag_response(fixed_sync, msg_id, b"\x00" * 16, 0x06), 0x06  # New error code for mapping failure
            
            if mapping_result['is_mapped']:
                print(f"[Tag] TID mapped: {mapping_result['original_tid']} -> {mapping_result['mapped_id']}")
                # Convert mapped_id hex string to bytes
                final_tag_id = bytes.fromhex(mapping_result['mapped_id'])
            else:
                print(f"[Tag] No mapping found for TID: {decrypted_tag_id}")
                return build_tag_response(fixed_sync, msg_id, b"\x00" * 16, 0x07), 0x07  # New error code for no mapping found

        except Exception as e:
            print(f"[Tag] Decryption failed: {e}")
            return build_tag_response(fixed_sync, msg_id, b"\x00" * 16, 0x05), 0x05

        return build_tag_response(fixed_sync, msg_id, final_tag_id, 0x00), 0x00

    except Exception as e:
        print(f"[Tag] Error: {e}")
        return b"", 0x04


def build_tag_response(fixed_sync, msg_id, decrypted_tag_id, status_code):
    timestamp_bytes = get_current_timestamp_bytes()
    response = struct.pack(
        ">2s4s16sB8s",
        fixed_sync,
        msg_id,
        decrypted_tag_id,
        status_code,
        timestamp_bytes,
    )
    print(f"[Tag Response] Built Response: {response.hex()}")
    return response


def handle_client(conn, addr):
    print(f"[Server] Connection from {addr}")
    try:
        while True:
            data = conn.recv(1024)
            if not data:
                break

            start_time = time.time()
            if len(data) == 34:
                response = handle_login(data)
            elif len(data) == 70:
                response, _ = handle_process_tag(data)
            else:
                print(f"[Server] Invalid data length ({len(data)} bytes)")
                response = b""

            if response:
                conn.sendall(response)
            total_processing_time = (
                time.time() - start_time
            ) * 1000000  # in microseconds
            print(f"[Server] Processed request in {total_processing_time:.2f} µs")

    finally:
        conn.close()
        print(f"[Server] Disconnected {addr}")


def start_server():
    global aes_service

    # Initialize the decryption service with the key and IV

    if TESTING:
        print("[Server] Development Environment")
        aes_service = AESDecryptionService(HEX_KEY, HEX_IV)
    else:
        print("[Server] HSM decryption - Production Environment")
        aes_service = HSMDecryptionService(app_name, ident)

    print(f"[Server] Listening on {HOST}:{PORT}")
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((HOST, PORT))
        s.listen()
        while True:
            conn, addr = s.accept()
            threading.Thread(
                target=handle_client, args=(conn, addr), daemon=True
            ).start()


if __name__ == "__main__":
    start_server()
