from Crypto.Cipher import AES
import binascii


class AESDecryptionService:
    def __init__(self, key_hex, iv_hex):
        """
        Initialize the AESDecryptionService with the AES key and IV.

        :param key_hex: The AES key in hexadecimal format
        :param iv_hex: The AES IV in hexadecimal format
        """
        # Convert the key and IV from hexadecimal to bytes
        self.key = binascii.unhexlify(key_hex)
        self.iv = binascii.unhexlify(iv_hex)

    def decrypt(self, ciphertext_hex):
        """
        Decrypt the ciphertext using the stored key and IV.

        :param ciphertext_hex: The ciphertext in hexadecimal format
        :return: The decrypted TID and the raw decrypted data
        """
        # Convert the ciphertext from hexadecimal to bytes
        ciphertext = binascii.unhexlify(ciphertext_hex)

        # Initialize AES cipher in CBC mode
        cipher = AES.new(self.key, AES.MODE_CBC, self.iv)

        # Decrypt the ciphertext
        decrypted_data = cipher.decrypt(ciphertext)

        tid = decrypted_data[-16:]

        # Print results for verification
        print(f"Decrypted (raw): {decrypted_data.hex().upper()}")
        print(f"TID (16 bytes): {tid.hex().upper()}")

        return tid, True


# # Example usage:

# # AES key and IV (replace with actual values)
# hex_key = "0754B151B42FE921E2A16D41EA121465"  # AES128 Key
# hex_iv = "00000000000000000000000000000000"  # AES IV (often all 0s)

# # Initialize the decryption service with the key and IV
# aes_service = AESDecryptionService(hex_key, hex_iv)

# # Example ciphertext (replace with actual ciphertext)
# hex_ciphertext = "0ECB811FB23829AAE6D5EE3F90DA5405929CF3187B8028BD189469D17F8CC0F9"

# # Decrypt the ciphertext
# tid = aes_service.decrypt(hex_ciphertext)
