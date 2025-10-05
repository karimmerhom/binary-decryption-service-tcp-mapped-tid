from constants import TESTING

if not TESTING:
    import nfpython
    import nfkm


class HSMDecryptionService:
    def __init__(self, appname: str, ident: str):
        # Initialize the HSM connection
        self.conn = self.initialize_connection()
        self.key = self.load_key(appname, ident)

    def initialize_connection(self):
        try:
            return nfpython.connection(needworldinfo=True)
        except Exception as e:
            raise RuntimeError(f"Error initializing connection: {str(e)}")

    def load_key(self, appname: str, ident: str, module=1, private=True):
        try:
            appident = nfkm.KeyIdent(appname=appname, ident=ident)
            keydata = nfkm.findkey(self.conn, appident)

            cmd = nfpython.Command(cmd="LoadBlob")
            cmd.args.blob = keydata.privblob if private else keydata.pubblob
            cmd.args.module = module

            rep = self.conn.transact(cmd)
            return rep.reply.idka
        except Exception as e:
            raise RuntimeError(f"Error loading key: {str(e)}")

    def decrypt(self, ciphertext_hex):
        try:
            cmd = nfpython.Command()
            cmd.cmd = "Decrypt"
            cmd.args.key = self.key
            cmd.args.mech = "RijndaelmCBCpNONE"
            cmd.args.reply_type = "Bytes"
            ct = nfpython.CipherText()
            ct.mech = nfpython.Mech("RijndaelmCBCpNONE")
            ct.data.cipher = ciphertext_hex
            cmd.args.cipher = ct

            reply = self.conn.transact(cmd)

            decrypted_string = (
                reply.reply.plain.data.data.ashex() if reply.reply else ""
            )
            print("[TAG] decrypted string: ", decrypted_string)
            decrypted = bytes.fromhex(decrypted_string[-32:])
            last_32_chars = decrypted_string[-32:]
            valid_decryption = last_32_chars.startswith("e2c06e12")
            return decrypted, valid_decryption
        except Exception as e:
            print("[ERROR] Error decrypting message: ", str(e))
            # raise RuntimeError(f"Error decrypting message: {str(e)}")
