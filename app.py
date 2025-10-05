import eventlet
eventlet.monkey_patch()

from flask import Flask, request, jsonify
from flask_socketio import SocketIO
from marshmallow import Schema, fields, ValidationError, validate
import nfpython
import nfkm
import time
from datetime import datetime
from waitress import serve
import threading

app = Flask(__name__)
app.config['SECRET_KEY'] = 'secret!'
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="eventlet")  # Use eventlet for concurrency

ReaderDB = {
    "10.1.65.4:33047/1": "Gate Toll Lane 1",
    "10.1.128.33:4781/1": "Gantry 1 Lane 1",
    "10.1.128.33:4781/2": "Gantry 1 Lane 2",
    "10.1.128.33:4782/1": "Gantry 1 Lane 3",
    "10.1.128.33:4782/2": "Gantry 1 Lane 4",
    "10.1.128.97:4781/1": "Gantry 2 Lane 1",
    "10.1.128.97:4781/2": "Gantry 2 Lane 2",
    "10.1.128.97:4782/1": "Gantry 2 Lane 3",
    "10.1.128.97:4782/2": "Gantry 2 Lane 4",
    "10.1.128.161/4781": "Gantry 3",
    "10.1.128.161/4782": "Gantry 3",
    "10.1.128.225/4781": "Gantry 4",
    "10.1.128.225/4782": "Gantry 4",
    "10.1.129.33/4781": "Gantry 5",
    "10.1.129.33/4782": "Gantry 5",
    "10.1.129.97/4781": "Gantry 6",
    "10.1.129.97/4782": "Gantry 6",
    "10.1.129.161/4781": "Gantry 7",
    "10.1.129.161/4782": "Gantry 7",
    "10.1.129.225/4781": "Gantry 8",
    "10.1.129.225/4782": "Gantry 8",
    "10.1.130.33:4781/1": "Gantry 9 Lane 1",
    "10.1.130.33:4781/2": "Gantry 9 Lane 2",
    "10.1.130.33:4782/1": "Gantry 9 Lane 3",
    "10.1.130.33:4782/2": "Gantry 9 Lane 4",
    "10.1.130.33:4783/1": "Gantry 9 Lane 5",
    "10.1.130.33:4783/2": "Gantry 9 Lane 6"
}


class TagRequestSchema(Schema):
    encrypted_rfid = fields.Str(required=True, validate=validate.Length(min=6)) 
    antenna = fields.Str(required=True, validate=validate.Length(min=1)) 
    reader_ip = fields.Str(required=True, validate=validate.Length(min=4)) 
    encrypted = fields.Boolean(required=True) 

def initialize_connection():
    try:
        return nfpython.connection(needworldinfo=True)
    except Exception as e:
        raise RuntimeError(f"Error initializing connection: {str(e)}")
    
app.config['CONN'] = initialize_connection()

def load_key(conn, appname: str, ident: str, module=1, private=True) -> nfpython.KeyID:
    try:
        appident = nfkm.KeyIdent(appname=appname, ident=ident)
        keydata = nfkm.findkey(conn, appident)

        cmd = nfpython.Command(cmd="LoadBlob")
        cmd.args.blob = keydata.privblob if private else keydata.pubblob
        cmd.args.module = module

        rep = conn.transact(cmd)
        return rep.reply.idka
    except Exception as e:
        raise RuntimeError(f"Error loading key: {str(e)}")
    
app.config['KEY'] = load_key(app.config['CONN'], appname="simple", ident="moi")

def decrypt(conn, privkey, mech, data):
    try:
        cmd = nfpython.Command()
        cmd.cmd = "Decrypt"
        cmd.args.key = privkey
        cmd.args.mech = mech
        cmd.args.reply_type = "Bytes"
        ct = nfpython.CipherText()
        ct.mech = nfpython.Mech(mech)
        ct.data.cipher = data
        cmd.args.cipher = ct

        reply = conn.transact(cmd)
        return reply.reply
    except Exception as e:
        raise RuntimeError(f"Error decrypting message: {str(e)}")

@app.route('/process_tag', methods=['POST'])
def process_tag():
    start_time = time.time()
    schema = TagRequestSchema()
    try:
        data = schema.load(request.get_json())
    except ValidationError as err:
        error_messages = ' '.join(f"{field}: {', '.join(messages)}" for field, messages in err.messages.items())
        return jsonify({"error": f"Validation failed: {error_messages}"}), 400
    except Exception as e:
        return jsonify({"error": f"Input validation error: {str(e)}"}), 400

    encrypted_rfid = data['encrypted_rfid']
    antenna = data['antenna']
    reader_ip = data['reader_ip']
    encrypted = data.get('encrypted', True)
    mech = "RijndaelmCBCpNONE"
    reader_name = ReaderDB.get(reader_ip, "Unknown Reader")

    if not encrypted:
        decrypted_string = encrypted_rfid  
        valid_decryption = True
        time_taken_for_decryption = 0  
    else:
        decryption_start_time = time.time()
        try:
            conn = app.config['CONN']
            privkey = app.config['KEY']
            decrypted_message = decrypt(conn, privkey, mech, encrypted_rfid)
            decrypted_string = decrypted_message.plain.data.data.ashex() if decrypted_message else ""
            last_32_chars = decrypted_string[-32:]
            valid_decryption = last_32_chars.startswith("e2c06e12")
        except RuntimeError as e:
            return jsonify({"error": f"Runtime error: {str(e)}"}), 500
        except Exception as e:
            valid_decryption = False
            return jsonify({"error": f"Unexpected error: {str(e)}"}), 500

        decryption_end_time = time.time()
        time_taken_for_decryption = (decryption_end_time - decryption_start_time) * 1000000

    total_processing_time = (time.time() - start_time) * 1000000

    timestamp = datetime.now().strftime("%Y-%m-%dT%H:%M:%S.000%z")

    response = {
        "encryptedTagID": encrypted_rfid,
        "decryptedTagID": decrypted_string,
        "reader": reader_name,
        "antenna": antenna,
        "validDecryption": valid_decryption,
        "timeTakenForDecryptionInMicroSeconds": time_taken_for_decryption,
        "totalProcessingTimeInMicroSeconds": total_processing_time,
        "Timestamp": timestamp
    }

    socketio.emit('tag_processed', response)

    return jsonify(response)

# WebSocket events
@socketio.on('connect')
def handle_connect():
    print('Client connected')

@socketio.on('disconnect')
def handle_disconnect():
    print('Client disconnected')

# Function to start Waitress (WSGI server)
def start_waitress():
    serve(app, host="0.0.0.0", port=5000)

# Function to start Flask-SocketIO for WebSocket support
def start_socketio():
    socketio.run(app, host="0.0.0.0", port=5050, debug=False)

# Run both servers concurrently
if __name__ == "__main__":
    threading.Thread(target=start_waitress, daemon=True).start()
    start_socketio()
