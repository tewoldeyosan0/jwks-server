from flask import Flask, jsonify, request
import jwt
import time
from keys import keys

app = Flask(__name__)

@app.route("/jwks", methods=["GET"])
def jwks():
    jwks_list = []
    for key in keys:
        if key.expiry > int(time.time()):
            public_numbers = key.public_key.public_numbers()
            jwks_list.append({
                "kty": "RSA",
                "kid": key.kid,
                "n": jwt.utils.base64url_encode(public_numbers.n.to_bytes((public_numbers.n.bit_length()+7)//8, 'big')).decode('utf-8'),
                "e": jwt.utils.base64url_encode(public_numbers.e.to_bytes((public_numbers.e.bit_length()+7)//8, 'big')).decode('utf-8')
            })
    return jsonify({"keys": jwks_list})

@app.route("/auth", methods=["POST"])
def auth():
    expired = request.args.get("expired") == "true"
    selected_key = None
    for key in keys:
        if expired and key.expiry <= int(time.time()):
            selected_key = key
            break
        elif not expired and key.expiry > int(time.time()):
            selected_key = key
            break
    if not selected_key:
        return jsonify({"error": "No suitable key"}), 500

    payload = {
        "sub": "fake_user",
        "iat": int(time.time()),
        "exp": selected_key.expiry
    }

    token = jwt.encode(payload, selected_key.private_key, algorithm="RS256", headers={"kid": selected_key.kid})
    return jsonify({"token": token})

if __name__ == "__main__":
    app.run(port=8080)
