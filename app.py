from flask import Flask, request, jsonify
from flask_cors import CORS
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes
import base64
import hashlib

app = Flask(__name__)
CORS(app)  # Enable CORS for frontend

# ---------- Caesar Cipher ----------
def caesar_encrypt(text, shift=3):
    result = []
    for char in text:
        if char.isupper():
            result.append(chr((ord(char) - 65 + shift) % 26 + 65))
        elif char.islower():
            result.append(chr((ord(char) - 97 + shift) % 26 + 97))
        else:
            result.append(char)
    return ''.join(result)

def caesar_decrypt(text, shift=3):
    return caesar_encrypt(text, 26 - (shift % 26))

# ---------- AES-256 Encryption (CBC mode) ----------
AES_KEY = b'ThisIsA32ByteSecretKeyForAES256!!'  # 32 bytes for AES-256

def aes_encrypt(plaintext):
    iv = get_random_bytes(16)
    cipher = AES.new(AES_KEY, AES.MODE_CBC, iv)
    padded_data = pad(plaintext.encode('utf-8'), AES.block_size)
    ciphertext = cipher.encrypt(padded_data)
    # Combine IV + ciphertext and return as base64
    combined = iv + ciphertext
    return base64.b64encode(combined).decode('utf-8')

def aes_decrypt(combined_b64):
    combined = base64.b64decode(combined_b64)
    iv = combined[:16]
    ciphertext = combined[16:]
    cipher = AES.new(AES_KEY, AES.MODE_CBC, iv)
    decrypted_padded = cipher.decrypt(ciphertext)
    plaintext = unpad(decrypted_padded, AES.block_size)
    return plaintext.decode('utf-8')

# ---------- Base64 ----------
def base64_encode(text):
    return base64.b64encode(text.encode('utf-8')).decode('utf-8')

def base64_decode(encoded):
    return base64.b64decode(encoded.encode('utf-8')).decode('utf-8')

# ---------- SHA-256 Hash ----------
def sha256_hash(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()

# ---------- API Routes ----------
@app.route('/api/encrypt', methods=['POST'])
def encrypt():
    try:
        data = request.get_json()
        plaintext = data.get('plaintext', '')
        algorithm = data.get('algorithm', 'caesar')
        
        if not plaintext:
            return jsonify({'error': 'Plaintext cannot be empty'}), 400
        
        if algorithm == 'caesar':
            result = caesar_encrypt(plaintext)
        elif algorithm == 'aes':
            result = aes_encrypt(plaintext)
        elif algorithm == 'base64':
            result = base64_encode(plaintext)
        elif algorithm == 'sha256':
            result = sha256_hash(plaintext)
        else:
            return jsonify({'error': 'Unsupported algorithm'}), 400
        
        return jsonify({
            'success': True,
            'ciphertext': result,
            'algorithm': algorithm
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/decrypt', methods=['POST'])
def decrypt():
    try:
        data = request.get_json()
        ciphertext = data.get('ciphertext', '')
        algorithm = data.get('algorithm', 'caesar')
        
        if not ciphertext:
            return jsonify({'error': 'Ciphertext cannot be empty'}), 400
        
        if algorithm == 'sha256':
            return jsonify({'error': 'SHA-256 is a one-way hash and cannot be decrypted'}), 400
        elif algorithm == 'caesar':
            result = caesar_decrypt(ciphertext)
        elif algorithm == 'aes':
            result = aes_decrypt(ciphertext)
        elif algorithm == 'base64':
            result = base64_decode(ciphertext)
        else:
            return jsonify({'error': 'Unsupported algorithm'}), 400
        
        return jsonify({
            'success': True,
            'plaintext': result,
            'algorithm': algorithm
        })
    except Exception as e:
        return jsonify({'error': f'Decryption failed: {str(e)}'}), 400

@app.route('/api/health', methods=['GET'])
def health():
    return jsonify({'status': 'healthy', 'algorithms': ['caesar', 'aes', 'base64', 'sha256']})

if __name__ == '__main__':
    app.run(debug=True, port=5000)