import os
import io
import json
from flask import Flask, render_template, request, jsonify, send_file, redirect, url_for
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
TEMPLATE_PATH = os.path.join(BASE_DIR, 'templates')

app = Flask(__name__, template_folder=TEMPLATE_PATH)

app.config['SECRET_KEY'] = 'studytech_pink_neon_2026'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(BASE_DIR, 'users.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

# ---------------- DATABASE MODEL ----------------
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(50), unique=True, nullable=False)
    ic_number = db.Column(db.String(20), nullable=False)
    yob = db.Column(db.String(4), nullable=False)
    password = db.Column(db.String(100), nullable=False)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

STORAGE_FILE = os.path.join(BASE_DIR, "storage.json")
VAULT_PATH = os.path.join(BASE_DIR, 'secure_vault')

# ---------------- HELPERS ----------------
def load_storage():
    if not os.path.exists(STORAGE_FILE):
        return {"hashes": {}, "attempts": {}}
    with open(STORAGE_FILE, "r") as f:
        try: return json.load(f)
        except: return {"hashes": {}, "attempts": {}}

def save_storage(data):
    with open(STORAGE_FILE, "w") as f:
        json.dump(data, f, indent=4)

def compute_hash(data):
    h = SHA256.new()
    h.update(data)
    return h.hexdigest()

# ---------------- PAGE ROUTES ----------------
@app.route("/")
@login_required
def dashboard():
    storage = load_storage()
    user_files = [
        {"enc_name": name, "orig_name": info["original_name"]} 
        for name, info in storage["hashes"].items() 
        if info.get("owner_id") == current_user.id
    ]
    return render_template("dashboard.html", user=current_user, files=user_files)

@app.route("/encrypt_page")
@login_required
def encrypt_page():
    return render_template("encrypt.html")

@app.route("/decrypt_page")
@login_required
def decrypt_page():
    return render_template("decrypt.html")

# ---------------- AUTH ROUTES (FIXED) ----------------
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        user = User.query.filter_by(username=request.form['username']).first()
        if user and check_password_hash(user.password, request.form['password']):
            login_user(user)
            return redirect(url_for('dashboard'))
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        existing_user = User.query.filter_by(username=request.form['username']).first()
        if existing_user:
            return "Username already exists!"
        
        hashed_pw = generate_password_hash(request.form['password'])
        new_user = User(
            username=request.form['username'],
            ic_number=request.form['ic'],
            yob=request.form['yob'],
            password=hashed_pw
        )
        db.session.add(new_user)
        db.session.commit()
        return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))

# ---------------- CORE ACTION ROUTES ----------------
@app.route("/encrypt", methods=["POST"])
@login_required
def encrypt():
    file = request.files["file"]
    data = file.read()
    filename = file.filename
    key = get_random_bytes(32)
    cipher = AES.new(key, AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    bundle = cipher.nonce + tag + ciphertext
    
    os.makedirs(VAULT_PATH, exist_ok=True)
    enc_name = f"{filename}.enc"
    with open(os.path.join(VAULT_PATH, enc_name), "wb") as f:
        f.write(bundle)
    
    storage = load_storage()
    storage["hashes"][enc_name] = {
        "hash": compute_hash(data),
        "owner_id": current_user.id,
        "original_name": filename
    }
    storage["attempts"][enc_name] = 3
    save_storage(storage)
    return send_file(io.BytesIO(key), as_attachment=True, download_name=f"{filename}.key")

@app.route("/decrypt", methods=["POST"])
@login_required
def decrypt():
    try:
        storage = load_storage()
        file = request.files["file"]
        key_file = request.files["key"]
        enc_data = file.read()
        key = key_file.read()
        filename = file.filename
        
        if filename not in storage["hashes"]:
            return jsonify({"error": "Unauthorized"}), 403

        nonce, tag, ciphertext = enc_data[:16], enc_data[16:32], enc_data[32:]
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        decrypted = cipher.decrypt_and_verify(ciphertext, tag)
        
        return send_file(io.BytesIO(decrypted), as_attachment=True, download_name=storage["hashes"][filename]["original_name"])
    except:
        return jsonify({"error": "Decryption Failed"}), 401

@app.route("/delete_file/<filename>", methods=["POST"])
@login_required
def delete_file(filename):
    storage = load_storage()
    if filename in storage["hashes"] and storage["hashes"][filename].get("owner_id") == current_user.id:
        path = os.path.join(VAULT_PATH, filename)
        if os.path.exists(path): os.remove(path)
        storage["hashes"].pop(filename)
        storage["attempts"].pop(filename, None)
        save_storage(storage)
        return jsonify({"success": True})
    return jsonify({"error": "Unauthorized"}), 403

@app.route("/nuke", methods=["POST"])
@login_required
def nuke_system():
    storage = load_storage()
    removed_count = 0
    for enc_file, info in list(storage["hashes"].items()):
        if info.get("owner_id") == current_user.id:
            path = os.path.join(VAULT_PATH, enc_file)
            if os.path.exists(path): os.remove(path)
            storage["hashes"].pop(enc_file)
            storage["attempts"].pop(enc_file, None)
            removed_count += 1
    save_storage(storage)
    return jsonify({"success": f"Successfully nuked {removed_count} files."})

if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=True, port=5050)