from flask import Flask, request, render_template, send_file, redirect, url_for, flash
from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Random import get_random_bytes
import io, zipfile, json, os, secrets
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = secrets.token_hex(16)

ALLOWED_EXT = {'.obj', '.fbx', '.gltf', '.glb', '.dae', '.ply', '.stl', '.3ds'}

GENERATED = {}  # เก็บคีย์ชั่วคราวใน memory

def allowed_filename(filename):
    _, ext = os.path.splitext(filename.lower())
    return ext in ALLOWED_EXT

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/keygen', methods=['GET', 'POST'])
def keygen():
    pub = priv = None
    pub_name = priv_name = None
    if request.method == 'POST':
        bits = int(request.form.get('bits', 2048))
        key = RSA.generate(bits)
        priv = key.export_key().decode('utf-8')
        pub = key.publickey().export_key().decode('utf-8')
        uid = secrets.token_urlsafe(8)
        pub_name = f'public_{uid}.pem'
        priv_name = f'private_{uid}.pem'
        GENERATED[pub_name] = pub
        GENERATED[priv_name] = priv
    return render_template('keygen.html', pub=pub, priv=priv, pub_name=pub_name, priv_name=priv_name)

@app.route('/download_key/<which>/<fname>')
def download_key(which, fname):
    content = GENERATED.get(fname)
    if not content:
        flash('ไม่พบคีย์')
        return redirect(url_for('keygen'))
    bio = io.BytesIO(content.encode('utf-8'))
    bio.seek(0)
    return send_file(bio, as_attachment=True, download_name=fname, mimetype='application/x-pem-file')

@app.route('/encrypt', methods=['GET', 'POST'])
def encrypt():
    if request.method == 'POST':
        f = request.files.get('model')
        if not f:
            flash('กรุณาเลือกไฟล์โมเดล 3D')
            return redirect(url_for('encrypt'))
        filename = secure_filename(f.filename)
        if not allowed_filename(filename):
            flash('นามสกุลไฟล์ไม่รองรับ')
            return redirect(url_for('encrypt'))
        data = f.read()
        pub_pem = request.form.get('pub_pem', '').strip()
        pubfile = request.files.get('pubfile')
        if pubfile and pubfile.filename:
            pub_pem = pubfile.read().decode('utf-8')
        if not pub_pem:
            flash('กรุณาใส่ public key')
            return redirect(url_for('encrypt'))
        try:
            pubkey = RSA.import_key(pub_pem)
        except Exception as e:
            flash(f'public key ไม่ถูกต้อง: {e}')
            return redirect(url_for('encrypt'))
        aes_key = get_random_bytes(32)
        cipher_aes = AES.new(aes_key, AES.MODE_GCM)
        ciphertext, tag = cipher_aes.encrypt_and_digest(data)
        rsa_cipher = PKCS1_OAEP.new(pubkey)
        enc_key = rsa_cipher.encrypt(aes_key)
        bio = io.BytesIO()
        z = zipfile.ZipFile(bio, 'w', zipfile.ZIP_DEFLATED)
        z.writestr('meta.json', json.dumps({'orig_filename': filename}))
        z.writestr('encrypted_key.bin', enc_key)
        z.writestr('iv.bin', cipher_aes.nonce)
        z.writestr('tag.bin', tag)
        z.writestr('ciphertext.bin', ciphertext)
        z.close()
        bio.seek(0)
        return send_file(bio, as_attachment=True, download_name=filename + '.enc', mimetype='application/octet-stream')
    return render_template('encrypt.html')

@app.route('/decrypt', methods=['GET', 'POST'])
def decrypt():
    if request.method == 'POST':
        encfile = request.files.get('encfile')
        if not encfile:
            flash('กรุณาอัพโหลดไฟล์ .enc')
            return redirect(url_for('decrypt'))
        priv_pem = request.form.get('priv_pem', '').strip()
        privfile = request.files.get('privfile')
        if privfile and privfile.filename:
            priv_pem = privfile.read().decode('utf-8')
        if not priv_pem:
            flash('กรุณาใส่ private key')
            return redirect(url_for('decrypt'))
        try:
            privkey = RSA.import_key(priv_pem)
        except Exception as e:
            flash(f'private key ไม่ถูกต้อง: {e}')
            return redirect(url_for('decrypt'))
        try:
            z = zipfile.ZipFile(io.BytesIO(encfile.read()))
            meta = json.loads(z.read('meta.json'))
            enc_key = z.read('encrypted_key.bin')
            iv = z.read('iv.bin')
            tag = z.read('tag.bin')
            ciphertext = z.read('ciphertext.bin')
        except Exception as e:
            flash(f'ไฟล์ .enc ไม่ถูกต้อง: {e}')
            return redirect(url_for('decrypt'))
        try:
            rsa_cipher = PKCS1_OAEP.new(privkey)
            aes_key = rsa_cipher.decrypt(enc_key)
            cipher_aes = AES.new(aes_key, AES.MODE_GCM, nonce=iv)
            plaintext = cipher_aes.decrypt_and_verify(ciphertext, tag)
        except Exception as e:
            flash(f'ถอดรหัสไม่สำเร็จ: {e}')
            return redirect(url_for('decrypt'))
        bio = io.BytesIO(plaintext)
        bio.seek(0)
        return send_file(bio, as_attachment=True, download_name=meta['orig_filename'])
    return render_template('decrypt.html')

@app.route('/about')
def about():
    return render_template('about.html')

if __name__ == '__main__':
    app.run(debug=True)
