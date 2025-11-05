from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from hashlib import sha256

passphrase = "your secret passphrase here"
KEY = sha256(passphrase.encode()).digest()  

def encrypt_file(file_data):
    cipher = AES.new(KEY, AES.MODE_CBC)
    ct_bytes = cipher.encrypt(pad(file_data, AES.block_size))
    return cipher.iv + ct_bytes

def decrypt_file(encrypted_data):
    iv = encrypted_data[:AES.block_size]
    ct = encrypted_data[AES.block_size:]
    cipher = AES.new(KEY, AES.MODE_CBC, iv)
    pt = unpad(cipher.decrypt(ct), AES.block_size)
    return pt
