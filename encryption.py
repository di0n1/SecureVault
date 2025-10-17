import base64
import hashlib
from cryptography.fernet import Fernet

def generate_key(master_password: str) -> bytes:
    hash_pw = hashlib.sha256(master_password.encode()).digest()
    key = base64.urlsafe_b64encode(hash_pw)
    return key

def encrypt_password(password: str, key: bytes) -> bytes:
    f = Fernet(key)
    return f.encrypt(password.encode())

def decrypt_password(token: bytes, key: bytes) -> str:
    f = Fernet(key)
    return f.decrypt(token).decode()
