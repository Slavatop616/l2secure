import os, hmac, hashlib
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

class CryptoEngine:
    @staticmethod
    def generate_key_pair():
        priv = ec.generate_private_key(ec.SECP256R1())
        pub = priv.public_key().public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint
        )
        return priv, pub

    @staticmethod
    def get_shared_key(my_priv, peer_pub_bytes):
        peer_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), peer_pub_bytes)
        shared_secret = my_priv.exchange(ec.ECDH(), peer_pub)
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b'l2-session').derive(shared_secret)

    @staticmethod
    def get_session_id(pub_a, pub_b):
        """Создает одинаковый ID сессии для обоих узлов"""
        combined = b"".join(sorted([pub_a, pub_b]))
        return hashlib.sha256(combined).digest()[:8]

    @staticmethod
    def encrypt(key, data):
        aesgcm = AESGCM(key)
        nonce = os.urandom(12)
        return nonce + aesgcm.encrypt(nonce, data, None)

    @staticmethod
    def decrypt(key, encrypted_data):
        aesgcm = AESGCM(key)
        return aesgcm.decrypt(encrypted_data[:12], encrypted_data[12:], None)

    @staticmethod
    def calc_hmac(key_string, data):
        return hmac.new(key_string.encode(), data, hashlib.sha256).digest()
