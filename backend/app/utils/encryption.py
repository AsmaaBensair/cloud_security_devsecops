# backend/app/utils/encryption.py
from cryptography.fernet import Fernet
import base64
import json
import os

class EncryptionManager:
    """Manage encryption of sensitive data"""
    
    def __init__(self, secret_key=None):
        if secret_key:
            # Convert string key to bytes and ensure it's URL-safe base64
            key_bytes = secret_key.encode()
            if len(key_bytes) < 32:
                # Pad if necessary
                key_bytes = key_bytes.ljust(32, b'0')
            elif len(key_bytes) > 32:
                # Truncate if necessary
                key_bytes = key_bytes[:32]
            
            # Encode to URL-safe base64
            self.key = base64.urlsafe_b64encode(key_bytes)
        else:
            # Generate new key
            self.key = Fernet.generate_key()
        
        self.cipher = Fernet(self.key)
    
    def encrypt(self, data: dict) -> str:
        """Encrypt dictionary data"""
        json_str = json.dumps(data)
        encrypted_bytes = self.cipher.encrypt(json_str.encode())
        return encrypted_bytes.decode()
    
    def decrypt(self, encrypted_str: str) -> dict:
        """Decrypt string to dictionary"""
        try:
            decrypted_bytes = self.cipher.decrypt(encrypted_str.encode())
            return json.loads(decrypted_bytes.decode())
        except Exception as e:
            print(f"Decryption error: {e}")
            return {}

# Global instance (initialize with your secret key from config)
# Add this to your config.py:
# ENCRYPTION_KEY = os.getenv('ENCRYPTION_KEY', 'your-32-char-encryption-key-change-me')