# DES + RSA + SHA-1. For study only, not secure.
import secrets

import des
import rsa
from sha1 import sha1


# DES encrypts the random session key
def wrap_session_key(session_key, des_key):
    return des.encrypt(session_key, des_key)


# XOR each byte with the wrapped key. Doing it twice gives the original back
def mask(data, wrapped_key):
    key_bytes = bytes.fromhex(wrapped_key)
    result = []
    for i in range(len(data)):
        result.append(data[i] ^ key_bytes[i % len(key_bytes)])   # repeat the 8 bytes
    return result


# RSA encrypts every masked byte. n must be bigger than 255
def rsa_encrypt_bytes(masked, public_key):
    cipher = []
    for value in masked:
        cipher.append(rsa.encrypt(value, public_key))
    return cipher


def rsa_decrypt_bytes(cipher, private_key):
    masked = []
    for value in cipher:
        masked.append(rsa.decrypt(value, private_key))
    return masked


# SHA-1 of the wrapped key and all cipher numbers
def make_digest(wrapped_key, cipher):
    text = wrapped_key
    for value in cipher:
        text = text + "," + str(value)
    return sha1(text.encode())


def encrypt(message, des_key, public_key):
    session_key = secrets.token_hex(8).upper()              # 1. new session key
    wrapped_key = wrap_session_key(session_key, des_key)    # 2. DES wraps it
    masked = mask(message.encode(), wrapped_key)            # 3. mask the message
    cipher = rsa_encrypt_bytes(masked, public_key)          # 4. RSA on every byte
    digest = make_digest(wrapped_key, cipher)               # 5. SHA-1
    return wrapped_key, cipher, digest


def decrypt(wrapped_key, cipher, digest, private_key):
    if make_digest(wrapped_key, cipher) != digest:          # 1. check the hash
        raise ValueError("the data was changed")
    masked = rsa_decrypt_bytes(cipher, private_key)         # 2. RSA decrypt
    plain = mask(masked, wrapped_key)                       # 3. remove the mask
    return bytes(plain).decode()
