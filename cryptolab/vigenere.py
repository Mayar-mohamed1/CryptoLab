MODULUS = 256


def repeat_key(key, length):
    full_key = []
    for i in range(length):
        full_key.append(key[i % len(key)])
    return bytes(full_key)

def add_byte(P, K):
    return (P + K) % MODULUS

def subtract_byte(C, K):
    return (C - K) % MODULUS


def encrypt(P, key):
    K = repeat_key(key, len(P))
    C = []
    for i in range(len(P)):
        C.append(add_byte(P[i], K[i]))
    return bytes(C)

def decrypt(C, key):
    K = repeat_key(key, len(C))
    P = []
    for i in range(len(C)):
        P.append(subtract_byte(C[i], K[i]))
    return bytes(P)


if __name__ == "__main__":
    P = b"HELLO WORLD"
    key = b"KEY"
    C = encrypt(P, key)
    print("Key repeated:", repeat_key(key, len(P)))
    print("Cipher (hex):", C.hex())
    print("Decrypted:   ", decrypt(C, key))
    assert decrypt(C, key) == P
    assert decrypt(encrypt(bytes(range(256)), key), key) == bytes(range(256))
    print("All checks passed")
