# DES + RSA + SHA-1 in one file. For study only, not secure.
import secrets


# ===== Part 1: DES =====
# Standard DES: 64-bit block, 64-bit key (56 used), 16 rounds. Bits are strings.

# Initial permutation and its inverse
IP = [58,50,42,34,26,18,10,2, 60,52,44,36,28,20,12,4, 62,54,46,38,30,22,14,6, 64,56,48,40,32,24,16,8,
      57,49,41,33,25,17,9,1, 59,51,43,35,27,19,11,3, 61,53,45,37,29,21,13,5, 63,55,47,39,31,23,15,7]
IP_INVERSE = [40,8,48,16,56,24,64,32, 39,7,47,15,55,23,63,31, 38,6,46,14,54,22,62,30, 37,5,45,13,53,21,61,29,
              36,4,44,12,52,20,60,28, 35,3,43,11,51,19,59,27, 34,2,42,10,50,18,58,26, 33,1,41,9,49,17,57,25]
# Expansion: 32 bits -> 48 bits
E = [32,1,2,3,4,5, 4,5,6,7,8,9, 8,9,10,11,12,13, 12,13,14,15,16,17,
     16,17,18,19,20,21, 20,21,22,23,24,25, 24,25,26,27,28,29, 28,29,30,31,32,1]
# Shuffles the S-box output
P = [16,7,20,21,29,12,28,17, 1,15,23,26,5,18,31,10, 2,8,24,14,32,27,3,9, 19,13,30,6,22,11,4,25]
# Key schedule: PC1 gives 56 bits, PC2 picks 48 of them
PC1 = [57,49,41,33,25,17,9, 1,58,50,42,34,26,18, 10,2,59,51,43,35,27, 19,11,3,60,52,44,36,
       63,55,47,39,31,23,15, 7,62,54,46,38,30,22, 14,6,61,53,45,37,29, 21,13,5,28,20,12,4]
PC2 = [14,17,11,24,1,5, 3,28,15,6,21,10, 23,19,12,4,26,8, 16,7,27,20,13,2,
       41,52,31,37,47,55, 30,40,51,45,33,48, 44,49,39,56,34,53, 46,42,50,36,29,32]
# How far to shift the key halves in each of the 16 rounds
SHIFTS = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1]

# The 8 S-boxes. Each text is one row (0-3), written in hex: e = 14, f = 15
S_BOXES = [
    ["e4d12fb83a6c5907", "0f74e2d1a6cb9538", "41e8d62bfc973a50", "fc8249175b3ea06d"],
    ["f18e6b34972dc05a", "3d47f28ec01a69b5", "0e7ba4d158c6932f", "d8a13f42b67c05e9"],
    ["a09e63f51dc7b428", "d709346a285ecbf1", "d6498f30b12c5ae7", "1ad069874fe3b52c"],
    ["7de3069a1285bc4f", "d8b56f03472c1ae9", "a690cb7df13e5284", "3f06a1d8945bc72e"],
    ["2c417ab6853fd0e9", "eb2c47d150fa3986", "421bad78f9c5630e", "b8c71e2d6f09a453"],
    ["c1af92680d34e75b", "af427c9561de0b38", "9ef528c3704a1db6", "432c95fabe17608d"],
    ["4b2ef08d3c975a61", "d0b7491ae35c2f86", "14bdc37eaf680592", "6bd814a7950fe23c"],
    ["d2846fb1a93e50c7", "1fd8a374c56b0e92", "7b419ce206adf358", "21e74a8dfc90356b"],
]


# Reorders bits using a table (positions start at 1)
def permute(bits, table):
    result = ""
    for position in table:
        result = result + bits[position - 1]
    return result


def left_shift(bits, count):
    return bits[count:] + bits[:count]


def xor(first, second):
    result = ""
    for i in range(len(first)):
        if first[i] == second[i]:
            result = result + "0"
        else:
            result = result + "1"
    return result


# "1F" -> "00011111"
def hex_to_bits(text):
    bits = ""
    for digit in text:
        bits = bits + format(int(digit, 16), "04b")
    return bits


# "00011111" -> "1F"
def bits_to_hex(bits):
    text = ""
    for start in range(0, len(bits), 4):
        text = text + format(int(bits[start:start + 4], 2), "X")
    return text


# Makes the 16 subkeys K1..K16, each 48 bits
def generate_subkeys(key_bits):
    key56 = permute(key_bits, PC1)
    C = key56[:28]
    D = key56[28:]
    keys = []
    for shift in SHIFTS:
        C = left_shift(C, shift)
        D = left_shift(D, shift)
        keys.append(permute(C + D, PC2))
    return keys


# 6 bits -> 4 bits: outer bits = row, middle 4 bits = column
def s_box_lookup(six_bits, box):
    row = int(six_bits[0] + six_bits[5], 2)
    column = int(six_bits[1:5], 2)
    return hex_to_bits(box[row][column])


# Uses the 8 S-boxes: 48 bits -> 32 bits
def substitute(bits):
    result = ""
    for i in range(8):
        six_bits = bits[i * 6:i * 6 + 6]
        result = result + s_box_lookup(six_bits, S_BOXES[i])
    return result


# The round function: expand, XOR with key, S-boxes, P
def F(R, K):
    mixed = xor(permute(R, E), K)
    return permute(substitute(mixed), P)


def run_des(block, keys):
    block = permute(block, IP)              # 1. initial permutation
    L = block[:32]                          # 2. split
    R = block[32:]
    for K in keys:                          # 3. 16 rounds
        L, R = R, xor(L, F(R, K))
    return permute(R + L, IP_INVERSE)       # 4. swap, then inverse permutation


# The message and key are 16 hex digits (64 bits)
def check_hex(text):
    if len(text) != 16:
        raise ValueError("need exactly 16 hex digits")
    int(text, 16)                           # raises ValueError if not hex


def des_encrypt(plaintext, key):
    check_hex(plaintext)
    check_hex(key)
    keys = generate_subkeys(hex_to_bits(key))
    return bits_to_hex(run_des(hex_to_bits(plaintext), keys))


# Same as encryption, with the keys from K16 down to K1
def des_decrypt(ciphertext, key):
    check_hex(ciphertext)
    check_hex(key)
    keys = generate_subkeys(hex_to_bits(key))
    keys.reverse()
    return bits_to_hex(run_des(hex_to_bits(ciphertext), keys))


# ===== Part 2: RSA =====
# RSA with toy numbers. For study only, not secure.


def is_prime(number):
    if number < 2:
        return False
    for divisor in range(2, number):
        if number % divisor == 0:
            return False
    return True


# Greatest common divisor (Euclid). gcd(3, 3016) -> 1
def gcd(a, b):
    while b != 0:
        a, b = b, a % b
    return a


# Finds d with (e * d) mod phi = 1, using d = (k*phi + 1) / e
def mod_inverse(e, phi):
    k = 1
    while (k * phi + 1) % e != 0:
        k = k + 1
    return (k * phi + 1) // e


# Computes (base ^ exponent) mod n. mod_exp(89, 3, 3127) -> 1394
def mod_exp(base, exponent, n):
    result = 1
    for i in range(exponent):
        result = (result * base) % n
    return result


# Key creation: returns the public key (e, n) and the private key (d, n)
def generate_rsa_keys(p, q, e):
    if not is_prime(p) or not is_prime(q) or p == q:    # 1. two different primes
        raise ValueError("p and q must be different primes")
    n = p * q                                           # 2. compute n
    phi = (p - 1) * (q - 1)                             # 3. compute phi(n)
    if e <= 1 or e >= phi or gcd(e, phi) != 1:          # 4. check e
        raise ValueError("need 1 < e < phi and gcd(e, phi) = 1")
    d = mod_inverse(e, phi)                             # 5. compute d
    return (e, n), (d, n)


def rsa_encrypt(m, public_key):
    e, n = public_key
    if m < 0 or m >= n:                 # bigger m would be lost by "mod n"
        raise ValueError("m must be between 0 and n-1")
    return mod_exp(m, e, n)


def rsa_decrypt(c, private_key):
    d, n = private_key
    return mod_exp(c, d, n)


# ===== Part 3: SHA-1 =====
# SHA-1: turns any message into a 160-bit hash (40 hex digits)

MASK = 0xFFFFFFFF       # keeps a number inside 32 bits


# Adds a 1 bit, then zeros, then the length, so the size is a multiple of 64 bytes
def pad(message):
    length_in_bits = len(message) * 8
    message = message + bytes([0x80])
    while len(message) % 64 != 56:
        message = message + bytes([0])
    return message + length_in_bits.to_bytes(8, "big")


# Circular left shift of a 32-bit word
def rotate_left(word, count):
    bits = format(word, "032b")
    return int(bits[count:] + bits[:count], 2)


# Makes 80 words from one 64-byte block
def expand_block(block):
    W = []
    for t in range(16):
        W.append(int.from_bytes(block[t * 4:t * 4 + 4], "big"))
    for t in range(16, 80):
        word = W[t - 3] ^ W[t - 8] ^ W[t - 14] ^ W[t - 16]
        W.append(rotate_left(word, 1))
    return W


# The function and constant change every 20 rounds
def f_and_k(t, B, C, D):
    if t < 20:
        return (B & C) | ((B ^ MASK) & D), 0x5A827999
    if t < 40:
        return B ^ C ^ D, 0x6ED9EBA1
    if t < 60:
        return (B & C) | (B & D) | (C & D), 0x8F1BBCDC
    return B ^ C ^ D, 0xCA62C1D6


# 80 rounds on one block, then add the result to H
def process_block(H, block):
    W = expand_block(block)
    A, B, C, D, E = H
    for t in range(80):
        f, K = f_and_k(t, B, C, D)
        temp = (rotate_left(A, 5) + f + E + K + W[t]) & MASK
        A, B, C, D, E = temp, A, rotate_left(B, 30), C, D
    result = []
    for old, new in zip(H, [A, B, C, D, E]):
        result.append((old + new) & MASK)
    return result


def sha1(message):
    H = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    padded = pad(message)
    for start in range(0, len(padded), 64):
        H = process_block(H, padded[start:start + 64])
    digest = ""
    for word in H:
        digest = digest + format(word, "08x")
    return digest


# ===== Part 4: the combined algorithm =====
# DES encrypts the random session key
def wrap_session_key(session_key, des_key):
    return des_encrypt(session_key, des_key)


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
        cipher.append(rsa_encrypt(value, public_key))
    return cipher


def rsa_decrypt_bytes(cipher, private_key):
    masked = []
    for value in cipher:
        masked.append(rsa_decrypt(value, private_key))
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


# Run the whole chain: DES -> XOR -> RSA -> SHA-1
if __name__ == "__main__":
    public_key, private_key = generate_rsa_keys(53, 59, 3)
    wrapped_key, cipher, digest = encrypt("HELLO", "133457799BBCDFF1", public_key)
    print("DES wrapped key:", wrapped_key)
    print("RSA output     :", cipher)
    print("SHA-1 of it    :", digest)
    print("Decrypted      :", decrypt(wrapped_key, cipher, digest, private_key))
