import hashlib
import math

INITIAL_A = 0x67452301
INITIAL_B = 0xEFCDAB89
INITIAL_C = 0x98BADCFE
INITIAL_D = 0x10325476

SHIFTS = [[7, 12, 17, 22], [5, 9, 14, 20], [4, 11, 16, 23], [6, 10, 15, 21]]

K = []
for i in range(64):
    K.append(int(abs(math.sin(i + 1)) * 2**32))

MASK = 0xFFFFFFFF


def add_padding(message):
    padded = message + b"\x80"
    while len(padded) % 64 != 56:
        padded = padded + b"\x00"
    return padded

def append_length(padded, message):
    length_in_bits = len(message) * 8
    return padded + length_in_bits.to_bytes(8, "little")

def split_into_words(block):
    M = []
    for start in range(0, 64, 4):
        M.append(int.from_bytes(block[start:start + 4], "little"))
    return M

def left_rotate(word, n):
    return ((word << n) | (word >> (32 - n))) & MASK


def F(B, C, D):
    return (B & C) | (~B & D)

def G(B, C, D):
    return (B & D) | (C & ~D)

def H(B, C, D):
    return B ^ C ^ D

def I(B, C, D):
    return C ^ (B | ~D)

def choose_function(i, B, C, D):
    if i < 16:
        return F(B, C, D), i
    if i < 32:
        return G(B, C, D), (5 * i + 1) % 16
    if i < 48:
        return H(B, C, D), (3 * i + 5) % 16
    return I(B, C, D), (7 * i) % 16


def one_operation(i, A, B, C, D, M):
    result, j = choose_function(i, B, C, D)
    n = SHIFTS[i // 16][i % 4]
    total = (A + result + M[j] + K[i]) & MASK
    R = (B + left_rotate(total, n)) & MASK
    return D, R, B, C

def process_block(block, buffers):
    M = split_into_words(block)
    A, B, C, D = buffers
    for i in range(64):
        A, B, C, D = one_operation(i, A, B, C, D, M)
    new_A = (buffers[0] + A) & MASK
    new_B = (buffers[1] + B) & MASK
    new_C = (buffers[2] + C) & MASK
    new_D = (buffers[3] + D) & MASK
    return new_A, new_B, new_C, new_D


def md5(message):
    padded = add_padding(message)
    padded = append_length(padded, message)
    buffers = (INITIAL_A, INITIAL_B, INITIAL_C, INITIAL_D)
    for start in range(0, len(padded), 64):
        buffers = process_block(padded[start:start + 64], buffers)
    digest = ""
    for word in buffers:
        digest = digest + word.to_bytes(4, "little").hex()
    return digest


if __name__ == "__main__":
    message = b"Security"
    M = split_into_words(append_length(add_padding(message), message))
    A, B, C, D = INITIAL_A, INITIAL_B, INITIAL_C, INITIAL_D
    for i in range(16):
        A, B, C, D = one_operation(i, A, B, C, D, M)
        print(i + 1, f"A={A:08x} B={B:08x} C={C:08x} D={D:08x}")

    print("MD5:", md5(message))
    for length in [0, 3, 55, 56, 64, 200]:
        test = b"a" * length
        assert md5(test) == hashlib.md5(test).hexdigest()
    print("All checks passed")
