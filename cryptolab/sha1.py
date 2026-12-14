import hashlib

INITIAL_H = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]

K = [0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6]

MASK = 0xFFFFFFFF


def add_padding(message):
    padded = message + b"\x80"
    while len(padded) % 64 != 56:
        padded = padded + b"\x00"
    return padded

def append_length(padded, message):
    length_in_bits = len(message) * 8
    return padded + length_in_bits.to_bytes(8, "big")

def left_rotate(word, n):
    return ((word << n) | (word >> (32 - n))) & MASK

def generate_80_words(block):
    W = []
    for start in range(0, 64, 4):
        W.append(int.from_bytes(block[start:start + 4], "big"))
    for i in range(16, 80):
        mixed = W[i - 3] ^ W[i - 8] ^ W[i - 14] ^ W[i - 16]
        W.append(left_rotate(mixed, 1))
    return W


def processing_function(i, B, C, D):
    if i < 20:
        return (B & C) | (~B & D), K[0]
    if i < 40:
        return B ^ C ^ D, K[1]
    if i < 60:
        return (B & C) | (B & D) | (C & D), K[2]
    return B ^ C ^ D, K[3]

def process_block(block, h):
    W = generate_80_words(block)
    A, B, C, D, E = h
    for i in range(80):
        f, k = processing_function(i, B, C, D)
        temp = (left_rotate(A, 5) + f + E + k + W[i]) & MASK
        E, D, C, B, A = D, C, left_rotate(B, 30), A, temp
    new_h = []
    for old, value in zip(h, [A, B, C, D, E]):
        new_h.append((old + value) & MASK)
    return new_h


def sha1(message):
    padded = add_padding(message)
    padded = append_length(padded, message)
    h = INITIAL_H
    for start in range(0, len(padded), 64):
        h = process_block(padded[start:start + 64], h)
    digest = ""
    for word in h:
        digest = digest + f"{word:08x}"
    return digest


if __name__ == "__main__":
    message = b"FCI"
    padded = append_length(add_padding(message), message)
    W = generate_80_words(padded)
    for i in [0, 15, 16, 79]:
        print(f"W[{i}] = {W[i]:032b}")
    print("SHA-1:", sha1(message))
    for length in [0, 3, 55, 56, 64, 200]:
        test = b"a" * length
        assert sha1(test) == hashlib.sha1(test).hexdigest()
    print("All checks passed")
