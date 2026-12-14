import secrets
from sha1 import sha1

p = 607
q = 101
h = 2


def mod_exp(base, exponent, modulus):
    result = 1
    while exponent > 0:
        if exponent % 2 == 1:
            result = (result * base) % modulus
        base = (base * base) % modulus
        exponent = exponent // 2
    return result

def mod_inverse(a, m):
    old_r, r = a, m
    old_t, t = 1, 0
    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_t, t = t, old_t - quotient * t
    return old_t % m

def hash_message(message, q_mod=q):
    return int(sha1(message), 16) % q_mod


def make_generator(p_mod=p, q_mod=q, h_base=h):
    return mod_exp(h_base, (p_mod - 1) // q_mod, p_mod)

def make_public_key(g, x, p_mod=p):
    return mod_exp(g, x, p_mod)

def random_below_q(q_mod=q):
    return secrets.randbelow(q_mod - 1) + 1


def sign(message, g, x, p_mod=p, q_mod=q, k=None):
    H = hash_message(message, q_mod)
    if k is not None:
        r = mod_exp(g, k, p_mod) % q_mod
        if r == 0:
            raise ValueError("r = 0; choose another k.")
        s = (mod_inverse(k, q_mod) * (H + x * r)) % q_mod
        if s == 0:
            raise ValueError("s = 0; choose another k.")
        return r, s
    r = 0
    s = 0
    while r == 0 or s == 0:
        k = random_below_q(q_mod)
        r = mod_exp(g, k, p_mod) % q_mod
        s = (mod_inverse(k, q_mod) * (H + x * r)) % q_mod
    return r, s

def verify(message, r, s, g, y, p_mod=p, q_mod=q):
    if not (0 < r < q_mod and 0 < s < q_mod):
        return False
    H = hash_message(message, q_mod)
    w = mod_inverse(s, q_mod)
    u1 = (H * w) % q_mod
    u2 = (r * w) % q_mod
    v = ((mod_exp(g, u1, p_mod) * mod_exp(y, u2, p_mod)) % p_mod) % q_mod
    return v == r


if __name__ == "__main__":
    g = make_generator()
    x = random_below_q()
    y = make_public_key(g, x)
    message = b"Security"
    r, s = sign(message, g, x)
    print("g =", g, " x =", x, " y =", y)
    print("H =", hash_message(message), " r =", r, " s =", s)
    print("Valid signature:", verify(message, r, s, g, y))
    assert verify(message, r, s, g, y)

    print("Changed s:", verify(message, r, (s % (q - 1)) + 1, g, y))
    print("Changed message:", verify(b"Security!", r, s, g, y))
