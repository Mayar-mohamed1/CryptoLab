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
def generate_keys(p, q, e):
    if not is_prime(p) or not is_prime(q) or p == q:    # 1. two different primes
        raise ValueError("p and q must be different primes")
    n = p * q                                           # 2. compute n
    phi = (p - 1) * (q - 1)                             # 3. compute phi(n)
    if e <= 1 or e >= phi or gcd(e, phi) != 1:          # 4. check e
        raise ValueError("need 1 < e < phi and gcd(e, phi) = 1")
    d = mod_inverse(e, phi)                             # 5. compute d
    return (e, n), (d, n)


def encrypt(m, public_key):
    e, n = public_key
    if m < 0 or m >= n:                 # bigger m would be lost by "mod n"
        raise ValueError("m must be between 0 and n-1")
    return mod_exp(m, e, n)


def decrypt(c, private_key):
    d, n = private_key
    return mod_exp(c, d, n)
