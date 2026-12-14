# Diffie-Hellman key exchange with toy numbers. For study only, not secure.


# Computes (base ^ exponent) mod P. mod_exp(9, 4, 23) -> 6
def mod_exp(base, exponent, P):
    result = 1
    for i in range(exponent):
        result = (result * base) % P
    return result


def is_prime(number):
    if number < 2:
        return False
    for divisor in range(2, number):
        if number % divisor == 0:
            return False
    return True


# The value that is safe to send: G^private mod P
def compute_public_value(G, private_key, P):
    return mod_exp(G, private_key, P)


# The secret: (other side's public value)^(my private key) mod P
def compute_shared_key(other_public, private_key, P):
    return mod_exp(other_public, private_key, P)


# The whole exchange. P and G are public, a and b are private
def key_exchange(P, G, a, b):
    if not is_prime(P):
        raise ValueError("P must be a prime number")
    if G <= 1 or G >= P:
        raise ValueError("G must be between 2 and P-1")
    if a < 1 or b < 1:
        raise ValueError("a and b must be positive")
    x = compute_public_value(G, a, P)
    y = compute_public_value(G, b, P)
    # x and y are now sent over the public channel
    ka = compute_shared_key(y, a, P)
    kb = compute_shared_key(x, b, P)
    return x, y, ka, kb
