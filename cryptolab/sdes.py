# S-DES as solved in Section 3. Bits are strings of "0" and "1".

IP = [2, 6, 3, 1, 4, 8, 5, 7]           # initial permutation
IP_INVERSE = [4, 1, 3, 5, 7, 2, 8, 6]   # inverse permutation, IP^(-1)
EP = [4, 1, 2, 3, 2, 3, 4, 1]           # expansion table (E/P): 4 bits -> 8 bits

S0 = [[1, 0, 3, 2],
      [3, 2, 1, 0],
      [0, 2, 1, 3],
      [3, 1, 3, 2]]
S1 = [[0, 1, 2, 3],
      [2, 0, 1, 3],
      [3, 0, 1, 0],
      [2, 1, 0, 3]]


# Reorders bits using a table (positions start at 1)
def permute(bits, table):
    result = ""
    for position in table:
        result = result + bits[position - 1]
    return result


def xor(first, second):
    result = ""
    for i in range(len(first)):
        if first[i] == second[i]:
            result = result + "0"
        else:
            result = result + "1"
    return result


# 1st and last bit = row, 2nd and 3rd bit = column
def s_box_lookup(bits, box):
    row = int(bits[0] + bits[3], 2)
    column = int(bits[1] + bits[2], 2)
    return format(box[row][column], "02b")


# F(R, K): expand R, XOR with K, then use the S-boxes
def F(R, K):
    mixed = xor(permute(R, EP), K)
    return s_box_lookup(mixed[:4], S0) + s_box_lookup(mixed[4:], S1)


# msg and K must each be 8 characters of 0 and 1
def check_bits(bits):
    if len(bits) != 8:
        raise ValueError("need exactly 8 bits")
    for bit in bits:
        if bit != "0" and bit != "1":
            raise ValueError("bits must be 0 or 1")


def encrypt(msg, K):
    check_bits(msg)
    check_bits(K)
    block = permute(msg, IP)                # Step-1: apply IP
    L0 = block[:4]                          # Step-2: divide into L and R
    R0 = block[4:]
    R1 = xor(xor(L0, F(R0, K)), R0)         # Step-3: L0 XOR F XOR R0
    reversed_block = R1 + R0                # Step-4: concatenate (reverse)
    return permute(reversed_block, IP_INVERSE)   # Step-5: inverse permutation


# The same steps with the same key give the message back
def decrypt(cipher, K):
    return encrypt(cipher, K)
