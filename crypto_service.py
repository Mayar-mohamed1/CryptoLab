"""Backend cryptography service integrating the algorithms in ./cryptolab."""

from __future__ import annotations

import base64
import math
import os
import re
import secrets
import sys
import uuid
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent
CRYPTOLAB_DIR = ROOT_DIR / "cryptolab"
if str(CRYPTOLAB_DIR) not in sys.path:
    sys.path.insert(0, str(CRYPTOLAB_DIR))

import des as _des  # noqa: E402
import diffie_hellman as _dh  # noqa: E402
import dss as _dss  # noqa: E402
import hybrid as _hybrid  # noqa: E402
import md5 as _md5  # noqa: E402
import rsa as _rsa  # noqa: E402
import sdes as _sdes  # noqa: E402
import sha1 as _sha1  # noqa: E402
import vigenere as _vigenere  # noqa: E402

# Toy DSS parameters matching the CryptoLab UI
DQ_P = 283
DQ_Q = 47
DQ_G = 64

# S-DES 10-bit key schedule tables (extending cryptolab/sdes.py)
SDES_P10 = [3, 5, 2, 7, 4, 10, 1, 9, 8, 6]
SDES_P8 = [6, 3, 7, 4, 8, 5, 10, 9]
SDES_P4 = [2, 4, 3, 1]

# Fast precomputed DES tables derived directly from cryptolab/des.py
_DES_SBOX_INT = [
    [[int(ch, 16) for ch in row] for row in box]
    for box in _des.S_BOXES
]
_DES_E_SHIFTS = [32 - p for p in _des.E]
_DES_P_SHIFTS = [32 - p for p in _des.P]
_DES_IP_SHIFTS = [64 - p for p in _des.IP]
_DES_FP_SHIFTS = [64 - p for p in _des.IP_INVERSE]

# Server-side store for generated challenges (token -> solution record)
_CHALLENGE_STORE: dict[str, dict[str, Any]] = {}


class CryptoError(ValueError):
    """Domain validation or cryptographic operation error."""


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------

def _parse_int(value: Any, name: str) -> int:
    text = str(value).strip()
    if not re.fullmatch(r"\d+", text):
        raise CryptoError(f"{name} must be a positive whole number.")
    return int(text)


def _unhex(hex_str: str, expected_bytes: int | None, name: str) -> bytes:
    cleaned = hex_str.strip()
    if expected_bytes is not None:
        if not re.fullmatch(rf"[0-9a-fA-F]{{{expected_bytes * 2}}}", cleaned):
            raise CryptoError(f"{name} must be {expected_bytes * 2} hex characters.")
    else:
        if not re.fullmatch(r"([0-9a-fA-F]{2})+", cleaned):
            raise CryptoError(f"{name} must be an even number of hex characters.")
    return bytes.fromhex(cleaned)


def _is_probable_prime(n: int) -> bool:
    if n < 2:
        return False
    if n < 10000:
        return _rsa.is_prime(n)
    small_primes = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for p in small_primes:
        if n % p == 0:
            return n == p
    d = n - 1
    s = 0
    while not (d & 1):
        d >>= 1
        s += 1
    for a in small_primes:
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _mod_inv(a: int, m: int) -> int:
    try:
        return pow(a, -1, m)
    except ValueError as exc:
        raise CryptoError("No modular inverse exists (gcd ≠ 1).") from exc


def _pad_stats(data: bytes) -> tuple[int, int]:
    n = len(data)
    return n, math.ceil((n + 9) / 64)


def _sdes_left_shift(bits: str, count: int) -> str:
    return bits[count:] + bits[:count]


def _sdes_sbox_detail(box: list[list[int]], four_bits: str) -> tuple[int, int, str]:
    row = int(four_bits[0] + four_bits[3], 2)
    col = int(four_bits[1] + four_bits[2], 2)
    return row, col, format(box[row][col], "02b")


# ---------------------------------------------------------------------------
# Fast DES helpers backed by cryptolab/des.py tables
# ---------------------------------------------------------------------------

def _des_round_keys_int(key_bytes: bytes) -> list[int]:
    key_bits = _des.hex_to_bits(key_bytes.hex())
    subkeys = _des.generate_keys(key_bits)
    return [int(k, 2) for k in subkeys]


def _permute_bits(val: int, shifts: list[int]) -> int:
    out = 0
    for s in shifts:
        out = (out << 1) | ((val >> s) & 1)
    return out


def _des_block_bytes(block8: bytes, round_keys_int: list[int]) -> bytes:
    blk = int.from_bytes(block8, "big")
    perm_blk = _permute_bits(blk, _DES_IP_SHIFTS)
    L = perm_blk >> 32
    R = perm_blk & 0xFFFFFFFF
    for rk in round_keys_int:
        expanded = _permute_bits(R, _DES_E_SHIFTS) ^ rk
        s_out = 0
        for j in range(8):
            six = (expanded >> (42 - j * 6)) & 0x3F
            row = ((six >> 4) & 2) | (six & 1)
            col = (six >> 1) & 0xF
            s_out = (s_out << 4) | _DES_SBOX_INT[j][row][col]
        f_val = _permute_bits(s_out, _DES_P_SHIFTS)
        L, R = R, L ^ f_val
    combined = (R << 32) | L
    out_int = _permute_bits(combined, _DES_FP_SHIFTS)
    return out_int.to_bytes(8, "big")


def _des_cbc(data: bytes, key: bytes, decrypt: bool = False) -> bytes:
    rks = _des_round_keys_int(key)
    if decrypt:
        rks = list(reversed(rks))
        if len(data) < 16 or len(data) % 8 != 0:
            raise CryptoError("Corrupted data: wrong ciphertext length.")
        iv = data[:8]
        inp = data[8:]
    else:
        pad_len = 8 - (len(data) % 8)
        inp = data + bytes([pad_len] * pad_len)
        iv = secrets.token_bytes(8)

    out = bytearray(len(inp))
    prev = iv
    for i in range(0, len(inp), 8):
        block = inp[i : i + 8]
        if not decrypt:
            xored = bytes(a ^ b for a, b in zip(block, prev))
            enc = _des_block_bytes(xored, rks)
            out[i : i + 8] = enc
            prev = enc
        else:
            dec = _des_block_bytes(block, rks)
            out[i : i + 8] = bytes(a ^ b for a, b in zip(dec, prev))
            prev = block

    if not decrypt:
        return iv + bytes(out)

    pad_len = out[-1]
    if pad_len < 1 or pad_len > 8 or any(b != pad_len for b in out[-pad_len:]):
        raise CryptoError("Decryption failed: wrong key or corrupted data.")
    return bytes(out[:-pad_len])


# ---------------------------------------------------------------------------
# Playground algorithm runners (matching frontend outputs and step visualizers)
# ---------------------------------------------------------------------------

def _run_sdes(op: str, v: dict[str, Any]) -> dict[str, Any]:
    pt = str(v.get("pt", "")).strip()
    k = str(v.get("key", "")).strip()
    if not re.fullmatch(r"[01]{8}", pt):
        raise CryptoError("Input block must be exactly 8 bits (0/1).")
    if not re.fullmatch(r"[01]{10}", k):
        raise CryptoError("Key must be exactly 10 bits (0/1).")

    st: list[dict[str, str]] = []

    def step(t: str, d: str, val: str) -> None:
        st.append({"t": t, "d": d, "v": val})

    # Key schedule using cryptolab/sdes.permute
    p10 = _sdes.permute(k, SDES_P10)
    step("Key: P10", "Permute the 10-bit key with P10.", f"{k} → {p10}")
    L, R = _sdes_left_shift(p10[:5], 1), _sdes_left_shift(p10[5:], 1)
    k1 = _sdes.permute(L + R, SDES_P8)
    step("Key: LS-1 & P8", "Rotate each 5-bit half left by 1, then P8 picks 8 bits.", f"{L} {R} → K1 = {k1}")
    L, R = _sdes_left_shift(L, 2), _sdes_left_shift(R, 2)
    k2 = _sdes.permute(L + R, SDES_P8)
    step("Key: LS-2 & P8", "Rotate each half left by 2 more, then P8.", f"{L} {R} → K2 = {k2}")

    ks = [k1, k2] if op == "Encrypt" else [k2, k1]
    b = _sdes.permute(pt, _sdes.IP)
    step("Initial permutation (IP)", "Reorder the 8 input bits.", f"{pt} → {b}")

    for n, K in enumerate(ks):
        l_half, r_half = b[:4], b[4:]
        ep = _sdes.permute(r_half, _sdes.EP)
        x = _sdes.xor(ep, K)
        r0, c0, o0 = _sdes_sbox_detail(_sdes.S0, x[:4])
        r1, c1, o1 = _sdes_sbox_detail(_sdes.S1, x[4:])
        p4 = _sdes.permute(o0 + o1, SDES_P4)
        nl = _sdes.xor(l_half, p4)
        tag = f"Round {n + 1}"
        k_label = "K1" if K == k1 else "K2"
        step(f"{tag}: split", "Left half L and right half R.", f"L = {l_half}   R = {r_half}")
        step(f"{tag}: E/P", "Expand R from 4 to 8 bits.", f"{r_half} → {ep}")
        step(f"{tag}: XOR {k_label}", "Mix in the round key.", f"{ep} ⊕ {K} = {x}")
        step(
            f"{tag}: S-boxes",
            "Outer bits pick the row, inner bits the column.",
            f"S0({x[:4]}) row {r0} col {c0} → {o0}\nS1({x[4:]}) row {r1} col {c1} → {o1}",
        )
        step(
            f"{tag}: P4 & XOR L",
            "Permute the S-box output and XOR into L; R passes through.",
            f"P4 = {p4}\n{l_half} ⊕ {p4} = {nl}  → {nl}{r_half}",
        )
        b = nl + r_half
        if n == 0:
            b = b[4:] + b[:4]
            step("Switch (SW)", "Swap halves before round 2.", b)

    out_bits = _sdes.permute(b, _sdes.IP_INVERSE)
    step("Inverse IP", "Undo the initial permutation.", f"{b} → {out_bits}")
    label = "Ciphertext" if op == "Encrypt" else "Plaintext"
    return {"out": [["K1", k1], ["K2", k2], [label, out_bits, 1]], "st": st}


def _run_des(op: str, v: dict[str, Any]) -> dict[str, Any]:
    pt_bytes = _unhex(str(v.get("pt", "")), 8, "Block")
    key_bytes = _unhex(str(v.get("key", "")), 8, "Key")
    key_bits = _des.hex_to_bits(key_bytes.hex())
    ks = _des.generate_keys(key_bits)
    pt_bits = _des.hex_to_bits(pt_bytes.hex())
    ip_bits = _des.permute(pt_bits, _des.IP)

    st: list[dict[str, str]] = [
        {
            "t": "Key schedule: 16 round keys",
            "d": "PC-1, left shifts, then PC-2.",
            "v": "\n".join(
                f"K{str(i + 1).ljust(2)} = {_des.bits_to_hex(k).lower()}"
                for i, k in enumerate(ks)
            ),
        },
        {
            "t": "Initial permutation",
            "d": "IP reorders the 64 bits.",
            "v": _des.bits_to_hex(ip_bits).lower(),
        },
    ]

    round_keys = list(ks)
    if op == "Decrypt":
        round_keys.reverse()

    L, R = ip_bits[:32], ip_bits[32:]
    for idx, K in enumerate(round_keys):
        expanded = _des.permute(R, _des.E)
        mixed = _des.xor(expanded, K)
        sub = _des.substitute(mixed)
        f_val = _des.permute(sub, _des.P)
        L, R = R, _des.xor(L, f_val)
        st.append(
            {
                "t": f"Round {idx + 1}",
                "d": "Expand R, XOR key, S-boxes, P, XOR L, swap.",
                "v": (
                    f"S-box output = {_des.bits_to_hex(sub).lower()}\n"
                    f"L = {_des.bits_to_hex(L).lower()}  R = {_des.bits_to_hex(R).lower()}"
                ),
            }
        )

    final_bits = _des.permute(R + L, _des.IP_INVERSE)
    final_hex = _des.bits_to_hex(final_bits).lower()
    st.append(
        {
            "t": "Final permutation",
            "d": "Swap halves and apply IP⁻¹.",
            "v": final_hex,
        }
    )

    label = "Ciphertext" if op == "Encrypt" else "Plaintext"
    return {"out": [[label, final_hex, 1]], "st": st}


def _run_vig(op: str, v: dict[str, Any]) -> dict[str, Any]:
    dec = op == "Decrypt"
    raw_text = str(v.get("t", ""))
    key_str = str(v.get("key", ""))
    key_bytes = key_str.encode("utf-8")
    if not key_bytes:
        raise CryptoError("Vigenère key is empty.")

    inp = _unhex(raw_text, None, "Ciphertext") if dec else raw_text.encode("utf-8")
    out_bytes = _vigenere.decrypt(inp, key_bytes) if dec else _vigenere.encrypt(inp, key_bytes)
    try:
        res = out_bytes.decode("utf-8") if dec else out_bytes.hex()
    except UnicodeDecodeError as exc:
        raise CryptoError("Decrypted bytes are not valid UTF-8 text.") from exc

    st = []
    for j, b in enumerate(inp[:32]):
        kb = key_bytes[j % len(key_bytes)]
        sign = "−" if dec else "+"
        desc = "P = (C − K) mod 256" if dec else "C = (P + K) mod 256"
        st.append({"t": f"Byte {j + 1}", "d": desc, "v": f"{b} {sign} {kb} mod 256 = {out_bytes[j]}"})

    label = "Plaintext" if dec else "Ciphertext (hex)"
    return {"out": [[label, res, 1]], "st": st}


def _run_rsa(op: str, v: dict[str, Any]) -> dict[str, Any]:
    p = _parse_int(v.get("p", ""), "p")
    q = _parse_int(v.get("q", ""), "q")
    e = _parse_int(v.get("e", ""), "e")
    m = _parse_int(v.get("m", ""), "m")

    if not _is_probable_prime(p) or not _is_probable_prime(q):
        raise CryptoError("p and q must both be prime.")
    if p == q:
        raise CryptoError("p and q must be different.")

    n = p * q
    phi = (p - 1) * (q - 1)
    d = _mod_inv(e, phi)
    if m >= n:
        raise CryptoError(f"m must be smaller than n = {n}.")

    st = [
        {"t": "Modulus", "d": "n = p × q", "v": f"{p} × {q} = {n}"},
        {"t": "Totient", "d": "φ(n) = (p−1)(q−1)", "v": f"{phi}"},
        {"t": "Private key", "d": "d = e⁻¹ mod φ(n)", "v": f"d = {d}   (e·d mod φ = {(e * d) % phi})"},
    ]

    if op.startswith("E"):
        c = pow(m, e, n)
        r = pow(c, d, n)
        st.append({"t": "Encrypt", "d": "c = mᵉ mod n", "v": f"{m}^{e} mod {n} = {c}"})
        st.append({"t": "Decrypt", "d": "m = cᵈ mod n", "v": f"{c}^{d} mod {n} = {r}"})
        return {
            "out": [
                ["Public key (e, n)", f"({e}, {n})"],
                ["Private d", str(d)],
                ["Ciphertext c", str(c), 1],
                ["Decrypted", str(r)],
            ],
            "st": st,
        }

    s = pow(m, d, n)
    vv = pow(s, e, n)
    st.append({"t": "Sign", "d": "s = mᵈ mod n (private key)", "v": f"{m}^{d} mod {n} = {s}"})
    st.append(
        {
            "t": "Verify",
            "d": "sᵉ mod n must equal m (public key)",
            "v": f"{s}^{e} mod {n} = {vv} → {'valid' if vv == m else 'invalid'}",
        }
    )
    return {
        "out": [
            ["Signature s", str(s), 1],
            ["Verification", "Valid" if vv == m else "Invalid"],
        ],
        "st": st,
    }


def _run_hyb(op: str, v: dict[str, Any]) -> dict[str, Any]:
    K = _unhex(str(v.get("key", "")), 8, "Session key")
    WK = _unhex(str(v.get("wk", "")), 8, "Wrapping key")
    p = _parse_int(v.get("p", ""), "p")
    q = _parse_int(v.get("q", ""), "q")
    e = _parse_int(v.get("e", ""), "e")

    if not _is_probable_prime(p) or not _is_probable_prime(q):
        raise CryptoError("p and q must both be prime.")
    if p == q:
        raise CryptoError("p and q must be different.")
    n = p * q
    phi = (p - 1) * (q - 1)
    if n < 256:
        raise CryptoError("n = p × q must be at least 256 so every byte fits.")
    d = _mod_inv(e, phi)

    # Wrap session key using cryptolab/des.py
    wrapped_hex = _des.encrypt(K.hex(), WK.hex()).lower()
    W = bytes.fromhex(wrapped_hex)
    st = [
        {
            "t": "DES: wrap the key",
            "d": "W = DES(session key) under the wrapping key.",
            "v": f"{K.hex()} → W = {wrapped_hex}",
        }
    ]

    if op == "Encrypt":
        m = str(v.get("pt", "")).encode("utf-8")
        if not m:
            raise CryptoError("Message is empty.")
        masked = bytes(_hybrid.mask(m, wrapped_hex))
        cipher = [pow(b, e, n) for b in masked]
        cs = ",".join(str(x) for x in cipher)
        h = _sha1.sha1(cs.encode("utf-8"))
        st.append(
            {
                "t": "Mask with the wrapped key",
                "d": "Each byte is XORed with W (repeating) before RSA.",
                "v": f"{m.hex()} ⊕ W = {masked.hex()}",
            }
        )
        st.append(
            {
                "t": "RSA: encrypt each byte",
                "d": "c = bᵉ mod n for every masked byte.",
                "v": f"e = {e}, n = {n}\n" + ", ".join(str(x) for x in cipher),
            }
        )
        st.append(
            {
                "t": "SHA-1",
                "d": "Hash the ciphertext list so any change is detected.",
                "v": h,
            }
        )
        return {
            "out": [
                ["Wrapped key W", wrapped_hex],
                ["Ciphertext (RSA)", cs, 1],
                ["SHA-1", h, 1],
            ],
            "st": st,
            "fields": {"c": cs, "h": h},
        }

    cs = re.sub(r"\s+", "", str(v.get("c", "")))
    if not re.fullmatch(r"\d+(,\d+)*", cs):
        raise CryptoError("Ciphertext must be comma-separated numbers.")
    h = _sha1.sha1(cs.encode("utf-8"))
    expected_h = str(v.get("h", "")).strip().lower()
    if expected_h and h != expected_h:
        raise CryptoError("SHA-1 does not match: the ciphertext was changed.")
    st.append(
        {
            "t": "SHA-1: check",
            "d": "Hash the ciphertext and compare.",
            "v": f"{h}{' → matches' if expected_h else ''}",
        }
    )
    masked_vals = [pow(int(z), d, n) for z in cs.split(",")]
    if any(b > 255 for b in masked_vals):
        raise CryptoError("Wrong key: a decrypted byte is out of range.")
    plain_bytes = bytes(_hybrid.mask(masked_vals, wrapped_hex))
    try:
        plain_text = plain_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CryptoError("Decrypted bytes are not valid UTF-8 text.") from exc
    st.append(
        {
            "t": "RSA: decrypt each byte",
            "d": "b = cᵈ mod n.",
            "v": f"d = {d}\n{bytes(masked_vals).hex()}",
        }
    )
    st.append(
        {
            "t": "Unmask with W",
            "d": "XOR with W again to recover the message.",
            "v": f"{plain_bytes.hex()} = {plain_text}",
        }
    )
    return {"out": [["Plaintext", plain_text, 1]], "st": st}


def _run_dh(_op: str, v: dict[str, Any]) -> dict[str, Any]:
    p = _parse_int(v.get("p", ""), "p")
    g = _parse_int(v.get("g", ""), "g")
    a = _parse_int(v.get("a", ""), "a")
    b = _parse_int(v.get("b", ""), "b")
    if not _is_probable_prime(p):
        raise CryptoError("p must be prime.")

    A = pow(g, a, p)
    Bv = pow(g, b, p)
    sa = pow(Bv, a, p)
    sb2 = pow(A, b, p)
    return {
        "out": [
            ["Alice sends A", str(A)],
            ["Bob sends B", str(Bv)],
            ["Shared secret", str(sa), 1],
            ["Match", "Yes" if sa == sb2 else "No"],
        ],
        "st": [
            {"t": "Public parameters", "d": "Both sides know p and g.", "v": f"p = {p}, g = {g}"},
            {"t": "Alice public value", "d": "A = gᵃ mod p", "v": f"{g}^{a} mod {p} = {A}"},
            {"t": "Bob public value", "d": "B = gᵇ mod p", "v": f"{g}^{b} mod {p} = {Bv}"},
            {"t": "Alice computes secret", "d": "s = Bᵃ mod p", "v": f"{Bv}^{a} mod {p} = {sa}"},
            {"t": "Bob computes secret", "d": "s = Aᵇ mod p", "v": f"{A}^{b} mod {p} = {sb2}"},
        ],
    }


def _run_md5(_op: str, v: dict[str, Any]) -> dict[str, Any]:
    text = str(v.get("t", ""))
    data = text.encode("utf-8")
    digest = _md5.md5(data)
    n_bytes, blocks = _pad_stats(data)
    return {
        "out": [["MD5 (128-bit)", digest, 1]],
        "st": [
            {"t": "Encode", "d": "Text to UTF-8 bytes.", "v": f"{n_bytes} bytes = {n_bytes * 8} bits"},
            {
                "t": "Pad",
                "d": "Append 1 bit, zeros, then 64-bit length, to a multiple of 512 bits.",
                "v": f"{blocks} block(s) of 512 bits",
            },
            {
                "t": "Compress",
                "d": "Each block runs 64 steps over A,B,C,D in four rounds (F, G, H, I).",
                "v": f"{blocks * 64} steps total",
            },
            {"t": "Digest", "d": "Concatenate A‖B‖C‖D little-endian.", "v": digest},
        ],
    }


def _run_sha1(_op: str, v: dict[str, Any]) -> dict[str, Any]:
    text = str(v.get("t", ""))
    data = text.encode("utf-8")
    digest = _sha1.sha1(data)
    n_bytes, blocks = _pad_stats(data)
    return {
        "out": [["SHA-1 (160-bit)", digest, 1]],
        "st": [
            {"t": "Encode", "d": "Text to UTF-8 bytes.", "v": f"{n_bytes} bytes"},
            {"t": "Pad", "d": "Same padding scheme as MD5, but big-endian length.", "v": f"{blocks} block(s)"},
            {
                "t": "Compress",
                "d": "Expand 16 words to 80, then 80 rounds over five 32-bit registers.",
                "v": f"{blocks * 80} rounds total",
            },
            {"t": "Digest", "d": "H0‖H1‖H2‖H3‖H4", "v": digest},
        ],
    }


def _run_dss(op: str, v: dict[str, Any]) -> dict[str, Any]:
    msg_bytes = str(v.get("msg", "")).encode("utf-8")
    if op == "Sign":
        x = _parse_int(v.get("x", ""), "x")
        k = _parse_int(v.get("k", ""), "k")
        if x < 1 or x >= DQ_Q or k < 1 or k >= DQ_Q:
            raise CryptoError(f"x and k must be between 1 and {DQ_Q - 1}.")
        hh = _sha1.sha1(msg_bytes)
        H = int(hh, 16) % DQ_Q
        y = _dss.make_public_key(DQ_G, x, p_mod=DQ_P)
        try:
            r, s = _dss.sign(msg_bytes, DQ_G, x, p_mod=DQ_P, q_mod=DQ_Q, k=k)
        except ValueError as exc:
            raise CryptoError(str(exc)) from exc
        k_inv = _mod_inv(k, DQ_Q)
        return {
            "out": [["Public key y", str(y)], ["Signature (r, s)", f"({r}, {s})", 1]],
            "st": [
                {"t": "Public key", "d": "y = gˣ mod p", "v": f"{DQ_G}^{x} mod {DQ_P} = {y}"},
                {"t": "Hash", "d": "H = SHA-1(message) mod q", "v": f"{hh}\nmod {DQ_Q} = {H}"},
                {"t": "Compute r", "d": "r = (gᵏ mod p) mod q", "v": f"{r}"},
                {"t": "Compute s", "d": "s = k⁻¹(H + x·r) mod q", "v": f"k⁻¹ = {k_inv}  → s = {s}"},
            ],
            "fields": {"r": str(r), "s": str(s), "y": str(y)},
        }

    r_val = _parse_int(v.get("r", ""), "r")
    s_val = _parse_int(v.get("s", ""), "s")
    y_val = _parse_int(v.get("y", ""), "y")
    ok = _dss.verify(msg_bytes, r_val, s_val, DQ_G, y_val, p_mod=DQ_P, q_mod=DQ_Q)
    return {
        "out": [["Verification", "Valid" if ok else "Invalid", ok]],
        "st": [
            {
                "t": "Verify",
                "d": "Recompute v from the message and public key; valid if v = r.",
                "v": "v = r → valid" if ok else "v ≠ r → invalid",
            }
        ],
    }


RUNNERS = {
    "sdes": _run_sdes,
    "des": _run_des,
    "vig": _run_vig,
    "rsa": _run_rsa,
    "hyb": _run_hyb,
    "dh": _run_dh,
    "md5": _run_md5,
    "sha1": _run_sha1,
    "dss": _run_dss,
}


def run_algorithm(algo_id: str, op: str, values: dict[str, Any]) -> dict[str, Any]:
    runner = RUNNERS.get(algo_id)
    if runner is None:
        raise CryptoError(f"Unknown algorithm: {algo_id}")
    return runner(op, values)


# ---------------------------------------------------------------------------
# Key generation and home live preview
# ---------------------------------------------------------------------------

def generate_keys(algo_id: str) -> dict[str, Any]:
    if algo_id == "sdes":
        return {"key": "".join(str(secrets.randbelow(2)) for _ in range(10))}
    if algo_id == "des":
        return {"key": secrets.token_hex(8)}
    if algo_id == "vig":
        return {"key": "".join(chr(65 + secrets.randbelow(26)) for _ in range(8))}
    if algo_id == "rsa":
        primes = [53, 59, 61, 67, 71, 73, 79, 83, 89, 97]
        while True:
            p = secrets.choice(primes)
            q = secrets.choice(primes)
            if p != q and math.gcd(17, (p - 1) * (q - 1)) == 1:
                return {"p": str(p), "q": str(q), "e": "17"}
    if algo_id == "hyb":
        primes = [53, 59, 61, 67, 71, 73, 79, 83, 89, 97]
        p = secrets.choice(primes)
        while True:
            q = secrets.choice(primes)
            if q != p and math.gcd(17, (p - 1) * (q - 1)) == 1:
                return {
                    "key": secrets.token_hex(8),
                    "wk": secrets.token_hex(8),
                    "p": str(p),
                    "q": str(q),
                    "e": "17",
                }
    if algo_id == "dh":
        p = secrets.choice([227, 467, 1019, 2039])
        factors = [2, (p - 1) // 2]
        g = 2
        while any(pow(g, (p - 1) // f, p) == 1 for f in factors):
            g += 1
        return {
            "p": str(p),
            "g": str(g),
            "a": str(2 + secrets.randbelow(p - 4)),
            "b": str(2 + secrets.randbelow(p - 4)),
        }
    if algo_id == "dss":
        return {
            "x": str(1 + secrets.randbelow(DQ_Q - 1)),
            "k": str(1 + secrets.randbelow(DQ_Q - 1)),
        }
    raise CryptoError(f"Key generation not available for {algo_id}")


def live_preview(text: str) -> list[list[str]]:
    u = text.encode("utf-8")
    blk = bytearray([32] * 8)
    take = min(len(u), 8)
    blk[:take] = u[:take]
    vig_hex = _vigenere.encrypt(u, b"LEMON").hex()
    des_hex = _des.encrypt(bytes(blk).hex(), "133457799bbcdff1").lower()
    md5_hex = _md5.md5(u)
    sha1_hex = _sha1.sha1(u)
    return [
        ["Vigenère (key LEMON)", vig_hex],
        ["DES (first 8 bytes)", des_hex],
        ["MD5", md5_hex],
        ["SHA-1", sha1_hex],
    ]


# ---------------------------------------------------------------------------
# Python source code lookup (for Playground source viewer)
# ---------------------------------------------------------------------------

SOURCE_FILES = {
    "sdes": "sdes.py",
    "des": "des.py",
    "vig": "vigenere.py",
    "rsa": "rsa.py",
    "hyb": "hybrid.py",
    "dh": "diffie_hellman.py",
    "md5": "md5.py",
    "sha1": "sha1.py",
    "dss": "dss.py",
}


def get_algorithm_source(algo_id: str) -> dict[str, str]:
    filename = SOURCE_FILES.get(algo_id)
    if filename is None:
        raise CryptoError(f"Unknown algorithm: {algo_id}")
    path = CRYPTOLAB_DIR / filename
    return {
        "filename": f"cryptolab/{filename}",
        "code": path.read_text(encoding="utf-8"),
    }


# ---------------------------------------------------------------------------
# Big RSA key generation for Pipeline & Files
# ---------------------------------------------------------------------------

def _generate_large_rsa_keys() -> dict[str, int]:
    e = 65537

    def pick_prime() -> int:
        while True:
            candidate = int.from_bytes(secrets.token_bytes(6), "big") | (3 << 46) | 1
            if _is_probable_prime(candidate) and (candidate - 1) % e != 0:
                return candidate

    p = pick_prime()
    q = pick_prime()
    while q == p:
        q = pick_prime()
    n = p * q
    phi = (p - 1) * (q - 1)
    return {"p": p, "q": q, "e": e, "n": n, "d": pow(e, -1, phi)}


def _dh_derive_des_key(secret: int) -> bytes:
    return bytes.fromhex(_sha1.sha1(str(secret).encode("utf-8"))[:16])


# ---------------------------------------------------------------------------
# Pipeline builder
# ---------------------------------------------------------------------------

PIPELINE_NAMES = {
    "vig": "Vigenère encrypt",
    "dh": "DH → derive DES key",
    "des": "DES-CBC encrypt",
    "sha1": "SHA-1 hash",
    "md5": "MD5 hash",
    "dss": "DSS sign",
    "rsa": "RSA wrap DES key",
}


def _short_preview(data: bytes) -> str:
    try:
        text = data.decode("utf-8")
        if all(32 <= ord(ch) <= 126 for ch in text):
            return text[:28]
    except UnicodeDecodeError:
        pass
    return data[:10].hex() + ("…" if len(data) > 10 else "")


def run_pipeline(chain: list[str], plaintext: str, des_key_hex: str, vig_key: str) -> dict[str, Any]:
    if not chain:
        raise CryptoError("Add at least one step.")
    des_key = _unhex(des_key_hex, 8, "DES key")
    vig_key_bytes = vig_key.encode("utf-8")
    if "vig" in chain and not vig_key_bytes:
        raise CryptoError("Vigenère key is empty.")

    input_bytes = plaintext.encode("utf-8")
    data = input_bytes
    meta: dict[str, Any] = {
        "key": des_key.hex(),
        "vk": vig_key,
    }

    logs: list[dict[str, Any]] = []
    stages: list[dict[str, Any]] = []
    stage_boxes: list[dict[str, str]] = [
        {
            "title": "Input",
            "text": f"data: {data[:200].hex()}{'…' if len(data) > 200 else ''}",
        }
    ]

    for step_key in chain:
        if step_key not in PIPELINE_NAMES:
            raise CryptoError(f"Unknown pipeline step: {step_key}")
        before = data
        note = ""
        stage_meta: dict[str, Any] = {}

        if step_key == "vig":
            data = _vigenere.encrypt(data, vig_key_bytes)
        elif step_key == "dh":
            P0, g = 2039, 7
            a = 2 + secrets.randbelow(2000)
            b = 2 + secrets.randbelow(2000)
            s = pow(pow(g, b, P0), a, P0)
            derived = _dh_derive_des_key(s)
            meta["key"] = derived.hex()
            note = f"p=2039, g=7, shared secret={s}, DES key = SHA-1(secret)[0..8]"
        elif step_key == "des":
            data = _des_cbc(data, bytes.fromhex(meta["key"]), decrypt=False)
        elif step_key == "sha1":
            note = "digest = " + _sha1.sha1(data)
            stage_meta["note"] = note
        elif step_key == "md5":
            note = "digest = " + _md5.md5(data)
            stage_meta["note"] = note
        elif step_key == "dss":
            x = 1 + secrets.randbelow(DQ_Q - 1)
            r, s = _dss.sign(data, DQ_G, x, p_mod=DQ_P, q_mod=DQ_Q)
            y = _dss.make_public_key(DQ_G, x, p_mod=DQ_P)
            note = f"signature (r,s)=({r},{s}), public y={y}"
            stage_meta["sig"] = [r, s, y]
        elif step_key == "rsa":
            rk = _generate_large_rsa_keys()
            wrapped = pow(int.from_bytes(bytes.fromhex(meta["key"]), "big"), rk["e"], rk["n"])
            note = f"n={rk['n']}, e={rk['e']}, wrapped key={wrapped}"
            stage_meta["rsa"] = [str(wrapped), str(rk["d"]), str(rk["n"])]

        stage_meta["key"] = meta["key"]
        stage_meta["vk"] = meta["vk"]
        logs.append({"step": step_key, "meta": stage_meta})

        if data != before:
            status = "Message transformed"
        elif step_key in ("sha1", "md5"):
            status = "Digest attached"
        elif step_key == "dss":
            status = "Signature attached"
        elif step_key == "dh":
            status = "DES key created"
        else:
            status = "Key wrapped"

        stages.append(
            {
                "step": step_key,
                "name": PIPELINE_NAMES[step_key],
                "preview": _short_preview(data),
                "status": status,
            }
        )
        stage_boxes.append(
            {
                "title": PIPELINE_NAMES[step_key],
                "text": (f"{note}\n" if note else "")
                + f"data: {data[:200].hex()}{'…' if len(data) > 200 else ''}",
            }
        )

    return {
        "pipelineState": {
            "data": base64.b64encode(data).decode("ascii"),
            "input": base64.b64encode(input_bytes).decode("ascii"),
            "meta": meta,
            "logs": logs,
        },
        "inputPreview": _short_preview(input_bytes),
        "stages": stages,
        "boxes": stage_boxes,
    }


def verify_pipeline(pipeline_state: dict[str, Any], tamper: bool) -> dict[str, Any]:
    data = bytearray(base64.b64decode(pipeline_state["data"]))
    input_bytes = base64.b64decode(pipeline_state["input"])
    meta = dict(pipeline_state["meta"])
    logs = pipeline_state["logs"]

    if tamper and len(data) > 0:
        data[-1] ^= 1

    events: list[dict[str, Any]] = []
    boxes: list[dict[str, str]] = []
    current = bytes(data)

    for idx in range(len(logs), 0, -1):
        entry = logs[idx - 1]
        step_key = entry["step"]
        step_meta = entry["meta"]
        try:
            if step_key == "vig":
                current = _vigenere.decrypt(current, meta["vk"].encode("utf-8"))
                msg = "Decrypted"
                has_undo = True
            elif step_key == "des":
                current = _des_cbc(current, bytes.fromhex(meta["key"]), decrypt=True)
                msg = "Decrypted"
                has_undo = True
            elif step_key == "sha1":
                if "digest = " + _sha1.sha1(current) != step_meta.get("note"):
                    raise CryptoError("SHA-1 mismatch: data was tampered with.")
                msg = "Check passed"
                has_undo = True
            elif step_key == "md5":
                if "digest = " + _md5.md5(current) != step_meta.get("note"):
                    raise CryptoError("MD5 mismatch: data was tampered with.")
                msg = "Check passed"
                has_undo = True
            elif step_key == "dss":
                r, s, y = step_meta["sig"]
                if not _dss.verify(current, r, s, DQ_G, y, p_mod=DQ_P, q_mod=DQ_Q):
                    raise CryptoError("DSS signature is invalid.")
                msg = "Check passed"
                has_undo = True
            elif step_key == "rsa":
                w, d, n = (int(x) for x in step_meta["rsa"])
                recovered_key = pow(w, d, n).to_bytes(8, "big")
                meta["key"] = recovered_key.hex()
                msg = "DES key recovered"
                has_undo = True
            else:
                msg = "Nothing to undo"
                has_undo = False

            events.append(
                {
                    "index": idx,
                    "ok": True,
                    "preview": _short_preview(current),
                    "status": msg,
                }
            )
            if has_undo:
                boxes.append(
                    {
                        "title": "Reverse: " + PIPELINE_NAMES[step_key],
                        "text": f"OK\ndata: {current[:200].hex()}{'…' if len(current) > 200 else ''}",
                    }
                )
        except Exception as exc:
            err_msg = str(exc)
            events.append(
                {
                    "index": idx,
                    "ok": False,
                    "preview": _short_preview(current),
                    "status": "Tampering detected here",
                }
            )
            return {
                "ok": False,
                "events": events,
                "boxes": boxes,
                "message": f"Stopped: {err_msg}",
            }

    matched = current == input_bytes
    try:
        recovered_text = current.decode("utf-8", errors="replace")
    except Exception:
        recovered_text = current.hex()
    boxes.append(
        {
            "title": "Recovered output",
            "text": f"{recovered_text}\ndata: {current[:200].hex()}{'…' if len(current) > 200 else ''}",
        }
    )
    return {
        "ok": matched,
        "matched": matched,
        "events": events,
        "finalPreview": _short_preview(current),
        "boxes": boxes,
        "message": (
            "Success: the message arrived unchanged."
            if matched
            else "No step detected the change. Add a hash or signature step."
        ),
    }


# ---------------------------------------------------------------------------
# File encryption / decryption / hashing (matching .enc.json format)
# ---------------------------------------------------------------------------

def generate_file_keys() -> dict[str, str]:
    des_k = secrets.token_hex(8)
    wk = secrets.token_hex(8)
    rsa_k = _generate_large_rsa_keys()
    dh_k = generate_keys("dh")
    dh_p = int(dh_k["p"])
    dh_g = int(dh_k["g"])
    dh_b = int(dh_k["b"])
    dh_B = pow(dh_g, dh_b, dh_p)
    sdes_k = "".join(str(secrets.randbelow(2)) for _ in range(10))
    vig_k = generate_keys("vig")["key"]

    keys_txt = "\n".join(
        [
            f"DES key: {des_k}",
            "RSA e: 65537",
            f"RSA n: {rsa_k['n']}",
            f"RSA d: {rsa_k['d']}",
            f"DH p: {dh_p}",
            f"DH g: {dh_g}",
            f"DH receiver private b: {dh_b}",
            f"DH receiver public B: {dh_B}",
            f"S-DES key: {sdes_k}",
            f"Vigenère keyword: {vig_k}",
            f"DES wrapping key: {wk}",
        ]
    )
    return {
        "des": des_k,
        "n": str(rsa_k["n"]),
        "d": str(rsa_k["d"]),
        "p": str(dh_p),
        "g": str(dh_g),
        "B": str(dh_B),
        "b": str(dh_b),
        "sdes": sdes_k,
        "vk": vig_k,
        "wk": wk,
        "keysTxt": keys_txt,
    }


def _sdes_cbc_bytes(data: bytes, key: str, decrypt: bool = False) -> bytes:
    if not re.fullmatch(r"[01]{10}", key):
        raise CryptoError("S-DES key must be exactly 10 bits (0/1).")
    op = "Decrypt" if decrypt else "Encrypt"
    table = [
        int(_run_sdes(op, {"pt": format(i, "08b"), "key": key})["out"][2][1], 2)
        for i in range(256)
    ]
    if decrypt:
        if len(data) < 2:
            raise CryptoError("Corrupted data: wrong ciphertext length.")
        out = bytearray(len(data) - 1)
        prev = data[0]
        for i in range(1, len(data)):
            out[i - 1] = table[data[i]] ^ prev
            prev = data[i]
        return bytes(out)

    out = bytearray(len(data) + 1)
    prev = secrets.randbelow(256)
    out[0] = prev
    for i, b in enumerate(data):
        prev = table[b ^ prev]
        out[i + 1] = prev
    return bytes(out)


def _hyb_block_size(n: int) -> int:
    bs = (n.bit_length() - 1) // 8
    if bs < 1:
        raise CryptoError("RSA n is too small. Use Generate keys.")
    return bs


def _hyb_file_encrypt(data: bytes, keys: dict[str, Any]) -> bytes:
    n = _parse_int(keys.get("n", ""), "RSA n")
    bs = _hyb_block_size(n)
    des_key = _unhex(str(keys.get("des", "")), 8, "DES key")
    wk = _unhex(str(keys.get("wk", "")), 8, "Wrapping key")
    W = bytes.fromhex(_des.encrypt(des_key.hex(), wk.hex()))
    out = bytearray()
    for i in range(0, len(data), bs):
        chunk = data[i : i + bs]
        padded = bytearray(bs)
        for j, b in enumerate(chunk):
            padded[j] = b ^ W[(i + j) % 8]
        x = int.from_bytes(b"\x00" + bytes(padded), "big")
        c = pow(x, 65537, n)
        out.extend(c.to_bytes(bs + 1, "big"))
    return bytes(out)


def _hyb_file_decrypt(data: bytes, keys: dict[str, Any], orig_len: int) -> bytes:
    n = _parse_int(keys.get("n", ""), "RSA n")
    d = _parse_int(keys.get("d", ""), "RSA d")
    bs = _hyb_block_size(n)
    des_key = _unhex(str(keys.get("des", "")), 8, "DES key")
    wk = _unhex(str(keys.get("wk", "")), 8, "Wrapping key")
    W = bytes.fromhex(_des.encrypt(des_key.hex(), wk.hex()))
    if len(data) % (bs + 1) != 0:
        raise CryptoError("Corrupted data: wrong ciphertext length.")
    out = bytearray()
    offset = 0
    for i in range(0, len(data), bs + 1):
        c = int.from_bytes(data[i : i + bs + 1], "big")
        x = pow(c, d, n)
        if (x >> (8 * bs)) > 0:
            raise CryptoError("Wrong RSA key.")
        block = x.to_bytes(bs, "big")
        for j, b in enumerate(block):
            out.append(b ^ W[(offset + j) % 8])
        offset += bs
    return bytes(out[:orig_len])


def _package_signed_bytes(pkg: dict[str, Any]) -> bytes:
    parts = [
        str(pkg.get("name", "")),
        str(pkg.get("mode", "")),
        str(pkg.get("data", "")),
        str(pkg.get("wrapped", "") or ""),
        str(pkg.get("sha1", "")),
    ]
    return "|".join(parts).encode("utf-8")


def encrypt_file_payload(
    raw_bytes: bytes,
    filename: str,
    mode: str,
    keys: dict[str, Any],
    sign_pkg: bool,
) -> dict[str, Any]:
    wrapped: str | None = None
    if mode == "hybrid":
        n = _parse_int(keys.get("n", ""), "RSA n")
        if n < (1 << 64):
            raise CryptoError("RSA n is too small. Use Generate keys.")
        session_key = secrets.token_bytes(8)
        enc = _des_cbc(raw_bytes, session_key, decrypt=False)
        wrapped = str(pow(int.from_bytes(session_key, "big"), 65537, n))
    elif mode == "des":
        des_key = _unhex(str(keys.get("des", "")), 8, "DES key")
        enc = _des_cbc(raw_bytes, des_key, decrypt=False)
    elif mode == "sdes":
        enc = _sdes_cbc_bytes(raw_bytes, str(keys.get("sdes", "")).strip(), decrypt=False)
    elif mode == "hyb":
        enc = _hyb_file_encrypt(raw_bytes, keys)
        wrapped = str(len(raw_bytes))
    elif mode == "vig":
        vk = str(keys.get("vk", "")).encode("utf-8")
        if not vk:
            raise CryptoError("Vigenère key is empty.")
        enc = _vigenere.encrypt(raw_bytes, vk)
    elif mode == "dh":
        p = _parse_int(keys.get("p", ""), "DH p")
        g = _parse_int(keys.get("g", ""), "DH g")
        B_pub = _parse_int(keys.get("B", ""), "DH B")
        if p < 5 or p > 4_000_000_000 or not _is_probable_prime(p):
            raise CryptoError("DH p must be a prime between 5 and 4,000,000,000.")
        if g < 2 or g >= p or B_pub < 2 or B_pub >= p:
            raise CryptoError("g and B must be between 2 and p − 1.")
        a = 2 + secrets.randbelow(p - 3)
        wrapped = f"{p}:{g}:{pow(g, a, p)}"
        enc = _des_cbc(raw_bytes, _dh_derive_des_key(pow(B_pub, a, p)), decrypt=False)
    elif mode == "dss":
        enc = raw_bytes
        sign_pkg = True
    else:
        raise CryptoError("Choose an encryption or signing mode.")

    pkg: dict[str, Any] = {
        "name": filename,
        "mode": mode,
        "sha1": _sha1.sha1(raw_bytes),
        "data": base64.b64encode(enc).decode("ascii"),
    }
    if wrapped is not None:
        pkg["wrapped"] = wrapped
    pkg["cipherSha1"] = _sha1.sha1(_package_signed_bytes(pkg))

    if sign_pkg:
        x = 1 + secrets.randbelow(DQ_Q - 1)
        r, s = _dss.sign(_package_signed_bytes(pkg), DQ_G, x, p_mod=DQ_P, q_mod=DQ_Q)
        pkg["sig"] = [str(r), str(s)]
        pkg["y"] = str(_dss.make_public_key(DQ_G, x, p_mod=DQ_P))

    return pkg


def decrypt_file_payload(pkg: dict[str, Any], keys: dict[str, Any]) -> dict[str, str]:
    if not pkg or not pkg.get("data") or not pkg.get("cipherSha1"):
        raise CryptoError("This is not a CryptoLab encrypted package.")
    signed_bytes = _package_signed_bytes(pkg)
    if _sha1.sha1(signed_bytes) != pkg["cipherSha1"]:
        raise CryptoError("Corrupted or tampered file: SHA-1 does not match.")
    if pkg.get("sig"):
        r, s = (int(x) for x in pkg["sig"])
        y = int(pkg["y"])
        if not _dss.verify(signed_bytes, r, s, DQ_G, y, p_mod=DQ_P, q_mod=DQ_Q):
            raise CryptoError("DSS signature is invalid.")

    d_bytes = base64.b64decode(pkg["data"])
    mode = pkg.get("mode")
    if mode == "hybrid":
        n = _parse_int(keys.get("n", ""), "RSA n")
        d = _parse_int(keys.get("d", ""), "RSA d")
        w = int(pkg["wrapped"])
        session_int = pow(w, d, n)
        if session_int.bit_length() > 64:
            raise CryptoError("Wrong RSA private key.")
        out = _des_cbc(d_bytes, session_int.to_bytes(8, "big"), decrypt=True)
    elif mode == "des":
        des_key = _unhex(str(keys.get("des", "")), 8, "DES key")
        out = _des_cbc(d_bytes, des_key, decrypt=True)
    elif mode == "sdes":
        out = _sdes_cbc_bytes(d_bytes, str(keys.get("sdes", "")).strip(), decrypt=True)
    elif mode == "hyb":
        out = _hyb_file_decrypt(d_bytes, keys, int(pkg["wrapped"]))
    elif mode == "vig":
        vk = str(keys.get("vk", "")).encode("utf-8")
        if not vk:
            raise CryptoError("Vigenère key is empty.")
        out = _vigenere.decrypt(d_bytes, vk)
    elif mode == "dh":
        b_priv = _parse_int(keys.get("b", ""), "DH b")
        p_str, _, A_str = str(pkg["wrapped"]).split(":")
        p, A = int(p_str), int(A_str)
        out = _des_cbc(d_bytes, _dh_derive_des_key(pow(A, b_priv, p)), decrypt=True)
    elif mode == "dss":
        if not pkg.get("sig"):
            raise CryptoError("This package has no signature.")
        out = d_bytes
    else:
        raise CryptoError("Unknown package mode.")

    if _sha1.sha1(out) != pkg.get("sha1"):
        raise CryptoError("Wrong key: recovered file does not match its hash.")

    return {
        "name": str(pkg.get("name", "output")),
        "mode": str(mode),
        "data": base64.b64encode(out).decode("ascii"),
    }


def hash_file_bytes(raw_bytes: bytes, mode: str) -> dict[str, str]:
    lines = []
    if mode != "sha1":
        lines.append("MD5:   " + _md5.md5(raw_bytes))
    if mode != "md5":
        lines.append("SHA-1: " + _sha1.sha1(raw_bytes))
    return {"text": "\n".join(lines)}


# ---------------------------------------------------------------------------
# Live Quiz & Hand-Solving Challenges backed by Python algorithms
# ---------------------------------------------------------------------------

def generate_quiz_challenge(level: str) -> list[Any]:
    def make_options(correct: str, maker) -> tuple[list[str], int]:
        opts = {correct}
        while len(opts) < 4:
            opts.add(maker())
        lst = list(opts)
        secrets.SystemRandom().shuffle(lst)
        return lst, lst.index(correct)

    if level == "h":
        k = "".join(str(secrets.randbelow(2)) for _ in range(10))
        p = "".join(str(secrets.randbelow(2)) for _ in range(8))
        c = _run_sdes("Encrypt", {"pt": p, "key": k})["out"][2][1]
        opts, idx = make_options(c, lambda: "".join(str(secrets.randbelow(2)) for _ in range(8)))
        return [
            "h",
            f"Challenge: encrypt {p} with S-DES key {k}. What is the ciphertext? (Try it in the Playground.)",
            opts,
            idx,
            f"Running S-DES gives {c}.",
        ]

    a = 2 + secrets.randbelow(20)
    b = 2 + secrets.randbelow(20)
    _, _, secret, _ = _dh.key_exchange(23, 5, a, b)
    sc = str(secret)
    A = _dh.compute_public_value(5, a, 23)
    B_val = _dh.compute_public_value(5, b, 23)
    opts, idx = make_options(sc, lambda: str(1 + secrets.randbelow(22)))
    return [
        level,
        f"Challenge: Diffie–Hellman with p = 23, g = 5, a = {a}, b = {b}. What is the shared secret?",
        opts,
        idx,
        f"A = 5^{a} mod 23 = {A}, B = 5^{b} mod 23 = {B_val}, secret = {sc}.",
    ]


def _rsa_challenge_params() -> dict[str, int]:
    pairs = [(11, 13), (17, 19), (23, 29), (61, 53), (13, 17), (31, 37)]
    p, q = secrets.choice(pairs)
    phi = (p - 1) * (q - 1)
    valid_e = [x for x in (3, 5, 7, 11, 13, 17) if math.gcd(x, phi) == 1]
    e = secrets.choice(valid_e)
    (_, n), (d, _) = _rsa.generate_keys(p, q, e)
    return {"p": p, "q": q, "phi": phi, "e": e, "n": n, "d": d}


def generate_challenge(index: int) -> dict[str, str]:
    token = uuid.uuid4().hex
    if index == 0:
        k = "".join(str(secrets.randbelow(2)) for _ in range(10))
        k1 = _run_sdes("Encrypt", {"pt": "00000000", "key": k})["out"][0][1]
        rec = {
            "q": f"Generate subkey K1 from the 10-bit key {k}.",
            "a": k1,
            "h": "Apply P10, rotate each 5-bit half left by 1, then apply P8.",
            "s": f"P10 → LS-1 → P8 gives K1 = {k1}.",
        }
    elif index == 1:
        p = secrets.choice([23, 29, 31, 37])
        g = secrets.choice([2, 3, 5])
        a = 2 + secrets.randbelow(12)
        b = 2 + secrets.randbelow(12)
        A, B_val, secret, _ = _dh.key_exchange(p, g, a, b)
        rec = {
            "q": f"p = {p}, g = {g}. Alice picks a = {a}, Bob picks b = {b}. What is the shared secret?",
            "a": str(secret),
            "h": "First compute B = gᵇ mod p, then Bᵃ mod p.",
            "s": f"A = {A}, B = {B_val}, secret = {B_val}^{a} mod {p} = {secret}.",
        }
    elif index == 2:
        k = _rsa_challenge_params()
        rec = {
            "q": f"p = {k['p']}, q = {k['q']}, e = {k['e']}. Find the private exponent d.",
            "a": str(k["d"]),
            "h": "Compute φ(n) = (p−1)(q−1), then the inverse of e mod φ(n) with the extended Euclidean algorithm.",
            "s": f"φ(n) = {k['phi']}, d = {k['e']}⁻¹ mod {k['phi']} = {k['d']}.",
        }
    elif index == 3:
        k = _rsa_challenge_params()
        m = 2 + secrets.randbelow(k["n"] - 3)
        c = _rsa.encrypt(m, (k["e"], k["n"]))
        rec = {
            "q": f"Public key (e, n) = ({k['e']}, {k['n']}). Encrypt m = {m}.",
            "a": str(c),
            "h": "c = mᵉ mod n. Use square-and-multiply to keep numbers small.",
            "s": f"{m}^{k['e']} mod {k['n']} = {c}.",
        }
    elif index == 4:
        k = "".join(str(secrets.randbelow(2)) for _ in range(10))
        p = "".join(str(secrets.randbelow(2)) for _ in range(8))
        c = _run_sdes("Encrypt", {"pt": p, "key": k})["out"][2][1]
        rec = {
            "q": f"Encrypt the block {p} with S-DES key {k}.",
            "a": c,
            "h": "Generate K1 and K2, apply IP, round 1 with K1, swap, round 2 with K2, then IP⁻¹. Check each step in the Playground.",
            "s": f"Ciphertext = {c}.",
        }
    elif index == 5:
        k_val = 1 + secrets.randbelow(DQ_Q - 1)
        r_val = pow(DQ_G, k_val, DQ_P) % DQ_Q
        rec = {
            "q": f"DSS with p = {DQ_P}, q = {DQ_Q}, g = {DQ_G}. The signer picks k = {k_val}. Compute r.",
            "a": str(r_val),
            "h": "r = (gᵏ mod p) mod q.",
            "s": f"{DQ_G}^{k_val} mod {DQ_P} = {pow(DQ_G, k_val, DQ_P)}, then mod {DQ_Q} = {r_val}.",
        }
    else:
        raise CryptoError(f"Unknown challenge index: {index}")

    if len(_CHALLENGE_STORE) > 500:
        _CHALLENGE_STORE.clear()
    _CHALLENGE_STORE[token] = rec
    return {"token": token, "q": rec["q"], "h": rec["h"]}


def check_challenge(token: str, answer: str | None = None, reveal: bool = False) -> dict[str, Any]:
    rec = _CHALLENGE_STORE.get(token)
    if rec is None:
        raise CryptoError("Challenge expired. Click New values to generate another.")
    if reveal:
        return {"a": rec["a"], "s": rec["s"]}
    cleaned = re.sub(r"\s+", "", answer or "")
    correct = cleaned == rec["a"]
    return {"correct": correct, "s": rec["s"] if correct else ""}
