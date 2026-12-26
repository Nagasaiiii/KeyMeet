"""
dhcore.py - the maths behind KeyMeet (no GUI code in here).

Words:  p, g = public numbers        a, b = private keys
        A = g^a mod p, B = g^b mod p = public keys
        K = shared secret = B^a mod p = A^b mod p
"""

import hashlib
import secrets

BIG_P = 2147483647          # 2^31 - 1 (prime)
BIG_G = 7                   # a primitive root of BIG_P
MAX_P = 10 ** 12            # keeps the simple prime test fast


def is_prime(n):
    if n < 2:
        return False
    d = 2
    while d * d <= n:
        if n % d == 0:
            return False
        d += 1
    return True


def prime_factors(n):
    found, d = set(), 2
    while d * d <= n:
        while n % d == 0:
            found.add(d)
            n //= d
        d += 1
    if n > 1:
        found.add(n)
    return found


def is_primitive_root(g, p):
    """g is a primitive root of p if g^((p-1)/q) mod p is never 1 for primes q | p-1."""
    return all(pow(g, (p - 1) // q, p) != 1 for q in prime_factors(p - 1))


def find_generator(p):
    return next(g for g in range(2, p) if is_primitive_root(g, p))


def check_numbers(p, g, a, b):
    """Raise ValueError (with a friendly message) if the inputs are unusable."""
    if p < 5 or p > MAX_P:
        raise ValueError(f"p must be a prime between 5 and {MAX_P:,}.")
    if not is_prime(p):
        raise ValueError(f"{p} is not a prime number.")
    if not (2 <= g <= p - 2) or not is_primitive_root(g, p):
        raise ValueError(f"g = {g} is not a primitive root of {p}.")
    for name, k in (("a", a), ("b", b)):
        if not 2 <= k <= p - 2:
            raise ValueError(f"{name} must be between 2 and {p - 2}.")


def random_key(p):
    return secrets.randbelow(p - 3) + 2


def session_key(secret):
    """256-bit key made from the shared number with SHA-256."""
    return hashlib.sha256(str(secret).encode()).digest()


def scramble(data, key):
    """Demo cipher: XOR with a SHA-256 keystream. Same call encrypts and decrypts.
    (Real systems use AES with the key.)"""
    stream, block = b"", key
    while len(stream) < len(data):
        block = hashlib.sha256(block).digest()
        stream += block
    return bytes(x ^ y for x, y in zip(data, stream))


def encrypt(text, secret):
    return scramble(text.encode("utf-8"), session_key(secret)).hex()


def decrypt(cipher_hex, secret):
    """Returns the text; with a wrong secret you get unreadable characters."""
    raw = scramble(bytes.fromhex(cipher_hex), session_key(secret))
    return raw.decode("utf-8", errors="replace")


def run(p, g, a, b, eve=None):
    """
    Whole exchange. If `eve` (Eve's private key) is given, she swaps both public keys
    for her own E = g^eve mod p (man-in-the-middle).
    """
    check_numbers(p, g, a, b)
    A, B = pow(g, a, p), pow(g, b, p)
    out = {"p": p, "g": g, "a": a, "b": b, "A": A, "B": B, "eve": eve}
    if eve is None:
        out["alice_K"] = pow(B, a, p)
        out["bob_K"] = pow(A, b, p)
    else:
        E = pow(g, eve, p)
        out["E"] = E
        out["alice_K"] = pow(E, a, p)
        out["bob_K"] = pow(E, b, p)
        out["eve_with_alice"] = pow(A, eve, p)
        out["eve_with_bob"] = pow(B, eve, p)
    out["same"] = out["alice_K"] == out["bob_K"]
    return out


def crack(g, public, p, max_tries=5_000_000):
    """Eve's brute force: try a = 1, 2, 3 ... until g^a mod p equals `public`."""
    x = 1
    for a in range(1, min(p, max_tries) + 1):
        x = (x * g) % p
        if x == public:
            return a
    return None
