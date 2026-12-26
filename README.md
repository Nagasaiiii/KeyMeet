# KeyMeet: A Diffie–Hellman Key Exchange Lab

Capstone project | M S Engineering College, Department of AI and ML

**Team:** Nagasai G · Vivek V Ron · Vivek Tubaki · Vishwanath Reddy

KeyMeet is a desktop app that shows how two people (Alice and Bob) agree on a secret key
over an open wire, one step at a time, and what an attacker (Eve) can and cannot do.

![Normal exchange](screenshots/1_normal_exchange.png)

## Run

```
python keymeet.py
```

Needs Python 3 with Tkinter (included with the Windows and macOS installers;
on Ubuntu run `sudo apt install python3-tk`). No other libraries.

## How to use

1. Press **Next step** four times (or **Run all**): secret keys, public keys, keys cross the wire, shared secret.
2. Edit p, g, a, b yourself, or use **Textbook example**, **Big prime** or **Random keys**.
   Leave a box empty to get a random value (g blank = auto-pick).
3. Choose **Eve**: *not there*, *listens only*, or *changes messages* (man-in-the-middle).
4. After the exchange, type a message and press **Encrypt and send**.
5. **Let Eve try to crack Alice's secret** brute-forces the discrete logarithm. It succeeds instantly for small p.

## How it works

- Public: prime `p`, generator `g`. Private: `a` (Alice), `b` (Bob).
- Alice sends `A = g^a mod p`, Bob sends `B = g^b mod p`.
- Alice computes `K = B^a mod p`, Bob computes `K = A^b mod p`. Both equal `g^(ab) mod p`.
- `K` is hashed with SHA-256 to make a 256-bit key used by a demo cipher.
- Security rests on the discrete logarithm problem. Plain Diffie–Hellman has no authentication,
  so a man-in-the-middle can break it; real systems sign the public keys.

## Files

| File | Purpose |
|------|---------|
| `keymeet.py` | Tkinter window, animation and buttons |
| `dhcore.py` | The maths: validation, keys, shared secret, SHA-256 key, demo cipher, attack, crack |
| `test_dhcore.py` | 10 unit tests |
| `screenshots/` | App screenshots for each scenario |

## Tests

```
python -m unittest test_dhcore -v
```

## Limitations

The message cipher is a demo (SHA-256 keystream XOR); real systems use AES with the derived key.
The demo primes are small; real systems use 2048-bit or larger primes or elliptic curves.
