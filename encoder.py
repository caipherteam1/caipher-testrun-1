import secrets
import base64

ROUNDS = 16

def _rol(x, n):
    """Circular bitwise left shift (rotate left)."""
    n &= 7
    return ((x << n) | (x >> (8 - n))) & 255

def _ror(x, n):
    """Circular bitwise right shift (rotate right)."""
    n &= 7
    return ((x >> n) | (x << (8 - n))) & 255

def _next_state(state):
    """Linear Congruential Generator (LCG) for deterministic state management."""
    return (state * 1664525 + 1013904223) & 0xFFFFFFFF

def _make_seed(password, nonce):
    """Generates an initial state from a password and a nonce."""
    state = nonce & 0xFFFFFFFF
    for ch in password:
        state ^= ord(ch)
        state = _next_state(state)
    return state

def _make_sbox(state):
    """Generates a substitution box and its inverse based on the current state."""
    sbox = list(range(256))
    for i in range(255, 0, -1):
        state = _next_state(state)
        j = state % (i + 1)
        sbox[i], sbox[j] = sbox[j], sbox[i]

    inverse = [0] * 256
    for i, v in enumerate(sbox):
        inverse[v] = i

    return sbox, inverse, state

def _make_permutation(length, state):
    """Generates a permutation array and its inverse for byte shuffling."""
    perm = list(range(length))
    for i in range(length - 1, 0, -1):
        state = _next_state(state)
        j = state % (i + 1)
        perm[i], perm[j] = perm[j], perm[i]

    inverse = [0] * length
    for i, v in enumerate(perm):
        inverse[v] = i

    return perm, inverse, state

def _get_round_keys(length, state):
    """Generates a sequence of keys for a cipher round."""
    keys = []
    for _ in range(length):
        state = _next_state(state)
        keys.append((state >> 16) & 255)
    return keys, state

def encoder(message: str, password: str = "default_password") -> bytes:
    """
    Encodes a string message using a custom 16-round block cipher.
    The output is a byte sequence containing a 4-byte nonce followed by the ciphered data.
    """
    data = bytearray(message.encode("utf-8"))
    if not data:
        return b""

    # Use secrets for cryptographically secure nonce generation
    nonce = secrets.randbits(32)
    state = _make_seed(password, nonce)

    for round_num in range(ROUNDS):
        sbox, _, state = _make_sbox(state)
        round_keys, state = _get_round_keys(len(data), state)
        perm, _, state = _make_permutation(len(data), state)

        # Substitution
        for i in range(len(data)):
            data[i] = sbox[data[i]]

        # Key mixing (addition, rotation, and XOR with neighbor key)
        for i in range(len(data)):
            data[i] = (data[i] + round_keys[i]) & 255
            rot = (round_keys[i] + i + round_num) & 7
            data[i] = _rol(data[i], rot)
            data[i] ^= round_keys[(i + 1) % len(round_keys)]

        # Neighbor mixing (prefix XOR)
        for i in range(1, len(data)):
            data[i] ^= data[i - 1]

        # Byte permutation
        data = bytearray(data[p] for p in perm)

    return nonce.to_bytes(4, "big") + bytes(data)

def decoder(encoded_data: bytes, password: str = "default_password") -> str:
    """
    Decodes the byte sequence produced by the encoder back into its original string message.
    """
    if not encoded_data:
        return ""

    nonce = int.from_bytes(encoded_data[:4], "big")
    data = bytearray(encoded_data[4:])
    state = _make_seed(password, nonce)

    # Pre-generate all round parameters to allow reversing in backwards order
    round_params = []
    temp_state = state
    for round_num in range(ROUNDS):
        _, sbox_inv, temp_state = _make_sbox(temp_state)
        keys, temp_state = _get_round_keys(len(data), temp_state)
        _, perm_inv, temp_state = _make_permutation(len(data), temp_state)
        round_params.append((sbox_inv, keys, perm_inv))

    # Reverse rounds from 15 down to 0
    for round_num in range(ROUNDS - 1, -1, -1):
        sbox_inv, keys, perm_inv = round_params[round_num]

        # Reverse byte permutation
        prev_data = bytearray(len(data))
        for i, p_inv in enumerate(perm_inv):
            prev_data[i] = data[p_inv]
        data = prev_data

        # Reverse neighbor mixing
        for i in range(len(data) - 1, 0, -1):
            data[i] ^= data[i - 1]

        # Reverse key mixing
        for i in range(len(data)):
            data[i] ^= keys[(i + 1) % len(keys)]
            rot = (keys[i] + i + round_num) & 7
            data[i] = _ror(data[i], rot)
            data[i] = (data[i] - keys[i]) & 255

        # Reverse substitution
        for i in range(len(data)):
            data[i] = sbox_inv[data[i]]

    return data.decode("utf-8")

if __name__ == "__main__":
    pwd = "my_password_123"
    msg = "Hello world! This is a test message."

    raw = encoder(msg, pwd)
    b64 = base64.b64encode(raw).decode("ascii")

    print("Original :", msg)
    print("Encrypted (B64):", b64)

    decoded = decoder(raw, pwd)
    print("Decoded  :", decoded)

    assert msg == decoded, "Decryption failed to restore original message!"
