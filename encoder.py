import random
import base64

ROUNDS = 16

def rol(x, n):
    n &= 7
    return ((x << n) | (x >> (8 - n))) & 255

def ror(x, n):
    n &= 7
    return ((x >> n) | (x << (8 - n))) & 255

def next_state(state):
    return (state * 1664525 + 1013904223) & 0xFFFFFFFF

def make_seed(password, nonce):
    state = nonce & 0xFFFFFFFF

    for ch in password:
        state ^= ord(ch)
        state = next_state(state)

    return state

def make_sbox(state):
    sbox = list(range(256))

    for i in range(255, 0, -1):
        state = next_state(state)
        j = state % (i + 1)

        sbox[i], sbox[j] = sbox[j], sbox[i]

    inverse = [0] * 256

    for i, v in enumerate(sbox):
        inverse[v] = i

    return sbox, inverse, state

def make_perm(length, state):
    perm = list(range(length))

    for i in range(length - 1, 0, -1):
        state = next_state(state)
        j = state % (i + 1)

        perm[i], perm[j] = perm[j], perm[i]

    inverse = [0] * length

    for i, v in enumerate(perm):
        inverse[v] = i

    return perm, inverse, state

def get_round_keys(length, state):
    keys = []

    for _ in range(length):
        state = next_state(state)
        keys.append((state >> 16) & 255)

    return keys, state

def encoder(message: str, password: str = "default_password") -> bytes:
    data = bytearray(message.encode("utf-8"))

    if len(data) == 0:
        return b""

    nonce = random.getrandbits(32)

    state = make_seed(password, nonce)

    for round_num in range(ROUNDS):

        sbox, _, state = make_sbox(state)
        keys, state = get_round_keys(len(data), state)
        perm, _, state = make_perm(len(data), state)

        # substitution
        for i in range(len(data)):
            data[i] = sbox[data[i]]

        # key mixing
        for i in range(len(data)):
            data[i] = (data[i] + keys[i]) & 255

            rot = (keys[i] + i + round_num) & 7
            data[i] = rol(data[i], rot)

            data[i] ^= keys[(i + 1) % len(keys)]

        # neighbor mixing
        for i in range(1, len(data)):
            data[i] ^= data[i - 1]

        # permutation
        data = bytearray(data[p] for p in perm)

    raw = nonce.to_bytes(4, "big") + bytes(data)
    return raw

def decoder(encoded_data: bytes, password: str = "default_password") -> str:
    if len(encoded_data) == 0:
        return ""

    nonce = int.from_bytes(encoded_data[:4], "big")
    data = bytearray(encoded_data[4:])

    state = make_seed(password, nonce)

    # Pre-generate all round parameters because they depend on the state in forward order
    round_params = []
    temp_state = state
    for round_num in range(ROUNDS):
        sbox, sbox_inv, temp_state = make_sbox(temp_state)
        keys, temp_state = get_round_keys(len(data), temp_state)
        perm, perm_inv, temp_state = make_perm(len(data), temp_state)
        round_params.append((sbox_inv, keys, perm_inv))

    for round_num in range(ROUNDS - 1, -1, -1):
        sbox_inv, keys, perm_inv = round_params[round_num]

        # reverse permutation
        prev_data = bytearray(len(data))
        for i, p_inv in enumerate(perm_inv):
            prev_data[i] = data[p_inv]
        data = prev_data

        # reverse neighbor mixing
        for i in range(len(data) - 1, 0, -1):
            data[i] ^= data[i - 1]

        # reverse key mixing
        for i in range(len(data)):
            data[i] ^= keys[(i + 1) % len(keys)]
            rot = (keys[i] + i + round_num) & 7
            data[i] = ror(data[i], rot)
            data[i] = (data[i] - keys[i]) & 255

        # reverse substitution
        for i in range(len(data)):
            data[i] = sbox_inv[data[i]]

    return data.decode("utf-8")

def encrypt(text, password):
    raw = encoder(text, password)
    return base64.b64encode(raw).decode("ascii")

def decrypt(encrypted_text, password):
    raw = base64.b64decode(encrypted_text)
    return decoder(raw, password)

if __name__ == "__main__":
    password = "my_password_123"
    message = "Hello world! This is a test message."

    encrypted = encrypt(message, password)

    print("Original :", message)
    print("Encrypted:", encrypted)

    decrypted = decrypt(encrypted, password)
    print("Decrypted:", decrypted)
