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
    import argparse
    import sys

    parser = argparse.ArgumentParser(description="Custom Cipher Encoder/Decoder")
    parser.add_argument("mode", choices=["encode", "decode"], help="Operation mode")
    parser.add_argument("data", help="Data to process")
    parser.add_argument("-p", "--password", default="default_password", help="Cipher password")
    parser.add_argument("-f", "--format", choices=["text", "base64", "hex"], default="text",
                        help="Input format for 'decode' or output format for 'encode'")

    args = parser.parse_args()

    try:
        if args.mode == "encode":
            result_bytes = encoder(args.data, args.password)
            if args.format == "base64":
                print(base64.b64encode(result_bytes).decode("ascii"))
            elif args.format == "hex":
                print(result_bytes.hex())
            else:
                # Default to base64 if text format is requested for binary output
                print(base64.b64encode(result_bytes).decode("ascii"))
        else:
            if args.format == "base64":
                input_bytes = base64.b64decode(args.data)
            elif args.format == "hex":
                input_bytes = bytes.fromhex(args.data)
            else:
                # Attempt to decode as base64 if format is text
                try:
                    input_bytes = base64.b64decode(args.data)
                except Exception:
                    input_bytes = args.data.encode("utf-8")

            result_text = decoder(input_bytes, args.password)
            print(result_text)
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)
