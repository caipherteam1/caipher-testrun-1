'''
Place your encoding logic in the following function, ensuring not to cross double the size of the original message within your encoded message.
'''

# In a production environment, this key should be loaded from a secure environment variable or a key management system.
_KEY = b"SUPER_SECRET_KEY"

def encoder(message: str) -> bytes:
    """
    Encodes a string message using a symmetric XOR-based approach with a repeating key.
    This method ensures the encoded message is exactly the same size in bytes as the
    original UTF-8 encoded string.
    """
    message_bytes = message.encode('utf-8')
    # XOR each byte of the message with the corresponding byte of the repeating key
    encoded = bytes([b ^ _KEY[i % len(_KEY)] for i, b in enumerate(message_bytes)])
    return encoded

def decoder(encoded: bytes) -> str:
    """
    Decodes the bytes produced by the encoder function back into the original string.
    """
    # XORing twice with the same key restores the original bytes
    decoded_bytes = bytes([b ^ _KEY[i % len(_KEY)] for i, b in enumerate(encoded)])
    return decoded_bytes.decode('utf-8')
