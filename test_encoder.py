from encoder import encoder, decoder

def test_encryption_program():
    test_cases = [
        "",
        "Hello World",
        "A" * 100,
        "Special characters: !@#$%^&*()_+",
        "Unicode characters: 🌈🚀🔥"
    ]

    for tc in test_cases:
        encoded = encoder(tc)

        # Check type
        assert isinstance(encoded, (bytes, int)), f"Expected bytes or int, got {type(encoded)}"

        # Check size constraint
        original_size = len(tc.encode('utf-8'))
        if isinstance(encoded, bytes):
            encoded_size = len(encoded)
        else:
            # Correctly calculate byte size for integers
            encoded_size = (encoded.bit_length() + 7) // 8 if encoded > 0 else 1

        print(f"Original size: {original_size}, Encoded size: {encoded_size}")
        assert encoded_size <= 2 * original_size, f"Size constraint violated for '{tc[:20]}...'"

        # Verify Round-trip (encode -> decode)
        decoded = decoder(encoded)
        assert decoded == tc, f"Round-trip failed for '{tc[:20]}...'. Expected '{tc}', got '{decoded}'"

    print("All basic encryption tests passed!")

def test_cli_functionality():
    import subprocess
    import base64

    password = "test_password_cli"
    message = "CLI testing message"

    # Test encode to base64
    cmd_encode = ["python3", "encoder.py", "encode", message, "-p", password, "-f", "base64"]
    result_encode = subprocess.run(cmd_encode, capture_output=True, text=True, check=True)
    encoded_b64 = result_encode.stdout.strip()

    assert len(encoded_b64) > 0
    # Check if it is valid base64
    base64.b64decode(encoded_b64)

    # Test decode from base64
    cmd_decode = ["python3", "encoder.py", "decode", encoded_b64, "-p", password, "-f", "base64"]
    result_decode = subprocess.run(cmd_decode, capture_output=True, text=True, check=True)
    decoded_message = result_decode.stdout.strip()

    assert decoded_message == message, f"CLI round-trip failed. Expected '{message}', got '{decoded_message}'"

    # Test encode to hex
    cmd_encode_hex = ["python3", "encoder.py", "encode", message, "-p", password, "-f", "hex"]
    result_encode_hex = subprocess.run(cmd_encode_hex, capture_output=True, text=True, check=True)
    encoded_hex = result_encode_hex.stdout.strip()

    # Test decode from hex
    cmd_decode_hex = ["python3", "encoder.py", "decode", encoded_hex, "-p", password, "-f", "hex"]
    result_decode_hex = subprocess.run(cmd_decode_hex, capture_output=True, text=True, check=True)
    decoded_message_hex = result_decode_hex.stdout.strip()

    assert decoded_message_hex == message, f"CLI hex round-trip failed. Expected '{message}', got '{decoded_message_hex}'"

    print("CLI functionality tests passed!")

if __name__ == "__main__":
    test_encryption_program()
    test_cli_functionality()
