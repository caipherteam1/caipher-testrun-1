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

    print("All tests passed!")

if __name__ == "__main__":
    test_encryption_program()
