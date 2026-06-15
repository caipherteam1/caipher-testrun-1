# Decrypting Data from Wireshark

To decrypt messages captured in Wireshark that were encrypted using `encoder.py`, follow these steps:

## 1. Locate Relevant HTTP POST Packets

Open your capture file in Wireshark and use the following display filter to show only HTTP POST requests:

```
http.request.method == "POST"
```

If you know the specific endpoint or host, you can further refine the search:

```
http.request.method == "POST" && http.host == "example.com"
```

## 2. Identify and Extract the Payload

1.  Select a POST packet from the list.
2.  In the **Packet Details** pane, expand the **Hypertext Transfer Protocol** section.
3.  Look for the body of the request. It might be under "File Data" or "JavaScript Object Notation" if it's a JSON payload.
4.  The payload is likely Base64 encoded or in raw Hex format.

### How to Extract:
- **Base64:** Right-click on the data field -> **Copy** -> **...as Printable Text**.
- **Hex:** Right-click on the data field -> **Copy** -> **...as a Hex Stream**.

## 3. Decrypt using the CLI

Use the updated `encoder.py` script to decrypt the extracted data.

### Decrypting Base64 Data:
```bash
python3 encoder.py decode "YOUR_BASE64_DATA" -p "YOUR_PASSWORD" -f base64
```

### Decrypting Hex Data:
```bash
python3 encoder.py decode "YOUR_HEX_DATA" -p "YOUR_PASSWORD" -f hex
```

### Parameters:
- `mode`: Use `decode`.
- `data`: The data you copied from Wireshark.
- `-p` / `--password`: The password used for encryption (defaults to `default_password`).
- `-f` / `--format`: The format of the input data (`base64` or `hex`).
