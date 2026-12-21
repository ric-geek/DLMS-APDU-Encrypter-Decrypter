# DLMS APDU Tool

A desktop application, command-line utility, and Python library for **DLMS/COSEM Security Suite 0** operations, supporting authenticated APDU encryption/decryption and HLS-GMAC authentication.

The included test vectors follow the **DLMS UA Green Book, Eighth Edition (Corrected)**, Tables 40 and 43.

## Features

- **Authenticated Encryption & Decryption**: Encrypt APDUs with a 12-byte authentication tag, or verify the tag and recover plaintext.
- **HLS-GMAC Authentication**: Compute or verify authentication tags for StoC/CtoS challenges (8 to 64 bytes).
- **Modern Desktop UI**: Built with PySide6 and styled with Material themes via `qt-material`.
- **Flexible Input Parsing**: Automatically ignores spaces, line breaks, colons (`:`), and hyphens (`-`) in hexadecimal inputs.
- **Built-in Test Vectors**: Quickly populate fields with official Green Book examples.
- **CLI & Python API**: Scriptable command-line interface (`dlmscli`) and clean programmatic API for automation and testing.

## Requirements

- **Python** >= 3.14
- [cryptography](https://pypi.org/project/cryptography/) >= 48
- [PySide6](https://pypi.org/project/PySide6/) == 6.12.0
- [qt-material](https://pypi.org/project/qt-material/) >= 2.17

## Installation & Setup

Project dependencies are managed with [`uv`](https://docs.astral.sh/uv/) via `pyproject.toml` and `uv.lock`, targeting the **system Python interpreter** (no `.venv` is created). When adding dependencies, use `uv add --no-sync`.

Install dependencies and register the package in editable mode:

```sh
uv export --no-emit-project --format requirements-txt | uv pip install --system -r -
uv pip install --system --no-deps -e .
```

## Usage

### Graphical Interface

Launch the PySide6 application:

```sh
python -m dlms_apdu_tool
```

(Or run the installed entry point `dlms-apdu-tool`.)

The interface is organized into two tabs:

- **Encrypt / Decrypt**: Encrypts a plaintext APDU and appends a 12-byte authentication tag, or verifies the tag and returns the decrypted APDU.
- **HLS-GMAC**: Computes or verifies the authentication tag for a StoC or CtoS challenge (8–64 bytes).

Shared fields include the **System Title** (8 bytes), **Frame Counter** (4 bytes), and both **AES-128 keys** (Encryption Key and Authentication Key).

- Click **Generate** to create a random 16-byte key.
- Select **File → Load Green Book example** to populate the active tab with the corresponding reference vector.
- Select **View → Theme** to switch the Material theme.

Whitespace, newlines, `:`, and `-` characters in pasted hexadecimal strings are ignored automatically.

### Command-Line Interface

All inputs and outputs are raw hexadecimal strings (no labels).

```text
dlmscli key
dlmscli encrypt <system_title> <frame_counter> <encryption_key> <authentication_key> <apdu>
dlmscli decrypt <system_title> <frame_counter> <encryption_key> <authentication_key> <ciphertext_and_tag>
dlmscli auth <system_title> <frame_counter> <encryption_key> <authentication_key> <challenge>
dlmscli verify-auth <system_title> <frame_counter> <encryption_key> <authentication_key> <challenge> <tag>
```

Options:

- `encrypt` and `decrypt` accept `--infile` in place of the final positional argument.
- `encrypt`, `decrypt`, and `auth` accept `--outfile` to write the output to a file.
- Input and output files contain plain hexadecimal text.
- `verify-auth` prints `valid` (exit code `0`) or `invalid` (exit code `1`).

#### Example (Green Book Table 40)

```sh
python -m dlms_apdu_tool.cli encrypt 4D4D4D0000BC614E 01234567 000102030405060708090A0B0C0D0E0F D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF C0010000080000010000FF0200
```

Expected output:

```text
411312ff935a47566827c467bc7d825c3be4a77c3fcc056b6b
```

### Python API

```python
from dlms_apdu_tool.crypto import (
    encrypt_apdu,
    decrypt_apdu,
    auth_apdu,
    verify_auth_apdu,
)
```

- All functions accept hexadecimal strings and return lowercase hexadecimal output.
- Malformed inputs raise `TypeError` or `ValueError`.
- Invalid decryption tags raise `cryptography.exceptions.InvalidTag`.
- `verify_auth_apdu` returns `True` if the tag matches, or `False` if it is well-formed but invalid.

## Security Considerations

- **Never reuse** the same `(System Title, Invocation Counter)` pair with the same encryption key.
- Store and handle encryption and authentication keys confidentially.

## Testing

Run the unit test suite:

```sh
python -m unittest discover -s tests
```

## License

Licensed under **GPL-3.0-only**. See [LICENSE](LICENSE) for details.
