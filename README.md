# DLMS APDU Tool

Interfaccia PySide6 e riga di comando per la security suite 0 di DLMS/COSEM: cifratura autenticata degli APDU e autenticazione HLS-GMAC.

I vettori di prova sono quelli del Green Book, Eighth Edition corrected (tabelle 40 e 43).

## Requisiti

- Python 3.14
- [cryptography](https://pypi.org/project/cryptography/)
- [PySide6](https://pypi.org/project/PySide6/)
- [qt-material](https://pypi.org/project/qt-material/)

## Avvio

`pyproject.toml` e `uv.lock` li gestisce uv. Le dipendenze stanno nell'interprete di sistema, così il programma parte con `python`. Non viene creato un `.venv`: `uv add` va usato con `--no-sync`.

```sh
uv export --no-emit-project --format requirements-txt | uv pip install --system -r -
uv pip install --system --no-deps -e .
python -m dlms_apdu_tool
```

I test:

```sh
python -m unittest discover -s tests
```

L'interfaccia ha due schede.

- **Encrypt / Decrypt** cifra un APDU e accoda un tag di autenticazione da 12 byte, oppure verifica quel tag e restituisce l'APDU in chiaro.
- **HLS-GMAC** calcola o verifica il tag di una challenge (StoC o CtoS), lunga da 8 a 64 byte.

System title (8 byte), frame counter (4 byte) e le due chiavi AES-128 sono condivisi. I pulsanti **Generate** creano una chiave casuale da 16 byte. **File → Load Green Book example** compila i campi con il vettore della scheda aperta. Il tema Material si cambia da **View → Theme**.

Spazi, a capo, `:` e `-` negli esadecimali incollati vengono ignorati.

## Riga di comando

Tutti i valori sono esadecimali. L'output è esadecimale, senza etichette.

```text
dlmscli key
dlmscli encrypt <system_title> <frame_counter> <encryption_key> <authentication_key> <apdu>
dlmscli decrypt <system_title> <frame_counter> <encryption_key> <authentication_key> <ciphertext_and_tag>
dlmscli auth <system_title> <frame_counter> <encryption_key> <authentication_key> <challenge>
dlmscli verify-auth <system_title> <frame_counter> <encryption_key> <authentication_key> <challenge> <tag>
```

`encrypt` e `decrypt` accettano `--infile` al posto dell'ultimo argomento. `encrypt`, `decrypt` e `auth` accettano `--outfile`. I file contengono testo esadecimale.

`verify-auth` stampa `valid` con codice 0, oppure `invalid` con codice 1.

Esempio, Green Book tabella 40:

```sh
python -m dlms_apdu_tool.cli encrypt 4D4D4D0000BC614E 01234567 000102030405060708090A0B0C0D0E0F D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF C0010000080000010000FF0200
```

Output atteso:

```text
411312ff935a47566827c467bc7d825c3be4a77c3fcc056b6b
```

## API Python

```python
from dlms_apdu_tool.crypto import encrypt_apdu, decrypt_apdu, auth_apdu, verify_auth_apdu
```

Le funzioni accettano stringhe esadecimali. Cifratura e tag tornano esadecimale minuscolo. Un input malformato solleva `TypeError` o `ValueError`. Un tag di decifratura non valido solleva `cryptography.exceptions.InvalidTag`.

`verify_auth_apdu` torna `True` se il tag è valido e `False` se è ben formato ma non coincide.

## Sicurezza

Non riusare la stessa coppia system title e invocation counter con la stessa encryption key. Le chiavi restano segrete.

## Test

```sh
python -m unittest discover -s tests
```

## Licenza

GPL-3.0-only. Vedi `LICENSE`.
