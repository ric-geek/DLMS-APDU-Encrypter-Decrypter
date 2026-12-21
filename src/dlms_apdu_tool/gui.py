"""PySide6 interface for DLMS/COSEM security suite 0."""

from __future__ import annotations

import secrets
import sys
from pathlib import Path

from cryptography.exceptions import InvalidTag
from PySide6.QtCore import QSettings, Qt
from PySide6.QtGui import QActionGroup, QFont, QGuiApplication
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QPlainTextEdit,
    QPushButton,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)
from qt_material import apply_stylesheet

from dlms_apdu_tool._crypto import auth_apdu, decrypt_apdu, encrypt_apdu, verify_auth_apdu

GREEN_BOOK_ENCRYPT = {
    "system_title": "4D4D4D0000BC614E",
    "frame_counter": "01234567",
    "encryption_key": "000102030405060708090A0B0C0D0E0F",
    "authentication_key": "D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF",
    "apdu": "C0010000080000010000FF0200",
}
GREEN_BOOK_AUTH = {
    "system_title": "4D4D4D0000000001",
    "frame_counter": "00000001",
    "encryption_key": "000102030405060708090A0B0C0D0E0F",
    "authentication_key": "D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF",
    "challenge": "503677524A323146",
    "tag": "1A52FE7DD3E72748973C1E28",
}

THEMES = (
    ("Dark teal", "dark_teal.xml", False),
    ("Dark blue", "dark_blue.xml", False),
    ("Light blue", "light_blue.xml", True),
    ("Light teal", "light_teal.xml", True),
)

STYLE_EXTRA = {
    "density_scale": "-1",
    "font_family": "Segoe UI",
}

_SEPARATORS = " \t\r\n:-"


def normalize_hex(value: str) -> str:
    """Drop whitespace and separators that show up in pasted hex dumps."""
    return "".join(character for character in value if character not in _SEPARATORS)


def _hex_font() -> QFont:
    font = QFont("Consolas")
    font.setPointSize(12)
    font.setStyleHint(QFont.StyleHint.Monospace)
    return font


def _polish(widget: QWidget) -> None:
    widget.style().unpolish(widget)
    widget.style().polish(widget)
    widget.update()


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("DLMS APDU Tool")
        self.resize(980, 760)
        self.setMinimumSize(820, 640)

        self._settings = QSettings()
        self._themed_buttons: list[QPushButton] = []

        central = QWidget()
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(12)

        title = QLabel("DLMS APDU Tool")
        title_font = QFont("Segoe UI", 20)
        title_font.setWeight(QFont.Weight.DemiBold)
        title.setFont(title_font)
        subtitle = QLabel("Security suite 0 — authenticated encryption and HLS-GMAC")
        root.addWidget(title)
        root.addWidget(subtitle)

        root.addWidget(self._build_parameters())

        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_cipher_tab(), "Encrypt / Decrypt")
        self.tabs.addTab(self._build_auth_tab(), "HLS-GMAC")
        self.tabs.currentChanged.connect(self._clear_error)
        root.addWidget(self.tabs, stretch=1)

        self.error_label = QLabel()
        self.error_label.setWordWrap(True)
        self.error_label.hide()
        root.addWidget(self.error_label)

        self._build_menu()
        self._apply_saved_theme()
        self.statusBar().showMessage("Hexadecimal input. Spaces, colons and dashes are ignored.")

    def _build_menu(self) -> None:
        file_menu = self.menuBar().addMenu("File")
        example_action = file_menu.addAction("Load Green Book example")
        example_action.triggered.connect(self.load_example)
        file_menu.addSeparator()
        quit_action = file_menu.addAction("Quit")
        quit_action.triggered.connect(self.close)

        view_menu = self.menuBar().addMenu("View")
        theme_menu = QMenu("Theme", self)
        view_menu.addMenu(theme_menu)
        self._theme_group = QActionGroup(self)
        self._theme_group.setExclusive(True)
        saved = str(self._settings.value("theme", "dark_teal.xml"))
        for label, theme_name, invert in THEMES:
            action = theme_menu.addAction(label)
            action.setCheckable(True)
            action.setChecked(theme_name == saved)
            action.setData((theme_name, invert))
            action.triggered.connect(lambda checked=False, item=action: self._select_theme(item))
            self._theme_group.addAction(action)

    def _build_parameters(self) -> QGroupBox:
        box = QGroupBox("Security parameters")
        grid = QGridLayout(box)
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(8)

        self.system_title = self._hex_line("8 bytes, for example 4D4D4D0000BC614E")
        self.frame_counter = self._hex_line("4 bytes, for example 01234567")
        self.encryption_key = self._hex_line("16 bytes")
        self.authentication_key = self._hex_line("16 bytes")

        self.system_title_length = QLabel()
        self.frame_counter_length = QLabel()
        self.encryption_key_length = QLabel()
        self.authentication_key_length = QLabel()

        self.system_title.textChanged.connect(
            lambda: self._update_length(self.system_title, self.system_title_length, 8)
        )
        self.frame_counter.textChanged.connect(
            lambda: self._update_length(self.frame_counter, self.frame_counter_length, 4)
        )
        self.encryption_key.textChanged.connect(
            lambda: self._update_length(self.encryption_key, self.encryption_key_length, 16)
        )
        self.authentication_key.textChanged.connect(
            lambda: self._update_length(self.authentication_key, self.authentication_key_length, 16)
        )

        generate_encryption = self._button("Generate", self._generate_encryption_key, "success")
        generate_authentication = self._button("Generate", self._generate_authentication_key, "success")

        grid.addWidget(QLabel("System title"), 0, 0)
        grid.addWidget(self.system_title, 0, 1)
        grid.addWidget(self.system_title_length, 0, 2)
        grid.addWidget(QLabel("Frame counter"), 0, 3)
        grid.addWidget(self.frame_counter, 0, 4)
        grid.addWidget(self.frame_counter_length, 0, 5)

        grid.addWidget(QLabel("Encryption key"), 1, 0)
        grid.addWidget(self.encryption_key, 1, 1, 1, 3)
        grid.addWidget(self.encryption_key_length, 1, 4)
        grid.addWidget(generate_encryption, 1, 5)

        grid.addWidget(QLabel("Authentication key"), 2, 0)
        grid.addWidget(self.authentication_key, 2, 1, 1, 3)
        grid.addWidget(self.authentication_key_length, 2, 4)
        grid.addWidget(generate_authentication, 2, 5)

        grid.setColumnStretch(1, 3)
        grid.setColumnStretch(4, 2)
        self._update_length(self.system_title, self.system_title_length, 8)
        self._update_length(self.frame_counter, self.frame_counter_length, 4)
        self._update_length(self.encryption_key, self.encryption_key_length, 16)
        self._update_length(self.authentication_key, self.authentication_key_length, 16)
        return box

    def _build_cipher_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(12, 12, 12, 12)

        input_box = QGroupBox("APDU")
        input_layout = QVBoxLayout(input_box)
        hint = QLabel("Plaintext to encrypt, or ciphertext followed by the 12-byte tag to decrypt.")
        hint.setWordWrap(True)
        self.apdu_input = QPlainTextEdit()
        self.apdu_input.setFont(_hex_font())
        self.apdu_input.setPlaceholderText("C0010000080000010000FF0200")
        self.apdu_length = QLabel()
        self.apdu_input.textChanged.connect(self._update_apdu_length)
        input_layout.addWidget(hint)
        input_layout.addWidget(self.apdu_input)
        input_layout.addWidget(self.apdu_length)

        actions = QHBoxLayout()
        actions.addWidget(self._button("Encrypt", self.encrypt, "success"))
        actions.addWidget(self._button("Decrypt", self.decrypt, "primary"))
        actions.addWidget(self._button("Open…", self.open_apdu))
        actions.addStretch(1)
        actions.addWidget(self._button("Copy result", self.copy_cipher_result))
        actions.addWidget(self._button("Save…", self.save_cipher_result))

        result_box = QGroupBox("Result")
        result_layout = QVBoxLayout(result_box)
        self.cipher_result = QPlainTextEdit()
        self.cipher_result.setFont(_hex_font())
        self.cipher_result.setReadOnly(True)
        self.cipher_detail = QLabel("Ciphertext and the 12-byte tag are shown together.")
        self.cipher_detail.setWordWrap(True)
        result_layout.addWidget(self.cipher_result)
        result_layout.addWidget(self.cipher_detail)

        layout.addWidget(input_box, stretch=1)
        layout.addLayout(actions)
        layout.addWidget(result_box, stretch=1)
        self._update_apdu_length()
        return page

    def _build_auth_tab(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(12, 12, 12, 12)

        form_box = QGroupBox("Challenge")
        form = QFormLayout(form_box)
        self.challenge = self._hex_line("8 to 64 bytes, StoC or CtoS")
        self.challenge_length = QLabel()
        self.challenge.textChanged.connect(
            lambda: self._update_length(self.challenge, self.challenge_length, None)
        )
        challenge_row = QHBoxLayout()
        challenge_row.addWidget(self.challenge, stretch=1)
        challenge_row.addWidget(self.challenge_length)
        challenge_host = QWidget()
        challenge_host.setLayout(challenge_row)
        form.addRow("Challenge", challenge_host)

        self.auth_tag = self._hex_line("12-byte HLS-GMAC tag")
        self.auth_tag_length = QLabel()
        self.auth_tag.textChanged.connect(lambda: self._update_length(self.auth_tag, self.auth_tag_length, 12))
        tag_row = QHBoxLayout()
        tag_row.addWidget(self.auth_tag, stretch=1)
        tag_row.addWidget(self.auth_tag_length)
        tag_host = QWidget()
        tag_host.setLayout(tag_row)
        form.addRow("Tag", tag_host)
        self._update_length(self.challenge, self.challenge_length, None)
        self._update_length(self.auth_tag, self.auth_tag_length, 12)

        actions = QHBoxLayout()
        actions.addWidget(self._button("Compute tag", self.compute_tag, "success"))
        actions.addWidget(self._button("Verify tag", self.verify_tag, "primary"))
        actions.addWidget(self._button("Open challenge…", self.open_challenge))
        actions.addStretch(1)
        actions.addWidget(self._button("Copy tag", self.copy_tag))
        actions.addWidget(self._button("Save tag…", self.save_tag))

        verdict_box = QGroupBox("Verification")
        verdict_layout = QVBoxLayout(verdict_box)
        self.verdict = QLabel("Compute a tag, or paste one and verify it.")
        self.verdict.setWordWrap(True)
        verdict_font = QFont("Segoe UI", 14)
        verdict_font.setWeight(QFont.Weight.DemiBold)
        self.verdict.setFont(verdict_font)
        self.verdict.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        verdict_layout.addWidget(self.verdict)

        separator = QFrame()
        separator.setFrameShape(QFrame.Shape.HLine)
        separator.setFrameShadow(QFrame.Shadow.Sunken)

        layout.addWidget(form_box)
        layout.addLayout(actions)
        layout.addWidget(separator)
        layout.addWidget(verdict_box)
        layout.addStretch(1)
        return page

    def _hex_line(self, placeholder: str) -> QLineEdit:
        edit = QLineEdit()
        edit.setFont(_hex_font())
        edit.setPlaceholderText(placeholder)
        edit.setClearButtonEnabled(True)
        return edit

    def _button(self, text: str, slot, kind: str | None = None) -> QPushButton:
        button = QPushButton(text)
        button.clicked.connect(slot)
        if kind:
            button.setProperty("class", kind)
            self._themed_buttons.append(button)
        return button

    def _update_length(self, edit: QLineEdit, label: QLabel, expected: int | None) -> None:
        label.setText(self._length_text(edit.text(), expected))

    def _update_apdu_length(self) -> None:
        text = normalize_hex(self.apdu_input.toPlainText())
        if not text:
            self.apdu_length.setText("Empty")
            return
        if len(text) % 2 or any(character not in "0123456789abcdefABCDEF" for character in text):
            self.apdu_length.setText("Invalid hexadecimal")
            return
        self.apdu_length.setText(f"{len(text) // 2} bytes")

    def _length_text(self, value: str, expected: int | None) -> str:
        text = normalize_hex(value)
        if not text:
            return "Empty" if expected is None else f"0 / {expected} bytes"
        if len(text) % 2 or any(character not in "0123456789abcdefABCDEF" for character in text):
            return "Invalid hex"
        size = len(text) // 2
        if expected is None:
            return f"{size} bytes"
        return f"{size} / {expected} bytes"

    def _parameters(self) -> tuple[str, str, str, str]:
        return (
            normalize_hex(self.system_title.text()),
            normalize_hex(self.frame_counter.text()),
            normalize_hex(self.encryption_key.text()),
            normalize_hex(self.authentication_key.text()),
        )

    def _clear_error(self, *_args) -> None:
        self.error_label.clear()
        self.error_label.hide()

    def _show_error(self, message: str) -> None:
        self.error_label.setText(message)
        self.error_label.setStyleSheet("color: #ff8a80; font-weight: 600;")
        self.error_label.show()
        self.statusBar().showMessage(message)

    def _show_status(self, message: str) -> None:
        self._clear_error()
        self.statusBar().showMessage(message)

    def _guard(self, action):
        try:
            action()
        except InvalidTag:
            self._show_error("Invalid authentication tag.")
        except (TypeError, ValueError) as exc:
            self._show_error(str(exc))

    def _generate_encryption_key(self) -> None:
        self.encryption_key.setText(secrets.token_hex(16).upper())
        self._show_status("Generated a random 16-byte encryption key.")

    def _generate_authentication_key(self) -> None:
        self.authentication_key.setText(secrets.token_hex(16).upper())
        self._show_status("Generated a random 16-byte authentication key.")

    def load_example(self) -> None:
        if self.tabs.currentIndex() == 0:
            sample = GREEN_BOOK_ENCRYPT
            self.apdu_input.setPlainText(sample["apdu"])
            self.cipher_result.clear()
            self.cipher_detail.setText("Green Book table 40 is loaded. Encrypt to check the vector.")
        else:
            sample = GREEN_BOOK_AUTH
            self.challenge.setText(sample["challenge"])
            self.auth_tag.setText(sample["tag"])
            self._set_verdict("Green Book table 43 client vector is loaded.", "neutral")
        self.system_title.setText(sample["system_title"])
        self.frame_counter.setText(sample["frame_counter"])
        self.encryption_key.setText(sample["encryption_key"])
        self.authentication_key.setText(sample["authentication_key"])
        self._show_status("Loaded a Green Book example.")

    def encrypt(self) -> None:
        def run() -> None:
            result = encrypt_apdu(*self._parameters(), normalize_hex(self.apdu_input.toPlainText())).upper()
            self._present_cipher(result, encrypted=True)

        self._guard(run)

    def decrypt(self) -> None:
        def run() -> None:
            result = decrypt_apdu(*self._parameters(), normalize_hex(self.apdu_input.toPlainText())).upper()
            self._present_cipher(result, encrypted=False)

        self._guard(run)

    def _present_cipher(self, result: str, encrypted: bool) -> None:
        self.cipher_result.setPlainText(result)
        if encrypted:
            tag = result[-24:]
            ciphertext = result[:-24]
            self.cipher_detail.setText(
                f"Ciphertext {len(ciphertext) // 2} bytes, tag 12 bytes: {tag}"
            )
            self._show_status("Encrypted.")
        else:
            self.cipher_detail.setText(f"Plaintext APDU, {len(result) // 2} bytes. The tag was valid.")
            self._show_status("Decrypted.")

    def compute_tag(self) -> None:
        def run() -> None:
            tag = auth_apdu(*self._parameters(), normalize_hex(self.challenge.text())).upper()
            self.auth_tag.setText(tag)
            self._set_verdict(f"HLS-GMAC tag: {tag}", "neutral")
            self._show_status("Tag computed.")

        self._guard(run)

    def verify_tag(self) -> None:
        def run() -> None:
            valid = verify_auth_apdu(
                *self._parameters(),
                normalize_hex(self.challenge.text()),
                normalize_hex(self.auth_tag.text()),
            )
            if valid:
                self._set_verdict("Valid tag.", "valid")
                self._show_status("Tag is valid.")
            else:
                self._set_verdict("Invalid tag.", "invalid")
                self._show_status("Tag is invalid.")

        self._guard(run)

    def _set_verdict(self, text: str, state: str) -> None:
        colors = {"valid": "#69f0ae", "invalid": "#ff8a80", "neutral": ""}
        color = colors[state]
        self.verdict.setText(text)
        self.verdict.setStyleSheet(f"color: {color};" if color else "")

    def open_apdu(self) -> None:
        path = self._pick_open()
        if path is None:
            return
        try:
            self.apdu_input.setPlainText(path.read_text(encoding="utf-8").strip())
        except OSError as exc:
            self._show_error(str(exc))
            return
        self._show_status(f"Loaded {path.name}.")

    def open_challenge(self) -> None:
        path = self._pick_open()
        if path is None:
            return
        try:
            self.challenge.setText(path.read_text(encoding="utf-8").strip())
        except OSError as exc:
            self._show_error(str(exc))
            return
        self._show_status(f"Loaded {path.name}.")

    def save_cipher_result(self) -> None:
        self._save_text(self.cipher_result.toPlainText())

    def save_tag(self) -> None:
        self._save_text(normalize_hex(self.auth_tag.text()))

    def copy_cipher_result(self) -> None:
        self._copy(self.cipher_result.toPlainText(), "Result copied.")

    def copy_tag(self) -> None:
        self._copy(normalize_hex(self.auth_tag.text()), "Tag copied.")

    def _copy(self, value: str, message: str) -> None:
        text = normalize_hex(value)
        if not text:
            self._show_error("Nothing to copy.")
            return
        QGuiApplication.clipboard().setText(text)
        self._show_status(message)

    def _save_text(self, value: str) -> None:
        text = normalize_hex(value)
        if not text:
            self._show_error("Nothing to save.")
            return
        path, _selected = QFileDialog.getSaveFileName(self, "Save hexadecimal", "", "Text files (*.txt);;All files (*)")
        if not path:
            return
        try:
            Path(path).write_text(text.lower() + "\n", encoding="utf-8")
        except OSError as exc:
            self._show_error(str(exc))
            return
        self._show_status(f"Saved {Path(path).name}.")

    def _pick_open(self) -> Path | None:
        path, _selected = QFileDialog.getOpenFileName(self, "Open hexadecimal", "", "Text files (*.txt);;All files (*)")
        if not path:
            return None
        return Path(path)

    def _select_theme(self, action) -> None:
        theme_name, invert = action.data()
        self.apply_theme(theme_name, invert)
        self._settings.setValue("theme", theme_name)

    def _apply_saved_theme(self) -> None:
        saved = str(self._settings.value("theme", "dark_teal.xml"))
        for _label, theme_name, invert in THEMES:
            if theme_name == saved:
                self.apply_theme(theme_name, invert)
                return
        self.apply_theme("dark_teal.xml", False)

    def apply_theme(self, theme_name: str, invert_secondary: bool) -> None:
        apply_stylesheet(
            QApplication.instance(),
            theme=theme_name,
            invert_secondary=invert_secondary,
            extra=STYLE_EXTRA,
        )
        for button in self._themed_buttons:
            _polish(button)


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName("DLMS APDU Tool")
    app.setOrganizationName("DLMS")
    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
