"""DLMS/COSEM security suite 0 graphical application."""

__version__ = "0.1.0"


def main() -> int:
    from dlms_apdu_tool.gui import main as gui_main

    return gui_main()
