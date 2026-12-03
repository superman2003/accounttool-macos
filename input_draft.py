"""Store input drafts with Windows DPAPI or the macOS Keychain."""

import base64
import json
import sys

if sys.platform != "darwin":
    import pywintypes
    import win32crypt

from protocol_common import atomic_write


CRYPTPROTECT_UI_FORBIDDEN = 1
KEYCHAIN_SERVICE = "AccountTool input draft"


class DraftError(Exception):
    pass


def load_draft(path):
    if sys.platform == "darwin":
        plaintext = keychain_draft(path, "get_password")
        if plaintext is None:
            return {}
        try:
            return decode_draft(plaintext)
        except ValueError as error:
            raise DraftError("无法读取 macOS 钥匙串中的输入草稿。") from error
    try:
        encoded = path.read_bytes()
    except FileNotFoundError:
        return {}
    try:
        _, plaintext = win32crypt.CryptUnprotectData(
            base64.b64decode(encoded, validate=True), None, None, None, CRYPTPROTECT_UI_FORBIDDEN,
        )
        return decode_draft(plaintext)
    except (ValueError, pywintypes.error) as error:
        raise DraftError("无法读取此 Windows 用户下的输入草稿。") from error


def decode_draft(plaintext):
    draft = json.loads(plaintext)
    if not isinstance(draft, dict) or not isinstance(draft.get("fields"), dict):
        raise ValueError("invalid draft format")
    return draft


def keychain_draft(path, action, *args):
    from keyring.backends.macOS import Keyring
    from keyring.errors import KeyringError

    keyring = Keyring()
    account = str(path.resolve())
    try:
        if action == "delete_password" and keyring.get_password(KEYCHAIN_SERVICE, account) is None:
            return None
        return getattr(keyring, action)(KEYCHAIN_SERVICE, account, *args)
    except (KeyringError, OSError) as error:
        raise DraftError("无法访问 macOS 钥匙串中的输入草稿。") from error


def delete_draft(path):
    if sys.platform == "darwin":
        keychain_draft(path, "delete_password")
    else:
        path.unlink(missing_ok=True)


def save_draft(path, draft):
    plaintext = json.dumps(draft, ensure_ascii=False)
    if sys.platform == "darwin":
        keychain_draft(path, "set_password", plaintext)
        return
    try:
        ciphertext = win32crypt.CryptProtectData(
            plaintext.encode("utf-8"), "Account Tool input draft", None, None, None, CRYPTPROTECT_UI_FORBIDDEN,
        )
    except pywintypes.error as error:
        raise DraftError("Windows 无法加密输入草稿。") from error
    atomic_write(path, base64.b64encode(ciphertext).decode("ascii"))
