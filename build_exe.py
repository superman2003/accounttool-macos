"""Build the native Windows executable or Apple Silicon macOS app."""

import sys
from pathlib import Path

import PyInstaller.__main__
from playwright._impl.__pyinstaller import get_hook_dirs


def main(name="AccountTool"):
    root = Path(__file__).resolve().parent
    if sys.platform == "darwin":
        platform_options = [
            "--onedir", "--target-architecture=arm64",
            "--osx-bundle-identifier=local.accounttool.desktop",
            "--icon=" + str(root / "assets" / "account_tool.png"),
            "--collect-all=keyring",
        ]
    else:
        icon = root / "assets" / "account_tool.ico"
        platform_options = ["--onefile", "--icon=" + str(icon), "--add-data=" + str(icon) + ";assets"]
    PyInstaller.__main__.run([
        str(root / "account_tool_gui.py"),
        "--name=" + name,
        "--windowed",
        *platform_options,
        "--noconfirm",
        "--clean",
        "--collect-all=curl_cffi",
        "--collect-all=customtkinter",
        "--additional-hooks-dir=" + get_hook_dirs()[0],
        "--distpath=" + str(root / "dist"),
        "--workpath=" + str(root / "build" / "work"),
        "--specpath=" + str(root / "build"),
    ])


if __name__ == "__main__":
    main()
