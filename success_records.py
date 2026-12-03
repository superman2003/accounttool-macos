"""Normalize saved credential records and migrate their existing local copies."""

import json
import os
import re
from contextlib import ExitStack

from protocol_common import atomic_write, exclusive_run


EMAIL = re.compile(r"[^\s@]+@(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,63}")
BACKUP_SUFFIX = ".before-four-hyphens.bak"


def normalize_result_line(line, email=None):
    if not isinstance(line, str) or not line:
        return line
    if email is None:
        candidates = [line[:match.start()] for match in re.finditer("-", line) if EMAIL.fullmatch(line[:match.start()])]
        if len(candidates) != 1:
            return line
        email = candidates[0]
    if not isinstance(email, str) or not line.startswith(email + "-"):
        return line
    remainder = line[len(email):]
    if remainder.startswith("----"):
        password, separator, secret = remainder[4:].rpartition("----")
        if separator and password and secret and "-" not in secret:
            return line
    password, separator, secret = remainder[1:].rpartition("-")
    if not separator or not password or not secret:
        return line
    return "----".join((email, password, secret))


def normalize_success_text(text, emails=()):
    converted = []
    for line in text.splitlines(keepends=True):
        value = line.rstrip("\r\n")
        ending = line[len(value):]
        matches = [email for email in emails if value.startswith(email + "-")]
        email = matches[0] if len(matches) == 1 else None
        converted.append(normalize_result_line(value, email) + ending)
    return "".join(converted)


def migrate_success_records(root):
    modified_files = 0
    modified_records = 0
    emails = set()
    with ExitStack() as locks:
        for path in (root / ".protocol.lock", root / ".browser.lock", root / "success.txt.lock"):
            locks.enter_context(exclusive_run(path))
        for directory in ("state", "batches"):
            for path in sorted((root / directory).glob("*.json")):
                data = json.loads(path.read_text(encoding="utf-8-sig"))
                if not isinstance(data, dict):
                    continue
                replacements = 0
                if directory == "state":
                    rows = (data,)
                    email_field = "target_email"
                    result_fields = ("result_line", "current_credentials")
                else:
                    rows = data.get("rows", [])
                    email_field = "target"
                    result_fields = ("result",)
                for row in rows:
                    if not isinstance(row, dict):
                        continue
                    email = row.get(email_field)
                    if isinstance(email, str) and email:
                        emails.add(email)
                    for field in result_fields:
                        previous = row.get(field)
                        converted = normalize_result_line(previous, email)
                        if converted != previous:
                            row[field] = converted
                            replacements += 1
                if replacements:
                    replace_with_backup(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
                    modified_files += 1
                    modified_records += replacements
        path = root / "success.txt"
        if path.exists():
            previous = path.read_text(encoding="utf-8-sig")
            converted = normalize_success_text(previous, emails)
            if previous != converted:
                replace_with_backup(path, converted)
                modified_files += 1
                modified_records += sum(old != new for old, new in zip(previous.splitlines(), converted.splitlines(), strict=True))
    return modified_files, modified_records


def replace_with_backup(path, text):
    backup = path.with_name(path.name + BACKUP_SUFFIX)
    if not backup.exists():
        temporary = backup.with_name(backup.name + ".tmp")
        try:
            with temporary.open("wb") as output:
                output.write(path.read_bytes())
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, backup)
        finally:
            temporary.unlink(missing_ok=True)
    atomic_write(path, text)
