"""Parse separately pasted account and destination lists in their original order."""

from urllib.parse import urlsplit

from protocol_common import OperationError, normalize_secret, split_account_fields


def parse_account_list(account_text):
    account_lines = [
        (number, line) for number, line in enumerate(account_text.lstrip("\ufeff").splitlines(), 1)
        if line.strip()
    ]
    if not account_lines:
        raise OperationError("请粘贴原账号列表。")
    accounts = []
    accounts_seen = set()
    for account_line, account_row in account_lines:
        try:
            email, password, secret = split_account_fields(account_row)
        except OperationError as error:
            raise OperationError(f"原账号第 {account_line} 行格式错误，应为 邮箱----密码----2FA密钥。") from error
        email = email.strip().lower()
        if "@" not in email or not password or not secret.strip():
            raise OperationError(f"原账号第 {account_line} 行缺少有效邮箱、密码或 2FA 密钥。")
        try:
            secret = normalize_secret(secret)
        except OperationError as error:
            raise OperationError(f"原账号第 {account_line} 行的 2FA 密钥格式错误。") from error
        if email in accounts_seen:
            raise OperationError(f"原账号第 {account_line} 行与前面的账号重复。")
        accounts_seen.add(email)
        accounts.append({"email": email, "password": password, "totp_secret": secret, "source_line": account_line})
    return accounts


def parse_target_list(target_text):
    target_lines = [
        (number, line) for number, line in enumerate(target_text.lstrip("\ufeff").splitlines(), 1)
        if line.strip()
    ]
    if not target_lines:
        raise OperationError("请粘贴目的邮箱列表。")
    targets = []
    targets_seen = set()
    for target_line, target_row in target_lines:
        destination = target_row.strip().split("----", 1)
        if len(destination) != 2:
            raise OperationError(f"目的邮箱第 {target_line} 行格式错误，应为 邮箱----接码API。")
        target_email, code_api = (part.strip() for part in destination)
        target_email = target_email.lower()
        try:
            address = urlsplit(code_api)
            valid_api = address.scheme in ("http", "https") and bool(address.hostname)
        except ValueError:
            valid_api = False
        if "@" not in target_email or not valid_api:
            raise OperationError(f"目的邮箱第 {target_line} 行缺少有效邮箱或完整的 HTTP 接码 API 地址。")
        if target_email in targets_seen:
            raise OperationError(f"目的邮箱第 {target_line} 行与前面的目的邮箱重复。")
        targets_seen.add(target_email)
        targets.append({"email": target_email, "code_api": code_api, "source_line": target_line})
    return targets


def parse_batch_lists(account_text, target_text):
    """Keep the original positional parser available to existing callers."""
    accounts = parse_account_list(account_text)
    targets = parse_target_list(target_text)
    if len(accounts) != len(targets):
        raise OperationError(f"原账号 {len(accounts)} 条，目的邮箱 {len(targets)} 条。请补齐为相同条数后配对。")
    tasks = []
    accounts_seen = {account["email"] for account in accounts}
    for account, target in zip(accounts, targets):
        if account["email"] == target["email"]:
            raise OperationError(f"第 {len(tasks) + 1} 组的原邮箱与目的邮箱相同。")
        tasks.append({
            "account": {key: account[key] for key in ("email", "password", "totp_secret")},
            "target": {key: target[key] for key in ("email", "code_api")},
            "account_line": account["source_line"], "target_line": target["source_line"],
        })
    for index, task in enumerate(tasks, 1):
        if task["target"]["email"] in accounts_seen:
            raise OperationError(f"第 {index} 组的目的邮箱与列表中的原账号邮箱重复，请检查配对。")
    return tasks
