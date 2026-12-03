"""Task-scoped browser presets, proxy parsing and local-proxy discovery."""

import contextvars
import json
import os
import re
import secrets
import socket
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import quote, urlsplit, urlunsplit

from curl_cffi import requests


BROWSER_PRESETS = ("chrome136", "chrome133a", "chrome131")
DEFAULT_SETTINGS = {
    "browser": "random", "proxy_mode": "default", "proxy": "", "proxy_api": "",
    "proxy_scheme": "http", "chain_local": True, "local_proxy": "", "mail_use_proxy": True,
    "retry_attempts": 5,
}
_connection = contextvars.ContextVar("account_tool_connection", default=None)
PROXY_URL_PREFIX = re.compile(r"^(?:([a-z][a-z0-9+.-]*):)?//", re.IGNORECASE)
PROXY_COLON_FORMAT = re.compile(r"^(\[[^\]]+\]|[^:/@\s]+):([0-9]+):([^:]+):(.*)$")


def load_settings(path):
    path = Path(path)
    settings = dict(DEFAULT_SETTINGS)
    if path.exists():
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict):
            raise ValueError("连接配置应为 JSON 对象。")
        settings.update({key: data[key] for key in DEFAULT_SETTINGS if key in data})
    validate_settings(settings)
    return settings


def normalize_proxy(value, scheme="http"):
    value = value.strip()
    if not value:
        raise ValueError("代理地址为空。")
    prefix = PROXY_URL_PREFIX.match(value)
    if prefix:
        scheme = prefix.group(1) or scheme
        value = value[prefix.end():]
    scheme = scheme.lower() if isinstance(scheme, str) else ""
    if scheme not in ("http", "https", "socks5", "socks5h"):
        raise ValueError("代理协议应为 HTTP、HTTPS 或 SOCKS5。")

    legacy = PROXY_COLON_FORMAT.fullmatch(value) if not prefix else None
    if any(char in value for char in "\r\n\t"):
        raise ValueError("每行只能填写一个代理地址。")
    if legacy:
        host, port, username, password = legacy.groups()
        value = f"{quote(username, safe='')}:{quote(password, safe='')}@{host}:{port}"
    elif "@" in value:
        auth, host = value.rsplit("@", 1)
        if prefix and any(char in auth for char in "/?#"):
            raise ValueError("代理 URL 中的认证信息需要使用 URL 编码。")
        username, separator, password = auth.partition(":")
        if not username:
            raise ValueError("代理用户名为空。")
        value = f"{quote(username, safe='%')}{separator}{quote(password, safe='%')}@{host}"
    try:
        parsed = urlsplit(f"{scheme}://{value}")
        port = parsed.port
    except ValueError:
        raise ValueError("代理主机或端口格式不正确。") from None
    if (not parsed.hostname or any(char.isspace() for char in parsed.hostname)
            or not port or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
        raise ValueError("代理格式应为 主机:端口、主机:端口:用户名:密码，或带认证的代理 URL。")
    return urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))


def proxy_label(value):
    if not value:
        return "默认连接"
    parsed = urlsplit(value)
    host = parsed.hostname
    if ":" in host:
        host = f"[{host}]"
    return f"{parsed.scheme}://{host}:{parsed.port}"


def detect_local_proxy():
    candidates = []
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"):
        if os.environ.get(name):
            candidates.append(os.environ[name])
    if os.name == "nt":
        import winreg

        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as key:
                if winreg.QueryValueEx(key, "ProxyEnable")[0]:
                    configured = winreg.QueryValueEx(key, "ProxyServer")[0]
                    for item in configured.split(";"):
                        candidates.append(item.split("=", 1)[-1])
        except OSError:
            pass
    candidates.extend(f"http://127.0.0.1:{port}" for port in (7890, 7897, 10809, 20171))
    candidates.extend(f"socks5h://127.0.0.1:{port}" for port in (1080, 10808))
    seen = set()
    for candidate in candidates:
        try:
            normalized = normalize_proxy(candidate)
            parsed = urlsplit(normalized)
            if normalized in seen:
                continue
            seen.add(normalized)
            with socket.create_connection((parsed.hostname, parsed.port), timeout=0.3):
                return normalized
        except (ValueError, OSError):
            continue
    raise ValueError("未识别到可连接的本机代理，请填写本机 HTTP 或 SOCKS5 代理地址。")


def parse_proxy_response(text, scheme="http"):
    text = text.strip()
    try:
        data = json.loads(text)
    except ValueError:
        data = text
    if isinstance(data, dict) and data.get("code") not in (None, 0, 200, "0", "200"):
        raise ValueError("代理提取 API 返回错误，请检查额度或鉴权信息。")
    for _ in range(6):
        if isinstance(data, str):
            return normalize_proxy(data.strip().partition("\n")[0], scheme)
        if isinstance(data, list) and data:
            data = data[0]
            continue
        if isinstance(data, dict):
            host = data.get("ip") or data.get("host")
            if host and data.get("port"):
                host = str(host)
                if ":" in host and not host.startswith("["):
                    host = f"[{host}]"
                auth = ""
                if data.get("username"):
                    username = quote(str(data["username"]), safe="")
                    password = quote(str(data.get("password", "")), safe="")
                    auth = f"{username}:{password}@"
                return normalize_proxy(f"//{auth}{host}:{data['port']}", data.get("scheme") or data.get("protocol") or scheme)
            data = next((data[key] for key in ("proxy", "proxy_list", "proxies", "list", "data") if data.get(key)), None)
            continue
        break
    raise ValueError("代理提取 API 的返回内容未包含可识别的代理地址。")


def validate_settings(settings):
    if not all(isinstance(settings.get(key), str) for key in ("browser", "proxy_mode", "proxy", "proxy_api", "proxy_scheme", "local_proxy")):
        raise ValueError("连接配置中的地址与模板名称应为文本。")
    if not all(isinstance(settings.get(key), bool) for key in ("chain_local", "mail_use_proxy")):
        raise ValueError("连接配置中的开关应为布尔值。")
    retries = settings.get("retry_attempts", 5)
    if not isinstance(retries, int) or isinstance(retries, bool) or retries < 1:
        raise ValueError("连接尝试次数应为正整数。")
    if settings.get("browser") not in ("random", *BROWSER_PRESETS):
        raise ValueError("浏览器兼容模板无效。")
    mode = settings.get("proxy_mode")
    if mode not in ("default", "fixed", "api"):
        raise ValueError("代理来源无效。")
    if mode == "fixed":
        normalize_proxy(settings.get("proxy", ""), settings.get("proxy_scheme", "http"))
    if mode == "api" and urlsplit(settings.get("proxy_api", "")).scheme not in ("http", "https"):
        raise ValueError("请填写完整的代理提取 API 地址。")
    if mode != "default" and settings.get("chain_local") and settings.get("local_proxy"):
        local = normalize_proxy(settings["local_proxy"])
        if urlsplit(local).scheme == "https":
            raise ValueError("本机上游请选择 HTTP 或 SOCKS5 代理。")


@contextmanager
def task_connection(settings, progress=None, account=None, target_email=None):
    from proxy_chain import ProxyChain

    validate_settings(settings)
    browser = secrets.choice(BROWSER_PRESETS) if settings["browser"] == "random" else settings["browser"]
    local_proxy = None
    upstream = None
    if settings["proxy_mode"] != "default":
        if settings.get("chain_local"):
            local_proxy = normalize_proxy(settings["local_proxy"]) if settings.get("local_proxy") else detect_local_proxy()
        if settings["proxy_mode"] == "fixed":
            upstream = normalize_proxy(settings["proxy"], settings.get("proxy_scheme", "http"))
        else:
            from protocol_common import HTTP

            extraction_options = {
                "browser": browser, "proxy": local_proxy, "mail_use_proxy": False,
                "retry_attempts": settings.get("retry_attempts", 5),
                "progress": progress if progress is not None else print,
                "account": account, "target_email": target_email,
            }
            extraction_token = _connection.set(extraction_options)
            client = HTTP()
            try:
                response = client.request("GET", settings["proxy_api"], timeout=20)
                if not response.ok:
                    raise ValueError(f"代理提取 API 返回 HTTP {response.status_code}。")
                upstream = parse_proxy_response(response.text, settings.get("proxy_scheme", "http"))
            finally:
                client.session.close()
                _connection.reset(extraction_token)
    relay = ProxyChain(local_proxy, upstream) if local_proxy and upstream else None
    options = {
        "browser": browser, "proxy": relay.start() if relay else upstream,
        "tls_fallback": True, "tls_failures": 0, "browser_templates_tried": [browser],
        "mail_use_proxy": bool(settings.get("mail_use_proxy")),
        "relay": relay,
        "retry_attempts": settings.get("retry_attempts", 5),
        "progress": progress if progress is not None else print,
        "account": account,
        "target_email": target_email,
        "proxy_row": settings.get("proxy_row"), "batch_id": settings.get("batch_id"),
        "description": (proxy_label(local_proxy) + " → " if local_proxy else "") + proxy_label(upstream),
    }
    token = _connection.set(options)
    try:
        yield options
    finally:
        _connection.reset(token)
        if relay:
            relay.close()


def current_connection():
    return _connection.get() or {"browser": "chrome136", "proxy": None, "mail_use_proxy": False, "description": "默认连接", "retry_attempts": 5, "progress": print}
