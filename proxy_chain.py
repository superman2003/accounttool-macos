"""Loopback CONNECT relay for local proxy -> authenticated gateway -> destination."""

import base64
import socket
import socketserver
import ssl
import struct
import threading
from http.server import BaseHTTPRequestHandler
from urllib.parse import unquote, urlsplit

import socks


class ProxyConnectError(OSError):
    def __init__(self, message, http_status=None):
        super().__init__(message)
        self.http_status = http_status


def read_exact(connection, length):
    result = bytearray()
    while len(result) < length:
        chunk = connection.recv(length - len(result))
        if not chunk:
            raise OSError("代理提前关闭连接。")
        result.extend(chunk)
    return bytes(result)


def tunnel_gateway(connection, proxy, host, port):
    if proxy.scheme == "https":
        connection = ssl.create_default_context().wrap_socket(connection, server_hostname=proxy.hostname)
    if proxy.scheme in ("http", "https"):
        address = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        headers = f"CONNECT {address} HTTP/1.1\r\nHost: {address}\r\n"
        if proxy.username is not None:
            credentials = unquote(proxy.username) + ":" + unquote(proxy.password or "")
            encoded = base64.b64encode(credentials.encode()).decode()
            headers += "Proxy-Authorization: Basic " + encoded + "\r\n"
        connection.sendall((headers + "\r\n").encode())
        response = bytearray()
        while not response.endswith(b"\r\n\r\n"):
            response.extend(read_exact(connection, 1))
            if len(response) > 65536:
                raise OSError("代理响应头超过允许长度。")
        status = bytes(response).split(b"\r\n", 1)[0].split()
        if len(status) < 2 or status[1] != b"200":
            code = status[1].decode(errors="replace") if len(status) > 1 else "unknown"
            raise ProxyConnectError("动态代理 CONNECT 返回 " + code, int(code) if code.isdigit() else None)
    else:
        methods = b"\x00\x02" if proxy.username is not None else b"\x00"
        connection.sendall(bytes((5, len(methods))) + methods)
        version, method = read_exact(connection, 2)
        if version != 5 or method not in (0, 2):
            raise OSError("SOCKS5 代理拒绝认证方式。")
        if method == 2:
            username = unquote(proxy.username or "").encode()
            password = unquote(proxy.password or "").encode()
            if len(username) > 255 or len(password) > 255:
                raise OSError("SOCKS5 代理账号或密码过长。")
            connection.sendall(b"\x01" + bytes((len(username),)) + username + bytes((len(password),)) + password)
            if read_exact(connection, 2) != b"\x01\x00":
                raise OSError("SOCKS5 代理账号认证失败。")
        encoded_host = host.encode("idna")
        connection.sendall(b"\x05\x01\x00\x03" + bytes((len(encoded_host),)) + encoded_host + struct.pack(">H", port))
        version, result, _, address_type = read_exact(connection, 4)
        if version != 5 or result != 0:
            raise OSError("SOCKS5 代理无法连接目标。")
        length = {1: 4, 4: 16}.get(address_type)
        if address_type == 3:
            length = read_exact(connection, 1)[0]
        if length is None:
            raise OSError("SOCKS5 代理响应地址无效。")
        read_exact(connection, length + 2)
    return connection


class ProxyChain:
    def __init__(self, local_proxy, upstream):
        self.local = urlsplit(local_proxy)
        self.upstream = urlsplit(upstream)
        self.connections = set()
        self.lock = threading.Lock()
        self.server = None
        self.last_error = None
        self.last_error_stage = None
        self.last_http_status = None

    def connection_error(self, error, stage="connect"):
        message = str(error)
        for proxy in (self.local, self.upstream):
            for secret in (proxy.username, proxy.password):
                if secret:
                    message = message.replace(unquote(secret), "[hidden]").replace(secret, "[hidden]")
        self.last_error = message
        self.last_error_stage = stage
        self.last_http_status = getattr(error, "http_status", None)

    def connect(self, host, port):
        proxy_type = socks.HTTP if self.local.scheme == "http" else socks.SOCKS5
        try:
            connection = socks.create_connection(
                (self.upstream.hostname, self.upstream.port), timeout=25,
                proxy_type=proxy_type, proxy_addr=self.local.hostname, proxy_port=self.local.port,
                proxy_username=unquote(self.local.username) if self.local.username else None,
                proxy_password=unquote(self.local.password) if self.local.password else None,
                proxy_rdns=True,
            )
        except OSError as error:
            raise ProxyConnectError("本机代理连接动态代理失败。" + str(error)) from error
        try:
            connection = tunnel_gateway(connection, self.upstream, host, port)
            connection.settimeout(120)
            return connection
        except (OSError, ValueError) as error:
            connection.close()
            raise ProxyConnectError("动态代理建立目标隧道失败。" + str(error), getattr(error, "http_status", None)) from error

    def relay(self, client, remote):
        with self.lock:
            self.connections.update((client, remote))

        def pump(source, destination):
            try:
                while True:
                    data = source.recv(65536)
                    if not data:
                        break
                    destination.sendall(data)
            except OSError as error:
                self.connection_error(error, stage="relay")
            finally:
                try:
                    destination.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        reader = threading.Thread(target=pump, args=(client, remote), daemon=True)
        reader.start()
        pump(remote, client)
        reader.join(timeout=1)
        with self.lock:
            self.connections.discard(client)
            self.connections.discard(remote)
        remote.close()

    def start(self):
        chain = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):
                pass

            def do_CONNECT(self):
                parsed = urlsplit("//" + self.path)
                try:
                    remote = chain.connect(parsed.hostname, parsed.port or 443)
                except (OSError, ValueError) as error:
                    chain.connection_error(error)
                    self.send_error(502, "Proxy chain connection failed")
                    return
                self.send_response(200, "Connection established")
                self.end_headers()
                self.wfile.flush()
                chain.relay(self.connection, remote)
                self.close_connection = True

            def do_GET(self):
                parsed = urlsplit(self.path)
                if parsed.scheme != "http" or not parsed.hostname:
                    self.send_error(400, "Expected an absolute HTTP URL")
                    return
                try:
                    remote = chain.connect(parsed.hostname, parsed.port or 80)
                    path = parsed.path or "/"
                    if parsed.query:
                        path += "?" + parsed.query
                    headers = f"GET {path} HTTP/1.1\r\n"
                    for key, value in self.headers.items():
                        if key.lower() not in ("proxy-authorization", "proxy-connection", "connection"):
                            headers += f"{key}: {value}\r\n"
                    remote.sendall((headers + "Connection: close\r\n\r\n").encode("latin1"))
                    chain.relay(self.connection, remote)
                    self.close_connection = True
                except (OSError, ValueError) as error:
                    chain.connection_error(error)
                    self.send_error(502, "Proxy chain connection failed")

        class Server(socketserver.ThreadingTCPServer):
            allow_reuse_address = True
            daemon_threads = True

        self.server = Server(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return "http://127.0.0.1:" + str(self.server.server_address[1])

    def close(self):
        if self.server:
            self.server.shutdown()
            self.server.server_close()
        with self.lock:
            for connection in self.connections:
                try:
                    connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                connection.close()
            self.connections.clear()
