import base64
import http.client
import select
import socket
import socketserver
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch
from urllib.parse import urlsplit

import connection_options as options
import protocol_common as common


class ConnectProxy(socketserver.StreamRequestHandler):
    def handle(self):
        line = self.rfile.readline().decode().strip()
        headers = {}
        while True:
            header = self.rfile.readline().decode().strip()
            if not header:
                break
            name, value = header.split(":", 1)
            headers[name.lower()] = value.strip()
        self.server.receipts.append((line, headers))
        target = urlsplit("//" + line.split()[1])
        with socket.create_connection((target.hostname, target.port), timeout=5) as remote:
            self.wfile.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            self.wfile.flush()
            while True:
                ready, _, _ = select.select((self.connection, remote), (), (), 5)
                if not ready:
                    return
                for source in ready:
                    data = source.recv(65536)
                    if not data:
                        return
                    destination = remote if source is self.connection else self.connection
                    destination.sendall(data)


class ProxyServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), ConnectProxy)
        self.receipts = []


class Origin(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.headers_received = dict(self.headers)
        self.send_response(200)
        self.send_header("Content-Length", "6")
        self.end_headers()
        self.wfile.write(b"routed")

    def log_message(self, format, *args):
        pass


def start_server(server, stack):
    threading.Thread(target=server.serve_forever, daemon=True).start()
    stack.callback(server.server_close)
    stack.callback(server.shutdown)
    return server.server_address[1]


class ConnectionTests(unittest.TestCase):
    def test_parallel_connections_keep_thread_scoped_proxy_settings(self):
        barrier = threading.Barrier(2)
        def use_connection(number):
            settings = {**options.DEFAULT_SETTINGS, "browser": "chrome131", "proxy_mode": "fixed",
                        "proxy": f"http://user{number}:password@proxy.example:{8000 + number}", "chain_local": False}
            with options.task_connection(settings):
                barrier.wait(3)
                result = options.current_connection()["proxy"]
            self.assertIsNone(options.current_connection()["proxy"])
            return result
        with ThreadPoolExecutor(max_workers=2) as executor:
            proxies = list(executor.map(use_connection, range(2)))
        self.assertEqual(proxies, [f"http://user{number}:password@proxy.example:{8000 + number}" for number in range(2)])

    def test_pasted_authenticated_proxy_preserves_credentials(self):
        proxy = options.normalize_proxy("proxy.example:3010:user-region-US-sid-test:p@ss:word")
        self.assertEqual(proxy, "http://user-region-US-sid-test:p%40ss%3Aword@proxy.example:3010")
        self.assertEqual(options.proxy_label(proxy), "http://proxy.example:3010")

    def test_proxy_api_formats(self):
        self.assertEqual(options.parse_proxy_response("127.0.0.1:8080\n"), "http://127.0.0.1:8080")
        self.assertEqual(options.parse_proxy_response('{"code":0,"data":[{"ip":"proxy.example","port":8080}]}'), "http://proxy.example:8080")
        with self.assertRaises(ValueError):
            options.parse_proxy_response('{"code":401,"message":"unauthorized"}')

    def test_proxy_address_formats_preserve_the_explicit_protocol(self):
        examples = (
            ("proxy.example:8080", "socks5h://proxy.example:8080"),
            ("user:pass@proxy.example:8080", "socks5h://user:pass@proxy.example:8080"),
            ("//user:pass@proxy.example:8080/", "socks5h://user:pass@proxy.example:8080"),
            ("HTTP://user:pass@proxy.example:8080", "http://user:pass@proxy.example:8080"),
            ("https://user:p%40ss@proxy.example:8080", "https://user:p%40ss@proxy.example:8080"),
            ("[2001:db8::1]:8080:user:p@ss:word", "socks5h://user:p%40ss%3Aword@[2001:db8::1]:8080"),
        )
        for value, expected in examples:
            with self.subTest(value=value):
                self.assertEqual(options.normalize_proxy(value, "socks5h"), expected)
                self.assertEqual(options.normalize_proxy(expected), expected)

    def test_proxy_api_preserves_structured_protocol_and_rejects_empty_responses(self):
        result = '{"data":{"host":"2001:db8::1","port":8080,"username":"a:b","password":"p%","protocol":"SOCKS5"}}'
        self.assertEqual(options.parse_proxy_response(result), "socks5://a%3Ab:p%25@[2001:db8::1]:8080")
        for invalid in ("", '""', "http://proxy.example:8080/path@other.example:80"):
            with self.subTest(value=invalid), self.assertRaises(ValueError):
                options.parse_proxy_response(invalid)

    def test_random_browser_is_selected_once_and_all_sessions_share_it(self):
        settings = dict(options.DEFAULT_SETTINGS)
        with patch.object(options.secrets, "choice", return_value="chrome131") as choice:
            with options.task_connection(settings):
                with patch.object(common.requests, "Session") as session:
                    common.HTTP()
                    common.Backend({"access_token": "dummy"})
                    common.HTTP(mailbox=True)
                self.assertTrue(all(call.kwargs["impersonate"] == "chrome131" for call in session.call_args_list))
            choice.assert_called_once()
        self.assertEqual(options.current_connection()["browser"], "chrome136")

    def test_local_proxy_detection_uses_configured_reachable_proxy(self):
        with patch.dict(options.os.environ, {"HTTPS_PROXY": "http://127.0.0.1:12345"}, clear=True):
            with patch.object(options.socket, "create_connection") as connection:
                detected = options.detect_local_proxy()
        self.assertEqual(detected, "http://127.0.0.1:12345")
        connection.assert_called_once_with(("127.0.0.1", 12345), timeout=0.3)

    def test_api_proxy_extraction_uses_local_proxy_before_starting_chain(self):
        settings = dict(options.DEFAULT_SETTINGS, proxy_mode="api", proxy_api="https://provider.example/get", local_proxy="http://127.0.0.1:7890")
        with patch.object(options.requests, "Session") as session:
            response = session.return_value.request.return_value
            response.ok = True
            response.text = "proxy.example:3010:user:password"
            with options.task_connection(settings) as resolved:
                self.assertEqual(resolved["description"], "http://127.0.0.1:7890 → http://proxy.example:3010")
            self.assertEqual(session.call_args.kwargs["proxy"], "http://127.0.0.1:7890")

    def test_mailbox_can_use_the_same_proxy_or_its_default_connection(self):
        settings = dict(options.DEFAULT_SETTINGS, browser="chrome136", proxy_mode="fixed", proxy="proxy.example:3010:user:password", chain_local=False, mail_use_proxy=False)
        with options.task_connection(settings):
            with patch.object(common.requests, "Session") as session:
                common.HTTP()
                common.HTTP(mailbox=True)
            self.assertEqual(session.call_args_list[0].kwargs["proxy"], "http://user:password@proxy.example:3010")
            self.assertIsNone(session.call_args_list[1].kwargs["proxy"])

    def test_connection_really_traverses_local_proxy_then_gateway(self):
        with ExitStack() as stack:
            origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
            origin_port = start_server(origin, stack)
            local = ProxyServer()
            local_port = start_server(local, stack)
            gateway = ProxyServer()
            gateway_port = start_server(gateway, stack)
            settings = dict(options.DEFAULT_SETTINGS, browser="chrome136", proxy_mode="fixed", proxy=f"127.0.0.1:{gateway_port}:gateway-user:gateway-pass", local_proxy=f"http://127.0.0.1:{local_port}")
            with options.task_connection(settings) as resolved:
                relay = urlsplit(resolved["proxy"])
                client = http.client.HTTPConnection(relay.hostname, relay.port, timeout=5)
                client.set_tunnel("127.0.0.1", origin_port)
                client.request("GET", "/check")
                self.assertEqual(client.getresponse().read(), b"routed")
                client.close()
            self.assertEqual(local.receipts[0][0], f"CONNECT 127.0.0.1:{gateway_port} HTTP/1.1")
            self.assertEqual(gateway.receipts[0][0], f"CONNECT 127.0.0.1:{origin_port} HTTP/1.1")
            expected_auth = "Basic " + base64.b64encode(b"gateway-user:gateway-pass").decode()
            self.assertEqual(gateway.receipts[0][1]["proxy-authorization"], expected_auth)
            self.assertNotIn("proxy-authorization", local.receipts[0][1])
            self.assertNotIn("Proxy-Authorization", origin.headers_received)


if __name__ == "__main__":
    unittest.main()
