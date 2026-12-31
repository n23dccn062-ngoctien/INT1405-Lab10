"""Lớp vận chuyển RPC TCP socket dùng khung độ dài 4 byte + JSON UTF-8."""

from __future__ import annotations

import json
import socket
import socketserver
import struct
import threading
from typing import Any, Callable

HEADER_STRUCT = struct.Struct(">I")
MAX_FRAME_SIZE = 16 * 1024 * 1024


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def recv_exact(conn: socket.socket, nbytes: int) -> bytes:
    chunks: list[bytes] = []
    remaining = nbytes
    while remaining > 0:
        data = conn.recv(remaining)
        if not data:
            raise EOFError("Kết nối TCP bị đóng sớm")
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


def send_frame(conn: socket.socket, payload: dict[str, Any]) -> None:
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if len(raw) > MAX_FRAME_SIZE:
        raise ValueError(f"Gói tin vượt quá {MAX_FRAME_SIZE} byte")
    conn.sendall(HEADER_STRUCT.pack(len(raw)) + raw)


def recv_frame(conn: socket.socket) -> dict[str, Any]:
    header = recv_exact(conn, HEADER_STRUCT.size)
    (length,) = HEADER_STRUCT.unpack(header)
    if length <= 0 or length > MAX_FRAME_SIZE:
        raise ValueError(f"Kích thước khung tin không hợp lệ: {length}")
    raw = recv_exact(conn, length)
    return json.loads(raw.decode("utf-8"))


def send_rpc(
    host: str,
    port: int,
    request: dict[str, Any],
    timeout: float = 2.0,
) -> dict[str, Any]:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        send_frame(sock, request)
        return recv_frame(sock)


class _RPCHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        server: ThreadingRPCServer = self.server  # type: ignore[assignment]
        self.request.settimeout(5.0)
        try:
            req = recv_frame(self.request)
        except (EOFError, OSError, ValueError, json.JSONDecodeError):
            return
        try:
            resp = server.dispatcher(req)
        except Exception as exc:  # pragma: no cover
            resp = {"ok": False, "error": str(exc)}
        try:
            send_frame(self.request, resp)
        except OSError:
            return


class ThreadingRPCServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        dispatcher: Callable[[dict[str, Any]], dict[str, Any]],
    ) -> None:
        self.dispatcher = dispatcher
        super().__init__(address, _RPCHandler)
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self.shutdown()
        self.server_close()
        self._thread.join(timeout=2.0)
