"""Key Graph Controller Server (TCP Socket) và Group Client Nodes (TCP Socket)."""

from __future__ import annotations

import base64
import threading
from typing import Any

from abac_engine import ABACPolicyEngine
from aes_gcm import GCMAuthError, open_gcm, seal_gcm
from lkh_tree import LKHKeyTree, key_fp
from rpc_transport import ThreadingRPCServer, find_free_port, send_rpc


class GroupClientNode:
    """Nút thành viên multicast giữ mảng h+1 khóa và lắng nghe cập nhật qua TCP."""

    def __init__(
        self,
        client_id: str,
        role: str = "Subscriber",
        host: str = "127.0.0.1",
        port: int | None = None,
        logger: Any = None,
    ) -> None:
        self.client_id = client_id
        self.role = role
        self.host = host
        self.port = find_free_port() if port is None else port
        self._logger = logger

        self._lock = threading.Lock()
        self._keys: dict[str, bytes] = {}
        self.decrypted_messages: list[dict[str, Any]] = []
        self.rekey_updates = 0
        self._server: ThreadingRPCServer | None = None

    @property
    def address(self) -> tuple[str, int]:
        return (self.host, self.port)

    @property
    def key_count(self) -> int:
        with self._lock:
            return len(self._keys)

    @property
    def root_fp(self) -> str:
        with self._lock:
            k0 = self._keys.get("K_0")
            return key_fp(k0) if k0 is not None else "NONE"

    def _log(self, msg: str) -> None:
        if self._logger is not None:
            self._logger(msg)

    def set_initial_keys(self, keys: dict[str, bytes]) -> None:
        with self._lock:
            self._keys = dict(keys)

    def start(self) -> None:
        self._server = ThreadingRPCServer((self.host, self.port), self._handle_rpc)
        self._server.start()

    def stop(self) -> None:
        if self._server is not None:
            self._server.stop()
            self._server = None

    def try_decrypt_multicast(self, packet: dict[str, Any]) -> tuple[bool, str]:
        """Thử giải mã một bản tin multicast AES-256-GCM bằng Root Key K_0 hiện giữ."""
        with self._lock:
            k0 = self._keys.get("K_0")
        if k0 is None:
            return False, "NO_ROOT_KEY"
        try:
            body = open_gcm(k0, packet["envelope"], aad=packet["aad"])
            return True, str(body["message"])
        except GCMAuthError as exc:
            return False, str(exc)

    def _handle_rpc(self, req: dict[str, Any]) -> dict[str, Any]:
        action = req.get("action")
        if action == "REKEY":
            event = req.get("event", "")
            blocks = req.get("rekey_blocks", [])
            updated = []
            # Duyệt tuần tự để khóa con mới có thể được dùng giải mã khóa cha trong cùng gói LEAVE
            with self._lock:
                for blk in blocks:
                    enc_under = str(blk["encrypt_under"])
                    target_node = str(blk["target_node"])
                    ver = int(blk["version"])
                    k = self._keys.get(enc_under)
                    if k is None:
                        continue
                    aad = f"LKH_{event}:{target_node}:v{ver}"
                    try:
                        decoded = open_gcm(k, blk["envelope"], aad=aad)
                        self._keys[target_node] = base64.b64decode(decoded["new_key_b64"])
                        updated.append(target_node)
                    except GCMAuthError:
                        continue
                if updated:
                    self.rekey_updates += 1
                    new_fp = key_fp(self._keys["K_0"]) if "K_0" in self._keys else "NONE"
            if updated:
                self._log(
                    f"[{self.client_id}] Received Rekey ({event}) -> "
                    f"Updated {updated} to Root K_0 fp={new_fp}"
                )
            return {"ok": True, "updated": updated}

        if action == "MULTICAST":
            ok, text = self.try_decrypt_multicast(req)
            if ok:
                with self._lock:
                    self.decrypted_messages.append(
                        {"msg_id": req.get("msg_id"), "message": text, "root_ver": req.get("root_ver")}
                    )
                return {"ok": True, "decrypted": True, "message": text}
            return {"ok": False, "decrypted": False, "error": text}

        if action == "SET_KEYS":
            raw_keys = req.get("keys", {})
            with self._lock:
                self._keys = {nid: base64.b64decode(b64) for nid, b64 in raw_keys.items()}
            return {"ok": True, "key_count": len(raw_keys)}

        return {"ok": False, "error": f"UNKNOWN_ACTION:{action}"}


class LKHKeyServer:
    """Máy chủ điều khiển cây khóa LKH và kiểm soát chính sách ABAC."""

    def __init__(
        self,
        capacity: int = 8,
        host: str = "127.0.0.1",
        port: int = 0,
        policy_engine: ABACPolicyEngine | None = None,
        logger: Any = None,
    ) -> None:
        self.host = host
        self.port = port
        self.tree = LKHKeyTree(capacity=capacity)
        self.abac = ABACPolicyEngine() if policy_engine is None else policy_engine
        self._logger = logger

        self._lock = threading.Lock()
        self._endpoints: dict[str, tuple[str, int]] = {}
        self._roles: dict[str, str] = {}
        self._msg_seq = 0
        self._server: ThreadingRPCServer | None = None

    @property
    def bound_port(self) -> int:
        if self._server is None:
            return self.port
        return int(self._server.server_address[1])

    def _log(self, msg: str) -> None:
        if self._logger is not None:
            self._logger(msg)

    def start(self) -> None:
        self._server = ThreadingRPCServer((self.host, self.port), self._handle_rpc)
        self._server.start()
        self._log(
            f"[KEY_SERVER] LKH Binary Tree Initialized "
            f"(N={self.tree.capacity} Members, Height h={self.tree.height}, K_0 fp={key_fp(self.tree.root_key)})."
        )

    def stop(self) -> None:
        if self._server is not None:
            self._server.stop()
            self._server = None

    def register_initial_member(
        self,
        client_id: str,
        role: str,
        leaf_slot: int,
        addr: tuple[str, int],
    ) -> None:
        with self._lock:
            keys = self.tree.assign_member_initial(client_id, leaf_slot)
            self._endpoints[client_id] = addr
            self._roles[client_id] = role
        send_rpc(
            addr[0],
            addr[1],
            {
                "action": "SET_KEYS",
                "keys": {k: base64.b64encode(v).decode("ascii") for k, v in keys.items()},
            },
        )

    def _push_rekey(self, event: str, rekey_blocks: list[dict[str, Any]], targets: list[str]) -> None:
        for cid in targets:
            addr = self._endpoints.get(cid)
            if addr is None:
                continue
            try:
                send_rpc(
                    addr[0],
                    addr[1],
                    {"action": "REKEY", "event": event, "rekey_blocks": rekey_blocks},
                )
            except OSError:
                continue

    def _handle_rpc(self, req: dict[str, Any]) -> dict[str, Any]:
        action = req.get("action")
        if action == "JOIN":
            client_id = str(req["client_id"])
            role = str(req.get("role", "Subscriber"))
            time_hhmm = str(req.get("time", "10:00"))
            leaf_slot = req.get("leaf_slot")
            addr = (str(req["host"]), int(req["port"]))

            decision = self.abac.evaluate({"client_id": client_id, "role": role}, "Join", time_hhmm)
            if not decision.allowed:
                self._log(f"[ABAC_ENGINE] JOIN DENIED for {client_id}: {decision.reason}")
                return {"ok": False, "error": f"ABAC_DENIED:{decision.reason}"}

            with self._lock:
                existing_members = list(self.tree.active_members)
                info = self.tree.join_member(client_id, leaf_slot=leaf_slot)
                self._endpoints[client_id] = addr
                self._roles[client_id] = role
                new_keys = info.pop("new_member_keys")

            self._log(
                f"[{client_id}] Joining Group (slot {info['leaf_slot']})... "
                f"LKH Rekey Sent: {info['blocks_sent']} Encrypted Blocks (h={self.tree.height})."
            )
            # Đẩy rekey cho thành viên cũ TRƯỚC, rồi cấp h+1 khóa mới cho thành viên mới
            self._push_rekey("JOIN", info["rekey_blocks"], existing_members)
            send_rpc(
                addr[0],
                addr[1],
                {
                    "action": "SET_KEYS",
                    "keys": {k: base64.b64encode(v).decode("ascii") for k, v in new_keys.items()},
                },
            )
            return {
                "ok": True,
                "blocks_sent": info["blocks_sent"],
                "updated_nodes": info["updated_nodes"],
                "root_fp": info["root_fp"],
                "root_version": info["root_version"],
            }

        if action == "LEAVE":
            client_id = str(req["client_id"])
            time_hhmm = str(req.get("time", "10:00"))
            with self._lock:
                role = self._roles.get(client_id, "Subscriber")
            decision = self.abac.evaluate({"client_id": client_id, "role": role}, "Leave", time_hhmm)
            if not decision.allowed:
                return {"ok": False, "error": f"ABAC_DENIED:{decision.reason}"}

            with self._lock:
                info = self.tree.leave_member(client_id)
                survivors = list(self.tree.active_members)

            self._log(f"[{client_id}] Leaving Group... Executing Backward Secrecy Rekey.")
            self._log(
                f"[KEY_SERVER] Generated {info['blocks_sent']} Active Rekey Blocks "
                f"(bound d*h = 2*{self.tree.height} = {info['upper_bound_dh']}). "
                f"Revoked {client_id} | New K_0 fp={info['root_fp']}."
            )
            # Chỉ phát rekey cho các thành viên còn lại (tuyệt đối không gửi cho nút đã rời)
            self._push_rekey("LEAVE", info["rekey_blocks"], survivors)
            return {
                "ok": True,
                "blocks_sent": info["blocks_sent"],
                "upper_bound_dh": info["upper_bound_dh"],
                "updated_nodes": info["updated_nodes"],
                "root_fp": info["root_fp"],
                "root_version": info["root_version"],
                "rekey_blocks": info["rekey_blocks"],
            }

        if action == "MULTICAST":
            sender_id = str(req["client_id"])
            role = str(req.get("role", self._roles.get(sender_id, "")))
            time_hhmm = str(req.get("time", "00:00"))
            message = str(req["message"])

            decision = self.abac.evaluate(
                {"client_id": sender_id, "role": role},
                "Multicast",
                time_hhmm,
            )
            if not decision.allowed:
                self._log(
                    f"[ABAC_ENGINE] Policy Evaluation DENIED ({sender_id}, role={role}, "
                    f"time={time_hhmm}) -> {decision.reason}"
                )
                return {"ok": False, "error": f"ABAC_DENIED:{decision.reason}"}

            with self._lock:
                self._msg_seq += 1
                msg_id = self._msg_seq
                root_key = self.tree.root_key
                root_ver = self.tree.root_version
                active = list(self.tree.active_members)
                endpoints = dict(self._endpoints)

            aad = f"MCAST:v{root_ver}:id{msg_id}"
            env = seal_gcm(root_key, {"message": message, "sender": sender_id}, aad=aad)
            packet = {
                "action": "MULTICAST",
                "msg_id": msg_id,
                "root_ver": root_ver,
                "aad": aad,
                "envelope": env,
            }
            self._log(
                f"[ABAC_ENGINE] Policy Evaluation PASSED ({sender_id}, role={role}, time={time_hhmm}) "
                f"-> Multicast Dispatched."
            )
            self._log(
                f"[KEY_SERVER] Multicast #{msg_id}: AES-256-GCM Payload Encrypted under "
                f"Root Key K_0 (v{root_ver}, fp={key_fp(root_key)}) | nonce={env['nonce'][:10]}.."
            )
            delivered: list[str] = []
            for cid in active:
                addr = endpoints.get(cid)
                if addr is None:
                    continue
                try:
                    resp = send_rpc(addr[0], addr[1], packet)
                    if resp.get("decrypted"):
                        delivered.append(cid)
                except OSError:
                    continue

            return {
                "ok": True,
                "msg_id": msg_id,
                "root_ver": root_ver,
                "root_fp": key_fp(root_key),
                "delivered_to": delivered,
                "packet": packet,
            }

        return {"ok": False, "error": f"UNKNOWN_ACTION:{action}"}
