"""Bộ kiểm thử tích hợp cho Lab 10: AES-256-GCM, LKH Binary Tree & ABAC Engine."""

from __future__ import annotations

import base64
import copy
import math
import unittest

from abac_engine import ABACPolicyEngine
from aes_gcm import (
    AES256Encryptor,
    GCMAuthError,
    aes_gcm_decrypt,
    aes_gcm_encrypt,
    open_gcm,
    seal_gcm,
)
from key_server import GroupClientNode, LKHKeyServer
from lkh_tree import LKHKeyTree


class TestLab10LKHAndABAC(unittest.TestCase):
    def test_tc01_nist_aes256_and_gcm_vectors(self) -> None:
        # FIPS-197 Appendix C.3 (AES-256)
        k_fips = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        pt_fips = bytes.fromhex("00112233445566778899aabbccddeeff")
        self.assertEqual(
            AES256Encryptor(k_fips).encrypt_block(pt_fips).hex(),
            "8ea2b7ca516745bfeafc49904b496089",
        )

        # NIST GCM Test Case 13 (AES-256, 96-bit IV, empty PT & AAD)
        k_zero = bytes(32)
        iv_zero = bytes(12)
        n13, c13, t13 = aes_gcm_encrypt(k_zero, b"", aad=b"", nonce=iv_zero)
        self.assertEqual(n13, iv_zero)
        self.assertEqual(c13, b"")
        self.assertEqual(t13.hex(), "530f8afbc74536b9a963b4f1c4cb738b")
        self.assertEqual(aes_gcm_decrypt(k_zero, n13, c13, t13), b"")

        # NIST GCM Test Case 14 (AES-256, 96-bit IV, 16-byte zero PT)
        pt14 = bytes(16)
        n14, c14, t14 = aes_gcm_encrypt(k_zero, pt14, aad=b"", nonce=iv_zero)
        self.assertEqual(c14.hex(), "cea7403d4d606b6e074ec5d3baf39d18")
        self.assertEqual(t14.hex(), "d0d1c8a799996bf0265b98b5d48ab919")
        self.assertEqual(aes_gcm_decrypt(k_zero, n14, c14, t14), pt14)

    def test_tc02_gcm_tamper_and_aad_rejection(self) -> None:
        key = bytes(range(32))
        env = seal_gcm(key, {"message": "top-secret"}, aad="MCAST:v1:id1")
        self.assertEqual(open_gcm(key, env, aad="MCAST:v1:id1")["message"], "top-secret")

        # Sai AAD
        with self.assertRaises(GCMAuthError):
            open_gcm(key, env, aad="MCAST:v1:id2")

        # Lật 1 bit ciphertext
        bad_ct = copy.deepcopy(env)
        ct = bytearray(base64.b64decode(bad_ct["ciphertext"]))
        ct[0] ^= 0x01
        bad_ct["ciphertext"] = base64.b64encode(bytes(ct)).decode("ascii")
        with self.assertRaises(GCMAuthError):
            open_gcm(key, bad_ct, aad="MCAST:v1:id1")

        # Lật 1 bit tag
        bad_tag = copy.deepcopy(env)
        tg = bytearray(base64.b64decode(bad_tag["tag"]))
        tg[-1] ^= 0x80
        bad_tag["tag"] = base64.b64encode(bytes(tg)).decode("ascii")
        with self.assertRaises(GCMAuthError):
            open_gcm(key, bad_tag, aad="MCAST:v1:id1")

    def test_tc03_lkh_binary_tree_key_holdings(self) -> None:
        tree = LKHKeyTree(capacity=8)
        self.assertEqual(tree.height, 3)
        for i in range(8):
            keys = tree.assign_member_initial(f"CLIENT_{i}", i)
            self.assertEqual(len(keys), 4)  # h + 1 = 3 + 1
            self.assertIn("K_0", keys)
            self.assertIn(f"K_{7 + i}", keys)

    def _boot_socket_cluster(self, initial_slots: tuple[int, ...] = (0, 1, 2, 4, 5, 6, 7)):
        srv = LKHKeyServer(capacity=8, port=0, logger=None, clock=lambda: "10:00")
        srv.start()
        clients: dict[str, GroupClientNode] = {}
        for i in range(8):
            role = "Publisher" if i == 0 else "Subscriber"
            node = GroupClientNode(f"CLIENT_{i}", role=role, logger=None)
            node.start()
            clients[f"CLIENT_{i}"] = node
        for i in range(8):
            srv.register_client(clients[f"CLIENT_{i}"], initial_slot=i if i in initial_slots else None)
        return srv, clients

    def test_tc04_forward_secrecy_on_join(self) -> None:
        srv, clients = self._boot_socket_cluster()
        try:
            address = ("127.0.0.1", srv.bound_port)
            m1 = clients["CLIENT_0"].request(address, "MULTICAST", message="old-secret")
            old_packet = m1["packet"]
            join = clients["CLIENT_3"].request(address, "JOIN", leaf_slot=3)
            self.assertEqual(join["blocks_sent"], 3)  # h = log2(8)
            self.assertEqual(clients["CLIENT_3"].key_count, 4)

            ok, err = clients["CLIENT_3"].try_decrypt_multicast(old_packet)
            self.assertFalse(ok)
            self.assertEqual(err, "GCM_TAG_MISMATCH")
        finally:
            for c in clients.values():
                c.stop()
            srv.stop()

    def test_tc05_backward_secrecy_on_leave(self) -> None:
        srv, clients = self._boot_socket_cluster(initial_slots=tuple(range(8)))
        try:
            address = ("127.0.0.1", srv.bound_port)
            leave = clients["CLIENT_7"].request(address, "LEAVE")
            self.assertEqual(leave["upper_bound_dh"], 6)  # 2 * 3
            self.assertEqual(leave["blocks_sent"], 5)     # 2*h - 1 (lá vừa rời không nhận khối)

            m2 = clients["CLIENT_0"].request(address, "MULTICAST", message="new-secret")
            self.assertEqual(len(m2["delivered_to"]), 7)
            self.assertNotIn("CLIENT_7", m2["delivered_to"])
            ok, err = clients["CLIENT_7"].try_decrypt_multicast(m2["packet"])
            self.assertFalse(ok)
            self.assertEqual(err, "GCM_TAG_MISMATCH")
        finally:
            for c in clients.values():
                c.stop()
            srv.stop()

    def test_tc06_all_eight_clients_receive_and_rekey(self) -> None:
        srv, clients = self._boot_socket_cluster(initial_slots=(0, 1, 2, 4, 5, 6, 7))
        try:
            address = ("127.0.0.1", srv.bound_port)
            clients["CLIENT_3"].request(address, "JOIN", leaf_slot=3)
            m = clients["CLIENT_0"].request(address, "MULTICAST", message="hello-all-8")
            self.assertEqual(len(m["delivered_to"]), 8)
            for i in range(8):
                self.assertEqual(clients[f"CLIENT_{i}"].decrypted_messages[-1]["message"], "hello-all-8")
                self.assertEqual(clients[f"CLIENT_{i}"].root_fp, m["root_fp"])
        finally:
            for c in clients.values():
                c.stop()
            srv.stop()

    def test_tc07_abac_policy_engine_boundaries(self) -> None:
        eng = ABACPolicyEngine()
        pub = {"client_id": "CLIENT_0", "role": "Publisher"}
        sub = {"client_id": "CLIENT_2", "role": "Subscriber"}
        self.assertTrue(eng.evaluate(pub, "Multicast", "08:00").allowed)
        self.assertTrue(eng.evaluate(pub, "Multicast", "18:00").allowed)
        self.assertFalse(eng.evaluate(pub, "Multicast", "07:59").allowed)
        self.assertFalse(eng.evaluate(pub, "Multicast", "18:01").allowed)
        self.assertFalse(eng.evaluate(sub, "Multicast", "10:00").allowed)
        self.assertFalse(eng.evaluate(pub, "DeleteTree", "10:00").allowed)  # Default DENY
        self.assertFalse(eng.evaluate(pub, "Multicast", "99:00").allowed)

    def test_tc08_revoked_member_cannot_decrypt_rekey_blocks(self) -> None:
        tree = LKHKeyTree(capacity=8)
        for i in range(8):
            tree.assign_member_initial(f"CLIENT_{i}", i)
        # Lưu toàn bộ giá trị byte của 4 khóa cũ mà CLIENT_7 nắm trước khi rời nhóm
        c7_old_keys = dict(tree.path_keys_for_member("CLIENT_7"))
        leave = tree.leave_member("CLIENT_7")
        # Thử giải mã MỌI khối rekey bằng TẤT CẢ khóa cũ của CLIENT_7 -> tất cả phải thất bại
        for blk in leave["rekey_blocks"]:
            aad = f"LKH_LEAVE:{blk['target_node']}:v{blk['version']}"
            for old_key_bytes in c7_old_keys.values():
                with self.assertRaises(GCMAuthError):
                    open_gcm(old_key_bytes, blk["envelope"], aad=aad)

    def test_tc09_lkh_complexity_math_n1024(self) -> None:
        n = 1024
        h = int(math.log2(n))
        self.assertEqual(h, 10)
        self.assertEqual(h + 1, 11)
        flat = n - 1
        lkh_bound = 2 * h
        self.assertEqual(flat, 1023)
        self.assertEqual(lkh_bound, 20)
        self.assertAlmostEqual((flat - lkh_bound) / flat * 100.0, 98.04, places=1)

    def test_tc10_sparse_tree_and_slot_reuse(self) -> None:
        tree = LKHKeyTree(8)
        tree.assign_member_initial("A", 0)
        tree.assign_member_initial("B", 7)
        left = tree.leave_member("A")
        self.assertEqual(left["blocks_sent"], 1)
        self.assertEqual(tree.leave_member("B")["blocks_sent"], 0)
        for slot in range(8):
            joined = tree.join_member(f"M{slot}")
            self.assertEqual(joined["leaf_slot"], slot)
            self.assertEqual(joined["blocks_sent"], tree.height)
        before = tree.root_version
        with self.assertRaises(ValueError):
            tree.join_member("extra")
        self.assertEqual(tree.root_version, before)

    def test_tc11_invalid_slot_preserves_membership(self) -> None:
        tree = LKHKeyTree(8)
        for slot in (-1, 8):
            with self.assertRaises(ValueError):
                tree.join_member("A", slot)
        self.assertEqual(tree.active_members, [])
        self.assertEqual(tree.root_version, 1)
        self.assertEqual(tree.join_member("A")["leaf_slot"], 0)

    def test_tc12_server_policy_and_rejoin(self) -> None:
        srv, clients = self._boot_socket_cluster(initial_slots=tuple(range(8)))
        self.addCleanup(srv.stop)
        for node in clients.values():
            self.addCleanup(node.stop)
        address = ("127.0.0.1", srv.bound_port)
        pub = clients["CLIENT_0"]
        for hour, expected in (("07:59", False), ("08:00", True), ("18:00", True), ("18:01", False)):
            srv.clock = lambda: hour
            result = pub.request(address, "MULTICAST", message=hour)
            self.assertEqual(result["ok"], expected)
        for node in clients.values():
            self.assertEqual([m["message"] for m in node.decrypted_messages], ["08:00", "18:00"])
        srv.clock = lambda: "10:30"
        self.assertTrue(pub.request(address, "LEAVE")["ok"])
        self.assertEqual(pub.request(address, "MULTICAST", message="waiting")["error"], "NOT_ACTIVE_MEMBER")
        self.assertTrue(pub.request(address, "JOIN")["ok"])
        result = pub.request(address, "MULTICAST", message="đã trở lại")
        self.assertEqual(set(result["delivered_to"]), set(clients))
        for node in clients.values():
            self.assertEqual(node.decrypted_messages[-1]["message"], "đã trở lại")

    def test_tc13_member_missing_keys_reported(self) -> None:
        srv, clients = self._boot_socket_cluster()
        self.addCleanup(srv.stop)
        for node in clients.values():
            self.addCleanup(node.stop)
        address = ("127.0.0.1", srv.bound_port)
        # Mô phỏng client khởi động lại và mất tập khóa LKH trong RAM.
        clients["CLIENT_6"].set_initial_keys({})
        joined = clients["CLIENT_3"].request(address, "JOIN", leaf_slot=3)
        self.assertTrue(joined["ok"])
        self.assertEqual(joined["unconfirmed"], ["CLIENT_6"])
        result = clients["CLIENT_0"].request(address, "MULTICAST", message="điểm danh")
        self.assertEqual(set(result["delivered_to"]), set(clients) - {"CLIENT_6"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
