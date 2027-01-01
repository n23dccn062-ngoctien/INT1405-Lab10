"""Kịch bản trình diễn Lab 10: LKH Binary Tree (N=8), AES-256-GCM & ABAC Policy."""

from __future__ import annotations

import json
import math
from pathlib import Path

from key_server import GroupClientNode, LKHKeyServer


def main() -> None:
    results_dir = Path("results")
    results_dir.mkdir(exist_ok=True)
    transcript: list[str] = []

    def log(msg: str) -> None:
        transcript.append(msg)
        print(msg, flush=True)

    now_hhmm = "10:00"
    server = LKHKeyServer(capacity=8, port=0, logger=log, clock=lambda: now_hhmm)
    clients: dict[str, GroupClientNode] = {}
    roles = {
        "CLIENT_0": "Publisher",
        "CLIENT_1": "Subscriber",
        "CLIENT_2": "Subscriber",
        "CLIENT_3": "Subscriber",
        "CLIENT_4": "Subscriber",
        "CLIENT_5": "Subscriber",
        "CLIENT_6": "Subscriber",
        "CLIENT_7": "Subscriber",
    }

    try:
        server.start()
        address = ("127.0.0.1", server.bound_port)
        for i in range(8):
            cid = f"CLIENT_{i}"
            # Để ngắn gọn trên console, in log rekey chi tiết cho CLIENT_1 và các sự kiện chính
            node_logger = log if cid in ("CLIENT_1", "CLIENT_3", "CLIENT_7") else None
            node = GroupClientNode(client_id=cid, role=roles[cid], logger=node_logger)
            node.start()
            clients[cid] = node

        # Khởi tạo 7 thành viên ban đầu (để trống slot 3 cho CLIENT_3 gia nhập ở Scenario 1)
        for i in range(8):
            server.register_client(clients[f"CLIENT_{i}"], initial_slot=None if i == 3 else i)

        log("=" * 74)
        log("LAB 10: SECURE GROUP MULTICAST (LKH + AES-256-GCM) & ABAC POLICY")
        log("=" * 74)

        # ---- Kịch bản 1: Forward Secrecy khi CLIENT_3 gia nhập ----
        log("\n--- SCENARIO 1: Pre-Join Multicast & CLIENT_3 Join (Forward Secrecy) ---")
        now_hhmm = '10:00'
        m1 = clients["CLIENT_0"].request(address, "MULTICAST", message="ALPHA-PRE-JOIN-SECRET")
        recorded_pre_join = m1["packet"]
        log(f"[VERIFY] Pre-join msg delivered to {len(m1['delivered_to'])} members: {m1['delivered_to']}")

        now_hhmm = '10:05'
        join_res = clients["CLIENT_3"].request(address, "JOIN", leaf_slot=3)
        log(
            f"[VERIFY] CLIENT_3 holds {clients['CLIENT_3'].key_count} keys (h+1=4) | "
            f"Updated nodes: {join_res['updated_nodes']}"
        )
        ok_old, err_old = clients["CLIENT_3"].try_decrypt_multicast(recorded_pre_join)
        log(f"[CHECK] Forward Secrecy -> CLIENT_3 decrypt pre-join msg: ok={ok_old} ({err_old})")

        # ---- Kịch bản 2: Kiểm soát truy cập ABAC (Subject, Action, Time) ----
        log("\n--- SCENARIO 2: ABAC Policy Engine (Role, Action, Time) ---")
        now_hhmm = '10:30'
        m2 = clients["CLIENT_0"].request(address, "MULTICAST", message="BETA-GROUP-UPDATE")
        log(f"[VERIFY] Allowed multicast delivered to {len(m2['delivered_to'])}/8 members (incl. CLIENT_3).")

        now_hhmm = '10:30'
        deny_role = clients["CLIENT_2"].request(address, "MULTICAST", message="UNAUTHORIZED-SEND")
        log(f"[VERIFY] Wrong role result: {deny_role}")

        now_hhmm = '21:15'
        deny_time = clients["CLIENT_0"].request(address, "MULTICAST", message="AFTER-HOURS-SEND")
        log(f"[VERIFY] After-hours result: {deny_time}")

        # ---- Kịch bản 3: Backward Secrecy khi CLIENT_7 rời nhóm ----
        log("\n--- SCENARIO 3: CLIENT_7 Leave (Backward Secrecy Rekey) ---")
        now_hhmm = '14:00'
        leave_res = clients["CLIENT_7"].request(address, "LEAVE")
        log(f"[VERIFY] Revoked path nodes: {leave_res['updated_nodes']} | New K_0 fp={leave_res['root_fp']}")

        now_hhmm = '14:05'
        m3 = clients["CLIENT_0"].request(address, "MULTICAST", message="GAMMA-POST-LEAVE-SECRET")
        log(f"[VERIFY] Post-leave msg delivered to {len(m3['delivered_to'])}/7 surviving members.")
        ok_post, err_post = clients["CLIENT_7"].try_decrypt_multicast(m3["packet"])
        log(f"[CHECK] Backward Secrecy -> Revoked CLIENT_7 decrypt new msg: ok={ok_post} ({err_post})")

        # ---- Kịch bản 4: Phân tích chi phí rekey LKH vs Flat Group Key ----
        log("\n--- SCENARIO 4: LKH Rekeying Overhead vs Flat Group Key ---")
        log(f"{'N members':>10} | {'h=log2(N)':>9} | {'Keys/Node':>9} | {'Flat (N-1)':>10} | {'LKH 2*log2':>10} | {'Reduction':>10}")
        log("-" * 72)
        rows = []
        for n in (8, 16, 64, 256, 1024):
            h = int(math.log2(n))
            flat = n - 1
            lkh = 2 * h
            lkh_d4 = 4 * math.log(n, 4)
            red = (flat - lkh) / flat * 100.0
            rows.append(
                {
                    "N": n,
                    "height_d2": h,
                    "keys_per_member": h + 1,
                    "flat_leave": flat,
                    "lkh_d2_leave_bound": lkh,
                    "lkh_d4_leave_bound": round(lkh_d4, 2),
                    "reduction_pct": round(red, 2),
                }
            )
            log(f"{n:>10} | {h:>9} | {h+1:>9} | {flat:>10,} | {lkh:>10} | {red:>9.2f}%")

        (results_dir / "lkh_scaling.json").write_text(
            json.dumps(rows, indent=2),
            encoding="utf-8",
        )
        assert len(m1["delivered_to"]) == 7 and not ok_old
        assert not join_res["unconfirmed"] and not leave_res["unconfirmed"]
        assert join_res["blocks_sent"] == 3 and len(m2["delivered_to"]) == 8
        assert not deny_role["ok"] and not deny_time["ok"]
        assert leave_res["blocks_sent"] == 5 and len(m3["delivered_to"]) == 7 and not ok_post

        log("\n--- SCENARIO 5: ABAC at the opening and closing minute ---")
        for now_hhmm in ("07:59", "08:00", "18:00", "18:01"):
            before = sum(len(node.decrypted_messages) for node in clients.values())
            reply = clients["CLIENT_0"].request(address, "MULTICAST", message=f"clock {now_hhmm}")
            after = sum(len(node.decrypted_messages) for node in clients.values())
            expected = now_hhmm in ("08:00", "18:00")
            assert reply["ok"] == expected and after - before == (7 if expected else 0)
            log(f"[CHECK] Server clock={now_hhmm} | allowed={reply['ok']} | receipts={after-before}")

        log("\n--- SCENARIO 6: Rejoin a vacant slot and receive a Unicode message ---")
        now_hhmm = "12:00"
        rejoin = clients["CLIENT_7"].request(address, "JOIN")
        note = "Thông báo nhóm: lịch học lúc 14 giờ."
        final = clients["CLIENT_0"].request(address, "MULTICAST", message=note)
        receipts = sum(node.decrypted_messages[-1]["message"] == note for node in clients.values())
        assert not rejoin["unconfirmed"]
        assert rejoin["root_version"] == leave_res["root_version"] + 1
        assert receipts == len(final["delivered_to"]) == 8
        log(f"[CHECK] Root v{leave_res['root_version']} -> v{rejoin['root_version']} | rekey blocks={rejoin['blocks_sent']}")
        log(f"[CHECK] UTF-8 text matches on {receipts}/8 clients after rejoin.")
    finally:
        for node in clients.values():
            node.stop()
        server.stop()

    trace_path = results_dir / "demo_trace.txt"
    trace_path.write_text("\n".join(transcript) + "\n", encoding="utf-8")
    print(f"[SAVED] Console trace written to {trace_path}", flush=True)


if __name__ == "__main__":
    main()
