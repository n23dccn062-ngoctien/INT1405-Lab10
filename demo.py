"""Kịch bản trình diễn Lab 10: LKH Binary Tree (N=8), AES-256-GCM & ABAC Policy."""

from __future__ import annotations

import json
import math
from pathlib import Path

from key_server import GroupClientNode, LKHKeyServer
from rpc_transport import send_rpc


def main() -> None:
    results_dir = Path("results")
    results_dir.mkdir(exist_ok=True)
    transcript: list[str] = []

    def log(msg: str) -> None:
        transcript.append(msg)
        print(msg, flush=True)

    server = LKHKeyServer(capacity=8, port=0, logger=log)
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
        for i in range(8):
            cid = f"CLIENT_{i}"
            # Để ngắn gọn trên console, in log rekey chi tiết cho CLIENT_1 và các sự kiện chính
            node_logger = log if cid in ("CLIENT_1", "CLIENT_3", "CLIENT_7") else None
            node = GroupClientNode(client_id=cid, role=roles[cid], logger=node_logger)
            node.start()
            clients[cid] = node

        # Khởi tạo 7 thành viên ban đầu (để trống slot 3 cho CLIENT_3 gia nhập ở Scenario 1)
        for i in (0, 1, 2, 4, 5, 6, 7):
            cid = f"CLIENT_{i}"
            server.register_initial_member(cid, roles[cid], leaf_slot=i, addr=clients[cid].address)

        log("=" * 74)
        log("LAB 10: SECURE GROUP MULTICAST (LKH + AES-256-GCM) & ABAC POLICY")
        log("=" * 74)

        # ---- Kịch bản 1: Forward Secrecy khi CLIENT_3 gia nhập ----
        log("\n--- SCENARIO 1: Pre-Join Multicast & CLIENT_3 Join (Forward Secrecy) ---")
        m1 = send_rpc(
            "127.0.0.1",
            server.bound_port,
            {
                "action": "MULTICAST",
                "client_id": "CLIENT_0",
                "role": "Publisher",
                "time": "10:00",
                "message": "ALPHA-PRE-JOIN-SECRET",
            },
        )
        recorded_pre_join = m1["packet"]
        log(f"[VERIFY] Pre-join msg delivered to {len(m1['delivered_to'])} members: {m1['delivered_to']}")

        join_res = send_rpc(
            "127.0.0.1",
            server.bound_port,
            {
                "action": "JOIN",
                "client_id": "CLIENT_3",
                "role": "Subscriber",
                "time": "10:05",
                "leaf_slot": 3,
                "host": clients["CLIENT_3"].host,
                "port": clients["CLIENT_3"].port,
            },
        )
        log(
            f"[VERIFY] CLIENT_3 holds {clients['CLIENT_3'].key_count} keys (h+1=4) | "
            f"Updated nodes: {join_res['updated_nodes']}"
        )
        ok_old, err_old = clients["CLIENT_3"].try_decrypt_multicast(recorded_pre_join)
        log(f"[CHECK] Forward Secrecy -> CLIENT_3 decrypt pre-join msg: ok={ok_old} ({err_old})")

        # ---- Kịch bản 2: Kiểm soát truy cập ABAC (Subject, Action, Time) ----
        log("\n--- SCENARIO 2: ABAC Policy Engine (Role, Action, Time) ---")
        m2 = send_rpc(
            "127.0.0.1",
            server.bound_port,
            {
                "action": "MULTICAST",
                "client_id": "CLIENT_0",
                "role": "Publisher",
                "time": "10:30",
                "message": "BETA-GROUP-UPDATE",
            },
        )
        log(f"[VERIFY] Allowed multicast delivered to {len(m2['delivered_to'])}/8 members (incl. CLIENT_3).")

        deny_role = send_rpc(
            "127.0.0.1",
            server.bound_port,
            {
                "action": "MULTICAST",
                "client_id": "CLIENT_2",
                "role": "Subscriber",
                "time": "10:30",
                "message": "UNAUTHORIZED-SEND",
            },
        )
        log(f"[VERIFY] Wrong role result: {deny_role}")

        deny_time = send_rpc(
            "127.0.0.1",
            server.bound_port,
            {
                "action": "MULTICAST",
                "client_id": "CLIENT_0",
                "role": "Publisher",
                "time": "21:15",
                "message": "AFTER-HOURS-SEND",
            },
        )
        log(f"[VERIFY] After-hours result: {deny_time}")

        # ---- Kịch bản 3: Backward Secrecy khi CLIENT_7 rời nhóm ----
        log("\n--- SCENARIO 3: CLIENT_7 Leave (Backward Secrecy Rekey) ---")
        leave_res = send_rpc(
            "127.0.0.1",
            server.bound_port,
            {"action": "LEAVE", "client_id": "CLIENT_7", "time": "14:00"},
        )
        log(f"[VERIFY] Revoked path nodes: {leave_res['updated_nodes']} | New K_0 fp={leave_res['root_fp']}")

        m3 = send_rpc(
            "127.0.0.1",
            server.bound_port,
            {
                "action": "MULTICAST",
                "client_id": "CLIENT_0",
                "role": "Publisher",
                "time": "14:05",
                "message": "GAMMA-POST-LEAVE-SECRET",
            },
        )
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
    finally:
        for node in clients.values():
            node.stop()
        server.stop()

    trace_path = results_dir / "demo_trace.txt"
    trace_path.write_text("\n".join(transcript) + "\n", encoding="utf-8")
    print(f"[SAVED] Console trace written to {trace_path}", flush=True)


if __name__ == "__main__":
    main()
