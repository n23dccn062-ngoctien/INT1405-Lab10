"""Cấu trúc cây khóa nhị phân LKH (Logical Key Hierarchy) cho multicast bảo mật.

Với N = 8 thành viên (chỉ số lá 7..14 trong mảng heap 0..14), chiều cao cây h = log2(8) = 3:
- Nút gốc K_0 là khóa nhóm (Group Root Key) dùng để mã hóa payload multicast bằng AES-256-GCM.
- Các nút trong K_1..K_6 là khóa mã hóa khóa phụ trợ (KEK).
- Mỗi thành viên hoạt động lưu đúng h + 1 = 4 khóa: khóa lá cá nhân + các KEK trên đường tới gốc + K_0.
"""

from __future__ import annotations

import base64
import hashlib
import math
import secrets
from typing import Any

from aes_gcm import seal_gcm


def key_fp(key: bytes) -> str:
    return hashlib.sha256(key).hexdigest()[:10]


class LKHKeyTree:
    """Quản lý cây khóa nhị phân LKH cân bằng cho sức chứa N = 2^h thành viên."""

    def __init__(self, capacity: int = 8) -> None:
        if capacity < 2 or (capacity & (capacity - 1)) != 0:
            raise ValueError("Sức chứa cây nhị phân LKH phải là lũy thừa của 2 (>= 2)")
        self.capacity = capacity
        self.height = int(math.log2(capacity))
        self.leaf_offset = capacity - 1
        self.total_nodes = 2 * capacity - 1

        # Bảng khóa cho mọi nút K_0 .. K_{2N-2}
        self._node_keys: dict[str, bytes] = {
            f"K_{i}": secrets.token_bytes(32) for i in range(self.total_nodes)
        }
        self._node_versions: dict[str, int] = {f"K_{i}": 1 for i in range(self.total_nodes)}
        self._active_counts = [0] * self.total_nodes
        self._member_to_leaf: dict[str, int] = {}
        self._leaf_to_member: dict[int, str] = {}

    @staticmethod
    def _node_name(idx: int) -> str:
        return f"K_{idx}"

    @staticmethod
    def _parent(idx: int) -> int:
        return (idx - 1) // 2

    @staticmethod
    def _children(idx: int) -> tuple[int, int]:
        return (2 * idx + 1, 2 * idx + 2)

    @property
    def root_key(self) -> bytes:
        return self._node_keys["K_0"]

    @property
    def root_version(self) -> int:
        return self._node_versions["K_0"]

    @property
    def active_members(self) -> list[str]:
        return sorted(self._member_to_leaf.keys())

    def is_member(self, member_id: str) -> bool:
        return member_id in self._member_to_leaf

    def _record_membership(self, leaf: int, change: int) -> None:
        for idx in self.path_indices(leaf):
            self._active_counts[idx] += change

    def path_indices(self, leaf_idx: int) -> list[int]:
        """Trả về đường dẫn chỉ số từ lá lên tới gốc [leaf, ..., 0]."""
        path = [leaf_idx]
        cur = leaf_idx
        while cur > 0:
            cur = self._parent(cur)
            path.append(cur)
        return path

    def path_keys_for_member(self, member_id: str) -> dict[str, bytes]:
        """Trả về tập h+1 khóa (lá + các KEK trên đường + gốc) của một thành viên."""
        leaf = self._member_to_leaf[member_id]
        return {self._node_name(i): self._node_keys[self._node_name(i)] for i in self.path_indices(leaf)}

    def assign_member_initial(self, member_id: str, leaf_slot: int) -> dict[str, bytes]:
        """Gán thành viên lúc khởi tạo cụm (chưa phát sinh rekey)."""
        if self.is_member(member_id):
            raise ValueError(f"Thành viên đã có trong nhóm: {member_id}")
        if type(leaf_slot) is not int or not 0 <= leaf_slot < self.capacity:
            raise ValueError(f"Slot lá không hợp lệ: {leaf_slot}")
        leaf_idx = self.leaf_offset + leaf_slot
        if leaf_idx in self._leaf_to_member:
            raise ValueError(f"Slot lá {leaf_slot} đã có thành viên")
        self._member_to_leaf[member_id] = leaf_idx
        self._leaf_to_member[leaf_idx] = member_id
        self._record_membership(leaf_idx, 1)
        self._node_keys[self._node_name(leaf_idx)] = secrets.token_bytes(32)
        return self.path_keys_for_member(member_id)

    def join_member(self, member_id: str, leaf_slot: int | None = None) -> dict[str, Any]:
        """Thêm thành viên mới và thực hiện rekey bảo toàn Forward Secrecy.

        Toàn bộ h khóa tổ tiên từ nút cha tới gốc K_0 được làm mới để thành viên
        mới gia nhập KHÔNG thể giải mã các bản tin multicast đã ghi nhận trước đó.
        """
        if member_id in self._member_to_leaf:
            raise ValueError(f"Thành viên {member_id} đã ở trong nhóm")
        if leaf_slot is None:
            if self._active_counts[0] == self.capacity:
                raise ValueError("Cây LKH đã đầy")
            # Đi xuống nhánh trái còn chỗ để tìm slot trống đầu tiên trong h bước.
            idx, width = 0, self.capacity
            while width > 1:
                left, right = self._children(idx)
                width //= 2
                idx = left if self._active_counts[left] < width else right
            leaf_slot = idx - self.leaf_offset
        if type(leaf_slot) is not int or not 0 <= leaf_slot < self.capacity:
            raise ValueError(f"Slot lá không hợp lệ: {leaf_slot}")
        leaf_idx = self.leaf_offset + leaf_slot
        if leaf_idx in self._leaf_to_member:
            raise ValueError(f"Slot lá {leaf_slot} đã được sử dụng")

        # Tạo khóa lá mới cho thành viên vừa vào
        leaf_name = self._node_name(leaf_idx)
        new_leaf_key = secrets.token_bytes(32)
        self._node_keys[leaf_name] = new_leaf_key
        self._node_versions[leaf_name] = self._node_versions.get(leaf_name, 0) + 1
        self._member_to_leaf[member_id] = leaf_idx
        self._leaf_to_member[leaf_idx] = member_id
        self._record_membership(leaf_idx, 1)

        # Các nút tổ tiên từ nút cha trực tiếp lên K_0 (gồm đúng h = log2(N) nút)
        ancestor_indices = self.path_indices(leaf_idx)[1:]
        rekey_blocks: list[dict[str, Any]] = []
        updated_nodes: list[str] = []

        for idx in ancestor_indices:
            node_name = self._node_name(idx)
            old_key = self._node_keys[node_name]
            new_key = secrets.token_bytes(32)
            new_ver = self._node_versions[node_name] + 1
            self._node_keys[node_name] = new_key
            self._node_versions[node_name] = new_ver
            updated_nodes.append(node_name)

            # Mã hóa khóa mới dưới khóa CŨ của cùng nút để mọi thành viên cũ giải mã được (chi phí h khối)
            env = seal_gcm(
                old_key,
                {
                    "node_id": node_name,
                    "version": new_ver,
                    "new_key_b64": base64.b64encode(new_key).decode("ascii"),
                },
                aad=f"LKH_JOIN:{node_name}:v{new_ver}",
            )
            rekey_blocks.append(
                {
                    "encrypt_under": node_name,
                    "target_node": node_name,
                    "version": new_ver,
                    "envelope": env,
                }
            )

        return {
            "event": "JOIN",
            "member_id": member_id,
            "leaf_slot": leaf_slot,
            "leaf_index": leaf_idx,
            "updated_nodes": updated_nodes,
            "rekey_blocks": rekey_blocks,
            "blocks_sent": len(rekey_blocks),
            "new_member_keys": self.path_keys_for_member(member_id),
            "root_version": self.root_version,
            "root_fp": key_fp(self.root_key),
        }

    def leave_member(self, member_id: str) -> dict[str, Any]:
        """Loại bỏ thành viên và thực hiện rekey bảo toàn Backward Secrecy.

        Mọi khóa tổ tiên mà thành viên rời nhóm từng nắm đều bị thay mới và mã hóa
        bằng khóa của các nút con CÒN HOẠT ĐỘNG (tối đa d * h = 2 * log2(N) khối;
        bỏ qua lá vừa bị thu hồi nên thực tế gửi 2*h - 1 khối nếu anh em nó còn sống).
        """
        if member_id not in self._member_to_leaf:
            raise ValueError(f"Thành viên {member_id} không tồn tại trong nhóm")

        leaf_idx = self._member_to_leaf.pop(member_id)
        del self._leaf_to_member[leaf_idx]
        self._record_membership(leaf_idx, -1)
        leaf_slot = leaf_idx - self.leaf_offset
        # Thu hồi hoàn toàn khóa lá cũ
        revoked_leaf = self._node_name(leaf_idx)
        self._node_keys[revoked_leaf] = secrets.token_bytes(32)

        ancestor_indices = self.path_indices(leaf_idx)[1:]
        rekey_blocks: list[dict[str, Any]] = []
        updated_nodes: list[str] = []

        # Làm mới từ nút cha thấp nhất lên gốc K_0 (đảm bảo khóa con đã mới trước khi mã hóa khóa cha!)
        for idx in ancestor_indices:
            node_name = self._node_name(idx)
            new_key = secrets.token_bytes(32)
            new_ver = self._node_versions[node_name] + 1
            self._node_keys[node_name] = new_key
            self._node_versions[node_name] = new_ver
            updated_nodes.append(node_name)

            for child_idx in self._children(idx):
                if self._active_counts[child_idx] == 0:
                    continue
                child_name = self._node_name(child_idx)
                child_key = self._node_keys[child_name]
                env = seal_gcm(
                    child_key,
                    {
                        "node_id": node_name,
                        "version": new_ver,
                        "new_key_b64": base64.b64encode(new_key).decode("ascii"),
                    },
                    aad=f"LKH_LEAVE:{node_name}:v{new_ver}",
                )
                rekey_blocks.append(
                    {
                        "encrypt_under": child_name,
                        "target_node": node_name,
                        "version": new_ver,
                        "envelope": env,
                    }
                )

        return {
            "event": "LEAVE",
            "member_id": member_id,
            "leaf_slot": leaf_slot,
            "leaf_index": leaf_idx,
            "updated_nodes": updated_nodes,
            "rekey_blocks": rekey_blocks,
            "blocks_sent": len(rekey_blocks),
            "upper_bound_dh": 2 * self.height,
            "root_version": self.root_version,
            "root_fp": key_fp(self.root_key),
        }
