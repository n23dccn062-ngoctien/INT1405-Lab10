"""ABAC Policy Engine đánh giá thuộc tính Subject, Action và Time theo hướng XACML.

Quy tắc mặc định (Slide 38):
    ALLOW IF Client.Role == 'Publisher' AND Action == 'Multicast'
             AND Time >= '08:00' AND Time <= '18:00'
Mặc định Fail-Safe: DENY nếu không khớp chính sách nào.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable


def _to_minutes(hhmm: str) -> int:
    parts = hhmm.strip().split(":")
    if len(parts) != 2:
        raise ValueError(f"Định dạng giờ không hợp lệ (cần HH:MM): {hhmm!r}")
    hh, mm = int(parts[0]), int(parts[1])
    if not (0 <= hh <= 23 and 0 <= mm <= 59):
        raise ValueError(f"Giá trị giờ nằm ngoài phạm vi 00:00..23:59: {hhmm!r}")
    return hh * 60 + mm


@dataclass(frozen=True)
class PolicyRule:
    name: str
    effect: str  # "ALLOW" hoặc "DENY"
    predicate: Callable[[dict[str, str]], bool]
    description: str


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    rule_name: str
    reason: str


class ABACPolicyEngine:
    """Bộ đánh giá chính sách kiểm soát truy cập dựa trên thuộc tính (PDP)."""

    def __init__(self, rules: list[PolicyRule] | None = None) -> None:
        self.rules: list[PolicyRule] = list(rules) if rules is not None else self._default_rules()

    @staticmethod
    def _default_rules() -> list[PolicyRule]:
        def _publisher_working_hours(ctx: dict[str, str]) -> bool:
            role = ctx.get("role", "")
            action = ctx.get("action", "")
            t = _to_minutes(ctx.get("time", "00:00"))
            return (
                role == "Publisher"
                and action == "Multicast"
                and _to_minutes("08:00") <= t <= _to_minutes("18:00")
            )

        def _member_join_leave(ctx: dict[str, str]) -> bool:
            return (
                ctx.get("role", "") in ("Publisher", "Subscriber")
                and ctx.get("action", "") in ("Join", "Leave")
            )

        return [
            PolicyRule(
                name="R1_PUBLISHER_MULTICAST_HOURS",
                effect="ALLOW",
                predicate=_publisher_working_hours,
                description="Role == 'Publisher' AND Action == 'Multicast' AND 08:00 <= Time <= 18:00",
            ),
            PolicyRule(
                name="R2_GROUP_MEMBERSHIP",
                effect="ALLOW",
                predicate=_member_join_leave,
                description="Role in {'Publisher','Subscriber'} AND Action in {'Join','Leave'}",
            ),
        ]

    def evaluate(
        self,
        subject: dict[str, str],
        action: str,
        time_hhmm: str,
    ) -> PolicyDecision:
        """Đánh giá yêu cầu theo các thuộc tính Subject, Action và Time."""
        try:
            _to_minutes(time_hhmm)
        except ValueError as exc:
            return PolicyDecision(False, "INVALID_TIME", str(exc))

        ctx = {
            "client_id": subject.get("client_id", ""),
            "role": subject.get("role", ""),
            "action": action,
            "time": time_hhmm,
        }
        for rule in self.rules:
            if rule.predicate(ctx):
                if rule.effect == "ALLOW":
                    return PolicyDecision(
                        True,
                        rule.name,
                        f"Matched {rule.name} ({rule.description})",
                    )
                return PolicyDecision(
                    False,
                    rule.name,
                    f"Explicitly denied by {rule.name}",
                )

        # Fail-Safe Default: DENY
        reasons = []
        if action == "Multicast" and ctx["role"] != "Publisher":
            reasons.append(f"role={ctx['role']!r} != 'Publisher'")
        if action == "Multicast":
            t = _to_minutes(time_hhmm)
            if not (_to_minutes("08:00") <= t <= _to_minutes("18:00")):
                reasons.append(f"time={time_hhmm} outside [08:00, 18:00]")
        detail = "; ".join(reasons) if reasons else f"no rule allows action={action!r} for role={ctx['role']!r}"
        return PolicyDecision(False, "DEFAULT_DENY", detail)
