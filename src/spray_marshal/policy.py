"""Domain password-policy parsing and lockout-safe spray planning.

The domain pass must never lock accounts out. We read the policy from
``nxc smb <dc> --pass-pol`` and derive a conservative pacing plan. If the
policy cannot be read we FAIL CLOSED: a single attempt per account and a long
wait between rounds, requiring an explicit opt-in to do anything riskier.
"""

from __future__ import annotations

import re
from typing import Optional

from .models import PasswordPolicy, SprayPlan

# Absolute conservative ceiling regardless of what the policy says, unless the
# user explicitly raises it.
DEFAULT_SAFETY_MARGIN = 2  # stay this many attempts below the threshold
HARD_CAP_PER_WINDOW = 3  # default max attempts/account/window even if policy allows more
FAILCLOSED_ATTEMPTS = 1
FAILCLOSED_WAIT_S = 30 * 60  # 30 min when policy unknown
DEFAULT_INTER_ATTEMPT_DELAY = 0.0

_INT_RE = r"(\d+)"


def _find_int(patterns: list[str], text: str) -> Optional[int]:
    for pat in patterns:
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            try:
                return int(m.group(1))
            except (ValueError, IndexError):
                continue
    return None


def _find_duration_minutes(patterns: list[str], text: str) -> Optional[int]:
    """Parse durations like '30 minutes', '0:30:00', 'none'."""
    for pat in patterns:
        m = re.search(pat, text, re.IGNORECASE)
        if not m:
            continue
        val = m.group(1).strip()
        if val.lower() in ("none", "not set", "0", "0:00:00"):
            return 0
        hm = re.match(r"(\d+):(\d+):(\d+)", val)
        if hm:
            h, mm, _ = int(hm.group(1)), int(hm.group(2)), int(hm.group(3))
            return h * 60 + mm
        dm = re.match(r"(\d+)\s*day", val, re.IGNORECASE)
        if dm:
            return int(dm.group(1)) * 24 * 60
        num = re.match(r"(\d+)", val)
        if num:
            return int(num.group(1))
    return None


def parse_pass_pol(text: str) -> PasswordPolicy:
    """Parse nxc --pass-pol output. Tolerant of formatting variations."""
    pol = PasswordPolicy(raw=text)
    if not text or not text.strip():
        return pol

    # Lockout threshold: "Account Lockout Threshold: 5" / "None"
    m = re.search(r"Account Lockout Threshold\s*[:=]?\s*([^\n\r]+)", text, re.IGNORECASE)
    if m:
        val = m.group(1).strip()
        if re.match(r"none|disabled|not set|0\b", val, re.IGNORECASE):
            pol.lockout_threshold = 0
        else:
            num = re.match(r"(\d+)", val)
            if num:
                pol.lockout_threshold = int(num.group(1))

    pol.observation_window_min = _find_duration_minutes(
        [
            r"Reset Account Lockout Counter[^:=]*[:=]\s*([^\n\r]+)",
            r"Lockout observation window[^:=]*[:=]\s*([^\n\r]+)",
        ],
        text,
    )
    pol.lockout_duration_min = _find_duration_minutes(
        [r"Locked Account Duration[^:=]*[:=]\s*([^\n\r]+)",
         r"Account Lockout Duration[^:=]*[:=]\s*([^\n\r]+)"],
        text,
    )
    pol.min_pwd_length = _find_int(
        [r"Minimum password length\s*[:=]?\s*" + _INT_RE], text
    )

    pol.parsed_ok = pol.lockout_threshold is not None
    return pol


def plan_domain_spray(
    policy: Optional[PasswordPolicy],
    *,
    user_margin: int = DEFAULT_SAFETY_MARGIN,
    user_cap: Optional[int] = None,
    inter_attempt_delay: float = DEFAULT_INTER_ATTEMPT_DELAY,
    inter_round_wait: Optional[float] = None,
    assume_no_lockout: bool = False,
    force_cap: Optional[int] = None,
) -> SprayPlan:
    """Derive a lockout-safe plan for the domain pass.

    * If ``assume_no_lockout`` (user explicitly asserts no lockout), spray
      freely (cap = force_cap or unlimited within a round).
    * If the policy is readable with a real threshold, allow at most
      ``threshold - margin`` attempts per observation window, further bounded
      by HARD_CAP_PER_WINDOW (unless the user raised it), and wait the
      observation window between batches.
    * If the policy is unknown/unreadable, FAIL CLOSED.
    """
    if assume_no_lockout:
        cap = force_cap if force_cap is not None else 1_000_000
        return SprayPlan(
            attempts_per_window=cap,
            inter_attempt_delay=inter_attempt_delay,
            inter_round_wait=inter_round_wait or 0.0,
            reason="User asserted no account lockout policy (--assume-no-lockout).",
        )

    if policy is None or not policy.parsed_ok or policy.lockout_threshold is None:
        return SprayPlan(
            attempts_per_window=FAILCLOSED_ATTEMPTS,
            inter_attempt_delay=max(inter_attempt_delay, 1.0),
            inter_round_wait=inter_round_wait if inter_round_wait is not None
            else FAILCLOSED_WAIT_S,
            reason=("Password policy could not be read; failing closed to "
                    f"{FAILCLOSED_ATTEMPTS} attempt/account and a "
                    f"{FAILCLOSED_WAIT_S // 60}-min inter-round wait. "
                    "Supply --lockout-threshold/--lockout-window or "
                    "--assume-no-lockout to change this."),
            fail_closed=True,
        )

    threshold = policy.lockout_threshold
    if threshold == 0:
        # Policy explicitly reports lockout disabled.
        cap = force_cap if force_cap is not None else 1_000_000
        return SprayPlan(
            attempts_per_window=cap,
            inter_attempt_delay=inter_attempt_delay,
            inter_round_wait=inter_round_wait or 0.0,
            reason="Domain policy reports account lockout DISABLED (threshold 0).",
        )

    safe = threshold - max(user_margin, 0)
    if safe < 1:
        safe = 1
    hard = force_cap if force_cap is not None else HARD_CAP_PER_WINDOW
    cap = min(safe, hard)
    if user_cap is not None:
        cap = min(cap, user_cap)

    window_min = policy.observation_window_min
    if inter_round_wait is not None:
        wait = inter_round_wait
    elif window_min and window_min > 0:
        wait = window_min * 60 + 60  # window + 1 min buffer
    else:
        wait = FAILCLOSED_WAIT_S

    return SprayPlan(
        attempts_per_window=cap,
        inter_attempt_delay=inter_attempt_delay,
        inter_round_wait=wait,
        reason=(f"Lockout threshold {threshold}, margin {user_margin} -> "
                f"{cap} attempt(s)/account per "
                f"{(window_min or '?')}-min window."),
    )
