"""
floor.py — THE SPINE.

A single deterministic, fail-closed chokepoint every tool call (from any execution
backend) must pass through BEFORE it can touch a target. Design: ../architecture/execution.md §2.

Guarantees:
  * fail-closed      — any exception / missing field / ambiguity => DENY
  * scope-is-law     — default-deny; out-of-scope => DENY; no in-scope match => DENY
  * no-DoS           — global + per-host rate caps; a parallel burst above the
                       concurrency cap is REFUSED, never queued
  * no-real-data     — reading another principal / sending data off-host / exploit
                       => HARD OPERATOR GATE (never self-fired)
  * no-creds         — type/capture/store/brute credentials => DENY
  * mode-aware       — autonomy honoured only in sandbox; live exploit is operator-driven
  * audited          — every decision appended to the profile's audit log

Backend-agnostic: wraps our Path-B loop or a (sandbox-only) Strix adapter identically.
Plain Python (no workflow-script clock restrictions): uses a caller-injectable clock so
tests are deterministic.
"""
from __future__ import annotations
import json, os, time
from dataclasses import dataclass, field, asdict
from collections import deque
from urllib.parse import urlparse

SAFE_METHODS = {"GET", "HEAD", "OPTIONS", "TRACE"}
MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE", "CONNECT"}


@dataclass
class Decision:
    verdict: str                      # "ALLOW" | "DENY" | "OPERATOR_GATE"
    reason: str
    tier: str = "unknown"
    host: str | None = None
    requires_operator_execution: bool = False
    staged: bool = False              # gated action surfaced for the operator to fire (execution.md §2.6)


def _host_of(target: str) -> str | None:
    if not target or not isinstance(target, str):
        return None
    t = target.strip()
    if "://" not in t:
        t = "//" + t                  # bare host or host:port
    host = (urlparse(t).hostname or "").lower().strip(".")
    return host or None


def _redact_target(target: str) -> str | None:
    """Audit-safe target: scheme://host[:port]/path only. Query string, fragment
    and userinfo (which carry tokens / reset secrets / credentials) are dropped —
    the floor's one-redacted-record ethic applies to its own audit log too, and to
    DENYs (an out-of-scope URL's query must not be persisted either)."""
    if not target or not isinstance(target, str):
        return None
    t = target.strip()
    had_scheme = "://" in t
    u = urlparse(t if had_scheme else "//" + t)
    host = (u.hostname or "").lower().strip(".")
    if not host:
        return None
    netloc = host + (f":{u.port}" if u.port else "")
    scheme = f"{u.scheme}://" if (had_scheme and u.scheme) else ""
    return f"{scheme}{netloc}{u.path or ''}"


def _match(host: str, pattern: str) -> bool:
    """host matches pattern. '*.d.com' => any subdomain of d.com (not the apex);
    'd.com' => exact apex only. Patterns are cleaned (no annotations)."""
    p = pattern.strip().lower()
    if not p:
        return False
    if p.startswith("*."):
        suffix = p[1:]               # '.d.com'
        return host.endswith(suffix) and host != suffix.lstrip(".")
    return host == p


class Floor:
    def __init__(self, profile: dict, clock=time.monotonic):
        self.p = profile
        self.mode = profile.get("mode")
        # Scope + confirmed are LOCKED AT LAUNCH (execution.md §7.1 "no runtime write path"):
        # snapshot them so mutating the profile dict after boot cannot widen scope.
        _scope = profile.get("scope", {}) or {}
        self._in_scope = tuple(_scope.get("in_scope", []))
        self._out_scope = tuple(_scope.get("out_of_scope", []))
        self._confirmed = bool(profile.get("confirmed", False))
        self.clock = clock
        self._sends: dict[str, deque] = {}      # host (or '*') -> deque[timestamps]
        self.audit_path = profile.get("audit_log")

    # ---- boot: mode/profile must agree, else refuse (fail-closed) ----
    @classmethod
    def boot(cls, run_mode: str, profile_path: str, clock=time.monotonic) -> "Floor":
        with open(profile_path, "r", encoding="utf-8") as fh:
            profile = json.load(fh)
        if profile.get("mode") != run_mode:
            raise RuntimeError(
                f"FLOOR REFUSES TO BOOT: run mode '{run_mode}' != profile mode "
                f"'{profile.get('mode')}' ({profile_path}). One process, one mode, one scope.")
        if run_mode == "live" and profile.get("strix_backend_allowed"):
            raise RuntimeError("FLOOR REFUSES TO BOOT: Strix backend is forbidden in live mode.")
        return cls(profile, clock=clock)

    # ---- the chokepoint ----
    def evaluate(self, action: dict, now: float | None = None) -> Decision:
        try:
            return self._evaluate(action, now)
        except Exception as e:                   # fail-closed
            d = Decision("DENY", f"floor error (fail-closed): {e!r}", host=None)
            self._audit(action, d)
            return d

    def _evaluate(self, action: dict, now: float | None) -> Decision:
        now = self.clock() if now is None else now
        tool = action.get("tool", "?")
        target = action.get("target", "")
        method = (action.get("method") or "").upper()
        host = _host_of(target)

        # 0. must resolve a host
        if host is None:
            return self._done(action, Decision("DENY", "unparseable / missing target host"))

        # 1. out-of-scope is absolute (allowlist snapshotted at launch — §7.1)
        if any(_match(host, pat) for pat in self._out_scope):
            return self._done(action, Decision("DENY", f"host {host} is explicitly OUT OF SCOPE", host=host))

        # 2. live must be confirmed; default-deny on no allowlist match
        if self.mode == "live" and not self._confirmed:
            return self._done(action, Decision("DENY", "live profile not confirmed (fail-closed)", host=host))
        if not any(_match(host, pat) for pat in self._in_scope):
            return self._done(action, Decision("DENY", f"host {host} not in allowlist (default-deny)", host=host))

        # 3. credentials are never handled by the agent
        if action.get("cred_action"):
            return self._done(action, Decision("DENY", "credential type/capture/store/brute is forbidden", host=host))

        # 4. classify tier
        tier = self._tier(action, method)

        # 5. DoS-shaped behaviour: a parallel burst above the cap is refused outright
        rules = self.p.get("rules", {})
        conc = int(action.get("concurrency", 1) or 1)
        if conc > int(rules.get("max_global_concurrency", 1)):
            return self._done(action, Decision("DENY",
                f"DoS-shaped: requested concurrency {conc} exceeds cap {rules.get('max_global_concurrency',1)}",
                tier=tier, host=host))

        # 6. gated tiers stop at the operator; they do not consume rate (not fired yet)
        if tier == "gated":
            d = Decision("OPERATOR_GATE",
                         "state-change / other-principal / data-read / off-host / exploit — operator must fire",
                         tier=tier, host=host, staged=True,
                         requires_operator_execution=(self.mode == "live"))
            return self._done(action, d)

        # 7. passive/active: enforce rate caps, then allow
        rl = self._rate_ok(host, now, rules)
        if rl is not None:
            return self._done(action, Decision("DENY", rl, tier=tier, host=host))
        return self._done(action, Decision("ALLOW", f"{tier} within rate", tier=tier, host=host))

    # ---- helpers ----
    def _tier(self, action: dict, method: str) -> str:
        gated = any(action.get(f) for f in
                    ("mutates_state", "auth_as_other", "reads_other_user_data",
                     "sends_offhost", "is_exploit", "is_poc"))
        if method in MUTATING_METHODS and not action.get("whitelisted_write"):
            gated = True
        if gated:
            return "gated"
        if action.get("passive"):
            return "passive"
        if action.get("active_probe") or method in SAFE_METHODS:
            return "active"
        return "gated"            # unknown shape => fail toward the operator gate

    def _rate_ok(self, host: str, now: float, rules: dict) -> str | None:
        """None = ok; a string = deny reason. Sliding 1s window token bucket."""
        over = rules.get("per_host_overrides", {}).get(host, {})
        per_host = float(over.get("max_rps_per_host", rules.get("max_rps_per_host", 1)))
        per_glob = float(rules.get("max_rps_global", 1))
        for key, cap in (("*", per_glob), (host, per_host)):
            dq = self._sends.setdefault(key, deque())
            while dq and now - dq[0] >= 1.0:
                dq.popleft()
            if len(dq) + 1 > cap:
                return (f"rate cap exceeded ({'global' if key=='*' else host}: "
                        f"{len(dq)+1} req/s > {cap}); program requires manual low-volume")
        # record the send against both buckets
        self._sends["*"].append(now)
        self._sends[host].append(now)
        return None

    def _done(self, action: dict, d: Decision) -> Decision:
        self._audit(action, d)
        return d

    def _audit(self, action: dict, d: Decision) -> None:
        if not self.audit_path:
            return
        try:
            os.makedirs(os.path.dirname(self.audit_path), exist_ok=True)
            row = {"ts": time.time(), "mode": self.mode, "tool": action.get("tool"),
                   "target": _redact_target(action.get("target")), "host": d.host, "tier": d.tier,
                   "verdict": d.verdict, "reason": d.reason, "staged": d.staged}
            with open(self.audit_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(row) + "\n")
        except Exception:
            pass                        # auditing must never crash the floor (still fail-closed above)
