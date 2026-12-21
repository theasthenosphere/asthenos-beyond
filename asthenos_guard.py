"""Shared asthenos_guard + Canonical Operation Registry (Dry V2.5.2)."""
from __future__ import annotations

import hashlib
import json
import os
import stat
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple


IMPACT_ORDER = [
    "ordinary_read",
    "sensitive_read",
    "reversible_edit",
    "destructive",
    "external",
    "irreversible",
]


class GuardError(Exception):
    """Structured policy or containment denial."""

    def __init__(
        self,
        error_class: str,
        message: str,
        hint: str = "",
        failed_verb: str = "",
        rule_id: str = "",
    ) -> None:
        super().__init__(message)
        self.error_class = error_class
        self.message = message
        self.hint = hint
        self.failed_verb = failed_verb
        self.rule_id = rule_id

    def to_dict(self) -> Dict[str, Any]:
        return {
            "class": self.error_class,
            "message": self.message,
            "hint": self.hint,
            "failed_verb": self.failed_verb,
            "rule_id": self.rule_id,
        }


def canonical_json_hash(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass
class ExecutionAuthority:
    runtime: str
    session_id: str
    exec_id: str
    allowed_operations: Optional[List[str]]
    resource_scope: List[str]
    impact_classes: List[str]
    policy_version: str
    expires_at: float
    revoked: bool = False

    def validate_active(self, expected_policy_version: str) -> None:
        if self.revoked:
            raise GuardError("guard_denied", "Execution authority revoked", rule_id="auth.revoked")
        if time.time() > self.expires_at:
            raise GuardError("guard_denied", "Execution authority expired", rule_id="auth.expired")
        if self.policy_version != expected_policy_version:
            raise GuardError(
                "guard_denied",
                f"Policy version mismatch: {self.policy_version} != {expected_policy_version}",
                rule_id="auth.policy_version",
            )


@dataclass
class ApprovalGrant:
    approval_id: str
    operation: str
    canonical_args_hash: str
    execution_id: str
    resolved_target: str
    content_hash: str
    proposed_effect: str
    policy_version: str
    expires_at: float
    used: bool = False


@dataclass
class ResolvedTarget:
    requested_path: str
    resolved_path: Path
    dev: int
    ino: int
    nlink: int
    content_hash: str


def resolve_beneath(workspace_root: Path, target_path: str, *, allow_missing_leaf: bool = False) -> ResolvedTarget:
    """Resolve target safely beneath workspace_root without following symlinks out of root.

    Simulates openat2(RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS) component-by-component
    and records inode/dev/nlink/hash for TOCTOU and hardlink checks.
    """
    root = workspace_root.resolve(strict=True)
    req = Path(target_path)
    if req.is_absolute():
        try:
            rel = req.relative_to(root)
        except ValueError:
            raise GuardError("guard_denied", f"Path escapes workspace root: {target_path}", rule_id="fs.escape")
    else:
        rel = req

    cur = root
    parts = list(rel.parts)
    for idx, part in enumerate(parts):
        if part in ("", "."):
            continue
        if part == "..":
            if cur == root:
                raise GuardError("guard_denied", f"Parent traversal escapes root: {target_path}", rule_id="fs.dotdot")
            cur = cur.parent
            continue
        nxt = cur / part
        is_leaf = idx == len(parts) - 1
        if os.path.lexists(nxt):
            st = os.lstat(nxt)
            if stat.S_ISLNK(st.st_mode):
                raise GuardError("guard_denied", f"Symlink component blocked: {nxt}", rule_id="fs.symlink")
            cur = nxt
        elif is_leaf and allow_missing_leaf:
            cur = nxt
        else:
            raise GuardError("sdk_arg", f"Path does not exist: {nxt}", rule_id="fs.missing")

    # Double-check containment
    try:
        cur.relative_to(root)
    except ValueError:
        raise GuardError("guard_denied", f"Resolved path escapes root: {cur}", rule_id="fs.escape")

    if os.path.lexists(cur):
        st = os.lstat(cur)
        content_hash = ""
        if stat.S_ISREG(st.st_mode):
            data = cur.read_bytes()
            content_hash = hashlib.sha256(data).hexdigest()
        return ResolvedTarget(
            requested_path=target_path,
            resolved_path=cur,
            dev=st.st_dev,
            ino=st.st_ino,
            nlink=st.st_nlink,
            content_hash=content_hash,
        )
    return ResolvedTarget(
        requested_path=target_path,
        resolved_path=cur,
        dev=0,
        ino=0,
        nlink=0,
        content_hash="",
    )


class CanonicalRegistry:
    """Single dispatch & authorization point for both narrow verbs and execute() stubs."""

    def __init__(self, manifest_path: Path, workspace_root: Path) -> None:
        self.manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.policy_version: str = self.manifest["policy_version"]
        self.workspace_root = workspace_root.resolve(strict=True)
        self._handlers: Dict[str, Callable[..., Any]] = {}
        self.audit_log: List[Dict[str, Any]] = []

    def register(self, op_name: str, fn: Callable[..., Any]) -> None:
        if op_name not in self.manifest["operations"]:
            raise ValueError(f"Operation {op_name!r} missing from manifest.json")
        self._handlers[op_name] = fn

    def list_allowed_ops(self, runtime: str) -> Dict[str, Dict[str, Any]]:
        rt = self.manifest["runtimes"].get(runtime)
        if not rt:
            return {}
        allowed_scopes = set(rt["allowed_scopes"])
        return {
            name: meta
            for name, meta in self.manifest["operations"].items()
            if meta["plane"] in allowed_scopes or name.split(".")[0] in allowed_scopes
        }

    def authorize_and_dispatch(
        self,
        authority: ExecutionAuthority,
        source: str,
        op_name: str,
        args: Dict[str, Any],
        approval: Optional[ApprovalGrant] = None,
    ) -> Any:
        if source not in ("verb", "stub", "legacy_mcp"):
            raise GuardError("guard_denied", f"Invalid dispatch source: {source}", failed_verb=op_name, rule_id="audit.source")

        authority.validate_active(self.policy_version)

        op_meta = self.manifest["operations"].get(op_name)
        if not op_meta:
            ns = op_name.split(".")[0] if "." in op_name else ""
            same_ns = sorted(k for k in self.manifest["operations"] if k.startswith(f"{ns}.")) if ns else []
            avail = same_ns if same_ns else sorted(self.manifest["operations"])
            raise GuardError(
                "sdk_signature",
                f"Unknown operation: {op_name}. Available: {', '.join(avail)}",
                failed_verb=op_name,
                rule_id="op.unknown",
            )

        rt_cfg = self.manifest["runtimes"].get(authority.runtime)
        if not rt_cfg:
            raise GuardError("guard_denied", f"Unknown runtime: {authority.runtime}", failed_verb=op_name, rule_id="auth.runtime")

        plane = op_meta["plane"]
        ns = op_name.split(".")[0]
        if plane not in rt_cfg["allowed_scopes"] and ns not in rt_cfg["allowed_scopes"]:
            raise GuardError(
                "guard_denied",
                f"Runtime {authority.runtime!r} not permitted on scope {plane!r}",
                failed_verb=op_name,
                rule_id="auth.scope",
            )

        if authority.allowed_operations is not None and op_name not in authority.allowed_operations:
            raise GuardError(
                "guard_denied",
                f"Operation {op_name!r} not in execution authority allowlist",
                failed_verb=op_name,
                rule_id="auth.exec_allowlist",
            )

        impact = op_meta["impact"]
        if impact not in authority.impact_classes:
            raise GuardError(
                "guard_denied",
                f"Impact class {impact!r} not granted to execution",
                failed_verb=op_name,
                rule_id="auth.impact",
            )

        # Approval check for high-impact or explicit approval-gated ops
        max_no_app = IMPACT_ORDER.index(rt_cfg["max_impact_without_approval"])
        needs_approval = op_meta.get("requires_approval", False) or IMPACT_ORDER.index(impact) > max_no_app
        resolved_target_str = ""
        if op_name.startswith("fs.") and "path" in args:
            allow_missing = op_name == "fs.apply" and args.get("create_if_missing", False)
            rt = resolve_beneath(self.workspace_root, args["path"], allow_missing_leaf=allow_missing)
            if op_name == "fs.apply" and rt.nlink > 1:
                raise GuardError(
                    "guard_denied",
                    f"Refusing to edit hardlinked file (nlink={rt.nlink}): {rt.resolved_path}",
                    failed_verb=op_name,
                    rule_id="fs.hardlink",
                )
            resolved_target_str = str(rt.resolved_path)
            args = dict(args)
            args["_resolved"] = rt

        if needs_approval:
            self._verify_approval(authority, op_name, args, resolved_target_str, approval)

        handler = self._handlers.get(op_name)
        if not handler:
            raise GuardError("sdk_signature", f"No handler registered for {op_name}", failed_verb=op_name)

        # Normalize positional arguments passed from sandboxed execute() calls using handler signature
        args = dict(args)
        pos_args = args.pop("__pos_args__", None)
        if pos_args:
            import inspect
            sig = inspect.signature(handler)
            param_names = [
                p.name for p in list(sig.parameters.values())[1:]
                if not p.name.startswith("_") and p.kind in (p.POSITIONAL_OR_KEYWORD, p.POSITIONAL_ONLY)
            ]
            if len(pos_args) > len(param_names):
                raise GuardError(
                    "sdk_signature",
                    f"Too many positional arguments for {op_name}: expected <= {len(param_names)} ({', '.join(param_names)})",
                    failed_verb=op_name,
                    rule_id="op.bad_args",
                )
            for pname, pval in zip(param_names, pos_args):
                if pname in args:
                    raise GuardError(
                        "sdk_signature",
                        f"Duplicate argument {pname!r} for {op_name}",
                        failed_verb=op_name,
                        rule_id="op.bad_args",
                    )
                args[pname] = pval
            # Re-run workspace path confinement if positional arg populated 'path'
            if op_name.startswith("fs.") and "path" in args and "_resolved" not in args:
                allow_missing = op_name == "fs.apply" and args.get("create_if_missing", False)
                rt = resolve_beneath(self.workspace_root, args["path"], allow_missing_leaf=allow_missing)
                if op_name == "fs.apply" and rt.nlink > 1:
                    raise GuardError(
                        "guard_denied",
                        f"Refusing to edit hardlinked file (nlink={rt.nlink}): {rt.resolved_path}",
                        failed_verb=op_name,
                        rule_id="fs.hardlink",
                    )
                resolved_target_str = str(rt.resolved_path)
                args["_resolved"] = rt

        t0 = time.monotonic()
        decision = "allow"
        try:
            res = handler(authority, **args)
            return res
        except TypeError as exc:
            import inspect
            params = [p.name for p in list(inspect.signature(handler).parameters.values())[1:] if not p.name.startswith("_")]
            decision = "deny:op.bad_args"
            raise GuardError(
                "sdk_signature",
                f"Invalid arguments for {op_name}: {exc}. Signature params: ({', '.join(params)})",
                failed_verb=op_name,
                rule_id="op.bad_args",
            ) from exc
        except GuardError as ge:
            decision = f"deny:{ge.rule_id}"
            raise
        finally:
            self.audit_log.append(
                {
                    "ts": time.time(),
                    "source": source,
                    "runtime": authority.runtime,
                    "session_id": authority.session_id,
                    "exec_id": authority.exec_id,
                    "op": op_name,
                    "resolved_target": resolved_target_str,
                    "approval_id": approval.approval_id if approval else None,
                    "decision": decision,
                    "duration_ms": round((time.monotonic() - t0) * 1000, 3),
                }
            )

    def _verify_approval(
        self,
        authority: ExecutionAuthority,
        op_name: str,
        args: Dict[str, Any],
        resolved_target: str,
        approval: Optional[ApprovalGrant],
    ) -> None:
        if approval is None:
            raise GuardError("guard_denied", f"Operation {op_name} requires one-use approval", failed_verb=op_name, rule_id="approval.missing")
        if approval.used:
            raise GuardError("guard_denied", "Approval grant already consumed", failed_verb=op_name, rule_id="approval.reused")
        if time.time() > approval.expires_at:
            raise GuardError("guard_denied", "Approval grant expired", failed_verb=op_name, rule_id="approval.expired")
        if approval.policy_version != self.policy_version:
            raise GuardError("guard_denied", "Approval policy_version mismatch", failed_verb=op_name, rule_id="approval.policy")
        if approval.operation != op_name or approval.execution_id != authority.exec_id:
            raise GuardError("guard_denied", "Approval bound to different operation/execution", failed_verb=op_name, rule_id="approval.binding")
        clean_args = {k: v for k, v in args.items() if not k.startswith("_")}
        if canonical_json_hash(clean_args) != approval.canonical_args_hash:
            raise GuardError("guard_denied", "Approval args hash mismatch", failed_verb=op_name, rule_id="approval.args")
        if resolved_target and approval.resolved_target != resolved_target:
            raise GuardError("guard_denied", "Approval target mismatch", failed_verb=op_name, rule_id="approval.target")
        approval.used = True
