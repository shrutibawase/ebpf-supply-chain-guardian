"""eBPF Kernel Runtime Syscall Policy Engine & Cilium Tetragon CRD Compiler."""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
import re


VALID_ACTIONS = ("ALLOW", "ALERT", "SIGKILL")


@dataclass(frozen=True)
class RuntimeSyscallEvent:
    """Represents a kernel-level eBPF kprobe/tracepoint syscall event."""

    event_id: str
    namespace: str
    pod_name: str
    binary: str
    syscall: str
    args: Tuple[str, ...] = ()
    capabilities: Tuple[str, ...] = ()
    uid: int = 10001
    parent_binary: str = ""
    destination_ip: Optional[str] = None
    destination_port: Optional[int] = None


@dataclass(frozen=True)
class EBPFPolicyRule:
    """Declarative eBPF enforcement rule evaluated on kernel syscall telemetry."""

    rule_id: str
    description: str
    action: str
    syscalls: Tuple[str, ...]
    binary_regex: Optional[str] = None
    arg_regex: Optional[str] = None
    forbidden_capabilities: Tuple[str, ...] = ()
    blocked_ports: Tuple[int, ...] = ()
    require_root: bool = False
    severity: str = "HIGH"

    def __post_init__(self) -> None:
        if self.action not in VALID_ACTIONS:
            raise ValueError(f"Unsupported eBPF policy action: {self.action}")


@dataclass
class SyscallVerdict:
    """Enforcement decision returned by the eBPF runtime enforcer."""

    event_id: str
    pod_name: str
    namespace: str
    syscall: str
    action: str
    matched_rules: List[str] = field(default_factory=list)
    severity: str = "LOW"
    reason: str = "Permitted by baseline eBPF policy"


def default_ebpf_rules() -> List[EBPFPolicyRule]:
    """Return baseline production Cilium Tetragon / Falco-grade runtime rules."""
    return [
        EBPFPolicyRule(
            rule_id="EBPF-001-SHADOW-CRED-READ",
            description="Block unauthorized reads of host credential and shadow files",
            action="SIGKILL",
            syscalls=("openat", "open", "read"),
            arg_regex=r"(/etc/shadow|/etc/gshadow|/var/run/secrets/kubernetes\.io/serviceaccount/token|/root/\.ssh/)",
            severity="CRITICAL",
        ),
        EBPFPolicyRule(
            rule_id="EBPF-002-CONTAINER-ESCAPE-MOUNT",
            description="Terminate nsenter/mount escape attempts with SYS_ADMIN capability",
            action="SIGKILL",
            syscalls=("mount", "setns", "unshare", "clone"),
            forbidden_capabilities=("CAP_SYS_ADMIN", "CAP_SYS_MODULE"),
            severity="CRITICAL",
        ),
        EBPFPolicyRule(
            rule_id="EBPF-003-PTRACE-INJECTION",
            description="Block ptrace process memory inspection or injection",
            action="SIGKILL",
            syscalls=("ptrace", "process_vm_writev"),
            severity="CRITICAL",
        ),
        EBPFPolicyRule(
            rule_id="EBPF-004-UNTRUSTED-TMP-EXEC",
            description="Kill binary execution spawned out of ephemeral writable mounts",
            action="SIGKILL",
            syscalls=("execve", "execveat"),
            arg_regex=r"^(/tmp/|/dev/shm/|/var/tmp/)",
            severity="CRITICAL",
        ),
        EBPFPolicyRule(
            rule_id="EBPF-005-REVERSE-SHELL-EGRESS",
            description="Alert or block interactive shells opening outbound C2 sockets",
            action="SIGKILL",
            syscalls=("connect", "socket"),
            binary_regex=r"/(sh|bash|dash|nc|ncat|socat|curl|wget)$",
            blocked_ports=(4444, 5555, 6667, 9001, 1337),
            severity="HIGH",
        ),
        EBPFPolicyRule(
            rule_id="EBPF-006-ROOT-SHELL-SPAWN",
            description="Alert when interactive shell executes under UID 0",
            action="ALERT",
            syscalls=("execve",),
            binary_regex=r"/(sh|bash|zsh)$",
            require_root=True,
            severity="HIGH",
        ),
    ]


class EBPFRuntimeEnforcer:
    """Evaluates kernel syscall events against ordered eBPF security policies."""

    _ACTION_PRECEDENCE: Dict[str, int] = {"ALLOW": 0, "ALERT": 1, "SIGKILL": 2}
    _SEVERITY_PRECEDENCE: Dict[str, int] = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

    def __init__(self, rules: Optional[List[EBPFPolicyRule]] = None) -> None:
        self.rules: List[EBPFPolicyRule] = list(rules) if rules is not None else default_ebpf_rules()

    def _rule_matches(self, rule: EBPFPolicyRule, event: RuntimeSyscallEvent) -> bool:
        if event.syscall not in rule.syscalls:
            return False

        if rule.binary_regex and not re.search(rule.binary_regex, event.binary):
            return False

        if rule.arg_regex:
            joined_args = " ".join(event.args)
            if not (re.search(rule.arg_regex, joined_args) or re.search(rule.arg_regex, event.binary)):
                return False

        if rule.forbidden_capabilities:
            if not any(cap in rule.forbidden_capabilities for cap in event.capabilities):
                return False

        if rule.blocked_ports:
            if event.destination_port is None or event.destination_port not in rule.blocked_ports:
                return False

        if rule.require_root and event.uid != 0:
            return False

        return True

    def evaluate(self, event: RuntimeSyscallEvent) -> SyscallVerdict:
        """Evaluate one kernel syscall telemetry event and return highest-precedence verdict."""
        matched: List[EBPFPolicyRule] = [r for r in self.rules if self._rule_matches(r, event)]
        if not matched:
            return SyscallVerdict(
                event_id=event.event_id,
                pod_name=event.pod_name,
                namespace=event.namespace,
                syscall=event.syscall,
                action="ALLOW",
            )

        worst_action = max((r.action for r in matched), key=lambda a: self._ACTION_PRECEDENCE[a])
        worst_severity = max((r.severity for r in matched), key=lambda s: self._SEVERITY_PRECEDENCE[s])
        reasons = "; ".join(f"{r.rule_id}: {r.description}" for r in matched)

        return SyscallVerdict(
            event_id=event.event_id,
            pod_name=event.pod_name,
            namespace=event.namespace,
            syscall=event.syscall,
            action=worst_action,
            matched_rules=[r.rule_id for r in matched],
            severity=worst_severity,
            reason=reasons,
        )

    def evaluate_stream(self, events: List[RuntimeSyscallEvent]) -> Dict[str, object]:
        """Evaluate a batch of syscall telemetry events and summarize enforcement stats."""
        verdicts = [self.evaluate(e) for e in events]
        counts = {"ALLOW": 0, "ALERT": 0, "SIGKILL": 0}
        for verdict in verdicts:
            counts[verdict.action] += 1
        return {
            "total_events": len(events),
            "counts": counts,
            "blocked_pods": sorted({v.pod_name for v in verdicts if v.action == "SIGKILL"}),
            "verdicts": verdicts,
        }


class TetragonPolicyCompiler:
    """Compiles EBPFPolicyRule objects into Cilium Tetragon TracingPolicy Kubernetes CRDs."""

    def compile_tracing_policy(self, name: str, rule: EBPFPolicyRule, namespace_selector: str = "prod") -> str:
        """Render a deterministic cilium.io/v1alpha1 TracingPolicy YAML manifest."""
        kprobe_call = f"__x64_sys_{rule.syscalls[0]}"
        tetragon_action = "Sigkill" if rule.action == "SIGKILL" else "Post"
        return (
            "apiVersion: cilium.io/v1alpha1\n"
            "kind: TracingPolicy\n"
            "metadata:\n"
            f"  name: {name}\n"
            "  labels:\n"
            "    app.kubernetes.io/managed-by: ebpf-supply-chain-guardian\n"
            f"    guardian.security/severity: {rule.severity.lower()}\n"
            "spec:\n"
            "  kprobes:\n"
            f"    - call: \"{kprobe_call}\"\n"
            "      syscall: true\n"
            "      args:\n"
            "        - index: 0\n"
            "          type: \"string\"\n"
            "      selectors:\n"
            "        - matchNamespaces:\n"
            "            - namespace: Host\n"
            "              operator: NotIn\n"
            "              values:\n"
            f"                - \"{namespace_selector}\"\n"
            "          matchActions:\n"
            f"            - action: {tetragon_action}\n"
        )
