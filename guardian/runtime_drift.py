"""Container Runtime Drift Detector & Tamper-Evident SHA-256 Security Incident Ledger."""

from dataclasses import dataclass, field
from typing import Dict, List, Optional
import hashlib
import json
import time


WRITABLE_DRIFT_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/")


@dataclass(frozen=True)
class ObservedProcess:
    """Live process telemetry captured inside a running Kubernetes container."""

    pod_name: str
    namespace: str
    image_digest: str
    binary_path: str
    binary_sha256: str
    pid: int
    uid: int = 10001


@dataclass
class DriftFinding:
    """Classification of container filesystem/executable drift vs immutable image baseline."""

    pod_name: str
    namespace: str
    binary_path: str
    drift_type: str  # CLEAN, HASH_MISMATCH, WRITABLE_TMP_DROP, UNAPPROVED_BINARY, MISSING_BASELINE
    severity: str
    recommended_action: str
    detail: str


@dataclass(frozen=True)
class LedgerEntry:
    """Immutable hash-chained security event record."""

    seq: int
    timestamp: float
    event_type: str
    actor: str
    verdict: str
    details: Dict[str, object]
    prev_hash: str
    entry_hash: str


class ContainerDriftDetector:
    """Detects post-deployment binary execution and hash drift inside containers."""

    def __init__(self, image_baselines: Optional[Dict[str, Dict[str, str]]] = None) -> None:
        # Maps clean_digest -> {binary_path: expected_sha256}
        self.baselines: Dict[str, Dict[str, str]] = dict(image_baselines or {})

    def register_baseline(self, image_digest: str, approved_binaries: Dict[str, str]) -> None:
        clean_digest = image_digest.replace("sha256:", "").lower()
        self.baselines[clean_digest] = dict(approved_binaries)

    def inspect_process(self, proc: ObservedProcess) -> DriftFinding:
        """Compare observed live process binary path and SHA-256 hash against image baseline."""
        clean_digest = proc.image_digest.replace("sha256:", "").lower()
        baseline = self.baselines.get(clean_digest)

        if proc.binary_path.startswith(WRITABLE_DRIFT_PREFIXES):
            return DriftFinding(
                pod_name=proc.pod_name,
                namespace=proc.namespace,
                binary_path=proc.binary_path,
                drift_type="WRITABLE_TMP_DROP",
                severity="CRITICAL",
                recommended_action="SIGKILL_AND_QUARANTINE",
                detail=f"Executable launched from ephemeral writable path {proc.binary_path} (pid={proc.pid})",
            )

        if baseline is None:
            return DriftFinding(
                pod_name=proc.pod_name,
                namespace=proc.namespace,
                binary_path=proc.binary_path,
                drift_type="MISSING_BASELINE",
                severity="HIGH",
                recommended_action="ALERT",
                detail=f"No registered binary manifest baseline for image sha256:{clean_digest[:12]}",
            )

        expected_hash = baseline.get(proc.binary_path)
        if expected_hash is None:
            return DriftFinding(
                pod_name=proc.pod_name,
                namespace=proc.namespace,
                binary_path=proc.binary_path,
                drift_type="UNAPPROVED_BINARY",
                severity="CRITICAL",
                recommended_action="SIGKILL_AND_QUARANTINE",
                detail=f"Binary '{proc.binary_path}' was not present in immutable container SBOM baseline",
            )

        if expected_hash.lower() != proc.binary_sha256.lower():
            return DriftFinding(
                pod_name=proc.pod_name,
                namespace=proc.namespace,
                binary_path=proc.binary_path,
                drift_type="HASH_MISMATCH",
                severity="CRITICAL",
                recommended_action="SIGKILL_AND_EVICT",
                detail=(
                    f"Binary tampering on '{proc.binary_path}': expected {expected_hash[:12]}, "
                    f"observed {proc.binary_sha256[:12]}"
                ),
            )

        return DriftFinding(
            pod_name=proc.pod_name,
            namespace=proc.namespace,
            binary_path=proc.binary_path,
            drift_type="CLEAN",
            severity="LOW",
            recommended_action="ALLOW",
            detail="Executable matches immutable signed container baseline",
        )


class SecurityIncidentLedger:
    """Tamper-evident SHA-256 hash-chained audit ledger for supply-chain and eBPF events."""

    GENESIS_HASH = "0" * 64

    def __init__(self) -> None:
        self.entries: List[LedgerEntry] = []

    @staticmethod
    def _hash_entry(
        seq: int,
        timestamp: float,
        event_type: str,
        actor: str,
        verdict: str,
        details: Dict[str, object],
        prev_hash: str,
    ) -> str:
        payload = json.dumps(
            {
                "seq": seq,
                "timestamp": timestamp,
                "event_type": event_type,
                "actor": actor,
                "verdict": verdict,
                "details": details,
                "prev_hash": prev_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def record(
        self,
        event_type: str,
        actor: str,
        verdict: str,
        details: Optional[Dict[str, object]] = None,
    ) -> LedgerEntry:
        """Append a cryptographic hash-linked event entry to the security ledger."""
        seq = len(self.entries) + 1
        timestamp = time.time()
        prev_hash = self.entries[-1].entry_hash if self.entries else self.GENESIS_HASH
        clean_details = dict(details or {})
        entry_hash = self._hash_entry(
            seq=seq,
            timestamp=timestamp,
            event_type=event_type,
            actor=actor,
            verdict=verdict,
            details=clean_details,
            prev_hash=prev_hash,
        )
        entry = LedgerEntry(
            seq=seq,
            timestamp=timestamp,
            event_type=event_type,
            actor=actor,
            verdict=verdict,
            details=clean_details,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
        self.entries.append(entry)
        return entry

    def verify_chain(self) -> bool:
        """Verify end-to-end cryptographic continuity across every ledger entry."""
        expected_prev = self.GENESIS_HASH
        for idx, entry in enumerate(self.entries, start=1):
            if entry.seq != idx or entry.prev_hash != expected_prev:
                return False
            recomputed = self._hash_entry(
                seq=entry.seq,
                timestamp=entry.timestamp,
                event_type=entry.event_type,
                actor=entry.actor,
                verdict=entry.verdict,
                details=entry.details,
                prev_hash=entry.prev_hash,
            )
            if recomputed != entry.entry_hash:
                return False
            expected_prev = entry.entry_hash
        return True
