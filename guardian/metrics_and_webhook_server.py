"""Prometheus OpenMetrics Exporter & Live Kubernetes AdmissionReview HTTP Webhook Server."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, Optional, Tuple
import hashlib
import json
import threading

from guardian.admission_webhook import SupplyChainAdmissionController
from guardian.ebpf_policy import EBPFRuntimeEnforcer, RuntimeSyscallEvent
from guardian.guardian_orchestrator import GuardianControlPlane
from guardian.runtime_drift import ObservedProcess


def render_guardian_prometheus_metrics(
    control_plane: Optional[GuardianControlPlane] = None,
    sbom_risk_score: float = 0.0,
    ebpf_counts: Optional[Dict[str, int]] = None,
    drift_incidents: int = 0,
) -> str:
    """Render Prometheus text exposition metrics for supply-chain and eBPF runtime state."""
    plane = control_plane or GuardianControlPlane()
    counts = ebpf_counts or {"ALLOW": 1, "ALERT": 0, "SIGKILL": 2}
    allow_admissions = sum(
        1 for e in plane.ledger.entries if e.event_type == "WORKLOAD_ADMISSION" and e.verdict == "ALLOW"
    )
    deny_admissions = sum(
        1 for e in plane.ledger.entries if e.event_type == "WORKLOAD_ADMISSION" and e.verdict == "DENY"
    )
    chain_valid = 1 if plane.ledger.verify_chain() else 0

    lines = [
        "# HELP guardian_admission_decisions_total Total Kubernetes workload admission evaluations by verdict.",
        "# TYPE guardian_admission_decisions_total counter",
        f'guardian_admission_decisions_total{{verdict="allow"}} {allow_admissions}',
        f'guardian_admission_decisions_total{{verdict="deny"}} {deny_admissions}',
        "# HELP guardian_ebpf_syscalls_total Evaluated Linux kernel syscall telemetry events by enforcement action.",
        "# TYPE guardian_ebpf_syscalls_total counter",
        f'guardian_ebpf_syscalls_total{{action="allow"}} {counts.get("ALLOW", 0)}',
        f'guardian_ebpf_syscalls_total{{action="alert"}} {counts.get("ALERT", 0)}',
        f'guardian_ebpf_syscalls_total{{action="sigkill"}} {counts.get("SIGKILL", 0)}',
        "# HELP guardian_drift_incidents_total Container runtime binary/filesystem drift detections.",
        "# TYPE guardian_drift_incidents_total counter",
        f"guardian_drift_incidents_total {drift_incidents}",
        "# HELP guardian_sbom_risk_score Latest CycloneDX SBOM composite CVSS/EPSS/KEV risk score (0-100).",
        "# TYPE guardian_sbom_risk_score gauge",
        f"guardian_sbom_risk_score {sbom_risk_score:.2f}",
        "# HELP guardian_ledger_entries_total Total cryptographic entries recorded in the security incident ledger.",
        "# TYPE guardian_ledger_entries_total counter",
        f"guardian_ledger_entries_total {len(plane.ledger.entries)}",
        "# HELP guardian_ledger_chain_valid Integrity status of the SHA-256 security incident ledger (1=valid, 0=tampered).",
        "# TYPE guardian_ledger_chain_valid gauge",
        f"guardian_ledger_chain_valid {chain_valid}",
    ]
    return "\n".join(lines) + "\n"


def _build_default_control_plane_state() -> Tuple[GuardianControlPlane, Dict[str, object]]:
    """Seed baseline telemetry state for health/metrics inspection when started standalone."""
    plane = GuardianControlPlane()
    digest = hashlib.sha256(b"ghcr.io/shrutibawase/payments-gateway:1.0.0").hexdigest()
    image_ref = f"ghcr.io/shrutibawase/payments-gateway@sha256:{digest}"

    bundle = plane.cosign_verifier.sign_keyless_bundle(
        artifact_digest=digest,
        subject_san="https://github.com/shrutibawase/payments-core/.github/workflows/release.yml@refs/tags/v1.0.0",
    )
    slsa_att = plane.slsa_verifier.attest_artifact(
        image_name="ghcr.io/shrutibawase/payments-gateway",
        sha256_digest=digest,
        source_repo="https://github.com/shrutibawase/payments-core",
        commit_sha="d" * 40,
    )
    sbom_doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {"name": "openssl", "version": "3.0.15", "licenses": [{"license": {"id": "Apache-2.0"}}]}
        ],
    }
    review = {
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {
            "uid": "boot-health-001",
            "namespace": "prod",
            "object": {
                "metadata": {"name": "payments-gateway-0"},
                "spec": {
                    "securityContext": {"runAsNonRoot": True},
                    "containers": [
                        {
                            "name": "gateway",
                            "image": image_ref,
                            "securityContext": {
                                "runAsNonRoot": True,
                                "privileged": False,
                                "allowPrivilegeEscalation": False,
                                "readOnlyRootFilesystem": True,
                                "capabilities": {"drop": ["ALL"]},
                            },
                        }
                    ],
                },
            },
        },
    }
    plane.admit_workload(
        admission_review=review,
        image_ref=image_ref,
        image_digest=digest,
        cosign_bundle=bundle,
        slsa_attestation=slsa_att,
        sbom_document=sbom_doc,
    )
    ebpf_res = EBPFRuntimeEnforcer().evaluate_stream(
        [
            RuntimeSyscallEvent("boot-1", "prod", "payments-gateway-0", "/app/server", "openat", ("/app/cfg.json",)),
            RuntimeSyscallEvent("boot-2", "prod", "rogue-pod", "/bin/sh", "openat", ("/etc/shadow",)),
        ]
    )
    plane.drift_detector.register_baseline(digest, {"/app/server": "a" * 64})
    drift = plane.inspect_runtime_telemetry(
        ObservedProcess("rogue-pod", "prod", digest, "/tmp/miner", "b" * 64, 999),
        RuntimeSyscallEvent("boot-3", "prod", "rogue-pod", "/tmp/miner", "execve", ("/tmp/miner",)),
    )
    state = {
        "service": "ebpf-supply-chain-guardian",
        "version": "1.0.0",
        "ledger_entries": len(plane.ledger.entries),
        "ledger_chain_valid": plane.ledger.verify_chain(),
        "ebpf_counts": ebpf_res["counts"],
        "latest_drift_action": drift["final_action"],
        "sbom_risk_score": 0.0,
    }
    return plane, state


def create_guardian_server(
    host: str = "0.0.0.0",
    port: int = 9112,
    control_plane: Optional[GuardianControlPlane] = None,
    attestation_registry: Optional[Dict[str, Dict[str, object]]] = None,
    sbom_registry: Optional[Dict[str, Dict[str, object]]] = None,
) -> ThreadingHTTPServer:
    """Create a ThreadingHTTPServer exposing /healthz, /metrics, /status, and POST /validate."""
    if control_plane is None:
        plane, state = _build_default_control_plane_state()
    else:
        plane = control_plane
        state = {
            "service": "ebpf-supply-chain-guardian",
            "version": "1.0.0",
            "ledger_entries": len(plane.ledger.entries),
            "ledger_chain_valid": plane.ledger.verify_chain(),
            "ebpf_counts": {"ALLOW": 1, "ALERT": 0, "SIGKILL": 1},
            "sbom_risk_score": 0.0,
        }

    lock = threading.Lock()
    att_reg = dict(attestation_registry or {})
    sbom_reg = dict(sbom_registry or {})
    admission_ctrl = SupplyChainAdmissionController(
        slsa_verifier=plane.slsa_verifier,
        sbom_analyzer=plane.sbom_analyzer,
    )

    class GuardianRequestHandler(BaseHTTPRequestHandler):
        def _send_json(self, code: int, payload: Dict[str, object]) -> None:
            raw = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_text(self, code: int, text: str, content_type: str) -> None:
            raw = text.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/healthz":
                with lock:
                    valid = plane.ledger.verify_chain()
                self._send_json(200, {"status": "ok", "service": "ebpf-supply-chain-guardian", "ledger_chain_valid": valid})
            elif self.path == "/status":
                with lock:
                    snapshot = dict(state)
                    snapshot["ledger_entries"] = len(plane.ledger.entries)
                    snapshot["ledger_chain_valid"] = plane.ledger.verify_chain()
                self._send_json(200, snapshot)
            elif self.path == "/metrics":
                with lock:
                    metrics_text = render_guardian_prometheus_metrics(
                        control_plane=plane,
                        sbom_risk_score=float(state.get("sbom_risk_score", 0.0)),
                        ebpf_counts=state.get("ebpf_counts"),
                        drift_incidents=sum(
                            1 for e in plane.ledger.entries
                            if e.event_type == "RUNTIME_SECURITY_CHECK" and e.verdict != "ALLOW"
                        ),
                    )
                self._send_text(200, metrics_text, "text/plain; version=0.0.4; charset=utf-8")
            else:
                self._send_json(404, {"error": f"Unknown endpoint: {self.path}"})

        def do_POST(self) -> None:
            if self.path != "/validate":
                self._send_json(404, {"error": f"Unknown POST endpoint: {self.path}"})
                return

            try:
                content_length = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(content_length).decode("utf-8")
                review_req = json.loads(raw_body)
            except (ValueError, UnicodeDecodeError) as exc:
                self._send_json(400, {"error": f"Malformed AdmissionReview JSON: {exc}"})
                return

            try:
                with lock:
                    review_resp = admission_ctrl.evaluate_admission_review(
                        review_req,
                        attestation_registry=att_reg,
                        sbom_registry=sbom_reg,
                    )
                    allowed = bool(review_resp["response"]["allowed"])
                    plane.ledger.record(
                        event_type="WORKLOAD_ADMISSION",
                        actor=str(review_resp["response"]["uid"]),
                        verdict="ALLOW" if allowed else "DENY",
                        details={"source": "http-webhook"},
                    )
                self._send_json(200, review_resp)
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})

        def log_message(self, format: str, *args: object) -> None:
            # Keep server stdout clean during automated tests and container log streaming.
            return

    return ThreadingHTTPServer((host, port), GuardianRequestHandler)


def serve_guardian_http(host: str = "0.0.0.0", port: int = 9112) -> None:
    """Start blocking HTTP admission webhook and Prometheus telemetry server."""
    server = create_guardian_server(host=host, port=port)
    print(f"eBPF Supply Chain Guardian HTTP server listening on http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:  # pragma: no cover
        pass
    finally:
        server.server_close()
