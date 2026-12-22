# 🛡️ eBPF Supply Chain Guardian

[![Python](https://img.shields.io/badge/Python-3.11%2B-blue?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![eBPF](https://img.shields.io/badge/eBPF-Tetragon_Policy-1F425F?style=for-the-badge)](https://tetragon.io)
[![SLSA](https://img.shields.io/badge/SLSA-Level_3-critical?style=for-the-badge)](https://slsa.dev)

> **Architected by:** [Shruti Bawase](https://github.com/shrutibawase)  
> **Production Caliber:** eBPF Kernel Syscall Enforcement, CycloneDX 1.5 SBOM CVSS/EPSS/KEV Gating, SLSA v1.0 Level 3 Provenance Verification, and Kubernetes `AdmissionReview v1` Control Plane.

---

## 🏛️ End-to-End Supply Chain & Runtime Defense-in-Depth

Securing modern Kubernetes clusters requires bridging pre-deployment provenance checks with real-time kernel syscall enforcement:

1. **eBPF Runtime Syscall Enforcer (`guardian/ebpf_policy.py`)**: Evaluates Linux syscall telemetry (`openat`, `execve`, `ptrace`, `mount`, `connect`) to `SIGKILL` container escapes, `/etc/shadow` credential reads, `/tmp` binary drops, and reverse-shell sockets while compiling `cilium.io/v1alpha1` `TracingPolicy` CRDs.
2. **CycloneDX SBOM CVE/EPSS/KEV Analyzer (`guardian/sbom_analyzer.py`)**: Parses CycloneDX 1.5 manifests, correlates CVSS v3.1 + FIRST EPSS + CISA KEV active-exploit feeds, flags restricted copyleft licenses (`AGPL-3.0`, `GPL-3.0`), and outputs composite risk scores (`PASS` / `WARN` / `BLOCK`).
3. **SLSA v1.0 Level 3 Provenance Verifier (`guardian/slsa_verifier.py`)**: Generates and verifies `https://in-toto.io/Statement/v1` + `https://slsa.dev/provenance/v1` signed envelopes, checking builder identity, OIDC issuer, pinned 40-char git commit SHAs, and artifact `sha256` digests.
4. **Kubernetes AdmissionReview v1 Controller (`guardian/admission_webhook.py`, `cli.py`)**: Rejects mutable `:latest` tags, `privileged: true`, `hostNetwork`, missing `readOnlyRootFilesystem`, dropped capabilities gaps, unattested digests, and CISA KEV-compromised SBOMs with HTTP `403` JSON responses.
5. **Sigstore Cosign Keyless & Rekor Merkle Transparency (`guardian/rekor_cosign.py`, `guardian/kyverno_compiler.py`)**: Verifies Fulcio OIDC SAN certificates + RFC 6962 Rekor Merkle inclusion proofs and compiles `kyverno.io/v1` `ClusterPolicy` YAML manifests (`verifyImages` + Pod Security Restricted).
6. **Runtime Binary Drift & Tamper-Evident Audit Ledger (`guardian/runtime_drift.py`, `guardian/guardian_orchestrator.py`)**: Detects post-deployment writable `/tmp` drops, unapproved binaries, and executable hash tampering while recording all admission and `SIGKILL` verdicts into a SHA-256 hash chain.
7. **Live Admission Webhook, Prometheus & Hardened Packaging (`guardian/metrics_and_webhook_server.py`, `Dockerfile`, `deploy/`)**: Exposes `/healthz`, `/status`, `/metrics`, and `POST /validate` (`AdmissionReview v1`) on `:9112`, accompanied by a Grafana dashboard, non-root `USER 10001:10001` Docker image, and Helm Chart (`ValidatingWebhookConfiguration`).

---

## 💻 Quick Start & Verification

```bash
git clone https://github.com/shrutibawase/ebpf-supply-chain-guardian.git
cd ebpf-supply-chain-guardian
pip install -r requirements.txt

# Run Supply Chain & Unified Control-Plane Verification Demos
python cli.py
python cli.py --control-plane
python cli.py --serve --port 9112

# Execute Automated Unit, Control-Plane & Live HTTP E2E Tests (11/11 Passing)
python -m unittest discover tests -v
```

### Container & Kubernetes Helm Deployment
```bash
# Non-root Docker image
docker build -t ebpf-supply-chain-guardian:1.0.0 .
docker run -d -p 9112:9112 --read-only ebpf-supply-chain-guardian:1.0.0

# Kubernetes Helm Chart + ValidatingWebhookConfiguration
helm upgrade --install ebpf-guardian ./deploy/helm/ebpf-guardian --namespace security-ops --create-namespace
```

---

## 📖 Architecture Documentation

- [eBPF Runtime Enforcement, CycloneDX SBOM & SLSA v1.0 Architecture](docs/ebpf-and-slsa-architecture.md)
- [Sigstore Cosign/Rekor, Kyverno Policies & Runtime Drift Architecture](docs/sigstore-kyverno-and-drift-detection.md)
- [Production Docker, Helm Webhook & Prometheus Deployment Guide](docs/production-webhook-and-ebpf-deployment.md)
- [Security Policy & Supply-Chain Threat Model](SECURITY.md)
- [Release Changelog (v1.0.0)](CHANGELOG.md)

---

**Release Sign-Off:** `v1.0.0` Production Ready — Architected by [Shruti Bawase](https://github.com/shrutibawase)
