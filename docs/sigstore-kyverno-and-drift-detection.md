# Sigstore Cosign/Rekor, Kyverno Policies & Runtime Drift Architecture

## Overview

Day 2 extends **eBPF Supply Chain Guardian** with keyless OIDC container transparency verification, automated Kyverno policy-as-code compilation, runtime executable drift detection, and a tamper-evident incident ledger.

## 1. Sigstore Cosign & Rekor Merkle Transparency (`guardian/rekor_cosign.py`)
- Verifies Fulcio keyless certificates bound to OIDC issuers (`https://token.actions.githubusercontent.com`) and organization-scoped Subject SAN workflow identities.
- Computes RFC 6962-style SHA-256 leaf (`0x00 || payload`) and internal node (`0x01 || left || right`) hashes across sibling inclusion proofs to authenticate immutable Rekor transparency log entries.

## 2. Kyverno ClusterPolicy Compilation (`guardian/kyverno_compiler.py`)
- Compiles `kyverno.io/v1` `ClusterPolicy` manifests enforcing:
  - `verifyImages` keyless OIDC + Rekor checks with `mutateDigest: true` and `verifyDigest: true`.
  - Pod Security Standards (`Restricted`): `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, and `@sha256:` digest pinning.

## 3. Container Drift Detection & Hash-Chained Ledger (`guardian/runtime_drift.py`, `guardian/guardian_orchestrator.py`)
- Registers immutable image executable SHA-256 baselines and flags:
  - `WRITABLE_TMP_DROP`: binaries launched from `/tmp/`, `/var/tmp/`, `/dev/shm/`, or `/run/`.
  - `UNAPPROVED_BINARY`: unknown binaries absent from the signed container baseline.
  - `HASH_MISMATCH`: in-place tampering against approved executable paths.
- Records every admission verification, drift check, and eBPF `SIGKILL` event into a SHA-256 hash-chained `SecurityIncidentLedger` with end-to-end `verify_chain()` integrity auditing.
