# Production Docker, Helm Webhook & Prometheus Deployment Guide

## Container Hardening & Verification

`ebpf-supply-chain-guardian` ships a multi-stage Python 3.13 container executing as unprivileged UID/GID `10001:10001`:

```bash
docker build -t ghcr.io/shrutibawase/ebpf-supply-chain-guardian:1.0.0 .
docker run -d -p 9112:9112 --read-only --cap-drop=ALL ghcr.io/shrutibawase/ebpf-supply-chain-guardian:1.0.0
curl -fsS http://127.0.0.1:9112/healthz
```

## Kubernetes ValidatingWebhook & Helm Deployment

Deploy the Helm chart (`deploy/helm/ebpf-guardian`) into `security-ops` with `ValidatingWebhookConfiguration`:

```bash
helm upgrade --install ebpf-guardian ./deploy/helm/ebpf-guardian \
  --namespace security-ops \
  --create-namespace \
  --set webhook.failurePolicy=Fail
```

### Webhook Safety Exclusions
- `kube-system` and `kube-public` are excluded in `namespaceSelector` to avoid blocking core Kubernetes control-plane bootstrap loops.
- `ValidatingWebhookConfiguration` invokes `POST /validate` over `admission.k8s.io/v1` with `sideEffects: None` and a 10-second timeout.

## Observability & Grafana

- Prometheus scrapes `:9112/metrics` via pod annotations (`prometheus.io/scrape: "true"`).
- Import `deploy/grafana_guardian_dashboard.json` (`uid: ebpf-supply-chain-guardian-v1`) to track admission allow/deny velocity, eBPF `SIGKILL` interventions, container drift detections, SBOM composite risk score, and SHA-256 audit ledger validity (`guardian_ledger_chain_valid == 1`).
