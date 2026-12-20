"""CycloneDX SBOM Dependency, CVE/EPSS/KEV Vulnerability & License Policy Analyzer."""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


DEFAULT_BLOCKED_LICENSES = ("AGPL-3.0", "AGPL-3.0-only", "GPL-3.0", "GPL-3.0-only")


@dataclass(frozen=True)
class CVEAdvisory:
    """Vulnerability advisory record with CVSS v3.1, EPSS probability, and CISA KEV flag."""

    cve_id: str
    package_name: str
    affected_versions: Tuple[str, ...]
    fixed_version: str
    cvss_score: float
    epss_score: float
    is_kev: bool = False
    summary: str = ""

    @property
    def severity(self) -> str:
        if self.cvss_score >= 9.0:
            return "CRITICAL"
        if self.cvss_score >= 7.0:
            return "HIGH"
        if self.cvss_score >= 4.0:
            return "MEDIUM"
        return "LOW"


@dataclass(frozen=True)
class SBOMComponent:
    """Normalized CycloneDX software component."""

    name: str
    version: str
    purl: str
    licenses: Tuple[str, ...] = ()
    sha256: str = ""


@dataclass(frozen=True)
class VulnerabilityFinding:
    """Matched vulnerability finding against a specific SBOM component."""

    component_name: str
    installed_version: str
    cve_id: str
    severity: str
    cvss_score: float
    epss_score: float
    is_kev: bool
    fixed_version: str
    summary: str


@dataclass
class SBOMPolicyReport:
    """Aggregated SBOM vulnerability, KEV, license, and risk gating decision."""

    image_ref: str
    spec_version: str
    component_count: int
    status: str  # PASS, WARN, BLOCK
    risk_score: float
    findings: List[VulnerabilityFinding] = field(default_factory=list)
    blocked_licenses: List[str] = field(default_factory=list)
    block_reasons: List[str] = field(default_factory=list)


def default_cve_advisories() -> List[CVEAdvisory]:
    """Return curated CVE advisories modeled on NVD + CISA KEV + FIRST EPSS feeds."""
    return [
        CVEAdvisory(
            cve_id="CVE-2024-21626",
            package_name="runc",
            affected_versions=("1.1.10", "1.1.11"),
            fixed_version="1.1.12",
            cvss_score=8.6,
            epss_score=0.91,
            is_kev=True,
            summary="Leaky internal file descriptor container breakout in runc",
        ),
        CVEAdvisory(
            cve_id="CVE-2024-3094",
            package_name="xz-utils",
            affected_versions=("5.6.0", "5.6.1"),
            fixed_version="5.6.2",
            cvss_score=10.0,
            epss_score=0.96,
            is_kev=True,
            summary="Supply-chain backdoor in liblzma build artifacts",
        ),
        CVEAdvisory(
            cve_id="CVE-2023-44487",
            package_name="golang.org/x/net",
            affected_versions=("0.15.0", "0.16.0"),
            fixed_version="0.17.0",
            cvss_score=7.5,
            epss_score=0.84,
            is_kev=True,
            summary="HTTP/2 Rapid Reset stream cancellation DoS",
        ),
        CVEAdvisory(
            cve_id="CVE-2024-45337",
            package_name="golang.org/x/crypto",
            affected_versions=("0.29.0", "0.30.0"),
            fixed_version="0.31.0",
            cvss_score=9.1,
            epss_score=0.68,
            is_kev=False,
            summary="Authorization bypass via misuse of ServerConfig.PublicKeyCallback",
        ),
        CVEAdvisory(
            cve_id="CVE-2024-6345",
            package_name="setuptools",
            affected_versions=("69.0.0", "69.5.1"),
            fixed_version="70.0.0",
            cvss_score=8.8,
            epss_score=0.42,
            is_kev=False,
            summary="Remote code execution via download_url package index parsing",
        ),
        CVEAdvisory(
            cve_id="CVE-2024-24790",
            package_name="openssl",
            affected_versions=("3.0.12", "3.0.13"),
            fixed_version="3.0.14",
            cvss_score=6.5,
            epss_score=0.14,
            is_kev=False,
            summary="TLS certificate parsing edge case under legacy SAN formats",
        ),
    ]


class SBOMSupplyChainAnalyzer:
    """Validates CycloneDX SBOMs and enforces CVE/KEV/EPSS and license policies."""

    def __init__(
        self,
        advisories: Optional[List[CVEAdvisory]] = None,
        blocked_licenses: Tuple[str, ...] = DEFAULT_BLOCKED_LICENSES,
        max_allowed_cvss: float = 8.9,
        epss_alert_threshold: float = 0.70,
    ) -> None:
        self.advisories: List[CVEAdvisory] = (
            list(advisories) if advisories is not None else default_cve_advisories()
        )
        self.blocked_licenses = set(blocked_licenses)
        self.max_allowed_cvss = max_allowed_cvss
        self.epss_alert_threshold = epss_alert_threshold

    def parse_cyclonedx(self, sbom: Dict[str, object]) -> List[SBOMComponent]:
        """Parse and validate a CycloneDX JSON document into normalized components."""
        if sbom.get("bomFormat") != "CycloneDX":
            raise ValueError("Invalid SBOM: bomFormat must equal 'CycloneDX'")

        raw_components = sbom.get("components", [])
        if not isinstance(raw_components, list):
            raise ValueError("Invalid SBOM: components must be a list")

        components: List[SBOMComponent] = []
        for item in raw_components:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name", "")).strip()
            version = str(item.get("version", "")).strip()
            purl = str(item.get("purl", "")).strip()
            if not name or not version:
                raise ValueError("Invalid SBOM component: name and version are required")

            parsed_licenses: List[str] = []
            for lic in item.get("licenses", []):
                if isinstance(lic, dict):
                    if "license" in lic and isinstance(lic["license"], dict):
                        lic_id = lic["license"].get("id") or lic["license"].get("name")
                        if lic_id:
                            parsed_licenses.append(str(lic_id))
                    elif "expression" in lic:
                        parsed_licenses.append(str(lic["expression"]))

            sha256_hash = ""
            for h in item.get("hashes", []):
                if isinstance(h, dict) and str(h.get("alg", "")).upper() == "SHA-256":
                    sha256_hash = str(h.get("content", ""))
                    break

            components.append(
                SBOMComponent(
                    name=name,
                    version=version,
                    purl=purl,
                    licenses=tuple(parsed_licenses),
                    sha256=sha256_hash,
                )
            )
        return components

    def analyze(self, sbom: Dict[str, object], image_ref: str = "") -> SBOMPolicyReport:
        """Analyze CycloneDX SBOM components against security & license policies."""
        components = self.parse_cyclonedx(sbom)
        spec_version = str(sbom.get("specVersion", "1.5"))

        if not image_ref:
            meta = sbom.get("metadata", {})
            if isinstance(meta, dict) and isinstance(meta.get("component"), dict):
                image_ref = str(meta["component"].get("name", "unknown-artifact"))

        findings: List[VulnerabilityFinding] = []
        blocked_license_hits: List[str] = []
        block_reasons: List[str] = []

        for comp in components:
            for lic in comp.licenses:
                if lic in self.blocked_licenses:
                    hit = f"{comp.name}@{comp.version} ({lic})"
                    blocked_license_hits.append(hit)
                    block_reasons.append(f"Disallowed copyleft license detected: {hit}")

            for adv in self.advisories:
                if adv.package_name == comp.name and comp.version in adv.affected_versions:
                    finding = VulnerabilityFinding(
                        component_name=comp.name,
                        installed_version=comp.version,
                        cve_id=adv.cve_id,
                        severity=adv.severity,
                        cvss_score=adv.cvss_score,
                        epss_score=adv.epss_score,
                        is_kev=adv.is_kev,
                        fixed_version=adv.fixed_version,
                        summary=adv.summary,
                    )
                    findings.append(finding)

                    if adv.is_kev:
                        block_reasons.append(
                            f"CISA KEV active exploit {adv.cve_id} in {comp.name}@{comp.version} (fix: {adv.fixed_version})"
                        )
                    elif adv.cvss_score > self.max_allowed_cvss:
                        block_reasons.append(
                            f"Critical CVSS {adv.cvss_score:.1f} {adv.cve_id} in {comp.name}@{comp.version} (fix: {adv.fixed_version})"
                        )

        risk_score = self._compute_risk_score(findings, blocked_license_hits)

        if block_reasons:
            status = "BLOCK"
        elif any(f.epss_score >= self.epss_alert_threshold or f.severity == "HIGH" for f in findings):
            status = "WARN"
        else:
            status = "PASS"

        return SBOMPolicyReport(
            image_ref=image_ref or "unknown-artifact",
            spec_version=spec_version,
            component_count=len(components),
            status=status,
            risk_score=risk_score,
            findings=findings,
            blocked_licenses=blocked_license_hits,
            block_reasons=block_reasons,
        )

    def _compute_risk_score(
        self,
        findings: List[VulnerabilityFinding],
        blocked_license_hits: List[str],
    ) -> float:
        score = 0.0
        for finding in findings:
            kev_bonus = 25.0 if finding.is_kev else 0.0
            score += (finding.cvss_score * 3.0) + (finding.epss_score * 20.0) + kev_bonus
        score += len(blocked_license_hits) * 20.0
        return round(min(100.0, score), 2)
