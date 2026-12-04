"""Discovery orchestrator: routes targets to deterministic scanners."""

from pathlib import Path

from qwrap.core.audit import AuditLog
from qwrap.core.catalogs import Catalogs
from qwrap.core.config import Config
from qwrap.core.errors import UnsafeInput
from qwrap.discover import certs, envoy, ipsec, kubernetes, nginx, terraform, tls_endpoint
from qwrap.discover.models import DiscoveredFact, ScannerInfo, ScanResult
from qwrap.discover.walker import is_host_port, iter_files


def run_discovery(
    targets: tuple[str, ...],
    config: Config,
    catalogs: Catalogs,
    offline: bool,
    audit: AuditLog,
) -> ScanResult:
    facts: list[DiscoveredFact] = []
    errors: list[str] = []
    partial = False
    scanners: dict[str, ScannerInfo] = {
        s.name: s
        for s in (
            certs.scanner_info(),
            nginx.scanner_info(),
            envoy.scanner_info(),
            kubernetes.scanner_info(),
            terraform.scanner_info(),
            ipsec.scanner_info(),
        )
    }

    max_bytes = config.limits.max_file_bytes
    max_files = config.limits.max_files
    timeout = float(config.limits.timeout_seconds)

    for target in targets:
        audit.record("scan_started", target=target)
        before = len(facts)
        if is_host_port(target):
            if offline:
                partial = True
                msg = f"{target}: skipped network target in --offline mode"
                errors.append(msg)
                audit.record("scan_error", target=target, error=msg)
                continue
            ep_facts, caps, err = tls_endpoint.scan_endpoint(target, timeout)
            scanners["openssl"] = tls_endpoint.scanner_info(caps)
            facts.extend(ep_facts)
            if err:
                partial = True
                errors.append(err)
                audit.record("scan_error", target=target, error=err)
        else:
            path = Path(target)
            try:
                files = iter_files(path, config.exclude, max_files)
            except UnsafeInput as exc:
                partial = True
                errors.append(str(exc))
                audit.record("scan_error", target=target, error=str(exc))
                continue

            for fpath, rel in files:
                try:
                    facts.extend(certs.scan_file(fpath, rel, max_bytes))
                    facts.extend(nginx.scan_file(fpath, rel, max_bytes))
                    facts.extend(envoy.scan_file(fpath, rel, max_bytes))
                    facts.extend(kubernetes.scan_file(fpath, rel, max_bytes))
                    facts.extend(terraform.scan_file(fpath, rel, max_bytes, catalogs))
                    facts.extend(ipsec.scan_file(fpath, rel, max_bytes))
                except UnsafeInput as exc:
                    partial = True
                    errors.append(str(exc))
                    audit.record("scan_error", target=rel, error=str(exc))

        audit.record("scan_finished", target=target, facts=len(facts) - before)

    # Deduplicate by sort_key and sort deterministically
    unique: dict[tuple[str, str, str, str], DiscoveredFact] = {}
    for fact in facts:
        unique.setdefault(fact.sort_key(), fact)
    ordered = tuple(unique[k] for k in sorted(unique))

    return ScanResult(
        facts=ordered,
        scanners=tuple(scanners[k] for k in sorted(scanners)),
        partial=partial,
        errors=tuple(errors),
    )
