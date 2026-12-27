from __future__ import annotations

from datetime import datetime

from sqlalchemy import delete, select

from shared.definitions.intel import (
    MAX_ENDPOINTS_PER_SCAN,
    MAX_LIST_ITEMS,
    MAX_NAME_LENGTH,
    TLS_ANALYSIS_STAGE,
    TLS_VERSION_LABELS,
)
from shared.definitions.intensity import TransportTool
from shared.enums.scan import AssetKind, Intensity, Phase, StageGroup, StageRole
from shared.logging import get_logger
from shared.models.http_asset import HttpAsset
from shared.models.intel import TlsEndpoint
from shared.services.intel.names import clean
from shared.services.intel.tls_grade import TlsObservation, grade, version_key
from shared.utils.datetime import normalize_datetime, utc_now
from shared.utils.text import counted
from stages.base import ALL_TARGETS, Stage, StageResult
from stages.tls_analysis.config import TlsAnalysisConfig
from tools.tlsx.client import TlsxClient, TlsxError

logger = get_logger(__name__)

_PER_ENDPOINT_SECONDS = 6
_MIN_RUN = 120
_MAX_RUN = 3600
_CONCURRENCY = 25


def _moment(value) -> datetime | None:
    if isinstance(value, datetime):
        return normalize_datetime(value)
    if not isinstance(value, str) or not value:
        return None
    try:
        return normalize_datetime(datetime.fromisoformat(value.replace("Z", "+00:00")))
    except ValueError:
        return None


def _list(value) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(v) for v in value if v][:MAX_LIST_ITEMS]


def _ciphers(record: dict, kind: str) -> list[str]:
    out: list[str] = []
    for entry in record.get("cipher_enum") or []:
        if not isinstance(entry, dict):
            continue
        version = TLS_VERSION_LABELS.get(str(entry.get("version") or ""), "")
        for suite in (entry.get("ciphers") or {}).get(kind) or []:
            label = f"{suite} ({version})" if version else str(suite)
            if label not in out:
                out.append(label)
    return out[:MAX_LIST_ITEMS]


def _label(version: str | None) -> str | None:
    key = version_key(version)
    return TLS_VERSION_LABELS.get(key, version) if key else version


class TlsAnalysisStage(Stage):
    name = TLS_ANALYSIS_STAGE
    title = "TLS analysis"
    description = (
        "Grade each HTTPS endpoint on the protocol versions and cipher suites it "
        "accepts and on the certificate it serves."
    )
    phase = Phase.DEPTH.value
    depends_on = frozenset({"http_probe"})
    group = StageGroup.WEB.value
    role = StageRole.SUPPORT.value
    consumes = frozenset({AssetKind.HTTP_ASSETS.value})
    applies_to = ALL_TARGETS
    tools = ("tlsx",)
    transport_tool = TransportTool.HTTPX.value
    touches_target = True
    passive_capable = True
    config_model = TlsAnalysisConfig

    def run(self) -> StageResult:
        self._check_abort()
        assets, over = self._endpoints()
        if not assets:
            return StageResult(counts={"tls_endpoints": 0})

        cfg: TlsAnalysisConfig = self.cfg
        passive = self.ctx.resolved.intensity == Intensity.PASSIVE.value
        probed: dict[tuple[str, int], dict] = {}
        warnings: list[str] = []
        if cfg.enumerate and not passive:
            try:
                probed = self._enumerate(list(assets))
            except TlsxError as exc:
                warnings.append(f"{exc}. Grades come from the web probe's handshake.")

        now = utc_now()
        rows = []
        for (host, port), asset in assets.items():
            self._check_abort()
            rows.append(self._row(host, port, asset, probed.get((host, port)), now))

        self.session.execute(
            delete(TlsEndpoint).where(TlsEndpoint.scan_id == self.ctx.scan_id)
        )
        self.session.add_all(rows)
        self.session.commit()

        failing = sum(1 for r in rows if r.grade in ("C", "D", "F"))
        self.emit_progress(
            f"{counted(len(rows), 'endpoint')} graded, {failing} at C or below"
        )
        if over:
            warnings.append(
                f"{counted(over, 'endpoint')} over the {MAX_ENDPOINTS_PER_SCAN:,} cap not graded."
            )
        return StageResult(
            counts={"tls_endpoints": len(rows), "tls_failing": failing},
            warnings=warnings,
            partial=bool(warnings),
        )

    def _endpoints(self) -> tuple[dict[tuple[str, int], HttpAsset], int]:
        found: dict[tuple[str, int], HttpAsset] = {}
        rows = (
            self.session.execute(
                select(HttpAsset).where(
                    HttpAsset.scan_id == self.ctx.scan_id,
                    HttpAsset.scheme == "https",
                )
            )
            .scalars()
            .all()
        )
        for asset in rows:
            host = clean(asset.host or "")
            port = asset.port or 443
            if host:
                found.setdefault((host, port), asset)
        keys = sorted(found)
        kept = {k: found[k] for k in keys[:MAX_ENDPOINTS_PER_SCAN]}
        return kept, len(keys) - len(kept)

    def _enumerate(
        self, endpoints: list[tuple[str, int]]
    ) -> dict[tuple[str, int], dict]:
        budget = max(
            _MIN_RUN,
            min(
                _MAX_RUN, -(-len(endpoints) // _CONCURRENCY) * _PER_ENDPOINT_SECONDS * 4
            ),
        )
        client = TlsxClient(
            timeout=max(self.transport.timeout or 10, 5),
            concurrency=_CONCURRENCY,
            recorder=self.ctx.recorder,
            extra_args=self.ctx.resolved.tool_args("tlsx"),
        )
        self.emit_progress(f"enumerating TLS on {counted(len(endpoints), 'endpoint')}")
        result = client.analyse([f"{h}:{p}" for h, p in endpoints], timeout=budget)
        out: dict[tuple[str, int], dict] = {}
        for rec in result.json_records:
            host = clean(str(rec.get("host") or ""))
            try:
                port = int(rec.get("port") or 443)
            except (TypeError, ValueError):
                continue
            if host:
                out[(host, port)] = rec
        return out

    def _row(
        self,
        host: str,
        port: int,
        asset: HttpAsset,
        rec: dict | None,
        now: datetime,
    ) -> TlsEndpoint:
        if rec is not None:
            fingerprints = rec.get("fingerprint_hash")
            issuer_org = rec.get("issuer_org")
            obs = TlsObservation(
                reached=bool(rec.get("probe_status", True)) and not rec.get("error"),
                negotiated=rec.get("tls_version"),
                versions=_list(rec.get("version_enum")),
                weak_ciphers=_ciphers(rec, "weak"),
                insecure_ciphers=_ciphers(rec, "insecure"),
                not_before=_moment(rec.get("not_before")),
                not_after=_moment(rec.get("not_after")),
                expired=bool(rec.get("expired")),
                self_signed=bool(rec.get("self_signed")),
                untrusted=bool(rec.get("untrusted")),
                mismatched=bool(rec.get("mismatched")),
                revoked=bool(rec.get("revoked")),
                wildcard=bool(rec.get("wildcard_certificate")),
                signature_algorithm=rec.get("signature_algorithm") or None,
                enumerated=bool(rec.get("version_enum")),
            )
            subject = rec.get("subject_cn")
            sans = _list(rec.get("subject_an"))
            issuer = (
                issuer_org[0]
                if isinstance(issuer_org, list) and issuer_org
                else rec.get("issuer_cn")
            )
            cipher = rec.get("cipher")
            fingerprint = (
                fingerprints.get("sha256") if isinstance(fingerprints, dict) else None
            )
            ip = rec.get("ip") or asset.ip
            source = "tlsx"
        else:
            sans = _list(asset.tls_sans)
            obs = TlsObservation(
                reached=bool(asset.tls_version or asset.tls_not_after),
                negotiated=asset.tls_version,
                not_before=asset.tls_not_before,
                not_after=asset.tls_not_after,
                expired=bool(asset.tls_expired),
                self_signed=bool(asset.tls_self_signed),
                mismatched=bool(sans) and not any(_covers(s, host) for s in sans),
                wildcard=any(s.startswith("*.") for s in sans),
            )
            subject = asset.tls_subject_cn
            issuer = asset.tls_issuer_org or asset.tls_issuer_cn
            cipher = asset.tls_cipher
            fingerprint = asset.tls_fingerprint
            ip = asset.ip
            source = "httpx"
        verdict = grade(obs, now)
        versions = sorted(
            {_label(v) for v in obs.versions if _label(v)}
            | ({_label(obs.negotiated)} if obs.negotiated else set())
        )
        return TlsEndpoint(
            scan_id=self.ctx.scan_id,
            target_id=self.ctx.target_id,
            project_id=self.ctx.project_id,
            host=host[:MAX_NAME_LENGTH],
            port=port,
            ip=(str(ip)[:45] if ip else None),
            reached=obs.reached,
            tls_version=(_label(obs.negotiated) or None)
            and _label(obs.negotiated)[:20],
            cipher=str(cipher)[:120] if cipher else None,
            versions=[v for v in versions if v],
            weak_ciphers=obs.weak_ciphers,
            insecure_ciphers=obs.insecure_ciphers,
            subject_cn=str(subject)[:MAX_NAME_LENGTH] if subject else None,
            sans=[s[:MAX_NAME_LENGTH] for s in sans],
            issuer=str(issuer)[:MAX_NAME_LENGTH] if issuer else None,
            signature_algorithm=(obs.signature_algorithm or None)
            and obs.signature_algorithm[:60],
            fingerprint=str(fingerprint)[:80] if fingerprint else None,
            not_before=obs.not_before,
            not_after=obs.not_after,
            days_left=verdict.days_left,
            self_signed=obs.self_signed,
            wildcard=obs.wildcard,
            grade=verdict.grade,
            issues=verdict.issues,
            source=source,
            discovered_at=now,
        )


def _covers(san: str, host: str) -> bool:
    san = clean(san) if not san.startswith("*.") else san.lower()
    if san.startswith("*."):
        base = san[2:]
        head, _, rest = host.partition(".")
        return bool(head) and rest == base
    return san == host
