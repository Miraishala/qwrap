"""Verification report models separating deterministic verdict from volatile measurements."""

from pydantic import BaseModel, ConfigDict, Field

from qwrap.core.jsonio import canonical_sha512


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class CheckResult(_Model):
    name: str
    passed: bool
    detail: str
    severity: str = "error"


class VerifyMeasurements(_Model):
    """Non-hashed runtime measurements (latency, handshake byte sizes)."""

    samplesMs: tuple[float, ...] = ()
    p50Ms: float | None = None
    p95Ms: float | None = None
    clientHelloBytes: int | None = None
    serverHelloBytes: int | None = None


class VerifyReport(_Model):
    target: str
    profile: str
    passed: bool
    checks: tuple[CheckResult, ...]
    verdictSha512: str = ""
    measurements: VerifyMeasurements | None = Field(default=None)

    def with_verdict_hash(self) -> "VerifyReport":
        """Hash ONLY deterministic verdict fields with CNSA 2.0 SHA-512 (never latency timings)."""
        digest = canonical_sha512(
            {
                "target": self.target,
                "profile": self.profile,
                "passed": self.passed,
                "checks": [c.model_dump() for c in self.checks],
            }
        )
        return self.model_copy(update={"verdictSha512": digest})
