"""Error hierarchy; each error carries the exit code it maps to."""

from qwrap.core.exitcodes import ExitCode


class QbomError(Exception):
    exit_code: ExitCode = ExitCode.SCAN


class ConfigError(QbomError):
    exit_code = ExitCode.USAGE


class UnsafeInput(QbomError):
    """Untrusted input rejected by a guardrail (size limit, encoding, structure)."""

    exit_code = ExitCode.SCAN
