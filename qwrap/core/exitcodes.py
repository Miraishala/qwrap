"""Process exit codes: the public CI contract documented in the README."""

from enum import IntEnum


class ExitCode(IntEnum):
    PASS = 0
    GATE_FAILED = 1
    """Findings over threshold, new/worsened vs baseline, or expired sunset."""
    USAGE = 2
    """Invalid usage or configuration; nothing was evaluated."""
    SCAN = 3
    """Scan error, partial scan, or internal error: the result is incomplete."""
    VERIFY = 4


PRECEDENCE: tuple[ExitCode, ...] = (
    ExitCode.USAGE,
    ExitCode.SCAN,
    ExitCode.VERIFY,
    ExitCode.GATE_FAILED,
    ExitCode.PASS,
)
"""Most severe first: when one run produces several outcomes, the earliest here wins."""


def combine(*codes: ExitCode) -> ExitCode:
    return min(codes, key=PRECEDENCE.index, default=ExitCode.PASS)
