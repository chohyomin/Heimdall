from .report import format_report

__all__ = ["HeimdallCore", "format_report"]


def __getattr__(name: str):
    if name == "HeimdallCore":
        from .core import HeimdallCore

        return HeimdallCore
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

