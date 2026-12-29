from .structural import StructuralEngine

__all__ = ["SemanticEngine", "StructuralEngine"]


def __getattr__(name: str):
    if name == "SemanticEngine":
        from .semantic import SemanticEngine

        return SemanticEngine
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

