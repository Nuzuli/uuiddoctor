"""uuiddoctor: inspect, diagnose and generate UUIDs in plain language."""

from uuiddoctor.core import UuidReport, generate, inspect, render, render_batch

__version__ = "0.1.0"
__all__ = ["UuidReport", "__version__", "generate", "inspect", "render", "render_batch"]
