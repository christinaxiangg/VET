"""Desktop GUI for vet.

The GUI is a thin shell over the same pipeline as the CLI: it never decides
verdicts, never writes to SQLite directly and never executes a scanned file.
"""

from vet.gui.service import GuiScanService, ScanOutcome

__all__ = ["GuiScanService", "ScanOutcome"]
