"""Tool trust management: pins in tools.lock and verification of scanners."""

from vet.trust.lockfile import load_lockfile
from vet.trust.verifier import TrustManager

__all__ = ["TrustManager", "load_lockfile"]
