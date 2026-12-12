"""
FalconCore Security Agent: endpoint threat detection and file-hash DLP for macOS, Windows and Linux.
"""

__version__ = "2.6.0"
__author__ = "FalconCore"

from .main import FalconCoreAgent

__all__ = ["FalconCoreAgent"]