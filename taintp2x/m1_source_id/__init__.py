"""Module 1: Hybrid Taint Source Identification (Pre-defined + LLM-assisted)."""

from .ast_finder import PredefinedSourceFinder, load_predefined_sources
from .slicer import CodeSlicer
from .spec_gen import SourceSpecGenerator

__all__ = [
    "PredefinedSourceFinder",
    "load_predefined_sources",
    "CodeSlicer",
    "SourceSpecGenerator",
]
