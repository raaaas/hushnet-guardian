"""Detection engine + rule catalogue."""
from .engine import DetectionEngine
from .rules import RULES, rule_meta

__all__ = ["DetectionEngine", "RULES", "rule_meta"]
