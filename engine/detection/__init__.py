"""Drift and posture detectors.

Every detector returns *draft* findings: plain dicts with the observed
change, evidence, risk factor IDs and a confidence level. engine/analysis.py
turns drafts into complete findings by adding the risk score, explanation
and a deterministic finding ID.
"""
