"""FR-4 Risk prioritisation.  OWNER: Saad

Give each finding a risk_score (0-100) AND a text explanation of how it was computed
(e.g. "critical severity = 90; internet-exposed +10"). Sort highest risk first.
"""


def score_finding(rule_id: str, severity: str) -> tuple[int, str]:
    raise NotImplementedError("TODO(Saad)")


def prioritize(findings: list[dict]) -> list[dict]:
    raise NotImplementedError("TODO(Saad)")
