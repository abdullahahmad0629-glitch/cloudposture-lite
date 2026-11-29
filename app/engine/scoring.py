SEVERITY_SCORES = {
    "critical": 90,
    "high": 70,
    "medium": 50,
    "low": 20,
}

INTERNET_EXPOSED_RULES = {
    "PUBLIC_STORAGE",
    "OPEN_INGRESS",
}


def score_finding(rule_id: str, severity: str) -> tuple[int, str]:
    severity = severity.lower()

    if severity not in SEVERITY_SCORES:
        raise ValueError("Unknown severity level")

    score = SEVERITY_SCORES[severity]
    reason = f"{severity} severity = {score}"

    if rule_id in INTERNET_EXPOSED_RULES:
        score += 10
        reason += "; internet-exposed +10"

    return min(score, 100), reason


def prioritize(findings: list[dict]) -> list[dict]:
    return sorted(
        findings,
        key=lambda finding: finding["risk_score"],
        reverse=True,
    )