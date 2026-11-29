from datetime import date

from .inventory import build_inventory
from .schema import Snapshot
from .scoring import score_finding, prioritize

from .rules import (
    default_rule_config,
    validate_params,
    check_public_storage,
    check_open_ingress,
    check_unencrypted,
    check_stale_key,
    check_logging,
)


RULE_VERSION = "1.0.0"

RULES = {
    "PUBLIC_STORAGE": {
        "title": "Public Storage",
        "severity": "critical",
        "check": check_public_storage,
        "recommendation": "Disable public access to the S3 bucket.",
    },
    "OPEN_INGRESS": {
        "title": "Open Ingress",
        "severity": "high",
        "check": check_open_ingress,
        "recommendation": "Restrict sensitive ports to trusted networks.",
    },
    "UNENCRYPTED_STORAGE": {
        "title": "Unencrypted Storage",
        "severity": "medium",
        "check": check_unencrypted,
        "recommendation": "Enable encryption at rest.",
    },
    "STALE_ACCESS_KEY": {
        "title": "Stale Access Key",
        "severity": "high",
        "check": check_stale_key,
        "recommendation": "Rotate or revoke the stale access key.",
    },
    "LOGGING_DISABLED": {
        "title": "Logging Disabled",
        "severity": "medium",
        "check": check_logging,
        "recommendation": "Configure and enable CloudTrail logging.",
    },
}


def analyze(
    assets: list[dict],
    rule_config: dict,
    as_of: date,
) -> list[dict]:

    findings = []
    defaults = default_rule_config()

    for rule_id, rule in RULES.items():

        config = rule_config.get(
            rule_id, defaults[rule_id]
        )

        if not config["enabled"]:
            continue

        params = validate_params(
            rule_id, config["params"]
        )

        for asset in assets:

            hits = rule["check"](asset, params, as_of)

            for hit in hits:

                score, score_reason = score_finding(
                    rule_id, rule["severity"]
                )

                findings.append({
                    "rule_id": rule_id,
                    "rule_version": RULE_VERSION,
                    "rule_title": rule["title"],
                    "asset_id": asset["asset_id"],
                    "severity": rule["severity"],
                    "risk_score": score,
                    "score_reason": score_reason,
                    "reason": hit["reason"],
                    "evidence": hit["evidence"],
                    "recommendation": rule["recommendation"],
                    "status": "open",
                    "status_note": None,
                })

    return prioritize(findings)