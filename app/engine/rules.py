from datetime import date
from ipaddress import ip_network


def make_hit(reason, field, actual, expected):
    return {
        "reason": reason,
        "evidence": {
            "field": field,
            "actual": actual,
            "expected": expected,
        },
    }


# T1: Public storage
def check_public_storage(
    asset: dict, params: dict, as_of: date
) -> list[dict]:

    if asset["type"] != "s3_bucket":
        return []

    if asset["attrs"]["public_access"]:
        return [
            make_hit(
                "S3 bucket allows public access",
                "public_access",
                True,
                False,
            )
        ]

    return []


# T2: Permissive network access
def check_open_ingress(
    asset: dict, params: dict, as_of: date
) -> list[dict]:

    if asset["type"] != "security_group":
        return []

    hits = []
    sensitive_ports = params.get("sensitive_ports", [22, 3389])

    for rule in asset["attrs"]["inbound"]:
        network = ip_network(rule["source"])

        if network.prefixlen != 0:
            continue

        exposed_ports = [
            port for port in sensitive_ports
            if rule["protocol"] == "all"
            or rule["from_port"] <= port <= rule["to_port"]
        ]

        if exposed_ports:
            hits.append(
                make_hit(
                    f"Sensitive ports exposed: {exposed_ports}",
                    "inbound",
                    rule,
                    "Restrict access to trusted networks",
                )
            )

    return hits


# T3: Missing encryption
def check_unencrypted(
    asset: dict, params: dict, as_of: date
) -> list[dict]:

    if asset["type"] not in {
        "s3_bucket", "volume", "database"
    }:
        return []

    if not asset["attrs"]["encrypted"]:
        return [
            make_hit(
                "Storage encryption is disabled",
                "encrypted",
                False,
                True,
            )
        ]

    return []


# T4: Stale IAM access keys
def check_stale_key(
    asset: dict, params: dict, as_of: date
) -> list[dict]:

    if asset["type"] != "iam_user":
        return []

    hits = []
    max_age = params.get("max_age_days", 90)

    for key in asset["attrs"]["access_keys"]:
        if not key["active"]:
            continue

        created = date.fromisoformat(key["created"])
        age = (as_of - created).days

        if age > max_age:
            hits.append(
                make_hit(
                    f"Access key {key['id']} is {age} days old",
                    "access_keys",
                    {
                        "key_id": key["id"],
                        "age_days": age,
                    },
                    {"max_age_days": max_age},
                )
            )

    return hits


# T5: Disabled or missing logging
def check_logging(
    asset: dict, params: dict, as_of: date
) -> list[dict]:

    attrs = asset["attrs"]

    if asset["type"] == "cloudtrail":
        if not attrs["is_logging"]:
            return [
                make_hit(
                    "CloudTrail logging is disabled",
                    "is_logging",
                    False,
                    True,
                )
            ]

    if asset["type"] == "account":
        if attrs.get("has_cloudtrail") is False:
            return [
                make_hit(
                    "No CloudTrail configuration found",
                    "has_cloudtrail",
                    False,
                    True,
                )
            ]

    return []


def default_rule_config() -> dict:
    return {
        "PUBLIC_STORAGE": {
            "enabled": True,
            "params": {},
        },
        "OPEN_INGRESS": {
            "enabled": True,
            "params": {"sensitive_ports": [22, 3389]},
        },
        "UNENCRYPTED_STORAGE": {
            "enabled": True,
            "params": {},
        },
        "STALE_ACCESS_KEY": {
            "enabled": True,
            "params": {"max_age_days": 90},
        },
        "LOGGING_DISABLED": {
            "enabled": True,
            "params": {},
        },
    }


def validate_params(rule_id: str, params: dict) -> dict:
    defaults = default_rule_config()

    if rule_id not in defaults:
        raise ValueError("Unknown rule ID")

    if not isinstance(params, dict):
        raise ValueError("Parameters must be a dictionary")

    default_params = defaults[rule_id]["params"]

    if set(params) - set(default_params):
        raise ValueError("Unknown rule parameters")

    validated = {**default_params, **params}

    if rule_id == "OPEN_INGRESS":
        ports = validated["sensitive_ports"]

        if not isinstance(ports, list) or not ports:
            raise ValueError("Provide a non-empty port list")

        if any(
            type(port) is not int or not 1 <= port <= 65535
            for port in ports
        ):
            raise ValueError("Invalid sensitive port")

        validated["sensitive_ports"] = sorted(set(ports))

    elif rule_id == "STALE_ACCESS_KEY":
        age = validated["max_age_days"]

        if type(age) is not int or age <= 0:
            raise ValueError("Maximum age must be a positive integer")

    return validated