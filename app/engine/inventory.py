

#Turn a validated Snapshot into a flat list of assets
from .schema import Snapshot


def mask_key(key_id: str) -> str:
    if len(key_id) <= 8:
        return "****"

    return f"{key_id[:4]}****{key_id[-4:]}"


def build_inventory(snapshot: Snapshot) -> list[dict]:
    assets = []

    def add_asset(prefix, asset_type, identifier, name, attrs):
        assets.append({
            "asset_id": f"{prefix}:{identifier}",
            "type": asset_type,
            "name": name,
            "attrs": attrs,
        })

    # AWS account
    add_asset(
        "account", "account",
        snapshot.account, snapshot.account,
        {
    "captured_at": snapshot.captured_at.isoformat(),
    "has_cloudtrail": bool(snapshot.cloudtrail),
}
    )

    # S3 buckets
    for bucket in snapshot.s3_buckets:
        add_asset(
            "s3", "s3_bucket",
            bucket.name, bucket.name,
            {
                "public_access": bucket.public_access,
                "encrypted": bucket.encrypted,
            }
        )

    # Security groups
    for group in snapshot.security_groups:
        add_asset(
            "sg", "security_group",
            group.id, group.name or group.id,
            {
                "inbound": [
                    rule.model_dump(mode="json")
                    for rule in group.inbound
                ]
            }
        )

    # Storage volumes
    for volume in snapshot.volumes:
        add_asset(
            "volume", "volume",
            volume.id, volume.id,
            {"encrypted": volume.encrypted}
        )

    # Databases
    for db in snapshot.databases:
        add_asset(
            "db", "database",
            db.id, db.id,
            {
                "engine": db.engine,
                "encrypted": db.encrypted,
            }
        )

    # IAM users
    for user in snapshot.iam_users:
        add_asset(
            "iam", "iam_user",
            user.name, user.name,
            {
                "access_keys": [
                    {
                        "id": mask_key(key.id),
                        "created": key.created.isoformat(),
                        "active": key.active,
                    }
                    for key in user.access_keys
                ]
            }
        )

    # CloudTrail
    for trail in snapshot.cloudtrail:
        add_asset(
            "trail", "cloudtrail",
            trail.name, trail.name,
            {
                "is_logging": trail.is_logging,
                "multi_region": trail.multi_region,
            }
        )

    return assets
