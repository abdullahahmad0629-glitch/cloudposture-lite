from datetime import date
from ipaddress import ip_network
from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    StrictBool,
    StrictInt,
    StringConstraints,
    Field,
    field_validator,
    model_validator,
)


# Account and resource names/ids: 1-128 chars from a safe character set
# (threat model #14). Rejects markup such as "<script>" and oversized values.
Name = Annotated[
    str,
    StringConstraints(
        min_length=1,
        max_length=128,
        pattern=r"^[A-Za-z0-9._:/@+=,-]+$",
    ),
]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class S3Bucket(StrictModel):
    name: Name
    public_access: StrictBool
    encrypted: StrictBool


class InboundRule(StrictModel):
    protocol: Literal["tcp", "udp", "all"]
    from_port: StrictInt = Field(ge=0, le=65535)
    to_port: StrictInt = Field(ge=0, le=65535)
    source: str

    @field_validator("source")
    @classmethod
    def validate_cidr(cls, value: str) -> str:
        ip_network(value, strict=True)
        return value

    @model_validator(mode="after")
    def validate_ports(self):
        if self.from_port > self.to_port:
            raise ValueError("Invalid port range")
        return self


class SecurityGroup(StrictModel):
    id: Name
    name: Name | None = None
    inbound: list[InboundRule]


class Volume(StrictModel):
    id: Name
    encrypted: StrictBool


class Database(StrictModel):
    id: Name
    engine: str
    encrypted: StrictBool


class AccessKey(StrictModel):
    id: str
    created: date
    active: StrictBool


class IAMUser(StrictModel):
    name: Name
    access_keys: list[AccessKey]


class CloudTrail(StrictModel):
    name: Name
    is_logging: StrictBool
    multi_region: StrictBool


class Snapshot(StrictModel):
    schema_version: Literal["1.0"] = "1.0"
    account: Name
    captured_at: date

    s3_buckets: list[S3Bucket] = Field(default_factory=list)
    security_groups: list[SecurityGroup] = Field(default_factory=list)
    volumes: list[Volume] = Field(default_factory=list)
    databases: list[Database] = Field(default_factory=list)
    iam_users: list[IAMUser] = Field(default_factory=list)
    cloudtrail: list[CloudTrail] = Field(default_factory=list)

    @field_validator("captured_at")
    @classmethod
    def validate_date(cls, value: date) -> date:
        if value > date.today():
            raise ValueError("Snapshot date cannot be in the future")
        return value

    @model_validator(mode="after")
    def validate_snapshot(self):
        groups = [
            (self.s3_buckets, "name"),
            (self.security_groups, "id"),
            (self.volumes, "id"),
            (self.databases, "id"),
            (self.iam_users, "name"),
            (self.cloudtrail, "name"),
        ]

        if not any(resources for resources, _ in groups):
            raise ValueError("Snapshot cannot be empty")

        for resources, identifier in groups:
            ids = [
                getattr(resource, identifier)
                for resource in resources
            ]

            if len(ids) != len(set(ids)):
                raise ValueError("Duplicate resource identifiers")

        key_ids = set()

        for user in self.iam_users:
            for key in user.access_keys:
                if key.id in key_ids:
                    raise ValueError("Duplicate access key ID")

                if key.created > self.captured_at:
                    raise ValueError(
                        "Access key created after snapshot date"
                    )

                key_ids.add(key.id)

        return self