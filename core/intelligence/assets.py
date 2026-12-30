from __future__ import annotations

import hashlib
import ipaddress
from enum import Enum
from urllib.parse import urlsplit

from pydantic import BaseModel, Field, field_validator


class AssetType(str, Enum):
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    URL = "url"
    CERTIFICATE = "certificate"
    SERVICE = "service"


class Asset(BaseModel):
    id: str = ""
    type: AssetType
    value: str
    source: str = "manual"
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    attributes: dict[str, object] = Field(default_factory=dict)

    @field_validator("value")
    @classmethod
    def normalize_value(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Asset value cannot be empty")
        return value

    def model_post_init(self, context: object) -> None:
        value = self.value

        if self.type in (AssetType.DOMAIN, AssetType.SUBDOMAIN):
            value = value.rstrip(".").lower()
            if len(value) > 253 or "." not in value:
                raise ValueError("Invalid domain name")
            labels = value.split(".")
            if any(
                not label
                or len(label) > 63
                or label.startswith("-")
                or label.endswith("-")
                or not all(c.isalnum() or c == "-" for c in label)
                for label in labels
            ):
                raise ValueError("Invalid domain label")

        elif self.type in (AssetType.IPV4, AssetType.IPV6):
            parsed = ipaddress.ip_address(value)
            expected = 4 if self.type == AssetType.IPV4 else 6
            if parsed.version != expected:
                raise ValueError("IP version does not match asset type")
            value = str(parsed)

        elif self.type == AssetType.URL:
            parsed = urlsplit(value)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                raise ValueError("Only valid HTTP and HTTPS URLs are accepted")
            value = value.rstrip("/")

        elif self.type == AssetType.CERTIFICATE:
            value = value.replace(":", "").lower()
            if not value:
                raise ValueError("Certificate fingerprint is required")

        self.value = value

        if not self.id:
            raw = f"{self.type.value}:{value}".encode()
            self.id = hashlib.sha256(raw).hexdigest()[:24]