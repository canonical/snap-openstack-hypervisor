# SPDX-FileCopyrightText: 2026 - Canonical Ltd
# SPDX-License-Identifier: Apache-2.0

"""Validation and encoding helpers for Nova dynamic vendor data.

This module is intentionally free of any ``ops`` dependency so that it can be
used from the snap configure hook.  The charm is responsible for staging the
provider configuration and the application credential; the hook validates the
staged input and renders the Nova configuration fragment.
"""

import base64
import binascii
import gzip
import hashlib
import io
import json
import re
import ssl
import zlib
from dataclasses import dataclass
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

PROVIDER_VERSION = 1
STATIC_ENCODING = "gzip+base64"

MAX_ENCODED_BYTES = 64 * 1024
MAX_STATIC_BYTES = 128 * 1024

DEFAULT_CONNECT_TIMEOUT = 5
DEFAULT_READ_TIMEOUT = 5
DEFAULT_FAILURE_FATAL = False
MIN_CONNECT_TIMEOUT = 3
MIN_READ_TIMEOUT = 1

CREDENTIAL_ID_KEY = "application-credential-id"
CREDENTIAL_SECRET_KEY = "application-credential-secret"
CREDENTIAL_KEYS = (CREDENTIAL_ID_KEY, CREDENTIAL_SECRET_KEY)

_TARGET_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
_HTTPS_URL_RE = re.compile(r"^https://[^,\s]+$")
_FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")
_SECRET_ID_RE = re.compile(r"^secret:.+")
_CERTIFICATE_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
    re.DOTALL,
)
_RESERVED_TARGET_NAMES = {"static"}


class VendorDataError(Exception):
    """Base error raised by the vendor-data helpers."""


class VendorDataValidationError(VendorDataError):
    """Raised when a vendor-data configuration is not valid."""


class VendorDataLimitError(VendorDataValidationError):
    """Raised when a vendor-data value exceeds a configured size limit."""


@dataclass(frozen=True)
class VendorDataCredential:
    """An application credential used to authenticate dynamic lookups."""

    credential_id: str
    credential_secret: str


def _is_int(value: Any) -> bool:
    """Return whether value is an integer but not a boolean."""
    return isinstance(value, int) and not isinstance(value, bool)


def _require_mapping(value: Any, name: str) -> Dict[str, Any]:
    if not isinstance(value, dict):
        raise VendorDataValidationError(f"{name} must be a JSON object")
    return value


def _validate_target_url(name: str, url: Any) -> str:
    """Validate a dynamic target URL."""
    if not isinstance(url, str) or not _HTTPS_URL_RE.fullmatch(url):
        raise VendorDataValidationError(
            f"target {name!r} must be an https:// URL without " "embedded credentials or commas"
        )
    try:
        parsed = urlsplit(url)
    except ValueError as exc:
        raise VendorDataValidationError(f"target {name!r} is not a valid URL: {exc}") from exc
    if parsed.scheme != "https" or not parsed.hostname:
        raise VendorDataValidationError(f"target {name!r} must include a hostname")
    if parsed.username is not None or parsed.password is not None:
        raise VendorDataValidationError(f"target {name!r} must not include embedded credentials")
    return url


def _validate_targets(targets: Any) -> Dict[str, str]:
    """Validate the dynamic targets mapping."""
    targets = _require_mapping(targets, "dynamic.targets")
    if not targets:
        raise VendorDataValidationError("dynamic.targets must contain at least one target")
    normalised: Dict[str, str] = {}
    for name, url in targets.items():
        if not isinstance(name, str) or not _TARGET_NAME_RE.fullmatch(name):
            raise VendorDataValidationError(f"invalid target name: {name!r}")
        if name in _RESERVED_TARGET_NAMES:
            raise VendorDataValidationError(f"target name {name!r} is reserved")
        normalised[name] = _validate_target_url(name, url)
    return normalised


def _validate_fingerprints(fingerprints: Any) -> List[str]:
    if not isinstance(fingerprints, list) or not fingerprints:
        raise VendorDataValidationError("dynamic.ca_fingerprints must be a non-empty list")
    seen = set()
    for fingerprint in fingerprints:
        if not isinstance(fingerprint, str) or not _FINGERPRINT_RE.fullmatch(fingerprint):
            raise VendorDataValidationError(f"invalid ca fingerprint: {fingerprint!r}")
        if fingerprint in seen:
            raise VendorDataValidationError(f"duplicate ca fingerprint: {fingerprint}")
        seen.add(fingerprint)
    return list(fingerprints)


def _validate_dynamic(dynamic: Any) -> Dict[str, Any]:
    """Validate and normalise the dynamic section."""
    dynamic = _require_mapping(dynamic, "dynamic")
    for key in ("targets", "credential_secret_id"):
        if key not in dynamic:
            raise VendorDataValidationError(f"dynamic.{key} is required")

    targets = _validate_targets(dynamic["targets"])

    secret_id = dynamic["credential_secret_id"]
    if not isinstance(secret_id, str) or not _SECRET_ID_RE.fullmatch(secret_id):
        raise VendorDataValidationError(
            "dynamic.credential_secret_id must be a 'secret:<id>' reference"
        )

    connect_timeout = dynamic.get("connect_timeout", DEFAULT_CONNECT_TIMEOUT)
    if not _is_int(connect_timeout) or connect_timeout < MIN_CONNECT_TIMEOUT:
        raise VendorDataValidationError(
            "dynamic.connect_timeout must be an integer >= " f"{MIN_CONNECT_TIMEOUT}"
        )

    read_timeout = dynamic.get("read_timeout", DEFAULT_READ_TIMEOUT)
    if not _is_int(read_timeout) or read_timeout < MIN_READ_TIMEOUT:
        raise VendorDataValidationError(
            "dynamic.read_timeout must be an integer >= " f"{MIN_READ_TIMEOUT}"
        )

    failure_fatal = dynamic.get("failure_fatal", DEFAULT_FAILURE_FATAL)
    if not isinstance(failure_fatal, bool):
        raise VendorDataValidationError("dynamic.failure_fatal must be a boolean")

    normalised: Dict[str, Any] = {
        "targets": targets,
        "credential_secret_id": secret_id,
        "connect_timeout": connect_timeout,
        "read_timeout": read_timeout,
        "failure_fatal": failure_fatal,
    }

    if "ca_fingerprints" in dynamic:
        normalised["ca_fingerprints"] = _validate_fingerprints(dynamic["ca_fingerprints"])

    return normalised


def _validate_static(static: Any) -> Dict[str, str]:
    """Validate and normalise the static section."""
    static = _require_mapping(static, "static")
    if static.get("encoding") != STATIC_ENCODING:
        raise VendorDataValidationError(f"static.encoding must be {STATIC_ENCODING!r}")
    data = static.get("data")
    if not isinstance(data, str) or not data:
        raise VendorDataValidationError("static.data must be a non-empty base64 string")
    # Validate the payload now so bad data is rejected at publication.
    deserialize_static(data)
    return {"encoding": STATIC_ENCODING, "data": data}


def validate_vendor_data(config: Any) -> Dict[str, Any]:
    """Validate and normalise a vendor-data configuration.

    Unknown optional fields are ignored.  The returned mapping only contains
    known fields with their defaults applied.

    :raises VendorDataValidationError: if the configuration is invalid.
    """
    config = _require_mapping(config, "vendor-data configuration")

    version = config.get("version")
    if not _is_int(version) or version != PROVIDER_VERSION:
        raise VendorDataValidationError(f"unsupported vendor-data version: {version!r}")

    revision = config.get("revision")
    if not isinstance(revision, str) or not revision:
        raise VendorDataValidationError("revision must be a non-empty string")

    if "dynamic" not in config:
        raise VendorDataValidationError("dynamic is required")

    normalised: Dict[str, Any] = {
        "version": PROVIDER_VERSION,
        "revision": revision,
        "dynamic": None,
        "static": None,
    }

    dynamic = config.get("dynamic")
    if dynamic is not None:
        normalised["dynamic"] = _validate_dynamic(dynamic)

    static = config.get("static")
    if static is not None:
        normalised["static"] = _validate_static(static)

    return normalised


def _check_encoded_size(payload: str) -> None:
    size = len(payload.encode("utf-8"))
    if size > MAX_ENCODED_BYTES:
        raise VendorDataLimitError(
            "vendor-data configuration is "
            f"{size} bytes, exceeding the {MAX_ENCODED_BYTES} byte limit"
        )


def serialize_vendor_data(config: Any) -> str:
    """Validate and serialise a configuration.

    :raises VendorDataValidationError: if the configuration is invalid.
    :raises VendorDataLimitError: if the encoded value exceeds the limit.
    """
    normalised = validate_vendor_data(config)
    payload = json.dumps(
        normalised,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    _check_encoded_size(payload)
    return payload


def deserialize_vendor_data(payload: str) -> Dict[str, Any]:
    """Parse and validate a provider value."""
    if not isinstance(payload, str):
        raise VendorDataValidationError("provider value must be a string")
    _check_encoded_size(payload)
    try:
        config = json.loads(payload)
    except ValueError as exc:
        raise VendorDataValidationError(f"provider value is not valid JSON: {exc}") from exc
    return validate_vendor_data(config)


def serialize_static(data: Dict[str, Any]) -> str:
    """Encode a JSON object as a deterministic gzip+base64 string."""
    data = _require_mapping(data, "static data")
    raw = json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    if len(raw) > MAX_STATIC_BYTES:
        raise VendorDataLimitError(
            f"static data is {len(raw)} bytes, exceeding the " f"{MAX_STATIC_BYTES} byte limit"
        )
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode="wb", compresslevel=9, mtime=0) as stream:
        stream.write(raw)
    return base64.b64encode(buffer.getvalue()).decode("ascii")


def deserialize_static(encoded: str) -> Dict[str, Any]:
    """Decode and validate a gzip+base64 static JSON string.

    Decompression is bounded to :data:`MAX_STATIC_BYTES` and trailing data
    after the gzip member is rejected.
    """
    if not isinstance(encoded, str) or not encoded:
        raise VendorDataValidationError("static data must be a non-empty base64 string")
    try:
        compressed = base64.b64decode(encoded.encode("ascii"), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise VendorDataValidationError(f"static data is not valid base64: {exc}") from exc

    decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        raw = decompressor.decompress(compressed, MAX_STATIC_BYTES + 1)
    except zlib.error as exc:
        raise VendorDataValidationError(f"static data is not valid gzip: {exc}") from exc

    if len(raw) > MAX_STATIC_BYTES:
        raise VendorDataLimitError(
            f"decompressed static data exceeds the {MAX_STATIC_BYTES} " "byte limit"
        )
    if not decompressor.eof:
        raise VendorDataValidationError(
            "static data is truncated or exceeds the decompression limit"
        )
    if decompressor.unused_data:
        raise VendorDataValidationError("static data contains trailing data after the gzip member")

    try:
        decoded = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise VendorDataValidationError(f"static data is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(decoded, dict):
        raise VendorDataValidationError("static data must decode to a JSON object")
    return decoded


def credential_from_dict(content: Dict[str, Any]) -> VendorDataCredential:
    """Build a credential from secret content, validating required keys."""
    content = _require_mapping(content, "credential")
    values = {}
    for key in CREDENTIAL_KEYS:
        value = content.get(key)
        if not value or not isinstance(value, str):
            raise VendorDataValidationError(f"credential is missing {key!r}")
        values[key] = value
    return VendorDataCredential(values[CREDENTIAL_ID_KEY], values[CREDENTIAL_SECRET_KEY])


def certificate_fingerprints(bundle: str) -> set[str]:
    """Return the SHA-256 fingerprints of the certificates in a PEM bundle."""
    fingerprints = set()
    for block in _CERTIFICATE_RE.findall(bundle or ""):
        try:
            der = ssl.PEM_cert_to_DER_cert(block)
        except ValueError:
            continue
        fingerprints.add(hashlib.sha256(der).hexdigest())
    return fingerprints


def bundle_has_fingerprints(bundle: str, expected: Optional[List[str]]) -> bool:
    """Whether every expected fingerprint is present in the CA bundle."""
    if not expected:
        return True
    present = certificate_fingerprints(bundle)
    return all(fingerprint.lower() in present for fingerprint in expected)
