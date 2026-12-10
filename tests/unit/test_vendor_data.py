# SPDX-FileCopyrightText: 2026 - Canonical Ltd
# SPDX-License-Identifier: Apache-2.0

import hashlib
import json
import shutil
import ssl
import stat
from pathlib import Path

import pytest

from openstack_hypervisor import hooks, vendor_data

TEMPLATES_DIR = Path(__file__).resolve().parents[2] / "templates"

CERT = """-----BEGIN CERTIFICATE-----
MIICqjCCAZKgAwIBAgIUAdVcpjzb0WPMjNZdmJVP0/l+nLMwDQYJKoZIhvcNAQEL
BQAwDzENMAsGA1UEAwwEdGVzdDAeFw0yMDAxMDEwMDAwMDBaFw0zMDAxMDEwMDAw
MDBaMA8xDTALBgNVBAMMBHRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK
AoIBAQDV3t8pyHYmQjUedIKYfOMpe6LCDtl4bvT3G0fXcMkfJaW7e6mDHO660KXS
xzaaHxUi18D6roydX/i0KekNP8Dfs6jfFaVKNN+qIdczfmpQxtFDYZwaxulzClOB
7P2AeBNDDTyE+BopnJrHi3HGLG5kWxymLpax9CFUPJg9c0j0lHF5nCe/lGeV/eA9
6IHBOB87mBsCxb2KBifLhrfxLrBjUH+tZKqRBdTOf+naHpjCtOi/BPCUFDO3S/uc
ESgLNHbtwV3idP+PTMmpM1rivEf5WPp+O0rY+K2GywYk6y+I6M/AxXK7JvS1mSph
r8bo1wtDryrbnMRUJ0kgQdlemDrhAgMBAAEwDQYJKoZIhvcNAQELBQADggEBAJ96
mF7H24BgAWl0aILVrNx9OqDHISuMgub/zZJdCJFJuoEI2bLK4uVNGbQ/g2lB0VtI
9n/0ZEdLUSMoyvhn5kE+u4NVcQg404nOMOqPb8BIfHtCaSKLxsO6RHpVxf5c2vsQ
Z7H0Fj+WFhPs6L24B+i/L6aD3qDvgNqtus1A2HEAdBKpXj3O2l4VMifbrmmh0K8i
UV5muXmNW7SsaTsm99IvhnjXJRxSdugs7RO1ZufjbQ2/5Ti1Ggu/8w579tkzfFs6
HPlaNKYzcf4bwAvU+KUF2mTNLX+H+CmswJo3NY/zHFYzwNnlCYV3fee6f95VNAPs
JfLpDWv2AZvRoZ+aSYE=
-----END CERTIFICATE-----
"""

FINGERPRINT = hashlib.sha256(ssl.PEM_cert_to_DER_cert(CERT)).hexdigest()


@pytest.fixture
def vendor_data_snap(snap):
    """A snap with the vendor-data template available."""
    template_dir = snap.paths.snap / "templates"
    template_dir.mkdir(parents=True)
    shutil.copy(TEMPLATES_DIR / "nova_vendor_data.conf.j2", template_dir)
    base = snap.paths.common / hooks.VENDOR_DATA_DIR
    base.mkdir(parents=True)
    ca_dir = snap.paths.common / "etc/ssl/certs"
    ca_dir.mkdir(parents=True)
    (ca_dir / "receive-ca-bundle.pem").write_text(CERT)
    return snap


def _stage(snap, config, credential=None):
    base = snap.paths.common / hooks.VENDOR_DATA_DIR
    (base / hooks.VENDOR_DATA_INPUT.name).write_text(json.dumps(config))
    if credential is not None:
        (base / hooks.VENDOR_DATA_CREDENTIAL.name).write_text(json.dumps(credential))


def _set_revision(snap, revision):
    snap.config.get.side_effect = lambda key: {hooks.VENDOR_DATA_REVISION_KEY: revision}[key]


def _dynamic_config(revision="r2", fingerprints=None):
    return {
        "version": 1,
        "revision": revision,
        "dynamic": {
            "targets": {"cloud-init": "https://example.net/vendordata"},
            "credential_secret_id": "secret:abc",
            "ca_fingerprints": ([FINGERPRINT] if fingerprints is None else fingerprints),
        },
        "static": None,
    }


def test_roundtrip_serialisation():
    config = _dynamic_config()
    payload = vendor_data.serialize_vendor_data(config)
    assert vendor_data.deserialize_vendor_data(payload)["revision"] == "r2"


def test_static_is_deterministic():
    data = {"instance-id": "i-1", "hostname": "compute"}
    first = vendor_data.serialize_static(data)
    second = vendor_data.serialize_static(data)
    assert first == second
    assert vendor_data.deserialize_static(first) == data


def test_rejects_non_https_target():
    config = _dynamic_config()
    config["dynamic"]["targets"] = {"cloud-init": "http://insecure"}
    with pytest.raises(vendor_data.VendorDataValidationError):
        vendor_data.serialize_vendor_data(config)


def test_bundle_has_fingerprints():
    assert vendor_data.bundle_has_fingerprints(CERT, [FINGERPRINT])
    assert not vendor_data.bundle_has_fingerprints(CERT, ["0" * 64])
    assert vendor_data.bundle_has_fingerprints("", [])


def test_configure_dynamic_vendor_data(vendor_data_snap):
    snap = vendor_data_snap
    _set_revision(snap, "r2")
    _stage(
        snap,
        _dynamic_config(),
        {
            "application-credential-id": "cred-id",
            "application-credential-secret": "cred-secret",
        },
    )

    result = hooks._configure_vendor_data(
        snap,
        {
            "identity": {
                "auth_url": "https://keystone.internal/v3",
                "keystone_region_name": "RegionOne",
            }
        },
    )

    assert result == "r2"
    fragment = snap.paths.common / hooks.VENDOR_DATA_FRAGMENT
    assert fragment.exists()
    static_file = snap.paths.common / hooks.VENDOR_DATA_STATIC
    assert json.loads(static_file.read_text()) == {}
    assert stat.S_IMODE(fragment.stat().st_mode) == 0o600
    contents = fragment.read_text()
    assert "vendordata_providers = StaticJSON, DynamicJSON" in contents
    assert "vendordata_dynamic_failure_fatal = false" in contents
    assert "vendordata_dynamic_targets = " "cloud-init@https://example.net/vendordata" in contents
    assert "application_credential_id = cred-id" in contents
    assert "application_credential_secret = cred-secret" in contents
    assert "auth_url = https://keystone.internal/v3" in contents
    assert "region_name = RegionOne" in contents
    assert (
        "vendordata_jsonfile_path = " f"{snap.paths.common / hooks.VENDOR_DATA_STATIC}" in contents
    )
    assert (
        "vendordata_dynamic_ssl_certfile = "
        f"{snap.paths.common / hooks.VENDOR_DATA_CA_FILE}" in contents
    )


def test_configure_custom_policy(vendor_data_snap):
    snap = vendor_data_snap
    _set_revision(snap, "r2")
    config = _dynamic_config()
    config["dynamic"]["targets"] = {
        "second": "https://example.net/second",
        "cloud-init": "https://example.net/vendordata",
    }
    config["dynamic"]["connect_timeout"] = 7
    config["dynamic"]["read_timeout"] = 9
    config["dynamic"]["failure_fatal"] = True
    _stage(
        snap,
        config,
        {
            "application-credential-id": "cred-id",
            "application-credential-secret": "cred-secret",
        },
    )

    assert (
        hooks._configure_vendor_data(
            snap,
            {"identity": {"auth_url": "https://keystone.internal/v3"}},
        )
        == "r2"
    )
    contents = (snap.paths.common / hooks.VENDOR_DATA_FRAGMENT).read_text()
    assert (
        "vendordata_dynamic_targets = "
        "cloud-init@https://example.net/vendordata,"
        "second@https://example.net/second" in contents
    )
    assert "vendordata_dynamic_connect_timeout = 7" in contents
    assert "vendordata_dynamic_read_timeout = 9" in contents
    assert "vendordata_dynamic_failure_fatal = true" in contents


def test_configure_static_vendor_data(vendor_data_snap):
    snap = vendor_data_snap
    _set_revision(snap, "r3")
    static = vendor_data.serialize_static({"hello": "world"})
    _stage(
        snap,
        {
            "version": 1,
            "revision": "r3",
            "dynamic": None,
            "static": {"encoding": "gzip+base64", "data": static},
        },
    )

    result = hooks._configure_vendor_data(snap, {})

    assert result == "r3"
    fragment = snap.paths.common / hooks.VENDOR_DATA_FRAGMENT
    assert "vendordata_providers = StaticJSON" in fragment.read_text()
    static_file = snap.paths.common / hooks.VENDOR_DATA_STATIC
    assert json.loads(static_file.read_text()) == {"hello": "world"}


def test_configure_waits_for_matching_ca(vendor_data_snap):
    snap = vendor_data_snap
    _set_revision(snap, "r2")
    _stage(
        snap,
        _dynamic_config(fingerprints=["0" * 64]),
        {
            "application-credential-id": "cred-id",
            "application-credential-secret": "cred-secret",
        },
    )

    assert hooks._configure_vendor_data(snap, {}) is None
    assert not (snap.paths.common / hooks.VENDOR_DATA_FRAGMENT).exists()


def test_configure_waits_for_credential(vendor_data_snap):
    snap = vendor_data_snap
    _set_revision(snap, "r2")
    _stage(snap, _dynamic_config())

    assert hooks._configure_vendor_data(snap, {}) is None
    assert not (snap.paths.common / hooks.VENDOR_DATA_FRAGMENT).exists()


def test_configure_ignores_revision_mismatch(vendor_data_snap):
    snap = vendor_data_snap
    _set_revision(snap, "r2")
    _stage(
        snap,
        _dynamic_config(revision="r1"),
        {
            "application-credential-id": "cred-id",
            "application-credential-secret": "cred-secret",
        },
    )

    assert hooks._configure_vendor_data(snap, {}) is None
    assert not (snap.paths.common / hooks.VENDOR_DATA_FRAGMENT).exists()


def test_unset_revision_removes_configuration(vendor_data_snap):
    snap = vendor_data_snap
    fragment = snap.paths.common / hooks.VENDOR_DATA_FRAGMENT
    static_file = snap.paths.common / hooks.VENDOR_DATA_STATIC
    applied = snap.paths.common / hooks.VENDOR_DATA_APPLIED
    applied_digest = snap.paths.common / hooks.VENDOR_DATA_APPLIED_DIGEST
    fragment.write_text("[api]\nvendordata_providers = StaticJSON\n")
    static_file.write_text("{}")
    applied.write_text("r1")
    applied_digest.write_text("digest")
    _set_revision(snap, "")

    assert hooks._configure_vendor_data(snap, {}) is None
    assert not fragment.exists()
    assert not static_file.exists()
    assert not applied.exists()
    assert not applied_digest.exists()


def test_record_applied_revision_and_digest(vendor_data_snap):
    """Applied state records both the revision and the staged digest."""
    snap = vendor_data_snap
    base = snap.paths.common / hooks.VENDOR_DATA_DIR
    (base / hooks.VENDOR_DATA_INPUT.name).write_text("{}")
    (base / hooks.VENDOR_DATA_CREDENTIAL.name).write_text("{}")

    hooks._record_applied_vendor_data(snap, "r1")

    assert (base / hooks.VENDOR_DATA_APPLIED.name).read_text() == "r1"
    digest = (base / hooks.VENDOR_DATA_APPLIED_DIGEST.name).read_text()
    assert digest == hooks._staged_vendor_data_digest(base)

    (base / hooks.VENDOR_DATA_INPUT.name).write_text('{"changed": true}')
    assert hooks._staged_vendor_data_digest(base) != digest


def test_removed_vendor_data_files_restart_nova_compute(mocker, snap):
    """Removing the fragment restarts nova-compute via restart-on-change."""
    base = snap.paths.common / hooks.VENDOR_DATA_DIR
    base.mkdir(parents=True)
    fragment = base / hooks.VENDOR_DATA_FRAGMENT.name
    fragment.write_text("[api]\n")
    restart_services = mocker.patch.object(hooks, "_restart_services")

    with hooks.RestartOnChange(snap, hooks.VENDOR_DATA_FILES):
        fragment.unlink()

    restart_services.assert_called_once_with(snap, {"nova-compute"})


def test_rejects_malformed_target_url():
    """A malformed URL is rejected as validation error, not a crash."""
    with pytest.raises(vendor_data.VendorDataValidationError):
        vendor_data.deserialize_vendor_data(
            json.dumps(
                {
                    "version": 1,
                    "revision": "r1",
                    "dynamic": {
                        "targets": {"a": "https://[::1"},
                        "credential_secret_id": "secret:x",
                    },
                    "static": None,
                }
            )
        )


def test_disabled_config_removes_fragment(vendor_data_snap):
    """A published disabled revision removes the fragment and static file."""
    snap = vendor_data_snap
    _set_revision(snap, "r9")
    _stage(
        snap,
        {"version": 1, "revision": "r9", "dynamic": None, "static": None},
    )
    fragment = snap.paths.common / hooks.VENDOR_DATA_FRAGMENT
    static_file = snap.paths.common / hooks.VENDOR_DATA_STATIC
    fragment.write_text("[api]\nvendordata_providers = StaticJSON\n")
    static_file.write_text("{}")

    assert hooks._configure_vendor_data(snap, {}) == "r9"
    assert not fragment.exists()
    assert not static_file.exists()


def test_pending_revision_recorded_once_service_active(mocker, vendor_data_snap):
    """Pending renders are recorded on a later hook when nova-compute runs."""
    snap = vendor_data_snap
    base = snap.paths.common / hooks.VENDOR_DATA_DIR
    _stage(snap, _dynamic_config(revision="r2"))
    pending = base / hooks.VENDOR_DATA_PENDING.name
    pending.write_text("r2")
    active = mocker.patch.object(hooks, "_vendor_data_service_active")

    active.return_value = False
    hooks._record_pending_vendor_data(snap)
    assert pending.exists()
    assert not (base / hooks.VENDOR_DATA_APPLIED.name).exists()

    active.return_value = True
    hooks._record_pending_vendor_data(snap)
    assert not pending.exists()
    assert (base / hooks.VENDOR_DATA_APPLIED.name).read_text() == "r2"
    assert (base / hooks.VENDOR_DATA_APPLIED_DIGEST.name).exists()


def test_pending_revision_superseded_is_dropped(mocker, vendor_data_snap):
    """A staged newer revision invalidates the pending marker."""
    snap = vendor_data_snap
    base = snap.paths.common / hooks.VENDOR_DATA_DIR
    _stage(snap, _dynamic_config(revision="r3"))
    pending = base / hooks.VENDOR_DATA_PENDING.name
    pending.write_text("r2")
    mocker.patch.object(hooks, "_vendor_data_service_active", return_value=True)

    hooks._record_pending_vendor_data(snap)

    assert not pending.exists()
    assert not (base / hooks.VENDOR_DATA_APPLIED.name).exists()
