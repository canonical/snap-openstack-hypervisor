# SPDX-FileCopyrightText: 2022 - Canonical Ltd
# SPDX-License-Identifier: Apache-2.0

import io
import json
import random
import shutil
import socket
import tempfile
import textwrap
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import mock_netplan_configs
import pytest
import yaml
from snaphelpers._conf import UnknownConfigKey

from openstack_hypervisor import hooks
from openstack_hypervisor.cli import pci_devices
from openstack_hypervisor.hooks import OwnedPath


class TestOwnedPath:
    """Tests for the OwnedPath class."""

    def test_owned_path_stores_owner_and_group(self):
        """Test that OwnedPath stores owner and group attributes."""
        path = OwnedPath("some/path", owner="testuser", group="testgroup")
        assert path._owner == "testuser"
        assert path._group == "testgroup"
        assert str(path) == "some/path"

    def test_owned_path_with_only_owner(self):
        """Test OwnedPath with only owner specified."""
        path = OwnedPath("some/path", owner="testuser")
        assert path._owner == "testuser"
        assert path._group is None

    def test_owned_path_with_only_group(self):
        """Test OwnedPath with only group specified."""
        path = OwnedPath("some/path", group="testgroup")
        assert path._owner is None
        assert path._group == "testgroup"

    def test_owned_path_with_no_ownership(self):
        """Test OwnedPath without owner or group specified."""
        path = OwnedPath("some/path")
        assert path._owner is None
        assert path._group is None

    def test_owned_path_is_path_subclass(self):
        """Test that OwnedPath is a subclass of Path."""
        path = OwnedPath("some/path", owner="user", group="group")
        assert isinstance(path, Path)


class TestHooks:
    """Contains tests for openstack_hypervisor.hooks."""

    def test_install_hook(self, mocker, snap, shutil_chown):
        """Tests the install hook."""
        mocker.patch.object(hooks, "_secure_copy")
        hooks.install(snap)

    def test_mkdirs_calls_chown_for_owned_paths(self, mocker, snap):
        """Test that _mkdirs calls shutil.chown for OwnedPath directories."""
        mock_chown = mocker.patch("shutil.chown")
        mocker.patch("os.makedirs")

        # Patch DATA_DIRS and COMMON_DIRS to test OwnedPath behavior
        test_owned_path = OwnedPath("test/owned", owner="testuser", group="testgroup")
        test_regular_path = Path("test/regular")
        mocker.patch.object(hooks, "DATA_DIRS", [test_owned_path, test_regular_path])
        mocker.patch.object(hooks, "COMMON_DIRS", [])

        hooks._mkdirs(snap)

        # chown should be called only for OwnedPath with owner/group
        mock_chown.assert_called_once()
        call_args = mock_chown.call_args
        assert call_args.kwargs["user"] == "testuser"
        assert call_args.kwargs["group"] == "testgroup"

    def test_mkdirs_skips_chown_for_regular_paths(self, mocker, snap):
        """Test that _mkdirs does not call shutil.chown for regular Path objects."""
        mock_chown = mocker.patch("shutil.chown")
        mocker.patch("os.makedirs")

        test_regular_path = Path("test/regular")
        mocker.patch.object(hooks, "DATA_DIRS", [test_regular_path])
        mocker.patch.object(hooks, "COMMON_DIRS", [])

        hooks._mkdirs(snap)

        mock_chown.assert_not_called()

    def test_mkdirs_skips_chown_for_owned_path_without_ownership(self, mocker, snap):
        """Test that _mkdirs skips chown for OwnedPath without owner/group."""
        mock_chown = mocker.patch("shutil.chown")
        mocker.patch("os.makedirs")

        test_owned_path = OwnedPath("test/owned")  # No owner or group
        mocker.patch.object(hooks, "DATA_DIRS", [test_owned_path])
        mocker.patch.object(hooks, "COMMON_DIRS", [])

        hooks._mkdirs(snap)

        mock_chown.assert_not_called()

    def test_get_local_ip_by_default_route(self, mocker, ifaddresses):
        """Test get local ip by default route."""
        gateways = mocker.patch("openstack_hypervisor.hooks.gateways")
        gateways.return_value = {"default": {2: ("10.177.200.1", "eth1")}}
        assert hooks._get_local_ip_by_default_route() == "10.177.200.93"

    def test_get_local_ip_by_default_route_no_default(self, mocker, ifaddresses):
        """Test netifaces returns no default route."""
        gateways = mocker.patch("openstack_hypervisor.hooks.gateways")
        fallback = mocker.patch("openstack_hypervisor.hooks._get_default_gw_iface_fallback")
        gateways.return_value = {"default": {}}
        fallback.return_value = "eth1"
        assert hooks._get_local_ip_by_default_route() == "10.177.200.93"

    def test__get_default_gw_iface_fallback(self):
        """Test default gateway iface fallback returns iface."""
        proc_net_route = textwrap.dedent("""\
        Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
        ens10f0	00000000	020A010A	0003	0	0	0	00000000	0	0	0
        ens10f3	000A010A	00000000	0001	0	0	0	00FEFFFF	0	0	0
        ens10f2	000A010A	00000000	0001	0	0	0	00FEFFFF	0	0	0
        ens10f0	000A010A	00000000	0001	0	0	0	00FEFFFF	0	0	0
        ens4f0	0018010A	00000000	0001	0	0	0	00FCFFFF	0	0	0
        ens10f1	0080F50A	00000000	0001	0	0	0	00F8FFFF	0	0	0""")
        with mock.patch("builtins.open", mock.mock_open(read_data=proc_net_route)):
            assert hooks._get_default_gw_iface_fallback() == "ens10f0"

    def test__get_default_gw_iface_fallback_no_0_dest(self):
        """Test route has 000 mask but no 000 dest, then returns None."""
        proc_net_route = textwrap.dedent("""
        Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
        ens10f0	00000001	020A010A	0003	0	0	0	00000000	0	0	0
        """)
        with mock.patch("builtins.open", mock.mock_open(read_data=proc_net_route)):
            assert hooks._get_default_gw_iface_fallback() is None

    def test__get_default_gw_iface_fallback_no_0_mask(self):
        """Test route has a 000 dest but no 000 mask, then returns None."""
        proc_net_route = textwrap.dedent("""
        Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
        ens10f0	00000000	020A010A	0003	0	0	0	0000000F	0	0	0
        """)
        with mock.patch("builtins.open", mock.mock_open(read_data=proc_net_route)):
            assert hooks._get_default_gw_iface_fallback() is None

    def test__get_default_gw_iface_fallback_not_up(self):
        """Tests route is a gateway but not up, then returns None."""
        proc_net_route = textwrap.dedent("""
        Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
        ens10f0	00000000	020A010A	0002	0	0	0	00000000	0	0	0
        """)
        with mock.patch("builtins.open", mock.mock_open(read_data=proc_net_route)):
            assert hooks._get_default_gw_iface_fallback() is None

    def test__get_default_gw_iface_fallback_up_but_not_gateway(self):
        """Tests route is up but not a gateway, then returns None."""
        proc_net_route = textwrap.dedent("""
        Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
        ens10f0	00000000	020A010A	0001	0	0	0	00000000	0	0	0
        """)
        with mock.patch("builtins.open", mock.mock_open(read_data=proc_net_route)):
            assert hooks._get_default_gw_iface_fallback() is None

    def test_get_template(self, mocker, snap):
        """Tests retrieving the template."""
        mock_fs_loader = mocker.patch.object(hooks, "FileSystemLoader")
        mocker.patch.object(hooks, "Environment")
        hooks._get_template(snap, "foo.bar")
        mock_fs_loader.assert_called_once_with(searchpath=str(snap.paths.snap / "templates"))

    def test_configure_hook(
        self, mocker, snap, check_call, link_lookup, split, addr, link, ip_interface, shutil_chown
    ):
        """Tests the configure hook."""
        mock_template = mocker.Mock()
        mocker.patch.object(hooks, "_secure_copy")
        mocker.patch.object(hooks, "_configure_webdav_apache")
        mocker.patch.object(hooks, "_process_dpdk_ports")
        mocker.patch.object(hooks, "_is_multipathd_available", return_value=False)
        mocker.patch.object(hooks, "_get_template", return_value=mock_template)
        mocker.patch.object(hooks, "OVSCli", spec=hooks.OVSCli)
        mock_write_text = mocker.patch.object(hooks.Path, "write_text")
        mock_chmod = mocker.patch.object(hooks.Path, "chmod")
        mocker.patch(
            "openstack_hypervisor.hooks.get_cpu_pinning_from_socket",
            return_value=("0-3", "4-7"),
        )
        hooks.configure(snap)
        mock_template.render.assert_called()
        mock_write_text.assert_called()
        mock_chmod.assert_called()

    def test_configure_hook_exception(self, mocker, snap, os_makedirs, check_call, shutil_chown):
        """Tests the configure hook raising an exception while writing file."""
        mock_template = mocker.Mock()
        mocker.patch.object(hooks, "_get_template", return_value=mock_template)
        mocker.patch.object(hooks.Path, "write_text")
        mocker.patch.object(hooks.Path, "chmod")
        mocker.patch(
            "openstack_hypervisor.hooks.get_cpu_pinning_from_socket",
            return_value=("0-3", "4-7"),
        )
        with pytest.raises(FileNotFoundError):
            hooks.configure(snap)

    def test_services(self):
        """Test getting a list of managed services."""
        assert hooks.services() == [
            "ceilometer-compute-agent",
            "libvirtd",
            "masakari-instancemonitor",
            "neutron-ovn-metadata-agent",
            "neutron-sriov-nic-agent",
            "nova-api-metadata",
            "nova-compute",
            "virtlogd",
        ]

    def test_section_complete(self):
        assert hooks._section_complete("identity", {"identity": {"password": "foo"}})
        assert hooks._section_complete(
            "identity", {"identity": {"username": "user", "password": "foo"}}
        )
        assert not hooks._section_complete(
            "identity", {"identity": {"username": "user", "password": ""}}
        )
        assert not hooks._section_complete("identity", {"identity": {"password": ""}})
        assert not hooks._section_complete("identity", {"rabbitmq": {"url": "rabbit://sss"}})

    def test_check_config_present(self):
        assert hooks._check_config_present("identity.password", {"identity": {"password": "foo"}})
        assert hooks._check_config_present("identity", {"identity": {"password": "foo"}})
        assert not hooks._check_config_present(
            "identity.password", {"rabbitmq": {"url": "rabbit://sss"}}
        )

    def test_services_not_ready(self, snap):
        config = {}
        assert hooks._services_not_ready(config) == [
            "ceilometer-compute-agent",
            "masakari-instancemonitor",
            "neutron-ovn-metadata-agent",
            "nova-api-metadata",
            "nova-compute",
        ]
        config["identity"] = {"username": "user", "password": "pass"}
        assert hooks._services_not_ready(config) == [
            "ceilometer-compute-agent",
            "masakari-instancemonitor",
            "neutron-ovn-metadata-agent",
            "nova-api-metadata",
            "nova-compute",
        ]
        config["rabbitmq"] = {"url": "rabbit://localhost:5672"}
        config["node"] = {"fqdn": "myhost.maas"}
        assert hooks._services_not_ready(config) == [
            "neutron-ovn-metadata-agent",
            "nova-api-metadata",
        ]
        config["network"] = {
            "external-bridge-address": "10.0.0.10",
            "ovn_cert": "cert",
            "ovn_key": "key",
            "ovn_cacert": "cacert",
        }
        assert hooks._services_not_ready(config) == ["neutron-ovn-metadata-agent"]
        config["credentials"] = {"ovn_metadata_proxy_shared_secret": "secret"}
        assert hooks._services_not_ready(config) == []

    def test_services_not_enabled_by_config(self, snap):
        config = {}
        assert hooks._services_not_enabled_by_config(config) == [
            "ceilometer-compute-agent",
            "masakari-instancemonitor",
        ]
        config["telemetry"] = {"enable": True}
        config["masakari"] = {"enable": True}
        assert hooks._services_not_enabled_by_config(config) == []

    def test_add_interface_to_bridge(self, ovs_cli):
        ovs_cli.list_bridge_interfaces.return_value = ["int1", "int2"]
        hooks._add_interface_to_bridge(ovs_cli, "br1", "int3")
        ovs_cli.add_port.assert_called_once_with(
            "br1",
            "int3",
            external_ids={"microstack-function": "ext-port"},
        )

    def test_add_interface_to_bridge_noop(self, ovs_cli):
        ovs_cli.list_bridge_interfaces.return_value = ["int1", "int2"]
        hooks._add_interface_to_bridge(ovs_cli, "br1", "int2")
        assert not ovs_cli.add_port.called

    def test_del_interface_from_bridge(self, ovs_cli):
        ovs_cli.list_bridge_interfaces.return_value = ["int1", "int2"]
        hooks._del_interface_from_bridge(ovs_cli, "br1", "int2")
        ovs_cli.del_port.assert_called_once_with("br1", "int2")

    def test_del_interface_from_bridge_noop(self, ovs_cli):
        ovs_cli.list_bridge_interfaces.return_value = ["int1", "int2"]
        hooks._del_interface_from_bridge(ovs_cli, "br1", "int3")
        assert not ovs_cli.del_port.called

    def test_get_external_ports_on_bridge(self, ovs_cli):
        port_data = {
            "data": [
                [
                    ["uuid", "efd95c01-d658-4847-8506-664eec95e653"],
                    ["set", []],
                    0,
                    False,
                    ["set", []],
                    0,
                    ["set", []],
                    ["map", [["microk8s-function", "external-nic"]]],
                    False,
                    ["uuid", "92f62f7c-53f2-4362-bbd5-9b46b8f88632"],
                    ["set", []],
                    ["set", []],
                    "enp6s0",
                    ["map", []],
                    False,
                    ["set", []],
                    ["map", []],
                    ["map", []],
                    ["map", []],
                    ["map", []],
                    ["set", []],
                    ["set", []],
                    ["set", []],
                ]
            ],
            "headings": [
                "_uuid",
                "bond_active_slave",
                "bond_downdelay",
                "bond_fake_iface",
                "bond_mode",
                "bond_updelay",
                "cvlans",
                "external_ids",
                "fake_bridge",
                "interfaces",
                "lacp",
                "mac",
                "name",
                "other_config",
                "protected",
                "qos",
                "rstp_statistics",
                "rstp_status",
                "statistics",
                "status",
                "tag",
                "trunks",
                "vlan_mode",
            ],
        }
        ovs_cli.find.return_value = port_data
        ovs_cli.list_bridge_interfaces.return_value = ["enp6s0"]
        assert hooks._get_external_ports_on_bridge(ovs_cli, "br-ex") == ["enp6s0"]
        ovs_cli.list_bridge_interfaces.return_value = []
        assert hooks._get_external_ports_on_bridge(ovs_cli, "br-ex") == []

    def test_ensure_single_nic_on_bridge(self, ovs_cli, mocker):
        mock_get_external_ports_on_bridge = mocker.patch.object(
            hooks, "_get_external_ports_on_bridge"
        )
        mock_add_interface_to_bridge = mocker.patch.object(hooks, "_add_interface_to_bridge")
        mock_del_interface_from_bridge = mocker.patch.object(hooks, "_del_interface_from_bridge")
        mock_get_external_ports_on_bridge.return_value = ["eth0", "eth1"]
        hooks._ensure_single_nic_on_bridge(ovs_cli, "br-ex", "eth1")
        assert not mock_add_interface_to_bridge.called
        mock_del_interface_from_bridge.assert_called_once_with(ovs_cli, "br-ex", "eth0")

        mock_get_external_ports_on_bridge.reset_mock()
        mock_add_interface_to_bridge.reset_mock()
        mock_del_interface_from_bridge.reset_mock()
        mock_get_external_ports_on_bridge.return_value = []
        hooks._ensure_single_nic_on_bridge(ovs_cli, "br-ex", "eth1")
        mock_add_interface_to_bridge.assert_called_once_with(ovs_cli, "br-ex", "eth1")
        assert not mock_del_interface_from_bridge.called

    def test_del_external_nics_from_bridge(self, ovs_cli, mocker):
        mock_get_external_ports_on_bridge = mocker.patch.object(
            hooks, "_get_external_ports_on_bridge"
        )
        mock_del_interface_from_bridge = mocker.patch.object(hooks, "_del_interface_from_bridge")
        mock_get_external_ports_on_bridge.return_value = ["eth0", "eth1"]
        hooks._del_external_nics_from_bridge(ovs_cli, "br-ex")
        expect = [
            mock.call(ovs_cli, "br-ex", "eth0"),
            mock.call(ovs_cli, "br-ex", "eth1"),
        ]
        mock_del_interface_from_bridge.assert_has_calls(expect)

    def test_set_secret(self, mocker):
        conn_mock = mocker.Mock()
        secret_mock = mocker.Mock()
        conn_mock.secretDefineXML.return_value = secret_mock
        hooks._set_secret(conn_mock, "uuid1", "c2VjcmV0Cg==")
        conn_mock.secretDefineXML.assert_called_once()
        secret_mock.setValue.assert_called_once_with(b"secret\n")

    def test_ensure_secret_new_secret(self, mocker):
        conn_mock = mocker.Mock()
        mock_libvirt = mocker.Mock()
        mock_get_libvirt = mocker.patch.object(hooks, "_get_libvirt")
        mock_get_libvirt.return_value = mock_libvirt
        mock_libvirt.open.return_value = conn_mock
        mock_set_secret = mocker.patch.object(hooks, "_set_secret")
        conn_mock.listSecrets.return_value = []
        hooks._ensure_secret("uuid1", "secret")
        mock_set_secret.assert_called_once_with(conn_mock, "uuid1", "secret")

    def test_ensure_secret_secret_exists(self, mocker):
        conn_mock = mocker.Mock()
        mock_libvirt = mocker.Mock()
        secret_mock = mocker.Mock()
        secret_mock.value.return_value = b"c2VjcmV0"
        mock_get_libvirt = mocker.patch.object(hooks, "_get_libvirt")
        mock_get_libvirt.return_value = mock_libvirt
        mock_libvirt.open.return_value = conn_mock
        mock_set_secret = mocker.patch.object(hooks, "_set_secret")
        conn_mock.listSecrets.return_value = ["uuid1"]
        conn_mock.secretLookupByUUIDString.return_value = secret_mock
        hooks._ensure_secret("uuid1", "secret")
        assert not mock_set_secret.called

    def test_ensure_secret_secret_wrong_value(self, mocker):
        conn_mock = mocker.Mock()
        mock_libvirt = mocker.Mock()
        secret_mock = mocker.Mock()
        secret_mock.value.return_value = b"wrong"
        mock_get_libvirt = mocker.patch.object(hooks, "_get_libvirt")
        mock_get_libvirt.return_value = mock_libvirt
        mock_libvirt.open.return_value = conn_mock
        mock_set_secret = mocker.patch.object(hooks, "_set_secret")
        conn_mock.listSecrets.return_value = ["uuid1"]
        conn_mock.secretLookupByUUIDString.return_value = secret_mock
        hooks._ensure_secret("uuid1", "secret")
        mock_set_secret.assert_called_once_with(conn_mock, "uuid1", "secret")

    def test_ensure_secret_secret_missing_value(self, mocker):
        class FakeError(Exception):
            def get_error_code(self):
                return 42

        conn_mock = mocker.Mock()
        mock_libvirt = mocker.Mock()
        mock_libvirt.libvirtError = FakeError
        mock_libvirt.VIR_ERR_NO_SECRET = 42
        secret_mock = mocker.Mock()
        secret_mock.value.side_effect = FakeError()
        mock_get_libvirt = mocker.patch.object(hooks, "_get_libvirt")
        mock_get_libvirt.return_value = mock_libvirt
        mock_libvirt.open.return_value = conn_mock
        mock_set_secret = mocker.patch.object(hooks, "_set_secret")
        conn_mock.listSecrets.return_value = ["uuid1"]
        conn_mock.secretLookupByUUIDString.return_value = secret_mock
        hooks._ensure_secret("uuid1", "secret")
        mock_set_secret.assert_called_once_with(conn_mock, "uuid1", "secret")

    def test_detect_compute_flavors_no_rights(self, mocker, snap):
        mocker.patch("pathlib.Path.read_text", mock.Mock(side_effect=PermissionError))
        hooks._detect_compute_flavors(snap)
        snap.config.set.assert_not_called()

    def test_detect_compute_flavors_with_no_flavors_set(self, mocker, snap):
        mocker.patch("pathlib.Path.read_text", mock.Mock(return_value="Y"))
        conn_mock = mocker.Mock()
        mock_libvirt = mocker.Mock()
        mock_get_libvirt = mocker.patch.object(hooks, "_get_libvirt")
        mock_get_libvirt.return_value = mock_libvirt
        mock_libvirt.open.return_value = conn_mock
        conn_mock.getDomainCapabilities.return_value = """<domainCapabilities>
        <features>
          <sev supported='yes'/>
        </features>
        </domainCapabilities>
        """

        snap.config.get.side_effect = UnknownConfigKey("compute.flavors")
        hooks._detect_compute_flavors(snap)
        snap.config.set.assert_called_once_with({"compute.flavors": "sev"})

    def test_detect_compute_flavors_with_flavors_set(self, mocker, snap):
        mocker.patch("pathlib.Path.read_text", mock.Mock(return_value="Y"))
        conn_mock = mocker.Mock()
        mock_libvirt = mocker.Mock()
        mock_get_libvirt = mocker.patch.object(hooks, "_get_libvirt")
        mock_get_libvirt.return_value = mock_libvirt
        mock_libvirt.open.return_value = conn_mock
        conn_mock.getDomainCapabilities.return_value = """<domainCapabilities>
        <features>
          <sev supported='yes'/>
        </features>
        </domainCapabilities>
        """

        snap.config.get.return_value = "flavor1"
        hooks._detect_compute_flavors(snap)
        snap.config.set.assert_called_once_with({"compute.flavors": "flavor1,sev"})

    def test_detect_compute_flavors_with_sev_flavor_already_set(self, mocker, snap):
        mock_os_path_exists = mocker.patch("os.path.exists")
        mock_os_path_exists.return_value = True
        mocker.patch("builtins.open", mock.mock_open(read_data="Y"))
        conn_mock = mocker.Mock()
        mock_libvirt = mocker.Mock()
        mock_get_libvirt = mocker.patch.object(hooks, "_get_libvirt")
        mock_get_libvirt.return_value = mock_libvirt
        mock_libvirt.open.return_value = conn_mock
        conn_mock.getDomainCapabilities.return_value = """<domainCapabilities>
        <features>
          <sev supported='yes'/>
        </features>
        </domainCapabilities>
        """

        snap.config.get.return_value = "sev"
        hooks._detect_compute_flavors(snap)
        snap.config.set.assert_not_called()

    def test_detect_compute_flavors_with_libvirt_sev_capability_no(self, mocker, snap):
        mock_os_path_exists = mocker.patch("os.path.exists")
        mock_os_path_exists.return_value = True
        mocker.patch("builtins.open", mock.mock_open(read_data="Y"))
        conn_mock = mocker.Mock()
        mock_libvirt = mocker.Mock()
        mock_get_libvirt = mocker.patch.object(hooks, "_get_libvirt")
        mock_get_libvirt.return_value = mock_libvirt
        mock_libvirt.open.return_value = conn_mock
        conn_mock.getDomainCapabilities.return_value = """<domainCapabilities>
        <features>
          <sev supported='no'/>
        </features>
        </domainCapabilities>
        """

        snap.config.get.side_effect = UnknownConfigKey("compute.flavors")
        hooks._detect_compute_flavors(snap)
        snap.config.set.assert_not_called()

    def test_detect_compute_flavors_with_sev_file_value_n(self, mocker, snap):
        mock_os_path_exists = mocker.patch("os.path.exists")
        mock_os_path_exists.return_value = True
        mocker.patch("builtins.open", mock.mock_open(read_data="N"))
        mock_libvirt = mocker.Mock()
        mock_get_libvirt = mocker.patch.object(hooks, "_get_libvirt")
        mock_get_libvirt.return_value = mock_libvirt

        mock_get_libvirt.assert_not_called()

    def test_detect_compute_flavors_with_sev_file_not_exists(self, mocker, snap):
        mock_os_path_exists = mocker.patch("os.path.exists")
        mock_os_path_exists.return_value = False
        mock_builtins_open = mocker.patch("builtins.open", mock.mock_open(read_data="N"))
        mock_builtins_open.assert_not_called()

    def _get_mock_nic(
        self,
        name,
        configured=False,
        up=False,
        connected=True,
        sriov_available=False,
        sriov_totalvfs=0,
        sriov_numvfs=0,
        hw_offload_available=False,
        pci_address="",
        product_id="8086",
        vendor_id="1563",
        pf_pci_address="",
        pci_physnet="",
        pci_whitelisted=True,
    ):
        if not pci_address:
            pci_address = "0000:%s:%s.0" % (
                hex(random.randint(0, 0xFF)).strip("0x"),
                hex(random.randint(0, 0xFF)).strip("0x"),
            )
        return pci_devices.InterfaceOutput(
            name=name,
            configured=configured,
            up=up,
            connected=connected,
            sriov_available=sriov_available,
            sriov_totalvfs=sriov_totalvfs,
            sriov_numvfs=sriov_numvfs,
            hw_offload_available=hw_offload_available,
            pci_address=pci_address,
            product_id=product_id,
            vendor_id=vendor_id,
            pf_pci_address=pf_pci_address,
            pci_physnet=pci_physnet,
            pci_whitelisted=pci_whitelisted,
            class_name="mock class name",
            vendor_name="mock vendor name",
            product_name="mock product name",
            subsystem_vendor_name="mock subsystem vendor name",
            subsystem_product_name="mock subsystem product name",
        )

    @mock.patch.object(pci_devices, "get_nics")
    def test_set_sriov_context(self, mock_get_nics, snap):
        sriov_pf_specs = dict(
            sriov_available=True,
            sriov_numvfs=32,
            sriov_totalvfs=32,
        )
        nic_list = [
            # Not whitelisted
            self._get_mock_nic("eno0", pci_whitelisted=False, **sriov_pf_specs),
            # SR-IOV not available
            self._get_mock_nic("eno1", pci_whitelisted=True, pci_physnet="physnet1"),
            # No physnet
            self._get_mock_nic("eno2", pci_whitelisted=True, **sriov_pf_specs),
            # HW offload available, should be skipped.
            self._get_mock_nic(
                "eno3",
                pci_whitelisted=True,
                pci_physnet="physnet1",
                hw_offload_available=True,
                **sriov_pf_specs,
            ),
            # PF whitelisted
            self._get_mock_nic(
                "eno4",
                pci_whitelisted=True,
                pci_physnet="physnet1",
                hw_offload_available=False,
                **sriov_pf_specs,
            ),
            # Contains whitelisted VF
            self._get_mock_nic(
                "eno5",
                pci_whitelisted=False,
                hw_offload_available=False,
                pci_address="0000:1b:00.0",
                **sriov_pf_specs,
            ),
            # Whitelisted VF
            self._get_mock_nic(
                "eno5v0",
                pci_whitelisted=True,
                pci_physnet="physnet2",
                hw_offload_available=False,
                pf_pci_address="0000:1b:00.0",
            ),
            # VF not whitelisted
            self._get_mock_nic(
                "eno5v1",
                pci_whitelisted=False,
                hw_offload_available=False,
                pf_pci_address="0000:1b:00.0",
            ),
            # Contains whitelisted VF, hw offload available
            self._get_mock_nic(
                "eno5",
                pci_whitelisted=False,
                hw_offload_available=True,
                pci_address="0000:1c:00.0",
                **sriov_pf_specs,
            ),
            # Whitelisted VF
            self._get_mock_nic(
                "eno5v0",
                pci_whitelisted=True,
                pci_physnet="physnet1",
                hw_offload_available=True,
                pf_pci_address="0000:1c:00.0",
            ),
        ]
        mock_get_nics.return_value = mock.Mock(root=nic_list)

        context = {}
        hooks._set_sriov_context(snap, context)
        expected_bridge_mappings = "physnet1:eno4,physnet2:eno5"

        assert sorted(expected_bridge_mappings.split(",")) == sorted(
            context["network"]["sriov_nic_physical_device_mappings"].split(",")
        )
        assert context["network"]["hw_offloading"]


@pytest.mark.parametrize(
    "cpu_shared_set,allocated_cores",
    [
        ("0-3", "4-7"),
        ("", ""),
    ],
)
def test_nova_conf_cpu_pinning_injection(
    mocker,
    snap,
    cpu_shared_set,
    allocated_cores,
    check_call,
    check_output,
    shutil_chown,
):
    mocker.patch(
        "openstack_hypervisor.hooks.get_cpu_pinning_from_socket",
        return_value=(cpu_shared_set, allocated_cores),
    )
    mocker.patch("openstack_hypervisor.hooks._secure_copy")
    mock_template = mock.Mock()
    mocker.patch("openstack_hypervisor.hooks._get_template", return_value=mock_template)
    mocker.patch("openstack_hypervisor.hooks.Path.write_text")
    mocker.patch("openstack_hypervisor.hooks.Path.chmod")
    mocker.patch("openstack_hypervisor.hooks._is_multipathd_available")
    for fn in [
        "_configure_ovs",
        "_configure_ovn_base",
        "_configure_ovn_external_networking",
        "_configure_ovn_base_external_ovs",
        "_configure_webdav_apache",
        "_configure_kvm",
        "_configure_monitoring_services",
        "_configure_ceph",
        "_configure_masakari_services",
        "_configure_sriov_agent_service",
        "_process_dpdk_ports",
        "_set_sriov_context",
        "_set_pci_context",
    ]:
        mocker.patch(f"openstack_hypervisor.hooks.{fn}")

    class ConfigOptionsDict(dict):
        def as_dict(self):
            return dict(self)

    config_dict = {
        k: {}
        for k in [
            "compute",
            "network",
            "identity",
            "logging",
            "node",
            "rabbitmq",
            "credentials",
            "telemetry",
            "monitoring",
            "ca",
            "masakari",
            "sev",
        ]
    }
    config_dict["compute"]["cpu-pinning-profile"] = ""
    mocker.patch.object(snap.config, "get_options", return_value=ConfigOptionsDict(config_dict))

    import openstack_hypervisor.hooks as hooks

    hooks.configure(snap)

    context = mock_template.render.call_args_list[0][0][0]
    assert context["compute"]["allocated_cores"] == allocated_cores
    assert context["compute"]["cpu_shared_set"] == cpu_shared_set


def test_get_configure_context_cpu_pinning_profile_percent_path(mocker, snap):
    profile = {"dedicated_percentage": 40, "requested_cores_percentage": 50}
    epa_allocated_cores = "2-9"
    split_shared_set = "2-4"
    split_allocated_cores = "5-9"

    mock_get_percent = mocker.patch(
        "openstack_hypervisor.hooks.get_cpu_pinning_percent_from_socket",
        return_value=epa_allocated_cores,
    )
    mock_split = mocker.patch(
        "openstack_hypervisor.hooks._split_dedicated_cores_by_profile",
        return_value=(split_shared_set, split_allocated_cores),
    )
    mock_legacy_get = mocker.patch("openstack_hypervisor.hooks.get_cpu_pinning_from_socket")

    class ConfigOptionsDict(dict):
        def as_dict(self):
            return dict(self)

    config_dict = {
        k: {}
        for k in [
            "compute",
            "network",
            "identity",
            "logging",
            "node",
            "rabbitmq",
            "credentials",
            "telemetry",
            "monitoring",
            "ca",
            "masakari",
            "sev",
            "internal",
        ]
    }
    config_dict["compute"]["cpu-pinning-profile"] = profile
    mocker.patch.object(snap.config, "get_options", return_value=ConfigOptionsDict(config_dict))
    mocker.patch("openstack_hypervisor.hooks._is_multipathd_available", return_value=False)
    mocker.patch(
        "openstack_hypervisor.hooks.ovs_switch_socket",
        return_value="unix:/var/snap/openstack-hypervisor/common/run/openvswitch/db.sock",
    )

    import openstack_hypervisor.hooks as hooks

    context = hooks._get_configure_context(snap)

    mock_get_percent.assert_called_once_with(
        service_name=snap.name,
        socket_path=hooks.socket_path(snap),
        requested_cores_percentage=profile["requested_cores_percentage"],
    )
    mock_split.assert_called_once_with(epa_allocated_cores, profile["dedicated_percentage"])
    mock_legacy_get.assert_not_called()
    assert context["compute"]["allocated_cores"] == split_allocated_cores
    assert context["compute"]["cpu_shared_set"] == split_shared_set


@mock.patch("openstack_hypervisor.netplan.get_netplan_config")
def test_process_dpdk_netplan_config(mock_get_netplan_config, get_pci_address):
    mock_get_netplan_config.return_value = yaml.safe_load(
        io.StringIO(mock_netplan_configs.MOCK_NETPLAN_OVS_BRIDGE)
    )

    dpdk_mappings = {"ports": {}, "bonds": {}}
    dpdk_ifaces = ["eth1", "eth2"]

    netplan_changes_required = hooks._process_dpdk_netplan_config(dpdk_mappings, dpdk_ifaces)

    # eth2 will be skipped since it's not connected to a bridge.
    exp_mappings = {
        "ports": {
            "eth1": {
                "pci_address": "pci-addr-eth1",
                "mtu": 1500,
                "bridge": "br0",
                "bond": None,
                "dpdk_port_name": "dpdk-eth1",
            },
        },
        "bonds": {},
    }
    assert exp_mappings == dpdk_mappings
    assert netplan_changes_required


@mock.patch("openstack_hypervisor.netplan.get_netplan_config")
def test_process_dpdk_netplan_config_bond(mock_get_netplan_config, get_pci_address):
    mock_get_netplan_config.return_value = yaml.safe_load(
        io.StringIO(mock_netplan_configs.MOCK_NETPLAN_OVS_BRIDGE_WITH_BOND)
    )

    dpdk_mappings = {"ports": {}, "bonds": {}}
    dpdk_ifaces = ["eth1", "eth2"]

    netplan_changes_required = hooks._process_dpdk_netplan_config(dpdk_mappings, dpdk_ifaces)

    exp_mappings = {
        "ports": {
            "eth1": {
                "pci_address": "pci-addr-eth1",
                "mtu": 1500,
                "bridge": None,
                "bond": "bond0",
                "dpdk_port_name": "dpdk-eth1",
            },
            "eth2": {
                "pci_address": "pci-addr-eth2",
                "mtu": 1500,
                "bridge": None,
                "bond": "bond0",
                "dpdk_port_name": "dpdk-eth2",
            },
        },
        "bonds": {
            "bond0": {
                "ports": ["eth1", "eth2"],
                "bridge": "br0",
                "bond_mode": "balance-tcp",
                "lacp_mode": "active",
                "lacp_time": "slow",
                "mtu": 1500,
            }
        },
    }
    assert exp_mappings == dpdk_mappings
    assert netplan_changes_required


@pytest.mark.parametrize(
    "netplan_config",
    [
        mock_netplan_configs.MOCK_NETPLAN_OVS_NO_BRIDGE,
        mock_netplan_configs.MOCK_NETPLAN_OVS_WITH_BOND_NO_BRIDGE,
    ],
    ids=["without_bond", "with_bond"],
)
@mock.patch("openstack_hypervisor.netplan.get_netplan_config")
def test_process_dpdk_netplan_config_no_bridge(
    mock_get_netplan_config, get_pci_address, netplan_config
):
    mock_get_netplan_config.return_value = yaml.safe_load(io.StringIO(netplan_config))

    dpdk_mappings = {"ports": {}, "bonds": {}}
    dpdk_ifaces = ["eth1", "eth2"]

    netplan_changes_required = hooks._process_dpdk_netplan_config(dpdk_mappings, dpdk_ifaces)

    # No bridge defined.
    exp_mappings = {"ports": {}, "bonds": {}}
    assert exp_mappings == dpdk_mappings
    assert not netplan_changes_required


@mock.patch("openstack_hypervisor.netplan.get_netplan_config")
def test_process_dpdk_netplan_already_processed(mock_get_netplan_config, get_pci_address):
    mock_get_netplan_config.return_value = {}

    dpdk_mappings = {
        "ports": {
            "eth1": {
                "pci_address": "pci-addr-eth1",
                "mtu": 1500,
                "bridge": None,
                "bond": "bond0",
                "dpdk_port_name": "dpdk-eth1",
            },
            "eth2": {
                "pci_address": "pci-addr-eth2",
                "mtu": 1500,
                "bridge": None,
                "bond": "bond0",
                "dpdk_port_name": "dpdk-eth2",
            },
        },
        "bonds": {
            "bond0": {
                "ports": ["eth1", "eth2"],
                "bridge": "br0",
                "bond_mode": "balance-tcp",
                "lacp_mode": "active",
                "lacp_time": "slow",
                "mtu": 1500,
            }
        },
    }
    dpdk_mappings_copy = dict(dpdk_mappings)
    dpdk_ifaces = ["eth1", "eth2"]

    netplan_changes_required = hooks._process_dpdk_netplan_config(dpdk_mappings, dpdk_ifaces)

    assert dpdk_mappings_copy == dpdk_mappings
    assert not netplan_changes_required


@mock.patch("openstack_hypervisor.netplan.get_netplan_config")
@mock.patch("openstack_hypervisor.netplan.remove_interface_from_bridge")
@mock.patch("openstack_hypervisor.netplan.remove_bond")
@mock.patch("openstack_hypervisor.netplan.remove_ethernet")
@mock.patch("openstack_hypervisor.netplan.apply_netplan")
def test_update_netplan_dpdk_ports_with_bond(
    mock_apply_netplan,
    mock_remove_ethernet,
    mock_remove_bond,
    mock_remove_interface_from_bridge,
    mock_get_netplan_config,
    ovs_cli,
    get_pci_address,
):
    mock_get_netplan_config.return_value = yaml.safe_load(
        io.StringIO(mock_netplan_configs.MOCK_NETPLAN_OVS_BRIDGE_WITH_BOND)
    )

    dpdk_mappings = {"ports": {}, "bonds": {}}
    dpdk_ifaces = ["eth1", "eth2"]

    hooks._process_dpdk_netplan_config(dpdk_mappings, dpdk_ifaces)
    hooks._update_netplan_dpdk_ports(ovs_cli, dpdk_mappings)

    mock_remove_interface_from_bridge.assert_called_once_with("br0", "bond0")
    ovs_cli.del_port.assert_called_once_with("br0", "bond0")
    mock_remove_bond.assert_called_once_with("bond0")
    mock_remove_ethernet.assert_has_calls([mock.call(iface) for iface in ["eth1", "eth2"]])

    mock_apply_netplan.assert_called_once_with()


@mock.patch("openstack_hypervisor.netplan.get_netplan_config")
@mock.patch("openstack_hypervisor.netplan.remove_interface_from_bridge")
@mock.patch("openstack_hypervisor.netplan.remove_bond")
@mock.patch("openstack_hypervisor.netplan.remove_ethernet")
@mock.patch("openstack_hypervisor.netplan.apply_netplan")
def test_update_netplan_dpdk_ports_without_bond(
    mock_apply_netplan,
    mock_remove_ethernet,
    mock_remove_bond,
    mock_remove_interface_from_bridge,
    mock_get_netplan_config,
    ovs_cli,
    get_pci_address,
):
    mock_get_netplan_config.return_value = yaml.safe_load(
        io.StringIO(mock_netplan_configs.MOCK_NETPLAN_OVS_BRIDGE)
    )

    dpdk_mappings = {"ports": {}, "bonds": {}}
    dpdk_ifaces = ["eth1", "eth2"]

    hooks._process_dpdk_netplan_config(dpdk_mappings, dpdk_ifaces)
    hooks._update_netplan_dpdk_ports(ovs_cli, dpdk_mappings)

    mock_remove_interface_from_bridge.assert_called_once_with("br0", "eth1")
    ovs_cli.del_port.assert_called_once_with("br0", "eth1")
    mock_remove_ethernet.assert_called_once_with("eth1")

    mock_apply_netplan.assert_called_once_with()


@mock.patch("openstack_hypervisor.netplan.get_netplan_config")
@mock.patch("openstack_hypervisor.netplan.remove_interface_from_bridge")
@mock.patch("openstack_hypervisor.netplan.remove_bond")
@mock.patch("openstack_hypervisor.netplan.remove_ethernet")
@mock.patch("openstack_hypervisor.netplan.apply_netplan")
def test_update_netplan_reapply_not_required(
    mock_apply_netplan,
    mock_remove_ethernet,
    mock_remove_bond,
    mock_remove_interface_from_bridge,
    mock_get_netplan_config,
    ovs_cli,
    get_pci_address,
):
    mock_get_netplan_config.return_value = yaml.safe_load(
        io.StringIO(mock_netplan_configs.MOCK_NETPLAN_OVS_BRIDGE_WITH_BOND)
    )

    dpdk_mappings = {"ports": {}, "bonds": {}}
    # The netplan configuration doesn't contain this interface, as such it
    # shouldn't be modified or reapplied.
    dpdk_ifaces = ["fake-iface"]

    hooks._process_dpdk_netplan_config(dpdk_mappings, dpdk_ifaces)
    hooks._update_netplan_dpdk_ports(ovs_cli, dpdk_mappings)

    mock_remove_interface_from_bridge.assert_not_called()
    ovs_cli.del_port.assert_not_called()
    mock_remove_ethernet.assert_not_called()
    mock_apply_netplan.assert_not_called()


@mock.patch("openstack_hypervisor.netplan.get_netplan_config")
@mock.patch("openstack_hypervisor.pci.ensure_driver_override")
def test_create_dpdk_ports_and_bonds(
    mock_ensure_driver_override,
    mock_get_netplan_config,
    ovs_cli,
    get_pci_address,
):
    mock_get_netplan_config.return_value = yaml.safe_load(
        io.StringIO(mock_netplan_configs.MOCK_NETPLAN_OVS_BRIDGE_WITH_BOND)
    )

    dpdk_mappings = {"ports": {}, "bonds": {}}
    dpdk_ifaces = ["eth1", "eth2"]

    hooks._process_dpdk_netplan_config(dpdk_mappings, dpdk_ifaces)
    hooks._create_dpdk_ports_and_bonds(ovs_cli, dpdk_mappings, "mock-driver")

    mock_ensure_driver_override.assert_has_calls(
        [
            mock.call("pci-addr-eth1", "mock-driver"),
            mock.call("pci-addr-eth2", "mock-driver"),
        ]
    )
    ovs_cli.add_bridge.assert_called_with("br0", "netdev")
    ovs_cli.add_bond.assert_called_once()
    # _add_dpdk_bond creates the bond and then configures each DPDK port
    assert ovs_cli.vsctl.call_count == 2


@mock.patch("openstack_hypervisor.netplan.get_netplan_config")
@mock.patch("openstack_hypervisor.pci.ensure_driver_override")
def test_create_dpdk_ports(
    mock_ensure_driver_override,
    mock_get_netplan_config,
    ovs_cli,
    get_pci_address,
):
    mock_get_netplan_config.return_value = yaml.safe_load(
        io.StringIO(mock_netplan_configs.MOCK_NETPLAN_OVS_BRIDGE)
    )

    dpdk_mappings = {"ports": {}, "bonds": {}}
    dpdk_ifaces = ["eth1", "eth2"]

    hooks._process_dpdk_netplan_config(dpdk_mappings, dpdk_ifaces)
    hooks._create_dpdk_ports_and_bonds(ovs_cli, dpdk_mappings, "mock-driver")

    mock_ensure_driver_override.assert_called_once_with("pci-addr-eth1", "mock-driver")
    ovs_cli.add_bridge.assert_called_once_with("br0", "netdev")
    # _add_dpdk_port is called with ovs_cli, and then it calls ovs_cli.add_port
    ovs_cli.add_port.assert_called_once_with(
        "br0",
        "dpdk-eth1",
        port_type="dpdk",
        options={"dpdk-devargs": "pci-addr-eth1"},
        mtu=1500,
    )
    ovs_cli.add_bond.assert_not_called()


def test_add_dpdk_port(ovs_cli):
    hooks._add_dpdk_port(
        ovs_cli,
        bridge_name="bridge-name",
        dpdk_port_name="dpdk-port-name",
        pci_address="pci-address",
        mtu=9000,
    )

    ovs_cli.add_port.assert_called_once_with(
        "bridge-name",
        "dpdk-port-name",
        port_type="dpdk",
        options={"dpdk-devargs": "pci-address"},
        mtu=9000,
    )


def test_add_dpdk_bond(ovs_cli):
    hooks._add_dpdk_bond(
        ovs_cli,
        bridge_name="bridge-name",
        bond_name="bond-name",
        dpdk_ports=[
            {
                "name": "dpdk-eth0",
                "pci_address": "pci-address-eth0",
            },
            {
                "name": "dpdk-eth1",
                "pci_address": "pci-address-eth1",
            },
        ],
        mtu=9000,
        bond_mode="balance-tcp",
        lacp_mode="active",
        lacp_time="fast",
    )

    ovs_cli.add_bond.assert_called_once_with(
        "bridge-name",
        "bond-name",
        ["dpdk-eth0", "dpdk-eth1"],
        bond_mode="balance-tcp",
        lacp_mode="active",
        lacp_time="fast",
    )
    assert ovs_cli.vsctl.call_count == 2


@mock.patch("openstack_hypervisor.netplan.get_netplan_config")
@mock.patch.object(hooks, "_update_netplan_dpdk_ports")
@mock.patch.object(hooks, "_create_dpdk_ports_and_bonds")
def test_process_dpdk_ports(
    mock_create_dpdk_ports,
    mock_update_netplan,
    mock_get_netplan_config,
    get_pci_address,
    ovs_cli,
    snap,
):
    mock_get_netplan_config.return_value = yaml.safe_load(
        io.StringIO(mock_netplan_configs.MOCK_NETPLAN_OVS_BRIDGE)
    )

    context = {
        "network": {
            "ovs_dpdk_enabled": True,
            "ovs_dpdk_ports": "eth1,eth2",
        }
    }

    hooks._process_dpdk_ports(snap, ovs_cli, context)

    # eth2 will be skipped since it's not connected to a bridge.
    exp_mappings = {
        "ports": {
            "eth1": {
                "pci_address": "pci-addr-eth1",
                "mtu": 1500,
                "bridge": "br0",
                "bond": None,
                "dpdk_port_name": "dpdk-eth1",
            },
        },
        "bonds": {},
    }
    snap.config.set.assert_called_once_with(
        {"internal.dpdk-port-mappings": json.dumps(exp_mappings)}
    )

    mock_update_netplan.assert_called_once_with(ovs_cli, exp_mappings)
    mock_create_dpdk_ports.assert_called_once_with(ovs_cli, exp_mappings, "vfio-pci")


@mock.patch("openstack_hypervisor.netplan.get_netplan_config")
@mock.patch.object(hooks, "_update_netplan_dpdk_ports")
@mock.patch.object(hooks, "_create_dpdk_ports_and_bonds")
def test_process_dpdk_ports_skipped(
    mock_create_dpdk_ports,
    mock_update_netplan,
    mock_get_netplan_config,
    get_pci_address,
    ovs_cli,
    snap,
):
    mock_get_netplan_config.return_value = yaml.safe_load(
        io.StringIO(mock_netplan_configs.MOCK_NETPLAN_OVS_BRIDGE)
    )

    context = {
        "network": {
            "ovs_dpdk_enabled": False,
            "ovs_dpdk_ports": "eth1,eth2",
        }
    }
    hooks._process_dpdk_ports(snap, ovs_cli, context)

    context = {
        "network": {
            "ovs_dpdk_enabled": True,
            "ovs_dpdk_ports": "",
        }
    }
    hooks._process_dpdk_ports(snap, ovs_cli, context)
    mock_update_netplan.assert_not_called()
    mock_create_dpdk_ports.assert_not_called()
    snap.config.set.assert_not_called()


class TestExternalOVS:
    """Tests for external OVS (ovn-chassis plug) functionality."""

    def test_external_ovs_connected(self, mocker):
        """Test external_ovs returns True when plug is connected."""
        mock_check_call = mocker.patch("subprocess.check_call")
        mock_check_call.return_value = 0
        assert hooks.is_ovs_external() is True
        mock_check_call.assert_called_once_with(
            ["snapctl", "is-connected", hooks.OVN_CHASSIS_PLUG]
        )

    def test_external_ovs_disconnected(self, mocker):
        """Test external_ovs returns False when plug is disconnected."""
        import subprocess

        mock_check_call = mocker.patch("subprocess.check_call")
        mock_check_call.side_effect = subprocess.CalledProcessError(1, "cmd")
        assert hooks.is_ovs_external() is False

    def test_ovs_switch_socket_internal(self, mocker, snap):
        """Test ovs_switch_socket returns internal socket when not connected."""
        mocker.patch.object(hooks, "is_ovs_external", return_value=False)
        result = hooks.ovs_switch_socket(snap)
        assert "run/openvswitch/db.sock" in result
        assert result.startswith("unix:")

    def test_ovs_switch_socket_external(self, mocker, snap):
        """Test ovs_switch_socket returns external socket when connected."""
        mocker.patch.object(hooks, "is_ovs_external", return_value=True)
        result = hooks.ovs_switch_socket(snap)
        assert "microovn/chassis/switch/db.sock" in result
        assert result.startswith("unix:")

    def test_configure_ovn_base_external_ovs_skips_without_ip(self, mocker, snap, ovs_cli):
        """Test external OVS base config skips when no IP is set."""
        snap.config.get.side_effect = lambda key: None

        hooks._configure_ovn_base_external_ovs(snap, ovs_cli, {"network": {}})

        ovs_cli.set.assert_not_called()

    def test_external_ovs_config_microovn_returns_true_without_plug(self, mocker):
        """Config 'microovn' returns True even when ovn-chassis plug is disconnected."""
        import subprocess

        mock_check_call = mocker.patch("subprocess.check_call")
        mock_check_call.side_effect = subprocess.CalledProcessError(1, "cmd")
        hooks._OVS_MANAGED_BY = hooks.OVS_MANAGED_BY_MICROOVN

        assert hooks.is_ovs_external() is True
        mock_check_call.assert_not_called()

    def test_external_ovs_config_hypervisor_returns_false_despite_plug(self, mocker):
        """Config 'hypervisor' returns False even when ovn-chassis plug is connected."""
        mock_check_call = mocker.patch("subprocess.check_call")
        mock_check_call.return_value = 0
        hooks._OVS_MANAGED_BY = hooks.OVS_MANAGED_BY_HYPERVISOR

        assert hooks.is_ovs_external() is False
        mock_check_call.assert_not_called()

    def test_external_ovs_config_auto_falls_back_to_plug_connected(self, mocker):
        """Config 'auto' checks the plug when connected."""
        mock_check_call = mocker.patch("subprocess.check_call")
        mock_check_call.return_value = 0
        hooks._OVS_MANAGED_BY = hooks.OVS_MANAGED_BY_AUTO

        assert hooks.is_ovs_external() is True
        mock_check_call.assert_called_once_with(
            ["snapctl", "is-connected", hooks.OVN_CHASSIS_PLUG]
        )

    def test_external_ovs_config_auto_falls_back_to_plug_disconnected(self, mocker):
        """Config 'auto' checks the plug when disconnected."""
        import subprocess

        mock_check_call = mocker.patch("subprocess.check_call")
        mock_check_call.side_effect = subprocess.CalledProcessError(1, "cmd")
        hooks._OVS_MANAGED_BY = hooks.OVS_MANAGED_BY_AUTO

        assert hooks.is_ovs_external() is False

    def test_set_ovs_managed_by_microovn(self, snap):
        """_set_ovs_managed_by caches 'microovn' from snap config."""
        snap.config.get.return_value = hooks.OVS_MANAGED_BY_MICROOVN
        hooks._set_ovs_managed_by(snap)
        assert hooks._OVS_MANAGED_BY == hooks.OVS_MANAGED_BY_MICROOVN
        snap.config.get.assert_called_once_with("network.ovs-managed-by")

    def test_set_ovs_managed_by_hypervisor(self, snap):
        """_set_ovs_managed_by caches 'hypervisor' from snap config."""
        snap.config.get.return_value = hooks.OVS_MANAGED_BY_HYPERVISOR
        hooks._set_ovs_managed_by(snap)
        assert hooks._OVS_MANAGED_BY == hooks.OVS_MANAGED_BY_HYPERVISOR

    def test_set_ovs_managed_by_auto(self, snap):
        """_set_ovs_managed_by caches 'auto' from snap config."""
        snap.config.get.return_value = hooks.OVS_MANAGED_BY_AUTO
        hooks._set_ovs_managed_by(snap)
        assert hooks._OVS_MANAGED_BY == hooks.OVS_MANAGED_BY_AUTO

    def test_set_ovs_managed_by_invalid_falls_back_to_auto(self, snap):
        """_set_ovs_managed_by falls back to 'auto' for unrecognised values."""
        snap.config.get.return_value = "unknown-value"
        hooks._set_ovs_managed_by(snap)
        assert hooks._OVS_MANAGED_BY == hooks.OVS_MANAGED_BY_AUTO

    def test_set_ovs_managed_by_none_falls_back_to_auto(self, snap):
        """_set_ovs_managed_by falls back to 'auto' when config returns None."""
        snap.config.get.return_value = None
        hooks._set_ovs_managed_by(snap)
        assert hooks._OVS_MANAGED_BY == hooks.OVS_MANAGED_BY_AUTO

    def test_set_ovs_managed_by_clears_lru_cache(self, mocker, snap):
        """_set_ovs_managed_by clears the is_ovs_external LRU cache."""
        mock_cache_clear = mocker.patch.object(hooks.is_ovs_external, "cache_clear")
        snap.config.get.return_value = hooks.OVS_MANAGED_BY_MICROOVN
        hooks._set_ovs_managed_by(snap)
        mock_cache_clear.assert_called_once()


class TestExcludeServices:
    """Tests for _get_exclude_services function."""

    def test_exclude_external_ovs_services(self, mocker, snap):
        """Test that external OVS services are excluded when plug is connected."""
        mocker.patch.object(hooks, "is_ovs_external", return_value=True)
        mocker.patch.object(hooks, "_services_not_ready", return_value=[])
        mocker.patch.object(hooks, "_services_not_enabled_by_config", return_value=[])

        result = hooks._get_exclude_services({})

        assert "ovsdb-server" in result
        assert "ovs-vswitchd" in result
        assert "ovn-controller" in result
        assert "ovs-exporter" in result

    def test_exclude_services_internal_ovs(self, mocker, snap):
        """Test that OVS services are not excluded when plug is disconnected."""
        mocker.patch.object(hooks, "is_ovs_external", return_value=False)
        mocker.patch.object(hooks, "_services_not_ready", return_value=[])
        mocker.patch.object(hooks, "_services_not_enabled_by_config", return_value=[])

        result = hooks._get_exclude_services({})

        assert "ovsdb-server" not in result
        assert "ovs-vswitchd" not in result
        assert "ovn-controller" not in result


class TestEnsureInternalOVSServices:
    """Tests for _ensure_internal_ovs_services function."""

    def test_starts_non_excluded_services(self, snap):
        services = {name: mock.Mock() for name in hooks.EXTERNAL_OVS_SERVICES}
        snap.services.list.return_value = services
        snap.config.get.return_value = True  # monitoring.enable = True

        hooks._ensure_internal_ovs_services(snap, exclude_services=["ovsdb-server"])

        services["ovsdb-server"].start.assert_not_called()
        services["ovs-vswitchd"].start.assert_called_once_with(enable=True)
        services["ovn-controller"].start.assert_called_once_with(enable=True)
        services["ovs-exporter"].start.assert_called_once_with(enable=True)

    def test_does_not_enable_ovs_exporter_when_monitoring_disabled(self, snap):
        services = {name: mock.Mock() for name in hooks.EXTERNAL_OVS_SERVICES}
        snap.services.list.return_value = services
        snap.config.get.return_value = False  # monitoring.enable = False

        hooks._ensure_internal_ovs_services(snap, exclude_services=[])

        services["ovsdb-server"].start.assert_called_once_with(enable=True)
        services["ovs-vswitchd"].start.assert_called_once_with(enable=True)
        services["ovn-controller"].start.assert_called_once_with(enable=True)
        services["ovs-exporter"].start.assert_not_called()


class TestEnsureInternalOVSDependentServices:
    """Tests for _ensure_internal_ovs_dependent_services function."""

    def test_starts_non_excluded_services(self, snap):
        services = {"neutron-ovn-metadata-agent": mock.Mock()}
        snap.services.list.return_value = services
        helper = getattr(hooks, "_ensure_internal_ovs_dependent_services", None)

        assert helper is not None
        helper(snap, exclude_services=[])

        services["neutron-ovn-metadata-agent"].start.assert_called_once_with(enable=True)

    def test_skips_excluded_services(self, snap):
        services = {"neutron-ovn-metadata-agent": mock.Mock()}
        snap.services.list.return_value = services
        helper = getattr(hooks, "_ensure_internal_ovs_dependent_services", None)

        assert helper is not None
        helper(snap, exclude_services=["neutron-ovn-metadata-agent"])

        services["neutron-ovn-metadata-agent"].start.assert_not_called()


class TestInternalOVSReady:
    """Tests for internal OVS readiness detection."""

    def test_returns_true_when_socket_and_ctl_are_present(self, mocker, snap):
        """Internal OVS is ready when both socket paths are present."""
        mocker.patch.object(hooks, "is_ovs_external", return_value=False)
        ovs_socket = hooks._ovs_socket_path(snap)
        ovs_socket.parent.mkdir(parents=True, exist_ok=True)
        ovs_socket.touch()
        ctl_socket = snap.paths.common / "run" / "openvswitch" / "ovs-vswitchd.1234.ctl"
        ctl_socket.touch()
        mocker.patch.object(hooks, "ovs_switchd_ctl_socket", return_value=str(ctl_socket))

        assert hooks._internal_ovs_ready(snap) is True

    def test_returns_false_when_ctl_socket_is_missing(self, mocker, snap):
        """Internal OVS is not ready without a switchd control socket."""
        mocker.patch.object(hooks, "is_ovs_external", return_value=False)
        ovs_socket = hooks._ovs_socket_path(snap)
        ovs_socket.parent.mkdir(parents=True, exist_ok=True)
        ovs_socket.touch()
        mocker.patch.object(hooks, "ovs_switchd_ctl_socket", return_value=None)

        assert hooks._internal_ovs_ready(snap) is False


class TestConfigureMonitoringServices:
    """Tests for _configure_monitoring_services function."""

    def test_external_ovs_monitoring_enabled_skips_ovs_exporter(self, mocker, snap):
        """ovs-exporter is not started when OVS is external."""
        mocker.patch.object(hooks, "is_ovs_external", return_value=True)
        services = {name: mock.Mock() for name in hooks.MONITORING_SERVICES}
        snap.services.list.return_value = services
        snap.config.get.return_value = True  # monitoring.enable = True

        hooks._configure_monitoring_services(snap)

        services["libvirt-exporter"].start.assert_called_once_with(enable=True)
        services["ovs-exporter"].start.assert_not_called()

    def test_internal_ovs_monitoring_enabled_starts_all(self, mocker, snap):
        """Test that all exporters are started when OVS is internal and monitoring enabled."""
        mocker.patch.object(hooks, "is_ovs_external", return_value=False)
        services = {name: mock.Mock() for name in hooks.MONITORING_SERVICES}
        snap.services.list.return_value = services
        snap.config.get.return_value = True  # monitoring.enable = True

        hooks._configure_monitoring_services(snap)

        services["libvirt-exporter"].start.assert_called_once_with(enable=True)
        services["ovs-exporter"].start.assert_called_once_with(enable=True)

    def test_monitoring_disabled_stops_all(self, mocker, snap):
        """Test that all exporters are stopped when monitoring is disabled."""
        mocker.patch.object(hooks, "is_ovs_external", return_value=False)
        services = {name: mock.Mock() for name in hooks.MONITORING_SERVICES}
        snap.services.list.return_value = services
        snap.config.get.return_value = False  # monitoring.enable = False

        hooks._configure_monitoring_services(snap)

        services["libvirt-exporter"].stop.assert_called_once_with(disable=True)
        services["ovs-exporter"].stop.assert_called_once_with(disable=True)


class TestConfigureTLS:
    """Tests for TLS configuration orchestration."""

    def test_skips_ovn_tls_when_deferred(self, mocker, snap, ovs_cli):
        """OVN TLS is skipped when internal OVS configuration is deferred."""
        mock_ovn_tls = mocker.patch.object(hooks, "_configure_ovn_tls")
        mock_libvirt_tls = mocker.patch.object(hooks, "_configure_libvirt_tls")
        mock_cabundle_tls = mocker.patch.object(hooks, "_configure_cabundle_tls")

        hooks._configure_tls(snap, ovs_cli, configure_ovn_tls=False)

        mock_ovn_tls.assert_not_called()
        mock_libvirt_tls.assert_called_once_with(snap)
        mock_cabundle_tls.assert_called_once_with(snap)


class TestConfigureNetworking:
    """Tests for _configure_networking function."""

    def test_external_ovs_clears_restart_flag_when_ready(self, mocker, snap, ovs_cli):
        mocker.patch.object(hooks, "is_ovs_external", return_value=True)
        mocker.patch.object(hooks, "_configure_ovn_base_external_ovs")
        mocker.patch.object(hooks, "_configure_ovs", return_value=False)
        mocker.patch.object(hooks, "_process_dpdk_ports")
        mocker.patch.object(hooks, "_dpdk_config_is_ready", return_value=True)

        hooks._configure_networking(snap, ovs_cli, {"network": {}})

        snap.config.set.assert_any_call({"network.external-switch-restart": False})

    def test_external_ovs_keeps_restart_flag_when_context_set(self, mocker, snap, ovs_cli):
        """Test that external-switch-restart is not overridden if already set in context."""
        mocker.patch.object(hooks, "is_ovs_external", return_value=True)
        mocker.patch.object(hooks, "_configure_ovn_base_external_ovs")
        mocker.patch.object(hooks, "_configure_ovs", return_value=False)
        mocker.patch.object(hooks, "_process_dpdk_ports")
        mocker.patch.object(hooks, "_dpdk_config_is_ready", return_value=True)

        # Context has external_switch_restart already set to True (set by external caller)
        context = {"network": {"external_switch_restart": True}}

        hooks._configure_networking(snap, ovs_cli, context)

        # Verify config.set was NOT called with False when context had it set to True
        for call in snap.config.set.call_args_list:
            if call[0][0].get("network.external-switch-restart") is False:
                # This should not happen when context has it set
                assert False, "Should not override external_switch_restart when set in context"

    def test_internal_ovs_always_restarts_when_required(self, mocker, snap, ovs_cli):
        """Test that internal OVS restarts immediately when changes require it."""
        mocker.patch.object(hooks, "is_ovs_external", return_value=False)
        mocker.patch.object(hooks, "_configure_ovn_base")
        mocker.patch.object(hooks, "_configure_ovn_external_networking")
        mocker.patch.object(hooks, "_configure_ovs", return_value=True)
        mocker.patch.object(hooks, "_process_dpdk_ports")

        # Mock the service
        mock_service = mocker.MagicMock()
        snap.services.list.return_value = {"ovs-vswitchd": mock_service}

        hooks._configure_networking(snap, ovs_cli, {"network": {}})

        # Should restart the service immediately
        mock_service.stop.assert_called_once()
        mock_service.start.assert_called_once_with(enable=True)


class TestConfigureOVSDeferred:
    """Tests for configure-time deferred internal OVS behavior."""

    def test_internal_ovs_not_ready_defers_ovs_configuration(self, mocker, snap):
        """Internal OVS work is deferred until a later configure hook."""
        order = []
        services = {"svc1": mock.Mock()}
        snap.services.list.return_value = services
        mocker.patch.object(hooks, "_mkdirs")
        mocker.patch.object(hooks, "_update_default_config")
        mocker.patch.object(hooks, "_setup_secrets")
        mocker.patch.object(hooks, "_detect_compute_flavors")
        mocker.patch.object(hooks, "_get_configure_context", return_value={"network": {}})
        mocker.patch.object(hooks, "_get_exclude_services", return_value=["svc1"])
        mocker.patch.object(hooks, "OVSCli", return_value=mock.Mock())
        mocker.patch.object(hooks, "is_ovs_external", return_value=False)
        mocker.patch.object(hooks, "_internal_ovs_ready", return_value=False)
        mocker.patch.object(hooks, "RestartOnChange", return_value=nullcontext())
        mocker.patch.object(hooks, "_render_templates")
        mocker.patch.object(hooks, "_configure_webdav_apache")
        mocker.patch.object(hooks, "_configure_kvm")
        mocker.patch.object(hooks, "_configure_monitoring_services")
        mocker.patch.object(hooks, "_configure_ceph")
        mocker.patch.object(hooks, "_configure_masakari_services")
        mocker.patch.object(hooks, "_configure_sriov_agent_service")
        mocker.patch.object(
            hooks, "_configure_tls", side_effect=lambda *_, **__: order.append("tls")
        )
        mocker.patch.object(
            hooks, "_configure_networking", side_effect=lambda *_: order.append("network")
        )
        mocker.patch.object(
            hooks,
            "_ensure_internal_ovs_services",
            side_effect=lambda *_: order.append("ensure"),
        )
        mocker.patch.object(
            hooks,
            "_ensure_internal_ovs_dependent_services",
            side_effect=lambda *_: order.append("metadata"),
            create=True,
        )
        # Simulate charm already configured (real identity URL) so the OVS
        # startup guard does not interfere with what this test is checking.
        snap.config.get_options.return_value.get.return_value = "http://10.0.0.1:5000/v3"

        hooks.configure(snap)

        services["svc1"].stop.assert_called_once_with(disable=True)
        assert order == ["tls", "ensure", "metadata"]

    def test_internal_ovs_ready_runs_configuration(self, mocker, snap):
        """Internal OVS configuration runs when the services are already ready."""
        order = []
        snap.services.list.return_value = {}
        mocker.patch.object(hooks, "_mkdirs")
        mocker.patch.object(hooks, "_update_default_config")
        mocker.patch.object(hooks, "_setup_secrets")
        mocker.patch.object(hooks, "_detect_compute_flavors")
        mocker.patch.object(hooks, "_get_configure_context", return_value={"network": {}})
        mocker.patch.object(hooks, "_get_exclude_services", return_value=[])
        mocker.patch.object(hooks, "OVSCli", return_value=mock.Mock())
        mocker.patch.object(hooks, "is_ovs_external", return_value=False)
        mocker.patch.object(hooks, "_internal_ovs_ready", return_value=True)
        mocker.patch.object(hooks, "RestartOnChange", return_value=nullcontext())
        mocker.patch.object(hooks, "_render_templates")
        mocker.patch.object(hooks, "_configure_webdav_apache")
        mocker.patch.object(hooks, "_configure_kvm")
        mocker.patch.object(hooks, "_configure_monitoring_services")
        mocker.patch.object(hooks, "_configure_ceph")
        mocker.patch.object(hooks, "_configure_masakari_services")
        mocker.patch.object(hooks, "_configure_sriov_agent_service")
        mocker.patch.object(
            hooks, "_configure_tls", side_effect=lambda *_, **__: order.append("tls")
        )
        mocker.patch.object(
            hooks, "_configure_networking", side_effect=lambda *_: order.append("network")
        )
        mocker.patch.object(
            hooks,
            "_ensure_internal_ovs_services",
            side_effect=lambda *_: order.append("ensure"),
        )
        mocker.patch.object(
            hooks,
            "_ensure_internal_ovs_dependent_services",
            side_effect=lambda *_: order.append("metadata"),
            create=True,
        )
        # Simulate charm already configured (real identity URL) so the OVS
        # startup guard does not interfere with what this test is checking.
        snap.config.get_options.return_value.get.return_value = "http://10.0.0.1:5000/v3"

        hooks.configure(snap)

        assert order == ["tls", "network", "ensure", "metadata"]

    def test_external_ovs_skips_internal_deferral_and_enable(self, mocker, snap):
        """External OVS never triggers internal OVS bootstrap or enablement."""
        snap.services.list.return_value = {}
        mocker.patch.object(hooks, "_mkdirs")
        mocker.patch.object(hooks, "_update_default_config")
        mocker.patch.object(hooks, "_setup_secrets")
        mocker.patch.object(hooks, "_detect_compute_flavors")
        mocker.patch.object(hooks, "_get_configure_context", return_value={"network": {}})
        mocker.patch.object(hooks, "_get_exclude_services", return_value=[])
        mocker.patch.object(hooks, "OVSCli", return_value=mock.Mock())
        mocker.patch.object(hooks, "is_ovs_external", return_value=True)
        mocker.patch.object(hooks, "_external_ovs_ready", return_value=True)
        mocker.patch.object(hooks, "RestartOnChange", return_value=nullcontext())
        mocker.patch.object(hooks, "_render_templates")
        mocker.patch.object(hooks, "_configure_webdav_apache")
        mocker.patch.object(hooks, "_configure_tls")
        mocker.patch.object(hooks, "_configure_networking")
        mocker.patch.object(hooks, "_configure_kvm")
        mocker.patch.object(hooks, "_configure_monitoring_services")
        mocker.patch.object(hooks, "_configure_ceph")
        mocker.patch.object(hooks, "_configure_masakari_services")
        mocker.patch.object(hooks, "_configure_sriov_agent_service")
        mock_ready = mocker.patch.object(hooks, "_internal_ovs_ready")
        mock_ensure = mocker.patch.object(hooks, "_ensure_internal_ovs_services")
        mock_metadata = mocker.patch.object(
            hooks, "_ensure_internal_ovs_dependent_services", create=True
        )

        hooks.configure(snap)

        mock_ready.assert_not_called()
        mock_ensure.assert_not_called()
        mock_metadata.assert_not_called()

    def test_external_ovs_deferred_when_microovn_not_installed(self, mocker, snap):
        """When microovn is not yet installed, OVS/OVN configuration is deferred."""
        snap.services.list.return_value = {}
        mocker.patch.object(hooks, "_mkdirs")
        mocker.patch.object(hooks, "_update_default_config")
        mocker.patch.object(hooks, "_setup_secrets")
        mocker.patch.object(hooks, "_detect_compute_flavors")
        mocker.patch.object(hooks, "_get_configure_context", return_value={"network": {}})
        mocker.patch.object(hooks, "_get_exclude_services", return_value=[])
        mocker.patch.object(hooks, "OVSCli", return_value=mock.Mock())
        mocker.patch.object(hooks, "is_ovs_external", return_value=True)
        # microovn socket does not exist yet
        mocker.patch.object(hooks, "_external_ovs_ready", return_value=False)
        mocker.patch.object(hooks, "RestartOnChange", return_value=nullcontext())
        mocker.patch.object(hooks, "_render_templates")
        mocker.patch.object(hooks, "_configure_webdav_apache")
        mocker.patch.object(hooks, "_configure_kvm")
        mocker.patch.object(hooks, "_configure_monitoring_services")
        mocker.patch.object(hooks, "_configure_ceph")
        mocker.patch.object(hooks, "_configure_masakari_services")
        mocker.patch.object(hooks, "_configure_sriov_agent_service")
        mock_configure_tls = mocker.patch.object(hooks, "_configure_tls")
        mock_configure_networking = mocker.patch.object(hooks, "_configure_networking")

        hooks.configure(snap)

        # TLS must be deferred (configure_ovn_tls=False)
        mock_configure_tls.assert_called_once()
        _, kwargs = mock_configure_tls.call_args
        assert kwargs.get("configure_ovn_tls") is False
        # Networking must NOT be called
        mock_configure_networking.assert_not_called()

    def test_external_ovs_ready_check_uses_socket_path(self, mocker, snap, tmp_path):
        """_external_ovs_ready returns True only when the OVS socket exists."""
        mocker.patch.object(hooks, "is_ovs_external", return_value=True)
        socket_file = tmp_path / "db.sock"
        mocker.patch.object(hooks, "_ovs_socket_path", return_value=socket_file)

        assert hooks._external_ovs_ready(snap) is False

        socket_file.touch()
        assert hooks._external_ovs_ready(snap) is True

    def test_internal_ovs_not_started_on_unconfigured_first_run(self, mocker, snap):
        """Internal OVS services must NOT be started while identity is unconfigured.

        Snapd fires a configure hook automatically right after 'snap install', and
        again when the charm calls ``snap set network.ovs-managed-by=auto`` in its
        own install hook — both times before any real Keystone URL has been provided.
        The snap detects this by checking that ``identity.auth-url`` still equals the
        placeholder default.  In that state ``_ensure_internal_ovs_services`` must be
        skipped to avoid creating ``system@ovs-system`` before microovn installs.
        """
        snap.services.list.return_value = {}
        mocker.patch.object(hooks, "_mkdirs")
        mocker.patch.object(hooks, "_update_default_config")
        mocker.patch.object(hooks, "_setup_secrets")
        mocker.patch.object(hooks, "_detect_compute_flavors")
        mocker.patch.object(hooks, "_get_configure_context", return_value={"network": {}})
        mocker.patch.object(hooks, "_get_exclude_services", return_value=[])
        mocker.patch.object(hooks, "OVSCli", return_value=mock.Mock())
        # OVS mode is 'auto' (default from conftest) and plug is not connected
        mocker.patch.object(hooks, "is_ovs_external", return_value=False)
        mocker.patch.object(hooks, "_internal_ovs_ready", return_value=True)
        mocker.patch.object(hooks, "RestartOnChange", return_value=nullcontext())
        mocker.patch.object(hooks, "_render_templates")
        mocker.patch.object(hooks, "_configure_webdav_apache")
        mocker.patch.object(hooks, "_configure_tls")
        mocker.patch.object(hooks, "_configure_networking")
        mocker.patch.object(hooks, "_configure_kvm")
        mocker.patch.object(hooks, "_configure_monitoring_services")
        mocker.patch.object(hooks, "_configure_ceph")
        mocker.patch.object(hooks, "_configure_masakari_services")
        mocker.patch.object(hooks, "_configure_sriov_agent_service")
        mock_ensure = mocker.patch.object(hooks, "_ensure_internal_ovs_services")
        mock_metadata = mocker.patch.object(
            hooks, "_ensure_internal_ovs_dependent_services", create=True
        )

        # Simulate snap not yet configured by the charm: identity URL is the placeholder
        # AND username has not been set yet (None).  Both conditions must hold for the
        # guard to defer OVS startup.
        def unconfigured_identity_get(key, default=None):
            if key == "identity.auth-url":
                return hooks.DEFAULT_CONFIG["identity.auth-url"]
            if key == "identity.username":
                return None
            return default

        snap.config.get_options.return_value.get.side_effect = unconfigured_identity_get

        hooks.configure(snap)

        # _ensure_internal_ovs_services must NOT have been called — starting
        # ovs-vswitchd here would create system@ovs-system and block microovn.
        mock_ensure.assert_not_called()
        mock_metadata.assert_not_called()

    def test_internal_ovs_started_when_managed_by_hypervisor_with_default_identity(
        self, mocker, snap
    ):
        """Internal OVS must start when explicitly managed by 'hypervisor'.

        Even if ``identity.auth-url`` is still at the placeholder default and
        ``identity.username`` has not been set (i.e. the charm hasn't configured
        identity yet), setting ``network.ovs-managed-by`` to ``'hypervisor'`` must
        bypass the guard and ensure internal OVS services are started.
        """
        snap.services.list.return_value = {}
        mocker.patch.object(hooks, "_mkdirs")
        mocker.patch.object(hooks, "_update_default_config")
        mocker.patch.object(hooks, "_setup_secrets")
        # Force OVS mode to 'hypervisor' (simulates charm explicitly setting it).
        mocker.patch.object(
            hooks,
            "_set_ovs_managed_by",
            side_effect=lambda _: setattr(
                hooks, "_OVS_MANAGED_BY", hooks.OVS_MANAGED_BY_HYPERVISOR
            ),
        )
        mocker.patch.object(hooks, "_detect_compute_flavors")
        mocker.patch.object(hooks, "_get_configure_context", return_value={"network": {}})
        mocker.patch.object(hooks, "_get_exclude_services", return_value=[])
        mocker.patch.object(hooks, "OVSCli", return_value=mock.Mock())
        mocker.patch.object(hooks, "is_ovs_external", return_value=False)
        mocker.patch.object(hooks, "_internal_ovs_ready", return_value=True)
        mocker.patch.object(hooks, "RestartOnChange", return_value=nullcontext())
        mocker.patch.object(hooks, "_render_templates")
        mocker.patch.object(hooks, "_configure_webdav_apache")
        mocker.patch.object(hooks, "_configure_tls")
        mocker.patch.object(hooks, "_configure_networking")
        mocker.patch.object(hooks, "_configure_kvm")
        mocker.patch.object(hooks, "_configure_monitoring_services")
        mocker.patch.object(hooks, "_configure_ceph")
        mocker.patch.object(hooks, "_configure_masakari_services")
        mocker.patch.object(hooks, "_configure_sriov_agent_service")
        mock_ensure = mocker.patch.object(hooks, "_ensure_internal_ovs_services")
        mock_metadata = mocker.patch.object(
            hooks, "_ensure_internal_ovs_dependent_services", create=True
        )
        # Identity is still unconfigured (placeholder URL, no username) — the guard
        # must be bypassed because mode is explicitly 'hypervisor'.
        snap.config.get_options.return_value.get.return_value = hooks.DEFAULT_CONFIG[
            "identity.auth-url"
        ]

        hooks.configure(snap)

        mock_ensure.assert_called_once()
        mock_metadata.assert_called_once()

    def test_internal_ovs_started_when_identity_configured(self, mocker, snap):
        """Internal OVS must start once the charm has provided a real identity URL.

        When ``identity.auth-url`` has been set to a real Keystone endpoint (anything
        other than the placeholder default) and ``network.ovs-managed-by`` is 'auto'
        with no plug connected, ``_ensure_internal_ovs_services`` must be called.
        """
        snap.services.list.return_value = {}
        mocker.patch.object(hooks, "_mkdirs")
        mocker.patch.object(hooks, "_update_default_config")
        mocker.patch.object(hooks, "_setup_secrets")
        mocker.patch.object(hooks, "_detect_compute_flavors")
        mocker.patch.object(hooks, "_get_configure_context", return_value={"network": {}})
        mocker.patch.object(hooks, "_get_exclude_services", return_value=[])
        mocker.patch.object(hooks, "OVSCli", return_value=mock.Mock())
        mocker.patch.object(hooks, "is_ovs_external", return_value=False)
        mocker.patch.object(hooks, "_internal_ovs_ready", return_value=True)
        mocker.patch.object(hooks, "RestartOnChange", return_value=nullcontext())
        mocker.patch.object(hooks, "_render_templates")
        mocker.patch.object(hooks, "_configure_webdav_apache")
        mocker.patch.object(hooks, "_configure_tls")
        mocker.patch.object(hooks, "_configure_networking")
        mocker.patch.object(hooks, "_configure_kvm")
        mocker.patch.object(hooks, "_configure_monitoring_services")
        mocker.patch.object(hooks, "_configure_ceph")
        mocker.patch.object(hooks, "_configure_masakari_services")
        mocker.patch.object(hooks, "_configure_sriov_agent_service")
        mock_ensure = mocker.patch.object(hooks, "_ensure_internal_ovs_services")
        mock_metadata = mocker.patch.object(
            hooks, "_ensure_internal_ovs_dependent_services", create=True
        )
        # Charm has provided the real Keystone URL.
        snap.config.get_options.return_value.get.return_value = "http://10.0.0.1:5000/v3"

        hooks.configure(snap)

        mock_ensure.assert_called_once()
        mock_metadata.assert_called_once()


class TestDPDKConfigReady:
    """Tests for _dpdk_config_is_ready function."""

    def test_ready_when_dpdk_not_enabled(self, mocker, snap, ovs_cli):
        """Test returns True when DPDK is not enabled."""
        context = {"network": {"ovs_dpdk_enabled": False, "hw_offloading": False}}

        result = hooks._dpdk_config_is_ready(snap, ovs_cli, context)

        assert result is True

    def test_not_ready_when_dpdk_not_initialized(self, mocker, snap, ovs_cli):
        """Test returns False when DPDK is enabled but not initialized."""
        ovs_cli.get_dpdk_initialized.return_value = False

        context = {"network": {"ovs_dpdk_enabled": True, "hw_offloading": False}}

        result = hooks._dpdk_config_is_ready(snap, ovs_cli, context)

        assert result is False
        ovs_cli.get_dpdk_initialized.assert_called_once()

    def test_ready_when_dpdk_initialized(self, mocker, snap, ovs_cli):
        """Test returns True when DPDK is properly initialized."""
        mocker.patch.object(hooks, "_dpdk_supported", return_value=True)
        ovs_cli.get_dpdk_initialized.return_value = True
        ovs_cli.list_table.return_value = {"other_config": {"dpdk-init": "try"}}
        ovs_cli.list_bridges.return_value = []

        # Mock internal.dpdk_port_mappings to return empty
        mocker.patch.object(hooks, "_get_dpdk_mappings", return_value={"ports": {}, "bonds": {}})

        context = {
            "network": {"ovs_dpdk_enabled": True, "hw_offloading": False},
            "internal": {},
        }

        result = hooks._dpdk_config_is_ready(snap, ovs_cli, context)

        assert result is True

    def test_not_ready_when_config_mismatch(self, mocker, snap, ovs_cli):
        """Test returns False when DPDK config doesn't match expected."""
        mocker.patch.object(hooks, "_dpdk_supported", return_value=True)
        ovs_cli.get_dpdk_initialized.return_value = True
        ovs_cli.list_table.return_value = {"other_config": {"dpdk-init": "false"}}

        context = {
            "network": {"ovs_dpdk_enabled": True, "hw_offloading": False},
            "internal": {},
        }

        result = hooks._dpdk_config_is_ready(snap, ovs_cli, context)

        assert result is False

    def test_not_ready_when_hw_offload_not_enabled(self, mocker, snap, ovs_cli):
        """Test returns False when hw-offload is expected but not enabled."""
        ovs_cli.list_table.return_value = {"other_config": {"hw-offload": "false"}}

        context = {"network": {"ovs_dpdk_enabled": False, "hw_offloading": True}}

        result = hooks._dpdk_config_is_ready(snap, ovs_cli, context)

        assert result is False

    def test_ready_when_hw_offload_enabled(self, mocker, snap, ovs_cli):
        """Test returns True when hw-offload is properly configured."""
        ovs_cli.list_table.return_value = {"other_config": {"hw-offload": "true"}}
        ovs_cli.appctl.return_value = "offload stats"

        context = {"network": {"ovs_dpdk_enabled": False, "hw_offloading": True}}

        result = hooks._dpdk_config_is_ready(snap, ovs_cli, context)

        assert result is True

    def test_not_ready_when_dpdk_port_missing(self, mocker, snap, ovs_cli):
        """Test returns False when expected DPDK port is missing."""
        mocker.patch.object(hooks, "_dpdk_supported", return_value=True)
        ovs_cli.get_dpdk_initialized.return_value = True
        ovs_cli.list_table.return_value = {"other_config": {"dpdk-init": "try"}}
        ovs_cli.list_bridges.return_value = ["br0"]
        ovs_cli.list_bridge_interfaces.return_value = []  # No interfaces

        mocker.patch.object(
            hooks,
            "_get_dpdk_mappings",
            return_value={
                "ports": {
                    "eth0": {
                        "dpdk_port_name": "dpdk-eth0",
                        "bridge": "br0",
                    }
                },
                "bonds": {},
            },
        )

        context = {
            "network": {"ovs_dpdk_enabled": True, "hw_offloading": False},
            "internal": {},
        }

        result = hooks._dpdk_config_is_ready(snap, ovs_cli, context)

        assert result is False

    def test_ready_when_all_dpdk_ports_exist(self, mocker, snap, ovs_cli):
        """Test returns True when all expected DPDK ports exist."""
        mocker.patch.object(hooks, "_dpdk_supported", return_value=True)
        ovs_cli.get_dpdk_initialized.return_value = True
        ovs_cli.list_table.return_value = {"other_config": {"dpdk-init": "try"}}
        ovs_cli.list_bridges.return_value = ["br0"]
        ovs_cli.list_bridge_interfaces.return_value = ["dpdk-eth0"]

        mocker.patch.object(
            hooks,
            "_get_dpdk_mappings",
            return_value={
                "ports": {
                    "eth0": {
                        "dpdk_port_name": "dpdk-eth0",
                        "bridge": "br0",
                    }
                },
                "bonds": {},
            },
        )

        context = {
            "network": {"ovs_dpdk_enabled": True, "hw_offloading": False},
            "internal": {},
        }

        result = hooks._dpdk_config_is_ready(snap, ovs_cli, context)

        assert result is True


class TestMigrateLibvirtState:
    """Tests for _migrate_libvirt_state (LP#2169709 backward-compat migration)."""

    @pytest.fixture
    def short_env(self, snap):
        """Real but short paths: unix socket paths are limited to 108 bytes.

        Uses /tmp with a 1-char prefix because CI home dirs can exceed the
        limit combined with the long socket filename.
        """
        base = Path(tempfile.mkdtemp(prefix="m", dir="/tmp"))
        snap.paths = SimpleNamespace(
            data=base / "var/snap/mysnap/2", common=base / "var/snap/mysnap/common"
        )
        yield base
        shutil.rmtree(base, ignore_errors=True)

    def _make_state_dir(self, root, rev, live=False):
        """Create a fake revision data dir with libvirt state.

        Returns (sock_path, server): the server ref must be kept alive for the
        socket to stay live, mirroring qemu holding the chardev socket open.
        """
        qemu_dir = root / f"var/snap/mysnap/{rev}/var/lib/libvirt/qemu"
        qemu_dir.mkdir(parents=True)
        sock_path = qemu_dir / "org.qemu.guest_agent.0.instance-00000001.sock"
        server = None
        if live:
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(str(sock_path))  # bind creates the file
            server.listen(8)
        else:
            sock_path.touch()
        return sock_path, server

    def test_migrates_live_socket_dir_by_rename(self, snap, short_env):
        # rev 1 holds the LIVE socket (running qemu); rev 2 is snapd's dead copy
        _, server = self._make_state_dir(short_env, "1", live=True)
        self._make_state_dir(short_env, "2", live=False)

        hooks._migrate_libvirt_state(snap)

        dest = snap.paths.common / "var/lib/libvirt"
        assert dest.is_dir()
        # same inode preserved -> running qemu's socket is still valid
        assert (dest / "qemu/org.qemu.guest_agent.0.instance-00000001.sock").is_socket()
        # symlink left behind at the old revision path (snapd rollback safety)
        assert (short_env / "var/snap/mysnap/1/var/lib/libvirt").is_symlink()
        # one-shot marker written
        assert (dest / ".migrated-from-snap-data").is_file()
        # second call is a no-op: source is a symlink now, not re-migrated
        hooks._migrate_libvirt_state(snap)
        assert (short_env / "var/snap/mysnap/1/var/lib/libvirt").is_symlink()

    def test_marker_gate_falls_back_to_rescue_when_dest_pre_created(self, snap, short_env):
        # When dest pre-exists (e.g. a restarted libvirtd created its state
        # dir under $SNAP_COMMON first), os.rename onto the non-empty dir
        # fails ENOTEMPTY and the rescue fallback rescues the live socket —
        # the marker gate must still let the migration attempt run
        # (LP#2169709 review: dest.exists() is NOT a safe one-shot latch).
        _, server = self._make_state_dir(short_env, "1", live=True)
        # simulate libvirtd having created dest already
        (snap.paths.common / "var/lib/libvirt/qemu").mkdir(parents=True)

        hooks._migrate_libvirt_state(snap)

        dest = snap.paths.common / "var/lib/libvirt"
        # migration still happened: persistent state copied alongside the
        # pre-created dir, live socket rescued, marker latched
        assert (dest / ".migrated-from-snap-data").is_file()
        assert (dest / "qemu/org.qemu.guest_agent.0.instance-00000001.sock").is_socket()
        assert hooks._socket_is_live(dest / "qemu/org.qemu.guest_agent.0.instance-00000001.sock")

    def test_noop_on_fresh_install(self, snap, short_env):
        # no old revision dirs at all: nothing to migrate, marker latched
        hooks._migrate_libvirt_state(snap)  # must not raise
        dest = snap.paths.common / "var/lib/libvirt"
        assert (dest / ".migrated-from-snap-data").is_file()
        # and never rescans:
        self._make_state_dir(short_env, "5", live=True)
        hooks._migrate_libvirt_state(snap)
        assert (short_env / "var/snap/mysnap/5/var/lib/libvirt/qemu").is_dir()

    def test_fallback_hardlinks_live_sockets_when_rename_denied(self, snap, mocker, short_env):
        # Snap-hook confinement denies rename(2) into old revision dirs in
        # production (EACCES under strict confinement); simulate directly so
        # the test is independent of root CAP_DAC_OVERRIDE bypassing chmod.
        _, server = self._make_state_dir(short_env, "1", live=True)
        (short_env / "var/snap/mysnap/1/var/lib/libvirt/nvram").mkdir()
        mocker.patch.object(
            hooks.os, "rename", side_effect=PermissionError(13, "Permission denied")
        )

        hooks._migrate_libvirt_state(snap)

        dest_sock = (
            snap.paths.common
            / "var/lib/libvirt/qemu/org.qemu.guest_agent.0.instance-00000001.sock"
        )
        # hardlink = same inode as the live socket qemu is bound to
        assert dest_sock.is_socket()
        assert dest_sock.stat().st_nlink == 2
        assert hooks._socket_is_live(dest_sock)
        # persistent state still copied
        assert (snap.paths.common / "var/lib/libvirt/nvram").is_dir()
        # source untouched (rename denied)
        assert (short_env / "var/snap/mysnap/1/var/lib/libvirt").is_dir()

    def test_fallback_skips_monitor_sockets_in_copy(self, snap, mocker, short_env):
        # libvirt also creates per-domain <domain>.monitor sockets in the
        # same dir; open(2) on a socket inode fails ENXIO, so copytree must
        # skip sockets by type, not by *.sock pattern. Simulate production
        # strict-confinement: both rename(2) and link(2) denied from the old
        # revision dir, leaving only the copytree fallback (LP#2169709 review).
        qemu_dir = short_env / "var/snap/mysnap/1/var/lib/libvirt/qemu"
        qemu_dir.mkdir(parents=True)
        monitor = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        monitor.bind(str(qemu_dir / "instance-00000001.monitor"))
        monitor.listen(1)
        agent = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        agent.bind(str(qemu_dir / "instance-00000001.sock"))
        agent.listen(1)
        (short_env / "var/snap/mysnap/1/var/lib/libvirt/nvram").mkdir()
        mocker.patch.object(
            hooks.os, "rename", side_effect=PermissionError(13, "Permission denied")
        )
        mocker.patch.object(hooks.os, "link", side_effect=PermissionError(13, "Permission denied"))

        # must not raise despite the live .monitor socket (ENXIO on open)
        hooks._migrate_libvirt_state(snap)

        dest = snap.paths.common / "var/lib/libvirt"
        assert (dest / "nvram").is_dir()  # persistent state copied
        # neither socket rescued (link denied), and copytree skipped them by type
        assert not (dest / "qemu/instance-00000001.monitor").exists()
        assert not (dest / "qemu/instance-00000001.sock").exists()

    def test_falls_back_to_data_dir_when_no_old_revisions(self, snap, short_env):
        # only the current revision's data dir exists (snapd's copy: dead socks, real nvram)
        qemu_dir = snap.paths.data / "var/lib/libvirt/qemu"
        qemu_dir.mkdir(parents=True)
        (qemu_dir / "org.qemu.guest_agent.0.instance-00000001.sock").touch()
        (snap.paths.data / "var/lib/libvirt/nvram").mkdir()

        hooks._migrate_libvirt_state(snap)

        dest = snap.paths.common / "var/lib/libvirt"
        assert (dest / "nvram").is_dir()


class TestProviderBridgeOwnership:
    """Cover provider bridge reconciliation when the hypervisor owns OVS."""

    @pytest.mark.parametrize("adoption", ["", "br-data:physnet1::existing "])
    def test_refuses_uplink_attached_to_another_bridge(self, mocker, adoption):
        """Refuse the request before changing any provider settings."""
        snap = mocker.Mock()
        snap.config.get.side_effect = {
            "network.ovn-sb-connection": "tcp:192.0.2.1:6642",
            "network.bridge-mapping": adoption + "br-new:physnet2:bond1",
        }.get
        ovs = mocker.Mock()
        ovs.list_bridges.return_value = ["br-data"]
        ovs.get_bridge_physnet_map.return_value = {}
        ovs.list_bridge_interfaces.return_value = ["bond1"]
        ovs.vsctl.return_value = "bond1\n"
        mocker.patch.object(hooks, "_wait_for_interface")
        mocker.patch.object(hooks, "_delete_iptable_postrouting_rule")
        mocker.patch.object(hooks, "_delete_ips_from_interface")
        mocker.patch.object(hooks, "_ensure_single_nic_on_bridge")
        mocker.patch.object(hooks, "_ensure_link_up")

        with pytest.raises(ValueError, match="bond1.*br-new.*br-data"):
            hooks._configure_ovn_external_networking(snap, ovs, {})

        ovs.set.assert_not_called()
        ovs.add_bridge.assert_not_called()
        ovs.del_bridge.assert_not_called()
        ovs.del_port.assert_not_called()
        hooks._ensure_single_nic_on_bridge.assert_not_called()

    def test_adoption_typo_does_not_change_ovs(self, mocker):
        """Reject an adoption typo before applying provider config."""
        mocker.patch("socket.if_nametoindex", side_effect=OSError)
        snap = mocker.Mock()
        snap.config.get.side_effect = {
            "network.ovn-sb-connection": "tcp:192.0.2.1:6642",
            "network.bridge-mapping": "br-data:physnet1:existing",
        }.get
        ovs = mocker.Mock()
        ovs.list_bridges.return_value = []
        ovs.get_bridge_physnet_map.return_value = {}
        mocker.patch.object(hooks, "_wait_for_interface")
        mocker.patch.object(hooks, "_delete_iptable_postrouting_rule")
        mocker.patch.object(hooks, "_delete_ips_from_interface")
        mocker.patch.object(hooks, "_ensure_single_nic_on_bridge")
        mocker.patch.object(hooks, "_ensure_link_up")

        with pytest.raises(ValueError, match="br-data:physnet1::existing"):
            hooks._configure_ovn_external_networking(snap, ovs, {})

        assert not ovs.mock_calls

    def test_active_remap_leaves_the_datapath_untouched(self, mocker):
        """Retain the mapping and uplink when the request tries to move a physnet."""
        config = mocker.Mock()
        config.config.get.side_effect = {
            "network.ovn-sb-connection": "tcp:192.0.2.1:6642",
            "network.bridge-mapping": "br-data:physnet1:wrong-uplink",
            "network.external-bridge-address": hooks.IPVANYNETWORK_UNSET,
        }.get
        ovs = mocker.Mock()
        ovs.list_bridges.return_value = ["br-ex", "br-data"]
        ovs.get_bridge_physnet_map.return_value = {"br-ex": "physnet1"}
        ovs.list_bridge_interfaces.return_value = ["working-uplink"]
        mocker.patch.object(hooks, "_wait_for_interface")
        mocker.patch.object(hooks, "_delete_iptable_postrouting_rule")
        mocker.patch.object(hooks, "_delete_ips_from_interface")
        mocker.patch.object(hooks, "_ensure_single_nic_on_bridge")
        mocker.patch.object(hooks, "_ensure_link_up")

        hooks._configure_ovn_external_networking(config, ovs, {})

        ovs.del_port.assert_not_called()
        ovs.del_bridge.assert_not_called()
        ovs.add_bridge.assert_not_called()
        ovs.set.assert_not_called()
        hooks._delete_iptable_postrouting_rule.assert_not_called()

    @pytest.mark.parametrize("bridge_exists", [True, False])
    def test_explicit_adoption_keeps_the_operator_bridge(self, mocker, bridge_exists):
        """Require the declared bridge and retain its ports and IP addresses."""
        snap = mocker.Mock()
        snap.config.get.side_effect = {
            "network.ovn-sb-connection": "tcp:192.0.2.1:6642",
            "network.bridge-mapping": "br-data:physnet1::existing",
            "network.external-bridge-address": hooks.IPVANYNETWORK_UNSET,
        }.get
        ovs = mocker.Mock()
        ovs.list_bridges.return_value = ["br-data"] if bridge_exists else []
        ovs.get_bridge_physnet_map.return_value = {}
        mocker.patch.object(hooks, "_wait_for_interface")
        mocker.patch.object(hooks, "_delete_iptable_postrouting_rule")
        mocker.patch.object(hooks, "_delete_ips_from_interface")
        mocker.patch.object(hooks, "_del_external_nics_from_bridge")

        expected = nullcontext() if bridge_exists else pytest.raises(ValueError, match="br-data")
        with expected:
            hooks._configure_ovn_external_networking(snap, ovs, {})

        ovs.add_bridge.assert_not_called()
        ovs.del_bridge.assert_not_called()
        hooks._delete_ips_from_interface.assert_not_called()
        hooks._del_external_nics_from_bridge.assert_not_called()
        if bridge_exists:
            ovs.set.assert_any_call(
                "open", ".", "external_ids", {"ovn-bridge-mappings": "physnet1:br-data"}
            )
            ovs.set.assert_any_call(
                "open", ".", "external_ids", {"ovn-cms-options": "enable-chassis-as-gw"}
            )
        else:
            ovs.set.assert_not_called()

    @pytest.mark.parametrize("missing_port", [False, True])
    def test_adoption_checks_declared_ovs_uplinks(self, mocker, missing_port):
        snap = mocker.Mock()
        snap.config.get.side_effect = {
            "network.ovn-sb-connection": "tcp:192.0.2.1:6642",
            "network.bridge-mapping": "br-data:physnet1:bond1,enp9s0:existing",
            "network.external-bridge-address": hooks.IPVANYNETWORK_UNSET,
        }.get
        ovs = mocker.Mock()
        ovs.list_bridges.return_value = ["br-data"]
        ovs.get_bridge_physnet_map.return_value = {}
        ovs.list_bridge_interfaces.return_value = (
            ["bond1"] if missing_port else ["bond1", "enp9s0"]
        )
        mocker.patch.object(hooks, "_wait_for_interface")
        mocker.patch.object(hooks, "_delete_iptable_postrouting_rule")
        mocker.patch.object(hooks, "_delete_ips_from_interface")
        mocker.patch.object(hooks, "_ensure_single_nic_on_bridge")

        if missing_port:
            with pytest.raises(ValueError, match="br-data.*enp9s0"):
                hooks._configure_ovn_external_networking(snap, ovs, {})
            ovs.set.assert_not_called()
        else:
            hooks._configure_ovn_external_networking(snap, ovs, {})
            ovs.set.assert_any_call(
                "open", ".", "external_ids", {"ovn-bridge-mappings": "physnet1:br-data"}
            )
        ovs.add_bridge.assert_not_called()
        hooks._delete_ips_from_interface.assert_not_called()
        hooks._ensure_single_nic_on_bridge.assert_not_called()

    @pytest.mark.parametrize("address", [hooks.IPVANYNETWORK_UNSET, "", "192.0.2.1/24"])
    def test_default_bridge_requires_networking_intent(self, mocker, address):
        """Skip an unconfigured host and retain the legacy local address fallback."""
        assert "network.external-bridge" not in hooks.DEFAULT_CONFIG
        snap = mocker.Mock()
        snap.config.get.side_effect = {
            "network.ovn-sb-connection": "tcp:192.0.2.1:6642",
            "network.physnet-name": "physnet1",
            "network.external-bridge-address": address,
        }.get
        ovs = mocker.Mock()
        ovs.list_bridges.return_value = []
        mocker.patch.object(hooks, "_wait_for_interface")
        mocker.patch.object(hooks, "_add_ip_to_interface")
        mocker.patch.object(hooks, "_add_iptable_postrouting_rule")

        hooks._configure_ovn_external_networking(snap, ovs, {})

        if address in ("", hooks.IPVANYNETWORK_UNSET):
            assert ovs.mock_calls == []
        else:
            assert ovs.add_bridge.call_args.args[0] == "br-ex"
            hooks._add_ip_to_interface.assert_called_once_with("br-ex", address)
            ovs.set.assert_any_call(
                "open", ".", "external_ids", {"ovn-cms-options": "enable-chassis-as-gw"}
            )
