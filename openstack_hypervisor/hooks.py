# SPDX-FileCopyrightText: 2022 - Canonical Ltd
# SPDX-License-Identifier: Apache-2.0

import base64
import binascii
import datetime
import glob
import hashlib
import json
import logging
import math
import os
import platform
import secrets
import shutil
import socket
import stat
import string
import subprocess
import typing
import uuid
import xml.etree.ElementTree
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib import parse

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from jinja2 import Environment, FileSystemLoader, Template
from netifaces import AF_INET, gateways, ifaddresses
from snaphelpers import Snap, SnapCtl
from snaphelpers._conf import UnknownConfigKey

from openstack_hypervisor import netplan, pci, vendor_data
from openstack_hypervisor.cli import pci_devices
from openstack_hypervisor.cli.common import (
    EPAOrchestratorError,
    SocketCommunicationError,
    get_cpu_pinning_from_socket,
    get_cpu_pinning_percent_from_socket,
    socket_path,
)
from openstack_hypervisor.log import setup_logging
from openstack_hypervisor.ovn_env import OVNEnvError, parse_ovn_env
from openstack_hypervisor.ovs import OVSCli, OVSCommandError, OVSTimeoutError

UNSET = ""

SECRETS = []

DEFAULT_SECRET_LENGTH = 32
TRUE_STRINGS = ("1", "t", "true", "on", "y", "yes")

# NOTE(dmitriis): there is currently no way to make sure this directory gets
# recreated on reboot which would normally be done via systemd-tmpfiles.
# mkdir -p /run/lock/snap.$SNAP_INSTANCE_NAME

# Copy TEMPLATE.qemu into the common directory. Libvirt generates additional
# policy dynamically which is why its apparmor directory is writeable under $SNAP_COMMON.
# Also copy other abstractions that are used by this template.
# rsync -rh $SNAP/etc/apparmor.d $SNAP_COMMON/etc

COMMON_DIRS = [
    # etc
    Path("etc/ovn"),
    Path("etc/libvirt"),
    Path("etc/nova"),
    Path("etc/nova/nova.conf.d"),
    Path("etc/nova/vendor-data"),
    Path("etc/neutron"),
    Path("etc/neutron/neutron.conf.d"),
    Path("etc/haproxy"),
    Path("etc/ssl/certs"),
    Path("etc/ssl/private"),
    Path("etc/ceilometer"),
    Path("etc/masakarimonitors"),
    Path("etc/pki"),
    Path("etc/pki/CA"),
    Path("etc/pki/libvirt"),
    Path("etc/pki/libvirt/private"),
    Path("etc/pki/local"),
    Path("etc/pki/nova"),
    Path("etc/pki/nova/private"),
    Path("etc/apache2"),
    Path("apache-webdav"),
    Path("apache-webdav/tls"),
    Path("etc/pki/qemu"),
    # libvirt
    # qemu runtime state (per-VM QGA sockets, nvram, secrets) must be
    # revision-independent (LP#2169709): the /var/lib/libvirt layout points at
    # $SNAP_COMMON, so this dir is created under common, not snap data.
    Path("var/lib/libvirt/qemu"),
    # log
    Path("log/libvirt/qemu"),
    Path("log/ovn"),
    Path("log/nova"),
    Path("log/neutron"),
    # run
    Path("run/ovn"),
    # lock
    Path("lock"),
    # Instances
    Path("lib/nova/instances"),
    Path("etc/swtpm"),
]

DEFAULT_PERMS = 0o640
PRIVATE_PERMS = 0o600
LAYOUT_BASE = Path("/var/lib/openstack-hypervisor")

SNAP_USER = "snap_daemon"
SNAP_GROUP = "snap_daemon"

# Nova dynamic vendor data.  The charm stages input.json and credential.json
# here and only communicates the revision through a snap setting.  The snap
# validates the staged files and renders the fragment consumed by nova-compute.
VENDOR_DATA_DIR = Path("etc/nova/vendor-data")
VENDOR_DATA_INPUT = VENDOR_DATA_DIR / "input.json"
VENDOR_DATA_CREDENTIAL = VENDOR_DATA_DIR / "credential.json"
VENDOR_DATA_FRAGMENT = VENDOR_DATA_DIR / "nova.conf"
VENDOR_DATA_STATIC = VENDOR_DATA_DIR / "vendor_data.json"
VENDOR_DATA_APPLIED = VENDOR_DATA_DIR / "applied-revision"
VENDOR_DATA_APPLIED_DIGEST = VENDOR_DATA_DIR / "applied-digest"
VENDOR_DATA_PENDING = VENDOR_DATA_DIR / "pending-revision"
VENDOR_DATA_CA_FILE = Path("etc/ssl/certs/receive-ca-bundle.pem")
VENDOR_DATA_REVISION_KEY = "vendor-data.revision"

# Files whose change should restart nova-compute.  They are rendered
# conditionally by _configure_vendor_data rather than through TEMPLATES.
VENDOR_DATA_FILES = {
    VENDOR_DATA_FRAGMENT: {"services": ["nova-compute"]},
    VENDOR_DATA_STATIC: {"services": ["nova-compute"]},
}


class OwnedPath(Path):
    """Path subclass that includes ownership information."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args)
        self._owner: str | None = kwargs.pop("owner", None)
        self._group: str | None = kwargs.pop("group", None)


DATA_DIRS = [
    Path("lib/libvirt/images"),
    Path("lib/ovn"),
    Path("lib/neutron"),
    Path("run/hypervisor-config"),
    OwnedPath("var/lib/swtpm-localca", owner=SNAP_USER, group=SNAP_GROUP),
]

# Host-side layout directories used by Apache WebDAV and related runtime state.
LAYOUT_DIRS = [
    Path("var/webdav"),
    Path("var/webdav/lib"),
    Path("var/webdav/lib/nova"),
    Path("var/webdav/lib/nova/instances"),
    Path("var/webdav-lock"),
    Path("log/apache2"),
    Path("run/apache2"),
]
SECRET_XML = string.Template("""
<secret ephemeral='no' private='no'>
   <uuid>$uuid</uuid>
   <usage type='ceph'>
     <name>$usage</name>
   </usage>
</secret>
""")

LEGACY_SECRET_USAGE = "client.cinder-ceph secret"
CEPH_ACCESS_USAGE_PREFIX = "ceph-access."

# As defined in the snap/snapcraft.yaml
MONITORING_SERVICES = [
    "libvirt-exporter",
]

MASAKARI_SERVICES = ["masakari-instancemonitor", "pre-evacuation-setup"]


class CephSecretError(Exception):
    """A libvirt ceph secret this host needs could not be configured."""


def _generate_secret(length: int = DEFAULT_SECRET_LENGTH) -> str:
    """Generate a secure secret.

    :param length: length of generated secret
    :type length: int
    :return: string containing the generated secret
    """
    return "".join(secrets.choice(string.ascii_letters + string.digits) for i in range(length))


def _socket_is_live(path: Path) -> bool:
    """Return True if a unix socket file at path has an active listener."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(1)
            sock.connect(str(path))
        return True
    except OSError:
        return False


def _ignore_libvirt_runtime_files(directory: str, entries: List[str]) -> List[str]:
    """Return entries that cannot be copied: sockets (by type) and pid files (by name).

    open(2) on any socket inode fails (ENXIO), whether the socket has a live
    listener or is a dead per-revision copy, so sockets are skipped by file
    type (libvirt also creates per-domain ``<domain>.monitor`` sockets in
    the same directory). pid files are skipped by the conventional
    ``.pid`` suffix: they are regular files whose copy is harmless, but
    copying stale pids into the new state dir invites confusion.
    """
    ignored = []
    for name in entries:
        entry = Path(directory) / name
        if name.endswith(".pid") or entry.is_socket():
            ignored.append(name)
    return ignored


def _dir_has_live_socket(qemu_dir: Path) -> bool:
    """Return True if any socket in qemu_dir has a live listener.

    Any live socket (agent or monitor) marks a dir with running qemu state;
    checked by file type, not name pattern, per _ignore_libvirt_runtime_files.
    """
    try:
        return any(_socket_is_live(f) for f in qemu_dir.iterdir() if f.is_socket())
    except OSError:
        return False


def _dir_rank(state_dir: Path) -> tuple:
    """Sort key: live-socket dirs first (running VMs), else most recent."""
    try:
        return (_dir_has_live_socket(state_dir / "qemu"), state_dir.stat().st_mtime)
    except OSError:
        return (False, 0)


def _libvirt_state_candidates(snap: Snap, dest: Path) -> List[Path]:
    """Return candidate source dirs for libvirt state migration, best first.

    Old revision data dirs are preferred (a live socket there means running
    qemu processes); the current revision's data dir is snapd's own copy and
    is only a last resort so nvram/secrets survive even if old dirs are gone.
    Enumeration races with snapd's revision garbage collection are tolerated:
    a dir disappearing mid-scan is simply not a candidate.

    NB: revision dirs are enumerated by presence of var/lib/libvirt content,
    not by revision-name pattern: locally sideloaded revisions use
    x-prefixed names that a numeric filter would silently skip.
    """
    candidates = []
    snap_data_root = snap.paths.data.parent
    if snap_data_root.is_dir():
        for entry in snap_data_root.iterdir():
            if entry == snap.paths.data or entry.name == "common":
                continue
            state_dir = entry / "var/lib/libvirt"
            if state_dir.is_dir() and not state_dir.is_symlink():
                candidates.append(state_dir)
    fallback = snap.paths.data / "var/lib/libvirt"
    if fallback.is_dir() and fallback != dest:
        candidates.append(fallback)

    candidates.sort(key=_dir_rank, reverse=True)
    return candidates


def _rescue_libvirt_sockets(source: Path, dest: Path) -> None:
    """Best-effort rescue of live agent sockets into dest when rename failed.

    snapd's hook AppArmor profile grants write+link only on the CURRENT
    revision dir and $SNAP_COMMON; rename(2) and link(2) from old revision
    dirs are EACCES-denied, and libvirtd's own profile denies connecting to
    sockets under old revision paths. Live sockets held by running qemu
    processes in old revision dirs are therefore unrecoverable from within
    the snap; those instances need one soft reboot. All refreshes after the
    migration are seamless because new sockets are created in $SNAP_COMMON.
    """
    src_qemu = source / "qemu"
    dst_qemu = dest / "qemu"
    if src_qemu.is_dir():
        dst_qemu.mkdir(parents=True, exist_ok=True)
        for f in src_qemu.iterdir():
            if not f.is_socket():
                continue
            try:
                os.link(f, dst_qemu / f.name)
                logging.info("Hardlinked live socket %s into %s", f.name, dst_qemu)
            except OSError as link_err:
                logging.warning(
                    "Could not rescue live socket %s (%s); an instance may "
                    "need a soft reboot to restore its guest agent.",
                    f.name,
                    link_err,
                )
    shutil.copytree(
        source,
        dest,
        ignore=_ignore_libvirt_runtime_files,
        dirs_exist_ok=True,
    )


def _migrate_libvirt_state(snap: Snap) -> None:
    """One-time migration of /var/lib/libvirt state from $SNAP_DATA to $SNAP_COMMON.

    Backward-compatible upgrade path for existing deployments (LP#2169709):
    the snap layout for /var/lib/libvirt now points at $SNAP_COMMON so that
    per-VM QGA sockets, nvram and secrets survive snap refreshes.

    The one-shot gate is a marker file rather than dest existence: libvirtd
    (re)creates its state directory on startup, so by the time the configure
    hook runs on a refresh, dest already exists even when no migration has
    happened. The primary migration path is the pre-refresh hook (see
    pre_refresh), with post-refresh as the fallback; both are marker-gated.

    Known limit (LP#2169709 live testing): snapd copies old->new $SNAP_DATA
    and garbage-collects old revision data dirs BEFORE running pre-refresh,
    so when retention has already evicted the dir holding a running
    instance's live socket, no hook can rescue it; that instance needs one
    soft reboot. All refreshes after the migration are seamless.

    When no marker exists, move the previous revision's state directory over
    instead of copying: os.rename preserves the live socket inodes that
    running qemu processes are bound to, so running instances keep their
    guest agent without a reboot where confinement permits the rename.
    A symlink is left at the old location so a snapd rollback to the
    previous revision still resolves to the same (live) data. If the rename
    is denied, persistent state is copied and live sockets are hardlinked
    where possible (see _rescue_libvirt_sockets for the known limits).
    """
    dest = snap.paths.common / "var/lib/libvirt"
    marker = dest / ".migrated-from-snap-data"
    if marker.exists():
        return

    candidates = _libvirt_state_candidates(snap, dest)
    if not candidates:
        # Nothing to migrate from: fresh install, or all old revision data
        # dirs are already gone. Latch anyway so we never rescan.
        dest.mkdir(parents=True, exist_ok=True)
        marker.touch()
        return

    source = candidates[0]
    logging.info("Migrating libvirt state from %s to %s", source, dest)
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        os.rename(source, dest)
        dest.mkdir(parents=True, exist_ok=True)
        marker.touch()
        # leave a path back for snapd rollback to the old revision
        try:
            os.symlink(dest, source)
            logging.info("Libvirt state migrated; symlink left at %s", source)
        except OSError as sym_err:
            logging.info("Libvirt state migrated; could not leave rollback symlink (%s)", sym_err)
    except OSError as e:
        # Snap-hook confinement may deny writes into old revision dirs
        # (EACCES); rescue sockets via hardlink when possible (unconfined
        # contexts), else copy persistent state only. The rescue is
        # best-effort: it must never fail the hook itself, or snapd rolls
        # back the whole refresh. Persistent state may be spread across
        # several old revision dirs (multiple refreshes under the old
        # layout), so rescue from every candidate, best first.
        logging.warning(
            "Rename of libvirt state failed (%s); falling back to "
            "hardlink of live sockets plus copy of persistent state.",
            e,
        )
        for candidate in candidates:
            try:
                _rescue_libvirt_sockets(candidate, dest)
            except OSError as rescue_err:
                logging.warning(
                    "Best-effort libvirt state rescue from %s failed (%s); "
                    "persistent state may be incomplete until the next reboot.",
                    candidate,
                    rescue_err,
                )
        dest.mkdir(parents=True, exist_ok=True)
        marker.touch()


def _mkdirs(snap: Snap) -> None:
    """Ensure directories requires for operator of snap exist.

    :param snap: the snap instance
    :type snap: Snap
    :return: None
    """
    for dir in COMMON_DIRS:
        full_dir = snap.paths.common / dir
        os.makedirs(full_dir, exist_ok=True)
        if isinstance(dir, OwnedPath) and (dir._owner or dir._group):
            shutil.chown(full_dir, user=dir._owner, group=dir._group)
    for dir in DATA_DIRS:
        full_dir = snap.paths.data / dir
        os.makedirs(full_dir, exist_ok=True)
        if isinstance(dir, OwnedPath) and (dir._owner or dir._group):
            shutil.chown(full_dir, user=dir._owner, group=dir._group)


def _mkdir_layout_dirs() -> None:
    """Ensure host-side layout directories required by Apache/WebDAV exist."""
    logging.info("Ensuring LAYOUT_BASE exists: %s", LAYOUT_BASE)
    try:
        LAYOUT_BASE.mkdir(parents=True, exist_ok=True)
        for relative_dir in LAYOUT_DIRS:
            layout_dir = LAYOUT_BASE / relative_dir
            logging.info("Ensuring layout dir %s", layout_dir)
            layout_dir.mkdir(parents=True, exist_ok=True)
            shutil.chown(layout_dir, user="snap_daemon", group="snap_daemon")
            layout_dir.chmod(0o750)

    except PermissionError as exc:
        # In unit tests / non-root environments we can't touch /var/lib; log and skip.
        logging.warning(
            "Skipping layout dir creation under %s due to permissions: %s",
            LAYOUT_BASE,
            exc,
        )


def _setup_secrets(snap: Snap) -> None:
    """Setup any secrets needed for snap operation.

    :param snap: the snap instance
    :type snap: Snap
    :return: None
    """
    credentials = snap.config.get_options("credentials")

    for secret in SECRETS:
        if not credentials.get(secret):
            snap.config.set({secret: _generate_secret()})


def _get_default_gw_iface_fallback() -> Optional[str]:
    """Returns the default gateway interface.

    Parses the /proc/net/route table to determine the interface with a default
    route. The interface with the default route will have a destination of 0x000000,
    a mask of 0x000000 and will have flags indicating RTF_GATEWAY and RTF_UP.

    :return Optional[str, None]: the name of the interface the default gateway or
            None if one cannot be found.
    """
    # see include/uapi/linux/route.h in kernel source for more explanation
    RTF_UP = 0x1  # noqa - route is usable
    RTF_GATEWAY = 0x2  # noqa - destination is a gateway

    iface = None
    with open("/proc/net/route", "r") as f:
        contents = [line.strip() for line in f.readlines() if line.strip()]

        entries = []
        # First line is a header line of the table contents. Note, we skip blank entries
        # by default there's an extra column due to an extra \t character for the table
        # contents to line up. This is parsing the /proc/net/route and creating a set of
        # entries. Each entry is a dict where the keys are table header and the values
        # are the values in the table rows.
        header = [col.strip().lower() for col in contents[0].split("\t") if col]
        for row in contents[1:]:
            cells = [col.strip() for col in row.split("\t") if col]
            entries.append(dict(zip(header, cells)))

        def is_up(flags: str) -> bool:
            return int(flags, 16) & RTF_UP == RTF_UP

        def is_gateway(flags: str) -> bool:
            return int(flags, 16) & RTF_GATEWAY == RTF_GATEWAY

        # Check each entry to see if it has the default gateway. The default gateway
        # will have destination and mask set to 0x00, will be up and is noted as a
        # gateway.
        for entry in entries:
            if int(entry.get("destination", 0xFF), 16) != 0:
                continue
            if int(entry.get("mask", 0xFF), 16) != 0:
                continue
            flags = entry.get("flags", 0x00)
            if is_up(flags) and is_gateway(flags):
                iface = entry.get("iface", None)
                break

    return iface


def _get_local_ip_by_default_route() -> str:
    """Get IP address of host associated with default gateway."""
    interface = "lo"
    ip = "127.0.0.1"

    # TOCHK: Gathering only IPv4
    default_gateways = gateways().get("default", {})
    if default_gateways and AF_INET in default_gateways:
        interface = gateways()["default"][AF_INET][1]
    else:
        # There are some cases where netifaces doesn't return the machine's
        # default gateway, but it does exist. Let's check the /proc/net/route
        # table to see if we can find the proper gateway.
        interface = _get_default_gw_iface_fallback() or "lo"

    ip_list = ifaddresses(interface)[AF_INET]
    if len(ip_list) > 0 and "addr" in ip_list[0]:
        ip = ip_list[0]["addr"]

    return ip


DEFAULT_CONFIG = {
    # Keystone
    "identity.admin-role": "Admin",
    "identity.auth-url": "http://localhost:5000/v3",
    "identity.username": UNSET,
    "identity.password": UNSET,
    # keystone-k8s defaults
    "identity.user-domain-id": UNSET,
    "identity.user-domain-name": "service_domain",
    "identity.project-name": "services",
    "identity.project-domain-id": UNSET,
    "identity.project-domain-name": "service_domain",
    "identity.region-name": "RegionOne",
    # Keystone may reside in a separate region in case of multi-region
    # environments.
    # Defaults to "identity.region-name" if unset.
    "identity.keystone-region-name": UNSET,
    # Messaging
    "rabbitmq.url": UNSET,
    # Nova
    "compute.cpu-mode": "host-model",
    "compute.virt-type": "auto",
    "compute.cpu-models": UNSET,
    "compute.spice-proxy-address": _get_local_ip_by_default_route,  # noqa: F821
    "compute.rbd-user": "nova",
    "compute.rbd-secret-uuid": UNSET,
    "compute.rbd-key": UNSET,
    "compute.cacert": UNSET,
    "compute.cert": UNSET,
    "compute.key": UNSET,
    "compute.migration-address": UNSET,
    "compute.resume-on-boot": True,
    "compute.block-device-allocate-retries": UNSET,
    "compute.block-device-allocate-retries-interval": UNSET,
    "compute.cpu-pinning-profile": UNSET,
    "compute.flavors": UNSET,
    "compute.pci-device-specs": [],
    "compute.pci-excluded-devices": [],
    "compute.pci-aliases": [],
    "compute.key-manager-enabled": False,
    "compute.multipath-forced": False,
    "sev.reserved-host-memory-mb": UNSET,
    # Neutron
    "network.dns-servers": "8.8.8.8",
    "network.ovs-dpdk-enabled": False,
    "network.ovs-memory": UNSET,
    "network.ovs-pmd-cpu-mask": UNSET,
    "network.ovs-lcore-mask": UNSET,
    "network.ovs-dpdk-ports": UNSET,
    "network.dpdk-driver": "vfio-pci",
    "network.ovn-cert": UNSET,
    "network.ovn-key": UNSET,
    "network.ovn-cacert": UNSET,
    "network.nova-metadata-proxy-url": UNSET,
    "network.enable-gateway": False,
    "network.ip-address": _get_local_ip_by_default_route,  # noqa: F821
    "network.sriov-nic-exclude-devices": UNSET,
    # Monitoring
    "monitoring.enable": False,
    # General
    "logging.debug": False,
    "node.fqdn": socket.getfqdn,
    "node.ip-address": _get_local_ip_by_default_route,  # noqa: F821
    # Telemetry
    "telemetry.enable": False,
    "telemetry.publisher-secret": UNSET,
    # TLS
    "ca.bundle": UNSET,
    # Masakari
    "masakari.enable": False,
    # Nova dynamic vendor data.  The charm stages the resolved configuration
    # under $SNAP_COMMON and only communicates the revision to the snap.
    "vendor-data.revision": UNSET,
    # Option to signal external switch restart is required
    "network.external-switch-restart": False,
}


# Required config can be a section like "identity" in which case all keys must
# be set or a single key like "identity.password".
REQUIRED_CONFIG = {
    "file-transfer": [
        "compute.cacert",
        "compute.cert",
        "compute.key",
    ],
    "nova-compute": [
        "identity.password",
        "identity.username",
        "identity",
        "rabbitmq.url",
    ],
    "nova-api-metadata": [
        "credentials.ovn_metadata_proxy_shared_secret",
        "network.nova_metadata_proxy_url",
    ],
    "neutron-ovn-agent": [
        "credentials",
        "network",
        "node",
        "network.ovn_key",
        "network.ovn_nb_connection",
        "network.ovn_sb_connection",
    ],
    "ceilometer-compute-agent": [
        "identity.password",
        "identity.username",
        "identity",
        "rabbitmq.url",
    ],
    "masakari-instancemonitor": [
        "identity.password",
        "identity.username",
        "identity",
        "node.fqdn",
    ],
}


def pre_refresh(snap: Snap) -> None:
    """Runs the `pre-refresh` hook for the snap.

    pre-refresh runs from the new revision before the old one is deactivated
    and before services are stopped/restarted. snapd grants it the OLD
    (still current) revision's AppArmor identity, so rename/link operations
    on the old revision's data dir are permitted here — unlike configure and
    post-refresh, which are denied and can only fall back to copying. This
    is the only hook where the libvirt state migration can fully rescue
    live QGA sockets of running instances (LP#2169709): os.rename preserves
    the socket inodes the running qemu processes are bound to.
    """
    setup_logging(snap.paths.common / "hooks.log")
    logging.info("Running pre-refresh hook")
    _migrate_libvirt_state(snap)


def post_refresh(snap: Snap) -> None:
    """Runs the `post-refresh` hook for the snap.

    post-refresh is the FALLBACK migration path, not the primary (see
    pre_refresh): whether and when snapd runs pre-refresh relative to its
    old->new $SNAP_DATA copy and old-revision garbage collection is
    snapd-version dependent (both orderings observed live during LP#2169709
    testing). When pre-refresh ran and migrated, the marker-file gate in
    _migrate_libvirt_state makes this call a no-op. When pre-refresh could
    not run (snapd version without the hook, or its "no candidates" path),
    this hook rescues what it can: persistent state via copytree always;
    live sockets via rename/hardlink only where confinement permits, since
    snapd grants this hook the NEW revision's AppArmor identity, which is
    denied write/link on old revision dirs.

    post-refresh also runs after the new revision is mounted and symlinks
    are updated but BEFORE services are restarted, so a restarted libvirtd
    re-creating $SNAP_COMMON/var/lib/libvirt/qemu cannot defeat the marker
    gate (dest-existence alone would be an unsafe latch).
    """
    setup_logging(snap.paths.common / "hooks.log")
    logging.info("Running post-refresh hook")
    _migrate_libvirt_state(snap)
    _mkdirs(snap)


def install(snap: Snap) -> None:
    """Runs the 'install' hook for the snap.

    The 'install' hook will create the configuration directory, located
    at $SNAP_COMMON/etc and set the default configuration options.

    :param snap: the snap instance
    :type snap: Snap
    :return: None
    """
    setup_logging(snap.paths.common / "hooks.log")
    logging.info("Running install hook")
    _mkdirs(snap)
    _update_default_config(snap)
    _configure_libvirt_tls(snap)


def _get_template(snap: Snap, template: str) -> Template:
    """Returns the Jinja2 template to render.

    Locates the jinja template within the snap to load and returns
    the Template to the caller. This will look for the template in
    the 'templates' directory of the snap.

    :param snap: the snap to provide context
    :type snap: Snap
    :param template: the name of the template to locate
    :type template: str
    :return: the Template to use to render.
    :rtype: Template
    """
    template_dir = snap.paths.snap / "templates"
    env = Environment(
        loader=FileSystemLoader(searchpath=str(template_dir)),
        keep_trailing_newline=True,
    )
    return env.get_template(template)


def _context_compat(context: Dict[str, Any]) -> Dict[str, Any]:
    """Manipulate keys in context to be Jinja2 template compatible.

    Jinja2 templates using dot notation need to have Python compatible
    keys; '_' is not accepted in a key name for snapctl so we have to use
    '-' instead.  Remap these back to '_' for template usage.

    :return: dictionary in Jinja2 compatible format
    :rtype: Dict
    """
    clean_context = {}
    for key, value in context.items():
        key = key.replace("-", "_")
        if not isinstance(value, Dict):
            clean_context[key] = value
        else:
            clean_context[key] = _context_compat(value)
    return clean_context


def _expand_cpu_ranges(cpu_ranges: str) -> List[int]:
    """Expand comma-separated CPU ranges into an ordered list of CPU ids."""
    cpus: List[int] = []
    for token in cpu_ranges.split(","):
        token = token.strip()
        if not token:
            continue
        if "-" in token:
            start, end = token.split("-", 1)
            cpus.extend(list(range(int(start), int(end) + 1)))
        else:
            cpus.append(int(token))
    return cpus


def _compress_cpu_ranges(cpu_list: List[int]) -> str:
    """Compress an ordered CPU list into Nova-compatible range notation."""
    if not cpu_list:
        return ""

    ranges: List[str] = []
    start = prev = cpu_list[0]
    for cpu in cpu_list[1:]:
        if cpu == prev + 1:
            prev = cpu
            continue
        ranges.append(f"{start}-{prev}" if start != prev else str(start))
        start = prev = cpu
    ranges.append(f"{start}-{prev}" if start != prev else str(start))
    return ",".join(ranges)


def _split_dedicated_cores_by_profile(
    dedicated_cores: str, dedicated_percentage: int
) -> tuple[str, str]:
    """Split dedicated cores into (shared_set, dedicated_set) by percentage."""
    cores = _expand_cpu_ranges(dedicated_cores)
    if not cores:
        return "", ""

    dedicated_count = math.ceil(len(cores) * dedicated_percentage / 100)
    profile_dedicated = cores[:dedicated_count]
    profile_shared = cores[dedicated_count:]
    return _compress_cpu_ranges(profile_shared), _compress_cpu_ranges(profile_dedicated)


TEMPLATES = {
    Path("etc/nova/nova.conf"): {
        "template": "nova.conf.j2",
        "services": ["nova-compute"],
    },
    Path("etc/haproxy/nova_metadata.cfg"): {
        "template": "nova_metadata_haproxy.cfg.j2",
        "services": ["nova-api-metadata"],
    },
    Path("etc/neutron/neutron.conf"): {
        "template": "neutron.conf.j2",
        "services": ["neutron-ovn-agent"],
    },
    Path("etc/neutron/neutron_ovn_agent.ini"): {
        "template": "neutron_ovn_agent.ini.j2",
        "services": ["neutron-ovn-agent"],
    },
    Path("etc/neutron/neutron_sriov_nic_agent.ini"): {
        "template": "neutron_sriov_nic_agent.ini.j2",
        "services": ["neutron-sriov-nic-agent"],
    },
    Path("etc/libvirt/libvirtd.conf"): {
        "template": "libvirtd.conf.j2",
        "services": ["libvirtd"],
    },
    Path("etc/libvirt/qemu.conf"): {
        "template": "qemu.conf.j2",
        "services": ["libvirtd"],
    },
    Path("etc/libvirt/virtlogd.conf"): {
        "template": "virtlogd.conf.j2",
        "services": ["virtlogd"],
    },
    OwnedPath("etc/swtpm_setup.conf", owner=SNAP_USER, group=SNAP_GROUP): {
        "template": "swtpm_setup.conf.j2",
    },
    OwnedPath("etc/swtpm/swtpm-localca.conf", owner=SNAP_USER, group=SNAP_GROUP): {
        "template": "swtpm-localca.conf.j2",
    },
    OwnedPath("etc/swtpm/swtpm-localca.options", owner=SNAP_USER, group=SNAP_GROUP): {
        "template": "swtpm-localca.options.j2",
    },
    Path("etc/ceilometer/ceilometer.conf"): {
        "template": "ceilometer.conf.j2",
        "services": ["ceilometer-compute-agent"],
    },
    Path("etc/ceilometer/polling.yaml"): {
        "template": "polling.yaml.j2",
        "services": ["ceilometer-compute-agent"],
    },
    Path("etc/masakarimonitors/masakarimonitors.conf"): {
        "template": "masakarimonitors.conf.j2",
        "services": ["masakari-instancemonitor"],
    },
}


TLS_TEMPLATES = {
    Path("etc/pki/CA/cacert.pem"): {"services": ["libvirtd"]},
    Path("etc/pki/libvirt/servercert.pem"): {"services": ["libvirtd"]},
    Path("etc/pki/libvirt/private/serverkey.pem"): {"services": ["libvirtd"]},
    # Restart fileserver when its TLS material changes
    Path("etc/pki/nova/servercert.pem"): {"services": ["file-transfer"]},
    Path("etc/pki/nova/private/serverkey.pem"): {"services": ["file-transfer"]},
    Path("etc/apache2/webdav.conf"): {"services": ["file-transfer"]},
}


class RestartOnChange(object):
    """Restart services based on file context changes."""

    def __init__(self, snap: Snap, files: dict, exclude_services: list = None):
        self.snap = snap
        self.files = files
        self.file_hash = {}
        self.exclude_services = exclude_services or []
        self.restarted_services = set()

    def __enter__(self):
        """Record all file hashes on entry."""
        for file in self.files:
            full_path = self.snap.paths.common / file
            if full_path.exists():
                with open(full_path, "rb") as f:
                    self.file_hash[file] = hashlib.sha256(f.read()).hexdigest()
        return self

    def __exit__(self, exc_type, exc_value, exc_traceback):
        """Restart any services where hashes have changed."""
        restart_services = []
        for file in self.files:
            full_path = self.snap.paths.common / file
            if full_path.exists():
                if file not in self.file_hash:
                    restart_services.extend(self.files[file].get("services", []))
                    continue
                with open(full_path, "rb") as f:
                    new_hash = hashlib.sha256(f.read()).hexdigest()
                    if new_hash != self.file_hash[file]:
                        restart_services.extend(self.files[file].get("services", []))
            elif file in self.file_hash:
                # A tracked file was removed: restart services that consumed it.
                restart_services.extend(self.files[file].get("services", []))

        self.restarted_services = set(
            [service for service in restart_services if service not in self.exclude_services]
        )
        if not self.restarted_services:
            return

        _restart_services(self.snap, self.restarted_services)


def _service_subset(snap: Snap, names: typing.Iterable[str]) -> tuple[list[str], Dict[str, Any]]:
    """Return sorted unique service names and their current state."""
    requested = sorted(set(names))
    if not requested:
        return requested, {}
    services = snap.services.list()
    missing = [name for name in requested if name not in services]
    if missing:
        raise RuntimeError(f"Services are not defined by the snap: {', '.join(missing)}")
    return requested, services


# snapd applies service tasks only after the hook exits, so these helpers must
# not re-read status to verify their queued state transitions.
def _ensure_services_started(snap: Snap, names: typing.Iterable[str]) -> None:
    """Queue one start-and-enable operation for non-converged services."""
    requested, services = _service_subset(snap, names)
    pending = [
        name for name in requested if not (services[name].enabled and services[name].active)
    ]
    if not pending:
        return
    SnapCtl(env=snap.environ).start(*pending, enable=True)


def _ensure_services_stopped(snap: Snap, names: typing.Iterable[str]) -> None:
    """Queue one stop-and-disable operation for non-converged services."""
    requested, services = _service_subset(snap, names)
    pending = [name for name in requested if services[name].enabled or services[name].active]
    if not pending:
        return
    SnapCtl(env=snap.environ).stop(*pending, disable=True)


def _restart_services(snap: Snap, names: typing.Iterable[str]) -> None:
    """Queue batched stop and start operations for the services."""
    requested, _ = _service_subset(snap, names)
    if not requested:
        return
    for service in requested:
        logging.info("Restarting %s", service)
    snapctl = SnapCtl(env=snap.environ)
    snapctl.stop(*requested)
    snapctl.start(*requested, enable=True)


def _update_default_config(snap: Snap) -> None:
    """Add any missing default configuration keys.

    :param snap: the snap reference
    :type snap: Snap
    :return: None
    """
    option_keys = set([k.split(".")[0] for k in DEFAULT_CONFIG.keys()])
    current_options = snap.config.get_options(*option_keys)
    missing_options = {}
    for option, default in DEFAULT_CONFIG.items():
        if option not in current_options:
            if callable(default):
                default = default()
            if default != UNSET:
                missing_options.update({option: default})

    if missing_options:
        logging.info(f"Setting config: {missing_options}")
        snap.config.set(missing_options)


def _configure_ovn_base_external_ovs(snap: Snap, ovs_cli: OVSCli, context: dict) -> None:
    """Configure OVS/OVN for external OVS.

    :param snap: the snap reference
    :type snap: Snap
    :return: None
    """
    ovn_encap_ip = snap.config.get("network.ip-address")
    if not ovn_encap_ip:
        # Fallback to general node IP
        ovn_encap_ip = snap.config.get("node.ip-address")
    if not ovn_encap_ip:
        logging.info("OVN IP not configured, skipping external OVS base config.")
        return
    datapath_type = _get_datapath_type(context)
    logging.info(
        "Configuring Open vSwitch geneve tunnels and datapath. "
        "ovn-encap-ip = %s, datapath-type = %s",
        ovn_encap_ip,
        datapath_type,
    )
    ovs_cli.set(
        "open",
        ".",
        "external_ids",
        {
            "ovn-encap-type": "geneve",
            "ovn-encap-ip": ovn_encap_ip,
            "ovn-bridge-datapath-type": datapath_type,
        },
    )


def _dpdk_supported() -> bool:
    supported_platforms = ["aarch64", "x86_64"]
    this_platform = platform.machine()
    if this_platform not in supported_platforms:
        logging.warning(
            "DPDK not supported on this platform: %s, supported platforms: %s",
            this_platform,
            supported_platforms,
        )
        return False
    return True


def _get_dpdk_pmd_dir() -> str:
    """Return MicroOVN's DPDK PMD directory.

    The switch that loads these plugins belongs to MicroOVN, so its plugin
    directory must come from the MicroOVN snap rather than this snap.  Use the
    ``current`` symlink so the configuration remains valid across refreshes.
    """
    glob_pattern = (
        Path("/snap")
        / Path("microovn")
        / Path("current")
        / Path(f"lib/{platform.machine()}-linux-gnu/dpdk/pmds-*")
    )
    pmd_dirs = glob.glob(str(glob_pattern))
    if not pmd_dirs:
        raise Exception("Unable to locate dpdk pmd plugin directory: %s" % glob_pattern)
    return pmd_dirs[0]


def _configure_ovs(snap: Snap, ovs_cli: OVSCli, context: dict) -> bool:
    """Configure OVS and return a boolean stating whether there were any changes made.

    Args:
        snap: The snap reference.
        ovs_cli: The OVSCli instance.
        context: The configuration context dictionary.

    Returns:
        True if any OVS configuration changes were made that require a restart,
        False otherwise.
    """
    config_changed = False

    # See the "Open_vSwitch TABLE" section of "man ovs-vswitchd.conf.db" for more
    # details.
    hw_offloading = context.get("network", {}).get("hw_offloading")
    if hw_offloading:
        logging.info("Configuring Open vSwitch hardware offloading.")
        if ovs_cli.set_check("Open_vSwitch", ".", "other_config", {"hw-offload": "true"}):
            config_changed = True
    else:
        logging.info("No whitelisted SR-IOV devices with hardware offloading.")

    dpdk_settings = {}
    ovs_dpdk_enabled = context.get("network", {}).get("ovs_dpdk_enabled")
    ovs_memory = context.get("network", {}).get("ovs_memory")
    ovs_pmd_cpu_mask = context.get("network", {}).get("ovs_pmd_cpu_mask")
    ovs_lcore_mask = context.get("network", {}).get("ovs_lcore_mask")

    if ovs_dpdk_enabled and _dpdk_supported():
        logging.info("Configuring Open vSwitch to use DPDK.")
        dpdk_settings["dpdk-init"] = "try"
        # Point DPDK to the right PMD plugin directory.
        pmd_lib_dir = _get_dpdk_pmd_dir()
        dpdk_settings["dpdk-extra"] = f"-d {pmd_lib_dir}"
    else:
        dpdk_settings["dpdk-init"] = "false"

    if ovs_memory:
        dpdk_settings["dpdk-socket-mem"] = ovs_memory
    if ovs_lcore_mask:
        dpdk_settings["dpdk-lcore-mask"] = ovs_lcore_mask
    if ovs_pmd_cpu_mask:
        dpdk_settings["pmd-cpu-mask"] = ovs_pmd_cpu_mask

    if dpdk_settings:
        logging.debug("Applying DPDK settings: %s", dpdk_settings)
        with ovs_cli.with_timeout(15) as ovs_ctx:
            if ovs_ctx.set_check("Open_vSwitch", ".", "other_config", dpdk_settings):
                config_changed = True
    else:
        logging.debug("No OVS DPDK settings provided.")

    return config_changed


def _get_datapath_type(context: dict) -> str:
    ovs_dpdk_enabled = context.get("network", {}).get("ovs_dpdk_enabled")
    if ovs_dpdk_enabled:
        return "netdev"
    else:
        return "system"


def _get_dpdk_port_name(ifname: str) -> str:
    """Get the DPDK port name for the specified interface."""
    # Charmed Openstack used a hash of the pci address:
    # https://github.com/juju/charm-helpers/blob/33c08fc064069c30237b47f1998ac9996351301a/charmhelpers/contrib/openstack/context.py#L2950
    #
    # Sice Sunbeam uses interface names, we'll go with dpdk-{ifname}.
    return f"dpdk-{ifname}"


def _get_dpdk_mappings(snap: Snap, context: dict) -> dict:
    # We're using a snap setting to store information about
    # DPDK ports, bridges and bonds.
    #
    # Note that once an interface is bound to the vfio-pci driver,
    # it will no longer be visible to the host. At the same time,
    # we're modifying the initial netplan configuration as part of
    # the dpdk enablement.
    mappings = (context.get("internal") or {}).get("dpdk_port_mappings") or {}

    if isinstance(mappings, str):
        mappings = json.loads(mappings)

    if "ports" not in mappings:
        mappings["ports"] = {}
    if "bonds" not in mappings:
        mappings["bonds"] = {}

    logging.debug("Retrieved DPDK port mappings: %s", mappings)
    return mappings


def _set_dpdk_mappings(snap: Snap, mappings: dict) -> None:
    """Store DPDK port mappings in snap configuration.

    Args:
        snap: The snap reference.
        mappings: Dictionary containing DPDK port and bond mappings.
    """
    logging.debug("Updated DPDK port mappings: %s", mappings)
    snap.config.set({"internal.dpdk-port-mappings": json.dumps(mappings or {})})


def _hwoffloading_ready(ovs_cli: OVSCli, current_config: dict) -> bool:
    """Check if hardware offloading is ready in OVS.

    This function checks if hardware offloading is enabled in OVS
    when requested in the configuration context.

    Args:
        ovs_cli: The OVSCli instance connected to OVS.
        current_config: The current OVS configuration dictionary.

    Returns:
        True if hardware offloading is ready, False otherwise.
    """
    actual_hw_offload = current_config.get("hw-offload", "")
    if actual_hw_offload != "true":
        logging.debug("hw-offload not enabled in OVS: actual=%s", actual_hw_offload)
        return False

    # Try to validate hardware offload is active via appctl
    try:
        offload_stats = ovs_cli.appctl("dpctl/offload-stats-show")
        # A non-error response indicates offload is configured
        logging.debug("Hardware offload stats: %s", offload_stats.strip()[:200])
    except OVSCommandError as e:
        logging.debug("Failed to query offload stats (may not be critical): %s", e)
        # This is not necessarily a failure - the command might not be available
        return False
    return True


def _get_ovs_other_config(ovs_cli: OVSCli) -> dict:
    """Get OVS other_config from Open_vSwitch table.

    Args:
        ovs_cli: The OVSCli instance connected to OVS.

    Returns:
        Dictionary of other_config settings, or empty dict on error.
    """
    try:
        return ovs_cli.list_table("Open_vSwitch", ".", ["other_config"]).get("other_config", {})
    except OVSCommandError:
        logging.debug("Failed to query OVS other_config")
        return {}


def _check_dpdk_init_config(ovs_cli: OVSCli, current_config: dict) -> bool:
    """Check if dpdk-init setting matches expected value.

    Args:
        ovs_cli: The OVSCli instance connected to OVS.
        current_config: The current OVS configuration dictionary.

    Returns:
        True if dpdk-init is correctly set or DPDK is not supported/expected,
        False if there's a mismatch.
    """
    if not _dpdk_supported():
        return True

    expected_dpdk_init = "try"
    actual_dpdk_init = current_config.get("dpdk-init", "")
    if actual_dpdk_init != expected_dpdk_init:
        logging.debug(
            "dpdk-init mismatch: expected=%s, actual=%s",
            expected_dpdk_init,
            actual_dpdk_init,
        )
        return False
    return True


def _collect_all_ovs_interfaces(ovs_cli: OVSCli) -> set[str] | None:
    """Collect all interfaces across all OVS bridges.

    Args:
        ovs_cli: The OVSCli instance connected to OVS.

    Returns:
        Set of all interface names, or None if bridges could not be listed.
    """
    try:
        bridges = ovs_cli.list_bridges()
    except OVSCommandError:
        logging.debug("Failed to list OVS bridges")
        return None

    all_interfaces: set[str] = set()
    for bridge in bridges:
        try:
            bridge_interfaces = ovs_cli.list_bridge_interfaces(bridge)
            all_interfaces.update(bridge_interfaces)
        except OVSCommandError:
            logging.debug("Failed to list interfaces for bridge %s", bridge)

    return all_interfaces


def _check_dpdk_ports_exist(ports: dict, all_interfaces: set[str]) -> bool:
    """Check if all expected DPDK ports exist in OVS.

    Args:
        ports: Dictionary of port mappings.
        all_interfaces: Set of all OVS interface names.

    Returns:
        True if all ports exist, False otherwise.
    """
    for port_name, port_info in ports.items():
        dpdk_port_name = port_info.get("dpdk_port_name", f"dpdk-{port_name}")
        if dpdk_port_name not in all_interfaces:
            logging.debug("DPDK port %s not found in OVS", dpdk_port_name)
            return False
    return True


def _check_dpdk_bond_exists(ovs_cli: OVSCli, bond_name: str, bond_info: dict) -> bool:
    """Check if a DPDK bond exists on its designated bridge.

    Args:
        ovs_cli: The OVSCli instance connected to OVS.
        bond_name: Name of the bond.
        bond_info: Dictionary containing bond configuration.

    Returns:
        True if bond exists, False otherwise.
    """
    bridge = bond_info.get("bridge")
    if not bridge:
        return True

    try:
        bridge_ports = ovs_cli.list_bridge_interfaces(bridge)
        bond_ports = bond_info.get("ports", [])
        dpdk_bond_ports = [f"dpdk-{p}" for p in bond_ports]
        found = bond_name in bridge_ports or any(p in bridge_ports for p in dpdk_bond_ports)
        if not found:
            logging.debug("Bond %s not found on bridge %s", bond_name, bridge)
            return False
    except OVSCommandError:
        logging.debug("Failed to query bridge %s for bond %s", bridge, bond_name)
        return False

    return True


def _expected_dpdk_ports_ready(snap: Snap, ovs_cli: OVSCli, context: dict) -> bool:
    """Check if all expected DPDK ports and bonds exist in OVS.

    Args:
        snap: The snap reference.
        ovs_cli: The OVSCli instance connected to OVS.
        context: The configuration context dictionary.

    Returns:
        True if all expected DPDK ports and bonds are present in OVS, False otherwise.
    """
    dpdk_mappings = _get_dpdk_mappings(snap, context)
    ports = dpdk_mappings.get("ports", {})
    bonds = dpdk_mappings.get("bonds", {})

    all_interfaces = _collect_all_ovs_interfaces(ovs_cli)
    if all_interfaces is None:
        return False

    if not _check_dpdk_ports_exist(ports, all_interfaces):
        return False

    for bond_name, bond_info in bonds.items():
        if not _check_dpdk_bond_exists(ovs_cli, bond_name, bond_info):
            return False

    return True


def _dpdk_config_is_ready(snap: Snap, ovs_cli: OVSCli, context: dict) -> bool:
    """Validate comprehensive DPDK and hardware offload readiness.

    This function validates that:
    - DPDK is initialized when enabled
    - OVS configuration (dpdk-init, hw-offload) matches expected values
    - All expected DPDK ports and bonds exist in OVS

    This is particularly useful when using external OVS where configuration
    changes may require an OVS restart to take effect.

    Args:
        snap: The snap reference.
        ovs_cli: The OVSCli instance connected to OVS.
        context: The configuration context dictionary.

    Returns:
        True if DPDK configuration is fully ready, False if any mismatch detected.
    """
    ovs_dpdk_enabled = context.get("network", {}).get("ovs_dpdk_enabled")
    hw_offloading = context.get("network", {}).get("hw_offloading")

    # If DPDK is not enabled and hw_offloading is not requested, configuration is ready
    if not ovs_dpdk_enabled and not hw_offloading:
        logging.debug("DPDK and hw_offloading not enabled, configuration is ready")
        return True

    # (a) Validate DPDK is initialized when enabled
    if ovs_dpdk_enabled and not ovs_cli.get_dpdk_initialized():
        logging.debug("DPDK enabled but not initialized in OVS")
        return False

    # (b) Verify dpdk-init and hw-offload settings match context values
    current_config = _get_ovs_other_config(ovs_cli)
    if not current_config:
        logging.debug("Failed to get OVS configuration")
        return False

    # Check dpdk-init setting
    if ovs_dpdk_enabled and not _check_dpdk_init_config(ovs_cli, current_config):
        logging.debug("dpdk-init config mismatch")
        return False

    # Check hw-offload setting
    if hw_offloading and not _hwoffloading_ready(ovs_cli, current_config):
        logging.debug("Hardware offloading not ready in OVS")
        return False

    # (c) Verify all expected DPDK ports and bonds exist in OVS
    if ovs_dpdk_enabled and not _expected_dpdk_ports_ready(snap, ovs_cli, context):
        logging.debug("Not all expected DPDK ports/bonds are present in OVS")
        return False

    logging.debug("DPDK configuration is as expected")
    return True


def _process_dpdk_ports(snap: Snap, ovs_cli: OVSCli, context: dict) -> None:
    ovs_dpdk_enabled = context.get("network", {}).get("ovs_dpdk_enabled")
    dpdk_ifaces = (context.get("network", {}).get("ovs_dpdk_ports") or "").split(",")
    dpdk_ifaces = [iface.strip() for iface in dpdk_ifaces if iface]
    dpdk_driver = context.get("network", {}).get("dpdk_driver") or "vfio-pci"

    if not ovs_dpdk_enabled:
        logging.info("DPDK disabled, skipping physical port configuration.")
        return
    if not dpdk_ifaces:
        logging.info("No DPDK interface specified, skipping physical port configuration.")
        # For now, we'll just ignore interfaces that were removed
        # from the list of dpdk ports.
        return

    logging.info("DPDK interface names: %s", dpdk_ifaces)

    # Previously processed dpdk port mappings.
    dpdk_mappings = _get_dpdk_mappings(snap, context)

    # Populate the DPDK mappings based on the Netplan config.
    _process_dpdk_netplan_config(dpdk_mappings, dpdk_ifaces)
    # Update the Netplan config, removing the interfaces and bonds that will be
    # used with DPDK and defined in OVS.
    _update_netplan_dpdk_ports(ovs_cli, dpdk_mappings)
    # The ports have been removed from Netplan, save the dpdk
    # configuration before attempting to apply it to ovs.
    _set_dpdk_mappings(snap, dpdk_mappings)

    # Define the DPDK ports and bonds in OVS and ensure that the DPDK-compatible
    # interface driver is used.
    _create_dpdk_ports_and_bonds(ovs_cli, dpdk_mappings, dpdk_driver)


def _process_dpdk_netplan_config(  # noqa: C901
    dpdk_mappings: dict, dpdk_ifaces: list[str]
) -> bool:
    # Current netplan configuration.
    netplan_config = (netplan.get_netplan_config() or {}).get("network") or {}
    ethernets = netplan_config.get("ethernets") or {}
    bonds = netplan_config.get("bonds") or {}
    bridges = netplan_config.get("bridges") or {}

    logging.debug(
        "Detected netplan configuration. Ethernets: %s, bonds: %s, bridges: %s",
        ethernets,
        bonds,
        bridges,
    )

    port_mappings = dpdk_mappings["ports"]
    bond_mappings = dpdk_mappings["bonds"]
    netplan_changes_required = False

    for iface in dpdk_ifaces:
        if port_mappings.get(iface):
            logging.debug("DPDK port already processed: %s", iface)
            continue

        pci_address = pci_devices.get_pci_address(iface)
        if not pci_address:
            logging.warning(
                "Couldn't determine interface PCI address: %s, skipping DPDK configuration.",
                iface,
            )
            continue

        ethernet = ethernets.get(iface) or {}
        iface_bond = None
        iface_bridge = None
        bond_bridge = None

        for bond_name, bond_config in bonds.items():
            bond_ifaces = bond_config.get("interfaces") or []
            if iface in bond_ifaces:
                logging.debug("DPDK interface %s connected to bond: %s.", iface, bond_name)
                iface_bond = bond_name
                break
        for bridge_name, bridge_config in bridges.items():
            bridge_ifaces = bridge_config.get("interfaces") or []
            if (iface in bridge_ifaces or iface_bond in bridge_ifaces) and (
                "openvswitch" not in bridge_config
            ):
                logging.warning("Not an OVS bridge: %s, skipping DPDK configuration.", bridge_name)
                continue
            if iface in bridge_ifaces:
                logging.debug("DPDK interface %s connected to bridge: %s.", iface, bridge_name)
                iface_bridge = bridge_name
                break
            if iface_bond in bridge_ifaces:
                logging.debug("DPDK bond %s connected to bridge: %s.", bond_name, bridge_name)
                bond_bridge = bridge_name
                break

        if iface_bond:
            if not bond_bridge:
                logging.warning(
                    "Bond not connected to any bridge: %s, skipping DPDK configuration.",
                    iface_bond,
                )
                continue
        else:
            if not iface_bridge:
                logging.warning(
                    "Interface not connected to any bridge: %s, skipping DPDK configuration.",
                    iface,
                )
                continue

        netplan_changes_required = True
        port_info = {
            "pci_address": pci_address,
            "mtu": ethernet.get("mtu"),
            "bridge": iface_bridge,
            "bond": iface_bond,
            "dpdk_port_name": _get_dpdk_port_name(iface),
        }
        port_mappings[iface] = port_info
        if iface_bond:
            if iface_bond not in bond_mappings:
                bond_params = bond_config.get("parameters", {})
                netplan_bond_mode = bond_params.get("mode")
                if netplan_bond_mode == "active-backup":
                    ovs_bond_mode = netplan_bond_mode
                else:
                    ovs_bond_mode = "balance-tcp"
                bond_mappings[iface_bond] = {
                    "ports": [iface],
                    "bridge": bond_bridge,
                    "bond_mode": ovs_bond_mode,
                    "lacp_mode": bond_params.get("lacp", "active"),
                    "lacp_time": bond_params.get("lacp-rate", "fast"),
                    "mtu": bond_config.get("mtu"),
                }
            elif iface not in bond_mappings[iface_bond]:
                bond_mappings[iface_bond]["ports"].append(iface)

    return netplan_changes_required


def _update_netplan_dpdk_ports(ovs_cli: OVSCli, dpdk_mappings: dict):
    port_mappings = dpdk_mappings["ports"]
    bond_mappings = dpdk_mappings["bonds"]

    should_reapply_netplan = False

    for bond_name, bond_config in bond_mappings.items():
        changes_made = netplan.remove_interface_from_bridge(bond_config["bridge"], bond_name)
        netplan.remove_bond(bond_name)
        if changes_made:
            should_reapply_netplan = True
            # Remove existing system bonds and ports so that
            # we can recreate them using DPDK.
            ovs_cli.del_port(bond_config["bridge"], bond_name)

    for interface_name, interface_config in port_mappings.items():
        if interface_config["bridge"]:
            changes_made = netplan.remove_interface_from_bridge(
                interface_config["bridge"], interface_name
            )
            if changes_made:
                should_reapply_netplan = True
                ovs_cli.del_port(interface_config["bridge"], interface_name)
        netplan.remove_ethernet(interface_name)

    if should_reapply_netplan:
        netplan.apply_netplan()
    else:
        logging.debug("No Netplan changes made while processing DPDK ports.")


def _create_dpdk_ports_and_bonds(ovs_cli: OVSCli, dpdk_mappings: dict, dpdk_driver: str):
    port_mappings = dpdk_mappings["ports"]
    bond_mappings = dpdk_mappings["bonds"]

    for port_name, port_config in port_mappings.items():
        pci.ensure_driver_override(port_config["pci_address"], dpdk_driver)
        if port_config["bond"]:
            # Created separately.
            continue
        ovs_cli.add_bridge(port_config["bridge"], "netdev")
        _add_dpdk_port(
            ovs_cli,
            bridge_name=port_config["bridge"],
            dpdk_port_name=port_config["dpdk_port_name"],
            pci_address=port_config["pci_address"],
            mtu=port_config["mtu"],
        )

    for bond_name, bond_config in bond_mappings.items():
        bond_ports = []
        for port_name in bond_config["ports"]:
            port_info = port_mappings.get(port_name)
            if not port_info:
                raise Exception("Missing dpdk port info: %s", port_name)
            bond_ports.append(
                {
                    "name": port_info["dpdk_port_name"],
                    "pci_address": port_info["pci_address"],
                    "mtu": port_info["mtu"],
                }
            )
        ovs_cli.add_bridge(bond_config["bridge"], "netdev")
        _add_dpdk_bond(
            ovs_cli,
            bridge_name=bond_config["bridge"],
            bond_name=bond_name,
            dpdk_ports=bond_ports,
            mtu=bond_config["mtu"],
            bond_mode=bond_config["bond_mode"],
            lacp_mode=bond_config["lacp_mode"],
            lacp_time=bond_config["lacp_time"],
        )


def _add_dpdk_port(
    ovs_cli: OVSCli,
    bridge_name: str,
    dpdk_port_name: str,
    pci_address: str,
    mtu: int | None = None,
):
    logging.info(
        "Adding ovs dpdk port %s to bridge %s, address: %s, mtu: %s",
        dpdk_port_name,
        bridge_name,
        pci_address,
        mtu,
    )
    ovs_cli.add_port(
        bridge_name,
        dpdk_port_name,
        port_type="dpdk",
        options={"dpdk-devargs": pci_address},
        mtu=mtu,
    )


def _add_dpdk_bond(
    ovs_cli: OVSCli,
    bridge_name: str,
    bond_name: str,
    dpdk_ports: list[dict],
    mtu: int | None = None,
    bond_mode: str = "balance-tcp",
    lacp_mode: str = "active",
    lacp_time: str = "fast",
):
    """Create a bond using DPDK ports.

    :param ovs_cli: OVSCli instance to use.
    :param bridge_name: add the bond to the specified bridge
    :param bond_name: the name of the bond
    :param dpdk_ports: a list of dictionaries that are expected to
        contain the following keys:
            * name - the dpdk port name
            * pci_address - the PCI address of the underlying interface
            * mtu (optional) - the MTU value
    :param mtu: default mtu for the port
    :param bond_mode: one of the following:
            * "active-backup" - No load balancing, using one member at a time
            * "balance-slb" - Balancing based on source MAC and output VLAN,
                              periodic rebalancing based on traffic patterns
            * "balance-tcp" - The switch needs to support 802.3ad and LACP
                              negotiation. Balancing based on L3 and L4
                              information. If unavailable, active-backup will
                              be used as a fallback.
        See "man ovs-vswitchd.conf.db" for more details about
        the ovs bond parameters.
    :param lacp_mode: allows the switches to negotiate which links will be bonded
        * "active" - the ports can initiate LACP negotiations
        * "passive" - the ports can participate in LACP negotiations but not initiate
        * "off" - disable LACP
    :param lacp_time: LACP negotiation interval, "fast" (30ms) or "slow" (1s).
    """
    logging.info(
        "Adding bond %s to bridge %s. Ports: %s, bond settings: %s/%s/%s.",
        bond_name,
        bridge_name,
        dpdk_ports,
        bond_mode,
        lacp_mode,
        lacp_time,
    )

    try:
        # Create the bond with port names
        port_names = [port["name"] for port in dpdk_ports]
        logging.debug("Creating bond %s with ports: %s", bond_name, port_names)
        ovs_cli.add_bond(
            bridge_name,
            bond_name,
            port_names,
            bond_mode=bond_mode,
            lacp_mode=lacp_mode,
            lacp_time=lacp_time,
        )
        logging.debug("Bond %s created successfully", bond_name)
    except OVSCommandError as exc:
        logging.error("Failed to create bond %s: %s", bond_name, exc)
        raise

    # Configure DPDK interfaces
    for port in dpdk_ports:
        try:
            port_mtu = mtu or port.get("mtu")
            logging.debug(
                "Configuring DPDK port %s with PCI address %s, MTU: %s",
                port["name"],
                port["pci_address"],
                port_mtu,
            )
            set_interface = [
                "set",
                "Interface",
                port["name"],
                "type=dpdk",
                f"options:dpdk-devargs={port['pci_address']}",
            ]
            if port_mtu:
                set_interface.append(f"mtu-request={port_mtu}")
            ovs_cli.vsctl(*set_interface)
            logging.debug("Port %s configured successfully", port["name"])
        except OVSCommandError as exc:
            logging.error(
                "Failed to configure DPDK port %s on bond %s: %s",
                port["name"],
                bond_name,
                exc,
            )
            raise


def _parse_tls(snap: Snap, config_key: str) -> bytes | None:
    """Parse Base64 encoded key or cert.

    :param config_key: base64 encoded data (or UNSET)
    :type config_key: str
    :return: decoded data or None
    :rtype: bytes | None
    """
    try:
        return base64.b64decode(snap.config.get(config_key))
    except (binascii.Error, TypeError):
        logging.warning(f"Parsing failed for {config_key}")
    return None


def _configure_tls(snap: Snap, configure_ovn_tls: bool = True) -> None:
    """Configure TLS.

    Configures TLS for OVN through MicroOVN, libvirt, and CA bundles.

    Args:
        snap: The snap reference.
        configure_ovn_tls: Whether OVN TLS should be applied to OVS now.
    """
    if configure_ovn_tls:
        _configure_ovn_tls(snap)
    else:
        logging.info("OVS not ready, deferring OVN TLS configuration.")
    _configure_libvirt_tls(snap)
    _configure_cabundle_tls(snap)


def _template_tls_file(
    pem: bytes, file: Path, links: List[Path], permissions: int = DEFAULT_PERMS
):
    file.write_bytes(pem)
    file.chmod(permissions)
    for link in links:
        link.unlink(missing_ok=True)
        link.symlink_to(file)
        link.chmod(permissions)


def _secure_copy(
    src: Path,
    dst: Path,
    mode: int = 0o600,
    user: str = "snap_daemon",
    group: str = "snap_daemon",
) -> None:
    """Securely copy a file with atomic write and proper permissions.

    Creates a temporary file, sets permissions and ownership before writing,
    then atomically renames to the destination. This ensures the file is never
    world-readable during creation.

    :param src: Source file path
    :type src: Path
    :param dst: Destination file path
    :type dst: Path
    :param mode: File permissions (default: 0o600 for private keys)
    :type mode: int
    :param user: Owner username (default: snap_daemon)
    :type user: str
    :param group: Group name (default: snap_daemon)
    :type group: str
    """
    tmp = dst.with_suffix(".tmp")
    tmp.touch(mode=mode)
    try:
        shutil.chown(tmp, user=user, group=group)
    except LookupError:
        # In test environments, the user/group may not exist
        # Permissions are still set correctly via mode
        pass
    shutil.copyfile(src, tmp)
    tmp.chmod(mode)
    tmp.rename(dst)


def _configure_cabundle_tls(snap: Snap) -> None:
    """Configure CA Certs."""
    bundle = None
    cacert_path = snap.paths.common / Path("etc/ssl/certs/receive-ca-bundle.pem")

    try:
        bundle = _parse_tls(snap, "ca.bundle")
    except UnknownConfigKey:
        logging.info("CA Cert configuration incomplete, skipping.")

    if bundle:
        _template_tls_file(bundle, cacert_path, [])
    else:
        cacert_path.unlink(missing_ok=True)


def _certificate_is_still_valid(cert: x509.Certificate) -> bool:
    """Check if certificate is still valid."""
    today = datetime.datetime.today()
    return cert.not_valid_before < today < cert.not_valid_after


def _generate_local_ca(
    root_path: Path,
) -> tuple[x509.Certificate, rsa.RSAPrivateKey, bool]:
    """Return local CA cert and if it was generated."""
    ca_private_key = root_path / Path("ca.key")
    ca_certificate = root_path / Path("ca.pem")
    if ca_certificate.exists() and ca_private_key.exists():
        certificate = x509.load_pem_x509_certificate(ca_certificate.read_bytes())
        private_key = load_pem_private_key(ca_private_key.read_bytes(), password=None)
        if not isinstance(private_key, rsa.RSAPrivateKey):
            raise ValueError("Invalid private key, should be RSA.")
        if _certificate_is_still_valid(certificate):
            return (
                certificate,
                private_key,
                False,
            )
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    public_key = private_key.public_key()
    builder = x509.CertificateBuilder()
    cn = socket.getfqdn()
    builder = builder.subject_name(
        x509.Name(
            [
                x509.NameAttribute(x509.NameOID.COMMON_NAME, cn),
                x509.NameAttribute(x509.NameOID.ORGANIZATION_NAME, "openstack-hypervisor"),
                x509.NameAttribute(
                    x509.NameOID.ORGANIZATIONAL_UNIT_NAME, "local openstack-hypervisor"
                ),
            ]
        )
    )
    builder = builder.issuer_name(
        x509.Name(
            [
                x509.NameAttribute(x509.NameOID.COMMON_NAME, cn),
            ]
        )
    )
    today = datetime.datetime.today()
    builder = builder.not_valid_before(today - datetime.timedelta(days=1))
    builder = builder.not_valid_after(today + datetime.timedelta(days=365))
    builder = builder.serial_number(int(uuid.uuid4()))
    builder = builder.public_key(public_key)
    builder = builder.add_extension(
        x509.BasicConstraints(ca=True, path_length=None),
        critical=True,
    )
    certificate = builder.sign(
        private_key=private_key,
        algorithm=hashes.SHA256(),
    )
    ca_key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    ca_crt_pem = certificate.public_bytes(
        encoding=serialization.Encoding.PEM,
    )
    for path, pem in (
        (ca_private_key, ca_key_pem),
        (ca_certificate, ca_crt_pem),
    ):
        path.unlink(missing_ok=True)
        path.touch(DEFAULT_PERMS)
        path.write_bytes(pem)
    return certificate, private_key, True


def _generate_local_servercert(
    root_path: Path,
    ca_cert: x509.Certificate,
    ca_private_key: rsa.RSAPrivateKey,
    force: bool = False,
) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
    server_crt = root_path / Path("server.crt")
    server_key = root_path / Path("server.key")
    if not force or server_crt.exists() and server_key.exists():
        server_crt_loaded = x509.load_pem_x509_certificate(server_crt.read_bytes())
        server_key_loaded = load_pem_private_key(server_key.read_bytes(), password=None)
        if not isinstance(server_key_loaded, rsa.RSAPrivateKey):
            raise ValueError("Invalid private key, should be RSA.")
        ca_public_key = ca_cert.public_key()
        if not isinstance(ca_public_key, rsa.RSAPublicKey):
            raise ValueError("Invalid public key, should be RSA.")
        try:
            ca_public_key.verify(
                server_crt_loaded.signature,
                server_crt_loaded.tbs_certificate_bytes,
                padding.PKCS1v15(),
                hashes.SHA256(),
            )
            if _certificate_is_still_valid(server_crt_loaded):
                return server_crt_loaded, server_key_loaded
        except InvalidSignature:
            logging.warning("Server certificate does not match CA certificate, re-generate.")
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    public_key = private_key.public_key()
    builder = x509.CertificateBuilder()
    cn = socket.getfqdn()
    builder = builder.subject_name(
        x509.Name(
            [
                x509.NameAttribute(x509.NameOID.COMMON_NAME, cn),
                x509.NameAttribute(x509.NameOID.ORGANIZATION_NAME, "openstack-hypervisor"),
                x509.NameAttribute(
                    x509.NameOID.ORGANIZATIONAL_UNIT_NAME, "local openstack-hypervisor"
                ),
            ]
        )
    )

    today = datetime.datetime.today()
    builder = builder.issuer_name(ca_cert.subject)
    builder = builder.not_valid_before(today - datetime.timedelta(days=1))
    builder = builder.not_valid_after(today + datetime.timedelta(days=365))
    builder = builder.serial_number(int(uuid.uuid4()))
    builder = builder.public_key(public_key)
    certificate = builder.sign(
        private_key=ca_private_key,
        algorithm=hashes.SHA256(),
    )
    server_key_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    server_crt_pem = certificate.public_bytes(
        encoding=serialization.Encoding.PEM,
    )
    for path, pem in (
        (server_key, server_key_pem),
        (server_crt, server_crt_pem),
    ):
        path.unlink(missing_ok=True)
        path.touch(DEFAULT_PERMS)
        path.write_bytes(pem)
    return certificate, private_key


def _generate_local_tls(snap: Snap) -> tuple[bytes, bytes, bytes]:
    """This method is used to configure the local TLS for the snap.

    This happens at installation time when there's no TLS configured yet.
    """
    root_path = snap.paths.common / Path("etc/pki/local")
    ca_cert, ca_private_key, ca_generated = _generate_local_ca(root_path)
    server_cert, server_key = _generate_local_servercert(
        root_path, ca_cert, ca_private_key, ca_generated
    )

    return (
        ca_cert.public_bytes(encoding=serialization.Encoding.PEM),
        server_cert.public_bytes(encoding=serialization.Encoding.PEM),
        server_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ),
    )


def _configure_libvirt_tls(snap: Snap) -> None:
    """Configure Libvirt / QEMU TLS."""
    cacert = cert = key = None
    try:
        cacert = _parse_tls(snap, "compute.cacert")
        cert = _parse_tls(snap, "compute.cert")
        key = _parse_tls(snap, "compute.key")
    except UnknownConfigKey:
        logging.info("Libvirt / QEMU TLS configuration incomplete, keys missing.")

    # Default can be "", therefore check for falsy and None
    if not cacert or not cert or not key:
        logging.info("Libvirt / QEMU TLS configuration incomplete, generating local.")
        cacert, cert, key = _generate_local_tls(snap)

    pki_root = snap.paths.common / Path("etc/pki")
    pki_root.mkdir(parents=True, exist_ok=True)
    pki_root.chmod(0o755)

    pki_cacert = pki_root / Path("CA/cacert.pem")
    # Libvirt TLS configuration
    libvirt_cert = pki_root / Path("libvirt/servercert.pem")
    libvirt_key = pki_root / Path("libvirt/private/serverkey.pem")
    libvirt_client_cert = pki_root / Path("libvirt/clientcert.pem")
    libvirt_client_key = pki_root / Path("libvirt/private/clientkey.pem")
    # QEMU TLS configuration
    qemu_cacert = pki_root / Path("qemu/ca-cert.pem")
    qemu_cert = pki_root / Path("qemu/server-cert.pem")
    qemu_key = pki_root / Path("qemu/server-key.pem")
    qemu_client_cert = pki_root / Path("qemu/client-cert.pem")
    qemu_client_key = pki_root / Path("qemu/client-key.pem")

    _template_tls_file(cacert, pki_cacert, [qemu_cacert])
    _template_tls_file(
        cert,
        libvirt_cert,
        [
            libvirt_client_cert,
            qemu_cert,
            qemu_client_cert,
        ],
    )
    _template_tls_file(
        key,
        libvirt_key,
        [
            libvirt_client_key,
            qemu_key,
            qemu_client_key,
        ],
        PRIVATE_PERMS,
    )
    _configure_webdav_tls(snap, cacert, cert, key)


def _configure_webdav_tls(snap: Snap, cacert: bytes, cert: bytes, key: bytes) -> None:
    """Configure TLS material for the Nova WebDAV fileserver."""
    pki_root = snap.paths.common / Path("etc/pki")

    # Nova fileserver TLS (server cert/key for WebDAV)
    nova_dir = pki_root / Path("nova")
    nova_private_dir = nova_dir / Path("private")

    nova_cert = nova_dir / "servercert.pem"
    nova_key = nova_private_dir / "serverkey.pem"
    _template_tls_file(cert, nova_cert, [])
    _template_tls_file(key, nova_key, [], PRIVATE_PERMS)

    # Nova fileserver CA (for client verification)
    nova_ca = nova_dir / "ca-cert.pem"
    _template_tls_file(cacert, nova_ca, [])

    # To cleanup drop old folder:
    common_base = snap.paths.common
    tls_parent = common_base / Path("apache-webdav")
    webdav_tls_dir = tls_parent / "tls"
    try:
        shutil.rmtree(webdav_tls_dir)
    except FileNotFoundError:
        pass


def _configure_webdav_apache(snap: Snap, context: dict) -> None:
    """Configure Apache-based WebDAV endpoint with mTLS using Jinja2 template."""
    apache_cfg_dir = snap.paths.common / Path("etc/apache2")
    apache_cfg_dir.mkdir(parents=True, exist_ok=True)
    for ancestor in (apache_cfg_dir, apache_cfg_dir.parent):
        if ancestor.exists():
            ancestor.chmod(0o755)
    webdav_cfg_path = apache_cfg_dir / "webdav.conf"
    mime_types_path = apache_cfg_dir / "mime.types"
    server_root = snap.paths.snap / Path("usr/lib/apache2")
    modules_dir = server_root / "modules"
    if not mime_types_path.exists():
        src_candidates = [
            Path("/etc/mime.types"),
            snap.paths.snap / Path("etc/mime.types"),
            snap.paths.snap / Path("usr/share/misc/mime.types"),
        ]
        source = next((p for p in src_candidates if p.exists()), None)
        if source:
            shutil.copy(source, mime_types_path)
        else:
            mime_types_path.write_text(
                "text/plain\t txt\napplication/octet-stream\tbin\n", encoding="utf-8"
            )

    # Ensure host-side layout is present; idempotent and shared with install/configure.
    _mkdir_layout_dirs()

    webdav_root_fs = LAYOUT_BASE / Path("var/webdav")
    dav_lock_dir_fs = LAYOUT_BASE / Path("var/webdav-lock")
    log_dir_fs = LAYOUT_BASE / Path("log/apache2")
    run_dir_fs = LAYOUT_BASE / Path("run/apache2")
    mime_types_path_fs = LAYOUT_BASE / Path("etc/apache2/mime.types")

    def module(name: str) -> Path:
        return modules_dir / f"mod_{name}.so"

    dav_lock_db = dav_lock_dir_fs / "DavLock"
    error_log = log_dir_fs / "error.log"
    access_log = log_dir_fs / "access.log"
    client_log = log_dir_fs / "ssl_client.log"
    pid_file = run_dir_fs / "apache2.pid"

    # WebDAV server always listens on all interfaces (0.0.0.0) to ensure it's
    # accessible regardless of which IP address Nova uses to connect. Nova's
    # HttpDriver connects to https://{host}:10099 where {host} comes from the
    # destination string and may be a public IP (e.g., 10.133.149.x) or any
    # other reachable IP. Binding to 0.0.0.0 ensures the server is reachable
    # on all network interfaces.
    listen_ip = "0.0.0.0"
    listen_port = "10099"
    listen_address = f"{listen_ip}:{listen_port}"

    certs_hash = hashlib.blake2b(digest_size=16)
    for item in ("cacert", "cert", "key"):
        try:
            if value := snap.config.get(f"compute.{item}"):
                certs_hash.update(bytes(value, encoding="utf-8"))
        except UnknownConfigKey:
            # TLS not ready yet, will be configured later. Use default hash value.
            pass

    template_context = {
        "server_root": str(server_root),
        "pid_file": str(pid_file),
        "listen_address": listen_address,
        "listen_port": listen_port,
        "module": module,
        "mime_types_path": str(mime_types_path_fs),
        "error_log": str(error_log),
        "access_log": str(access_log),
        "client_log": str(client_log),
        "dav_lock_db": str(dav_lock_db),
        "webdav_root": str(webdav_root_fs),
        "certs_hash": certs_hash.hexdigest(),
    }

    template = _get_template(snap, "webdav.conf.j2")
    output = template.render(template_context)
    webdav_cfg_path.write_text(output, encoding="utf-8")
    webdav_cfg_path.chmod(0o644)


def _configure_ovn_tls(snap: Snap) -> None:
    """Write OVN TLS material used with MicroOVN.

    :param snap: the snap reference
    :type snap: Snap
    :return: None
    """
    try:
        ovn_cert = _parse_tls(snap, "network.ovn-cert")
        ovn_cacert = _parse_tls(snap, "network.ovn-cacert")
        ovn_key = _parse_tls(snap, "network.ovn-key")
    except UnknownConfigKey:
        logging.info("OVN TLS configuration incomplete, skipping.")
        return
    if not all((ovn_cert, ovn_cacert, ovn_key)):
        logging.info("OVN TLS configuration incomplete, skipping.")
        return

    ssl_cacert = snap.paths.common / Path("etc/ssl/certs/ovn-cacert.pem")
    ssl_cert = snap.paths.common / Path("etc/ssl/certs/ovn-cert.pem")
    ssl_key = snap.paths.common / Path("etc/ssl/private/ovn-key.pem")

    ssl_cacert.write_bytes(ovn_cacert)
    ssl_cacert.chmod(DEFAULT_PERMS)
    ssl_cert.write_bytes(ovn_cert)
    ssl_cert.chmod(DEFAULT_PERMS)
    ssl_key.write_bytes(ovn_key)
    ssl_key.chmod(PRIVATE_PERMS)


def _is_kvm_api_available() -> bool:
    """Determine whether KVM is supportable."""
    kvm_devpath = "/dev/kvm"
    if not os.path.exists(kvm_devpath):
        logging.warning(f"{kvm_devpath} does not exist")
        return False
    elif not os.access(kvm_devpath, os.R_OK | os.W_OK):
        logging.warning(f"{kvm_devpath} is not RW-accessible")
        return False
    kvm_dev = os.stat(kvm_devpath)
    if not stat.S_ISCHR(kvm_dev.st_mode):
        logging.warning(f"{kvm_devpath} is not a character device")
        return False
    major = os.major(kvm_dev.st_rdev)
    minor = os.minor(kvm_dev.st_rdev)
    if major != 10:
        logging.warning(f"{kvm_devpath} has an unexpected major number: {major}")
        return False
    elif minor != 232:
        logging.warning(f"{kvm_devpath} has an unexpected minor number: {minor}")
        return False
    return True


def _is_amd_sev_supported() -> bool:
    """Determine whether AMD SEV is supportable.

    Following checks are performed to determine sev feature
    * kernel file exists
    * kernel file has content Y/y
    * libvirtd can view the host features sev supportability as yes
    """
    kernel_sev_param_file = Path("/sys/module/kvm_amd/parameters/sev")

    try:
        content = kernel_sev_param_file.read_text()
    except FileNotFoundError:
        logging.warning(f"{kernel_sev_param_file} does not exist")
        return False
    except PermissionError:
        logging.warning(f"Unable to read {kernel_sev_param_file}")
        return False

    logging.info(content)
    logging.debug(f"{kernel_sev_param_file} contains [{content}]")
    if content.strip().lower() not in TRUE_STRINGS:
        return False

    libvirt = _get_libvirt()
    conn = libvirt.open("qemu:///system")
    try:
        caps = conn.getDomainCapabilities()
        root = xml.etree.ElementTree.fromstring(caps)
        features = root.find("features")
        if not features:
            logging.debug("No features set in libvirt domain capabilities")
            return False

        sev = features.find("sev")
        if sev is None:
            logging.debug("No sev feature set in libvirt domain capabilities")
            return False
        sev_supported = sev.get("supported")
        if sev_supported != "yes":
            logging.debug(
                f"SEV supported flag value in libvirt domain capabilities: {sev_supported}"
            )
            return False
    finally:
        conn.close()

    return True


def _is_hw_virt_supported() -> bool:
    """Determine whether hardware virt is supported."""
    cpu_info = json.loads(subprocess.check_output(["lscpu", "-J"]))["lscpu"]
    architecture = next(filter(lambda x: x["field"] == "Architecture:", cpu_info), None)[
        "data"
    ].split()
    flags = next(filter(lambda x: x["field"] == "Flags:", cpu_info), None)
    if flags is not None:
        flags = flags["data"].split()

    vendor_id = next(filter(lambda x: x["field"] == "Vendor ID:", cpu_info), None)
    if vendor_id is not None:
        vendor_id = vendor_id["data"]

    # Mimic virt-host-validate code (from libvirt) and assume nested
    # support on ppc64 LE or BE.
    if architecture in ["ppc64", "ppc64le"]:
        return True
    elif vendor_id is not None and flags is not None:
        if vendor_id == "AuthenticAMD" and "svm" in flags:
            return True
        elif vendor_id == "GenuineIntel" and "vmx" in flags:
            return True
        elif vendor_id == "IBM/S390" and "sie" in flags:
            return True
        elif vendor_id == "ARM":
            # ARM 8.3-A added nested virtualization support but it is yet
            # to land upstream https://lwn.net/Articles/812280/ at the time
            # of writing (Nov 2020).
            logging.warning("Nested virtualization is not supported on ARM - will use emulation")
            return False
        else:
            logging.warning(
                "Unable to determine hardware virtualization"
                f' support by CPU vendor id "{vendor_id}":'
                " assuming it is not supported."
            )
            return False
    else:
        logging.warning(
            "Unable to determine hardware virtualization support"
            " by the output of lscpu: assuming it is not"
            " supported"
        )
        return False


def _set_secret(
    conn, secret_uuid: str, secret_value: str, usage: str = LEGACY_SECRET_USAGE
) -> None:
    """Set the ceph access secret in libvirt."""
    logging.info(f"Setting secret {secret_uuid}")
    new_secret = conn.secretDefineXML(SECRET_XML.substitute(uuid=secret_uuid, usage=usage))
    # nova assumes the secret is raw and always encodes it *1, so decode it
    # before storing it.
    # *1 https://opendev.org/openstack/nova/src/branch/stable/2023.1/nova/
    #           virt/libvirt/imagebackend.py#L1110
    new_secret.setValue(base64.b64decode(secret_value))


def _get_libvirt():
    # Lazy import libvirt otherwise snap will not build
    import libvirt

    return libvirt


def _secret_value(libvirt, secretobj) -> bytes | None:
    """Return a secret's stored value, or None if it has none."""
    try:
        return secretobj.value()
    except libvirt.libvirtError as e:
        if e.get_error_code() == libvirt.VIR_ERR_NO_SECRET:
            return None
        raise


def _ceph_secret_by_usage(libvirt, conn, usage: str):
    """Return the ceph secret with this usage name, or None."""
    for secret in conn.listAllSecrets():
        if secret.usageType() == libvirt.VIR_SECRET_USAGE_TYPE_CEPH and secret.usageID() == usage:
            return secret
    return None


def _replace_secret(libvirt, conn, old, secret_uuid: str, secret_value: str, usage: str) -> None:
    """Replace a secret whose definition changes, restoring it if that fails.

    libvirt allows one secret per usage name, so the old one is undefined
    before the new one is defined. If defining or setting the new one fails,
    the old definition and values are put back and the error is raise.
    """
    old_uuid = old.UUIDString()
    old_xml = old.XMLDesc(0)
    old_value = _secret_value(libvirt, old)
    logging.info(f"Replacing secret {old_uuid} with {secret_uuid} ({usage})")
    old.undefine()
    try:
        _set_secret(conn, secret_uuid, secret_value, usage)
    except libvirt.libvirtError:
        logging.error(f"Failed to define secret {secret_uuid}, restoring {old_uuid}")
        if secret_uuid in conn.listSecrets():
            conn.secretLookupByUUIDString(secret_uuid).undefine()
        restored = conn.secretDefineXML(old_xml)
        if old_value is not None:
            restored.setValue(old_value)
        raise


def _ensure_secret(secret_uuid: str, secret_value: str, usage: str = LEGACY_SECRET_USAGE) -> None:
    """Ensure libvirt has the ceph access secret with the correct value.

    An existing secret is updated in place. A definition change (a new
    uuid for the same usage, or a new usage for the same uuid) goes through
    _replace_secret, which keeps the old secret if the change fails.
    """
    libvirt = _get_libvirt()
    conn = libvirt.open("qemu:///system")
    # Secret is stored decoded, see _set_secret
    desired_value = base64.b64decode(secret_value)
    if secret_uuid in conn.listSecrets():
        logging.info(f"Found secret {secret_uuid}")
        secretobj = conn.secretLookupByUUIDString(secret_uuid)
        if secretobj.usageID() != usage:
            _replace_secret(libvirt, conn, secretobj, secret_uuid, secret_value, usage)
        elif _secret_value(libvirt, secretobj) == desired_value:
            logging.info(f"Secret {secret_uuid} has desired value.")
        else:
            logging.info(f"Secret {secret_uuid} has wrong value, updating in place.")
            secretobj.setValue(desired_value)
        return
    old = _ceph_secret_by_usage(libvirt, conn, usage)
    if old is not None:
        # Same backend, new uuid (re-created)
        _replace_secret(libvirt, conn, old, secret_uuid, secret_value, usage)
    else:
        logging.info(f"Secret {secret_uuid} not found, creating.")
        _set_secret(conn, secret_uuid, secret_value, usage)


def _desired_ceph_secrets(snap: Snap) -> dict[str, tuple[str, str]]:
    """Libvirt secrets this host should have: {uuid: (key, usage)}."""
    secrets: dict[str, tuple[str, str]] = {}
    compute = snap.config.get_options("compute").as_dict().get("compute") or {}
    if all(k in compute for k in ("rbd-secret-uuid", "rbd-key")):
        secrets[compute["rbd-secret-uuid"]] = (
            compute["rbd-key"],
            LEGACY_SECRET_USAGE,
        )
    try:
        backends = snap.config.get_options("ceph-access").as_dict().get("ceph-access") or {}
    except UnknownConfigKey:  # charm without multi-backend support
        backends = {}
    for app, creds in backends.items():
        if creds and creds.get("uuid") and creds.get("key"):
            secrets[creds["uuid"]] = (creds["key"], f"{CEPH_ACCESS_USAGE_PREFIX}{app}")
    return secrets


def _prune_ceph_secrets(desired: dict[str, tuple[str, str]]) -> None:
    """Undefine per-backend secrets whose backend is gone.

    A secret is kept if its uuid or its usage is still desired, so a secret
    restored after a failed replacement is not removed.
    """
    libvirt = _get_libvirt()
    keep_usages = {usage for _, usage in desired.values()}
    conn = libvirt.open("qemu:///system")
    for secret in conn.listAllSecrets():
        if secret.usageType() != libvirt.VIR_SECRET_USAGE_TYPE_CEPH:
            continue
        usage = secret.usageID() or ""
        if not usage.startswith(CEPH_ACCESS_USAGE_PREFIX):
            continue
        if secret.UUIDString() in desired or usage in keep_usages:
            continue
        logging.info(f"Removing secret {secret.UUIDString()} ({usage})")
        try:
            secret.undefine()
        except libvirt.libvirtError:
            logging.warning(f"Failed to remove secret {secret.UUIDString()}", exc_info=True)


def _configure_ceph(snap) -> None:
    """Define one libvirt secret per backend and remove stale ones.

    Every backend is attempted. If any secret this host needs could not
    be configured, CephSecretError is raised at the end. Removing stale
    secrets only happens once every needed secret is set, and is best effort:
    it is retried on the next configure, and never blocks the rest of the hook.
    """
    logging.info("Configuring ceph access")
    libvirt = _get_libvirt()
    desired = _desired_ceph_secrets(snap)
    failed = []
    for secret_uuid, (key, usage) in desired.items():
        try:
            _ensure_secret(secret_uuid, key, usage)
        except (libvirt.libvirtError, ValueError):
            logging.exception(f"Failed to configure libvirt secret {secret_uuid} ({usage})")
            failed.append(f"{secret_uuid} ({usage})")
    if failed:
        # Leave stale secrets alone: the hook failed, snapd keeps the previous
        # settings, and those might need these secrets. The next successful
        # configure prunes them
        raise CephSecretError(f"Failed to configure libvirt secrets: {', '.join(failed)}")
    try:
        _prune_ceph_secrets(desired)
    except libvirt.libvirtError:
        logging.warning(
            "Could not remove stale ceph secrets, retrying on the next configure",
            exc_info=True,
        )


def _configure_networking(snap: Snap, ovs_cli: OVSCli, context: dict) -> None:
    """Configure networking against MicroOVN's OVSDB."""
    _configure_ovn_base_external_ovs(snap, ovs_cli, context)

    ovs_restart_required = _configure_ovs(snap, ovs_cli, context)

    if ovs_restart_required:
        logging.info("Marking MicroOVN's ovs-vswitchd for restart to apply changes.")
        snap.config.set({"network.external-switch-restart": True})
    else:
        logging.info("ovs-vswitchd restart not required.")
        # Do not override if the context already has the key set, it means
        # it has not been restarted yet by the external caller.
        if not context.get("network", {}).get("external_switch_restart"):
            snap.config.set({"network.external-switch-restart": False})

    _process_dpdk_ports(snap, ovs_cli, context)

    dpdk_ready = _dpdk_config_is_ready(snap, ovs_cli, context)
    if not dpdk_ready:
        logging.warning("DPDK configuration not ready - MicroOVN restart may be required")
    else:
        logging.info("DPDK configuration is ready")
    # Do not set the network.external-switch-restart on detecting the current config,
    # it's a bit unreliable for now. Set it when we actually change settings that require
    # the restart


def _configure_kvm(snap: Snap) -> None:
    """Configure KVM hardware virtualization.

    :param snap: the snap reference
    :type snap: Snap
    :return: None
    """
    logging.info("Checking virtualization extensions presence on the host")
    # Use KVM if it is supported, alternatively fall back to software
    # emulation.
    if _is_hw_virt_supported() and _is_kvm_api_available():
        logging.info("Hardware virtualization is supported - KVM will be used.")
        snap.config.set({"compute.virt-type": "kvm"})
    else:
        logging.warning(
            "Hardware virtualization is not supported - software" " emulation will be used."
        )
        snap.config.set({"compute.virt-type": "qemu"})


def _detect_compute_flavors(snap: Snap) -> None:
    """Detect Compute flavors.

    :param snap: the snap reference
    :type snap: Snap
    :return: None
    """
    logging.info("Checking if SEV is supported on the host")
    if _is_amd_sev_supported():
        logging.info("AMD SEV is supported on the host")
        _add_compute_flavor(snap, "sev")
    else:
        logging.info("AMD SEV is not supported on the host")


def _configure_monitoring_services(snap: Snap) -> None:
    """Configure all the monitoring services.

    :param snap: the snap reference
    :type snap: Snap
    :return: None
    """
    enable_monitoring = snap.config.get("monitoring.enable")
    if enable_monitoring:
        logging.info("Enabling exporter services.")
        _ensure_services_started(snap, MONITORING_SERVICES)
    else:
        logging.info("Disabling all exporter services.")
        _ensure_services_stopped(snap, MONITORING_SERVICES)


def _configure_masakari_services(snap: Snap) -> None:
    """Configure all the masakari services.

    :param snap: the snap reference
    :type snap: Snap
    :return: None
    """
    enable_masakari = snap.config.get("masakari.enable")
    if enable_masakari:
        logging.info("Enabling all masakari services.")
        _ensure_services_started(snap, MASAKARI_SERVICES)
    else:
        logging.info("Disabling all masakari services.")
        _ensure_services_stopped(snap, MASAKARI_SERVICES)


def services() -> List[str]:
    """List of services managed by hooks."""
    templates = {**TEMPLATES, **TLS_TEMPLATES}
    return sorted(set(w for v in templates.values() for w in v.get("services", [])))


def _section_complete(section: str, context: dict) -> bool:
    """Check section is present in context and has no unset keys."""
    if not context.get(section):
        return False
    return len([v for v in context[section].values() if v == UNSET]) == 0


def _check_config_present(key: str, context: dict) -> bool:
    """Check key or section is in context and set."""
    present = False
    try:
        if len(key.split(".")) == 1:
            if _section_complete(key, context):
                present = True
        else:
            section, skey = key.split(".")
            if context[section][skey] != UNSET:
                present = True
    except KeyError:
        present = False
    return present


def _services_not_ready(context: dict) -> List[str]:
    """Check if any services are missing keys they need to function."""
    not_ready = []
    for svc in services():
        for required in REQUIRED_CONFIG.get(svc, []):
            if not _check_config_present(required, context):
                not_ready.append(svc)
    return sorted(list(set(not_ready)))


def _services_not_enabled_by_config(context: dict) -> List[str]:
    """Check if services are enabled by configuration."""
    not_enabled = []
    if not context.get("telemetry", {}).get("enable"):
        not_enabled.append("ceilometer-compute-agent")

    if not context.get("masakari", {}).get("enable"):
        not_enabled.append("masakari-instancemonitor")

    return not_enabled


def _add_compute_flavor(snap: Snap, flavor: str) -> None:
    logging.debug(f"Adding compute flavor to snap config: {flavor}")
    flavors = []
    try:
        flavors_str = snap.config.get("compute.flavors")
        if flavors_str:
            flavors = flavors_str.split(",")
    except UnknownConfigKey:
        # Do nothing if key does not exist yet
        pass

    if flavor in flavors:
        return

    flavors.append(flavor)
    updated_flavors = ",".join(flavors)
    logging.info(f"Setting snap config compute.flavor {updated_flavors}")
    snap.config.set({"compute.flavors": updated_flavors})


def _should_sriov_agent_manage_nic(nic, physnet=None):
    physnet = physnet or nic.pci_physnet
    if not nic.name:
        logging.warning("Missing nic name, ignoring. PCI address: %s", nic.pci_address)
        return False
    if not nic.sriov_available:
        logging.info("nic %s: SR-IOV not available, ignoring.", nic.name)
        return False
    if not physnet:
        logging.info("nic %s: no physnet specified, ignoring.", nic.name)
        return False
    if nic.hw_offload_available:
        logging.info(
            "nic %s: hw offload available, ignoring. OVN is expected to handle this device.",
            nic.name,
        )
        return False
    return True


def _set_sriov_context(snap: Snap, context: dict):  # noqa: C901
    logging.info("Determining SR-IOV configuration.")
    nics = pci_devices.get_nics(snap).root
    # Retrieve SR-IOV PFs that have been whitelisted, including
    # those that have whitelisted VFs.
    mappings = []
    hw_offloading = False

    for nic in nics:
        if not nic.pci_whitelisted:
            logging.info("nic %s: not whitelisted, ignoring.", nic.name)
            continue
        if _should_sriov_agent_manage_nic(nic):
            logging.info("nic %s: PF whitelisted, adding to SR-IOV agent mappings.", nic.name)
            mappings.append(f"{nic.pci_physnet}:{nic.name}")
        if nic.hw_offload_available:
            # Whitelisted PF has hardware offloading.
            hw_offloading = True

    # Get PFs containing whitelisted VFs.
    for nic in nics:
        if not nic.pci_whitelisted:
            logging.info("nic %s: not whitelisted, ignoring.", nic.name)
            continue
        if not nic.pf_pci_address:
            logging.info("nic %s: no parent PF address", nic.name)
            continue

        # The VF is whitelisted, look up the PF.
        #
        # We'll use the physnet of the VF.
        physnet = nic.pci_physnet
        for pf in nics:
            if pf.pci_address != nic.pf_pci_address:
                continue

            logging.info("nic %s: found parent PF: %s", nic.name, nic.pf_pci_address)
            if _should_sriov_agent_manage_nic(pf, physnet=physnet):
                logging.info(
                    "nic %s: found whitelisted VFs, adding to SR-IOV agent mappings.",
                    nic.name,
                )
                mappings.append(f"{physnet}:{pf.name}")
            if pf.hw_offload_available:
                # Whitelisted VF has hardware offloading.
                hw_offloading = True

    mappings_str = ",".join(list(set(mappings)))
    logging.info("SR-IOV agent mappings: %s, hw offloading: %s", mappings_str, hw_offloading)

    if "network" not in context:
        context["network"] = {}
    if mappings_str:
        context["network"]["sriov_nic_physical_device_mappings"] = mappings_str
    context["network"]["hw_offloading"] = hw_offloading


def process_whitelisted_sriov_pfs(
    snap: Snap, pci_device_specs: list[dict], excluded_devices: list[str]
):
    """Replace whitelisted PFs with their corresponding VFs."""
    logging.info("Processing SR-IOV whitelist, replacing PFs with VFs")
    nics = pci_devices.get_nics(snap).root
    # The following dict contains a list of VFs for each whitelisted PF address.
    whitelisted_pfs = {}

    # Get whitelisted PFs.
    for nic in nics:
        if nic.pci_whitelisted and nic.sriov_available and nic.pci_address:
            logging.info("whitelisted PF: %s", nic.name)
            whitelisted_pfs[nic.pci_address] = {
                "physnet": nic.pci_physnet,
                "vfs": [],
            }

    # Get VFs to whitelist.
    for nic in nics:
        if not nic.pf_pci_address:
            logging.info("nic %s: no parent PF address", nic.name)
            continue

        if nic.pf_pci_address in whitelisted_pfs:
            whitelisted_pfs[nic.pf_pci_address]["vfs"].append(nic)

    for pf_addr in whitelisted_pfs:
        physnet = whitelisted_pfs[pf_addr]["physnet"]
        vfs = whitelisted_pfs[pf_addr]["vfs"]
        if not vfs:
            logging.info("whitelisted PF contains no VFs, leaving as-is: %s", pf_addr)
            continue

        logging.info("excluding PF %s and whitelisting its vfs", pf_addr)
        excluded_devices.append(pf_addr)

        for vf in vfs:
            logging.info("whitelisting VF: %s, physnet: %s", vf.name, physnet)
            pci_device_specs.append(
                {
                    "address": vf.pci_address,
                    "vendor_id": vf.vendor_id.replace("0x", ""),
                    "product_id": vf.product_id.replace("0x", ""),
                    "physical_network": physnet,
                }
            )


def _configure_sriov_agent_service(snap: Snap, enabled: bool) -> None:
    service = ["neutron-sriov-nic-agent"]
    if enabled:
        logging.info("SR-IOV mappings detected, enabling SR-IOV agent.")
        _ensure_services_started(snap, service)
    else:
        logging.info("No SR-IOV mappings detected, disabling SR-IOV agent.")
        _ensure_services_stopped(snap, service)


def _set_config_context(context, group, key, val):
    if group not in context:
        context[group] = {}
    context[group][key] = val


def _is_multipathd_available() -> bool:
    """Check if multipath tools are available on the system."""
    process = subprocess.run(["multipathd", "show", "status"])
    if process.returncode != 0:
        logging.warning("Multipath daemon is not running or multipath tools are not available.")
        return False
    return True


def _to_json_list(val):
    """Convert a list of dictionaries (optionally as a string) to a list of JSONs.

    Examples:
    >>> _to_json_list([{'address': '00:00:00:00.0'}])
    ['{"address": "00:00:00:00.0"}']
    >>> _to_json_list('[{"address": "00:00:00:00.0"}]')
    ['{"address": "00:00:00:00.0"}']
    """
    val = val or []
    if isinstance(val, str):
        val = json.loads(val) or []
    return [json.dumps(element) for element in val]


def ovs_switch_path(snap: Snap) -> Path:
    """Get MicroOVN's OVS switch path.

    :param snap: the snap reference
    :type snap: Snap
    :return: the OVS switch path
    :rtype: Path
    """
    return snap.paths.data / "microovn/chassis/switch/"


def ovs_switch_socket(snap: Snap) -> str:
    """Get the OVSDB socket path.

    :param snap: the snap reference
    :type snap: Snap
    :return: the OVSDB socket path
    :rtype: str
    """
    switch_path = ovs_switch_path(snap)
    return "unix:" + str(switch_path / "db.sock")


def _ovs_socket_path(snap: Snap) -> Path:
    """Return the filesystem path for the OVS DB socket."""
    return Path(ovs_switch_socket(snap).removeprefix("unix:"))


def ovs_switchd_ctl_socket(snap: Snap) -> str | None:
    """Get the OVS switchd ctl socket path.

    :param snap: the snap reference
    :type snap: Snap
    :return: the OVS switchd ctl socket path
    :rtype: str | None
    """
    switch_path = ovs_switch_path(snap)
    pid_file = switch_path / "ovs-vswitchd.pid"
    if not pid_file.exists():
        return None
    pid_value = pid_file.read_text(encoding="utf-8").strip()
    return str(switch_path / f"ovs-vswitchd.{pid_value}.ctl")


def _microovn_ovs_ready(snap: Snap) -> bool:
    """Return whether MicroOVN's OVSDB socket is present."""
    return _ovs_socket_path(snap).exists()


def _get_vendor_data_revision(snap: Snap) -> str | None:
    """Return the requested vendor-data revision, if any."""
    try:
        revision = snap.config.get(VENDOR_DATA_REVISION_KEY)
    except UnknownConfigKey:
        return None
    if not revision or revision == UNSET:
        return None
    return revision


def _write_private_file(path: Path, contents: str) -> None:
    """Atomically write a root-only file."""
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, PRIVATE_PERMS)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(contents)
    tmp.replace(path)
    path.chmod(PRIVATE_PERMS)


def _clear_vendor_data(snap: Snap) -> None:
    """Disable vendor data, forcing nova-compute to reload its config."""
    base = snap.paths.common / VENDOR_DATA_DIR
    (base / VENDOR_DATA_FRAGMENT.name).unlink(missing_ok=True)
    (base / VENDOR_DATA_STATIC.name).unlink(missing_ok=True)
    (base / VENDOR_DATA_APPLIED.name).unlink(missing_ok=True)
    (base / VENDOR_DATA_APPLIED_DIGEST.name).unlink(missing_ok=True)
    (base / VENDOR_DATA_PENDING.name).unlink(missing_ok=True)


def _read_vendor_data_credential(
    base: Path,
) -> vendor_data.VendorDataCredential:
    """Read the staged application credential."""
    content = json.loads((base / VENDOR_DATA_CREDENTIAL.name).read_text(encoding="utf-8"))
    return vendor_data.credential_from_dict(content)


def _configure_vendor_data(snap: Snap, context: dict) -> str | None:
    """Render the Nova vendor-data fragment from the staged configuration.

    The charm is responsible for atomically staging input.json and, for
    dynamic vendor data, credential.json.  This hook validates the staged
    input again before writing any configuration.

    :return: the revision that was rendered, or None if nothing was applied.
    """
    revision = _get_vendor_data_revision(snap)
    base = snap.paths.common / VENDOR_DATA_DIR
    base.mkdir(parents=True, exist_ok=True)
    base.chmod(0o700)
    if revision is None:
        _clear_vendor_data(snap)
        return None

    try:
        config = vendor_data.deserialize_vendor_data(
            (base / VENDOR_DATA_INPUT.name).read_text(encoding="utf-8")
        )
    except (OSError, vendor_data.VendorDataError) as exc:
        logging.error("Unable to read staged vendor data: %s", exc)
        return None

    if config["revision"] != revision:
        logging.warning(
            "Staged vendor-data revision %s does not match requested %s",
            config["revision"],
            revision,
        )
        return None

    dynamic = config.get("dynamic")
    static = config.get("static")
    dynamic_enabled = dynamic is not None
    static_enabled = static is not None

    credential = None
    ssl_certfile = ""
    if dynamic_enabled:
        try:
            credential = _read_vendor_data_credential(base)
        except (
            OSError,
            ValueError,
            vendor_data.VendorDataError,
        ) as exc:
            logging.error("Unable to read staged vendor-data credential: %s", exc)
            return None

        expected = dynamic.get("ca_fingerprints") or []
        ca_path = snap.paths.common / VENDOR_DATA_CA_FILE
        bundle = ca_path.read_text(encoding="utf-8") if ca_path.exists() else ""
        if not vendor_data.bundle_has_fingerprints(bundle, expected):
            logging.warning(
                "CA bundle does not match the expected vendor-data "
                "fingerprints; keeping the previous configuration"
            )
            return None
        if expected:
            ssl_certfile = str(ca_path)

    targets = ""
    connect_timeout = 0
    read_timeout = 0
    failure_fatal = False
    if dynamic:
        targets = ",".join(f"{name}@{url}" for name, url in sorted(dynamic["targets"].items()))
        connect_timeout = dynamic["connect_timeout"]
        read_timeout = dynamic["read_timeout"]
        failure_fatal = dynamic["failure_fatal"]

    identity = context.get("identity", {})
    region_name = identity.get("keystone_region_name") or identity.get("region_name") or ""
    auth_url = identity.get("auth_url") or ""
    if dynamic_enabled and not auth_url:
        logging.error(
            "Identity auth URL is unavailable; keeping the previous " "vendor-data configuration"
        )
        return None

    enabled = dynamic_enabled or static_enabled
    if dynamic_enabled:
        providers = "StaticJSON, DynamicJSON"
    elif static_enabled:
        providers = "StaticJSON"
    else:
        providers = ""

    render_context = {
        "vendor_data": {
            "enabled": enabled,
            "dynamic_enabled": dynamic_enabled,
            "static_enabled": static_enabled,
            "providers": providers,
            "dynamic_targets": targets,
            "connect_timeout": connect_timeout,
            "read_timeout": read_timeout,
            "failure_fatal": failure_fatal,
            "ssl_certfile": ssl_certfile,
            "jsonfile_path": str(snap.paths.common / VENDOR_DATA_STATIC),
            "auth_url": auth_url,
            "application_credential_id": (credential.credential_id if credential else ""),
            "application_credential_secret": (credential.credential_secret if credential else ""),
            "region_name": region_name,
        }
    }

    if not enabled:
        # Disabled configuration: remove the fragment and static file so
        # Nova runs with no vendor-data settings (spec: use the
        # restart-on-change path for fragment updates and removal).
        (base / VENDOR_DATA_FRAGMENT.name).unlink(missing_ok=True)
        (base / VENDOR_DATA_STATIC.name).unlink(missing_ok=True)
        return revision

    output = _get_template(snap, "nova_vendor_data.conf.j2").render(render_context)
    _write_private_file(base / VENDOR_DATA_FRAGMENT.name, output)

    data = vendor_data.deserialize_static(static["data"]) if static_enabled else {}
    _write_private_file(
        base / VENDOR_DATA_STATIC.name,
        json.dumps(
            data,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ),
    )

    return revision


def _staged_vendor_data_digest(base: Path) -> str:
    """Return a digest of the staged input and credential files.

    This must match the charm-side ``_staged_digest`` in the
    openstack-hypervisor charm exactly (filename, NUL, length, NUL, data),
    otherwise applied-revision detection silently breaks.
    """
    hasher = hashlib.sha256()
    for path in (
        base / VENDOR_DATA_INPUT.name,
        base / VENDOR_DATA_CREDENTIAL.name,
    ):
        try:
            data = path.read_bytes()
        except OSError:
            data = b""
        hasher.update(path.name.encode() + b"\0")
        hasher.update(str(len(data)).encode() + b"\0")
        hasher.update(data)
    return hasher.hexdigest()


def _record_applied_vendor_data(snap: Snap, revision: str) -> None:
    """Record the applied revision once the new configuration is active."""
    base = snap.paths.common / VENDOR_DATA_DIR
    _write_private_file(base / VENDOR_DATA_APPLIED.name, revision)
    _write_private_file(
        base / VENDOR_DATA_APPLIED_DIGEST.name,
        _staged_vendor_data_digest(base),
    )
    (base / VENDOR_DATA_PENDING.name).unlink(missing_ok=True)


def _vendor_data_service_active(snap: Snap) -> bool:
    """Whether nova-compute currently reports active."""
    try:
        return bool(snap.services.list()["nova-compute"].active)
    except Exception:
        return False


def _record_pending_vendor_data(snap: Snap) -> None:
    """Record a rendered vendor-data revision once nova-compute is active.

    snapd applies queued service tasks only after the hook exits, so a
    revision rendered on an earlier hook is recorded here, on a later hook,
    once nova-compute is running with the new configuration (spec: record
    the revision after nova-compute restarts successfully).
    """
    base = snap.paths.common / VENDOR_DATA_DIR
    pending = base / VENDOR_DATA_PENDING.name
    if not pending.exists():
        return
    revision = pending.read_text(encoding="utf-8").strip()
    if not _vendor_data_service_active(snap):
        return
    try:
        config = vendor_data.deserialize_vendor_data(
            (base / VENDOR_DATA_INPUT.name).read_text(encoding="utf-8")
        )
    except (OSError, vendor_data.VendorDataError):
        return
    if config["revision"] != revision:
        # A newer revision was staged since; it supersedes the pending one.
        pending.unlink(missing_ok=True)
        return
    logging.info(
        "nova-compute restarted; recording applied vendor-data revision %s",
        revision,
    )
    _record_applied_vendor_data(snap, revision)


def configure(snap: Snap) -> None:
    """Runs the `configure` hook for the snap.

    This method is invoked when the configure hook is executed by the snapd
    daemon. The `configure` hook is invoked when the user runs a sudo snap
    set openstack-hypervisor.<foo> setting.

    :param snap: the snap reference
    :type snap: Snap
    :return: None
    """
    setup_logging(snap.paths.common / "hooks.log")
    logging.info("Running configure hook")

    _mkdirs(snap)
    _update_default_config(snap)
    _setup_secrets(snap)
    _detect_compute_flavors(snap)

    ovs_socket = ovs_switch_socket(snap)
    switchd_ctl_socket = ovs_switchd_ctl_socket(snap)
    logging.info("Using OVS socket: %s, ctl socket: %s", ovs_socket, switchd_ctl_socket)
    ovs_cli = OVSCli(ovs_socket, switchd_ctl_socket=switchd_ctl_socket)

    context = _get_configure_context(snap)
    exclude_services = _get_exclude_services(context)
    ovs_deferred = not _microovn_ovs_ready(snap)
    _ensure_services_stopped(snap, exclude_services)

    _record_pending_vendor_data(snap)

    applied_vendor_data = None
    with RestartOnChange(
        snap, {**TEMPLATES, **TLS_TEMPLATES, **VENDOR_DATA_FILES}, exclude_services
    ) as restart_on_change:
        _render_templates(snap, context)
        _configure_tls(snap, configure_ovn_tls=not ovs_deferred)
        _configure_webdav_apache(snap, context)
        applied_vendor_data = _configure_vendor_data(snap, context)

    if applied_vendor_data is not None:
        if "nova-compute" in restart_on_change.restarted_services:
            # The restart is queued and snapd applies it after this hook
            # exits; record the revision on a later hook once nova-compute
            # is running with the new configuration.
            _write_private_file(
                snap.paths.common / VENDOR_DATA_PENDING,
                applied_vendor_data,
            )
        else:
            _record_applied_vendor_data(snap, applied_vendor_data)

    ovn_agent = "neutron-ovn-agent"
    if ovn_agent not in exclude_services and ovn_agent not in restart_on_change.restarted_services:
        _ensure_services_started(snap, [ovn_agent])

    if ovs_deferred:
        logging.info(
            "MicroOVN OVSDB socket not present yet, deferring OVS/OVN configuration "
            "until the next configure hook. Install microovn or connect the ovn-chassis plug."
        )
    else:
        try:
            _configure_networking(snap, ovs_cli, context)
        except OVSTimeoutError as e:
            logging.warning(f"Suppressing timeout, expected during a refresh of the snap: {e}")
    _configure_kvm(snap)
    _configure_monitoring_services(snap)
    # A ceph failure must fail the hook, but not before the rest is configured
    ceph_error: CephSecretError | None = None
    try:
        _configure_ceph(snap)
    except CephSecretError as e:
        ceph_error = e
    _configure_masakari_services(snap)
    _configure_sriov_agent_service(
        snap, bool(context.get("network", {}).get("sriov_nic_physical_device_mappings"))
    )
    if ceph_error is not None:
        raise ceph_error


def _get_configure_context(snap: Snap) -> dict:
    context = snap.config.get_options(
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
    ).as_dict()
    context.update(
        {
            "snap_common": str(snap.paths.common),
            "snap_data": str(snap.paths.data),
            "snap": str(snap.paths.snap),
        }
    )
    context = _context_compat(context)
    context.setdefault("compute", {})
    context.setdefault("network", {})
    context.setdefault("identity", {})
    context.setdefault("credentials", {})
    context["compute"]["multipath_enabled"] = (
        context["compute"].get("multipath_forced", False) or _is_multipathd_available()
    )

    cpu_pinning_profile = context["compute"].get("cpu_pinning_profile")
    try:
        if cpu_pinning_profile:
            dedicated_percentage = int(cpu_pinning_profile["dedicated_percentage"])
            requested_cores_percentage = int(cpu_pinning_profile["requested_cores_percentage"])
            allocated_cores = get_cpu_pinning_percent_from_socket(
                service_name=snap.name,
                socket_path=socket_path(snap),
                requested_cores_percentage=requested_cores_percentage,
            )
            cpu_shared_set, allocated_cores = _split_dedicated_cores_by_profile(
                allocated_cores, dedicated_percentage
            )
        else:
            cpu_shared_set, allocated_cores = get_cpu_pinning_from_socket(
                service_name=snap.name,
                socket_path=socket_path(snap),
                cores_requested=0,
            )
    except (SocketCommunicationError, EPAOrchestratorError) as e:
        if "No Isolated CPUs configured" in str(e):
            logging.info("No Isolated CPUs configured, continuing without CPU pinning.")
        else:
            logging.warning(f"Failed to get CPU pinning info from EPA orchestrator: {e}")
        cpu_shared_set, allocated_cores = "", ""

    context["compute"]["allocated_cores"] = allocated_cores
    context["compute"]["cpu_shared_set"] = cpu_shared_set

    if not context.get("identity"):
        context["identity"] = {}
    if not context["identity"].get("keystone-region-name"):
        context["identity"]["keystone-region-name"] = context["identity"].get(
            "region-name", "RegionOne"
        )

    _set_sriov_context(snap, context)
    _set_pci_context(snap, context)

    # Add OVS socket path to network context for template rendering
    context["network"]["ovs_socket_path"] = ovs_switch_socket(snap)
    context["network"].pop("ovn_nb_connection", None)
    context["network"].pop("ovn_sb_connection", None)
    ovn_env_path = snap.paths.data / "microovn" / "ovn-env" / "env" / "ovn.env"
    try:
        ovn_connections = parse_ovn_env(ovn_env_path)
    except OVNEnvError:
        logging.warning(
            "MicroOVN connection data is unavailable or invalid; "
            "neutron-ovn-agent will remain stopped"
        )
    else:
        context["network"]["ovn_nb_connection"] = ovn_connections["OVN_NB_CONNECT"]
        context["network"]["ovn_sb_connection"] = ovn_connections["OVN_SB_CONNECT"]
    _set_nova_metadata_proxy_context(context)

    return context


def _set_nova_metadata_proxy_context(context: dict) -> None:
    """Add parsed Nova metadata upstream fields for HAProxy rendering."""
    network = context.setdefault("network", {})
    proxy_url = network.get("nova_metadata_proxy_url")
    if not proxy_url:
        return

    parsed = parse.urlsplit(proxy_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Invalid Nova metadata proxy URL: {proxy_url}")
    if parsed.username or parsed.password:
        raise ValueError("Nova metadata proxy URL must not include userinfo")

    host = parsed.hostname
    server_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    default_port = 443 if parsed.scheme == "https" else 80
    port = parsed.port or default_port
    host_header = (
        f"{server_host}:{parsed.port}"
        if parsed.port and parsed.port != default_port
        else server_host
    )
    path = parsed.path.rstrip("/")

    network["nova_metadata_proxy_scheme"] = parsed.scheme
    network["nova_metadata_proxy_host"] = host
    network["nova_metadata_proxy_server_host"] = server_host
    network["nova_metadata_proxy_port"] = port
    network["nova_metadata_proxy_host_header"] = host_header
    network["nova_metadata_proxy_path"] = path
    network["nova_metadata_proxy_ssl"] = parsed.scheme == "https"


def _get_exclude_services(context: dict) -> list[str]:
    """Get services to stop based on their configuration.

    Returns a list of services that should be stopped because they are:
    - Missing required configuration
    - Not enabled by configuration

    Args:
        context: The configuration context dictionary.

    Returns:
        List of service names to exclude.
    """
    exclude_services: list[str] = _services_not_ready(context)
    exclude_services.extend(_services_not_enabled_by_config(context))

    logging.warning(f"{exclude_services} are missing required config, stopping")
    return exclude_services


def _set_pci_context(snap: Snap, context: dict) -> None:
    pci_device_specs = context.get("compute", {}).get("pci_device_specs") or []
    pci_excluded_devices = context.get("compute", {}).get("pci_excluded_devices") or []
    if isinstance(pci_device_specs, str):
        pci_device_specs = json.loads(pci_device_specs) or []
    if isinstance(pci_excluded_devices, str):
        pci_excluded_devices = json.loads(pci_excluded_devices) or []

    # Replace whitelisted PFs with its VFs. The Sunbeam interactive menu lets users pick
    # individual PFs, however Nova no longer allows a PF *and* its VFs to be whitelisted:
    # https://github.com/openstack/nova/blob/2010536d12b684a425ff00068da4317b4efd4951/doc/source/admin/pci-passthrough.rst?plain=1#L58-L61
    # At the same time, Nova picks child VFs implicitly only when specifying a PF by name
    # (deprecated) or PCI address but not when the vendor/product id is passed.
    process_whitelisted_sriov_pfs(snap, pci_device_specs, pci_excluded_devices)
    pci_device_specs = pci.apply_exclusion_list(pci_device_specs, pci_excluded_devices)
    _set_config_context(context, "compute", "pci_device_specs", _to_json_list(pci_device_specs))
    pci_aliases = context.get("compute", {}).get("pci_aliases")
    _set_config_context(context, "compute", "pci_aliases", _to_json_list(pci_aliases))


def _render_templates(snap: Snap, context: dict) -> None:
    """Render configuration templates.

    Renders all templates defined in TEMPLATES to their respective config files.

    Args:
        snap: The snap reference.
        context: The configuration context dictionary.
    """
    for config_file, template in TEMPLATES.items():
        tpl_name = template.get("template")
        if tpl_name is None:
            continue
        template = _get_template(snap, tpl_name)
        user = getattr(config_file, "_owner", None)
        group = getattr(config_file, "_group", None)
        # get user and group before config_file is converted to Path
        config_file = snap.paths.common / config_file
        logging.info(f"Rendering {config_file}")
        try:
            output = template.render(context)
            config_file.touch(DEFAULT_PERMS)
            if user is not None or group is not None:
                logging.debug(
                    "Setting ownership of %s to user: %s, group: %s",
                    config_file,
                    user,
                    group,
                )
                shutil.chown(config_file, user=user, group=group)
            config_file.write_text(output)
            config_file.chmod(DEFAULT_PERMS)
        except Exception:  # noqa
            logging.exception(
                "An error occurred when attempting to render the configuration file: %s",
                config_file,
            )
            raise
