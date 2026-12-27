from __future__ import annotations

import io
import json
import os
import stat
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from ratatosk import egress_check
from ratatosk.protocol import PROTOCOL_VERSION


ROOT = Path(__file__).resolve().parents[1]


class DeploymentBoundaryTests(unittest.TestCase):
    def test_terminal_identity_is_utf8_and_keeps_operational_fields(self) -> None:
        # The frame rules live only in PROTOCOL.md. SPEC.md holds the marker's byte budgets and
        # option contract, and PATTERN.md its look. IDENTITY.md is gone, and nothing ships it.
        self.assertFalse((ROOT / "docs/IDENTITY.md").exists())
        protocol = (ROOT / "docs/PROTOCOL.md").read_bytes().decode("utf-8")
        spec = (ROOT / "docs/SPEC.md").read_bytes().decode("utf-8")
        pattern = (ROOT / "docs/PATTERN.md").read_bytes().decode("utf-8")
        for name in ("README.md", "docs/PROTOCOL.md", "docs/SPEC.md", "docs/PATTERN.md", "docs/PROVISIONING.md"):
            with self.subTest(document=name):
                self.assertNotIn("IDENTITY.md", (ROOT / name).read_text(encoding="utf-8"))
        self.assertIn("┌─ Ratatosk routed ∙ 2026-09-02 08:17:33 CEST (06:17:33 UTC)", protocol)
        self.assertIn("┌─ Ratatosk checked ∙ 2026-09-02 08:17:33 CEST (06:17:33 UTC)", protocol)
        self.assertIn("└──» reviews @ host-a | issue: REV-422 | needs:", protocol)
        self.assertIn("├─»» reviews @ host-a | issue: REV-1026 | needs:", protocol)
        self.assertIn("├──» owner | issue: REV-422", protocol)
        self.assertIn("`<recipient> | issue: <ID> | needs: <next action>`", protocol)
        self.assertIn("`<date> <time> <zone> (<time> UTC)`", protocol)
        self.assertNotIn("| due:", protocol)
        self.assertIn("└── no onward routes ─┐", protocol)
        self.assertIn("└──» pending: REV-422 ─┐", spec)
        self.assertIn("108 UTF-8 bytes", spec)
        self.assertIn("80-byte body budget", spec)
        for option in ("`@ratatosk_state`", "`@ratatosk_count`", "`@ratatosk_id_1` … `@ratatosk_id_24`"):
            self.assertIn(f"| {option} |", spec)
        self.assertIn("└──» pending: REV-422 ─┐", pattern)
        self.assertIn("[─ UI-754, UI-760 ──┴──» pending:", pattern)
        self.assertIn("└── no pending routes ─┐", pattern)
        for text in (spec, pattern):
            self.assertNotIn("\x1b", text)
        self.assertIn(f"Protocol version: `{PROTOCOL_VERSION}`", protocol)
        self.assertIn("Linear GraphQL `issueAddLabel`", spec)
        self.assertIn("`ratatoskctl receipt` is a pure formatter", spec)
        self.assertIn("ratatoskctl route", protocol)
        self.assertNotIn("\x1b", protocol)

    def test_reader_profile_keeps_tmux_socket_namespace_visible(self) -> None:
        unit = (ROOT / "deploy/systemd/ratatosk-reader@.service").read_text(encoding="utf-8")
        self.assertNotIn("PrivateTmp=", unit)
        self.assertIn("RestrictAddressFamilies=AF_UNIX", unit)
        self.assertNotIn("ReadWritePaths=", unit)
        self.assertIn("User=65534", unit)
        self.assertIn("Group=65534", unit)
        self.assertIn("--config /etc/ratatosk/readers/%i.json --all", unit)
        self.assertIn(
            "ReadOnlyPaths=/run/ratatosk/relay/%i /etc/ratatosk/readers/%i.json",
            unit,
        )

        profile = (
            ROOT
            / "deploy/systemd/ratatosk-reader@operator.service.d/10-profile.conf.example"
        ).read_text(encoding="utf-8")
        self.assertIn("User=operator", profile)
        self.assertIn("Group=operator", profile)
        self.assertIn(
            "ReadWritePaths=\nReadWritePaths=/home/operator/.local/state/ratatosk",
            profile,
        )
        self.assertNotIn("%h", profile)

        path_unit = (ROOT / "deploy/systemd/ratatosk-reader@.path").read_text(
            encoding="utf-8"
        )
        self.assertIn("PathChanged=/run/ratatosk/relay/%i", path_unit)
        self.assertNotIn("/%i.json", path_unit)

        tmpfiles = (ROOT / "deploy/tmpfiles/ratatosk.conf").read_text(encoding="utf-8")
        profile_tmpfiles = (
            ROOT / "deploy/tmpfiles/ratatosk-reader-operator.conf.example"
        ).read_text(encoding="utf-8")
        self.assertIn("/run/ratatosk/relay 0711 root ratatosk", tmpfiles)
        self.assertIn("/run/ratatosk/relay/operator 0730 root ratatosk", profile_tmpfiles)
        self.assertIn("u:operator:r-x,d:u:operator:r--", profile_tmpfiles)

        pattern = (ROOT / "docs/PATTERN.md").read_text(encoding="utf-8")
        provisioning = (ROOT / "docs/PROVISIONING.md").read_text(encoding="utf-8")
        for documentation in (pattern, provisioning):
            normalized_documentation = " ".join(documentation.split())
            self.assertIn("ReadWritePaths=", documentation)
            self.assertIn("manager expands", normalized_documentation)
        self.assertIn("ReadWritePaths=/home/operator/.local/state/ratatosk", pattern)
        self.assertIn("ReadWritePaths=/home/operator/.local/state/ratatosk", provisioning)
        self.assertIn(
            "/etc/systemd/system/ratatosk-reader@operator.service.d/10-profile.conf",
            provisioning,
        )
        self.assertIn("systemctl daemon-reload", provisioning)
        # The schema-2 reader migration retired with 2.0.0; its ACL reset left the checklist.
        self.assertNotIn("setfacl -b -k /run/ratatosk/relay", provisioning)
        self.assertIn("systemctl enable --now", provisioning)
        self.assertIn(
            "Never leave an installed file with an `.example` suffix",
            " ".join(provisioning.split()),
        )
        self.assertIn("bounded journal events", pattern)

        timer = (ROOT / "deploy/systemd/ratatosk-reader@.timer").read_text(
            encoding="utf-8"
        )
        self.assertIn("OnUnitActiveSec=60s", timer)
        self.assertIn("Unit=ratatosk-reader@%i.service", timer)
        self.assertIn("ratatosk-reader@operator.path ratatosk-reader@operator.timer", provisioning)
        for documentation in (pattern, provisioning):
            self.assertIn("#{@ratatosk_pending}", documentation)
            self.assertIn("align=absolute-centre", documentation)
            self.assertIn("#{E:status-left}", documentation)
            self.assertIn("#{E:status-right}", documentation)
            self.assertIn("Never unset only", documentation)
            self.assertIn("session array", documentation)
            self.assertNotIn("#{@ratatosk_reviews}", documentation)
            self.assertNotIn("tmux display-message", documentation)
        self.assertIn(
            "set-option -t =<exact-session>: @ratatosk_pending <bounded marker>",
            provisioning,
        )
        self.assertIn(
            "set-option -t =reviews: @ratatosk_pending <bounded marker>",
            pattern,
        )
        self.assertIn(
            "set-option -t =reviews: 'status-format[0]'",
            provisioning,
        )

    def test_watcher_has_no_ip_egress_and_uses_only_the_unix_proxy(self) -> None:
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(
            "one read-only Linear API key per host",
            " ".join(readme.split()),
        )
        self.assertIn("scoped to your configured Linear teams", " ".join(readme.split()))
        self.assertNotIn("credential per served team", readme)

        unit = (ROOT / "deploy/systemd/ratatosk.service").read_text(encoding="utf-8")
        self.assertIn("IPAddressDeny=any", unit)
        self.assertNotIn("IPAddressAllow=", unit)
        self.assertIn("RestrictAddressFamilies=AF_UNIX\n", unit)
        self.assertIn("Environment=NO_PROXY=", unit)
        self.assertIn("BindsTo=ratatosk-egress-firewall.service", unit)
        self.assertNotIn("BindsTo=ratatosk-egress-proxy", unit)
        self.assertIn("Requires=ratatosk-egress-proxy.socket", unit)

        rules = (ROOT / "deploy/nftables/ratatosk-egress.nft").read_text(encoding="utf-8")
        self.assertNotIn("tcp dport", rules)
        self.assertIn('meta skuid "ratatosk" reject', rules)

        proxy_unit = (ROOT / "deploy/systemd/ratatosk-egress-proxy.service").read_text(
            encoding="utf-8"
        )
        self.assertIn("User=ratatosk-egress", proxy_unit)
        self.assertIn("Requires=ratatosk-egress-proxy.socket", proxy_unit)
        self.assertIn("Restart=on-failure", proxy_unit)
        self.assertIn("SocketBindDeny=any", proxy_unit)

        socket_unit = (ROOT / "deploy/systemd/ratatosk-egress-proxy.socket").read_text(
            encoding="utf-8"
        )
        self.assertIn("ListenStream=/run/ratatosk-egress/proxy.sock", socket_unit)
        self.assertIn("SocketGroup=ratatosk", socket_unit)
        self.assertIn("SocketMode=0660", socket_unit)
        self.assertIn("Service=ratatosk-egress-proxy.service", socket_unit)

    def test_proxy_crash_keeps_watcher_and_activation_socket_recoverable(self) -> None:
        watcher = (ROOT / "deploy/systemd/ratatosk.service").read_text(encoding="utf-8")
        proxy = (ROOT / "deploy/systemd/ratatosk-egress-proxy.service").read_text(
            encoding="utf-8"
        )
        activation = (ROOT / "deploy/systemd/ratatosk-egress-proxy.socket").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("BindsTo=ratatosk-egress-proxy.service", watcher)
        self.assertIn("Requires=ratatosk-egress-proxy.socket", watcher)
        self.assertIn("Restart=on-failure", proxy)
        self.assertIn("Accept=no", activation)
        self.assertIn("RemoveOnStop=yes", activation)

    def test_provisioning_requires_egress_denial_before_first_start(self) -> None:
        checklist = (ROOT / "docs/PROVISIONING.md").read_text(encoding="utf-8")
        normalized = " ".join(checklist.split())
        self.assertIn("before the watcher's first start", checklist)
        self.assertIn("ratatosk.egress_check", checklist)
        # 2.0.0 retired the schema-migration notes; 1.9.2 is the migration release that carries them.
        self.assertNotIn("## Schema migration", checklist)
        self.assertNotIn("#upgrade-from-shared-labels", checklist)
        self.assertNotIn("Reader configuration schema 2 replaces schema 1", checklist)
        self.assertIn("`removed_files`", checklist)
        self.assertIn(
            "systemctl kill --kill-whom=main --signal=KILL "
            "ratatosk-egress-proxy.service",
            checklist,
        )
        self.assertIn(
            "Do not install or expose a Linear credential until both checks pass",
            normalized,
        )

    def test_documented_policy_permissions_allow_the_watcher_acceptance_command(self) -> None:
        checklist = (ROOT / "docs/PROVISIONING.md").read_text(encoding="utf-8")
        self.assertIn(
            "egress-proxy.example.json` as `/etc/ratatosk/egress-proxy.json`, "
            "`root:root 0644`",
            " ".join(checklist.split()),
        )

        # Distinct service UIDs and primary groups both select the POSIX "other"
        # read bit on the root-owned policy; no shared group is assumed.
        mode = 0o644
        root_uid, root_gid = 0, 0
        self.assertFalse(mode & (stat.S_IWGRP | stat.S_IWOTH))
        for service_uid, primary_gid in ((61001, 61001), (61002, 61002)):
            self.assertNotEqual(service_uid, root_uid)
            self.assertNotEqual(primary_gid, root_gid)
            self.assertTrue(mode & stat.S_IROTH)

        with tempfile.TemporaryDirectory() as temporary:
            policy = Path(temporary) / "egress-proxy.json"
            policy.write_text(
                json.dumps(
                    {
                        "schema_version": 2,
                        "socket_path": "/run/ratatosk-egress/proxy.sock",
                        "expected_client_user": "ratatosk",
                        "allowed_host": "api.linear.app",
                        "allowed_port": 443,
                        "connect_timeout_seconds": 15,
                        "idle_timeout_seconds": 30,
                        "max_header_bytes": 8192,
                        "max_client_hello_bytes": 32768,
                        "max_tunnel_bytes": 1048576,
                    }
                ),
                encoding="utf-8",
            )
            policy.chmod(mode)
            actual = os.stat(policy)
            root_owned = SimpleNamespace(
                st_mode=actual.st_mode,
                st_nlink=actual.st_nlink,
                st_uid=0,
                st_size=actual.st_size,
            )
            account = SimpleNamespace(pw_uid=61001)
            with (
                mock.patch("ratatosk.common.os.fstat", return_value=root_owned),
                mock.patch("ratatosk.egress_proxy.pwd.getpwnam", return_value=account),
                mock.patch("ratatosk.egress_check.check", return_value=True) as check,
                redirect_stdout(io.StringIO()),
            ):
                result = egress_check.main(
                    ["--config", str(policy), "--expected-user", "ratatosk"]
                )
            self.assertEqual(result, 0)
            check.assert_called_once()
            loaded_policy, expected_user = check.call_args.args
            self.assertEqual(loaded_policy.expected_client_uid, 61001)
            self.assertEqual(expected_user, "ratatosk")


if __name__ == "__main__":
    unittest.main()
