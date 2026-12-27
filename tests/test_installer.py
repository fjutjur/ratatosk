from __future__ import annotations

import hashlib
import io
import json
import stat
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from ratatosk import installer
from ratatosk.common import ConfigError
from ratatosk.installer import apply_plan, build_plan, doctor, load_install_manifest, main
from ratatosk.protocol import (
    PROTOCOL_INSTALL_PATH,
    PROTOCOL_VERSION,
    parse_receipt_request,
    protocol_bytes,
)


ROOT = Path(__file__).resolve().parents[1]
TEAM_ID = "11111111-1111-4111-8111-111111111111"


class InstallerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.base = Path(self.temporary.name)
        self.target = self.base / "target"
        self.target.mkdir()
        self.credential = self.base / "credential"
        self.credential.write_text("LINEAR_SECRET_MUST_NOT_APPEAR\n", encoding="ascii")
        self.credential.chmod(0o600)
        self.manifest = self.base / "host.json"
        self.value = {
            "schema_version": 2,
            "platform": "systemd-linux",
            "credential_source_path": str(self.credential),
            "linear_endpoint": "https://api.linear.app/graphql",
            "authorization_scheme": "api_key",
            "team_ids": [TEAM_ID],
            "label_prefix": "awaiting:",
            "route_host": "host-a",
            "snapshot_issue_limit": 50,
            "poll_interval_seconds": 120,
            "request_timeout_seconds": 15,
            "response_max_bytes": 1048576,
            "state_max_bytes": 262144,
            "relay_max_bytes": 16384,
            "receipt_max_bytes": 1024,
            "reader_profiles": [
                {
                    "id": "operator",
                    "user": "operator",
                    "group": "operator",
                    "home": "/home/operator",
                    "tmux": {
                        "binary": "/usr/bin/tmux",
                        "socket_name": None,
                        "socket_directory": None,
                        "timeout_seconds": 5,
                    },
                    "lanes": [
                        {
                            "id": "reviews",
                            "issue_limit": 25,
                            "delivery": {"type": "tmux", "session": "reviews"},
                        }
                    ],
                }
            ],
        }
        self._write_manifest()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _write_manifest(self) -> None:
        self.manifest.write_text(json.dumps(self.value), encoding="utf-8")
        self.manifest.chmod(0o600)

    def test_manifest_renders_one_host_watcher_and_reader_profile(self) -> None:
        manifest = load_install_manifest(self.manifest)
        self.assertEqual(manifest.team_ids, (TEAM_ID,))
        self.assertEqual(manifest.reader_profiles[0].user, "operator")
        plan = build_plan(self.manifest, self.target)
        paths = {item["path"] for item in plan["files"]}
        self.assertIn("/etc/ratatosk/watcher.json", paths)
        self.assertIn("/etc/ratatosk/readers/operator.json", paths)
        self.assertIn(
            "/etc/systemd/system/ratatosk-reader@operator.service.d/10-profile.conf",
            paths,
        )
        self.assertEqual(plan["summary"]["create"], len(plan["files"]))
        self.assertTrue(plan["tmux_sessions_are_declared_not_discovered"])
        self.assertEqual(plan["protocol_version"], PROTOCOL_VERSION)
        self.assertEqual(plan["protocol_path"], str(PROTOCOL_INSTALL_PATH))
        protocol_file = next(
            item for item in plan["files"] if item["path"] == str(PROTOCOL_INSTALL_PATH)
        )
        self.assertEqual(
            protocol_file["sha256"],
            hashlib.sha256(protocol_bytes()).hexdigest(),
        )

    def test_manifest_renders_one_endpoint_only_watcher_schema(self) -> None:
        watcher = installer._watcher_config(load_install_manifest(self.manifest))

        self.assertEqual(watcher["schema_version"], 8)
        self.assertEqual(watcher["route_host"], "host-a")
        self.assertNotIn("accept_legacy_labels", watcher)
        self.assertEqual(
            watcher["lanes"],
            [
                {
                    "id": "reviews",
                    "relay_paths": ["/run/ratatosk/relay/operator/reviews.json"],
                    "issue_limit": 25,
                }
            ],
        )
        self.assertIsNone(watcher["diagnostics"])
        self.assertEqual(build_plan(self.manifest, self.target)["shared_lanes"], {})

    def test_retired_manifests_are_refused_with_the_migration_release(self) -> None:
        current = dict(self.value)
        self.value = {key: value for key, value in current.items() if key != "route_host"}
        self.value["schema_version"] = 1
        self._write_manifest()
        with self.assertRaisesRegex(ConfigError, r"schema 1 is retired; .*Ratatosk 1\.9\.2"):
            load_install_manifest(self.manifest)

        # A host that already reads endpoint labels only drops the key. A host that
        # still reads shared labels is told to migrate first.
        for legacy, message in (
            (False, r"accept_legacy_labels is retired; remove the key from the manifest\Z"),
            (True, r"still reads shared labels; migrate .* with Ratatosk 1\.9\.2 first"),
            ("false", r"still reads shared labels; migrate .* with Ratatosk 1\.9\.2 first"),
        ):
            with self.subTest(accept_legacy_labels=legacy):
                self.value = {**current, "accept_legacy_labels": legacy}
                self._write_manifest()
                with self.assertRaisesRegex(ConfigError, message):
                    load_install_manifest(self.manifest)

        self.value = {key: value for key, value in current.items() if key != "route_host"}
        self._write_manifest()
        with self.assertRaises(ConfigError):
            load_install_manifest(self.manifest)

        for version in (0, 3, True, "2", None):
            with self.subTest(schema_version=version):
                self.value = {**current, "schema_version": version}
                self._write_manifest()
                with self.assertRaisesRegex(ConfigError, "schema version is unsupported"):
                    load_install_manifest(self.manifest)

        output = io.StringIO()
        self.value = {**current, "accept_legacy_labels": False}
        self._write_manifest()
        with redirect_stdout(output):
            self.assertEqual(
                main(["plan", "--config", str(self.manifest), "--root", str(self.target), "--json"]), 2
            )
        self.assertIn("accept_legacy_labels is retired", json.loads(output.getvalue())["error"])

    def test_manifest_names_the_hosts_display_zone(self) -> None:
        self.assertEqual(load_install_manifest(self.manifest).display_time_zone, "UTC")

        self.value["display_time_zone"] = "Europe/Oslo"
        self._write_manifest()
        manifest = load_install_manifest(self.manifest)
        self.assertEqual(manifest.display_time_zone, "Europe/Oslo")
        artifacts = {str(a.path): a for a in installer.render_artifacts(manifest)}
        self.assertEqual(
            json.loads(artifacts["/etc/ratatosk/host.json"].content)["display_time_zone"], "Europe/Oslo"
        )

        for zone in ("Mars/Olympus_Mons", "CEST", "../etc/passwd", "", 1, None):
            with self.subTest(zone=zone):
                self.value["display_time_zone"] = zone
                self._write_manifest()
                with self.assertRaises(ConfigError):
                    load_install_manifest(self.manifest)

    def _reader_config(self) -> dict[str, object]:
        manifest = load_install_manifest(self.manifest)
        artifacts = {str(a.path): a for a in installer.render_artifacts(manifest)}
        return json.loads(artifacts["/etc/ratatosk/readers/operator.json"].content)

    def test_heartbeat_bound_defaults_to_three_polls_in_every_reader_config(self) -> None:
        # the reader and the start scan read the bound from the reader config.
        self.assertEqual(self._reader_config()["heartbeat_max_age_seconds"], 360)
        self.value["poll_interval_seconds"] = 300
        self._write_manifest()
        self.assertEqual(self._reader_config()["heartbeat_max_age_seconds"], 900)
        watcher = installer._watcher_config(load_install_manifest(self.manifest))
        self.assertNotIn("heartbeat_max_age_seconds", watcher)

    def test_manifest_names_a_bounded_heartbeat_max_age(self) -> None:
        for bound in (240, 1800, 86400):
            with self.subTest(bound=bound):
                self.value["heartbeat_max_age_seconds"] = bound
                self._write_manifest()
                self.assertEqual(self._reader_config()["heartbeat_max_age_seconds"], bound)
        # Below two polls a healthy watcher would look stale between polls.
        for bound in (239, 86401, 0, None, True, "600", 600.5):
            with self.subTest(bound=bound):
                self.value["heartbeat_max_age_seconds"] = bound
                self._write_manifest()
                with self.assertRaises(ConfigError):
                    load_install_manifest(self.manifest)

    def test_published_schema_lists_the_heartbeat_bound(self) -> None:
        schema = json.loads((ROOT / "docs/install-manifest-v2.schema.json").read_text(encoding="utf-8"))
        bound = schema["properties"]["heartbeat_max_age_seconds"]
        self.assertEqual((bound["type"], bound["minimum"], bound["maximum"]), ("integer", 120, 86400))
        self.assertNotIn("heartbeat_max_age_seconds", schema["required"])

    def test_manifest_renders_an_exact_optional_diagnostics_destination(self) -> None:
        self.value["diagnostics"] = {
            "id": "operator-diagnostics",
            "profile": "operator",
            "issue_limit": 10,
            "delivery": {"type": "tmux", "session": "ratatosk-ops"},
        }
        self._write_manifest()

        manifest = load_install_manifest(self.manifest)
        watcher = installer._watcher_config(manifest)
        reader = installer._reader_config(manifest, manifest.reader_profiles[0])

        self.assertEqual(watcher["schema_version"], 8)
        self.assertEqual(
            watcher["diagnostics"],
            {
                "id": "operator-diagnostics",
                "relay_path": (
                    "/run/ratatosk/relay/operator/operator-diagnostics.json"
                ),
                "issue_limit": 10,
            },
        )
        self.assertEqual(
            reader["lanes"]["operator-diagnostics"]["delivery"],
            {"type": "tmux", "session": "ratatosk-ops"},
        )

    def test_diagnostics_reject_unknown_profile_route_collision_and_tmux_reuse(self) -> None:
        cases = (
            {
                "id": "operator-diagnostics",
                "profile": "missing",
                "issue_limit": 10,
                "delivery": {"type": "tmux", "session": "ratatosk-ops"},
            },
            {
                "id": "reviews",
                "profile": "operator",
                "issue_limit": 10,
                "delivery": {"type": "tmux", "session": "ratatosk-ops"},
            },
            {
                "id": "operator-diagnostics",
                "profile": "operator",
                "issue_limit": 10,
                "delivery": {"type": "tmux", "session": "reviews"},
            },
        )
        for diagnostics in cases:
            with self.subTest(diagnostics=diagnostics):
                self.value["diagnostics"] = diagnostics
                self._write_manifest()
                with self.assertRaises(ConfigError):
                    load_install_manifest(self.manifest)

    def test_partial_or_shared_service_account_fails_closed(self) -> None:
        account = mock.Mock(
            pw_uid=991,
            pw_gid=991,
            pw_dir="/nonexistent",
            pw_shell="/usr/sbin/nologin",
        )
        empty_group = mock.Mock(gr_gid=991, gr_mem=[])
        shared_group = mock.Mock(gr_gid=991, gr_mem=["operator"])
        with (
            mock.patch.object(installer.pwd, "getpwnam", side_effect=KeyError),
            mock.patch.object(installer.grp, "getgrnam", return_value=empty_group),
        ):
            self.assertEqual(
                installer._service_account_state("ratatosk")["status"],
                "mismatch",
            )
        with (
            mock.patch.object(installer.pwd, "getpwnam", return_value=account),
            mock.patch.object(installer.grp, "getgrnam", return_value=shared_group),
        ):
            self.assertEqual(
                installer._service_account_state("ratatosk")["status"],
                "mismatch",
            )

    def test_credential_source_requires_a_root_controlled_path(self) -> None:
        credential = Path("/etc/ratatosk/credentials/linear-readonly")
        regular = mock.Mock(
            st_mode=stat.S_IFREG | 0o400,
            st_nlink=1,
            st_uid=0,
            st_gid=0,
        )
        directory = mock.Mock(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
        writable_directory = mock.Mock(st_mode=stat.S_IFDIR | 0o775, st_uid=0)

        def controlled(path: Path) -> object:
            return regular if path == credential else directory

        with mock.patch.object(Path, "lstat", autospec=True, side_effect=controlled):
            self.assertTrue(installer._credential_source_ok(credential))

        def writable_parent(path: Path) -> object:
            if path == credential:
                return regular
            if path == credential.parent:
                return writable_directory
            return directory

        with mock.patch.object(Path, "lstat", autospec=True, side_effect=writable_parent):
            self.assertFalse(installer._credential_source_ok(credential))

    def test_manifest_rejects_secret_fields_unsafe_paths_and_duplicate_lanes(self) -> None:
        cases: list[tuple[str, object]] = []
        with_secret = dict(self.value)
        with_secret["linear_api_key"] = "secret"
        cases.append(("secret field", with_secret))

        unsafe_path = json.loads(json.dumps(self.value))
        unsafe_path["reader_profiles"][0]["home"] = "/home/operator\nBad=1"
        cases.append(("unsafe path", unsafe_path))

        twice_in_profile = json.loads(json.dumps(self.value))
        repeated = json.loads(json.dumps(twice_in_profile["reader_profiles"][0]["lanes"][0]))
        repeated["delivery"]["session"] = "other"
        twice_in_profile["reader_profiles"][0]["lanes"].append(repeated)
        cases.append(("lane twice in one profile", twice_in_profile))

        for name, value in cases:
            with self.subTest(name=name):
                self.value = value
                self._write_manifest()
                with self.assertRaises(ConfigError):
                    load_install_manifest(self.manifest)

    def _shared_lane_manifest(self) -> None:
        """ENG-60: one team inbox (lane) granted to two Unix users."""
        second_profile = json.loads(json.dumps(self.value["reader_profiles"][0]))
        second_profile.update(
            {"id": "second", "user": "second", "group": "second", "home": "/home/second"}
        )
        self.value["reader_profiles"].append(second_profile)
        self.value["reader_profiles"][0]["lanes"].append(
            {
                "id": "approvals",
                "issue_limit": 25,
                "delivery": {"type": "tmux", "session": "approvals"},
            }
        )
        self._write_manifest()

    def test_root_may_grant_one_lane_to_several_unix_users(self) -> None:
        self._shared_lane_manifest()
        manifest = load_install_manifest(self.manifest)
        watcher = installer._watcher_config(manifest)
        self.assertEqual(watcher["schema_version"], 8)
        self.assertEqual(
            watcher["lanes"],
            [
                {
                    "id": "reviews",
                    "relay_paths": [
                        "/run/ratatosk/relay/operator/reviews.json",
                        "/run/ratatosk/relay/second/reviews.json",
                    ],
                    "issue_limit": 25,
                },
                {
                    "id": "approvals",
                    "relay_paths": ["/run/ratatosk/relay/operator/approvals.json"],
                    "issue_limit": 25,
                },
            ],
        )
        # Each user keeps a private relay copy and receipt; the registry lists the team once.
        readers = {
            profile.id: installer._reader_config(manifest, profile)
            for profile in manifest.reader_profiles
        }
        self.assertEqual(
            readers["second"]["lanes"]["reviews"]["relay_path"],
            "/run/ratatosk/relay/second/reviews.json",
        )
        self.assertEqual(
            readers["second"]["lanes"]["reviews"]["receipt_path"],
            "/home/second/.local/state/ratatosk/reviews.json",
        )
        self.assertEqual(installer.host_endpoints(manifest), ["approvals@host-a", "reviews@host-a"])

        plan = build_plan(self.manifest, self.target)
        self.assertEqual(plan["shared_lanes"], {"reviews": ["operator", "second"]})
        self.assertEqual(doctor(self.manifest, self.target)["shared_lanes"], plan["shared_lanes"])
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(main(["validate", "--config", str(self.manifest), "--json"]), 0)
        self.assertEqual(json.loads(output.getvalue())["shared_lanes"], plan["shared_lanes"])

    def test_shared_lane_issue_limits_must_match(self) -> None:
        self._shared_lane_manifest()
        self.value["reader_profiles"][1]["lanes"][0]["issue_limit"] = 10
        self._write_manifest()
        with self.assertRaisesRegex(ConfigError, "shared lane reviews issue limits must match"):
            load_install_manifest(self.manifest)

    def test_manifest_marks_lanes_unringable_and_requires_shared_lanes_to_agree(self) -> None:
        manifest = load_install_manifest(self.manifest)
        self.assertTrue(manifest.reader_profiles[0].lanes[0].ringable)
        artifacts = {str(a.path): a for a in installer.render_artifacts(manifest)}
        self.assertEqual(
            json.loads(artifacts["/etc/ratatosk/host.json"].content)["unringable_endpoints"], []
        )

        watcher_before = artifacts["/etc/ratatosk/watcher.json"].content
        reader_before = artifacts["/etc/ratatosk/readers/operator.json"].content
        self.value["reader_profiles"][0]["lanes"][0]["ringable"] = False
        self._write_manifest()
        manifest = load_install_manifest(self.manifest)
        self.assertFalse(manifest.reader_profiles[0].lanes[0].ringable)
        artifacts = {str(a.path): a for a in installer.render_artifacts(manifest)}
        self.assertEqual(
            json.loads(artifacts["/etc/ratatosk/host.json"].content)["unringable_endpoints"],
            ["reviews@host-a"],
        )
        # Ringability is agent-side metadata only; watcher and reader configs do not change.
        self.assertEqual(artifacts["/etc/ratatosk/watcher.json"].content, watcher_before)
        self.assertEqual(artifacts["/etc/ratatosk/readers/operator.json"].content, reader_before)

        for bad in (None, 0, 1, "false", []):
            with self.subTest(ringable=bad):
                self.value["reader_profiles"][0]["lanes"][0]["ringable"] = bad
                self._write_manifest()
                with self.assertRaisesRegex(ConfigError, "ringable must be a boolean"):
                    load_install_manifest(self.manifest)

        self._shared_lane_manifest()
        self.value["reader_profiles"][0]["lanes"][0]["ringable"] = False
        self.value["reader_profiles"][1]["lanes"][0]["ringable"] = False
        self._write_manifest()
        self.assertEqual(
            installer.host_unringable_endpoints(load_install_manifest(self.manifest)),
            ["reviews@host-a"],
        )
        self.value["reader_profiles"][1]["lanes"][0]["ringable"] = True
        self._write_manifest()
        with self.assertRaisesRegex(ConfigError, "shared lane reviews ringable settings must match"):
            load_install_manifest(self.manifest)

    def test_tmux_routes_require_a_connection_and_unique_exact_targets(self) -> None:
        self.value["reader_profiles"][0]["tmux"] = None
        self._write_manifest()
        with self.assertRaisesRegex(ConfigError, "requires a tmux connection"):
            load_install_manifest(self.manifest)

        self.value["reader_profiles"][0]["tmux"] = {
            "binary": "/usr/bin/tmux",
            "socket_name": None,
            "socket_directory": None,
            "timeout_seconds": 5,
        }
        self.value["reader_profiles"][0]["lanes"].append(
            {
                "id": "approvals",
                "issue_limit": 25,
                "delivery": {"type": "tmux", "session": "reviews"},
            }
        )
        self._write_manifest()
        with self.assertRaisesRegex(ConfigError, "tmux delivery targets must be unique"):
            load_install_manifest(self.manifest)

    def test_same_session_name_is_valid_for_different_unix_users(self) -> None:
        second_profile = json.loads(json.dumps(self.value["reader_profiles"][0]))
        second_profile["id"] = "second"
        second_profile["user"] = "second"
        second_profile["group"] = "second"
        second_profile["home"] = "/home/second"
        second_profile["lanes"][0]["id"] = "approvals"
        self.value["reader_profiles"].append(second_profile)
        self._write_manifest()
        manifest = load_install_manifest(self.manifest)
        self.assertEqual(len(manifest.reader_profiles), 2)

    def test_log_delivery_must_stay_inside_reader_writable_root(self) -> None:
        self.value["reader_profiles"][0]["tmux"] = None
        self.value["reader_profiles"][0]["lanes"][0]["delivery"] = {
            "type": "log",
            "path": "/var/log/ratatosk/reviews.log",
            "expected_mode": "0600",
            "max_bytes": 4096,
        }
        self._write_manifest()
        with self.assertRaisesRegex(ConfigError, "outside the reader writable root"):
            load_install_manifest(self.manifest)

    def test_plan_is_read_only_and_never_reads_the_credential(self) -> None:
        before = sorted(path.relative_to(self.target) for path in self.target.rglob("*"))
        plan = build_plan(self.manifest, self.target)
        after = sorted(path.relative_to(self.target) for path in self.target.rglob("*"))
        self.assertEqual(before, after)
        serialized = json.dumps(plan)
        self.assertNotIn("LINEAR_SECRET_MUST_NOT_APPEAR", serialized)
        commands = json.dumps(plan["activation_actions"])
        for forbidden in ("capture-pane", "show-options", "list-sessions", "send-keys"):
            self.assertNotIn(forbidden, commands)

    def test_the_plan_restarts_the_watcher_last(self) -> None:
        # `enable --now` leaves a running watcher on its old code and configuration.
        actions = build_plan(self.manifest, self.target)["activation_actions"]
        self.assertEqual(
            actions[-2:],
            [
                ["/usr/bin/systemctl", "enable", "ratatosk.service"],
                ["/usr/bin/systemctl", "restart", "ratatosk.service"],
            ],
        )
        self.assertFalse(
            any("--now" in action and "ratatosk.service" in action for action in actions)
        )

    def test_apply_requires_non_interactive_and_emits_json_error(self) -> None:
        output = io.StringIO()
        with redirect_stdout(output):
            result = main(
                [
                    "apply",
                    "--config",
                    str(self.manifest),
                    "--root",
                    str(self.target),
                    "--rollback-dir",
                    str(self.base / "rollback"),
                    "--json",
                ]
            )
        self.assertEqual(result, 2)
        payload = json.loads(output.getvalue())
        self.assertFalse(payload["ok"])
        self.assertIn("--non-interactive", payload["error"])
        self.assertEqual(list(self.target.iterdir()), [])

    def test_staged_apply_is_idempotent_and_doctor_is_read_only(self) -> None:
        first = apply_plan(self.manifest, self.target, self.base / "rollback-1")
        self.assertGreater(first["changed"], 0)
        self.assertFalse(first["services_started"])
        rollback = json.loads(
            (self.base / "rollback-1/rollback.json").read_text(encoding="ascii")
        )
        self.assertIn("/etc/ratatosk/watcher.json", rollback["created_files"])
        installed = self.target / "etc/ratatosk/watcher.json"
        self.assertTrue(installed.is_file())
        self.assertEqual(installed.stat().st_mode & 0o777, 0o640)

        before = {
            path.relative_to(self.target): (path.stat().st_mtime_ns, path.read_bytes())
            for path in self.target.rglob("*")
            if path.is_file()
        }
        result = doctor(self.manifest, self.target)
        self.assertTrue(result["ok"])
        self.assertFalse(result["shared_tmux_inspected"])
        self.assertEqual(result["protocol_version"], PROTOCOL_VERSION)
        self.assertIn(
            {
                "id": f"file:{PROTOCOL_INSTALL_PATH}",
                "status": "pass",
            },
            result["checks"],
        )
        after = {
            path.relative_to(self.target): (path.stat().st_mtime_ns, path.read_bytes())
            for path in self.target.rglob("*")
            if path.is_file()
        }
        self.assertEqual(before, after)

        second = apply_plan(self.manifest, self.target, self.base / "rollback-2")
        self.assertEqual(second["changed"], 0)
        self.assertEqual(second["unchanged"], first["changed"])

    def test_apply_backs_up_replaced_files(self) -> None:
        apply_plan(self.manifest, self.target, self.base / "rollback-1")
        watcher = self.target / "etc/ratatosk/watcher.json"
        watcher.write_bytes(b"corrupt\n")
        watcher.chmod(0o600)
        rollback = self.base / "rollback-2"
        result = apply_plan(self.manifest, self.target, rollback)
        self.assertGreaterEqual(result["backed_up"], 1)
        self.assertEqual(
            (rollback / "etc/ratatosk/watcher.json").read_bytes(),
            b"corrupt\n",
        )
        inventory = json.loads((rollback / "rollback.json").read_text(encoding="ascii"))
        metadata = {
            item["path"]: item for item in inventory["replaced_file_metadata"]
        }["/etc/ratatosk/watcher.json"]
        self.assertEqual(metadata["mode"], "0600")
        self.assertEqual(metadata["sha256"], hashlib.sha256(b"corrupt\n").hexdigest())
        self.assertTrue(doctor(self.manifest, self.target)["ok"])

    def test_upgrade_backs_up_matching_prior_protocol_bytes(self) -> None:
        apply_plan(self.manifest, self.target, self.base / "rollback-1")
        installed = self.target / PROTOCOL_INSTALL_PATH.relative_to("/")
        prior = b"# Ratatosk Protocol\n\nProtocol version: `prior`\n"
        installed.write_bytes(prior)
        installed.chmod(0o644)

        rollback = self.base / "rollback-2"
        apply_plan(self.manifest, self.target, rollback)
        backup = rollback / PROTOCOL_INSTALL_PATH.relative_to("/")
        self.assertEqual(backup.read_bytes(), prior)
        self.assertEqual(installed.read_bytes(), protocol_bytes())
        inventory = json.loads((rollback / "rollback.json").read_text(encoding="ascii"))
        metadata = {
            item["path"]: item for item in inventory["replaced_file_metadata"]
        }[str(PROTOCOL_INSTALL_PATH)]
        self.assertEqual(metadata["sha256"], hashlib.sha256(prior).hexdigest())
        self.assertTrue(doctor(self.manifest, self.target)["ok"])

    def test_apply_removes_retired_files_and_keeps_a_copy_for_rollback(self) -> None:
        first = apply_plan(self.manifest, self.target, self.base / "rollback-1")
        self.assertEqual(first["removed"], 0)
        retired = {
            str(path): self.target / path.relative_to("/") for path in installer.RETIRED_FILES
        }
        self.assertEqual(len(retired), 6)
        present = [
            "/usr/local/lib/ratatosk/docs/relay-v1.schema.json",
            "/usr/local/share/doc/ratatosk/IDENTITY.md",
        ]
        for path in present:
            retired[path].write_text(f"old {path}\n", encoding="utf-8")
            retired[path].chmod(0o644)

        plan = build_plan(self.manifest, self.target)
        self.assertEqual(plan["summary"], {"create": 0, "update": 0, "unchanged": len(plan["files"]), "remove": 2})
        self.assertEqual(
            {item["path"]: item["action"] for item in plan["retired_files"]},
            {path: "remove" if path in present else "absent" for path in retired},
        )
        report = doctor(self.manifest, self.target)
        self.assertFalse(report["ok"])
        self.assertEqual(
            [check["id"] for check in report["checks"] if check["status"] == "fail"],
            [f"retired:{path}" for path in present],
        )

        rollback = self.base / "rollback-2"
        second = apply_plan(self.manifest, self.target, rollback)
        self.assertEqual((second["removed"], second["changed"], second["backed_up"]), (2, 0, 2))
        inventory = json.loads((rollback / "rollback.json").read_text(encoding="ascii"))
        self.assertEqual(inventory["removed_files"], present)
        self.assertEqual(inventory["created_files"], [])
        self.assertEqual(inventory["replaced_files"], [])
        metadata = {item["path"]: item for item in inventory["removed_file_metadata"]}
        for path in present:
            self.assertFalse(retired[path].exists())
            self.assertEqual(
                (rollback / path.lstrip("/")).read_text(encoding="utf-8"), f"old {path}\n"
            )
            self.assertEqual(metadata[path]["mode"], "0644")
            self.assertEqual(
                metadata[path]["sha256"], hashlib.sha256(f"old {path}\n".encode()).hexdigest()
            )
        self.assertTrue(doctor(self.manifest, self.target)["ok"])
        self.assertEqual(build_plan(self.manifest, self.target)["summary"]["remove"], 0)

    def test_a_retired_path_that_is_no_plain_file_stops_the_apply(self) -> None:
        apply_plan(self.manifest, self.target, self.base / "rollback-1")
        link = self.target / "usr/local/share/doc/ratatosk/IDENTITY.md"
        link.symlink_to(self.credential)

        for run in (
            lambda: build_plan(self.manifest, self.target),
            lambda: apply_plan(self.manifest, self.target, self.base / "rollback-2"),
        ):
            with self.assertRaisesRegex(ConfigError, "retired file is not a single-link regular file"):
                run()
        self.assertFalse((self.base / "rollback-2").exists())
        self.assertTrue(link.is_symlink())
        self.assertTrue(self.credential.exists())
        self.assertFalse(doctor(self.manifest, self.target)["ok"])

    def test_a_retired_path_is_never_an_installation_target(self) -> None:
        manifest = load_install_manifest(self.manifest)
        paths = {artifact.path for artifact in installer.render_artifacts(manifest)}
        self.assertEqual(paths & set(installer.RETIRED_FILES), set())
        still_shipped = (Path("/usr/local/share/doc/ratatosk/PROTOCOL.md"),)
        with mock.patch.object(installer, "RETIRED_FILES", still_shipped):
            with self.assertRaisesRegex(ConfigError, "retired path is still an installation target"):
                build_plan(self.manifest, self.target)

    def test_rollback_directory_may_not_be_an_installation_target(self) -> None:
        collision = self.target / "etc/ratatosk/watcher.json"
        with self.assertRaisesRegex(ConfigError, "collides"):
            apply_plan(self.manifest, self.target, collision)
        self.assertFalse(collision.exists())

    def test_symlink_target_fails_before_rollback_or_other_mutation(self) -> None:
        target = self.target / "etc/ratatosk/watcher.json"
        target.parent.mkdir(parents=True)
        target.symlink_to(self.credential)
        rollback = self.base / "rollback"
        with self.assertRaises(ConfigError):
            apply_plan(self.manifest, self.target, rollback)
        self.assertFalse(rollback.exists())
        self.assertTrue(target.is_symlink())
        self.assertEqual(
            self.credential.read_text(encoding="ascii"),
            "LINEAR_SECRET_MUST_NOT_APPEAR\n",
        )

    def test_oversized_existing_target_fails_before_backup(self) -> None:
        target = self.target / "etc/ratatosk/watcher.json"
        target.parent.mkdir(parents=True)
        with target.open("wb") as handle:
            handle.truncate(4 * 1024 * 1024 + 1)
        rollback = self.base / "rollback"
        with self.assertRaisesRegex(ConfigError, "backup size cap"):
            apply_plan(self.manifest, self.target, rollback)
        self.assertFalse(rollback.exists())

    def test_generated_profile_pins_explicit_receipt_path_and_tmpfiles_acl(self) -> None:
        apply_plan(self.manifest, self.target, self.base / "rollback")
        drop_in = (
            self.target
            / "etc/systemd/system/ratatosk-reader@operator.service.d/10-profile.conf"
        ).read_text(encoding="utf-8")
        self.assertIn("ReadWritePaths=\n", drop_in)
        self.assertIn("ReadWritePaths=/home/operator/.local/state/ratatosk", drop_in)
        self.assertNotIn("%h", drop_in)
        credential_drop_in = (
            self.target
            / "etc/systemd/system/ratatosk.service.d/10-linear-credential.conf"
        ).read_text(encoding="utf-8")
        self.assertEqual(
            credential_drop_in,
            f"[Service]\nLoadCredential=linear-readonly:{self.credential}\n",
        )
        tmpfiles = (
            self.target / "etc/tmpfiles.d/ratatosk-reader-operator.conf"
        ).read_text(encoding="utf-8")
        self.assertIn("u:operator:r-x,d:u:operator:r--", tmpfiles)
        self.assertIn(
            "d /home/operator/.local/state/ratatosk 0700 operator operator",
            tmpfiles,
        )

    def test_repository_example_and_schema_are_valid_json(self) -> None:
        for path in (
            ROOT / "examples/install-host.example.json",
            ROOT / "examples/receipt.example.json",
            ROOT / "docs/install-manifest-v2.schema.json",
            ROOT / "docs/relay-v2.schema.json",
        ):
            with self.subTest(path=path):
                json.loads(path.read_text(encoding="utf-8"))
        load_install_manifest(ROOT / "examples/install-host.example.json")
        mode, routes = parse_receipt_request(
            (ROOT / "examples/receipt.example.json").read_bytes()
        )
        self.assertEqual(mode, "routed")
        self.assertEqual(len(routes), 1)

    def test_installed_distribution_includes_canonical_license(self) -> None:
        self.assertEqual(
            hashlib.sha256((ROOT / "LICENSE").read_bytes()).hexdigest(),
            "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30",
        )
        self.assertEqual(
            (ROOT / "NOTICE").read_text(encoding="utf-8"),
            "Ratatosk\nCopyright 2026 FJUTJUR AS\n",
        )
        paths = {
            item["path"] for item in build_plan(self.manifest, self.target)["files"]
        }
        for path in (
            "/usr/local/lib/ratatosk/LICENSE",
            "/usr/local/lib/ratatosk/NOTICE",
            "/usr/local/lib/ratatosk/docs/PATTERN.md",
            "/usr/local/lib/ratatosk/docs/PROTOCOL.md",
            "/usr/local/lib/ratatosk/docs/install-manifest-v2.schema.json",
            "/usr/local/lib/ratatosk/docs/relay-v2.schema.json",
            "/usr/local/share/doc/ratatosk/LICENSE",
            "/usr/local/share/doc/ratatosk/NOTICE",
            "/usr/local/share/doc/ratatosk/PATTERN.md",
            "/usr/local/share/doc/ratatosk/PROTOCOL.md",
            "/usr/local/share/doc/ratatosk/install-manifest-v2.schema.json",
            "/usr/local/share/doc/ratatosk/relay-v2.schema.json",
            "/usr/local/share/doc/ratatosk/receipt.example.json",
        ):
            self.assertIn(path, paths)
        self.assertEqual([path for path in paths if path.endswith("IDENTITY.md")], [])


if __name__ == "__main__":
    unittest.main()
