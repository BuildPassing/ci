"""Tests for live_check.py. They use recorded CLI output, never a project."""

import io
import json
import os
import unittest
from contextlib import redirect_stdout
from unittest import mock

import live_check as lc


def advisors(*rows):
    return json.dumps({"results": [
        {
            "name": lint,
            "level": level,
            "title": lint,
            "detail": f"{lint} on {name}",
            "remediation": "https://supabase.com/docs",
            "metadata": {"schema": "public", "name": name} if name else {"type": "auth"},
        }
        for lint, level, name in rows
    ]})


def migrations(*pairs):
    return json.dumps({"migrations": [
        {"local": local, "remote": remote, "time": local or remote}
        for local, remote in pairs
    ]})


SD = "authenticated_security_definer_function_executable"
LEAK = "auth_leaked_password_protection"
NOPOL = "rls_enabled_no_policy"


class Advisors(unittest.TestCase):
    def test_an_unreviewed_warning_fails(self):
        found = lc.parse_advisors(advisors((SD, "WARN", "create_house")))
        unreviewed, _, _ = lc.judge_advisors(found, {})
        self.assertEqual([f.obj for f in unreviewed], ["public.create_house"])

    def test_a_reviewed_warning_passes(self):
        found = lc.parse_advisors(advisors((SD, "WARN", "create_house")))
        config = {"allow": {SD: {"public.create_house": "Checks auth.uid()."}}}
        self.assertEqual(lc.judge_advisors(found, config)[0], [])

    def test_reviewing_one_function_does_not_cover_another(self):
        found = lc.parse_advisors(advisors(
            (SD, "WARN", "create_house"), (SD, "WARN", "drop_everything")))
        config = {"allow": {SD: {"public.create_house": "Checks auth.uid()."}}}
        unreviewed, _, _ = lc.judge_advisors(found, config)
        self.assertEqual([f.obj for f in unreviewed], ["public.drop_everything"])

    def test_a_project_wide_lint_is_keyed_by_star(self):
        found = lc.parse_advisors(advisors((LEAK, "WARN", None)))
        self.assertEqual(found[0].obj, "*")
        config = {"allow": {LEAK: {"*": "Reason."}}}
        self.assertEqual(lc.judge_advisors(found, config)[0], [])

    def test_an_error_fails_like_a_warning(self):
        found = lc.parse_advisors(advisors(("rls_disabled_in_public", "ERROR", "t")))
        self.assertEqual(len(lc.judge_advisors(found, {})[0]), 1)

    def test_info_is_reported_but_never_fatal(self):
        found = lc.parse_advisors(advisors((NOPOL, "INFO", "server_keys")))
        unreviewed, info, _ = lc.judge_advisors(found, {})
        self.assertEqual(unreviewed, [])
        self.assertEqual([f.obj for f in info], ["public.server_keys"])

    def test_an_allow_entry_supabase_no_longer_reports_is_stale(self):
        config = {"allow": {SD: {"public.gone": "Was an RPC."}}}
        self.assertEqual(lc.judge_advisors([], config)[2], [f"{SD} public.gone"])


class Config(unittest.TestCase):
    def test_an_allow_entry_without_a_reason_is_an_error(self):
        problems = lc.config_errors({"allow": {SD: {"public.f": "  "}}})
        self.assertEqual(len(problems), 1)

    def test_turning_migrations_off_needs_a_reason(self):
        self.assertEqual(len(lc.config_errors({"migrations": False})), 1)
        self.assertEqual(lc.config_errors(
            {"migrations": False, "migrations_reason": "Applied by hand."}), [])

    def test_an_empty_config_is_valid(self):
        self.assertEqual(lc.config_errors({}), [])


class Migrations(unittest.TestCase):
    def test_in_step(self):
        self.assertEqual(lc.parse_migrations(migrations(("0001", "0001"))), [])

    def test_a_migration_that_never_ran(self):
        drift = lc.parse_migrations(migrations(("0001", "0001"), ("0002", "")))
        self.assertEqual(len(drift), 1)
        self.assertIn("not applied live", drift[0])

    def test_a_change_made_outside_the_repository(self):
        drift = lc.parse_migrations(migrations(("", "0003")))
        self.assertIn("missing from the repository", drift[0])


class Main(unittest.TestCase):
    def test_no_token_fails_without_calling_supabase(self):
        with mock.patch.dict(os.environ, {}, clear=True), \
                mock.patch.object(lc, "supabase") as cli, \
                redirect_stdout(io.StringIO()) as out:
            self.assertEqual(lc.main(["x", "ref", ".", ".live-check.toml"]), 1)
        cli.assert_not_called()
        self.assertIn("SUPABASE_ACCESS_TOKEN", out.getvalue())

    def run_main(self, advisor_raw, migration_raw, config_text):
        import tempfile
        root = tempfile.mkdtemp()
        with open(os.path.join(root, ".live-check.toml"), "w") as fh:
            fh.write(config_text)
        outputs = iter([advisor_raw, migration_raw])
        with mock.patch.dict(os.environ, {"SUPABASE_ACCESS_TOKEN": "t"}), \
                mock.patch.object(lc, "supabase", side_effect=lambda *a: next(outputs)) as cli, \
                redirect_stdout(io.StringIO()) as out:
            code = lc.main(["x", "ref", root, ".live-check.toml"])
        return code, cli.call_count, out.getvalue()

    def test_clean_project_passes(self):
        code, calls, _ = self.run_main(
            advisors((SD, "WARN", "f")), migrations(("1", "1")),
            '[allow.authenticated_security_definer_function_executable]\n"public.f" = "RPC."\n')
        self.assertEqual((code, calls), (0, 2))

    def test_drift_alone_fails(self):
        code, _, out = self.run_main(advisors(), migrations(("1", "")), "")
        self.assertEqual(code, 1)
        self.assertIn("not applied live", out)

    def test_migrations_off_skips_the_second_call(self):
        code, calls, out = self.run_main(
            advisors(), migrations(),
            'migrations = false\nmigrations_reason = "Applied outside the CLI."\n')
        self.assertEqual((code, calls), (0, 1))
        self.assertIn("Applied outside the CLI.", out)

    def test_a_bad_config_fails_before_calling_supabase(self):
        code, calls, _ = self.run_main(advisors(), migrations(), "migrations = false\n")
        self.assertEqual((code, calls), (1, 0))


if __name__ == "__main__":
    unittest.main()
