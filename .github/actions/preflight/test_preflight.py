"""Each test plants one problem in a throwaway repo and checks preflight sees it,
and that the safe version of the same thing passes."""

import atexit
import shutil
import tempfile
import textwrap
import unittest
from pathlib import Path

import preflight


class Repo:
    def __init__(self):
        self.root = Path(tempfile.mkdtemp(prefix="preflight-"))
        atexit.register(shutil.rmtree, self.root, True)
        (self.root / "supabase" / "migrations").mkdir(parents=True)

    def write(self, rel: str, text: str):
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(text))
        return self

    def migration(self, name: str, sql: str):
        return self.write(f"supabase/migrations/{name}.sql", sql)

    def run(self):
        config, settings = {}, {}
        cfg = self.root / "supabase" / "config.toml"
        if cfg.exists():
            config = preflight.tomllib.loads(cfg.read_text())
        pre = self.root / ".preflight.toml"
        if pre.exists():
            settings = preflight.tomllib.loads(pre.read_text())
        schemas = (config.get("api") or {}).get("schemas") or preflight.DEFAULT_API_SCHEMAS
        found = preflight.check_sql(self.root, schemas, settings.get("allow", {}))
        found += preflight.check_functions(self.root, config, settings.get("functions", {}))
        return found

    def checks(self):
        return sorted(f.check for f in self.run())


class RowLevelSecurity(unittest.TestCase):
    def test_table_without_rls_fails_with_its_line(self):
        r = Repo().migration("001", "-- notes\n\ncreate table public.notes (id int);\n")
        found = r.run()
        self.assertEqual([f.check for f in found], ["rls"])
        self.assertEqual(found[0].line, 3)
        self.assertIn("public.notes", found[0].message)

    def test_unqualified_name_counts_as_public(self):
        self.assertEqual(Repo().migration("001", "create table notes (id int);").checks(), ["rls"])

    def test_rls_enabled_in_a_later_migration_passes(self):
        r = (Repo().migration("001", "create table public.notes (id int);")
             .migration("002", "alter table public.notes enable row level security;"))
        self.assertEqual(r.checks(), [])

    def test_rls_disabled_later_fails(self):
        r = (Repo().migration("001", "create table notes (id int); alter table notes enable row level security;")
             .migration("002", "alter table notes disable row level security;"))
        self.assertEqual(r.checks(), ["rls"])

    def test_tables_outside_the_api_schemas_are_not_checked(self):
        self.assertEqual(Repo().migration("001", "create table private.audit (id int);").checks(), [])

    def test_extra_api_schemas_from_config_are_checked(self):
        r = (Repo().write("supabase/config.toml", '[api]\nschemas = ["public", "app"]\n')
             .migration("001", "create table app.items (id int);"))
        self.assertEqual(r.checks(), ["rls"])

    def test_quoted_and_if_not_exists(self):
        r = Repo().migration("001", 'create table if not exists "public"."Notes" (id int);')
        self.assertEqual(r.checks(), ["rls"])
        r.migration("002", 'alter table only "public"."Notes" enable row level security;')
        self.assertEqual(r.checks(), [])

    def test_comments_strings_and_function_bodies_are_ignored(self):
        r = Repo().migration("001", """
            -- create table public.in_comment (id int);
            /* create table public.in_block (id int); */
            create function f() returns void language sql as $$
              create table public.in_body (id int);
            $$ set search_path = '';
            select 'create table public.in_string (id int); still a string';
        """)
        self.assertEqual(r.checks(), [])

    def test_rename_keeps_the_setting(self):
        r = Repo().migration("001", """
            create table notes (id int);
            alter table notes enable row level security;
            alter table notes rename to memos;
        """)
        self.assertEqual(r.checks(), [])

    def test_dropped_tables_are_forgotten(self):
        r = Repo().migration("001", "create table notes (id int);").migration("002", "drop table if exists public.notes;")
        self.assertEqual(r.checks(), [])

    def test_allowlist_needs_a_reason(self):
        r = Repo().migration("001", "create table notes (id int);")
        r.write(".preflight.toml", '[allow.tables]\n"public.notes" = "read-only reference data, no grants"\n')
        self.assertEqual(r.checks(), [])
        r.write(".preflight.toml", '[allow.tables]\n"public.notes" = ""\n')
        self.assertEqual(r.checks(), ["config"])


class Views(unittest.TestCase):
    def test_view_running_as_owner_fails(self):
        self.assertEqual(Repo().migration("001", "create view public.v as select 1;").checks(), ["views"])

    def test_security_invoker_view_passes(self):
        r = Repo().migration("001", "create or replace view public.v with (security_invoker = true) as select 1;")
        self.assertEqual(r.checks(), [])

    def test_altered_to_invoker_passes(self):
        r = Repo().migration("001", "create view v as select 1; alter view v set (security_invoker = on);")
        self.assertEqual(r.checks(), [])

    def test_materialized_view_in_api_fails(self):
        r = Repo().migration("001", "create materialized view public.m as select 1;")
        self.assertEqual(r.checks(), ["views"])

    def test_private_view_is_not_checked(self):
        self.assertEqual(Repo().migration("001", "create view private.v as select 1;").checks(), [])


class SecurityDefiner(unittest.TestCase):
    FN = "create or replace function public.f() returns int language sql security definer {extra} as $$ select 1 $$;"

    def test_definer_without_search_path_fails(self):
        self.assertEqual(Repo().migration("001", self.FN.format(extra="")).checks(), ["definer"])

    def test_definer_with_search_path_passes(self):
        r = Repo().migration("001", self.FN.format(extra="set search_path = ''"))
        self.assertEqual(r.checks(), [])

    def test_fixed_by_a_later_alter(self):
        r = (Repo().migration("001", self.FN.format(extra=""))
             .migration("002", "alter function public.f() set search_path = '';"))
        self.assertEqual(r.checks(), [])

    def test_redefinition_replaces_the_old_one(self):
        r = (Repo().migration("001", self.FN.format(extra=""))
             .migration("002", "create or replace function public.f() returns int language sql as $$ select 2 $$;"))
        self.assertEqual(r.checks(), [])

    def test_invoker_functions_are_not_checked(self):
        r = Repo().migration("001", "create function f() returns int language sql as $$ select 1 $$;")
        self.assertEqual(r.checks(), [])


class EdgeFunctions(unittest.TestCase):
    def repo(self, preflight_toml="", code="export default 1;\n", shared=None, name="paypal-webhook"):
        r = Repo().write("supabase/config.toml", f"[functions.{name}]\nverify_jwt = false\n")
        r.write(f"supabase/functions/{name}/index.ts", code)
        if shared:
            r.write("supabase/functions/_shared/provider.ts", shared)
        if preflight_toml:
            r.write(".preflight.toml", preflight_toml)
        return r

    def test_undeclared_open_function_fails_at_its_config_line(self):
        found = self.repo().run()
        self.assertEqual([f.check for f in found], ["open"])
        self.assertEqual((found[0].file, found[0].line), ("supabase/config.toml", 1))

    def test_webhook_looking_name_must_say_which_provider(self):
        r = self.repo('[functions.paypal-webhook]\nreason = "PayPal calls it"\n')
        self.assertEqual(r.checks(), ["webhooks"])

    def test_webhook_without_verification_fails(self):
        r = self.repo('[functions.paypal-webhook]\nreason = "PayPal calls it"\nwebhook = "paypal"\n')
        self.assertEqual(r.checks(), ["webhooks"])

    def test_verification_in_a_shared_import_passes(self):
        r = self.repo(
            '[functions.paypal-webhook]\nreason = "PayPal calls it"\nwebhook = "paypal"\n',
            code="import { verify } from '../_shared/provider.ts';\n",
            shared="fetch(`${base}/v1/notifications/verify-webhook-signature`)\n",
        )
        self.assertEqual(r.checks(), [])

    def test_a_marker_only_in_comments_does_not_count(self):
        r = self.repo(
            '[functions.paypal-webhook]\nreason = "PayPal calls it"\nwebhook = "paypal"\n',
            code="// TODO: call verify-webhook-signature\n/* verify-webhook-signature */\nexport default 1; // verify-webhook-signature\n",
        )
        self.assertEqual(r.checks(), ["webhooks"])

    def test_urls_in_code_are_not_mistaken_for_comments(self):
        r = self.repo(
            '[functions.paypal-webhook]\nreason = "PayPal calls it"\nwebhook = "paypal"\n',
            code="fetch('https://api.paypal.com/v1/notifications/verify-webhook-signature');\n",
        )
        self.assertEqual(r.checks(), [])

    def test_open_function_with_a_reason_passes(self):
        r = self.repo('[functions.nightly]\nreason = "pg_cron calls it with x-cron-secret"\n', name="nightly")
        self.assertEqual(r.checks(), [])

    def test_stale_declaration_fails(self):
        r = self.repo('[functions.nightly]\nreason = "x"\n[functions.gone]\nreason = "y"\n', name="nightly")
        self.assertEqual(r.checks(), ["config"])

    def test_functions_behind_sign_in_need_nothing(self):
        r = Repo().write("supabase/config.toml", "[functions.app]\nverify_jwt = true\n")
        self.assertEqual(r.checks(), [])


class Main(unittest.TestCase):
    def test_no_supabase_folder_is_a_pass(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(preflight.main(["preflight", d]), 0)

    def test_exit_code_is_one_when_anything_fails(self):
        r = Repo().migration("001", "create table notes (id int);")
        self.assertEqual(preflight.main(["preflight", str(r.root)]), 1)


if __name__ == "__main__":
    unittest.main()
