# Build Passing CI

The checks every Build Passing project runs. Each project's workflow calls
them with one line, so a fix made here reaches every project at once.

| Action | What it stops | Used by |
|---|---|---|
| [`render-deploy-guard`](.github/actions/render-deploy-guard/action.yml) | A commit that failed its checks going live anyway. It turns Render's own auto-deploy off and confirms it stayed off, so only CI deploys. | Every site hosted on Render |
| [`secret-scan`](.github/actions/secret-scan/action.yml) | A key or password committed anywhere in the history. Runs [gitleaks](https://github.com/gitleaks/gitleaks) on every push, with the download checked against its release checksums. | Every repository |
| [`bundle-check`](.github/actions/bundle-check/action.yml) | A server-side secret reaching the browser: Supabase service-role or secret keys, Stripe secrets, Resend, Anthropic, OpenAI, AWS or GitHub keys, private keys. Keys meant for the browser pass. | Every web app |
| [`preflight`](.github/actions/preflight/action.yml) | A Supabase project shipping a hole: a table the API serves without row level security, a view or SECURITY DEFINER function that sidesteps it, an edge function open to anyone without a stated reason, or a webhook that never checks its sender's signature. | Every app with a Supabase backend |
| [`supabase-live-check`](.github/actions/supabase-live-check/action.yml) | The live database drifting from the repository: a change made in the dashboard, a migration that never ran, or a new warning from Supabase's own security advisors that nobody has reviewed. Runs nightly, read-only. | Every app with a Supabase backend |

And one workflow of its own:

- [`uptime`](.github/workflows/uptime.yml) checks every 15 minutes that the
  sites and the app backends answer. A failed run sends an email.

## Using them

```yaml
jobs:
  verify:
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0   # secret-scan reads the whole history

      - uses: BuildPassing/ci/.github/actions/secret-scan@v1

      # ...build...

      - uses: BuildPassing/ci/.github/actions/bundle-check@v1
        with:
          path: dist/client

      - uses: BuildPassing/ci/.github/actions/preflight@v1.1

  deploy:
    steps:
      - uses: BuildPassing/ci/.github/actions/render-deploy-guard@v1
        with:
          service-id: ${{ secrets.RENDER_SERVICE_ID }}
          api-key: ${{ secrets.RENDER_API_KEY }}
```

A finding that is known to be harmless, such as a lockfile checksum, goes in
the project's `.gitleaksignore` by its fingerprint, with a comment saying why.

## Versions

Projects pin a tag. A new action gets a new minor tag (`preflight` arrived in
`v1.1`, `supabase-live-check` in `v1.2`), so a project only picks it up when it
asks for it. A change that could break a project gets a new major tag.

---

[buildpassing.com](https://www.buildpassing.com) · AI makes software fast. We make it pass.

## Preflight

Preflight reads `supabase/migrations` and `supabase/functions` in the
repository it runs in. **It never connects to a database or a URL.** It is for
code you own, not a scanner for other people's sites.

Run it on your machine before you push:

```bash
python3 path/to/ci/.github/actions/preflight/preflight.py .
```

Every edge function with `verify_jwt = false` must be declared in
`.preflight.toml` at the repository root, with the reason it is safe. Webhooks
also name their provider, and preflight checks the function's code verifies
that provider's signature:

```toml
[functions.paypal-webhook]
reason = "PayPal calls it. Nothing touches the database before its signature verifies."
webhook = "paypal"        # paypal, stripe, apple, svix, github or hmac

[functions.nightly-mailer]
reason = "pg_cron calls it with x-cron-secret."

# A deliberate exception to the database checks needs a reason too.
[allow.tables]
"public.reference_rates" = "Read-only reference data. anon and authenticated have no grants on it."
```

The tests plant each kind of problem and check preflight catches it:
`python3 -m unittest test_preflight` in `.github/actions/preflight`.

## Supabase live check

Preflight reads the repository. The live check reads the project that is
running, so it sees what the repository cannot: a policy changed in the
dashboard, a migration that never ran, a setting nobody turned on. It runs
Supabase's own [security advisors](https://supabase.com/docs/guides/database/database-linter)
and compares the live migration history with `supabase/migrations`. It reads
only.

It fails on any WARN or ERROR the project has not reviewed. A reviewed finding
goes in `.live-check.toml` with the reason it is acceptable:

```toml
migrations = true

[allow.authenticated_security_definer_function_executable]
"public.create_house" = "App RPC. Checks auth.uid() itself before it touches a row."

# A finding about the whole project, not one object, is keyed "*".
[allow.auth_leaked_password_protection]
"*" = "Why it is acceptable."
```

An entry Supabase stops reporting is flagged so the list stays true. Run it on
a schedule, not on every push, from a private repository that holds a Supabase
access token:

```yaml
on:
  schedule:
    - cron: '23 9 * * *'
  workflow_dispatch:

jobs:
  live:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: BuildPassing/ci/.github/actions/supabase-live-check@v1.2
        with:
          project-ref: abcdefghijklmnopqrst
        env:
          SUPABASE_ACCESS_TOKEN: ${{ secrets.SUPABASE_ACCESS_TOKEN }}
```

The tests use recorded advisor output, never a live project:
`python3 -m unittest test_live_check` in `.github/actions/supabase-live-check`.

## Licence

MIT. See [LICENSE](LICENSE).
