# Build Passing CI

The checks every Build Passing project runs. Each project's workflow calls
them with one line, so a fix made here reaches every project at once.

| Action | What it stops | Used by |
|---|---|---|
| [`render-deploy-guard`](.github/actions/render-deploy-guard/action.yml) | A commit that failed its checks going live anyway. It turns Render's own auto-deploy off and confirms it stayed off, so only CI deploys. | Every site hosted on Render |
| [`secret-scan`](.github/actions/secret-scan/action.yml) | A key or password committed anywhere in the history. Runs [gitleaks](https://github.com/gitleaks/gitleaks) on every push, with the download checked against its release checksums. | Every repository |
| [`bundle-check`](.github/actions/bundle-check/action.yml) | A server-side secret reaching the browser: Supabase service-role or secret keys, Stripe secrets, Resend, Anthropic, OpenAI, AWS or GitHub keys, private keys. Keys meant for the browser pass. | Every web app |
| [`preflight`](.github/actions/preflight/action.yml) | A Supabase project shipping a hole: a table the API serves without row level security, a view or SECURITY DEFINER function that sidesteps it, an edge function open to anyone without a stated reason, or a webhook that never checks its sender's signature. | Every app with a Supabase backend |

For AI features there is a separate tool,
[passing-evals](https://github.com/BuildPassing/passing-evals): it runs the
feature against written-down cases on the real model and fails when the
answers drift.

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

Projects pin `@v1`. A change that could break a project gets a new major tag.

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
