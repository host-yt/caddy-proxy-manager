# Contributing

Thanks for your interest. **Pull requests are open to maintainers only**
(repository setting). Found a bug or want a feature? Open an
[issue](https://github.com/host-yt/caddy-proxy-manager/issues/new/choose) - a clear report with steps to reproduce
is the most useful contribution. Security problems: see [SECURITY.md](SECURITY.md).

The rest of this document is how the project is built, for maintainers
and for anyone running a fork.

## Tooling

- Go **1.26+** (matches `go.mod`)
- Docker + Docker Compose v2
- Optional: `make`, `templ`, `goose`, `golangci-lint` -
  installable in one go with `make tools`.

## Building from source

Toolchain: Go 1.26+ (see `go.mod`), `make`, `templ` and the Tailwind CLI
(`make tools` installs the former; `make build-css` fetches the latter).

```bash
make build      # templ codegen + Tailwind CSS + server binary
make check      # fmt, vet, lint, test (race), migration check
docker build .  # same build in the pinned Go 1.27 image
```

Node agent: `go build ./cmd/node-agent`. All targets: `make help`.

## Local development loop

```bash
cp .env.example .env                       # fill APP_SECRET (openssl rand -hex 32)
docker compose -f deploy/docker-compose.yml --env-file .env up -d mariadb redis caddy
APP_ENV=development APP_URL=http://localhost:8080 APP_SECRET=… go run ./cmd/server
# or with hot reload (install air via `make tools`):
make dev
```

Wizard at `http://localhost:8080/install` walks through DB connection,
admin user, panel URL, SMTP, first Caddy node.

## Style

- `go fmt ./...`, `go vet ./...`, and `golangci-lint run` must pass.
- Keep imports grouped: stdlib / third-party / project.
- No `panic` in request paths. Use `Recoverer` middleware for the
  defense-in-depth catch.
- Comments explain the **why**, not the **what**.
- Errors wrapped with `fmt.Errorf("doing X: %w", err)`.

## Architecture rules

- **Handlers** parse + render. No business logic, no SQL.
- **Domain packages** (`internal/domain/*`) own invariants and call
  repos.
- **Repos** run SQL, return dumb rows.
- **`installstate.Manager`** is the only place that touches at-rest
  crypto (HKDF-derived AES-256-GCM keys); use it for any new secret
  you persist.

## Adding things

See [`docs/SPEC.md`](docs/SPEC.md) for the functional spec: Overview,
Roles, Core Entities, Auth Flows, Caddy Integration, WireGuard Tunnels,
L4 Streams, AI Assistant, Analytics.

## Tests

Unit + integration tests live next to the code under test. The
integration tier requires a live MariaDB and Redis - point them via
env when running `go test`.

```bash
make test          # race detector on by default
make cover         # writes coverage.txt + summary
```

## Commit style

Conventional Commits prefixes: `feat(...)`, `fix(...)`, `chore(...)`,
`docs(...)`, `refactor(...)`. Keep the subject under 72 chars; explain
the **why** in the body when it isn't obvious from the diff.

## Sign-off (DCO)

Every commit must carry a `Signed-off-by: Name <email>` trailer, certifying the
[Developer Certificate of Origin](https://developercertificate.org). Use
`git commit -s`; to fix existing commits, `git rebase --signoff origin/main`.
The `DCO` workflow fails a PR with any unsigned commit (bot commits are skipped).

## Dependencies

- **Selection**: prefer the standard library; a new third-party dependency must
  be flagged in the PR with the reason it is needed.
- **Obtaining**: Go modules, verified against `go.sum` checksums. Docker base
  images are pinned by `@sha256` digest. GitHub Actions are pinned by full
  commit SHA. Release images get an SBOM, provenance and a cosign signature.
- **Tracking**: Dependabot ([`.github/dependabot.yml`](.github/dependabot.yml))
  opens weekly PRs for Go modules, Actions and Docker digests, with a 7-day
  cooldown. CI runs on each; minor/patch updates are auto-merged, runtime
  majors need a human. Trivy scans the built images in CI and at release, and
  OpenSSF Scorecard runs on the repo.

## Pull requests (maintainers)

- Outside contributors can't open PRs here; report through issues instead.
- Squash on merge.
- Include a short test plan in the description.
- Link the related ticket / issue if there is one.
- Don't introduce new third-party dependencies without flagging it.

## AI tools

How the project uses AI assistants, and what to disclose if you use one, is in
[AI_USAGE.md](AI_USAGE.md).

## Security findings

Don't open public issues for security problems. See [SECURITY.md](SECURITY.md).
