# caddy-switch

Tiny single-binary panel (Go, stdlib only, ~7 MB, `FROM scratch` image) to switch
Caddy domains and TCP listeners (e.g. public SSH) on and off, remotely.

Authentication is **not** built in: put it behind Authelia (or any `forward_auth`
provider) with MFA. The panel trusts the `Remote-User` / `Remote-Groups` headers and
only lets members of `CSW_ADMIN_GROUP` in.

## How it works

Every switchable thing is one file in the Caddy config root:

```
conf/
  Caddyfile                 # global options + `import /etc/caddy/sites/enabled/*.caddy`
  sites/enabled/*.caddy     # one full site block per file, with a `# domains: ...` header
  sites/disabled/*.caddy    # switched off
  l4/enabled/*.caddy        # layer4 listeners, imported inside the global `layer4 {}` block
  l4/disabled/*.caddy
```

Toggling moves the file between `enabled/` and `disabled/`, asks Caddy's admin API
(unix socket) to `/adapt` the Caddyfile and `/load` the result. If Caddy rejects the
config the file is moved back, so disk always matches what is running.

Extras: enable-for-a-while (auto-disable after 15 min … 24 h, survives restarts),
protected entries that cannot be disabled (`CSW_PROTECTED`), append-only audit log.

See `examples/` for the Caddy side (SSH on `:2222`, the panel's own site block) and the
deployment (`docker-compose.yaml` service, `update.sh`).

## Docker

The image is built on the server, not in CI: clone the repo next to the Caddy stack
(`<stack>/caddy-switch/repo`), add the service from `examples/docker-compose.yaml` to the
stack's compose file and update with `examples/update.sh` (copy it to `<stack>/caddy-switch/`).

CI (`.github/workflows/ci.yml`) only runs gofmt, vet and tests.

```bash
docker build -t caddy-switch .
docker run --rm -p 8080:8080 -v /path/to/caddy/conf:/etc/caddy -v /path/to/caddy/run:/run/caddy -v caddy-switch-data:/data caddy-switch
```

## Configuration (env)

| Variable | Default | |
|---|---|---|
| `CSW_LISTEN` | `:8080` | listen address |
| `CSW_CONF` | `/etc/caddy` | Caddy config root (must hold `Caddyfile`) |
| `CSW_ADMIN_SOCKET` | `/run/caddy/admin.sock` | Caddy admin API socket |
| `CSW_ADMIN_GROUP` | `admins` | group required in `Remote-Groups` |
| `CSW_PROTECTED` | `auth,admin` | names (or `kind/name`) that cannot be disabled |
| `CSW_TRUSTED_PROXIES` | _(empty = off)_ | comma-separated CIDRs allowed to connect |
| `CSW_AUDIT_LOG` | `/data/audit.log` | JSON lines |
| `CSW_STATE` | `/data/state.json` | auto-disable deadlines |

## Security notes

- Never expose the panel except through the authenticated reverse proxy; set
  `CSW_TRUSTED_PROXIES` so other containers cannot forge the identity headers.
- The panel needs write access to the Caddy config dir and the admin socket, nothing
  else: no root, no Docker socket.
- Cross-site writes are rejected (`Sec-Fetch-Site`) and the API only accepts JSON.

## Develop

```bash
go test ./...
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o caddy-switch .
```
