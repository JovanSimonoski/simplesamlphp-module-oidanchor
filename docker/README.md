# Development stack

A Docker Compose setup for running the Trust Anchor locally at
`https://ta.local.stack-dev.cirrusidentity.com`.

**Development only.** Nothing in this directory is fit for production, and
no secret is kept in the repository:

- The Trust Anchor signing key is generated when the image is built, so each
  build has its own key. Mount your own key at `signing_key_file` when a key
  must survive a rebuild.
- The SimpleSAMLphp admin password comes from `SSP_ADMIN_PASSWORD`; the stack
  refuses to start without it.
- The HTTPS certificate is the upstream development certificate, copied in
  locally (see [nginx-certs/README.md](nginx-certs/README.md)). Its private
  key is public.
- `ssp/config-override.php` uses a fixed `secretsalt`, and
  `ssp/authsources.php` has example users with known passwords.

## Running

Put the settings in `docker/.env`, which is gitignored:

```bash
cd docker
cat > .env <<EOF
SSP_VERSION=v2.5.0
OIDANCHOR_VERSION=@dev
SSP_ADMIN_PASSWORD=$(openssl rand -base64 24)
EOF
```

Copy the HTTPS certificate into `nginx-certs/` as its README describes, then
start the stack:

```bash
docker compose up --build
```
