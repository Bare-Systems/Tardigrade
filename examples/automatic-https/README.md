# Automatic HTTPS (ACME)

Configures Tardigrade to obtain, activate, persist, and renew TLS certificates
automatically using the built-in pure-Zig ACME client (stable on the `general`
TLS profile, opt-in via operator configuration).

## Prerequisites

- A standard `general`-profile Tardigrade binary (`./scripts/zig-build` or an
  official v0.10.0+ release binary — no experimental build flag needed).
- DNS and public TCP ports 80 and 443 reachable for every hostname listed in
  `acme_domains` (for `http-01`), or TCP port 443 (for `tls-alpn-01`-only).
- An owner-only (`0700`) state directory owned by the runtime user:

```bash
sudo install -d -o tardigrade -g tardigrade -m 700 /var/lib/tardigrade/acme
```

For unprivileged local testing on Linux, bind ports 80/443 without running
workers as root using systemd `AmbientCapabilities=CAP_NET_BIND_SERVICE` or:

```bash
sudo setcap 'cap_net_bind_service=+ep' /path/to/tardi
```

## Validate and run

Start with the CA staging directory in `tardigrade.conf` (staging certificates
are **not** publicly trusted):

```bash
tardi check examples/automatic-https/tardigrade.conf
TARDIGRADE_CONFIG_PATH=examples/automatic-https/tardigrade.conf tardi run
```

Once staging issuance succeeds, switch `acme_directory_url` to
`https://acme-v02.api.letsencrypt.org/directory`.

## Multi-SNI and TLS-ALPN-01

Use `;` to separate independent order groups in `acme_domains`:

```nginx
acme_domains alpha.example.com,www.alpha.example.com;beta.example.com;
acme_challenges tls-alpn-01;
```

`tls-alpn-01` runs on the native TCP TLS listener (`acme-tls/1`, RFC 8737),
never on UDP/HTTP/3. When `tls-alpn-01` is configured without `https_redirect`,
Tardigrade does not bind the HTTP-01 listener.

## Notes

- Automatic HTTPS is opt-in (`automatic_https` defaults to `false`).
- Manual certificates (`tls_cert_path`/`tls_key_path` and `tls_sni_certs`) may
  coexist for hostnames outside `acme_domains`; overlapping hostnames are a
  config error.
- The `appliance` TLS profile rejects Automatic HTTPS fail-closed.
- Out of scope: DNS-01, wildcard certificates, EAB, and multi-node state
  sharing.
- See [docs/ACME_AUTOMATIC_HTTPS.md](../../docs/ACME_AUTOMATIC_HTTPS.md) and
  [docs/DEPLOYMENT.md](../../docs/DEPLOYMENT.md#automatic-https-acme) for full
  operational details and recovery guidance.
