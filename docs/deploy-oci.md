# Deploying tailmesh on Oracle Cloud (OCI ARM)

Run `tailmesh` on an Oracle Cloud Always Free ARM64 (`aarch64`) instance using the hardened Docker image (`linux/arm64`) and expose it **tailnet-only** via `tailscale serve`—never exposing your tailnet topology to the public internet.

## 1. Create the compose stack

```bash
mkdir -p ~/tailmesh-stack
cat > ~/tailmesh-stack/docker-compose.yml <<'EOF'
services:
  tailmesh:
    image: ghcr.io/hardiksethi22/tailmesh:0.2.0
    container_name: tailmesh
    restart: unless-stopped
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    ports:
      - "127.0.0.1:8080:8080"
    environment:
      - TAILSCALE_SOCKET=/var/run/tailscale/tailscaled.sock
      # Optional Tier 2 read-only Cloud API credentials:
      # - TS_TAILNET=example.ts.net
      # - TS_OAUTH_CLIENT_ID=...
      # - TS_OAUTH_CLIENT_SECRET=...
    volumes:
      - /var/run/tailscale/tailscaled.sock:/var/run/tailscale/tailscaled.sock:ro
    command: ["serve", "--listen", "0.0.0.0:8080"]
EOF

docker compose -f ~/tailmesh-stack/docker-compose.yml up -d
```

> **Note:** On Ubuntu/Debian hosts, verify `/var/run/tailscale/tailscaled.sock` exists and is readable by non-root UID `65532` (default on standard `tailscaled` installs). No Docker socket, SSH keys, or root capabilities are required.

## 2. Expose tailnet-only HTTPS with `tailscale serve`

Keep the container bound to `127.0.0.1:8080` and publish it exclusively inside your tailnet (choose any unused HTTPS port, e.g. `13080`):

```bash
sudo tailscale serve --bg --https=13080 http://127.0.0.1:8080
tailscale serve status
```

Then open `https://<your-oci-node>.<tailnet>.ts.net:13080/` from any device on your tailnet. Avoid `tailscale funnel` for live topology views unless `--redact` is enabled.

## 3. Install the `tailmesh` CLI for `tailmesh doctor`

```bash
TMPDIR=$(mktemp -d)
curl -fsSL https://github.com/hardiksethi22/tailmesh/releases/download/v0.2.0/tailmesh_0.2.0_linux_arm64.tar.gz -o "$TMPDIR/tm.tgz"
curl -fsSL https://github.com/hardiksethi22/tailmesh/releases/download/v0.2.0/SHA256SUMS.txt -o "$TMPDIR/sums.txt"
(cd "$TMPDIR" && grep "tailmesh_0.2.0_linux_arm64.tar.gz" sums.txt | sed "s/tailmesh_0.2.0_linux_arm64.tar.gz/tm.tgz/" | sha256sum -c -)
tar -xzf "$TMPDIR/tm.tgz" -C "$TMPDIR"
sudo install -m 0755 "$TMPDIR"/tailmesh_*/tailmesh /usr/local/bin/tailmesh
rm -rf "$TMPDIR"
tailmesh doctor --redact
```

## 4. Verify & update

```bash
curl -fsS http://127.0.0.1:8080/api/healthz
# To upgrade later: bump the image tag in docker-compose.yml and run:
docker compose -f ~/tailmesh-stack/docker-compose.yml pull
docker compose -f ~/tailmesh-stack/docker-compose.yml up -d
```
