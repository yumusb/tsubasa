# Running tsubasa under systemd

Hardened unit files for the long-running roles. Config is kept out of the unit in
an `/etc/tsubasa/*.env` file (so the PSK never sits in the unit or in `ps`).

## Install

```sh
# 1. binaries
sudo install -m755 dist/linux-amd64/tsubasa-server /usr/local/bin/   # or -middle / -tun
# 2. config dir + env file (chmod 600 — it holds the PSK)
sudo install -d -m755 /etc/tsubasa
sudo install -m600 deploy/systemd/server.env.example /etc/tsubasa/server.env
sudoedit /etc/tsubasa/server.env        # set TSUBASA_PASSWORD + TSUBASA_FLAGS
# 3. unit
sudo install -m644 deploy/systemd/tsubasa-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now tsubasa-server
# 4. watch
systemctl status tsubasa-server
journalctl -u tsubasa-server -f
```

Same pattern for `tsubasa-middle` (uses `middle.env`) and `tsubasa-tun` (`tun.env`).

### Config file instead of a flag string

`tsubasa-server`/`middle`/`tun` also accept `-config <file>` (TOML/INI; keys are
the flag names — see `deploy/server.toml.example`, and `deploy/exit.toml.example`
for a `tsubasa-tun` that serves yamabiko clients). CLI flags override the file.
To use it, set `TSUBASA_FLAGS=-config /etc/tsubasa/server.toml` in the env file
(keep `TSUBASA_PASSWORD` in the env file, or put `password =` in the TOML).
`yamabiko` is config-first (`-config`, default `/etc/tsubasa/yamabiko.toml`).

## The "ops triad"

1. **Service management — systemd units (here).** `server`/`middle` run fully
   sandboxed under `DynamicUser` (no privileges, no FS writes, syscall-filtered).
   `tun` needs `CAP_NET_ADMIN` + `/dev/net/tun`, and with `-gateway` it toggles
   `ip_forward`/NAT, so it runs less sandboxed (see the unit's comments).

2. **Graceful restart — already built in.** On `SIGTERM` (what `systemctl
   stop`/`restart` sends) tsubasa cancels its root context and unwinds cleanly:
   sessions drain, the TUN device is removed, and `-gateway` reverts
   `ip_forward`/NAT/routes. `TimeoutStopSec` gives the revert room to finish.
   `Restart=on-failure` brings it back if it ever crashes.
   - **Config hot-reload (`SIGHUP`)** is *not* wired yet — it depends on the
     config-file decision (env-file flags vs a `-config` file). Until then,
     `systemctl restart` is the reload path (a sub-second blip; sessions
     re-handshake automatically).

3. **Logs / metrics.** tsubasa logs to stderr, which systemd routes to the
   journal — so **log rotation is journald's job** (cap it in
   `/etc/systemd/journald.conf`, e.g. `SystemMaxUse=200M`). A scrape-able
   **metrics endpoint** is built in: `tsubasa-client`/`tsubasa-tun` take
   `-metrics 127.0.0.1:9300`, and `yamabiko` reads `metrics = "..."` from its
   TOML. It serves a human JSON snapshot at `/`, Prometheus text at `/metrics`,
   and `/healthz` for liveness. (Metrics are client-side — RTT, bottleneck bw,
   loss/residual, window, per-hop chain; the relays don't terminate flows so
   they have nothing to report.)

## Notes

- **Low ports (<1024):** the `tsubasa-tun` unit may listen on them. The relays'
  run under `DynamicUser`, which can't: for e.g. `:443`, add
  `AmbientCapabilities=CAP_NET_BIND_SERVICE` (+ the same in
  `CapabilityBoundingSet`) to the unit. The defaults use high ports.
- **`-workers N`** (SO_REUSEPORT multi-core) works fine under `DynamicUser`.
- **Production safety:** these are for *your own* boxes. Pick ports that don't
  collide with existing services.
