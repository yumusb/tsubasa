# Running tsubasa under systemd

Hardened unit files for the long-running roles. Config is kept out of the unit in
an `/etc/tsubasa/*.env` file (so the PSK never sits in the unit or in `ps`).

## Install

```sh
# 1. binaries, from a release's archive (deploy/build-linux.sh leaves its own in dist/amd64/)
sudo install -m755 tsubasa-server /usr/local/bin/   # or -middle / -tun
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
A unit is not replaced with the program: when upgrading, install both.

### Config file instead of a flag string

`tsubasa-server`/`middle`/`tun` also accept `-config <file>` (TOML/INI; keys are
the flag names — see `deploy/server.toml.example`, and `deploy/exit.toml.example`
for a `tsubasa-tun` that serves yamabiko clients). CLI flags override the file.
To use it, set `TSUBASA_FLAGS=-config /etc/tsubasa/server.toml` in the env file.
Keep `TSUBASA_PASSWORD` in the env file: `server` and `middle` run here as a user
of their own, who cannot read a TOML that is root's alone. (yamabiko's unit is in
its own repository.)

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
   - `systemctl reload tsubasa-tun` has it read its `-peers` file again: clients
     are added and removed, and the others' sessions go on. If the program or the
     `-config` file is another by then, it begins anew with that instead, without
     ending: what clients have open as streams goes on after a pause of a fraction of
     a second, on Linux. So an upgrade is two commands: `tsubasa-tun -update`, which puts
     the newest release in the program's place, and this. For what the env file says restart it: sessions are made again by
     themselves, and connections that were open are cut.

3. **Logs / metrics.** tsubasa logs to stderr, which systemd routes to the
   journal — so **log rotation is journald's job** (cap it in
   `/etc/systemd/journald.conf`, e.g. `SystemMaxUse=200M`). A scrape-able
   **metrics endpoint** is built in: `tsubasa-client`/`tsubasa-tun` take
   `-metrics 127.0.0.1:9300`, and `yamabiko` reads `metrics = "..."` from its
   TOML. It serves a human JSON snapshot at `/`, Prometheus text at `/metrics`,
   and `/healthz` for liveness. (Metrics are client-side — RTT, bottleneck bw,
   loss/residual, window, per-hop chain. What a `tsubasa-tun` server carries for
   each client it says on `-control`: `GET /v1/users`, `GET /v1/flows`.)

## Notes

- **Low ports (<1024):** the `tsubasa-tun` unit may listen on them. The relays'
  run under `DynamicUser`, which can't: for e.g. `:443`, add
  `AmbientCapabilities=CAP_NET_BIND_SERVICE` (+ the same in
  `CapabilityBoundingSet`) to the unit. The defaults use high ports.
- **`-workers N`** (SO_REUSEPORT multi-core) works fine under `DynamicUser`.
- **Production safety:** these are for *your own* boxes. Pick ports that don't
  collide with existing services.
