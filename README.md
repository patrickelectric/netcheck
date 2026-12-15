# netcheck

Terminal tool to find out why the internet is slow or flaky: Wi-Fi, router, ISP, DNS or IPv6/MTU.

```sh
Terminal tool to diagnose internet speed and quality

Usage: netcheck [OPTIONS]

Options:
      --once
          Run one round of every probe, print a report and exit
      --json
          Print the --once report as JSON
      --run-speedtest
          Run the speed test, at launch in the TUI
      --speed-url <SPEED_URL>
          Custom download URL for the speed test, provider "custom"
      --speed-provider <SPEED_PROVIDER>
          Speed test providers, comma separated or repeated, "all" runs every one
      --interval-ms <INTERVAL_MS>
          Interval between hop probes [default: 1000]
  -v, --verbose
          Show the anomaly log in the text report
  -h, --help
          Print help
  -V, --version
          Print version
```

It export JSON and text report to the current folder.

Speed test providers: `cloudflare` (default), `clouvider-nyc`, `sharktech-chicago`, `hetzner-ashburn` (download only) and `custom` for the `--speed-url` download.
Pick them with `--speed-provider`, comma separated, or `all`.

What it measures:
- Link: interface, addresses, gateway, duplicated default routes, DNS servers, Wi-Fi signal, Tailscale
- Loss, jitter and latency to the gateway, the ISP hops and 1.1.1.1, 8.8.8.8, 9.9.9.9
- DNS over UDP, TCP, DoH and DoT with random names, so nothing comes from a cache
- TCP connect, TLS handshake and HTTP time to first byte
- Download and upload speed with latency under load and a bufferbloat grade
- IPv4 vs IPv6, path MTU and a 15 minute anomaly log

When the network changes (another Wi-Fi, the cable, IPv6 coming or going) the old measurements are dropped and the new gateway, hops and resolvers are probed.
Without a default route it shows OFFLINE and waits for the network to come back.

It runs without root. ICMP uses unprivileged ping sockets and falls back to the `ping` binary or TCP connects.

Runs on Linux, macOS and Windows. Release binaries for each tag: Linux x86_64, arm64 and armv7 (static, musl), macOS arm64, Windows x86_64 and arm64.
On Windows the Wi-Fi details come from `netsh` and only show when Windows is in English.

To run via Nix:

```bash
nix run github:patrickelectric/netcheck
# --- or ---
nix run github:patrickelectric/netcheck -- [OPTIONS]
```

## License

MIT, see [LICENSE](LICENSE).
