# Guardian agent-linux

Linux Guardian agent (daemon, AppArmor, netlink, CEF overlay).

Depends on sibling checkout of `agent-common` at `../agent-common`.

Install: `scripts/install-agent.sh` (also published via the [versions feed](https://guardian-parental-controls.github.io/versions/feed.json)). The installer includes the x86_64 CEF overlay bundle when the release provides one; pass `--without-overlay` to skip the larger download.

## License

Guardian is source-available under the [Noncommercial Source License 1.0
(NCSL-1.0)](LICENSE.md). See [LICENSING.md](LICENSING.md) for permitted uses and
obligations, and [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md) for commercial
licensing. Releases published before this licence adoption remain available
under MIT.
