# Guardian agent-linux

Linux Guardian agent (daemon, AppArmor, netlink, CEF overlay).

Depends on sibling checkout of `agent-common` at `../agent-common`.

Install: `scripts/install-agent.sh` (also published via the [versions feed](https://guardian-parental-controls.github.io/versions/feed.json)). The installer includes the x86_64 CEF overlay bundle when the release provides one; pass `--without-overlay` to skip the larger download.
