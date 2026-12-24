# Upstream tracking

Last synced commits from upstream projects that this Rust port is based on.

## @steipete/sweet-cookie (TypeScript)

- Repo: https://github.com/steipete/sweet-cookie
- Commit: [`68fad3c`](https://github.com/steipete/sweet-cookie/commit/68fad3c1c7e92dc136a5a851c0bfb0d54bebcd1c)
- Includes v0.4.5 and the large-origin-list SQLite fix from PR #74. See [CHANGELOG.md](CHANGELOG.md) for the changes ported to Rust.
- Ported from later commits, without syncing the rest:
  - [`d3777bb`](https://github.com/steipete/sweet-cookie/commit/d3777bb5718dae837c36a69fc3ba9c31061ebeeb): the macOS `v11` key.
  - [`9ab0ddf`](https://github.com/steipete/sweet-cookie/commit/9ab0ddf45e5d8da52a6caee4f242b19dfc9612e9): refusing blank CLI values, but not `--version`.

## SweetCookieKit (Swift)

- Repo: https://github.com/steipete/SweetCookieKit
- Commit: `4d5b71ffbb296937dc5ee8472f64721bca771cf0`
- Subject: test: cover browser metadata helpers
- Ported from later commits, without syncing the rest:
  - [`06fcc07`](https://github.com/steipete/SweetCookieKit/commit/06fcc07933615bceeb7a1e14ffff6f610717e76f): requesting the Safe Storage password only when a matching cookie needs it.
  - [`bb9c182`](https://github.com/steipete/SweetCookieKit/commit/bb9c1825e5c00421fa93f77587d3f7931842fa6f): refusing truncated Safari cookie files.
  - [`4b3f557`](https://github.com/steipete/SweetCookieKit/commit/4b3f557aaf024019f364446319d62a53861480a9): refusing empty selections, in the CLI only.
