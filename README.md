# luau-vreader

Tiny pure-C Linux CLI that polls Roblox's 3 Luau violation flags (`0x7` = clean, anything else = violated) using `process_vm_readv`.

## Disclaimer

- **Not affiliated with or endorsed by Roblox Corporation in any way.**
- **Strictly read-only:** only calls `process_vm_readv` and reads `/proc`. No ptrace attach, no kernel module, no code injection, no memory writes, causes no harm.
- **Only use on throwaway accounts.** This is a bare diagnostic reader and does nothing to hide itself or protect your account. Don't run it on a main account you care about.

## Supported builds (auto-detected via ELF Build ID)

| Roblox build | GNU Build ID |
| --- | --- |
| `2.750.2046` | `13370089d386084707905b264a71676e09fdd532` |
| `2.749.1427` | `b058394e9f1c8a45e8f7a212beed941c1bf69554` |
| `2.748.1527` | `00ce2627eafafafe6257fdf5a544879fa2da7424` |

Works on any Linux launcher that maps `libroblox.so` (Apex, Mocktail, Sober, etc.).

## Build

```sh
make
```

## Run

```sh
sudo ./luau-vreader
```

Or launch your launcher as a child (skips `sudo` under Yama `ptrace_scope=1`):

```sh
./luau-vreader -- your-launcher
```

Useful flags:
- `-p, --pid PID` — target a specific PID instead of auto-finding `libroblox.so`
- `-n, --proc NAME` — match `/proc/<pid>/comm` substring
- `-i, --interval MS` — poll interval (default `250`)
- `-1, --once` — read once and exit (`0` if `0x7`, `3` if violated)
- `--ts / --jobs-begin / --jobs-end / --job-ctx / --state0 / --stride / --global / --flags` — override offsets without recompiling

## Updating for a new Roblox version

Add an entry to `KNOWN_BUILDS` in `offsets.h` and run `make`, or pass `--ts 0x...` on the CLI.
