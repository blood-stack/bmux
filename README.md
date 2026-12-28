# [b]mux

A terminal multiplexer core written in Blood for Linux.

What happens when two panes both upload Kitty image number 1? bmux assigns each a distinct ID in the outer terminal, clips placements to the pane and remembers where to redraw them after a resize. You can test that behavior without starting a terminal session.

**Development snapshot.** The repository contains the multiplexer core and its Linux system calls. The interactive client, server loop and runnable terminal are still in development.

The Linux test suite passes 240 tests with Blood 0.0.25, including 42 graphics tests, 25 native tests and 23 session tests.

## How the pieces fit

| Layer | Implementation | Why |
| --- | --- | --- |
| Sessions and layout | [Session state](core/session.blood) and [split trees](core/layout.blood) | Keep pane geometry, window selection and option inheritance testable without a terminal. |
| Input and status | [Config](core/config.blood), [copy mode](core/copymode.blood) and [format strings](core/format.blood) | Parse tmux-style bindings and compute styled text from explicit state and timestamps. |
| Graphics | [Kitty mux](core/kitty_mux.blood) and Blood’s VT parser | Keep partial uploads separate across panes and delete only mapped images. |
| Transport | [Frame codec](core/protocol.blood) | Decode fragmented socket reads and reject payloads larger than 16 MiB. |
| Linux | [Blood bindings](native/posix.blood) and [C shim](native/shim.c) | Isolate native calls so the core needs no FFI or filesystem access. |

## Run the checks

Use Linux, Bash, Git, GNU coreutils, Clang 19 and [Blood 0.0.25](https://github.com/anomalyco/blood/tree/v0.0.25). The scripts look for the compiler in `~/.blood/bin` or on your path. From the repository root, point `BLOOD_REF` at a local Blood checkout containing the exact `v0.0.25` tag.

```sh
export BLOOD_REF=/path/to/blood
scripts/build --check
scripts/check core/kitty_mux.blood 18
```

The first check copies six packages from the local Git tag into the ignored `pkg/` directory and type-checks the workspace. The second also lints the named file and runs its sibling tests. The last argument sets the minimum passing count. To run the full suite with the repository’s compiler wrapper, use the following command.

```sh
BLOOD_TOOLCHAIN=0.0.25 BLOOD_CC="$PWD/scripts/cc" ~/.blood/bin/blood test core native app
```

## Compatibility limits

The [config tests](core/config_tests.blood) document supported key names and quoting. Format matching supports literal substrings and anchors. Combined Kitty uploads normalize X, Y and z placement fields. The mux limits retained upload data to 32 MiB per pending transmission. End-to-end tmux compatibility and live image rendering remain unverified.

[ISC license](LICENSE)
