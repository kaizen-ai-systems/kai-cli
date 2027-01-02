# @kaizen-ai-systems/kai

This package is the launcher of the `kai` CLI. `kai scan` checks a database
schema for tenant isolation gaps, and the other commands ask questions about
your data from a terminal.

## What is in it

The package holds one small script and no binary. The executable for your
system is in a platform package, such as `@kaizen-ai-systems/kai-linux-x64`,
which your package manager adds as an optional dependency. The launcher finds
that executable and runs it with your arguments. Neither package runs a script
at install time, and the launcher reads no environment variable and makes no
network request.

There are platform packages for macOS, Linux and Windows, each for x64 and
arm64. The launcher needs Node 18 or later.

If the launcher reports that the platform package is not installed, optional
dependencies were left out. Reinstall without `--omit=optional` (npm) or
`--no-optional` (pnpm, yarn).

## Exit codes and signals

The launcher exits with the exit code of `kai`. If a signal ended `kai`, the
launcher exits with 128 plus the number of the signal.

The launcher does not forward signals. Ctrl-C in a terminal reaches `kai`
directly, because the terminal sends it to the whole process group. To stop
`kai` from a supervisor, signal the process group and not only the process ID of
the launcher.

## Source and documentation

- Source: <https://github.com/kaizen-ai-systems/kai-cli>
- Documentation: <https://github.com/kaizen-ai-systems/kai-cli#readme>

MIT licensed.
