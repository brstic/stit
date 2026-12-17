#!/bin/sh
# C compiler selection for the x86_64-unknown-linux-gnu target (see
# .cargo/config.toml). Order: a real GNU cross compiler, the native compiler on
# an x86_64 Linux host, and finally clang without a sysroot, which is enough
# for `cargo check` (objects are compiled but never linked).
set -eu
if command -v x86_64-linux-gnu-gcc >/dev/null 2>&1; then
    exec x86_64-linux-gnu-gcc "$@"
fi
if [ "$(uname -s)" = "Linux" ] && [ "$(uname -m)" = "x86_64" ]; then
    exec cc "$@"
fi
exec clang --target=x86_64-unknown-linux-gnu -nostdlibinc -ffreestanding -DRING_CORE_NOSTDLIBINC=1 "$@"
