# Inventory fixtures

`ubuntu-24.04/` is a miniature root file system holding only the files the
host agent reads (`stit-agent inventory --root <dir>`). The tables under
`proc/net` use the kernel's exact formats; addresses are little-endian hex as
on x86-64 and arm64.

Not stored here, created by the tests in a temporary copy:

- `proc/<pid>/fd/<n>` links (`socket:[<inode>]`) — they would be dangling
  symbolic links in the repository;
- permission bits of `run/php/app.sock` — Git does not preserve them.

Inodes used by the tests: 5630/5629 (pid 812), 7412/7414 (pid 1044), 9120
(pid 1310), 10344/10346/10350/10352 (pids 1522 and 1523), 14002 (pid 2210).
All other sockets have no visible owner, as for an unprivileged agent.
