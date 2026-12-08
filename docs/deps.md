# Dependencies

What reverberator uses from each dependency that is not already on the systems it runs on: what it uses, its quirks, and the pitfalls to watch for (the agent rules, "Dependencies").

## mergerfs

A union filesystem over several disks (branches), which a vault or a monitored folder can sit on. Run on 2.42.0.

**What we use.** The control file `.mergerfs` at the pool's root, through extended attributes:
- read: `user.mergerfs.srcmounts` (the branch list, `read_pool_branches()`); `user.mergerfs.link-exdev`,
  `user.mergerfs.rename-exdev`, `user.mergerfs.category.create` and `user.mergerfs.ignorepponrename` (the job vault's wait,
  `read_pool_option()` and `vault_pool_symlinks()`);
- written: the forget command `user.mergerfs.cmd.invalidate-all-nodes`, after a change made directly on a disk of a pool vault
  (the scan's repairs, `forget_pool_cache()`), whose old entries the pool and the kernel would otherwise answer for about a second;
- in tests only: the branch list's `-` (take a branch out) and `+>` (append one) edits of `user.mergerfs.branches`, and
  `user.mergerfs.minfreespace`.

**Quirks and pitfalls.**
- An option name it does not know answers ENODATA (pinned on 2.42.0), so a mergerfs older than an option reads it as absent:
  `read_pool_option()` gives None, which the job vault's wait reads as passthrough.
- `link-exdev` and `rename-exdev` apply only "if using path preservation" (its docs): under a create policy that keeps paths, the
  `msp` ones counting, and not with `ignorepponrename` true (a mount option), under which rename and link always take the
  non-path-preserving way. At passthrough, a link or rename across the disks answers EXDEV. A symlink mode is meant to make a
  symlink there, but 2.42.0 aborts inside the call instead (an assertion in its fallback, SIGABRT): the call gets ECONNABORTED and
  every program on the pool ENOTCONN until it is mounted again, which loses a runtime setting; under `rename-exdev` the source is
  left in `.mergerfs_rename_exdev/` on its disk. So the job vault's wait holds the job while a mode is set where mergerfs applies
  it, with the `setfattr` that sets it back; one set during a backup still aborts the pool.
- `category.create` reads one policy name, and each exdev option takes a new value at runtime through `setfattr`; a remount goes
  back to the mount options.
- Under a create policy that keeps paths, a link or rename into a folder that the source's disk lacks answers EXDEV (its docs),
  which the writer copies over; a move between the disks then stores its bytes twice until the version before is pruned.
- A directory's fsync (fsyncdir) answers ENOSYS, so a folder's flush is made on each branch the pool lists that holds it.
- A branch taken out of the list through the control file stays mounted, and its files drop out of the pool with no event
  through the mount; the daemon keeps its own record of the disks each pool mount listed (`pool-disks.json`).
- The pool's name limit is that of the disk holding a name (a look, link, rename or unlink of a name on that disk, as run under
  pfrd and epmfs); the pool reports its disks' smallest.
- The kernel caches a name and its attributes for the pool's `cache.entry` and `cache.attr` times (1 s by default), so a name gone
  from a disk can still show; a look that must be fresh asks with a statx that the kernel takes to the filesystem.
- Without the forget command (a mergerfs before it), a power cut can leave a wrong folder time (docs/limitations.md, "A mergerfs
  with no forget command"); during an `rm -rf` through it, an lstat in that folder can answer EBADF ("mergerfs answers EBADF to a
  lstat during an rm").
