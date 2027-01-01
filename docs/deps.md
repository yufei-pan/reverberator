# Dependencies

What reverberator uses from each dependency that is not already on the systems it runs on: what it uses, its quirks, and the pitfalls to watch for (the agent rules, "Dependencies").

The industry norm and the tools used only to test get one line each, why it comes in; every other dependency gets an
entry. The Python packages are pyproject.toml's, with the version the tests ran on.

## mergerfs

A union filesystem over several disks (branches), which a vault or a monitored folder can sit on. Run on 2.42.0.

**What we use.** The control file `.mergerfs` at the pool's root, through extended attributes:
- read: `user.mergerfs.srcmounts` (the branch list, `read_pool_branches()`; by a restore onto a pool too: for its questions, before each 1,000 copies go in place, as a folder's walk ends, before each 1,000 folders get their owners, as it writes its marker again (`marker_places()`), at its syncs, and once after them where no hand-over follows), and `user.mergerfs.branches` beside it at a look of a
  job vault (the same list with each branch's mode: its docs give `<path>=<mode>[,<minfreespace>]` colon-joined, the mode `RW`,
  `RO` or `NC`; run on 2.42.0 (VM (2), on 68ffb80, during round 0.56's design), it gives `<path>=RW`: `read_only_branches()`, which takes the branches whose
  mode is exactly `RO`); `user.mergerfs.category.create`, where it may keep paths `user.mergerfs.ignorepponrename`, and from
  round 0.56.1, whichever way that check passed, `user.mergerfs.category.action` (the job vault's wait, `read_pool_option()` and
  `vault_pool_keeps_paths()`, the action policies judged by `action_policies_reason()`; from round 0.56 `user.mergerfs.link-exdev` and
  `user.mergerfs.rename-exdev` are no longer read). `category.action` gives the policy of each action function (chmod, chown, link,
  removexattr, rename, rmdir, setxattr, truncate, unlink, utimens) once, comma-joined: `epall` by default, `epall,epmfs` after
  `func.rename=epmfs` alone (pool-P1, 2.42.0); a mergerfs that does not know it answers ENODATA, as for any name. From round 0.56.3 a
  restore reads `user.mergerfs.func.rename` for a folder it moves aside, the one call its move makes (`pool_action_policies_problem()`): 2.42.0
  gives it its one policy (the VM tests' to read, tests/test_pool_writer.py); where it answers ENODATA, `category.action` is judged in its place;
- not asked of the pool but made on its disks themselves, from round 0.56.3: a restored folder's extended attributes, mode, times and owner, on each part of
  it (`claim_parts()`, `hand_over_folders()`), as the pool's own calls go to the parts its action policies pick and answer done. They are the calls
  `epall`, the default, makes, at the same paths: `<disk>/<the path in the pool>`, a link above the last name followed (2.42.0's source,
  `fuse_chmod.cpp` and its like, `policy_epall.cpp`), but made on a handle that does not follow the last name; on a disk of mode RO too, which `epall`
  passes over. The pool's own calls come last, so nothing has to be forgotten: its answer to a change is a new look at the first disk's part
  (`fuse_lib_setattr()`; the source, not run). It makes a missing folder on a disk with the mode the pool shows (`fs_clonepath.cpp`; so the 0700 of a new job's vault, from round 0.56.4, is on each disk that gets a part of it, the VM tests' to read, tests/test_pool_writer.py) and takes a name that is there as that folder, a link too (EEXIST counts as done), so a restore asks the way to its folder on every disk first (`unsafe_folder_on_path()`), by the names the pool lists, where any link refuses it: mergerfs lists real paths but for a disk that was not there when the pool was mounted; and the setgid
  bit of the folder it is made in;
- so is a restore's marker written again after its claim, from round 0.56.4 (`marker_places()`): on the disk that holds it, under the live pool, so that it stays
  on a disk the restore began on (not run on a real mergerfs);
- read from round 0.56.8, where a disk of a pool that another user serves refuses us a folder by permission: `user.mergerfs.version` (`lists_as_its_server()`; its source, 2.41.1 and 2.42.0, gives `MERGERFS_VERSION` as it was built, `2.42.0` say).
- read, on a file and not on the control file, from round 0.56.7: `user.mergerfs.fullpath`, the file's own path on the disk that holds it, for a file larger than 256 KiB that has holes (`read_where()`).
  mergerfs answers no question for holes: of a file of 20 GiB of nothing `SEEK_DATA` gives 0 and `SEEK_HOLE` its end, so `cp` read all of it through the pool, 28 s, and nothing on its disk, 0.01 s
  (2.42.0, the test VM, 2026-12-25). A pool with `xattr=nosys` or `noattr` does not answer, and the file is read through it;
- written: the forget command `user.mergerfs.cmd.invalidate-all-nodes`, after a change made directly on a disk of a pool vault
  by the scan's repairs (`forget_pool_cache()`: the shadowed links' removal, `remove_shadowed_links()`, the tree's and the skeleton's renames, and, from round 0.56.2,
  the removal of `current_version` on each listed disk of a vault started over by hand, `read_job_vault_r()`), and
  after the put-backs once anything changed (they write through the pool, not on a disk), whose old entries the pool and the kernel would otherwise answer for
  about a second; the mixed-name repair (`remove_mixed_names()`) writes
  none, as its rename goes through the pool to a name used once and its removals leave a name nothing names again;
- written by the operator, never by the daemon: `ignorepponrename` set at runtime to `true`, the way out the job vault's wait names
  (run on 2.42.0 under epmfs and pfrd, VM (4)); `category.action` set at runtime to `epall`, the way out of its wait on the
  action policies (run on 2.42.0 in the test VM on 2026-12-16, round 0.56.1's VM test 9: set to `epall` it read back `epall` and the
  wait ended; pool-P1 had set `func.rename` at runtime, which took at once);
- printed for the operator to run, never run by us, from round 0.56.3: the branch list's `-` edit of `user.mergerfs.branches`,
  `-<name>:<name>`, the way out in a restore's refusal (`refuse_hidden_restore()`, `refuse_pool_split()`; the tests take a branch out with it too). It takes out every branch whose path a name matches
  as an `fnmatch(3)` pattern with no flags (2.42.0's source, `src/branches.cpp` `erase_fnmatch()`; not run on a pool), and `setfattr` decodes
  the value before that (two backslashes are stored as one: setfattr(1); run, attr 2.5.2): so each name is escaped for both, `[`, `*` and `?`
  once and a backslash as four, and a name that matches none takes nothing out with no error (`taken_out_way_out()`);
- relied on, not read, from round 0.56.3: `moveonenospc`, on by default (`pfrd`): a write that fails with ENOSPC or EDQUOT moves its file
  to a branch the option's policy picks and goes on, its parent folders made there (its docs, config/moveonenospc, and 2.42.0's source,
  `src/fs_movefile_and_open.cpp`; not run). So the restore refuses a branch with no disk mounted whatever the create policy is;
- in tests only: the branch list's `+>` (append one) and, from round 0.56.1, `+<` (prepend one) edits of `user.mergerfs.branches`, and the list
  set whole with a branch's mode `RO`, then `RW` again (its docs; run on 2.42.0 in round 0.56's test VM session, each mode read back as set); `user.mergerfs.minfreespace`; `link-exdev` and `rename-exdev` set at
  runtime (a symlink mode, then `passthrough`); `func.rename` and `func.rmdir` set at runtime to `epmfs` (`func.rename` back to `epall` too).
- read on a branch folder, never through the pool, from round 0.56.2: mergerfs's branch marker, the entry `.mergerfs.branch` in the
  folder (one `os.lstat()`, any kind) or the attribute `user.mergerfs.branch` on it (one `os.getxattr()` that follows no link; present
  whatever its value, empty too), `MERGERFS_BRANCH_MARKER_FILE` and `MERGERFS_BRANCH_MARKER_XATTR` (`branch_mount()`). Asked only of a
  branch that is no mount root and whose holding mount is off the root filesystem's device (a bind of a root-filesystem folder counts
  as the root filesystem), at every look of `pool_state()` (the daemon's waits, guards and flushes, the commands' warning, the restore's
  look) and at `fsync_vault_folder()`'s look at a disk out of the list; ENOENT, ENOTDIR, ENODATA and ENOTSUP read as no marker, any other
  error as the pool's "cannot be read". Its docs (config/branches-mount-timeout: "These files and xattrs are used to help mergerfs know
  whether or not a directory happens to be a branch or is the underlying directory mount point") give five rules for the start's wait
  that option makes: a branch is mounted with the attribute `user.mergerfs.branch`; with the file `.mergerfs.branch`; not mounted with
  the attribute `user.mergerfs.branch_mounts_here`; not mounted with the file `.mergerfs.branch_mounts_here`; and mounted where its st_dev
  differs from the mergerfs mount point's. We take the first two, read at every look on our own account where mergerfs reads them while
  it starts (its FAQ, under Downsides, "Branch paths do not guarantee a particular disk is mounted", calls the mount dependencies and this option "startup
  safeguards, not continuous checks that the intended disks remain mounted at runtime", and its docs say nothing of the names' stability), and
  judge nothing by the other three: the two "not mounted" markers add nothing where only a positive marker counts, and the st_dev rule
  takes a bare mount point for a disk wherever the pool's mount point is on another filesystem. Its docs' setup of a bare mount point
  (config/branches, "permissions and mode": `chown root:root`, `chmod 0000`, the `branch_mounts_here` attribute and `chattr +i`, of which
  "The `chattr` is likely to only work on EXT{2,3,4} filesystems but will restrict even `root`") is where the `chmod 0000` of docs/reference.md, "A pool over folders", and its
  `chattr +i`, to keep a marker out of one, come from (it names those two alone). 2.42.0 takes `branches-mount-timeout=2,branches-mount-timeout-fail=true`, and its own start takes a folder branch
  as ready when it is on another device than the pool's mount point or carries either marker; a stale unmarked folder on the pool's own
  disk waits the timeout, and with `-fail` mergerfs exits 1 (V-A3, the test VM, 2026-12-19). We set neither option: our check is our
  own, at every look.

**Quirks and pitfalls.**
- An option name it does not know answers ENODATA (pinned on 2.42.0), so a mergerfs older than an option reads it as absent:
  `read_pool_option()` gives None, which the job vault's wait reads as not knowing: a create policy not given may keep paths, and an
  `ignorepponrename` not given is not true, so the job waits where the policy may keep paths (with neither given, whatever the
  policy; 2.42.0 gives both).
- `link-exdev` and `rename-exdev` apply only "if using path preservation" (its docs): under a create policy that keeps paths, the
  `msp` ones counting, and not with `ignorepponrename` true (a mount option), under which rename and link always take the
  non-path-preserving way. At passthrough, with `ignorepponrename` false, under such a policy, a link or rename into a folder that the source's disk lacks answers EXDEV (its docs, and run under epmfs: below). A symlink mode is meant to make a
  symlink there, but 2.42.0 aborted inside the call instead in the runs (an assertion in `ugid::set()`, SIGABRT, in a foreground
  run; every run set `rel-symlink`, and the other modes were not tried): the call got ECONNABORTED and every program on the pool
  ENOTCONN until it was mounted again, which loses a runtime setting; under `rename-exdev` the source was left in
  `.mergerfs_rename_exdev/` on its disk. The abort was seen for a link across the disks, in the flat and in the split layout, and
  for a rename of a file and of a folder in the split layout (a folder both disks hold, the destination's folder only the other
  disk's); the same rename in the flat layout (a top-level file into a top-level folder only the other disk holds) answered EXDEV
  with no abort, and why the two differ was not found. Round 0.55.9's job vault's wait held the job while a mode was set where
  mergerfs applies it; from round 0.56 it holds the job wherever paths are kept with `ignorepponrename` not true (below), which covers
  every place mergerfs applies a mode, so neither option is read. A mode with `ignorepponrename` true did not abort (below; with both
  options set together: round 0.56's VM gate). A pool set to keep paths during a backup, after its wait, with a mode set, still aborts.
- `category.create` reads one policy name while the category's functions share it, and a list when they were set apart (a
  pool mounted with `category.create=pfrd,func.create=epmfs` read `epmfs,pfrd`, and a link across its disks with
  `link-exdev` at a symlink mode aborted it, run on 2.42.0), which is none of the policies the job vault's wait knows to
  keep no path, so it waits unless `ignorepponrename` is true; `ignorepponrename` (run under epmfs and pfrd, VM (4) of round 0.56)
  and each exdev option take a new value at runtime through `setfattr`; a remount goes back to the mount options.
- The create policy's default is `pfrd` from mergerfs 2.41.0 (its documentation, the FAQ: "For mergerfs v2.41.0 it was decided to change
  the default to pfrd"; read there, not run on a release before 2.41.0), the one the reference and the wait's reasons name as the way out that
  keeps no path.
- Under `category.create=lup` (least used percentage, one of the policies that keep no path), 2.42.0 took it at mount and at
  runtime, and a link across the disks with `link-exdev=rel-symlink`, and a rename of a file and of a folder with
  `rename-exdev=rel-symlink` set at runtime, did not abort mergerfs: each landed on the source's disk, with no symlink made and
  nothing in `.mergerfs_rename_exdev/` (run in the test VM, 2026-12-09, with lup as a mount option; the exdev options' mount-option
  form was not run).
- Under a create policy that keeps paths, with `ignorepponrename` false, a link or rename into a folder that the source's disk
  lacks answers EXDEV (run on 2.42.0 under epmfs, and its docs). The writer copies over a refused link of a kept file and a
  move's own rename, a move between the disks then storing its bytes twice until the version before is pruned; a record's
  staged rename into the version before it does not copy over, and attempts 1 and 2 failed so (VM (5) on 68ffb80, during round 0.56's design: a change, a
  move onto an entry, a delete and a change in a folder); and a folder held on two disks, renamed into a folder only one disk
  holds, moved only that disk's part, answering done (VM (1)). So from round 0.56 the job vault's wait holds the job there
  (`vault_pool_keeps_paths()`); the copies, the record's failure and the split are met only where a pool is set so during a
  backup, after its wait (docs/limitations.md, "A vault's pool set to keep paths during a backup can fail the attempt or break the
  pool"). With `ignorepponrename` true they take the way that keeps no path and succeed (VM (5): the four records committed at
  the first attempt, the vault right; VM (1): both parts moved): a rename of a file and of a folder into a folder only the other disk held, with
  `rename-exdev` at a symlink mode, made real entries on the source's disk, the folder made there too (run on 2.42.0 under
  epmfs); a link across the disks with `link-exdev` at one did the same in an earlier probe, and a test pins it as no abort and
  a right vault, which passed in the test VM's root suite (2026-12-08, at 4d8af4b).
- A directory's fsync (fsyncdir) answers ENOSYS, so a folder's flush is made on each branch the pool lists that holds it, and
  on each disk out of the list that is still mounted (`fsync_vault_folder()`).
- Every action policy (rename, unlink and rmdir among them) passes over a branch "mounted read-only or [whose] mode is RO", and
  every create policy those and an `NC` one too; a create, mkdir, mknod or symlink that meets EROFS marks the branch `RO` itself
  (both its docs, "Filtering"). A rename is a success "if any of the renames succeed", and on success mergerfs makes two removals:
  "Remove the target from all branches with no source file" and "Remove the source from all branches which failed to rename",
  each failing silently (its docs, "rename & link"; a link makes neither). So a rename through the pool with a read-only disk
  holding part of the folder answers done while that disk keeps its part under the old name (run on 2.42.0, a disk remounted
  read-only, VM (2) of round 0.56): a hand-over's tree rename moves the writable disks' part alone, and a version committed past it
  read wrong (VM (3): 12 of 80 batches, pfrd, 24 files). On that disk a folder's fsync and syncfs answer 0, and statvfs gives
  ST_RDONLY while `user.mergerfs.branches` still reads `=RW` for it (VM (2)): so a look of a job vault asks each listed disk with a
  mount id that holds part of the job vault its mode and the statvfs of its root and of the job vault's place on it, and a read-only
  one makes the job wait (`pool_state()`'s vault, spec §12). The root, because the policies' filter asks the statvfs of the branch's
  root (`branch.path`, read in 2.42.0's policy code at its tag, `policy_epall.cpp`, and run in round 0.56's VM gate: a read-only root over a
  writable nested disk at the job's place, and a read-only nested disk under a writable root, each split the rename as predicted, 2026-12-14);
  the place, because a disk nested there answers for itself (run in the same probes).
- A rename of a folder whose parts sit on two disks onto a name one of them refuses (`CON` on an NTFS disk mounted with
  `windows_names`; a 120-byte name on a minix disk of 60-byte names), inside staging (`staging/h` onto `staging/w/<name>`, `w` made
  through the pool first), answered on 2.42.0, under `ff` with either disk first and under `pfrd`, the same in every run (VM probe V-B2, the
  test VM, 2026-12-19, round 0.56.2): with the refusing disk's part the bare folder, done, that part removed by mergerfs (the rename's second
  removal, above) and a look at the old name through the pool ENOENT; with its part holding a folder, done, that part left under the old
  name and the look finding it, with no cached answer; the same with its part holding only a file (the test VM, 2026-12-20); with the folder
  whole on the refusing disk, its error (EINVAL, ENAMETOOLONG) and nothing moved (the disk that holds no part may gain an empty `w`). For a
  name every disk takes (ext4 with ntfs3, and two ext4 disks; a part holding a file or a folder; `ff` either way and `pfrd`;
  `category.action=epall` as in V-B2; the test VM, 2026-12-20) every disk's part moved, wherever `w` was: on a disk without `w` the rename
  answers ENOENT, and mergerfs makes `w` there (mkdir, lchown, utimensat, by strace) and renames again. Where a disk without `w` refuses the
  name (`CON` on the NTFS disk), the retry answers EINVAL and that disk keeps its part, where it holds an entry, and the `w` mergerfs
  made (by strace, the test VM, 2026-12-20). So from round 0.56.2 (spec §10)
  `TreeWriter.exchange_in()` renames a folder on its way into the version before onto its own name inside staging first, on a pool, and
  looks at the old name after it: the disks the rename onto the version before lands on are asked by that same call where nothing of the
  version before has moved. Its cost a folder exchanged in: five calls, the staged name's look, the mkdir, the rename, the lstat and the rmdir; the mkdir, rename, lstat and rmdir took
  1.30 to 1.73 ms a round through the pool, the rename 0.53 to 0.82 ms of it (best of two 1,000-round loops: 0.53 ms under `ff` with the NTFS
  disk first, 0.59 under `pfrd`, 0.82 under `ff` with the ext4 disk first, over two loop disks).
- A hard link through the pool into a folder mergerfs must make on a disk that refuses the folder's name (`staging/w2/CON/g` from `tree/g`
  on an NTFS disk with `windows_names`, `CON` made on the other disk alone) answered EINVAL on 2.42.0 under `pfrd`, under `ff` with either
  disk first and under `epmfs` with `ignorepponrename=true`, and EXDEV under `epmfs` with it false (path preservation, which the job vault's
  wait holds out: `vault_pool_keeps_paths()`); the folders it made on the refusing disk before the refusal stay there (`staging/w2/`), a
  leftover of staging (VM probe V-B3, the test VM, 2026-12-19). So a refused link of a held name gives the held-name line, not a copy.
- Which entries a create policy of `all` or `epall` puts on several disks (its docs, "Functions, categories and policies", the create
  category being create, mkdir, mknod and symlink): for `all`, "For mkdir, mknod, and symlink it will apply to all branches. create works
  like ff", and for `epall`, "For mkdir, mknod, and symlink it will apply to all found. create works like epff (but more expensive because
  it doesn't stop after finding a valid branch)". So a folder, a symlink, a FIFO or a device node is on every disk holding its folder
  under either, and a regular file, which `create` makes, on one. Of these `refuse_pool_split()` asks the pool about a folder alone: a move
  that takes one disk's copy of a link, a FIFO or a node alone is told where the pool shows the copy left, as the restore does not write over
  it (a copy on a disk the pool cannot see, gone with its folder or failing its `lstat`, stays where it is, and the restore says so)
  (round 0.56.3, spec D4; it reads no create policy, as the move aside stays in the target's own folder: round 0.56.2, spec section 5; the
  policies read there, not run).
- A branch taken out of the list through the control file stays mounted, and its files drop out of the pool with no event
  through the mount; the daemon keeps its own record of the disks each pool mount listed (`pool-disks.json`).
- mergerfs counts a path as there on a disk only where its `lstat` of it there answers (2.42.0's source, `fs_exists.hpp`), and its listing of a folder answers as
  soon as one disk's could be read (`fuse_readdir_cor.cpp`): a copy behind an error, as on a shut-down XFS that is
  still mounted, is passed over with no word. So from round 0.56.3 a restore looks at its target's place on each disk itself, and says what it cannot tell (`warn_left_copies()`; run on the tests' stand-in pool).
  Run in the test VM on 2.42.0 (2026-12-25), one disk of two with the folder's own blocks failing (ext4, XFS and f2fs) or every read of it failing (ext4): `ls` of the folder through the pool shows the other
  disk's names alone, exit 0, with `func.readdir` `seq` (the default), and on ext4 with `cosr` and `cor` too; one failed read is enough, and the next listing is whole again. A disk that only hangs makes the listing wait, and it is whole.
  So from round 0.56.6 what the pool does not show counts as gone only where each disk, listed itself, says so (`disks_tell()`): in a comparison, in a restore's walk of a version, and before a path was never backed up. From round 0.56.7 so are the folders of a
  vault on a pool that a backup, or the scan that takes up a cut one, goes by to link, move or remove, or to tell which list or folder it keeps (`whole_listing()`): the job's own folder, its private folders and staging among them. A look at what such a disk holds answers as at nothing too (`disks_tell()`), so a look by name into the vault that finds nothing, where what is done next rests on it, asks each disk for that one name before it is believed (`gone_from_version()`). An rmdir through the pool answers ENOTEMPTY where one disk still holds something in the folder, whatever the
  others answered (2.42.0's source, `fuse_rmdir.cpp`), so an `rm -rf` fails on a folder with a name that its listing left out (`remove_entry()`).
  2.42.0 lists a folder as the user that serves the pool, whoever asks (run there too, 2026-12-25: a folder closed to a user on one disk is shown to them whole), releases up to 2.41.1 as the one that asks (their source).
  So from round 0.56.8 a disk that refuses a command's user, or a daemon that is not run as root, by permission is passed over where another user serves the pool and its control file gives a version
  (`user.mergerfs.version`, read at such a refusal alone: `lists_as_its_server()`) of 2.42 or later; of an older pool, or one whose version cannot be read, it counts as a disk that cannot tell. Before, it was passed over whatever the version.
- On a rename that succeeded mergerfs takes the new name off every other disk (the first of the two removals above; 2.42.0's source, `fuse_rename.cpp`; not run), one that
  was out as a restore began and is mounted back while it copies too. A link (`fuse_link.cpp`) makes its name on the disks that hold the old one and removes nothing, so a
  restore onto a pool puts its copies in place by links from round 0.56.4 (`place_new_entry()`), by a rename only over what an earlier run of it left, or where the link fails.
- mergerfs lists folder branches as given (V-A1, 2.42.0, the test VM, 2026-12-19): each is held by its disk's mount, not a mount root,
  which is why 0.56.1's check took every folder branch for not mounted. Through the pool (V-A2, the same session and 2026-12-20) the
  marker file shows at the pool's root as an entry of the tree, so a job whose monitored tree holds the pool's root backs it up as a file;
  the attribute is listed at the pool's root only where it is on the first branch, never reads there (ENODATA), and never reaches a
  version; neither makes a version or an error line at a batch with nothing changed. A marker made while its disk is out, in the bare
  mount point on another mounted disk, is taken for the disk by our check, and the pool writes into that folder
  (V-A9 (i), 2026-12-20: 7 of 10 files written through the pool landed there under the default create policy, hidden once the disk was
  mounted again).
- The pool's name limit is that of the disk holding a name (a look, link, rename or unlink of a name on that disk, as run under
  pfrd and epmfs); the pool reports its disks' smallest (run: 255 over two f2fs disks, and 60 beside a disk of 60-byte names).
  A limit of 0 or less is read as none (`VaultNames`, in the code); whether mergerfs leaves a disk that reports 0 out of that
  smallest was not run.
- The kernel caches a name and its attributes for the pool's `cache.entry` and `cache.attr` times (1 s by default), so a name gone
  from a disk can still show; a look that must be fresh asks with a statx that the kernel takes to the filesystem.
- A folder's number is computed from its path (`inodecalc`, `hybrid-hash` by default), so a rename through the pool gives each
  folder moved a new one while the kernel keeps the old one of a folder looked at within the pool's cache time (`cache.entry`
  and `cache.attr`, 1 s each by default; the chain runs held both at 10 s, so which of the two keeps the number was not told apart): an
  `rm -rf` through the pool of a deep folder renamed after such a look stops on its way back out (`rm: fts_read failed: No such
  file or directory`; on 2.42.0 a 12-deep chain failed so). So a staged name (a pruned version, a conversion's old tree, a
  leftover) is removed on each disk directly (`remove_staged()`), where rm also reaches entries past the pool's path limit (run
  on a real pool by the leftover half of the near-the-limit test, the repeat module's 36 of 36 in the test VM, 2026-12-08, at 618b333, the leftover half among them; and off a
  pool, by its control), once it has left through the pool under a name used once (the next bullet).
- A folder removed behind the pool (directly on its disks) that the kernel had looked into keeps a node in mergerfs's name
  table while nodes under it hold references, after the kernel's forget drops its own. A rename through the pool onto that
  name write-locks the stale node and unlinks it from the table, and 2.42.0's `unlock_path()` then drops a reference the forget already
  dropped, so a later forget of a node under it fails an assertion (`unref_node: node->refctr > 0`); a forget during the
  rename can fail another (`delete_node: node->treelock == 0`). Either aborts mergerfs (SIGABRT): the call in flight gets
  ECONNABORTED and every program on the pool ENOTCONN until it is mounted again. Seen in round 0.55.9's release gate (the
  pool cut sweep's conversion shapes, where each version is renamed onto `old` in staging right after the version before's
  `old` was removed on the disks: wrong runs 26, 23, 9 and 9, the gate keeping no mergerfs stderr); counted in the bisect of
  that sweep: 54 aborts in about 6,400 runs under 16 workers at 618b333 (44 and 10 of the two) and at 9b52814 (42 and 12),
  none at 84a249b and 5913a03. A first reproducer, one process on an idle VM, did not abort in 19,000 iterations because it made its
  entries with `create()`, whose nodes leak (below), so the folder's count never reaches zero; with entries made by `link()`,
  `symlink()` or `mkdir()` a reproducer that uses mergerfs alone aborts it, even with one process (6 of 10 runs of 90 s; 177 runs in
  all, round 0.56's Task 22: 101 on `delete_node ... treelock`, 51 on `unref_node ... refctr`, 21 on "unable to unhash node", 4 with
  no abort, all one-worker runs). The cause read from 2.42.0's `vendored/libfuse/lib/fuse.cpp` holds, the threads' order not traced
  (mergerfs's own trace shows the order the requests were read, not the order they were handled). The `unref_node_if_unused()` call in `unlock_path()` is new in 2.42.0 (2.33.5, 2.36.0, 2.40.2
  and 2.41.1 lack it); the `delete_node` abort may reach older releases too (their `delete_node` not read). An rmdir, unlink
  or rename through the pool unhashes the name at once, so what the daemon removes from staging behind the pool first leaves
  through the pool, renamed there to a name used once, which nothing names again (`once_only_name()`, a whole uuid, the
  prune's with `-` and the version's folder name after it from round 0.56.2, still a name used once: `empty_staging()` for
  each leftover, `prune_version()` for the version it prunes). The scan's repairs of a cut hand-over's
  tree and skeleton rename on each disk, behind the pool, and none then renames through the pool onto a name they vacated:
  from round 0.56 the skeleton a cut hand-over left in staging is renamed in on each disk where the new version stands with no change list (`finish_skeleton_rename()`; a skeleton beside a
  version that has its list is stale, and stays in staging for `empty_staging()` to remove), as
  the part of the tree a cut left under the old name gets the new one on its disk (`finish_tree_rename()`), where 0.55.9
  renamed the skeleton through the pool where the name showed free, which after the tree's repair is a rename onto a name a
  disk's rename has just vacated, the abort's shape once the kernel had looked into the version (spec §10). The test VM's
  sweep of that cut with an outside look (round 0.56's session, 2026-12-13 and 14: 400 runs, 4,000 of its plain shape and
  400 with Only Sync Attributes, each on 0.55.9 and on round 0.56) aborted mergerfs in none and left no version wrong. From
  round 0.56 too, a name of the cut tree that is a folder on one disk and something else on another leaves the tree as a
  leftover leaves staging (`remove_mixed_names()`): one rename through the pool to a name used once in staging, then the
  removal on each disk, where 0.55.9 removed each disk's part under its own name behind the pool, a name the roll-forward
  can write again through the pool. It rests on mergerfs's rename taking every disk's part from the name, as the prune's
  rename does: each disk holding a part renames it, and on success a disk that failed to has a file or link there removed, while a folder holding
  entries stays (that removal fails silently), so what stays is of one kind (a rename's two removals: the bullet above on read-only
  disks, which keep their part, as the scan's guard checks before the rename). Run on
  2.42.0 over two f2fs disks in the test VM (2026-12-13, round 0.56): a folder holding a file on one disk and a file on the
  other, renamed through the pool to a 32-hex name in staging (made through the pool first, or there on both disks, or on
  one), moved both parts and answered done under `category.create=pfrd` and `ff`, and under `epmfs` and `mfs` with
  `ignorepponrename=true`. Under a rename that keeps paths (`epmfs` with `ignorepponrename` false, or `func.rename=epmfs`)
  it did not always: mergerfs moved one kind
  alone and answered done, or removed the other part, or answered EXDEV; the job vault's wait (`vault_pool_keeps_paths()`, which reads the
  create policy, `ignorepponrename` where that policy may keep paths, and from round 0.56.1 the action policies, `category.action`)
  holds the job on a pool whose create policy keeps paths with `ignorepponrename` false, and on one whose action policies are not
  every one `all` or `epall` (a rename policy that picks one disk, `func.rename=epmfs` say, which `category.action` then lists), so
  the repair meets such a setting only where it is set after the wait before the scan, within the scan's seconds, and then leaves
  a part with no wrong version, as the roll-forward compares the tree (reasoned, on two disks holding the folder, as in pool-P1, a pool of four whose folder was on two: with three or more,
  the parts a partial rename leaves can still be of two kinds, which `remove_mixed_names()` does not look at, its docstring says; the
  scan's finish renames run on each disk itself, not through the pool, so only `empty_staging()` and `remove_mixed_names()` meet it).
  The prune's and the hand-over's renames are
  looked at after each (from round 0.56 and round 0.56.1), so a split there, under a setting changed after the wait, fails the
  attempt. A rename that fails fails the scan, which the next attempt makes again.
- mergerfs 2.42.0 keeps a node in its table for every file created through the pool, about 100 bytes a file (RSS 12.3, 8.9 and
  9.9 MB higher after three rounds of 100,000 creates and removals and a cache drop; the nodes of `mkdir`, `symlink` and `link`
  are reused), until the pool is mounted again; the cause is read from its source (round 0.56's Task 22, 2026-12-14). On a vault pool
  every file the daemon copies is created through the pool. No vault of the user's is on a pool.
- Without the forget command (a mergerfs before it), a power cut can leave a wrong folder time (docs/limitations.md, "A mergerfs
  with no forget command").
- During an `rm -rf` through it, an lstat of that folder, or of what is in it, can answer EBADF up to 2.42.0 (https://github.com/trapexit/mergerfs/issues/1693; mended in its source on 2026-11-09, commit 9d12bcf):
  `TreeWriter.removing` keeps the writer's walks out of a folder whose removal is queued. It stays once a release carries that, as it saves the walk of a folder on its way out on any vault.
- An open handle of an entry that went answers so too, and for good: after an `rm`, an `rm -rf` or a swap of folders, `fstat()` of it and `stat()` of its link in /proc give EBADF, `getxattr()` and `open()` of that link ESTALE for the first second and then EBADF, while `fcntl()` F_GETFD still answers (2.42.0, the test
  VM, 2026-12-29). So a failure through a held entry is taken for its going only where its path says so (`gone_by()`): nothing there, or another number or change time. The number alone would not tell: a file removed and made again at its name while
  the old one was held open got the same number through the pool 160 times of 160 on one ext4 disk, 1 to 21 times of 160 on two and 0 to 3 of 160 on XFS, and the same number with the same change time in none of 2,560 (2.42.0, the test VM, 2026-12-29).

## f2fs

The kernel's filesystem, which a vault or a disk of its pool can be on. One fault of it shapes how links are written (read in its source, `f2fs_symlink()`, Linux 7.0).

**The fault.** `symlink(2)` puts the name in under one lock and writes the text after it, so a checkpoint that falls inside the call, followed by a power cut, keeps a link with no text: lstat says link, readlink answers
ENOENT, and fsck.f2fs does not see it. Once the call has returned the text is written, and a checkpoint that keeps a hard link or a rename of the name keeps the text too.

**What we do.** No link is made where a reader of a version would meet it half written: each is made in staging, under a temporary name, or, off a pool, in the new version's folder before the hand-over exchanges it in, and renamed,
exchanged or hard linked into its place after `symlink(2)` returned (`TreeWriter`, `hand_over()`, `give_links_back()`), or goes with a version that its commit flushes. So such a link can be left in staging, or off a pool in such a new
folder, where it records nothing: the next scan removes that folder whole. Three clauses take it for that: `put_back_staged_links()` passes over it, `empty_staging()` removes it (it keeps any
other link it cannot read, as a pool answers the same for a link on a disk that is out), and `is_skeleton()` does not count it. Each reads the link once more first (`text_of_link()`), as a single look at a pool can miss a name.

**Revisit when** a kernel carries the fix (reported to the f2fs maintainers and list on 2026-12-21, with a patch): then the three clauses can go.

## What the kernel tells of an entry

By the inode number and the change time of an entry's `lstat` a comparison knows whether anything of it changed (`look_of()`); by its birth time a file given to another owner is told from another file; and by the kernel's answers what a vault can keep of its extended attributes (`xattrs_differ()`, `never_kept()`).

**What we use.** `os.lstat()` and `os.fstat()`; `statx(2)` by ctypes for the birth time alone (`birth_time()`, STATX_BTIME; None where the filesystem gives none, or libc or a seccomp filter no `statx`); `os.listxattr()`, `os.getxattr()`, `os.setxattr()`, `os.removexattr()`.

**The change time.**
- The kernel sets it at every write, and at a change of mode, owner, attributes, name or link count; `utime()` sets it to now too. So a `cp -al` of a tree, a relabel, or a program that puts access times back gives each file another one.
- Two changes within one tick of its clock (1 to 10 ms) show one time. And a store through a mapping moves the times at the first store into a clean page alone: the next ones, while the page waits to be written, mostly not (run on XFS). The kernel writes such a page after 30 s, which it looks for every 5
  (`dirty_expire_centisecs`, `dirty_writeback_centisecs`); a tmpfs never writes one, so there the first store alone moves it (run). That is why a change time is kept only once it is a minute old (`LOOK_SETTLED_SECONDS`).
- FAT has none on the disk: from Linux 5.19 it shows the modification time in its place, and follows it back (read in `fs/fat/misc.c`). sshfs shows the modification time too (from memory). A share whose server knows none shows 1601 or 1970, and one not after 1970 counts as none here.

**Extended attributes that a filesystem does not keep** (read in Linux 7.0's source; EOPNOTSUPP is Python's `errno.ENOTSUP`).
- A get answers EOPNOTSUPP where the filesystem has no handler for the namespace, and for an access list on a mount without them (`vfs_get_acl()`; read in 5.14 and 6.12 too), and ENODATA for a name that it keeps and the entry lacks. So `never_kept()` asks by a get, which changes nothing; where the copy shows a value, as of a label, it asks by a set of that very value.
- One exception: HFS+ on a volume that never held an attribute answers EOPNOTSUPP to a get of a name that it does keep (`fs/hfsplus/xattr.c`). A daemon that runs as root writes one with the first version.
- Two other ways to ask, not taken. A set with XATTR_REPLACE: HFS+ answers EOPNOTSUPP under a missing name that it keeps (read in 6.12 and 7.0), and an access list knows no XATTR_REPLACE. And a removal of a missing name, which answers so:

| Filesystem | Kept, no access list | An access list, supported | Not kept | Changes something |
|---|---|---|---|---|
| ext4, XFS | ENODATA | 0 | EOPNOTSUPP | no |
| btrfs, f2fs | ENODATA | 0 | EOPNOTSUPP | the change time, for an access list |
| HFS+ | ENOENT | has none | EOPNOTSUPP | no |
| NFS 4.2, `user.*` | ENODATA | no handler | EOPNOTSUPP | no |
| CIFS (SMB 2 and later) | ENODATA | EOPNOTSUPP | EOPNOTSUPP | no |
| overlayfs | ENODATA | ENODATA | EOPNOTSUPP | no |
| FUSE | the server's | the server's | EOPNOTSUPP, also where the server has no removal | the server's |

**Extended attributes that a filesystem gives by itself.**
- An NFSv4 client lists `system.nfs4_acl` on every entry where the server has such lists (read). A security module shows its own label under `security.*` where the filesystem keeps none, and a btrfs folder gives its `btrfs.compression` to what is made in it (both from memory). On a copy alone they count for nothing (`OWN_ATTRIBUTES`): a new
  name of that kind makes a version for each entry until it is in the list.
- XFS lists an access list to root a second time, as `trusted.SGI_ACL_FILE` and, of a default list, `trusted.SGI_ACL_DEFAULT` (seen in the test VM; `xfs_acl.c` keeps the list under that name, so to remove the one takes the other). `LISTED_TWICE` leaves each out of a comparison where the copy lists the list's first name too (`xattrs_differ()`, also at a move; `entry_metadata()`, for a folder's rights on a pool, out of each entry that lists it): a vault that keeps no access lists can hold the second alone, and then it is what tells the list. `rsync -X` as root takes the second name along to another filesystem as an attribute like any other (libattr's /etc/xattr.conf says to skip it, so `cp -a` does not). There it says nothing: a monitored entry's counts only beside the first (`told_names()`), and where both are given the first comes last (`given_order()`), as XFS takes each for the one list.
- An ext4 or f2fs vault has some 4 KiB for all attributes of one entry. What does not fit fails with ENOSPC, at the set alone.

## One line each

- **pathspec** (`>=0.12.1`; run on 1.1.1, and the reading of a list on 0.12.1, 1.0.0, 1.0.4 and 1.1.0 too): the usual gitignore matcher for Python. `SkipList` has it say which lines of a job's Skip List File are patterns and which are
  invalid (`GitIgnoreSpec.from_lines()`), and make a regular expression of each (`pattern_to_regex()`), and asks those itself, the last line first. Its own `match_file()` is made for files alone: a line that fits a folder fits all that is in
  it, and a `*` outranks a later `!*/`, so asked about a folder it leaves out what git keeps. A line and an entry are held against each other with a NUL at their end, so that the line fits that entry itself or not at all, and as bytes, as
  git does it: `?` and a set such as `[é]` stand for one byte, and no `?` fits é. A pattern it accepts can still fail as a regex (the reversed range of `[z-a]`), which `SkipList` turns into an invalid pattern. A set that holds a
  backslash, a class or a slash (`[a\]b]`, `[[:digit:]]`, `[a/b]`) it reads otherwise than git (run on 1.1.1). `SkipList` puts a mark before each set in the expression that pathspec makes, so it leans on how pathspec writes one: after an
  update of pathspec run `tests/test_skip_list.py` where git is installed, whose random lists are held against git (`REVERB_SKIP_LISTS=20000` for a long run).
- **xxhash** (`>=3.5.0`, run on 3.8.1 and 4.1.0): the usual binding of xxHash, a fast hash that is not cryptographic (a C extension,
  so it needs a wheel for the platform or a compiler). `hash_file()` and `tail_digest()` keep each copy's xxh64 of its
  last 64 KiB in the vault database as 16 hex digits, and `SkipList` fingerprints its patterns with it: another hash would
  make every stored one differ.
- **sqlite3** (the standard library's, over the system's own SQLite; run on 3.46.1): the vault database (`VaultManifest`). Debian builds SQLite with
  `SECURE_DELETE`: a page a delete frees is copied into the journal and written over with zeros. The daemon has it wipe only where
  that writes no page more, at each open (`PRAGMA secure_delete = FAST`, SQLite 3.20), which lasts for that connection alone. And a page is copied into the journal before it is used again unless it was free
  when the transaction began: what empties a table and fills it again commits in between (`VaultManifest.rebuild()`), or it needs free space of the table's size. The file can still grow, as a table filled
  again packs its pages differently (about 6% at most for a database grown over many backups, run on a tmpfs).
- **setuptools** (what `pip` builds with where pyproject.toml names no build system): the wheel alone, never what runs. It is told of the one module (`py-modules`), as it takes a top folder for the package otherwise
  and leaves the program out (`tests/test_install.py`). The command that the install makes (`reverberator`, which the unit starts) imports that module, so Python takes its compiled file;
  `python3 reverberator.py` compiles the whole file at each start (0.22 s of CPU).
- **pytest** and **pytest-xdist** (the `test` extra, `>=7` and `>=3`; run on 9.1.1 and 3.8.0, and on 9.2.0 and 3.9.0): the tests only, never
  shipped; the suite runs in parallel (`-n auto`), with the doctests of reverberator.py (`--doctest-modules`).

## cp (GNU coreutils)

Copies every file of a backup and of a restore. Run on 9.7; the command of a backup on 8.30 and 8.32 too, with the same outcome.

**What we use.** A backup: `cp -a -L --no-preserve=links,context --reflink=auto --sparse=always -t <folder> /proc/self/fd/<n>...`, up to 64 files that the daemon has opened (`O_PATH`), copied into one new folder of the vault's staging for each `cp`, each under the number of its
descriptor (`copies_command()`, `CopyGroup`). What the daemon looked at is so what is copied, whatever stands at its path by then, and what `cp` says of a file names a number, so no file's name is read as `cp`'s word. A restore: one file a `cp`, by its path
(`copy_command()`). Symlinks are made by the daemon in a backup (`copy_link()`): of a link that was opened `cp` copies the text of the link in /proc, a path.

**Quirks and pitfalls.**
- `-a` after `-L` undoes it: `-L` comes after it.
- It opens a source after its look at it, and where the file it opened has another number says `skipping file '...', as it was replaced while being copied` and leaves it: these words stand in coreutils 5.0, 6.0, 7.5, 9.7 and its master branch (read there, 2026-12-29). A mergerfs pool makes a file's
  number from its disk's folder and its number there (`inodecalc`, `hybrid-hash` by default; its docs), so a mover can bring this (2.42.0, the test VM, 2026-12-29: twice, in runs with a mover, in none without). The daemon reads the words (`CopyGroup.ended()`) and looks at the path again before the next batch.
- Asked to keep the SELinux context, `cp -L` of a link in /proc takes the label of that link, the daemon's own, and makes the copy with it (run with a stand-in for libselinux alone, never on a host with SELinux on). `--no-preserve=context` leaves the
  label to go over as `security.selinux`, with the other extended attributes.
- Of a FIFO, a socket or a node it asks that link for the extended attributes, and finds none: the daemon gives them (`give_left_out()`), access lists with them, and those of a link, which the daemon makes. A regular file's `cp` reads from the file.
- `cp -a` leaves on a copy the access list that its folder gave it, where the source has none. The daemon takes the default list off the group's folder; a mergerfs pool that puts a copy on another of its disks makes the folder anew there, with the list again, so where staging or the job's folder gives one each copy of the group is asked to lose it. Its mode stays the source's: with a list the group's bits are the list's mask, and `cp` set the source's mode.
- `-a` says nothing of an extended attribute that it could not keep, and ends with 0; an access list it names (`preserving permissions for`), and ends with 1. The daemon compares the names of a file's or folder's copy with the source's afterwards and gives what is missing once; a link's, a FIFO's, a socket's or a node's copy is given each of the source's. Once the vault has refused one name on a regular file, no other of its kind is asked of that file: the kind is the name's namespace, but each name of `security` or `system` that the kernel knows (`KERNEL_ATTRIBUTES`) is a kind of its own (`attribute_kind()`). A file that changed since it was opened is given nothing, and nothing is taken from its copy; one that its open file says has no name left was removed, not changed, and its copy still loses a list that its folder gave. Names that /etc/xattr.conf tells `cp` to skip are among those that it then gives. For a user other than root the kernel refuses a `user.*` set on a copy without its owner's write bit before it asks the filesystem, so the daemon gives the bit for the while, as `cp` does.
- A folder's attributes, and those of a sync, the daemon gives itself (`give_xattrs()`). It passes over what the vault does not take (`XATTR_PASSED`: EPERM, ENOTSUP, ENODATA, EINVAL, EACCES) without a word, as `cp -a` and Python's `shutil.copystat()` do, and looks again for the WARNING (`give_left_out()`). Unlike `copystat()` it goes on past an attribute that is refused otherwise (ENOSPC, EIO).
- It exits with 1 when one file of many failed and copies the others: a file that no line names is whole. A `cp` that was killed leaves the file it was at with its full size and no word, so nothing of it is taken.
- It opens one file after the other, and an open waits for another program's lease (Samba's, an NFS server's) until it is let go, 45 s at the longest (`fs.lease-break-time`). So once a `cp` has run for 10 s, each of its files is asked for by a command of its own, all side by side: `dd iflag=nonblock count=0`, an open that does not wait, which a file under no lease answers at once and which starts the time of a leased one. Only a file that it says would wait is opened again, waiting, and held by a `sleep` until the `cp`'s copies are in place, a minute at most: while a file is open for reading no new lease is given on it, so `cp` waits once (the kernel's `locks.c`; run in the test container).
- `ls -l /proc/<pid>/fd` shows which files a `cp` was given: its command line has their numbers alone.

## inotify-simple

A ctypes wrapper of the kernel's inotify calls, about 200 lines (`inotify_simple.py`). `>=1.3.5`; run on 2.0.1.

**What we use.** `INotify()`, one instance for each job's watcher, closed with it; `add_watch()` (with
`flags.ONLYDIR | flags.DONT_FOLLOW` for a folder watched without following a link) and `rm_watch()`; `read(timeout=)`,
called by the watcher's own thread only; `fileno()`, for the daemon's own FIONREAD look at the bytes the queue holds
(`queued_events()`); and `flags`, for the masks.

**Quirks and pitfalls.**
- `read()` takes all the queue holds in one `os.read()` and returns a list of every event in it, each name decoded with
  `os.fsdecode()`: a name that is not UTF-8 holds surrogates, which the daemon escapes (`storable_name()`) before a change
  list or the vault database holds it.
- Its libc calls retry on EINTR, and any other error raises OSError with its errno (ENOSPC from `add_watch()` at the watch
  limit, `fs.inotify.max_user_watches`, and EMFILE from `INotify()` at `fs.inotify.max_user_instances`, which the daemon raises then: `at_inotify_limit()`; EMFILE also where the process has as many files open as it may).
- The descriptor is close-on-exec, so the commands the daemon runs do not inherit it.
- One instance read from two threads can block past the timeout or return nothing (its docs).

## multicmd

Runs commands as subprocesses, one at a time or in parallel (`multiCMD.py`). `>=1.88`; run on 1.80 (the copies of 0.56.8 too, with their `pass_fds`), on 1.83 for 0.56.7 and 0.56.8, on 1.87 with 1.88's one change (a stand-in) for 0.56.8's copies, and on 1.88 and 1.89 (the whole suite of 0.56.11). Why that floor: 1.88 asks the kernel (`fcntl()` F_GETFD)
whether a descriptor of `pass_fds` is open, where the releases before it ask `os.fstat()`, which asks the file's own filesystem. A mergerfs up to 2.42.0 (EBADF) or an NFS server (ESTALE) answers that with an error for a file that went or was replaced since it was opened, and the whole attempt failed. And 1.80
is the first release whose watch of a running command wakes less as the command runs (below), where 1.51 (run here) and 1.79 (as multiCMD reports it, not run here) wake about
590 times a second for its whole life; the pin
`test_the_multicmd_it_runs_on_wakes_a_running_commands_thread_at_most_15_times_a_second` (tests/test_footprint.py) fails on
1.51; it counts the watching thread from 45 s of a command's age only, so it bounds that thread from that age, not at every age its
name says (1.80 steps faster in a command's first seconds). No runtime check: the declared version is the minimum it needs. From
Python 3.11 1.80 puts a command in its own process group with `Popen(process_group=0)`; before 3.11 it runs every command through an
extra interpreter (`[sys.executable, '-I', '-S', '-c', <join a group, then exec>, ...]`, read in its source, not run or timed here),
several milliseconds a `cp`, `rm` or `lsblk`, so this release requires Python 3.11 (`requires-python` in pyproject.toml; the user's
"2ms to 100ms for short commands is not acceptable", 2026-12-09; Q81 (a), the user's answer of 2026-12-15, "3.11 and newer (Recommended)").

**What we use.**
- `run_command()`: one command, waited for, giving its exit code or its task: `rm -rf` of a folder in staging or of a
  pruned version, `cp` where a vault refuses a hard link (`link_or_copy()`), `lsblk` for a disk's identity; and, not waited for, the `sh` that opens a waiting `cp`'s files ("cp" above).
- `AsyncExecutor`, for the copies of a backup (one `cp` for up to 64 files, or 16 MiB of them, given as opened files by `pass_fds`: "cp" above) and of a restore (`cp -a -T --remove-destination --reflink=auto --sparse=always`, one a file), in the C locale and without POSIXLY_CORRECT, which `main()` sets once for every command the program runs, and
  removals in parallel: its `run_command()`, `runningThreads`, `wait()`, `stop()`, `cleanup()` and `tasks`; and `kill_all()` as the daemon is told to stop, as no signal to the daemon's process group reaches a command. A backup's
  executors take their permits from the job's own semaphore (`JobControl.copy_permits`: twice the CPU count, or
  `--threads`), so it bounds the `cp` one job runs at once, and one job's copies never wait for another's. A descriptor of `pass_fds` must stay open until its command has started: the daemon holds each file until its copy is in place.
- `pretty_format_table()`, for debug lines only.

**Quirks and pitfalls.**
- A running command is watched from a thread (one of its own under `AsyncExecutor`, or among several run at once; the
  caller's for a single `run_command()`), which looks at it on a step that grows with the command's age: the old poll's (a
  sleep doubling from 100 ns to about 1.6 ms) for its first second, then a 600th of its age, at most 0.1 s. A stop, and the
  end of each output stream, wake it at once. multiCMD's own measurements of 1.80, as reported to this repo (not run here):
  about 590 wakeups a second while a command is under 1 s old, as on 1.79, about 138 at 3 to 6 s, 27 at 20 s, about 10 once
  it has run a minute; about 1.25 times 1.79's CPU in a command's first second; a short command returns as fast as on 1.79.
  Run here, in the test container, against 1.51: about 600 wakeups a second in the first second on both (medians of 25
  runs); on 1.80 then 15 a second at 40 s of age and 12 at 50 s (one run of `sleep 55`, counting its first 50 s; 1.51 about 590 throughout); the first second's CPU 4.1 ms
  against 2.9 ms (medians, each run between about 2 and 6 ms); a `true` returns in 0.20 against 0.18 ms run alone and in
  0.33 against 0.30 ms under an `AsyncExecutor` (medians of 300). The first seconds' wakeups are a known limitation
  (docs/limitations.md). Two more threads read its stdout and stderr, up to 64 KiB at a time, into lists of lines (UTF-8,
  backslashreplace), kept in memory with its task (one for each `cp`, not for each file) until the executor's `cleanup()`; a
  backup calls it at each wait of a batch, which comes at the latest once a part is full: `MANIFEST_BATCH_SIZE` (10,000) copies and
  removals queued, or a sixteenth of what the process may have open, or once the files of those copies take 16 GiB (but for the removals of what a rule or a size leaves out, which wait for one another), and a restore at each of its own parts. It stops what still runs, so it comes after the wait. The counts of wakeups above are the watching thread's alone:
  1.80's `AsyncExecutor.wait()` wakes the thread that waits 10 times a second while copies run (1.51 woke it at a copy's end or each
  3 s), so a copy past a minute costs about 20 wakeups a second, not 10 (read from its source, not run); multiCMD measured that wait at under 0.04% of a core and keeps it. A short `cp` or `rm` ends after some 11 to 15 looks in all
  (multiCMD's measurement), so the 600 looks of a first second come once for each command of a second or more, not for each copy.
- `timeout` is an inactivity timeout (no output at all for that many seconds), not a bound on the run, and 0, the default,
  turns it off: `cp` and `rm` print nothing while they work, so they run with none, and `lsblk` gets one.
  A command timed out or stopped is signalled with everything it started (its process group): SIGINT, then SIGTERM and
  SIGCONT 10 ms later, then SIGKILL a second after that if any of it is left (run on 1.80: a command that ignores SIGINT
  and SIGTERM ended 1.01 s after its stop); a timeout's exit code is 124.
- A command that no signal ends (one that waits in the kernel for a disk that does not answer) is given up a second after
  SIGKILL and another for its output, some 3 s after its stop: the task's thread ends and its `returncode` is -1, while
  the process stays (1.88, read from its source and run with its signals held back). `stop_copies()` names a copy by that.
- A command it cannot find exits 127, one it cannot execute 126, and any other error running it -1, with the error in the
  task's stderr; with `quiet` none of them prints anything.
- stdin is /dev/null. No command gets `sudo` unless asked (`use_sudo` is off by default), and the daemon asks for none.

## tee-logger

The daemon's log: each line to a log file and, for its `tee` methods, to stdout too, the journal under systemd
(`Tee_Logger.py`). `>=6.55`; run on 6.61. Why not an older one: up to 6.46 the switch to a new day's file took a lock of
its own beside its log handler's, and at midnight two threads could each wait for the other's (its own notes and source); the daemon
held one lock around every log call until 0.56.12, which hid that. And up to 6.51 it wrote each line of WARNING or above
as an xz stream of its own, which made a log with many of them 11 to 12 times as large (its notes on 6.52).

**What we use.** `teeLogger()` with `systemLogFileDir` (`--log_dir`), `programName` (`--program_name`),
`in_place_compression='xz'`, `compressLogAfterMonths=0`, `deleteLogAfterYears` (`--log_delete_years`, 2 by default),
`suppressPrintout` (`--quiet`), `noLog` (`--no_log`) and `callerStackDepth=4`; its `teeprint()`, `teelog()`, `teeerror()`,
`teeok()`, `teewarning()`, `teedebug()`, `info()` and `error()`, from every thread with no lock around them. The commands (status, history, restore) use one that
writes nowhere (`systemLogFileDir='/dev/null'`, `noLog`, `suppressPrintout`), and the one the module makes at import,
until `main()` makes the daemon's, writes no file.

**Quirks and pitfalls.**
- The log is `<log_dir>/<program>_log/<YYYY-MM-DD>/<program>_<YYYY-MM-DD>.log.xz`, a new day's folder and file after local
  midnight, with `<program>_latest.log.xz` a link to the file in use. The file is a run of whole xz streams: read it with
  `xzcat` or `xz -dc`.
- Lines are held in memory and written as one xz stream at a line of WARNING or above, for one such line in 30 s at most, every 30 s (a flusher thread of
  its own), at 1 MiB and at close, so a SIGKILL loses up to the last 30 s of lines, error lines too
  (run on 6.61: 1 of 5 lines there; a power cut, also what
  the kernel had not written yet). What the `tee` methods print, and so the journal, has every line.
- `info()` and `error()` write to the log file only; the `tee` methods also print, unless `--quiet`. A line the journal,
  and an alert reading it, must see goes through a `tee` method.
- It prints a line with its line break in one write (`printWithColor()`), and its log file's handler appends each
  record whole under the handler's own lock (both read from its source). One write is not always one whole line: into a
  full pipe a write of more than 4,096 bytes (`PIPE_BUF`) is not atomic, and the daemon's lines reach 16,384 bytes, so
  another thread's marker (FAILED, NOT BACKED UP) could land inside such a line, where the log alerts never
  see it. So the daemon's stdout and stderr hold a lock for each write (`WholeLineStream`). A record is made before its line is printed: an output that stops reading (a stuck journal) stalls each
  thread at the next line that it prints, which is in the log file, and nothing that the thread would say after it is. Two threads' lines can stand in another order in the file than on the output.
- `callerStackDepth` counts its own frames too: 4 names the line that called the function which called `teeerror()`, `teeok()`, `teeprint()` or `info()`, and 5 is that line for `teewarning()` and `teedebug()`, which go
  through `teelog()` (`tests/test_log_lines.py` reads the log file for each).
- Day folders older than `deleteLogAfterYears` are deleted at the start and after each midnight, by a thread of its own
  that is not a daemon thread (the interpreter's exit waits for it); compressing old ones is off (0).
- A log folder it cannot make falls back to a private folder under the system's temp folder, then to stderr.

## tsvz

Reads and appends tabular text files, separated by tabs, commas, pipes or NULs (`TSVZ.py`). `>=3.39`; run on 3.39, 5.34 and 5.36 (the whole suite of 0.56.11): the change list and the journal are the same bytes from both, and 12,000
random rule files and the sample files of 0.27 to 0.56.5 read alike.

**What we use.**
- `readTabularFile()` for the rule file, with `correctColumnNum`, so a rule file of an older release with fewer columns
  reads (that file's own first line is handed to it as the header), and `openFileAsCompressed()` and `get_delimiter()` to read the rule file's
  text beside it, for its first line and the number of each line: a rule file named `.gz`, `.xz` or `.bz2` is read through that compressor, and one named
  `.zst` only on Python 3.14 and later (`compression.zstd`): before it tsvz logs that it cannot open the file with zstd
  and reads its compressed bytes as they are.
- `appendLinesTabularFile()` for each version's change list (`.modified_contents.nsv`, `prepare_change_list()`). It is appended in its private folder under
  `CHANGE_LIST_TEMP_NAME` (`writing.modified_contents.nsv`), which keeps the list's extension for the separator's sake, with
  `strict=True`, then fsynced and renamed to its name (round 0.56.1).

**Quirks and pitfalls.**
- The separator comes from the file's name: NUL for `.nsv`, comma for `.csv`, a pipe for `.psv`, else a tab. In a cell,
  the separator is written `<sep>`, a line feed `<LF>`, and the text `<sep>` or `<LF>` itself `</sep/>` or `</LF/>` (so a
  cell holding `</sep/>` or `</LF/>` itself reads back as `<sep>` or `<LF>`, on 3.39 and 5.34).
- An append that holds a row checks each header cell it is given, as given, to be a part of that cell of the file's first line, as written (a substring's test), and with `strict=True` raises
  where one is not: a header cell must hold nothing that is written otherwise. A `<sep>` or `<LF>` in it is written `</sep/>` or `</LF/>`, so every append of a change list with a row would fail,
  the first part's too (an append of no row checks nothing). So a list's first cell holds each name of the job's path as JSON with `<` as `\u003c`.
- Its reader right-strips every cell, so the change lists are read by the daemon's own `iter_change_list()`, which keeps
  trailing spaces; tsvz reads the rule file only.
- Text is written as UTF-8 with `errors='replace'`, so a surrogate (a name that is not UTF-8) would be written as `?`:
  `storable_name()` escapes such names first.
- Each row is padded or cut to the header's column count.
- Reading, a line starting `#` is a comment but `#_defaults_#`, whose cells fill the blank cells of later lines; a later
  line with the same first cell replaces an earlier one, and a line with a name and no other cell drops that name (the
  daemon warns of a job name on more than one line, naming the line it uses, by `rule_lines()`).
- With `strict=False`, a file it cannot create is logged at error level and the append returns without writing or
  raising, and so is a header whose write fails after the open (a full disk), which leaves a 0-byte file that a flush
  (`fsync_path()`) passes: the flush that follows raises where the file is missing; an fsync can fail for its own reasons too.
  The change list's `strict=True`
  raises `FileNotFoundError` in both cases (verified in tsvz 3.39: `_verifyFileExistence()` raises it, before any header
  check is made), and `prepare_change_list()` discards its private folder for it, so no version commits without its list
  or with a 0-byte one.
- It holds four copies of the rows it is given to append, so a change list is given to it 10,000 rows at a time (`prepare_change_list()`, round 0.56.4).
- Its look for the file it appends to is `os.path.isfile()`, so a look that fails (EIO, ESTALE) reads as "not there", and with `createIfNotExist=True` the file is made
  anew, empty (`_verifyFileExistence()`, 3.39 and 4.9; from 5.0 on it is made only where none is there: run on 5.0, 5.20 and 5.21): only the first part of a change list passes it.
- 5.34 reads what is intact of a damaged compressed rule file, with a warning of its own that names the damaged part,
  where 3.39 failed on the file (`EOFError`, `BadGzipFile`): the jobs in the intact part start and the others do not. With
  nothing intact the file has no rules.
- On 5.34 the error for a file it cannot make carries no errno (`_verifyFileExistence()` raises it outside its `except`
  block), so a disk that is full at a change list's header is logged as a Python traceback, not as a full disk with its
  way out, and the copies are not given back at once. No version is committed, as on 3.39 (run).
- 5.34 takes locks and reads the file three times for each part it appends, where 3.39 read it once (a first version of
  20,000 files cost the same), and keeps a lock object for each path it wrote until the process ends: each version's list
  has a new path, so some 400 bytes stay a version (run: 3,000 lists, 3,000 entries).
- tsvz 3.39 declares PyPI's `argparse` (1.4.0, a backport from 2015) as a dependency (multiCMD 1.51 did too; 1.80 declares
  none): harmless while the standard library comes before site-packages on `sys.path`, as in a normal install; a
  `PYTHONPATH` that puts site-packages first loads the backport in place of the standard library's.
