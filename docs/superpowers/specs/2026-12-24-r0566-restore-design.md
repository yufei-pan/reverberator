# Round 0.56.5: history and restore

For the release after 0.56.4 ("0.56.5" is provisional), on branch `r0566`: four deferred entries of docs/limitations.md. The daemon's parts have their own spec. Line numbers: reverberator.py at ce526b2 (0.56.4 as gated), a guide only.

**Run**: by this round's spec writers and checkers in the container, on that code or a prototype. **Run in the VM**: on real filesystems, in round 0.56.4's sessions or on 2026-12-24. **Read**: from the code. **Reasoned**: neither. **[added]** marks what the user never asked for. Prototype and tests: `.superpowers/r0566/restore/rev/`.

## The user's words

- 2026-11-03: "I want this to be as light and as fast as possible" and "simpler and smarter is better"
- 2026-11-04: "one of the core for reverberator is reuse existing linux features and easy browse / restore"; "Support pools with a limitation"
- 2026-12-22, twice against a redesign: "Fill it in place, as today" and "Close it itself, as today"

What the user runs: four jobs, every vault an f2fs disk mounted alone; two monitored folders on a mergerfs pool. No restore onto a share is known of: R2 and R3 are for others.

## Summary

| Part | Bucket | What changes | Lines, with comments |
|---|---|---|---|
| R1 | Fix now; a rest to accept (Q174) | `history` reads each version by the path of its time, `restore` says whose files it hands out | 65 in, 28 out |
| R2 | Fix now | A run again leaves its own waiting copies alone | 15 in, 20 out |
| R3 | Fix now; a rest to accept (Q172) | A read-only file restored alone off a pool goes in place by a rename that refuses a taken name; every other file as before | 18 in, 9 out |
| R4 | Not built; a known limitation (Q173) | Nothing | - |

An idle daemon and a batch pay nothing; a first backup writes one row more.

## R1. A folder's history after a change of the job's path

**What the operator sees.** The path in a job's row goes from `/srv` to `/srv/data`. A version holds places below the job's path, not whole paths: its `sub` was `/srv/sub` before the change and is `/srv/data/sub` after it. With no word:
- **A restore hands out another folder's files.** `restore /srv/data/sub --version 1`, of a version from before, gives the files of `/srv/sub`, exit 0; `restore /srv/data --version 0` gives the whole of `/srv` (run). Giving `--version`, as README advises, leads into this, not out of it.
- **`history` of a folder leaves versions out,** down to the oldest alone, which a restore with no `--version` takes unasked (:22307). On random jobs, their path moved up (run): 1,207 of 2,232 changes listed, and 152 versions that changed nothing there.

**Cause.** A change list names whole paths, `path_history()` (:21537) reads each by the job's path of today, and nothing stored says the path of its time. But a version and its list tell it together: what a row says of `/srv/data/sub/a` was done to the version's `data/sub/a` if the job went by `/srv`, to its `sub/a` if it went by `/srv/data`.

**Change.**
1. **`made_under(job_vault, below, version, monitor_path, reading)`,** new: the path the job went by as `version` was made. `below` is the version before it, `monitor_path` the path found for the version after it (today's for the newest). The rule:
   - Of the list's first 50 rows it asks `monitor_path`, if they all lie in it, then each folder from `/` down to the one they all lie in: the answer is the first under which one of them fits.
   - A row fits where the rest of its name, looked up in both versions, shows what the row says: `delete`, held before and gone now; any other event, held now, and another entry than before (`same_landing()`) or none before; `attrib`, held now.
   - `attrib` rows are asked only where none of the others fits under any folder, as a change of attributes can leave the entry the same. They alone may name the asked folder itself: the job's own folder has no other kind of row.
   - Nothing fits, or the list is empty or cannot be read: `monitor_path`. So a damaged list stops no restore.
   - It looks with `walk_folder()`, not `read_walked()`, which can wait for a running batch at a missing entry. It opens the list inside the retry of `listed_path_changes()` (:21495, now `of_change_list()`), as a commit renames it.
   - Why 50: it told lists of 20,000 rows right (run), and each row can cost two looks a folder asked.
2. **`path_history()`** carries the path from the newest version down and reads each list by it, a file's too, which then says `modified` where it said `changed`. A line of a version made under another path ends with the entry's name of then: `(as /srv/sub)`. It is a field of `HistoryRow` that `format_history_row()` writes, so the picker shows it too. The oldest version's list is opened too, for its path alone.
3. **`restore_command()`:** once a version is picked, whichever way, and before the question of a whole job in place, the path is carried down to it. Where it is not today's, one line on stderr:
   `V1 was made while the job went by /srv: restoring its /srv/sub; its /srv/data/sub is --job J data/sub`
   The second half only where the version holds that place; no line with `--accept`, which copies nothing. The restore goes on with the place typed: whoever moved the files into `/srv/data` before the edit wants `sub`, and nothing tells which.
4. **[added] A first version names its root:** `if root_named or latest_version_info is None:` (:9127), the row a later version writes when the root itself changed. A first list is empty today, so where the path was put right just after the first backup, the likeliest change of all, that version would stay without label and line (run). The log line at :9215 keeps its condition.

**Out:** `elsewhere` (:21480), its text in `counts_phrase()`, an argument of two functions.

**With the path never changed nothing differs:** none of 4,180 versions told wrong, and in 96 random jobs the history of every file and folder is row for row 0.56.4's (run).

**Where it is wrong** (run, random jobs): 1 or 2 of 2,094 versions after one change of path (up, down, beside, to `/`, far), 14 of 2,444 with a new path every fourth batch; with the same names at every depth, on purpose, 8 to 17 of 2,086 and 79 of 2,616. It takes a list of attributes alone, or of very few rows, that fits two paths. Its label and restore line are then missing or wrong; of the 2,232 changes above 2,229 or 2,230 are listed, and at most 2 versions too many. The files are the place's, as today. And a first version from before this release has an empty list, so it takes the next version's path. Both are Q174.

**Left as it is:** a history runs from one folder into the other, now labelled. After a change from `/srv/data` to `/srv`, `restore /srv/data/sub --version 1` is refused as today; `--job J sub` reaches it.

**Cost.** `history`: 34 ms became 38 for a file over 22 versions of 1,000 to 20,000 rows, 45 to 48 under another path (run, warm). `restore` reads the start of each list from the newest version down to the one picked, where `--version` reads none today: some 0.2 ms a version, warm. Cold is not measured (VM, 4).

**Tests** (container; run on the prototype but for `--at`):
- The path moved up, down, by three levels, beside, and right after the first backup: `history --files`, the picker, `--version`, `--at`, a whole job; 0.54's plain trees. Fail today.
- **Two false hits, a test each,** the path unchanged: `mv k g/k; mv g h` in one batch, which the first row alone reads as another path; `log` moved into `archive`, `archive` renamed, a new `log` made.
- **The unchanged path as a property** over random jobs, by events and by comparison: `made_under()`, asked from the job's path, answers it for every version, and no line has a label.
- A list that cannot be opened, and one of zeros alone: exit 0. The line without its second half; none with `--accept`.
- **These turn:** test_history.py:286 and :547 (each list opened twice, the oldest's once), three forms of test_restore.py:1667; with item 4 the `[first_backup]` form of two in test_r_scan.py (:4754, :4817).

**Docs.** README line 131, for its sentence on another path and the advice to give `--version`: "A version made while the job went by another path (its row was edited since) is read by that path, and its line ends with the name the entry had then: (as /srv/sub). After a change from /srv to /srv/data the history of /srv/data/sub goes on into what was /srv/sub, and the /srv/data/sub of that time is --job NAME data/sub; after the reverse it is --job NAME sub." Line 132: a restore of such a version says so in one line. The entry becomes Q174's. The lesson (docs/lessons.md is at 78 KB of its 80): a record that names things by a path that can change also says which path that was.

## R2. A run again in two folders that are one

**What the operator sees** (the entry "A restore run again fails a file of two folders ..."): `Sub/x` and `sub/y` on exFAT or a Windows share, a stopped restore run again: `FAILED .../Sub/x: [Errno 2] ...`, exit 1, at each run again.

**Cause.** A run again removes what a killed run left half copied in each folder as it comes to it (:24103). `remove_stale_partials()` (:23140) knows such a copy by its name's form alone; at the second name of one folder this run's own copies wait there.

**Change.** It leaves the names in `pending`, this run's copies not yet in place: 1,000 at most, compared only where a name of that form is found. The function says its own warning, so the two local functions around it (:24003, :24335) go. An older run's copies go as today. The entry's idea, copies named by the run, is not taken: the run knows its copies already. A copy's name and place still come from `partial_copy_path()` alone.

**Test** (container, tests/test_restore_disk_back.py): the second folder stood in for by a link to the first; x waits as the second is met; an older run's copy planted there goes, x and y are restored, exit 0. Fails today (run). Three stand-ins take new arguments.
**Docs:** the entry goes.

## R3. A read-only file restored alone onto a Windows share

**What the operator sees** (the entry of that name): a 0444 file comes out hidden and writable, exit 0, with no line.

**Cause.** A file restored alone goes in place by a hard link, and the copy's own name is removed after (:22749, :22759). The server refuses to remove a read-only name; the client takes the attribute off, hides the name and removes it, and both names are one file.

**Change.** Off a pool a file restored alone whose copy nobody may write (no write bit in its mode) goes in place by `renameat2()` with `RENAME_NOREPLACE`, which refuses a name taken, with no look before it: the file has one name all the while. Any failure of it but a name taken leads on to the hard link, as today (EINVAL on sshfs, run in the VM, and on NFS, from memory; EPERM in a folder that lets names be made and none removed), and where the link fails too to a look and a plain rename, as today. Every other file alone goes by the hard link, as in 0.56.4: only the read-only file comes out wrong by it, and a share's client asks its server to replace on a rename, with the flag too, but not on a link (read from the kernel's source). So there the rename's refusal is this machine's knowledge alone, and the link's is the server's own. exFAT and ntfs-3g keep no mode 0444, so no rename is asked there.

**Run in the VM** (Samba over ext4): a 0444 file alone comes out 755 and hidden with 0.56.3 and 0.56.4, and 555 and read-only by the rename, as a folder's restore leaves it with all three.

On a pool the link stays first, as a rename there takes the name off every other disk; so too where the target's folder could not be opened, and nothing tells whether it is on a pool (`disks` is None at :23988). `place_new_entry()` (:22631) gets one argument, set for a read-only file alone off a pool; `rename_exchange()` takes the flag as one.

**A folder's restore stays as it is,** a look and a plain rename a file off a pool. No other user can make a name in that folder (0700), so the flag would gain nothing, for a failed call a file where a filesystem lacks it, or a first refusal to remember.

**What it leaves:** Q172. And for a read-only file alone onto a share, the rename does not refuse every taken name, as the link does (run in the VM, a folder's restore: names that differ in case alone, while a program here lists the folder), and a look before it would be answered from the same listing: the call to confirm on R3.

**Test** (container, tests/test_restore.py): a removal stood in for as the share makes it: a 0444 file alone keeps its mode (fails today, run). The rename, the link and neither for a 0444 file, each with and without a file that comes right before the call, which the first two leave and name; a file that may be written, a symlink and a FIFO go by the link; a rename refused with EPERM goes on to the link and ends with 0.56.4's warning. One test turns: test_restore.py:479 (its stand-in takes the argument).
**Docs:** the entry becomes Q172's; the comments that name the link follow.

## R4. No room for the marker's last state: not built

**What the operator sees** (the entry "A restore onto a pool whose disk with the restore's marker is full ..."): exit 1 though every file is there. Once the files are on disk the marker is written anew, without "not known to be on disk", which needs a free block (:24163).

**Drafted:** without that write the restore went on, gave the folders their owners and removed the marker. **Out, because** a stop while it gives the owners then leaves a restore that no command finishes (run by two readers): `--accept` is refused, as the marker still says "not known to be on disk", and a run again refuses each folder that is another user's by then. Today one run again ends it once there is room. That stays: Q173.

## Order

1. R2, then R3, then any other change of this round to a restore's copies, by one builder.
2. R1 beside them: it touches none of their code. Its item 4, the daemon's, is a commit of its own.

No design check is left. R2 and R3 get a security review, as they remove and place files. The prototype ran the restore's, history's and the readers' test modules, not the whole suite.

## For the test VM (as root), on the built code

1. **R2, exFAT and a Samba share:** `Sub/x`, `sub/y`, a restore stopped (SIGINT) at its first copy, then one killed (SIGKILL) there, each run again, eight times. ce526b2 fails `Sub/x` in some; the change: exit 0, both files right, no `.reverberator-partial` left.
2. **R3, one 0444 file alone** on the share again, 555; on ext4, XFS, f2fs, exFAT, ntfs3, ntfs-3g, sshfs and NFS, the mode 0.56.4 leaves there: exit 0, one `renameat2` where the copy keeps that mode (not on exFAT or ntfs-3g), and a `link` only where none was asked or it was refused. On a real pool: `link` and `unlink`, as today.
3. **R3, a share, a name this machine does not know of:** once the copy is made, the name in another case made on the server and the folder listed here. The call to confirm on R3 stays whatever it prints.
4. **R1, cold:** 300 versions on f2fs, the caches dropped: `history` of one file and `restore --version` of the oldest, against ce526b2. Over 10 ms a version (3 s here, a wait one notices): back to the design.
5. **R1, a vault on a share mounted `noserverino`,** where any entry can count as another one (reasoned): the path unchanged, no label; moved up and down, the right ones.

## Questions

**Q172 (R3). A read-only file restored onto a mergerfs pool with a Windows share among its disks comes out hidden and writable where it lands on the share, with no word. A known limitation?** 0.56.4 made this wider: it meets every read-only file of any restore onto such a pool (run in the VM), in 0.56.3 a file restored alone (read). Why not fix it: on a pool a copy goes in place by a hard link, as a rename there takes the files of a disk that comes back. The way out is a restore off that pool. Looked at again when somebody has such a pool; yours is not known to be one. You did not ask for this; your words: "Support pools with a limitation" (2026-11-04).
- (a) Yes (Recommended), no code.
- (b) Make each read-only copy writable before its link and read-only after it: two more calls for each such file on every pool. After a kill between them a folder's restore run again puts the mode right; a file restored alone would keep the wrong one.

**Q173 (R4). A restore onto a disk that is full to the last block once its last file is in place ends with exit 1, though every file is there. A known limitation?** The line names the cause (`No space left on device`); the same restore run again copies everything again, and ends once there is room. On a pool it is the disk that holds the restore's marker, since 0.56.4. Rare: mergerfs makes no new file on a disk with less than 4 GB free, by default. Why not fix it: the way on that was drafted can end where no command finishes the restore. Looked at again if somebody meets it. You did not ask for it by name; it is one of the deferred fixes ("Fixes round (Recommended)", 2026-11-14).
- (a) Yes (Recommended), no code.
- (b) Build the way on: exit 0 on such a disk, but a restore stopped while its folders get their owners can only be begun afresh.

**Q174 (R1). After a change of a job's path a restore can still hand out another folder's files with no word, in two rare cases. A known limitation?** One: a job's first version from before this release, its path changed right after it. Two: a version in which only modes, owners or times changed, or very little, where the old and the new path both hold an entry of that name (1 or 2 in 2,000 versions of random jobs). The line is then missing, or names the wrong path; for the others it is right. Why not fix it: nothing in the vault tells more. Looked at again if somebody meets it. You did not ask for this; your words: "easy browse / restore" (2026-11-04).
- (a) Yes (Recommended), no more code.
- (b) The daemon also notes each change of a job's path in the vault database: some 12 lines and one more thing stored. It ends case two for versions made from then on, but not case one.

## Calls to confirm

- R1: a restore of a version made under another path says so and goes on with the place typed.
- R1: after a change of path a folder's history lists only the versions that changed it (0.56.4: each it cannot tell); lines can end with `(as <path>)`.
- R1 **[added]**: a first version's change list holds one row, the monitored folder's own.
- R3: a read-only file restored alone onto an SMB share can replace, with no line, a file that another machine made there while it copied: one whose name differs in case alone, if a program here lists the folder just as the copy ends, or any name in the moment of the rename itself. 0.56.4 left that file and said so, but there every such restore came out hidden and writable.
- R4 is not built.
