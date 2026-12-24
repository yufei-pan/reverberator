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
| R1 | Fix now; a rest accepted (Q183) | Each change list names the path its job went by: `history` reads the version by it, `restore` says whose files it hands out | 60 in, 16 out (built) |
| R2 | Fix now | A run again leaves its own waiting copies alone | 15 in, 20 out |
| R3 | Fix now; a rest to accept (Q172) | A read-only file restored alone off a pool goes in place by a rename that refuses a taken name; every other file as before | 18 in, 9 out |
| R4 | Not built; a known limitation (Q173) | Nothing | - |

An idle daemon and a batch pay nothing.

## R1. A folder's history after a change of the job's path

**As built.** The first design told the path of then from a list's rows and the version together; its reviews broke that rule, and it is not in.

**What the operator sees.** The path in a job's row goes from `/srv` to `/srv/data`. A version holds places below the job's path, not whole paths: its `sub` was `/srv/sub` before the change and is `/srv/data/sub` after it. With no word:
- **A restore hands out another folder's files.** `restore /srv/data/sub --version 1`, of a version from before, gives the files of `/srv/sub`, exit 0; `restore /srv/data --version 0` gives the whole of `/srv` (run). Giving `--version`, as README advises, leads into this, not out of it.
- **`history` of a folder leaves versions out,** down to the oldest alone, which a restore with no `--version` takes unasked. On random jobs, their path moved up (run): 1,207 of 2,232 changes listed, and 152 versions that changed nothing there.

**Cause.** A change list names whole paths, `path_history()` reads each by the job's path of today, and nothing stored says the path of its time.

**Change.**
1. **Each change list's header names the path the job went by:** its first cell, `path`, is `path under "/srv/data"`, and, where a link leads elsewhere from that path as the list is written, `path under "/photos", "/disk/photos"`: the path the rows lie below, then where it led; each name JSON with `<` as `\u003c`, so that tsvz writes any name as given (`prepare_change_list()`, which takes the path with no default). A first version's list too, which holds no row. Every reader of a list's rows skips the first line, in this program and in 0.54.1, 0.56.3 and 0.56.4 (read).
2. **`history`** reads each list by the first of those names (`made_under()`). A line of a version made under another one ends with the entry's name of then: `(as /srv/sub)`, in the picker too. A list that names no path, an older release's or a damaged one, is read as 0.56.4 reads it, its `cannot be told` line included.
3. **`restore`,** once a version is picked, whichever way, and before the question of a whole job in place, says on stderr where it was made under another path:
   `V1 was made while the job went by /srv: restoring its /srv/sub; its /srv/data/sub is --job J data/sub`
   The second half only where the version holds that place; `./` before a place that begins with `-`; with `--in-place` it ends `, into a folder (in place that would go to /srv/data/data/sub)`, as no command puts that place of the version at `/srv/data/sub`. No line with `--accept`, which copies nothing. The restore goes on with the place typed: whoever moved the files into `/srv/data` before the edit wants `sub`, and nothing tells which.
   Of a list that names no path: `V1 was made while the job went by another path: what is restored for /srv/data/sub may be another folder's`, where a row of it lies outside today's path and the folder of the first such row does not lead into today's path by links of one's own (a link another user can turn does not count). So these lists say nothing after data was moved to another disk and a link left in its place; nor after a link was left at the former path to another folder, whose files are then handed out with no word, as the links of today are all there is to ask.
   Of a list that cannot be read, or whose first line gives neither a path nor the header of an older release (damaged, or an empty file made by hand as a refusal's step has it): `V1: its change list does not tell under which path it was made: what is restored for /srv/data/sub may be another folder's`, on every restore of that version, the path changed or not; no exit code changes.
4. **Another path:** the path of today is none of the names the header gives, compared as text (label and line alike); no command looks at what is at the former path. So a daemon started before the disk of a link was there makes no other path of it, its lists naming the link and where it led; and after the data was moved to another disk and a link left in its place, label and line are said of files that are the same folder's (a true line that need not be). As first built the links of today were asked: no line once a link was left at the old path to the new folder, and each command looked at the former path.

**Out:** the guess, its first rows, its walks; a row of version 0's own.

**With the path never changed no word differs** from 0.56.4's, but for the line of a damaged list above: random jobs, with new lists, old ones and both in one vault (run).

**Where it is wrong:** versions made before 0.56.5 (Q183). A path changed after the first backup by this release was told right in all of 23,806 looks, 18,073 of them with the path changed and 5,733 not (run, on the draft of the header).

**Left as it is:** a history runs from one folder into the other, now labelled. After a change from `/srv/data` to `/srv`, `restore /srv/data/sub --version 1` is refused as today; `--job J sub` reaches it.

**Cost** (run, warm, 300 versions of 20 changed files, against 0.56.4): `history` of the job 150 ms and 150, of a file 158 and 162; under another path 166 and 152, 179 and 166 (measured before item 4 was simplified, which takes looks away and adds none). `restore --version 0` of a file 12.5 and 12.6. A restore of a version with an older release's list reads that one list to its first row outside today's path: 0.7 s for a million rows inside it. Cold is not measured (VM, 4).

**Tests:** tests/test_job_path_changed.py. **These turn:** the forms of test_restore.py's and test_process.py's on a path the records name, which are told now.

**Docs.** README lines 12, 131 and 132; docs/deps.md on tsvz's check of a header; the entry of Q183; a lesson.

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
2. R1 beside them: it touches none of their code.

No design check is left. R2 and R3 get a security review, as they remove and place files. The prototype ran the restore's, history's and the readers' test modules, not the whole suite.

## For the test VM (as root), on the built code

1. **R2, exFAT and a Samba share:** `Sub/x`, `sub/y`, a restore stopped (SIGINT) at its first copy, then one killed (SIGKILL) there, each run again, eight times. ce526b2 fails `Sub/x` in some; the change: exit 0, both files right, no `.reverberator-partial` left.
2. **R3, one 0444 file alone** on the share again, 555; on ext4, XFS, f2fs, exFAT, ntfs3, ntfs-3g, sshfs and NFS, the mode 0.56.4 leaves there: exit 0, one `renameat2` where the copy keeps that mode (not on exFAT or ntfs-3g), and a `link` only where none was asked or it was refused. On a real pool: `link` and `unlink`, as today.
3. **R3, a share, a name this machine does not know of:** once the copy is made, the name in another case made on the server and the folder listed here. The call to confirm on R3 stays whatever it prints.
4. **R1, cold:** 300 versions on f2fs, the caches dropped: `history` of one file and `restore --version` of the oldest, against ce526b2. Over 10 ms a version (3 s here, a wait one notices): back to the design.

## Questions

**Q172 (R3). A read-only file restored onto a mergerfs pool with a Windows share among its disks comes out hidden and writable where it lands on the share, with no word. A known limitation?** 0.56.4 made this wider: it meets every read-only file of any restore onto such a pool (run in the VM), in 0.56.3 a file restored alone (read). Why not fix it: on a pool a copy goes in place by a hard link, as a rename there takes the files of a disk that comes back. The way out is a restore off that pool. Looked at again when somebody has such a pool; yours is not known to be one. You did not ask for this; your words: "Support pools with a limitation" (2026-11-04).
- (a) Yes (Recommended), no code.
- (b) Make each read-only copy writable before its link and read-only after it: two more calls for each such file on every pool. After a kill between them a folder's restore run again puts the mode right; a file restored alone would keep the wrong one.

**Q173 (R4). A restore onto a disk that is full to the last block once its last file is in place ends with exit 1, though every file is there. A known limitation?** The line names the cause (`No space left on device`); the same restore run again copies everything again, and ends once there is room. On a pool it is the disk that holds the restore's marker, since 0.56.4. Rare: mergerfs makes no new file on a disk with less than 4 GB free, by default. Why not fix it: the way on that was drafted can end where no command finishes the restore. Looked at again if somebody meets it. You did not ask for it by name; it is one of the deferred fixes ("Fixes round (Recommended)", 2026-11-14).
- (a) Yes (Recommended), no code.
- (b) Build the way on: exit 0 on such a disk, but a restore stopped while its folders get their owners can only be begun afresh.

**Q183 (R1), in place of Q174, whose ground was wrong. A restore of a version made before 0.56.5, while the job went by another path, can still hand out another folder's files with no word. A known limitation?** Decided: yes (chief, 2026-12-24); docs/limitations.md has it, and why no rule guesses the path.

## Calls to confirm

- R1: a restore of a version made under another path says so and goes on with the place typed.
- R1: after a change of path a folder's history lists only the versions that changed it (0.56.4: each it cannot tell); lines can end with `(as <path>)`.
- R1: a file format changes: the first cell of a change list's first line names the path the job went by.
- R3: a read-only file restored alone onto an SMB share can replace, with no line, a file that another machine made there while it copied: one whose name differs in case alone, if a program here lists the folder just as the copy ends, or any name in the moment of the rename itself. 0.56.4 left that file and said so, but there every such restore came out hidden and writable.
- R4 is not built.
