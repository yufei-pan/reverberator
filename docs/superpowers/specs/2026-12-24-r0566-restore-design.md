# Round 0.56.5: four deferred entries of history and restore

For the release after 0.56.4 ("0.56.5" is provisional), on branch `r0566`. The daemon's parts have a spec of their own. Line numbers are of reverberator.py at ce526b2 (0.56.4 as gated), a guide only.

**Run** means run by this spec's writer in the container, on that code or on a prototype; **run in the VM** means in round 0.56.4's sessions, on real filesystems; **read** means from the code; **reasoned** is none of these. **[added]** marks what the user never asked for. The prototype and its tests: `.superpowers/r0566/restore/`.

## The user's words

- 2026-11-03: "I want this to be as light and as fast as possible" and "simpler and smarter is better"
- 2026-11-04: "one of the core for reverberator is reuse existing linux features and easy browse / restore"; "Support pools with a limitation"
- 2026-11-14: "Fixes round (Recommended)" (deferred entries are the next round's planned work)
- 2026-12-22, twice against a redesign: "Fill it in place, as today" and "Close it itself, as today"

What the user runs: four jobs, every vault an f2fs disk mounted alone; two monitored folders on a mergerfs pool. No restore onto a share is known of: R2 and R3 are for others.

## Summary

| Part | Bucket | What changes | Code lines |
|---|---|---|---|
| R1 | Fix now; a rest to accept (Q1) | Where a change list names nothing in a folder that is not the same one, `history` looks at the folder itself | 29 in, 12 out |
| R2 | Fix now | A run again leaves its own waiting copies alone | 13 in, 19 out |
| R3 | Fix now; a rest to accept (Q2) | Off a pool a file goes in place by one rename that refuses a taken name; the hard link is for pools alone | 9 in, 7 out |
| R4 | Fix now | With no room for the marker's last state the restore goes on, where the marker goes next | 6 in, 3 out |

An idle daemon and a batch: nothing, in all four. Only `history` and `restore` change.

## R1. A folder's history after a change of the job's path

**What the operator sees** (the entry "After a job's path is changed to a folder above or below the old one ..."): the path in the row goes from `/srv` to `/srv/data`, or back. `history` of a folder can then show the oldest version alone, and `restore` with no `--version` takes that one without asking (:22307). A wrong answer with no word.

**Cause.** `path_history()` (:21571) asks two different questions. A file changed where the two versions hold different copies of it (`same_landing()`, :21510): the walks say so, whatever the list names. A folder changed only where the version's change list names something below it, by the job's path of today. 0.56.4 also lists a version whose list names files outside today's path (`counts['elsewhere']`, :21482); after a move up or down every name can lie inside it.

**Does anything tell under which path a version was made?** No (read): the change list holds whole names and nothing says where the job's path ends in them; the version folder's record holds the owner, mode, times and attributes; the vault database holds no path, the rule file today's alone. One row in the database at each change of path would tell it from now on, for no byte a version. Not taken: it is wrong with no word for a path changed before the upgrade and after a lost database, where the versions themselves answer.

**Change.** Where the list names nothing in a folder and the two walks end in different folders, the folders are looked at:
- `holds_other_entries()`, new, 20 lines: whether one holds a name the other lacks, or an entry of another inode, at any depth. Only folders whose walks end apart are listed: a forward link leads to the next version's own entry, so all behind it is the same. Where a batch writes it waits first, as `read_walked()` does; a folder that cannot be listed counts as different.
- `path_history()`: a folder is listed where its list names something in it, as today, or where that look finds a difference.
- `elsewhere`, its branch and the `monitor_path` argument go: where nothing is counted, `counts_phrase()` gives today's text (`what changed, if anything, cannot be told: its change list names the files under another path`).

**Why the walks alone do not do:** a file that came and went in a folder between two backups moves the folder's time, so the version before gets a folder of its own there, and the list names nothing. The first form of this change listed each such version (run).

**Run,** on 56 random jobs, 1,002 versions, made by comparisons, by events, and by events with no exchange of two names (as on a pool): 2,900 times two neighbouring versions held a folder, 1,013 of them with something named in it. With the path as it was, each folder's history lists what it lists today, no version more or less. With the path moved up it lists all but 27 of the 1,013, each a file's mode or time changed alone under Only Sync Attributes, and none too many.
**Cost:** nothing where the list names something or the walks end in one folder; else some 2 to 3 ms for 1,000 entries of the folder (run: 4,000 in one folder, 8 to 11 ms). A version that 0.54 made is a plain tree, gone through whole (run: 4,000 files in 400 folders, 19 ms).

**What changes beside the fault:** after any change of path only the versions in which the folder differs are listed, where 0.56.4 lists every one: the picker offers what differs.
**What it leaves:** Q1. Also, where the old and the new path both hold a folder at one place (`/srv/sub` and `/srv/data/sub`), its history runs from one into the other, as today: a version holds places, not paths.

**Test** (container, tests/test_history.py, tests/test_restore.py): the path moved up and down; the versions that changed the folder are listed, an unchanged neighbour's and one whose time alone moved are not, the picker asks; versions made after the change read as ever; versions of plain trees with hard links, as 0.54's are. Run: fails today with the oldest version alone. Three tests turn: tests/test_history.py:285 and tests/test_restore.py:1666 (an unchanged folder is no longer listed), and the one on a job of `/`, whose stand-in versions share no inode.
**Docs:** README line 131: a version made under another path is shown for each folder that differs in it; the sentence that asks for `--version` goes. The entry becomes Q1's. A line in docs/lessons.md, which is at 78 KB of its 80.

## R2. A run again in two folders that are one

**What the operator sees** (the entry "A restore run again fails a file of two folders ..."): `Sub/x` and `sub/y` on exFAT or a Windows share, a stopped restore run again: `FAILED .../Sub/x: [Errno 2] ...`, exit 1, at each run again.

**Cause.** A run again removes what a killed run left half copied in each folder as it comes to it (:24103). `remove_stale_partials()` (:23148) knows such a copy by its name's form alone; at the second name of one folder this run's own copies wait there.

**Change.** It leaves the names in `pending`, this run's copies not yet in place: 1,000 at most, compared only where a name of that form is found. The function says its own warning, so the two local functions around it (:24003, :24335) go. `--accept` copies nothing and passes nothing.

**The entry's idea, copies named by the run, is not taken:** the run knows its copies already, and such a name is one more thing to make, record and read. An older run's copies go as today: at a run again or `--accept`, folder by folder, before anything is copied there; a first run removes nothing. The marker gains nothing from such names either. A copy's name and place still come from `partial_copy_path()` alone.

**Test** (container, tests/test_restore_disk_back.py): the second folder stood in for by a link to the first; x waits as the second is met; an older run's copy planted there goes, x and y are restored, exit 0. Run: fails today with the line above. Three stand-ins of the function take its new arguments.
**Docs:** the entry goes.

## R3. A read-only file restored alone onto a Windows share

**What the operator sees** (the entry of that name): a 0444 file comes out hidden and writable, exit 0, with no line.

**Cause.** A file restored alone goes in place by a hard link, and the copy's own name is removed after (:22749, :22759). The server refuses to remove a read-only name; the client takes the attribute off, hides the name and removes it, and both names are one file (run in the VM: 755 and hidden, where a restore of its folder, by a rename, keeps 555 and read-only).

**Change: one rule, by where the target is.** Off a pool every copy, a file's alone too, goes in place by a look and one rename; the hard link stays for a pool, where a rename takes the name off every other disk. The rename is `renameat2()` with `RENAME_NOREPLACE`, which refuses a name taken since the look, in one call. Where the filesystem has no such call (EINVAL; sshfs and ntfs-3g, run in the VM; NFS, from memory) it is the plain rename, as for a folder's files there today.
- A file alone keeps what the link gave it in a folder others may write in: a name that comes meanwhile is left. Each file of a folder's restore gets that too **[added]**, for the same number of calls.
- The look stays first: on a share the flag alone did not refuse a taken name while another program listed the folder (run in the VM).
- `rename_exchange()` and `exchanged()` take the flag as an argument. Where the target's folder could not be opened, so that nothing tells whether it is on a pool, the link is tried first, as today.

**The other ways.** A link only where the mode allows: one restore puts files in place in two ways, by their mode. The mode set after: two more calls for each read-only file, and a kill between them leaves a wrong mode with no word. A plain look and rename, one clause less and nothing added: a file that another program makes between the two calls is replaced, which no restore of a file does today.

**What it leaves:** Q2. Without the flag a name that comes between two neighbouring calls is replaced, where the link refused it: not an issue, as nobody would meet that moment.

**Test** (container, tests/test_restore.py): a removal stood in for as the share makes it, a 0444 file alone keeps its mode (run: fails today); a file that comes between the look and the rename is left and named; the rename without the flag. Two tests turn: one that counts the links of each kind restored alone, one that stands in for `os.rename()`.
**Docs:** the entry becomes Q2's; `move_target_aside()`'s comment names the rename.

## R4. No room for the marker's last state

**What the operator sees** (the entry "A restore onto a pool whose disk with the restore's marker is full ..."): exit 1 though every file is there, and the same restore run again copies everything again.

**Cause.** Once the files are on disk the marker is written anew, without "not known to be on disk", under a new name that takes the old one's place (:24163): that needs a free block on the disk that holds it. Right after it the folders get their owners and the marker is removed.

**Change.** In that one write, where nothing failed and the marker goes next, `ENOSPC` and `EDQUOT` do not end the restore: it goes on, and ends as any other. Until the marker is gone it says less than is known, so a restore killed in between copies everything again: the safe side. Where something failed the marker stays and has to be right: today's line and exit 1.

**The other ways.** The last state written before the copies: two markers from the start, and the entries that lose metadata are not known yet. In place: a power cut can leave half a marker, which no run can read. By its name: every place that knows the marker would know two. No write at all: a restore killed while the folders get their owners could no longer be finished with `--accept`.

**Test** (container, tests/test_restore_sync.py): the second write of the marker answers `ENOSPC`: exit 0, the folders' modes given, no marker (run: fails today); with a failed copy beside it, today's line, and the run again ends whole.
**Docs:** the entry goes.

## What goes out of the restore and of history

What these changes make unneeded, and only that:
- the two local functions `clear_partials()` (10 lines), R2;
- the clause that sent a file alone by a link off a pool, and its half of two comments, R3;
- `elsewhere`, its branch and an argument of two functions (9 lines), R1.

The restore comes out one line shorter, `history` 17 longer. Looked at and kept: the marker's two keys (nothing here changes what they say), its 1,000 names, the disks it names, and each look at the pool.

## Order

1. R2, R3: after the design of the restore's partial copies that another writer makes, or by the same builder, as both touch those copies.
2. R4: `restore_entry()` too, so the same builder.
3. R1: touches none of the others' code; it can go beside them.

**A design check first:** R1, a short one, as it adds the round's largest part: are the 20 lines worth it against one row in the database, or against neither? R2, R3 and R4 can be built from this spec. **A security review:** R2 and R3, as they remove and place files.

## For the test VM (as root)

1. **R2, exFAT and a Samba share:** `Sub/x`, `sub/y`, a restore stopped (SIGINT) at its first copy, then one killed (SIGKILL) there, each run again, eight times. ce526b2 fails `Sub/x` in some; the change ends each with exit 0, both files right and no `.reverberator-partial` left. One left: an older run's copy was taken for this run's.
2. **R3, a Samba share** over ext4 and over exFAT, a fresh mount after each: a 0444 and a 0644 file, each alone. `stat -c %a` 555 and 755, `getfattr -n user.cifs.dosattrib` 0x21 and 0x20; ce526b2 gives 755 and 0x22 for the first. Then a large file alone, whose name another client makes on the server while it copies: exit 1, `appeared while restoring; left untouched`, that file as it was. Replaced instead: the client answers the look from memory, and a file others can write needs the link there still.
3. **R3, one file alone** on ext4, XFS, f2fs, exFAT, ntfs3, ntfs-3g, sshfs and NFS: exit 0, the version's mode; `strace` shows one `renameat2`, and a `rename` after it only where that answers EINVAL. On a real pool: `link` and `unlink`, as today.
4. **R4, a real pool,** the marker's disk filled to the last block after the last copy: exit 0, no marker, each folder's mode and owner right on each disk. With one file whose copy fails beside it: exit 1, today's line, the run again whole. The first still exit 1: another step needs a block there, which its line names. Off a pool the same on small f2fs, ext4 and XFS images.
5. **R1, a vault on f2fs, on a real pool, and on a share mounted `noserverino`:** the random jobs of `test_r0566_history.py` print no `THE LISTING CHANGED`. One printed: names or inodes read otherwise there, and a folder is then to be told by the path its walk ends at.

## Questions

**Q1 (R1). A change of modes, owners or times alone, made before the job's path was changed, is left out of a folder's history. A known limitation?** After the fix each version that holds other files in the folder is listed. One where only the folder's own mode, owner or time changed is not, nor, under Only Sync Attributes, one where only a file's did (there a restore gives the same file from either version). You see a history short of those lines, with no word, and a restore without `--version` does not offer them. It takes a changed path in a job's row. Looked at again if someone meets it. Your words: "easy browse / restore" (2026-11-04).
- (a) Yes (Recommended): the entry is narrowed to this.
- (b) The daemon also notes each change of a job's path in the vault database: some 12 lines more and one more thing stored. Versions made from then on read in full under any path; it does not reach a path changed before that release, nor outlive a database that is lost.

**Q2 (R3). A read-only file restored onto a mergerfs pool that has a Windows share among its disks still comes out hidden and writable. A known limitation?** On a pool a copy goes in place by a hard link, as a rename there takes the files of a disk that comes back. In 0.56.4 this meets every read-only file of any restore onto such a pool, in 0.56.3 a file restored alone (reasoned from the code and from what a share did in the test VM; no such pool was run). Way out: restore off that pool. No pool of yours is known to hold a share. Looked at again if someone has one. Your words: "Support pools with a limitation" (2026-11-04).
- (a) Yes (Recommended), no code.
- (b) Make each read-only copy writable before its link and read-only after: two more calls for each such file on every pool, and a kill between them leaves a wrong mode.

## Calls to confirm

- R1: after a change of path, a folder that did not change no longer lists the versions made under another path (0.56.4 lists each, as one of which nothing can be told).
- R3: off a pool, where the filesystem lacks the flag, a file alone goes in place by a look and a plain rename, no longer by a link.
- R3 **[added]**: each file of a folder's restore off a pool goes by the rename that refuses a taken name.
- R4: a restore killed after a marker that could not be rewritten copies everything again.
- The entry's own ideas for R2 (names by the run) and R4 (the state written before, in place, or by name) are not taken.
