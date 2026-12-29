# Known limitations and deferred work

Each entry here has the user's OK. Reviewers read this file first and don't raise these entries again.

### The conversion from 0.54 judges links by their text

- **Kind:** known limitation.
- **What the operator sees:** this release no longer converts: it refuses a 0.54 vault, and the refusal's way out runs
  reverberator 0.55.9, whose one-time conversion this entry describes. Until that conversion ends, and during it, a
  symlink of the user's whose text has the shape of a 0.54 chain link (for example `a/U -> ../../V<n-1>--<timestamp>/a/U`)
  is taken for the vault's own link. It reads, restores and converts as the file it names, not as a link. A vault whose
  manifest was lost with a hot journal is read the same way by 0.55.9 and logs a Note; that case is by reading the code,
  not tested. Once a job is converted, its versions are plain trees and no link is judged by its text.
- **Why:** a 0.54 vault holds nothing that tells such a link from the daemon's own. Telling it would need a new
  per-version record for a format that is going away.
- **Revisit when:** a change to the layout check needs the refusal changed, or the user says no 0.54 vault is left anywhere.
- **Approved:** 2026-10-22, "Leave it (Recommended)"; 2026-11-04, "Accept for the conversion"; 2026-11-06, "Accept
  (Recommended)" for reading a vault before its conversion; its Revisit: the user's answer, 2026-12-15 (Q95 (a), "Keep the
  refusal (Recommended)"), whose text was "Nothing changes: a 0.54 vault is refused, its way out naming 0.55.9. The refusal
  stays until a change to the layout check needs it changed, or you say no 0.54 vault is left anywhere."; it keeps the
  refusal past their "Keep it one release" of 2026-11-04, as the question said.

### World-readable change lists

- **Kind:** known limitation.
- **What the operator sees:** in a job vault that other users can get into (one made before 0.56.4 that keeps its mode, or one opened since),
  each of them can read the `V<n>--…modified_contents.nsv` change lists. Together they list every
  backed-up file name and its size, the names in a job that holds secrets included. From 0.56.4 the folder of a new job's vault is made for
  root alone (0700), so, where the vault's filesystem keeps modes (reference line 27), nobody else reads them there until it is opened.
  From 0.56.7 the vault database (`.reverberator_manifest.sqlite` and its journal) can be read by root alone there (0600), whatever the folder's mode.
  From 0.56.4 the names of deleted files can stay readable in it after every version that held them is pruned, until SQLite writes over their place
  (run: about 3,800 of 5,000 deleted from neighbouring folders of 100,000 files; 23 to 83 of 200 deleted one here and one there from 40,000, in real backups).
- **Why:** the user chose to keep the lists readable. What a closed vault takes from other users is browsing by hand: status, history and restore, with the
  daemon's state folder, are the daemon's user's already (its records, from 0.56.7, and its lock files are 0600).
  A SQLite built to wipe the pages a delete frees, as Debian's is, is one of the two causes that a listing anew of the database needed free space of its own size (the other, emptying and listing it in one transaction), and with it a delete of the rows of neighbouring files writes nearly twice as much: from 0.56.4 the daemon has SQLite wipe only where that writes nothing more.
- **Revisit when:** a vault is shared with users who must not see other jobs' file names.
- **Approved:** 2026-10-23, the user's choice "Known limitation"; a new job's vault made for root alone from 0.56.4: the user's answer, 2026-12-23, "Close new vaults (Recommended)"; the vault database for root alone from 0.56.7: the user's answer, 2026-12-27, "Close both (Recommended)". The names of deleted files: chief's decision, 2026-12-23 (Q164 (a)); undo words: "wipe the names of deleted files from the vault database at once".

### A vault open to users who are not trusted

- **Kind:** known limitation.
- **What the operator sees:** a vault that other users can get into should be open only to users you trust, and lie below folders that are root's: close it with
  `chmod 700 <Vault Path>/<job name>` (after `chown root` where that folder is another user's), as the WARNING at each start says (reference line 27).
  The daemon changes no mode of a job vault's folder that is there.
- **Why:** who may get into a vault is the operator's to say, and one opened on purpose stays so.
- **Revisit when:** somebody needs a vault shared with users they do not trust.
- **Approved:** the user's answer, 2026-12-23, "Close new vaults (Recommended)", which leaves a vault that is opened to others, or was before, as it is.

### Size records rounded to 2 decimals

- **Kind:** known limitation, already in 0.43.
- **What the operator sees:** each version's size is stored rounded to 2 decimals in its change list's name (for example
  `11.54_MiB`), up or down. After a restart, the vault's total can be off by up to 0.5% per version, too high or too low, so a prune can remove the oldest
  version slightly early, or slightly late, with the vault that much past its limit until then. From 0.56.3 the newest version is summed exactly before any version is removed for its size.
- **Why:** it is small. A name with more decimals would be read, but a backup that an older release left cut at its commit is finished by the list's name, worked out
  from the version's sizes: with other decimals the upgrade would not find it.
- **Revisit when:** a vault's size limit needs to be met exactly.
- **Approved:** 2026-10-23, the user's choice "Known limitation (Recommended)".

### Versions more than 40 back cannot be browsed by hand

- **Kind:** known limitation.
- **What the operator sees:** a path k versions older than the newest passes through up to k forward links, and every
  symlink in the vault's own path counts as well. Past the kernel's 40 (about 20 while Docker changes mounts),
  browsing by hand gives "too many levels of symbolic links". restore and history work. The live maximum keep-N is 14.
- **Why:** re-pointing links would cost writes on every cycle.
- **Revisit when:** a job keeps more than 20 versions and is browsed by hand.
- **Approved:** 2026-11-04, "Known limitation".

### A SnapRAID fix while reverberator runs

- **Kind:** known limitation.
- **What the operator sees:** a replaced disk is mounted, so jobs resume while `snapraid fix` restores its files. What is not restored yet reads as deleted: the versions made meanwhile lack it, each file that comes back is copied again, and Keep N Versions can
  drop the versions that held it (reasoned, not run). Stop reverberator for the fix (reference line 29).
- **Why:** nothing tells a disk being rebuilt from one that is whole.
- **Revisit when:** it bites.
- **Approved:** 2026-10-23, the user's choice "Known limitation, README says stop it (Recommended)".

### Kernels before 6.8 and the pool check

- **Kind:** known limitation.
- **What the operator sees:** on a kernel before 6.8, a disk of a pool swapped very quickly for another may not pause its
  jobs; on the vault's pool, files of the newest version that the other one lacks are then told, and copied again, by the next comparison of the whole
  tree (each start makes one), and the versions made until then lack them. And a disk taken out of a mergerfs pool's list (through mergerfs's control file) is waited for in the daemon's
  memory only: its text says to restart reverberator if it was taken out for good, and a restart lets every such disk go.
  A restart while the disk is still out then forgets it, and the jobs on that pool work on it without that disk. On the
  vault's pool, where a backup failed as the disk left, the start's repair of that backup reads the version before
  through a pool that hides what the disk holds, and can write a link to the new version over a file of the version
  before whose own copy is on that disk: once the disk is listed again, that version shows the new version's bytes for
  the file, or its own, by the pool's order of disks, with no line (shown on a stand-in pool, without the wait, in round
  0.55.6). On the monitored path's pool, the start's comparison takes the files on that disk for deleted: the new version
  lacks them, older versions keep them, and they are copied again at the latest by the first full comparison after the
  disk is back (reasoned). And a restore on such a kernel does not see three lazy unmounts made while it runs: a disk of
  the pool, or the restore's own folder when that is a mount point, unmounted lazily and mounted again at the same point
  between two of the restore's looks (before each 1,000 copies go in place, as its walk ends, at its syncs, and before
  each 1,000 folders get their owners), as the disk mounted again
  keeps the device number the restore recorded (its superblock, which the restore's open folder keeps alive, is used
  again); and a disk of the pool that is a bind mount, unmounted lazily and left so, whose bare mount point is on the
  filesystem it was bound from. A copy made while one of the first two was out fails as it is put in place, once the disk is
  mounted again (FAILED, naming it). Of the bind mount the restore says done: what it put on it before the unmount is out of the
  pool's view, and what it put in the bare mount point after is hidden once it is mounted again (reasoned from the code, not run). On 6.8 or later each of
  these fails the restore, naming the disk or the folder, as the restore also compares the unique id of the mount each
  place is reached through; and the disks are kept across a restart, in pool-disks.json. This host runs 7.0. And before
  6.8 `history` and `restore` do not warn of a disk out of a pool's list: they read the daemon's pool-disks.json, which
  it writes only with unique mount ids, so they read the pool without that disk's files and say nothing of it, as before
  0.55.9. What this entry says of a kernel before 6.8 holds on any kernel where a seccomp filter
  answers statx with EPERM or ENOSYS (a container's can): reverberator then takes statx for missing, and reads no unique
  mount id.
- **Why:** statx gives no unique mount id before 6.8, so the check falls back to mountinfo ids, which the kernel reuses: a
  pool mounted again can come back with its old id, so mounting it again cannot be counted on to let a disk go, and a
  record kept across a restart would leave no way out short of a reboot or removing the file. A restore tells a place by
  its device number alone there: reading mountinfo's id as well, which a remount can reuse, would narrow its three
  shapes, not close them. A file kept for the commands alone would hold the last run's record after a restart (the way
  out the daemon's text names), until the daemon's first look rewrote it, so a command would warn of a disk the restart
  let go of.
- **Revisit when:** reverberator runs on an older kernel.
- **Approved:** 2026-10-26, the user's choice "Known limitation (Recommended)"; widened: chief's decision, 2026-11-22 (Q21
  (a), the disk taken out of a pool's list); widened: chief's decision, 2026-12-05 (Q34 (a), a restore's lazy unmounts);
  widened: chief's decision, 2026-12-07 (Q42 (a), Q51 (a)).
  Round 0.55.9's clauses: chief's decision, 2026-12-09 (undo words: "take 0.55.9's pending clauses out of the limitation entries").

### Kernels without f2fs's checkpoint status

- **Kind:** known limitation.
- **What the operator sees:** on a kernel whose f2fs has no `stat/cp_status` in sysfs (before about 6.1), a failed f2fs
  disk (a vault on one SSD, or a pool's disk) is warned of once and taken for whole, so its jobs do not pause; they fail
  on their writes and retry instead. A removed device or a missing f2fs sysfs folder still pauses them. This host runs
  7.0, which has the file.
- **Why:** that file is the only place f2fs reports a checkpoint error; without it a failed f2fs reads like a healthy
  one, and taking a disk that cannot be told for failed would stop its jobs for good.
- **Revisit when:** reverberator runs on such a kernel.
- **Approved:** 2026-11-04, the user's choice "Both (Recommended)".

### A disk that is dying but not yet failed

- **Kind:** known limitation.
- **What the operator sees:** jobs keep writing to a dying disk until its filesystem shuts down (XFS), flags a
  checkpoint error (f2fs), or the kernel removes its device (from 0.56.6 on any filesystem but btrfs and ZFS, whose mounts name none); only then do they pause, as for a missing disk. On another filesystem
  (ext4, btrfs), off a mergerfs pool, they pause else only once the disk's mount point cannot be looked at any more: until then an attempt that meets an error fails and is tried again. What a dying disk of
  the monitored folder's pool cannot list stays in the new versions, with an `UNREADABLE` line that names the disk (from 0.56.6), and so it does where a folder is removed, moved or renamed while reverberator runs
  and the look at its place fails on that disk (from 0.56.8). Until that look answers on every disk, or the disk is taken out of the pool, a folder that is removed or moved away stays in the new versions at its
  old place, and a renamed one is copied into the vault anew under its new name too. Both take room, so with a Backup Size Limit older versions are removed sooner. A file removed by itself, in a change that
  touches no folder, goes from the next version. A file made where such a folder was, or a folder where a file was, is left out, with a `NOT BACKED UP` line: give it another name (a folder left out so does not stay out, see below). If the look fails on one folder
  alone of a disk, and the folder above it is renamed and changed again before that is backed up (one batch, which gathers for the job's minimum to maximum snapshot delay), what the disk held there can be missing
  from the new versions; the older ones keep it. A disk that still answers the look from the kernel's memory while its files cannot be read is not met (see "A folder renamed on a pool while a disk of it fails
  whose folders the kernel still remembers"). What else such a disk can take out of the new versions is in "What a failing disk of a monitored pool can still take out of the new versions".
- **Why:** catching it earlier needs SMART or I/O-error watching, which is a separate tool.
- **Revisit when:** a disk fails without its filesystem noticing.
- **Approved:** 2026-10-26, the user's choice "Known limitation (Recommended)". Widened to what is removed, moved or renamed while such a disk cannot be read, and to an entry left out where the version holds one of the
  other kind: chief's decision, 2026-12-28 (Q255 (a)), by the user's words "A failed read never turns into deletions" (2026-10-18); undo words: "the new folder is taken in and the file stays in the older versions alone".

### What a failing disk of a monitored pool can still take out of the new versions

- **Kind:** deferred. The first two points are new with 0.56.8: 0.56.7 keeps such a file, and loses what the disk holds wherever a folder is removed, replaced or renamed while it fails.
- **What the operator sees:** a disk of the monitored folder's mergerfs pool fails and answers again, or one of its folders stops reading. In the states below, what that disk alone holds can go missing from the new versions with no line;
  the versions made before keep it (`restore`). All run on a stand-in pool.
  - A folder or a file is moved while every disk is well, and the disk fails before the move is backed up. What the move took along on that disk is looked for at the new name once the disk answers. It is not, where one of these came while the disk
    still failed: a start or a whole comparison; or, in that same backup, a comparison anew of the folder of the old name or of the new one (an earlier error does that). Nor is it where, before that backup, the folder was moved again or removed or the moved file was written to (0.56.7 loses those too), or
    where the disk, while it failed, still answered for the new folder from the kernel's memory. Where the disk then answers again without a new mount, what it holds there can
    stay out of every new version until the next start or whole comparison. Way out: restart reverberator once the disk answers.
  - A folder takes another one's name (a deploy that swaps a release folder, say), and that folder alone then stops reading, all within the time that one backup gathers (the job's minimum to maximum snapshot delay): what the disk holds in it is
    in no new version until the folder reads again.
  - A folder is made at the name of a file that the failing disk holds. It is left out at first, with a `NOT BACKED UP` line, and takes the file's place at the next change made in it, with no line: the file is then in the versions made before alone.

  With a failing disk in a pool, move, rename or swap nothing before the disk is out.
- **Why:** such a backup compares in place of following the changes, and a comparison knows no moves: what was moved is remembered only by the two names, and a comparison of the whole tree meanwhile drops them. At the next change in a folder that was made at a
  file's name, the disks are not asked about the file.
- **Revisit when:** the release after 0.56.8.

### Two pools out at once are reported one after the other

- **Kind:** known limitation.
- **What the operator sees:** when a vault disk and a monitored disk are both missing, an idle or batching job's waiting
  marker names one pool; once that pool is back, a second marker names the other. Nothing is lost.
- **Why:** each wait is for one path, and a combined wait would add a part for a rare case.
- **Revisit when:** the two-step report confuses.
- **Approved:** 2026-10-26, the user's choice "Known limitation (Recommended)".

### Files written through mmap

- **Kind:** known limitation.
- **What the operator sees:** a write through mmap raises no inotify event, so 0.47 relies on the mtime it moves: an
  attribute-only change whose mtime moved copies the file, and a full comparison (a restart, or the job's Full
  Comparison Interval when set) copies a file whose mtime moved. Every comparison also hashes a file's last 64 KiB, so
  what is left concerns stores before that tail (none, for a file of 64 KiB or less): (1) a second store into a page
  still dirty from an earlier one moves no mtime, so a copy taken between them misses the later store until the mtime
  next moves; (2) an mmap write followed by setting the mtime back is not seen; (3) a copy that a 0.46 or older daemon
  synced after an mmap write (old bytes under the new mtime) stays wrong until the file is written again. And (4) a file
  written only through mmap (a chat app's MMKV files) is backed up only at its next normal write, a restart, or the job's
  Full Comparison Interval if one is set.
- **Why:** no inotify or fanotify flag reports mmap stores (round 10's research; IN_CLOSE_WRITE comes when the mapping goes, as at its program's end, not at a store: run in the container); the
  kernel moves the mtime only on the first store into a clean page.
- **Revisit when:** a kernel interface reports mmap stores, or a job's files are seen stale this way.
- **Approved:** 2026-10-26, "let's defer. let's see if we can catch something, or if we can know if a file is mmaped";
  2026-10-27: "should we trust mtime change as indication of file is changed to just do the copy? this way we only do
  one read and one write not three reads and one write in most cases", then "Keep it, round 11 (Recommended)", and for
  the scheduled comparison "Configurable per job and default off"; 2026-10-28, on what is left after 0.47: "Known
  limitation, as listed (Recommended)". The entry "A file moved and then touched in one batch is copied again" was
  removed the same day ("Remove it (Recommended)"): every touch that moves the mtime now copies the file.

### A file with more than one name, changed through one of them

- **Kind:** known limitation.
- **What the operator sees:** `a` and `b` in the monitored folder are one file (hard links), and a program writes into it through `b`, or changes its mode or owner through `b`: the next version holds the change under `b`, and
  `a` as it was, with no line. A name outside the monitored folder counts too: a change made through it raises no event here, so no version follows it. The next start backs the file up as it is under each of its names here, and so
  does the next full comparison: the way out is a Full Comparison Interval for such a job (column 13 of the rule, `1d` say; off by default). A change of extended attributes alone (an access list,
  a capability) is not found so where the job's Minimum snapshot interval is over 10 s (60 s by default): `a` gets it when the file next changes otherwise; `touch` it for that. (Run in the container, with the daemon and by its steps.) A program that saves into a new file and renames that over `b` is not
  concerned: `b` is another file then, and `a` is as it was.

  In the vault such a file takes its size once for each of its names in the monitored folder, and counts so against the size limit: a tree made with `cp -al`, which takes next to no space of its own, takes the whole size there
  again. One copy for one file is a design of its own, for later.

  From 0.56.5 a start of a job that holds such files and has no interval says so in one WARNING, `Files with more than one name (hard links) in <path>: <N>, each name counted. ...`. It counts what the start's comparison looks at:
  a file that is new since the last version is counted from the next start on, and a start that makes the job's first version, or finishes a cut backup, says nothing.
  On an NTFS disk that Windows wrote, a file's short 8.3 name can count as a second one (read in the drivers' source: ntfs-3g, and ntfs3 of the kernels 6.1 and 6.6).
- **Why:** the kernel's watch names only the name that was used, and nothing in the vault says which other names the file has. To compare the whole folder after each such change would be right at once, but such a folder
  would be walked at every change.
- **Revisit when:** a job is seen to need the other names sooner than its interval gives them.
- **Approved:** chief's decision, 2026-12-24 (Q184 (a)); undo words: "compare the whole folder when such a file changes". What it takes in the vault: chief's decision, 2026-12-25. Extended attributes alone: chief's decision, 2026-12-25 (Q205 (a)); undo words: "each start reads the
  attributes of every file with several names".

### Swaps in one batch are repaired by copies

- **Kind:** known limitation.
- **What the operator sees:** a swap collapsed in one batch (`mv a t; mv b a; mv t b`) copies both files again instead of
  renaming them, and two folders whole: the replay renames each onto the other's old place, the comparison after the
  batch finds both different and copies them, and nothing is logged at warning or error level. An exchange of two entries
  by one rename (`mv --exchange a b`, `RENAME_EXCHANGE`) in one batch is repaired the same way. A file swapped with a
  folder keeps one renamed and copies the other, logging `Not renaming … to …: … is a folder in the version, as an earlier
  move of the batch left it; doing delete & copy instead` (or `is not a folder`) at ERROR level, with no traceback
  (firewatcher does not alert on it). The result is right.
- **Why:** the replay makes one move at a time, so the second finds the entry that the first one put at its place. An exchange in the version, and of the two entries' records, would be a step of its own for a rare case; the change list tells such a swap already
  (its two moves, one each way), so no change of its format is needed.
- **Revisit when:** swaps of large folders are seen to cost a job real versions.
- **Approved:** 2026-10-26, the user's choice "Known limitation (Recommended)"; corrected 2026-10-29, "Correct the entry
  (Recommended)".

### A move that another change of the batch outran is copied

- **Kind:** known limitation.
- **What the operator sees:** a move whose source, or the folder it goes into, is not in its place in the version when
  the move replays, because another change of the same batch (a move, a delete, or a folder made after it) replays in
  another order, logs one warning, `Not renaming … to …: its source or the folder it goes into is not in the version;
  copying it instead` (from 0.55.9, `…; it has left that place since, so only its source goes from the version` where
  the entry has since moved on from that target or been deleted), with no traceback (firewatcher does not alert on it),
  and the entry, unless it was deleted, is copied once more, where it ends: its files are written to the vault again in
  full, a copy instead of a rename. Some of these shapes also log a warning `Not tracking <path>: source no longer
  exists` for a copy the batch left behind. Examples: `mv a/f g; mv a A;
  mv g h` (h copied), `mv D/sub t; rm -r D; mv t D` (D's files copied), `mv
  d D; mv D/k z; rm -r D` (z copied). A move into a folder made in the batch, outrun or not (`mkdir x; mv old x/f; mv x y`), logs no such line and can be linked ("A folder or file moved into a new folder is copied where it
  cannot be linked"). In `mv d e; mkdir e/sub; mv x e/sub/x`, x keeps its name and is linked from 0.55.8 on (all run in the container, 2026-12-24). The result is right.
- **Why:** replaying such moves so the version follows them is a larger change to the batch's collapse and replay, for
  one extra copy in a rare order.
- **Revisit when:** the warning shows up often in the live logs.
- **Approved:** 2026-10-26, the user's choice "Known limitation (Recommended)"; widened 2026-10-29, "Widen the known
  limitation (Recommended)", then for the older collapse shapes "Widen the known limitation (Recommended)".
  Round 0.55.9's clauses: chief's decision, 2026-12-09 (undo words: "take 0.55.9's pending clauses out of the limitation entries").

### A renamed folder that is copied anew leaves out what cannot be read in it

- **Kind:** deferred (so in 0.56.7 too).
- **What the operator sees:** two folders change places within one backup, by `mv --exchange a b` or by three moves (`mv a t; mv b a; mv t b`), and one of them holds files that reverberator cannot read (a disk's error, or a mode that keeps
  its user out). Such a file is not in the new version under its new name, with its line `UNREADABLE <path>: ...; left out of this version`. Where the other folder had a file of the same name, the version can hold that one's copy there, and
  the line says `keeping its last backed-up copy`. The versions before have both folders as they were. Once the files can be read again, a change of them (a `chmod` is one) puts the next version right, and so does a full comparison (this last reasoned, the
  rest run in the container, 2026-12-28). A folder that is renamed to a name that no other had takes the copies of such files along.
  The same happens to a folder that is renamed, and renamed again before the backup of the first rename has looked at it: that version has the folder under neither name ("A move landing in the same instant a batch is taken"), and the one after it copies the folder anew, without what
  cannot be read (run in the test VM on a disk with a bad file, a rename every second for a minute; 0.56.7 alike). So it is with what cannot be read on a disk that is mounted again, where a folder above its mount point is renamed before the backup that follows (run on the stand-ins), and, reasoned, with a folder that is renamed while a backup's walk is in it. On a mergerfs pool where a disk
  cannot look at one folder, so it is with a folder above it that is renamed, where a start or a whole comparison finds the rename (run on a stand-in pool; 0.56.7 alike). Way out: let a backup come between the moves, or between the mount and the rename.
- **Why:** such a move cannot be made in the version, so the folder is copied anew, and a copy looks for the last copy of a file that it cannot read under the new name alone.
- **Revisit when:** the release after 0.56.8: a file that cannot be read keeps the copy it had under its old name.

### A move out of a folder that just left the tree is copied

- **Kind:** known limitation.
- **What the operator sees:** anything moved back into the tree from a folder that has left it, as in `mv X /out/X; mv /out/X/sub sub`, is copied whole instead of renamed in the vault, as anything from outside the tree is, whenever that is: the watch of a folder
  that left goes once the watcher finds its event queue empty. Only a move read before that, within the pair timeout (the larger of the job's minimum snapshot delay and 30 s: 60 s by default, an hour on a job whose minimum delay is an hour), has
  a line, one INFO, `Copying <path>, moved from <path>: a watch of the move is not settled`; at a person's speed none came (run in the container, 2026-12-24). Until the watcher
  next finds its event queue empty, normally at the end of that read, the same copy covers a rename in a folder moved
  onto the place of one that had just left the tree and then moved on, in either folder of a swap by one rename
  (`RENAME_EXCHANGE`), in a folder the watcher found at a place its events had not brought it to yet (a rename racing
  the walk of a folder just moved or made), and in a folder that was renamed and then renamed again, itself or a folder
  above it, before the watcher read the first rename. For the pair timeout too, a rename inside a folder that left the
  tree, made after another folder was moved to its old place (`mv X /out/X; mv Y X; mv /out/X/a /out/X/b`, or the same
  with X's parent renamed in between), is reported at X's old path: the entry named b in the folder now at X, if it has
  one, is copied whole once, with the same line. 0.55.1 renamed these. The version is right; the copy costs the moved
  entry's size once, and with a size limit it can prune older versions, as the copy of a move into a new folder can.
  From 0.55.8, a part of the left folder moved back in the same batch to the same path below a folder of that name
  (`mv X /out/X; mkdir -p Q/X; mv /out/X/sub Q/X/`) can instead be hard-linked from the version before, as the no-copy
  move links a move into a new folder ("A folder or file moved into a new folder is copied where it cannot be linked").
- **Why:** such a folder's watch can report its moves at a path another folder now has; trusting it is how a version
  kept a file's old bytes for good, and telling the two folders apart needs the watch tree of round 22's first design
  (about 815 more lines and 94 bytes a watch).
- **Revisit when:** the log shows big copies from this route often.
- **Approved:** 2026-11-09, the user's choice "Accept: copy (Recommended)"; then, with the window corrected to the pair
  timeout and the routes named, "Approve as corrected (Recommended)"; 2026-11-10, the rename inside a folder that left
  the tree after another took its place, "Add the sentence (Recommended)"; 2026-11-11, a folder renamed again (itself
  or a folder above it) before the watcher read the first rename, "Widen the entry (Recommended)". Narrowed by the
  no-copy move's reach: 2026-11-26, "Build it (Recommended)".

### A folder found ahead of its events can reach the vault a version late

- **Kind:** known limitation.
- **What the operator sees:** when a walk of the watcher finds a folder at a place its events have not brought it to
  yet (a rename racing the walk of a folder just moved or made), or one rename swaps two folders (`RENAME_EXCHANGE`),
  that folder's changes come at another path (its old one, or the other folder's) until the watcher finds its event
  queue empty. Then it puts the folder's watch in place and watches what was made in it; a swapped folder, and a found
  one after a batch taken in between, is also copied, with one INFO line, `Copying <path>: its changes came at another
  path until the event queue ran empty`. A batch taken before that moment, while events keep coming (the maximum
  delay's), can lack a change made in that folder meanwhile; the next version has it, and the copy that brings it
  copies the folder whole once more (vault space). The queue empties often even in a busy tree: with writers at
  108,000, 89,000 and 57,000 events a second it was empty after 42%, 59% and 69% of reads, the longest non-empty streak
  under 10 ms.
- **Why:** only an empty queue tells the watcher that what it sees in the tree is what its events say; deciding with
  events unread is how 0.55.1 could remove a live folder's watch or keep a file's old bytes.
- **Revisit when:** a live tree shows long stretches with no empty queue.
- **Approved:** 2026-11-09, the user's choice "Accept: next version (Recommended)"; then, with the swap and the second
  copy named, "Approve as corrected (Recommended)".

### One folder renamed back and forth thousands of times in one batch

- **Kind:** known limitation.
- **What the operator sees:** the batch's collapse slows with the square of the trips: 3,000 round trips of one folder with one file written in it at each take 14 s of CPU, 6,000 take 57 s (run in the container, 2026-12-25), as every event
  inside it is carried through each rename. The watcher slows too, as each of those moves also walks the folder again:
  for a folder of 5,000 subfolders (37 ms a walk) 12,500 round trips add about 460 s of watcher time. Normal use, even 50k moves of
  different paths, stays under a second.
- **Why:** nobody has met it. A memo of some 11 lines would end the slowing of the collapse (tried in the container, 2026-12-24, not built); the watcher's walk at each rename would stay.
- **Revisit when:** a real workload does this.
- **Approved:** 2026-10-26, the user's choice "Known limitation (Recommended)".

### Size estimates leave out a version's own small blocks

- **Kind:** known limitation.
- **What the operator sees:** with a size limit, the estimate made before a backup leaves out the real folders the
  batch makes in the previous version, about 4 KiB for each folder it touches and each folder above them (a chmod of
  3,030 folders passed a limit by 11.64 MiB on the real daemon) and the version's xattr blocks (a few KB), so a vault can
  go over its limit by that much until the next prune. It also leaves out, as 0.55.4 did, a moved file that the replay
  copies (with Only Sync Attributes off, one whose mode, owner or mtime changed, or only an extended attribute) and a move
  that falls back to a copy, so a vault can pass its size and inode limits by those copies until the next prune.
  From 0.55.8 it also leaves out a file it expects the no-copy move to link: one whose place below an entry of the same
  name the batch deletes, or below the only entry it deletes, holds a file of its size, mtime, mode, owner and group. The replay copies such a file after all
  when its contents or extended attributes differ (a same-size rewrite with its mtime set back), or the file changed after
  the estimate looked (then the estimate misses its whole size, where for a file it charged it misses only the growth),
  when that delete removes nothing there (one the length rule keeps, or one whose place holds another kind), when it is
  the second of two new files that match one removed file, or when its link, a look or the read of it fails: on a vault
  that refuses hard links, or a pool that answers EXDEV between its disks (from round 0.56 only one set to keep paths during a backup, after
  the job vault's wait), every such file. The forward links (symlinks)
  a batch makes are in no size record, so neither `status` nor the limit sees their bytes: about 4 KiB each on f2fs, so
  one file changed in a folder of 5,000 entries took 20.6 MB of disk while the records rose 4 KiB, until that version is
  pruned. A hard link of the no-copy move adds a name, no inode or data block. With an inode limit, the estimate leaves
  out the links the hand-over and unfolds make, so a batch can pass the limit by that many until the next prune: a folder
  of 100K entries that changes makes 100K links in that version. The sizes recorded after each backup are counted, each
  file by its length (from round 0.56.3 one of 1 MiB or more by the room its copy takes, where that is less: in the newest
  version, once a batch that would prune for size has looked at it a minute or more after it was copied and has stored what it
  found, which the batch that finishes a cut one does not, nor one whose disk has no room for it, and a copy whose
  attributes were synced since counts its length again until the next such look; one that no batch had looked at before and
  whose copy cannot be looked at, in a folder that a daemon not run as root cannot search or at a path past the limit of 4,095
  bytes, counts its length, so on a job near its size limit versions that would fit can be pruned, down to two, at each backup,
  with no line that names the file: run in the container, 2026-12-22, in both states; 0.56.2 counts every such file so; a file
  past the limit that one kill, or a lost vault database, left without its record counts nothing, "A backup killed part way can stop a job whose vault
  holds an entry past the path limit") plus 4 KiB per folder, and each inode in the newest version that holds it, so later prunes are right.
- **Why:** counting folders means working out before each batch which folders and parents become real, on every job,
  for an overshoot that lasts until the next prune. A link's bytes differ by filesystem, so counting them needs a
  figure for each one. Counting a moved file's copy needs each move's source followed through the batch's earlier moves
  to the row it had before the batch; read at the move's own path, the row can be another file's, which counted copies
  the replay never made and pruned versions for good (12 of 13 in a review's probe), where an estimate too low only
  passes the limit until the next prune. Charging a file the no-copy move links would prune versions for good for a copy
  never made, the harm that move removes; an estimate too low only exceeds the limit until the next prune. Counting a file
  of 1 MiB or more whose copy cannot be looked at as nothing would be worse for the common one, which has no holes and whose
  length is right: the vault would stay over its limit by all of them for as long as the folder stays shut. Counting a copy only seconds old by its length would delete versions that fit
  where the file is sparse, which is what counting its room mends.
- **Revisit when:** a job sits at its limit and its batches touch thousands of folders, or a vault's disk fills ahead of
  its limit. Also when such files are copied after all often: a vault that refuses hard links, or a pool that answers
  EXDEV (one set to keep paths during a backup). Also when a job loses versions to a large file whose copy cannot be looked at.
- **Approved:** 2026-10-26, "Known limitation (Recommended)"; 2026-11-05, "Extend the entry (Recommended)"; 2026-11-06,
  "Change the text (Recommended)", for the measured overshoot of the folders; 2026-11-06, "Correct the text
  (Recommended)", for the links' bytes; 2026-11-13, "Widen the entry (Recommended)", for the moved files the replay
  copies and the moves that fall back to a copy. Widened to a file the estimate expects the no-copy move to link:
  chief's decision, 2026-11-24 (Q25 (a)), in force since the user's pick of Q24 (a) on 2026-11-26, "Build it
  (Recommended)". Widened to a large file whose copy cannot be looked at: chief's decision, 2026-12-22 (Q139 (a)); undo
  words: "fix Q139 of round 0.56.3 instead". A clause on a copy
  seconds old on ZFS (chief's decision, 2026-12-22, Q149 (a)) was taken out on 2026-12-23: ZFS counts a copy's blocks right after the sync that every backup makes before its commit (run in the test VM), so there is no such state. The clause on a file that counts nothing after that kill or a lost vault database: chief's decision, 2026-12-23 (Q165 (a)); undo words: "a file with a too long path must count for the size limit".

### A vault down to its only version can pass its size limit

- **Kind:** known limitation, already before 0.47.
- **What the operator sees:** the newest version is never removed, whatever its size. A job whose monitored folder has outgrown its Backup Size Limit (or its inode limit) so keeps two versions at most, the older one only until the next backup, and its vault stays over the limit.
  From 0.56.6 each such backup says so in one WARNING, `No older version is left within the Backup Size Limit: <version> and this backup alone take <size> (limit <limit>). To keep older
  versions, raise the limit or leave folders out (Skip List File)`; a prune that leaves an older version logs none. A job whose folder still fits, with one version left (a new vault, or a limit
  near the folder's own size), can pass the limit by the size of the next change, with the same line; the next backup's prune then removes the older version.
- **Why:** removing the only version would leave no backup.
- **Revisit when:** a job's size limit is close to its tree's size.
- **Approved:** 2026-10-28, the user's choice "Known limitation (Recommended)".

### Changes made outside the watched folder

- **Kind:** known limitation.
- **What the operator sees:** an xattr-only change made outside the watched folder (straight onto a disk of a mergerfs
  pool, such as /mnt/pool_disks/<disk>/..., or a remote write on a network filesystem) raises no event, and once a
  later batch moves the vault's matched time past it, no full comparison reads it: that xattr is missing from the
  versions until the file changes again. Changed contents raise no event either: they are backed up at the next start, or at
  the job's Full Comparison Interval (column 13 of its rule; none by default). Way out: set one.
- **Why:** round 10's matched time bounds a full comparison's xattr reads to what changed since the vault last matched
  the whole tree, and that bound assumes every change goes through the watched folder.
- **Revisit when:** a job monitors a network filesystem, or files are changed on a pool's disks directly.
- **Approved:** 2026-10-27, the user's choice "Known limitation (Recommended)". Widened by chief's decision, 2026-12-27 (undo: "a daily comparison by itself for jobs on a network share").

### A monitored Windows or Samba share can stop being told of

- **Kind:** deferred.
- **What the operator sees:** the monitored folder is on a Windows or Samba share whose mount does not use the server's file numbers: one mounted with `noserverino`, or one of the usual kind (`serverino`, the default) whose client gave the
  numbers up by itself, with the kernel's line `Autodisabling the use of server inode numbers`, as it can after a folder was renamed in case alone and then looked for by its old name. Once the kernel has let go of its caches, inotify reports nothing
  more of what is in it: the changes are in no version until the next full comparison or start, with no line (seen in the test VM on both kinds, by dropping the caches; that a machine short of memory does the same is reasoned, not seen). Way out: give
  the job a Full Comparison Interval (column 13 of its rule).
- **Why:** the file numbers are the mount's to give, and the kernel does not say whether a watch still tells.
- **Revisit when:** the release after 0.56.8: a WARNING where the mount of a monitored folder is or becomes such a one, which names the way out.

### A file that is removed on a monitored NFS mount while a program has it open stays in the versions

- **Kind:** deferred (so in every release so far).
- **What the operator sees:** a file on a monitored NFS mount is removed while a program of this machine has it open: the NFS client gives the file another name (`.nfsXXXX`) in place of removing it, and the kernel tells of that name alone. So the file stays in the new versions under its
  own name, and the `.nfs` name comes in beside it, with no line, until the next full comparison or start (run in the test VM on NFS 4.2 and 3). A batch of changes that holds such a file open finds it gone when it compares what it touched (run); a first version or a comparison of the whole tree does not, and keeps it in the same way (reasoned). Way out: give the job a Full Comparison Interval (column 13 of its rule); the
  Skip List line `.nfs*` keeps those names out of the versions, at every level.
- **Why:** no event names the file that went.
- **Revisit when:** the release after 0.56.8: an event of such a name has its folder compared.

### A folder shown at two places by a bind mount is watched under one name

- **Kind:** known limitation.
- **What the operator sees:** with `mount --bind data mnt`, both in the monitored folder, a change made through either name is, while the mount is there, in the next version under one of the two alone: under `mnt/`
  where the mount was made while the daemon runs, else under the one its walk at the start met last; once one of two mounts of `data` goes, or a folder that holds a mount point of it is moved into a folder made right before (`mkdir new; mv box new/`), it can be `data/` although a mount of it is still there. The other follows at the next
  start or Full Comparison Interval. Once the mount goes, `data` alone is watched again and compared with the vault, with one line; where the mount was made by another spelling of the name than its folder lists
  (`DATA` of `data`, on a filesystem that takes both), the whole tree is compared instead, by the listed names. An access list or attribute alone that changed while the mount was there can stay as it was under `data`, after that comparison, a start's and a Full Comparison Interval's. Where
  the folder shown is on an NFS share, wherever the mount point is (a share's lines in the mount table do not name the folder shown), `data` can go without a watch once the mount goes, until the next start. A file
  mounted over a file (`mount --bind a b`) raises no event at `b` at all: its changes are there at the next start or Full Comparison Interval. Way out: leave the mount point out by the skip list; then the
  folder is watched at its own name throughout.
- **Why:** the kernel gives a folder one watch, whatever names it has, and tells a change of a file at the folder that holds it, not at the place it is mounted on. A change under both names would be stored twice each time.
- **Revisit when:** somebody has such a mount and needs both names in each version.
- **Approved:** chief's decision, 2026-12-27; undo words: "tell which of the two names is the folder's own". The sentence on an NFS share: chief's decision, 2026-12-27; undo words: "compare the whole tree where a mount on NFS goes". Widened to a folder shown that is on an NFS share, wherever the mount point is: chief's decision, 2026-12-28 (Q249 (a)); undo words: "compare the whole tree where such a mount goes". The clause on an access list or attribute alone: chief's decision, 2026-12-28 (Q250 (a)); undo words: "the comparison after an umount reads every attribute of that folder".

### A mount that goes right after its folder moved into a new one, or that comes and goes during a walk, can leave a folder without a watch

- **Kind:** deferred.
- **What the operator sees:** a folder of the monitored folder that holds a mount point (a disk or a bind mount in it) is moved into a folder made right before (`mkdir new; mv box new/`), and the mount goes within a
  minute; or a mount comes and goes while reverberator walks the folder it is in. What is there afterwards, or the folder that the mount showed, can go without a watch until
  the next start, so a change there is in no version until then, or until a comparison of the whole tree (a Full Comparison Interval makes one). (Run on the tests' stand-ins for the
  mounts, no real mount.) And on a monitored filesystem that takes upper and lower case for one, a mount made while reverberator runs at a mount point typed in another spelling than its folder lists it (`mount /dev/sdx1 MNT` for `mnt/`) makes
  a second folder of that spelling in the versions, as in the releases before (run on the stand-ins); way out: mount it by the name that is listed. And a disk inside the monitored folder whose folder above its mount point is renamed while the disk is unmounted (`mv box box2`), or while it is mounted and then unmounted before the next backup: what the disk held leaves the new versions, with no line, also where /etc/fstab names it, as in the releases before (the first case run on the stand-ins, the second reasoned); way out: rename the folder with the disk mounted, and unmount the disk after the next backup.
- **Why:** the watcher holds each mount at the path that the last mount table gave it, or that a rename read since gave its folder. Of a move into a folder made right before only the move out is told, so no new path is
  known for the mount, and no table is read before the monitor's next one, within a minute. A mount that comes and goes between two tables is in none of them, though a walk can have gone through it.
- **Revisit when:** the release after 0.56.8: what a walk went through is set against the mount table at its end; a mount point is taken by the names that its folders list.

### A copy made where the vault refused a hard link

- **Kind:** known limitation.
- **What the operator sees:** on a vault whose filesystem refuses a hard link, a record is a copy, and that copy holds
  the only copy of an older version's file (a cut batch's record; before round 0.56, a 0.54 conversion's tree too). That
  file can then read wrong in two ways: it can hold lost bytes with no alert, when another program's sync of the disk saw the copy's write
  error before the next attempt opened its handles; or it can be lost after a VAULT WRITE ERROR on that disk, when the
  batch's own flush of the record copy fails and the retry does not make the record again and replaces the tree's file.
  After a batch cut on such a vault, the next start makes the newest version the one before again by copying back each
  name the batch had recorded, where another vault would link it. A folder the batch deleted is copied back whole and
  then removed again by the replay. A disk too full for those copies fails every attempt at its scan, before any prune
  can free space. And where the batch was cut before it changed a name, the newest version's own file, flushed at the
  commit of the version before, is replaced by a copy of the record copy, which no flush is known to cover; at a name the
  retry does not copy again (under an inner mount unmounted at the start, say) the newest version keeps that copy under a
  checked row.
- **Why:** no other copy of those bytes exists.
- **Revisit when:** a vault ever shows refused hard links.
- **Approved:** 2026-11-09, the user's choice "Known limitation (Recommended)", then "Widen the entry (Recommended)"
  for the second way; 2026-11-13, "Widen the entry (Recommended)"; 2026-11-24, chief's decision, widening it to moves
  between the disks of a path-preserving pool, on the user's words "Support pools with a limitation" (2026-11-04). Those
  pool clauses are taken out of this entry in round 0.56 (part B's own reading of the wait of Q64 (a), the user's answer,
  2026-12-09 (through chief), "The job waits (recommended)": the job waits on such a pool unless `ignorepponrename` is true
  (reference line 62), and one set so during a backup is "A vault's pool set to keep paths during a backup can fail the attempt or
  break the pool").

### A clock set back after a read was stamped

- **Kind:** known limitation.
- **What the operator sees:** if the wall clock is set back by more than 10 s after the watcher stamped a read (a fast
  hardware clock corrected after start), an xattr-only change made while nothing watched (the daemon down, an overflow, a
  failed attempt), before the next batch moves the matched time on, is missing from the versions until the file changes again (a touch does).
  A start that waits for the clock closes the usual boot case. The shipped unit starts after time-sync.target, which waits only where the time daemon's wait unit is enabled; its own wait, up to
  ~5 min for chrony to sync (ExecStartPre=-/usr/bin/chronyc waitsync 30 0.1), is commented out there, for the operator to turn on (reference line 47).
- **Why:** the matched time is a wall clock time, compared with ctimes; a boot-clock guard would add a part for a narrow
  case.
- **Revisit when:** the clock is seen stepping back after start.
- **Approved:** 2026-10-27, the user's choices "Known limitation + unit fix (Recommended)" and "Wait in reverberator's unit
  only (Recommended)".

### A paused inner mount or an unwatched folder holds the matched time

- **Kind:** known limitation.
- **What the operator sees:** while an inner mount stays paused, a folder stays unwatched (unreadable, or a failed watch),
  or a path a backup could not look at or list stays so, every batch keeps the vault's matched time where it was, so full
  comparisons read the xattrs of everything changed since then (slow, as before round 10) until the mount is back, the
  folder is watched again (from 0.55.9, the watcher walks it again at the first backup after it reads and its watch works), or the path is read
  again (a look before a backup finds it readable, a backup's comparison of a folder holding it reads it, or a full
  comparison does); on a mergerfs pool, for an inner mount that an empty copy of its folder on another disk keeps paused (a
  NOT BACKED UP line names the copy when the pool shows entries in it), until that copy is removed or given files of its
  own. Files written in an unwatched folder wait for the first backup after it reads and can be watched, and the scan that
  follows, or the next full comparison. The watcher tries unwatched folders in turn: the first one that reads but whose
  watch fails at the limit (the inotify watch limit, or the kernel short of memory, while that holds) is listed whole at each
  backup and the others are not looked at, so their files wait for the next full comparison; one whose watch is refused for
  good (as an LSM's refusal does; run in the tests with the refusal stood in) is listed whole and tried at its backup, the next
  backup going on after it, so each backup lists and tries one such folder at most (so a folder refused for good ahead of an
  unwatched one can delay its walk by up to as many backups as folders are refused). The watcher reads no events while a take runs
  (every readable top before the refused one is listed and walked in one call), so on a very large folder (hundreds of thousands of entries, or over NFS) the kernel's event queue can
  overflow, which brings a full comparison. Nothing is lost while the path can be read again; a path unreadable for good (a
  file under a folder a daemon not running as root cannot search, a folder on a FUSE or NFS mount that refuses root) holds
  the matched time for good, and what a backup could not read under it is not added to the versions (the vault keeps what it
  holds of it), each named by an UNREADABLE line (the file's, or that of the folder that could not be listed).
- **Why:** the matched time claims the whole tree; a time per subtree would add parts for a cost-only case. An unwatched
  folder is looked at again at each backup (up to the first one whose watch fails, at the limit or for good, as above), not on a timer of the watcher's own, which would cost 1,440 looks a day (at
  60 s) for each folder unreadable for good on a tree that changes nothing; the look at each backup costs nothing on an
  idle tree while no Full Comparison Interval is set (with one, each interval's full comparison looks too).
- **Revisit when:** a mount stays away for long; files missing from versions are traced to a folder left unwatched.
- **Approved:** 2026-10-27, the user's choice "Known limitation (Recommended)"; widened by chief's decision, 2026-12-07
  (Q53 (a)).
  Round 0.55.9's clauses: chief's decision, 2026-12-09 (undo words: "take 0.55.9's pending clauses out of the limitation entries").

### An xattr change lost while an inner mount was paused

- **Kind:** known limitation, already in 0.45.
- **What the operator sees:** from 0.55.9 the scan that follows an inner mount's return finds an xattr-only change made on it while the mount was paused (the
  disk away, then back) and its event lost, also where versions were made meanwhile (run in the container, 2026-12-24; up to 0.55.8 it was missed). What is left: where a batch begins in the few seconds between the mount's return and the watcher's next look at the
  mount table, the change is missing from the versions until the file changes again (read from the code, not run). No live job has an inner mount.
- **Why:** that scan compares xattrs from the matched time, which is held while the mount is paused; such a batch sees the mount back, and moves that time past the change before the scan runs.
- **Revisit when:** a job gets an inner mount.
- **Approved:** 2026-10-27, the user's choice "Known limitation (Recommended)".

### A move landing in the same instant a batch is taken

- **Kind:** known limitation.
- **What the operator sees:** when a batch is taken within one inotify read of a move into a new folder or out of the tree
  (mkdir d; mv f d/f), that batch's version, rarely the next one too, still shows f at its old place; later versions are
  right. A batch holding a change inside a folder that is renamed before the watcher handles the rename gives a version
  without the changed file, or without the whole folder when the change was to the folder itself; reproduced with the
  batch taken in that gap, and by reading a rename at any point while the batch runs does the same. The next version is
  right, and nothing is lost for good but what cannot be read in such a folder ("A renamed folder that is copied anew leaves out what cannot be read in it").
- **Why:** a move's two events can straddle one read, so a move-out is carried into a batch only once a whole read has
  passed; carrying it sooner would break a rename split by the take into a delete and a copy. A batch's comparison reads
  the live tree, so a path renamed away looks deleted; holding such a path back until a later read confirms it would
  change how every version is checked.
- **Revisit when:** it is seen on the live jobs, or a version missing a folder matters in practice.
- **Approved:** 2026-10-27, the user's choice "Known limitation (Recommended)"; widened 2026-11-05, the user's choice
  "Known limitation (Recommended)".

### A disk that hangs while a renamed folder gets its watches

- **Kind:** known limitation.
- **What the operator sees:** a batch waits while the watcher adds the watches of a folder renamed inside the tree. If the
  disk hangs at that moment, the backuper hangs with it: status shows no wait, and after a forced kill the next start
  compares the whole tree. No wrong result and nothing lost. On a vault on a mergerfs pool a disk out of its list that
  is still mounted and hangs holds the job vault's folder flush the same way (the flush reaches it, as it reaches each
  listed disk: a step waits until it answers), and so the job's backup, with the pool's text only once it answers (new in
  0.55.9, which flushes such a disk; chief's decision, 2026-12-09, on the main session's wording from the final review:
  spec Call 3; reasoned from the code, not run). A restore onto a mergerfs pool looks once at each disk that was taken out of
  the pool's list while mounted, of the disks in the daemon's record (kernel 6.8 or later, seen listed by this mount), for what it
  still holds at the restored place (round 0.56.3): one that hangs holds the restore
  up for 30 seconds, each such disk its own 30, once a restore; then the restore says that the disk does not answer and, if it will not again, to detach it with
  `umount -l`, and goes on, its exit code unchanged (run in the container on a look that does not answer, not
  on a disk that hangs). What that disk holds is then not known.
- **Why:** the wait is what keeps a rename and its folder's changes in one batch, and a stop already hangs in this state;
  showing it would add parts for a state that already stalls the daemon. A restore's look that hangs in the kernel cannot be
  ended by the program that made it, so it is made in a process of its own and left behind after 30 seconds, the time the
  kernel gives a disk to answer one command by default.
- **Revisit when:** a hung disk during a rename is seen on the live jobs, or a restore is held up by one.
- **Approved:** 2026-11-05, the user's choice "Known limitation (Recommended)".
  Round 0.55.9's clauses: chief's decision, 2026-12-09 (undo words: "take 0.55.9's pending clauses out of the limitation entries").
  The clause of a restore: chief's decision, 2026-12-22 (Q138 (a), on the condition that it does not stand still with nothing
  printed); undo words: "Q138 as it was asked, with nothing printed".

### A rewrite made while down that keeps size and mtime

- **Kind:** known limitation, already in 0.45.
- **What the operator sees:** a file rewritten in place while the daemon is down, at the same size and with its mtime set
  back, changed only before its last 64 KiB, is missed at the restart and kept wrong until it changes again. So is such
  a rewrite made while the daemon ran whose event a stop dropped before it was backed up, as every stop drops the queued
  changes: the start's full comparison has the same blind spot. A kill drops it the same way, and so does a failed
  backup, whose next attempt compares the whole tree with that blind spot (both as in 0.55.4). On the upgrade, a
  pending-transactions file a 0.55.4 stop left in the job vault (`.reverberator_pending_transactions.nsv`) is not
  replayed (0.55.5 removed it at its first start; from 0.55.6 it stays, unread), so the changes it held get that full
  comparison, once. So is such a rewrite of a file under an inner mount, made while a batch that copied it was cut
  (a kill or a power loss), with that mount unmounted at the next start: the newest version keeps the bytes of the
  version before until the file changes again, with no line. So is one made while the watcher watches the tree afresh
  after an event queue overflow (about 8 µs a folder, some 0.15 s at 17,200 folders): the full comparison that follows
  has the same blind spot. So is one whose event a running job had just taken as it found that a disk of its vault's
  mergerfs pool went, joined or was mounted again (from 0.56.4): it drops what it had taken and compares the whole tree.
  So, from 0.56.7, is one made while the job waits for a disk, as the comparison after the wait takes the place of what was noted meanwhile.
- **Why:** a full comparison checks size, mtime and the tail hash; utime cannot set ctime back, but ctime is not checked.
  Reading the whole file when its ctime is after the matched time would catch it, but making that check affordable
  needed three more parts, for a rare case.
- **Revisit when:** such rewrites are seen in practice.
- **Approved:** 2026-10-27, the user's choice "Defer to round 11 (Recommended)"; then 2026-10-27, on that whole-file
  check: "why do we bother?", then "Drop it, known limitation (Recommended)"; 2026-10-28, on widening it to a rewrite
  made while running whose event a stop dropped: "Widen it (Recommended)"; 2026-11-09, on the window of the watch's
  restart after an overflow: "Accept: one sentence (Recommended)"; 2026-11-13, on dropping the resume at a start: "Drop
  resume (Recommended)"; on the cut batch under a paused mount: "Add it to the rewrite entry (Recommended)"; widened to a
  disk of the vault's pool that goes, joins or is mounted again: chief's decision, 2026-12-24 (Q170 (a)); undo words:
  "keep the events when a pool's disk comes or goes". Widened by chief's decision, 2026-12-27 (undo: "keep what was noted during the wait").

### A file edited during a full comparison is copied twice

- **Kind:** known limitation, already before 0.47.
- **What the operator sees:** an edit made while a full comparison runs lands in the comparison's version, and the next
  batch (from the edit's event) copies the file again into one more version: an extra copy and version, no wrong
  result. Jobs with a Full Comparison Interval meet it a little more often.
- **Why:** the fix sits in the replay's core path, a risk not worth an extra version.
- **Revisit when:** it costs noticeable space.
- **Approved:** 2026-10-28, the user's choice "Known limitation (Recommended)".

### A vouched chmod keeps a checked copy checked

- **Kind:** known limitation.
- **What the operator sees:** under Only Sync Attributes, after a chmod or chown whose record vouches for the vault copy,
  the copy stays recorded checked, and no comparison syncs or reads it back. If a power loss or a metadata write error
  loses the copy's new mode or owner in the seconds after the commit, the vault keeps the old mode or owner while its
  record says the new one, until the file next changes, and restores give the old mode or owner. The data is
  unaffected; folders and symlinks already worked this way. From 0.56.1 a power loss should no longer do this on f2fs, ext4 and XFS: each commit flushes the folder its change list is written in after the mode or the owner is set and before the database names
  the version (the order run in the container), which writes the earlier mode change of that filesystem out too; a power cut after a chmod alone was not run. From 0.56.7 every commit flushes the vault's disks before it, whatever the batch changed.
  Also under Only Sync Attributes: a backup killed after it synced a change
  of extended attributes alone (an ACL's too, where the mode stays) onto a file that the version before shares is finished at the next
  start with the change in both versions, and no change list names it, so `history` does not tell it. A chmod or chown cut the same way
  is listed, unless the vault database is lost before that start.
- **Why:** marking such copies unchecked would make the next full comparison read each one back, the vault reads this round
  removed for a chmod or chown over a large tree, for a loss confined to a few seconds after a commit. Of a killed backup: the rows
  hold no extended attributes, and a lost database takes the rows' modes and owners with it, so nothing is left to tell either by.
- **Revisit when:** a restore is seen giving an old mode or owner after a power loss or a write error.
- **Approved:** 2026-10-28, the user's choice "Keep checked, known limitation (Recommended)". The sentences on a killed backup:
  chief's decision, 2026-12-25 (Q204 (a)); undo words: "keep a hash of the attributes in each row of the database".

### Vault disks mounted outside fstab

- **Kind:** known limitation.
- **What the operator sees:** the disk check reads /etc/fstab and mergerfs pools. So a vault on a disk mounted outside
  fstab (by hand, by a systemd .mount unit, by autofs) that is unmounted when reverberator starts gets its Vault Path made
  there, which is hidden once the disk mounts; nothing is lost. But a start that made the folder there then waits with
  "vault filesystem not ready" until a restart, when the disk mounts without that folder. With an N/A or auto Vault File System Signature and such a disk
  unmounted at start, the job backs up into the bare folder on the disk below until the disk mounts: those versions are
  hidden then and use that disk's space, and an auto signature filled from such a folder is the disk below's. This is
  the same as in 0.47; once the disk mounts, such a job waits on the wrong signature, with repeated FAILED alerts, until
  the cell is set back to auto. A monitored folder that is itself the mount point of a disk or a mergerfs pool mounted
  outside fstab, with a Monitoring File System Signature of N/A, blank, or auto left unfilled (its disk not there when
  the rule was read), is checked for being mounted only while an attempt runs (a mergerfs pool's branches are looked at by the monitor outside
  attempts too), not before a start or an attempt: by the watcher's look at each mount table (at every mount change, and once a minute), and by each batch's check of the mount
  against the one the attempt started on, which is what fails it. Unmounted while reverberator runs (lazily too), it
  fails the job's attempt (`the monitored filesystem changed under <folder>`) at the job's next batch, about its minimum
  snapshot delay (its rule's Minium snapshot interval, 60 s by default) later; still unmounted when the next attempt
  starts (60 s after a first failure), or at a start, the attempt takes the bare folder under the mount point for the
  monitored folder, and its comparison records every entry that folder lacks as deleted, in a new version (older
  versions keep it all). Once the disk is mounted again, it is watched again at the monitor's next look (within seconds
  of the mount, once the attempt's first walk is done), its tree compared at the job's next batch (that attempt failing first where the mount changed), which
  copies back what that version lacks, with its usual lines. A monitored folder given through a link that is pointed
  elsewhere (one that another user can turn, or that was not there at the start; through any other the daemon goes by the folder the link led to as it started, there or not, until the next start)
  is watched at its new target from the monitor's next look (a minute at most, once the attempt's first walk is done) and its
  tree compared (that attempt failing first where the new target is on another filesystem); until
  then a change made in the new target raises no event, and one made in the old target is read at the link, so from the
  new target. That comparison reads every entry's extended attributes, and so do each full comparison and each scan of
  a folder after it (among them the scan of a folder it could not read, or of an inner disk that was out, once it reads),
  restarts included, until a full comparison with nothing held back (no path left unreadable, no inner disk paused) has
  committed. While a path stays unreadable, or an inner
  disk out, every full comparison (each start's too) and every scan of a folder reads all of them, one more read of each
  entry and of its copy in the vault. But a disk or a link's target swapped while reverberator is stopped, or in the
  wait between a failed attempt and its retry, is compared as at any start, by what changed since the vault last
  matched the tree; and so is a swap reverberator saw, when it is restarted before the job's next batch has recorded it
  in the vault, which that batch does before it compares anything (about the minimum snapshot delay after the watcher
  saw it, the retry delay after a failed attempt, longer while a disk is waited for): an entry whose extended attributes
  alone differ, changed before then, is not backed up until it changes again (as on 0.55.8). A version's commit cut off
  after the record was stored keeps it: the scan of such a vault finishes or rolls forward the commit, and never undoes it. No
  wrong version.
  The times above hold while an attempt runs: no watcher runs in the wait between a failed attempt and its retry, so a disk
  mounted again, or a link pointed elsewhere, during that wait is watched from the next attempt's start, whose first
  batch compares the tree whole. Stop reverberator before unmounting such a disk, and start it once it is mounted again,
  to keep that version out; or list the disk in fstab, to have it checked; or have the row's File System Signature filled in, with which the job waits while the disk is out: `auto` is filled in at a start with the disk mounted and the
  folder there (read from the code, not run). Seen in the test VM with a plain unmount on
  0.55.8; 0.55.9's look is run in the container with a link pointed elsewhere, and its unmounts are the release's VM
  tests.
  A disk mounted outside /etc/fstab at exactly the job's place on a pool's disk, below that disk's root, is not checked: when it leaves, the batch records the files there as deleted (a
  monitored pool), as for a plain disk outside fstab; one that /etc/fstab names is waited for, as an fstab mount (reference
  line 77; read from the code, not run; carried from the deferred "The pool check judges each disk by the mount at its
  root", which round 0.56.2 fixed).
- **Why:** such mounts are not known to reverberator without reading systemd units or autofs maps, and an N/A signature
  asks for no check of the filesystem at the path. What has the comparisons read every entry's extended attributes is
  the matched time the vault already stores, set to 0 (the folder now at the path may not be the one the time was
  recorded for), no new key; the job's next batch stores it once its waits and the pool guard have passed (the vault's
  disks and the monitored folder's are there; with no version yet there is nothing to void), so until then it is kept in
  memory. A swap made while no watcher runs is seen by nothing, as a watch records what is there when it starts:
  telling it would need the last watch's record kept, in memory between attempts and on disk across a restart.
- **Revisit when:** a host keeps a vault, or a monitored folder at its mount point, on such a disk or pool.
- **Approved:** 2026-10-28, the user's choice "Known limitation (Recommended)"; then "Fold into that entry
  (Recommended)" for the start; 2026-10-29, on the signature case: "Widen it (Recommended)"; widened: chief's decision,
  2026-12-05 (Q38 (a), a monitored folder at the mount point of a pool mounted outside fstab, with an N/A signature);
  widened to a plain disk's mount point, as a pool's: chief's decision, 2026-12-07 (Q42 (a)).
  Q41 (a)'s part, a monitored folder that is itself a mount point watched again and its tree compared after its disk
  is mounted again: chief's decision, 2026-12-07; built by the lost root's way (the main session's calls C-g, C-r and C-y):
  chief's decision, 2026-12-09 (undo words: "build Q41 (a) to its letter").
  Round 0.55.9's clauses: chief's decision, 2026-12-09 (undo words: "take 0.55.9's pending clauses out of the limitation entries").
  The clause of a disk mounted outside /etc/fstab at the job's place on a pool's disk: chief's decision, 2026-12-17 (Q120 (a));
  undo words: "keep a record for a disk mounted outside fstab at a job's place on a pool's disk".

### A disk mounted by hand under an unmounted fstab mount point waits

- **Kind:** known limitation.
- **What the operator sees:** while an fstab mount point is not mounted, a disk mounted some other way below it (by hand,
  by a systemd .mount unit, by autofs) does not count as there. A vault or monitored path on it waits with the FAILED: waiting
  marker naming the fstab point. Put the disk in /etc/fstab, or mount the fstab point first.
- **Why:** a bind mount of a root-disk folder or a tmpfs mounted there must not count (a vault could land on the root
  disk or in RAM), and telling them apart from a disk needs rules on a mount's type, source and root: extra parts for a
  layout this host does not use.
- **Revisit when:** a host mounts a vault or monitored disk that way.
- **Approved:** 2026-10-29, the user's choice "Revert it, known limitation (Recommended)".

### A move into its own old place can be copied whole

- **Kind:** known limitation.
- **What the operator sees:** an entry moved in one batch into a folder that took its old place by a rename (`mv site
  site.old; mv site.new site; mv site.old site/old`) logs one warning, `Not renaming … to …: its new place is inside its
  old one in the version; copying it instead` (from 0.55.9, `…; it has left that place since, so only its source goes
  from the version` where the entry has since moved on from that target or been deleted), and is copied where it ends,
  unless it was deleted; the next version then holds full copies of its files, so a big folder costs its full size in
  the vault once. The folder that took its old place (site.new) is copied whole too, as the copy replaces all of the
  version's `site`: both folders cost their size once. When the replacing one was made in that batch, the batch reaches
  the backup as that folder's create, which copies both with no line, as a move into a new folder ("A folder or file
  moved into a new folder is copied where it cannot be linked"). Moved into a folder made there instead (`mv D x; mkdir
  D; mv x D/D`), the entry reaches the backup, unless a batch is taken between its renames, as D's delete, with no
  warning, and from 0.55.8 each of its unchanged regular files is hard-linked from its old copy. A batch taken between
  the renames of either shape can instead copy the entry whole, with that warning, with `Not renaming … to …: its source
  or the folder it goes into is not in the version; copying it instead` (or its other ending, as above), or with both,
  the second once for each move whose source the version lost or never held (a replacing folder an earlier batch made
  but could not copy is one), or rename it; the mkdir shape split right after its first rename is a move into a new
  folder under another name: linked from 0.56.6 when the batch deletes nothing else, else copied, with no line. The result
  is right either way.
- **Why:** the version can never rename an entry into itself; keeping the links needs a replay that parks the entry under
  a temporary name and places it after the entries that make its new folder, a larger change for a shape never seen in
  the live logs.
- **Revisit when:** the warning shows up in the live logs.
- **Approved:** 2026-10-29, the user's choice "Known limitation (Recommended)" (with "One warning, copy (Recommended)"
  for the warning); the swap shape's cost: "Correct the wording (Recommended)"; a batch taken between the renames (either
  warning, or a rename): chief's decision, 2026-12-06.
  Round 0.55.9's clauses: chief's decision, 2026-12-09 (undo words: "take 0.55.9's pending clauses out of the limitation entries").

### A live database's files are copied one at a time

- **Kind:** known limitation.
- **What the operator sees:** a database an application keeps writing (a SQLite file with its `-wal` and `-shm`, a
  PostgreSQL or MySQL data folder) is copied file by file, each when its turn comes, while the application goes on
  writing. A version can then hold the database and its write-ahead log from different moments, or a file copied
  in the middle of a write. Restored, such a copy may lack the newest changes or not open at all. On 2026-11-02
  two hourly versions of an application's `messages.db` (93 MiB) were checked: in each of them the database and its
  `-wal` were copied up to 20 minutes apart, and both opened and passed SQLite's integrity check, so the risk is
  real but small in practice.
- **Why:** a consistent copy of files that change together needs one instant for all of them: a filesystem snapshot
  (the sources here are ext4 and mergerfs, which have none) or the database's own copy. A copy made through the
  database (SQLite's backup function) is not byte for byte the source, so the comparison after each batch would
  see a difference and copy it again every time, and it would cover one database kind only. Every file-level
  backup (restic, rsync, borg) has the same limit; the usual answer is to back up a dump.
- **Revisit when:** a monitored folder lives on a filesystem with snapshots, or someone needs a live database backed
  up that cannot be dumped.
- **Approved:** 2026-11-02, "Known limitation + README line (Recommended)", after the user asked "for general user's
  use case, should we accept as limitation? or should we plan / rig something up?". The same day the user chose
  "Skip messages.db" for the job that held it (in its skip list, with its -wal and -shm; restic's own
  copies still hold it) and "Leave restic as it is (Recommended)".

### A folder whose extended attributes alone fail to copy keeps the wrong ones

- **Kind:** known limitation.
- **What the operator sees:** when copying a folder's metadata into a version fails (an ERROR line with a traceback),
  the commit marks the folder's row, so the next comparison that meets the folder (a full comparison, or a batch that
  compares it) copies all of its metadata again, its extended attributes (ACLs among them) included, once. From round
  0.56 a file gets the same mark and one retry, and so does a FIFO, a socket or a device node: when its attribute sync
  fails (an ERROR line with a traceback), or cp copies it and says in its own line that it could not keep some of its metadata (an
  owner, a mode or an ACL, times), which makes reverberator's WARNING `Copied <file> to <copy> without all of its metadata: <cp's
  line>`. Its retry is a sync of its metadata, or a whole copy by cp (with Only Sync Attributes
  off, and always for a FIFO, a socket or a device node). A link's row is not marked, and a link has no retry: where a non-root daemon's chown of a link of another
  owner is refused (EPERM) the ERROR line `Failed to copy the owner of <link> onto <copy>: <error>`
  is logged, the link gets its times all the same, and, its owner staying unlike, it is copied again at each comparison that meets it,
  as the last sentences say of every entry. ntfs-3g mounted without `permissions` keeps no owner for a link and logs nothing (the test VM's run of 2026-12-14, as "On
  ntfs-3g mounted without permissions, a mode or an owner is not kept" says), and its link is copied again the same way. A failure that hits every time is tried that once more by the mark, which makes one version that changes nothing, and is
  then left by it: where only the entry's extended attributes fail (an inherited default ACL not removed, or the source's
  own attributes not copied), the versions keep its xattrs as they were, so a restore gives them back that way, and the
  traceback or the WARNING is logged at each copy. Where the vault refuses such an attribute every time and that one
  retry comes within 10 s after the entry's last change (a restart's or a job retry's full comparison, an overflow's
  scan, a scans escalation, or a batch whose scope covers the entry), the next comparison that reads the entry's attributes (a
  full comparison, or a scan of a folder holding the entry), however much later it
  comes, reads the entry again by its attributes (unless another version commits in between), marks it again, and the
  one after retries it: two more versions that change nothing but their lines, once (under Keep N Versions each pushes
  an old version out). A failed copy that also leaves the entry's mode, owner or mtime unlike
  the monitored entry's (a change of owner the vault's filesystem refuses, cp's line for an owner, a mode or times, or a chmod or a
  utime that itself fails after a refused attribute) is
  copied again at every comparison that meets it (a folder whose mtime alone differs, at every full comparison), each
  time making a version that changes nothing, with its line, as 0.55.5 does for a folder; under Keep N Versions each
  such version pushes the oldest one out.
- **Why:** records hold no xattrs, so no comparison can see that they differ; recording them would cost every entry. The
  mark gives a failure that would work if tried its one more try for the price of one value in the row; a give-up mark
  for a failure that leaves the mode, owner or mtime different would be a second mark with rules of its own. The mark on
  the entry is the retry's only ask: from round 0.56 a failed copy holds back no matched time, which every entry shares.
  Telling the read again within 10 s of a change from a new failure would need a second row value (a stored-format
  change, read on every path that reads the mark) for a refusal and a retry that meet within that margin; the mark alone
  bounds it to two.
- **Revisit when:** such failures are seen in the log; for the retry within 10 s, a log shows such a pair.
- **Approved:** 2026-11-04, the user's choice "All three (Recommended)"; 2026-11-17, the mark and its one retry built,
  the user's answer (through chief) "Build the retry (Recommended)"; 2026-11-26, the copy again at every comparison when
  the mode, owner or mtime is left different, the user's answer (through chief) "Accept it as built (Recommended)".
  Round 0.55.9's clauses: chief's decision, 2026-12-09 (undo words: "take 0.55.9's pending clauses out of the limitation entries").
  Widened to files, round 0.56: the user's answer Q69 (a), 2026-12-09 (through chief), "The same for files (recommended). One
  retry, then the file is left with whatever attributes the vault did take, and the mark advances. One caveat you already
  accepted for folders: if the failed copy also left the mode or owner wrong, the file is still copied again at each
  comparison." (undo words: "no retry for files"); a FIFO, a socket or a device node as a file: the main session's reading of
  "the same for files" (round 0.56's design, Calls to confirm 18): chief's decision, 2026-12-15 (Q86 (6)), as it extends the
  user's answer; undo words: "treat a FIFO, a socket and a device node's refused attributes apart from files'". The retry within 10 s after the change, two more
  versions once: chief's decision, 2026-12-13 (Q77 (a)); undo words: "add a retried-and-refused row value so a refused
  attribute is tried only once".

### On a mergerfs pool, a folder cloned to another disk can lose setgid

- **Kind:** known limitation.
- **What the operator sees:** on a vault kept on a mergerfs pool, a folder that mergerfs clones onto another disk
  while a batch records into it or writes into it can lose its setgid bit on that disk (a mergerfs bug: upstream
  https://github.com/trapexit/mergerfs/issues/1689); a batch gives such folders back their times only, so the pool may
  show the folder without setgid, and a restore gives it back so.
- **Why:** copying the whole metadata of every folder a batch writes into would cost requests on every vault, for a
  bug of mergerfs that a vault on one disk never meets.
- **Revisit when:** a mergerfs release carries the fix (the issue was closed as completed on 2026-11-05), or a vault
  on a pool relies on setgid folders.
- **Approved:** 2026-11-04, "All three (Recommended)"; narrowed 2026-11-05, "Apply as drafted (Recommended)".

### After a crash, a folder whose row holds no record can keep the backup's time

- **Kind:** known limitation.
- **What the operator sees:** a crash in the one call between a change inside a folder of the previous version and
  giving that folder its times back leaves the backup's time on it. The roll-forward restores it from the folder's
  database row, except when that row holds no record (its vault entry could not be read when it was recorded, or the
  manifest was lost). A restore of that version then gives that one folder that time. Files and other folders are not
  affected.
- **Why:** keeping the time elsewhere would need a durable write per folder.
- **Revisit when:** it is seen.
- **Approved:** 2026-11-04, "Known limitation".

### A copy lost before the upgrade restores as a broken link

- **Kind:** known limitation.
- **What the operator sees:** a file whose copy was already lost before a vault's conversion from 0.54 restores from the
  older versions that held it as a broken link, with no FAILED line, where 0.54 printed FAILED. The conversion (0.55.9's,
  as this release no longer converts) logged one error line for each, `<path> of <version> is a chain that leads nowhere
  (...): its copy was lost before the conversion, so it stays the link`. That line raises no alert: firewatcher's patterns
  do not match it.
- **Why:** keeping the FAILED would mean carrying the 0.54 rule on design R for ever.
- **Revisit when:** such files are found on a real vault.
- **Approved:** 2026-11-06, "Accept, log line only (Recommended)".

### history can name a place a file only passed through

- **Kind:** known limitation.
- **What the operator sees:** when one batch moves a folder and also moves a file in or out of it through a name that
  same batch overwrote or removed, `history` can name a place the file passed through, not where it was. A name
  created again between moves, and a target moved and removed in one batch, do the same. In a fuzz of hard batches
  about 108 of 102,855 names read wrong. Restores are right.
- **Why:** the change list keeps one row per chain and no true order, so a fix needs a change list format change.
- **Revisit when:** someone meets it on a real tree, or the format of the list's rows changes for another reason (0.56.5 changed its first line alone).
- **Approved:** 2026-11-06, "Accept (Recommended)".

### status can show one version fewer during a hand-over

- **Kind:** known limitation.
- **What the operator sees:** on a pool or a filesystem with no exchange, while a batch swaps in the new tree, `status`
  can show one version fewer. history and restore wait through it and read right.
- **Why:** a status that waits could hang behind a backup, and status is what is run when things look stuck.
- **Revisit when:** something reads that count to make a decision.
- **Approved:** 2026-11-06, "Accept (Recommended)".

### History and restore say nothing of a refusal the daemon has not made yet

- **Kind:** known limitation.
- **What the operator sees:** from round 0.56.2, while the daemon refuses a job's vault (its scan, or a backup's own check
  of the vault), `history` and `restore` repeat its refusal (its line, the time of that refusal, and how to have the daemon
  look again), exit 1 where the command goes on, a folder restore held (a restore that stops before it copies exits 2 after the
  warning: of a path no version then shows, or a --version or --at that then picks no kept version holding the path), as the job's status record keeps
  it until a scan of the daemon's reads the vault or a daemon started again begins its first attempt of the job, which replaces the
  record (reference line 171). They judge no refusal of their own, so two states read
  otherwise. A vault changed by hand into a state the daemon refuses (a version's folder and its change list moved away, say)
  while the daemon is stopped, or running with no scan since (an attempt scans at its start, and its backups again only
  while the vault holds no version), and from the start of a daemon's first attempt of the job, after a start or a reboot, to the end of
  that attempt's scan: nothing is said of a
  refusal, exit 0, as on 0.56.1, while what the commands show may be short (a file only the hidden version holds reads
  never backed up; an older version restores without what it led into the missing one for). And a refusal put right by
  hand is still repeated, with its time, until the daemon's next scan: its next attempt (at most an hour later) or a
  restart. In the moments after a daemon's start, a record an older daemon left, which the running one has not yet replaced with its own
  first record of the job, is repeated with a restart as the only way on (the next attempt it names is the older daemon's, so it is not
  offered). The cost: while a refusal is kept, each history or restore reads the state folder as `status` does (`read_status()`: the daemon's
  record and every job's record), to tell whether the daemon is alive and when it started, besides the job's record; with none kept it reads the job's
  record alone.
- **Why:** the daemon alone judges its refusals, and a command repeats the one it recorded for one small file read; a
  command's own judgement of the daemon's states, built first (round 0.56.2, spec section 12 of 2026-12-17), drew a finding
  at every review, each a command judging the daemon's states at another time than the daemon, and every later change to
  the scan would have been made twice.
- **Revisit when:** a refusal state is found that arises with the daemon running and no scan to follow.
- **Approved:** chief's decision, 2026-12-20 (Q129 (1)); undo words: "history and restore work out T-B's and T-C's states themselves, as
  spec section 12 of 2026-12-17 writes them".

### A kill can leave a version folder's own time moved

- **Kind:** known limitation.
- **What the operator sees:** on a pool or a filesystem with no exchange, the rename from staging can move the version
  folder's mtime, so the hand-over sets it back. A kill between the skeleton's rename and that call leaves the version
  folder's own mtime moved. No view of the version shows it, and its contents and restores are right.
- **Why:** mending it at the scan is more code for a value nothing reads.
- **Revisit when:** something reads that time.
- **Approved:** 2026-11-06, "Accept (Recommended)".

### A manifest lost after a cut, on a pool

- **Kind:** known limitation.
- **What the operator sees:** on a pool, if the manifest is lost in the same power cut that left a folder record on one
  disk and not on another, the repair cannot tell a removed entry from a new one. An older version can lose an entry,
  with no error. Two faults at once. Run in the test VM on 2026-12-06 (the pool cut sweep's lost-manifest shape): each of the 4 sampled cuts that
  fell among a batch's records (of 5 sampled over the batch; the fifth, before the first record, was right) left an
  older version missing entries, or holding forward links that lead nowhere in their place, the same on 0.55.7's daemon.
  And when the database is lost after a backup was cut (a kill or a power loss), a file that backup had just copied in
  new, whose source cannot be read at the retry, keeps the cut copy as its backed-up copy, wrong bytes if the cut
  damaged it, until the file changes again; its UNREADABLE line ends "keeping the copy a cut backup made of it, which
  may be damaged". Run on a stand-in pool. Off a pool the start goes on over a lost database where `current_version`
  names the version before the cut tree, as the cut left it (from round 0.56.1; where a private folder of that backup's write holds its
  change list, a cut from that list's rename on, the start places that list instead, whatever `current_version` or, from round 0.56.2,
  the database names, the version as that backup made it and the version before's list (if there is one) renamed to the size it
  measures; otherwise, with `current_version` removed too (but for a lone V0 with no link, which is removed as a first backup's cut
  too, and made again by the next backup), or naming anything else, the tree is refused and left as it is, with `<version> in <job vault> has no change list, and neither the vault
  database nor current_version says it is a backup cut off ...` and a step that keeps it; on a pool, a first backup's lone V0 over a
  database removed outright, with no other version's list at its name, is refused before the scan with `no change list: ...`, as below,
  and off a pool too unless a private folder of its write holds its whole list, which the scan then places), and
  where it rolls the tree forward removes such a copy, and the file is left out of the version with its line. From the release after 0.55.9 on, a vault on a pool whose database is lost is
  first refused with nothing written, as a disk out of the pool's list can hide the database: where a version's change
  list shows, with `no vault database on a pool: ...`, and once every disk is listed, an empty file made at the database's
  path, as the line says (a file there that is no database moved aside first, keeping it), lets the start read the vault over a
  database that names no version, which 0.56 went on over, rolling the cut tree forward (run on a stand-in pool); from round 0.56.1
  it goes on as off a pool, with `current_version` read on each disk of the pool, the highest version number taken (a disk out of
  the pool's list when a backup moved it keeps the older one, which the pool can show): where a private folder of that backup's
  write holds its change list, that list is placed as above, over the empty file, a database that names no version; otherwise the cut
  tree is rolled forward where it
  names the version before the tree, the cut copy above kept, and with `current_version` naming anything else, or on no disk, the
  tree is refused and left as it is, with `<version> in <job vault> has no change list, and neither the vault database nor
  current_version says it is a backup cut off ...` and a step that keeps it (read from the code, run in the container on the
  tests' stand-in pool, the link on one of its disks), and the start goes on where no such folder shows; where no version's list shows (what a first backup's cut leaves before its list was
  placed), with `no change list: ...`, whose way out is to move the private folders the line names, where one shows, and then the
  version folders out of the job vault, keeping them, and
  to restart reverberator if it has been running since it last listed them, and the start then backs up a new V0 (run on a
  stand-in pool).
  From round 0.56.1, on a pool or off one, where `current_version` names that refused folder and the one list of it in a private
  folder is in a folder a release before 0.56.1 left (`.reverberator-change-list-`, with no `w-`), the line's step moves that list
  to its name, which keeps a whole list in the likelier state (a commit cut between its link's swap and its list's placement, the
  database then lost, the upgrade before that release's next scan); but where 0.56 or an older release (0.55.9 does, read from its
  code; the others not read) rolled that folder forward over the lost database, or one replaced by an older copy (it rolls a cut
  tree forward whatever the link names), and was cut inside that list's write (a kill or a power loss), then the upgrade, that list
  is part of one, and the person who moves it as the line says gets that version with part of its rows, the last possibly cut,
  with no line: the link tells that a commit of the folder passed its commit point, not that this list is that commit's, and
  telling part of a list from a whole one needs a check of its contents. In either state such a move also leaves the version
  before's change list under the name its own commit measured, where the cut came before that list's rename (the commit that
  would have renamed it was the one cut, and a scan finishes that rename only from a record the lost database held), so a size
  limit counts that version at the size it had as the newest, until it is pruned. All of this is read from the code, not run.
- **Why:** a fix would need staged links that carry their path, a new format for a layout no vault here uses. Over a lost
  database on a pool the start cannot tell what the cut backup made from an entry of a version whose record is on
  another disk (the split above), so it removes neither, and a copy it keeps is copied again only when its source reads.
- **Revisit when:** a vault goes back on a pool; or, for the partial list of a release before 0.56.1, such a list is met.
- **Approved:** 2026-11-06, "Accept (Recommended)"; widened to the cut copy kept over a lost database on a pool:
  chief's decision, 2026-11-15, on the user's words "Support pools with a limitation" (2026-11-04). The off-pool sentence
  corrected to round 0.56.1's code (off a pool the start goes on over a lost database only where `current_version` names the version
  before the cut tree; the placement clause: Q105 (a), chief's decision, 2026-12-15): chief's decision, 2026-12-15 (spec Call 13);
  undo words: "show me the three corrected limitation entries before they merge". The pool clause (from round 0.56.1 as off a pool), the link read on each disk: chief's decision, 2026-12-15 (Q106 (a);
  its condition, VM test 1, held in the test VM on 2026-12-16); undo words: "do not read current_version on a pool".
  The partial list of a release before 0.56.1 where `current_version` names its folder: chief's decision, 2026-12-16 (Q108 (a));
  undo words: "name an older release's private list in T-C only with a warning that it may be partial"; widened to 0.56 or an
  older release (0.55.9 by its code), to a vault database replaced by an older copy as well as a lost one, and to the version
  before's list left under the name its own commit measured (so a size limit counts it at its size, as the newest, until it is
  pruned): chief's decision, 2026-12-17 (Q108 (a)); undo words: "name an older release's private list in T-C only with a warning
  that it may be partial".
  The placement whatever the vault database names: the user's answer, 2026-12-17 (Q113 (a), "Finish, never undo (Recommended)").
  Off a pool, a first backup's lone V0 whose whole list waits in a private folder of its write placed over a database removed by hand:
  chief's decision, 2026-12-20 (Q124 (b)); undo words: "refuse a lone first backup whose whole list waits after the vault database was
  removed by hand, as a clause of the first-look entry".

### A monitored tree on a pool: a clone's folder time comes with no event

- **Kind:** known limitation.
- **What the operator sees:** if a monitored tree sits on a mergerfs pool, mergerfs moves the mtime of folders above a
  new entry when it clones the path, and sends no event. A batch can miss that folder time until the next full
  comparison. Only a folder's time is affected.
- **Why:** mergerfs sends no event, so nothing can react sooner.
- **Revisit when:** mergerfs sends one.
- **Approved:** 2026-11-06, "Accept (Recommended)".

### A mergerfs with no forget command

- **Kind:** known limitation.
- **What the operator sees:** after a power cut, on a mergerfs that lacks `invalidate-all-nodes`, a folder in the last
  two versions can show a wrong mtime, and it stays wrong; an attempt may also fail once and go on at the next. With
  the command stubbed out on 2.42, 1 to 10 of 274 cut runs were wrong, and each wrong line looked at closely was a
  folder's time alone. No file data was wrong.
- **Why:** repairing it means reading each folder's time on every disk, for a version of mergerfs not in use here.
- **Revisit when:** someone runs such a mergerfs.
- **Approved:** 2026-11-06, "Accept (Recommended)".

### A FUSE vault with exchange and cached attributes

- **Kind:** known limitation.
- **What the operator sees:** on a vault on a FUSE filesystem that gives RENAME_EXCHANGE and keeps a name's attributes
  for a second, link counts can read stale, so version sizes can read low and Backup Size Limit undercounts, with no
  error. Reasoned, not run. Pools and filesystems with no exchange are covered.
- **Why:** covering it means reading fresh link counts on every batch of every job.
- **Revisit when:** a vault goes on such a filesystem.
- **Approved:** 2026-11-06, "Accept (Recommended)".

### f2fs can keep a symlink with no text

- **Kind:** known limitation.
- **What the operator sees:** on a vault on a mergerfs pool of f2fs disks, a power cut while a start of a release before 0.56.7 mended a cut backup could leave one link of the version before with no text:
  lstat says link, readlink answers ENOENT, and fsck.f2fs does not see it (docs/deps.md). Each start of this release then fails, with `cannot make the tree <folder> ready for its roll-forward: [Errno 2] No such
  file or directory: '<link>'; ...`. Removing that link by hand, and nothing else, is enough: the next start gives it back. No start of this release leaves one, as each link a start gives back is made in staging
  and hard linked in. Until the link is removed, a restore of that entry, or of a folder it is in, says `FAILED <path>: unreadable in the
  vault: the pool did not show ...`, and `history` warns that what the version holds there cannot be read; both exit 1.
- **Why:** the fault is the kernel's, and the user sent a report and a patch to the f2fs maintainers and list on 2026-12-21. A start could write such a link again only with code that replaces what stands at a
  link's place, for a state that no start of this release leaves.
- **Revisit when:** a kernel carries the fix: then what only takes a link with no text for what it is can go (docs/deps.md).
- **Approved:** chief's decision, 2026-12-26; undo words: "the start mends such a link itself, as 0.56.6 did".

### A symlink the vault can't hold is left out

- **Kind:** known limitation.
- **What the operator sees:** a symlink in the monitored tree whose text the vault cannot hold, as below, is left out of the version written (a version
  that held such a link keeps it). Each backup that meets one logs its NOT BACKED UP line once, which alerts (of one cause the first 20 of a backup do, and one line counts the rest: reference line 93), and the rest of the batch is backed up; a batch
  or full comparison that meets only such entries makes no version.
  - A symlink whose text is longer than the vault's filesystem takes: on an XFS vault, a link text of 1,024 bytes and up
    (ext4 and f2fs take up to 4,095), with `reverberator job <name> NOT BACKED UP: <path>: a symlink whose text or path
    is longer than the vault's filesystem takes; left out of this version`. A version that held a link of that name
    before keeps it; the new version shows none. A shorter text, or a vault on ext4 or f2fs, keeps it. A restore that meets such a link (from a vault on another filesystem to
    a target on XFS) restores everything else, names the link (`FAILED <rel>: not restored: the target's filesystem
    cannot hold a link that long (its text or its path)`), finishes, and exits 1. A symlink whose text holds bytes that
    are not UTF-8, on a vault whose filesystem cannot store them (NTFS keeps a link's text in UTF-16, as it keeps a
    name; run in the test VM, 2026-12-09, on ntfs3 and ntfs-3g), is left out the same way, with `reverberator job <name> NOT BACKED UP:
    <path>: a symlink whose text the vault's filesystem cannot store (its bytes are not UTF-8); left out of this
    version`: the vault's answer is that of the symlink() that makes the copy, in staging (a restore's: cp's own line,
    EINVAL or EILSEQ), and off a mergerfs pool also from the
    check's probe link in staging (on a pool a link is never probed, as the probe's disk need not be the one the copy
    lands on), for such a text alone (the same errors for any other text are another failure's, and fail the attempt).
    A restore also takes the target's answer for a text it cannot store, alone for a text with such bytes: a link whose
    text the target's filesystem cannot store is named with cp's own words (`FAILED <rel>: cp: cannot create symbolic link
    ...: Invalid argument`, or the multibyte error), the restore finishes without it and exits 1, and asks for no run again,
    as for a link too long (the same errors for a text that is valid UTF-8, an ntfs3 target mounted with an 8-bit `iocharset`
    included, are a failure a run again may fix). The same holds for a file, a link or a folder whose NAME holds such bytes,
    restored onto a target that cannot store it (NTFS: EINVAL or EILSEQ at the step of its copy into place, or at its
    folder's mkdir), or whose name Windows reserves (a backslash onto a share): named, counted as one no run again fixes (`RestoreReport.fail()`, as for ENAMETOOLONG), the rest
    restored, the folders handed over, the marker gone, no run again offered; an ntfs3 target mounted with an 8-bit `iocharset`
    stores such a name, so a restore made afresh on such a mount (the target moved aside) takes it (read from the drivers, not
    run; the failure's own text names the entry). While the vault may be incomplete (a disk of its pool missing, failed or
    out of its list), a folder restore with any of these failures keeps its marker and a private target instead, whatever
    it failed, and offers a run again (reference line 136). Chief's decision, 2026-12-09, on the main session's call of that day, beyond the
    user's pick of 2026-11-09 and Q60's answer, which speak of the backup (the restore's steps run in the container with a
    stand-in target that refuses with EINVAL and EILSEQ; the drivers' answers to such a name, in the test VM, 2026-12-08, as
    below, not a restore onto them).
  - A name the vault cannot store, a file's, a link's or a folder's, is left out of a backup as "A name the vault's
    filesystem can't hold is left out" says; its restore is in this entry, above.
  - A symlink whose text the vault's filesystem reads back otherwise (round 0.56.1): the copy of a symlink whose text holds a
    backslash is read back, on any vault (a backup: one readlink of the link, which makes the copy, and one of the copy where its text
    holds a backslash; a restore: two of each link it gives back, the version's and its copy's, and one more where the text holds a backslash), and one whose copy reads back with each backslash a slash, as ntfs3 gives it back (V-R1, the test VM,
    2026-12-15, with and without `windows_names`, the two measured: `a\b`, `../V1--x/a\b` and `x\\y\z` read back `a/b`,
    `../V1--x/a/b` and `x//y/z`; ntfs-3g kept each text), is left out with `reverberator job <name> NOT BACKED UP: <path>: a symlink
    whose text the vault's filesystem reads back otherwise (a backslash as a slash); left out of this version`, its partial
    link removed. The read-back is exact on any filesystem, so every ntfs3 mount counts (the two option cases measured) and no
    type is listed. A link
    0.56 backed up drops out of the next version that compares it, the versions before keeping the slashed copy, which a
    restore gives back slashed. Off a mergerfs pool the check's probe link in staging is read back too, so a batch or full
    comparison that meets only such links makes no version; on a pool such a link makes a version that changes nothing at each
    full comparison, as "A batch whose only changes are left out can still commit a version" says of every link left out
    there (the copy's own disk decides, so a symlink's text is still not judged by disk type, as "On a mergerfs pool, a name is
    judged by the pool's limit and its disks' filesystem types" says). Run in the container
    with a stand-in that reads a backslash in a link's text under the job vault back as a slash (off a pool typed ntfs3 and
    xfs; a fake pool of xfs and ntfs3 under ff, each first); on real ntfs3 and ntfs-3g in the test VM, 2026-12-20, with and
    without `windows_names` (on ntfs3 the link left out and no version at the full comparison after it, on ntfs-3g the link
    kept), 20 runs of each case, every one passing (c94a676's code and tests), where 0.56.1 made a version on ntfs3 at that full comparison. A
    restore reads such a link back too (round 0.56.2): a symlink of the vault whose text holds a backslash, restored onto a
    target whose filesystem gives each backslash back as a slash (ntfs3, with and without `windows_names`, as V-R1 measured
    for the vault's own links), is named (`FAILED <rel>: not restored: the target's filesystem reads a backslash in a link's
    text back as a slash`), its partial copy removed and nothing put at its place, and the restore finishes without it and
    exits 1, asking for no run again, as for a link too long; a readlink of the vault's link or of its copy that fails (but
    the vault's link gone or no link, or the copy no link, which are placed as before) names the entry with the path and the
    error, a run again offered (one readlink a link restored, one more of its copy where its text holds a backslash, and from 0.56.7 one more of each, for the ./ that the vault can hold before it; run in the
    container with a stand-in for the target's read-back; onto a real ntfs3 target in the test VM, 2026-12-20, with and
    without `windows_names`, a folder holding such a link and the link itself, 20 runs of each case, every one passing (c94a676's
    code, with 905d96e's tests), where 0.56.1 restored the link with exit 0 and a link placed; that the placed link was slashed is
    reasoned, the run having read no link text).
- **Why:** a version holds a link as itself, so a vault that cannot hold its text cannot keep it browsable; keeping it
  another way (its text in a file with a marker) would add code, and browsing would show a file where the link was. Before
  0.55.2 such a link stopped every backup of the job until it was gone.
- **Revisit when:** someone needs such links kept on an XFS vault, or ntfs3 keeps a link's backslash.
- **Approved:** 2026-11-09, "Accept: leave it out, warn (Recommended)", for a symlink. A symlink whose text is not UTF-8, on
  a vault that cannot store one, left out the same way: the main session's ruling, 2026-12-08, under the user's pick of
  2026-11-09 for a symlink the vault cannot hold (chief's decision, 2026-12-09); widened: the user's answer, 2026-12-15 (Q102
  (a), "Leave them out, with the line (Recommended)"), whose text was "On an ntfs3 vault every new name holding a backslash is
  left out with its NOT BACKED UP line (for a folder, everything below it). 0.56 backed these up. A version then always reads
  as it was backed up."; the option's text speaks of names alone, and the question as it was asked (round 0.56.1's spec,
  Questions, Q102, the text the user's pick in chief's dialog answered) named the links in what the operator sees: "on any vault
  a symlink whose text holds '\' and reads back otherwise is left out with its line, one 0.56 backed up dropping out of the next
  version that compares it, older versions keeping the slashed copy; on a pool such a link makes a version that changes nothing
  at each full comparison".
  The main session's calls in the body above (a restore's) and the rest of round 0.55.9's clauses: chief's decision,
  2026-12-09 (undo words: "take 0.55.9's pending clauses out of the limitation entries"). A restore of a link whose text holds a
  backslash onto a target that reads it back as a slash failing that entry, with no run again asked (the clause above, round
  0.56.2): chief's decision, 2026-12-17 (Q123 (a)).

### A file longer than the vault's filesystem takes is left out

- **Kind:** known limitation.
- **What the operator sees:** a regular file longer than the vault's filesystem takes, a sparse image of 17 TiB on a vault on ext4, say, which ends at 16 TiB (f2fs
  at 3.94 TiB, both with 4 KiB blocks), is left out: each batch that meets it logs `reverberator job <name> NOT BACKED UP: <path>: a file longer than the vault's
  filesystem takes; the vault keeps what it holds of it, and this version adds nothing of it`, which alerts (the first 20 of a backup: reference line 93), and everything else is backed up. A file a version holds
  that grows past that length keeps its last copy.
- **Why:** the vault's filesystem has no room for its length, however little is in it, and a version holds a file as itself, to be browsed. A vault on XFS takes it.
- **Revisit when:** somebody's vault meets it and cannot move.
- **Approved:** chief's decision, 2026-12-25, under the user's pick of 2026-11-09, "Accept: leave it out, warn (Recommended)"; undo words: "a file too long for the
  vault's filesystem must be backed up some other way".

### A FIFO, a socket or a device node that the vault's filesystem refuses is left out

- **Kind:** known limitation.
- **What the operator sees:** a FIFO, a socket or a device node that the vault's filesystem refuses (a Windows share, sshfs) is left out, with its NOT BACKED UP line at each backup that meets it, which alerts (the first 20 of a kind:
  reference line 93); a version that holds one keeps it.
- **Why:** a version holds an entry as itself, to be browsed.
- **Revisit when:** somebody needs such entries kept on a vault that refuses their kind.
- **Approved:** chief's decision, 2026-12-26; undo words: "the job waits until such an entry is removed or skipped".

### A changed file whose copy cannot be read waits for its next change

- **Kind:** known limitation.
- **What the operator sees:** a changed file cannot be read as the backup copies it (a disk's error; an NFS or SMB server that was away for a moment): one `UNREADABLE` line, and this version and those after it hold its last copy until the file changes again, reverberator is started again, or the whole tree is compared, which a job does by itself only with a Full Comparison Interval. A file closed to the daemon is not one of these: a chmod that opens it is a change of its own. Way out: `touch` the file, or restart reverberator.
- **Why:** to read it once more at once serves only an error that is gone within a moment, and holds up a stop where hundreds of files failed together (built, and taken out); to read it again at the next backup makes a version that holds no change where it fails again, and Keep N Versions prunes an old one for it (run).
- **Revisit when:** somebody meets it on a network folder.
- **Approved:** chief's decision, 2026-12-27; undo words: "a third form once the copies are made from opened files".

### A path the vault can't hold is left out

- **Kind:** known limitation.
- **What the operator sees:** an entry whose path in the vault Linux would refuse, as below, is left out of the version written (a version that held it
  keeps it). Each backup
  that meets one logs its NOT BACKED UP line once, which alerts (the first 20 of a backup do, and one line counts the rest: reference line 93), and the rest of the batch is backed up; a batch or full
  comparison that meets only such entries makes no version.
  - Any entry whose path in the vault would pass Linux's 4,095 bytes (4,096 with its terminating NUL), whatever the
    filesystem: a file, a link or an entry of another kind, or a folder with everything under it, with `reverberator job
    <name> NOT BACKED UP: <path>: its path in the vault would be longer than Linux takes (4,095 bytes); left out of this
    version`. A path in the vault is the Vault Path, the job name, the version folder's name (about 30 bytes) and the
    path below the monitored root, so only a monitored tree some 4,000 bytes deep meets it. An entry that is copied (anything but a
    folder) is still counted with the 54-byte temporary name under which releases up to 0.56.7 first wrote it, so every such
    entry in a folder whose path in the vault reaches 4,041 bytes is left out, whatever its own name. On a mergerfs pool the path
    is counted as mergerfs writes it: the longest disk's path in place of the pool's mount point, and the vault's path as
    the pool has it, not as a link into the pool spells it (reasoned from how mergerfs writes a path, not run on a real
    pool). An entry whose path would grow past the limit is left out from that growth on, with the same line, and the
    versions before keep it until they are pruned: from the version before the one that gains a digit (V9 leaves out what
    V10 could not hold, V99 what V100 could not); every other backup only compares two numbers for it, but at a folder's
    move to a longer place (a longer name, or another parent: longer in bytes) that the version makes by a rename (a move
    it copies from the start never reaches this): what the new place would put past the limit is left out at its old place before the
    rename, which costs one range query when the stored paths under it fit, and its line is the one the backup's own copy of
    the moved folder logs when the rename falls back to a copy (the same words), or else the backup's check of it logs, from
    the tree (when that folder cannot be listed, its UNREADABLE line comes instead, and the next check that can list it
    logs the entry's). An entry that a digit's backup leaves out and the same backup also moves
    (itself, or a folder above it) is copied at its new place where that fits, not renamed. A vault moved to a longer
    path, or its Vault Path spelled longer, lengthens every version at once, so nothing is left out first, unless the same
    backup gains a digit:
    the first backup after it names what it put past, below. An entry a version already holds past the limit (left by a
    release before 0.55.7 that crossed a digit with it, or by a vault moved or spelled longer, which lengthens every
    version at once) stays, and a folder holding one is kept whole, not left out at a digit: the backup that next looks
    for growth names it once, at its place in the version, a folder covering all below it, with `reverberator job <name>
    NOT BACKED UP: <path>: its path in the vault would be longer than Linux takes (4,095 bytes); this version keeps it,
    past the limit (left by an older release, or by a vault moved to a longer path): a change in its folder can fail the
    job's backups until the vault's path is short enough to hold it again`; its delete leaves it in the newest version, with
    its line ending `this version keeps it`, and makes no version of its own; and a change reaching
    its folder, the roll-forward of a batch that had changed something near it and was cut after
    its hand-over, or a backup that looks for growth and leaves out an
    entry sharing a folder with it (`recording ... failed: [Errno 36] File name too long`, after the line naming the entry
    already past), can fail every backup of the job, a change elsewhere among them once one attempt has failed, until the
    vault's path is short enough to hold the entry again: whether a given
    change does so depends on the change (a rename or a delete of a folder above it, a delete or a change inside one), on the
    vault (two renames, or one) and on the longest link its filesystem takes. A folder above it that is deleted whole takes it
    along and fails nothing, off a mergerfs pool and where that folder's own path fits a link of the vault's filesystem (run in the
    container on XFS, whose links take 1,023 bytes). The way out is the inverse of the cause: move
    the vault back or to a shorter path, or, off a mergerfs pool (where the path on the pool's disks counts, so the vault has
    to move there), give its Vault Path through a shorter link; a change of the Vault Path, a move or a link, takes a
    restart of reverberator. A path shorter by the bytes the longest such entry passes the limit by, and one more, is
    enough, two bytes for an entry an older release left. `history` and `restore`
    look no further than the limit, and say so where the path is past it in the newest version (`Warning: the path of <path>
    in V<n> is past the limit of 4,095 bytes, where no look reaches: ...`): a version that holds the entry there reads as one
    without it, so `history` can show it deleted, or never backed up, and `restore` takes what a version with a shorter path
    holds (run in the container, 2026-12-23). Not on a mergerfs pool where only the path on its disks is past the limit:
    there no line says it (reasoned). The
    line the job fails with carries the path to count, in bytes, not characters: take off at least that count minus 4,095,
    and one more. The look's line, `cannot look at <path> in the version: File name too long; its path is <n> bytes, past
    the limit of 4,095, ...`, gives it as n, the bytes of the path
    it met. The others quote the path: `recording <entry> in <the previous version's folder> failed: [Errno
    36] File name too long: '<path>'` (the first line on XFS, where the vault's links stop short of the path, and each
    retry there after a failed attempt; the entry it starts with is what the change reached, not the path to count),
    `cannot make the tree <the cut version's folder> ready for its roll-forward: [Errno 36] File name too long: '<path>';
    do not remove that folder by hand: ...` (each retry after a failed attempt where the vault's links fit), and, where the roll-forward's own replay meets the
    path, `OSError: [Errno 36] File name too long: '<path>'`, after a traceback. A backup stops at the first such path it
    meets, which can be shorter than the longest entry's, so when the next attempt names another path, take off more, or
    take off more at once. On a pool the path on its disks counts, which is longer than the path the line names by the
    pool's surplus, `pool_surplus()`, so add that to the count: the bytes by which the longest disk's path is longer than
    the pool's mount point, plus, where the Vault Path goes through a link into the pool, the bytes by which the vault's
    real path is longer than the Vault Path as spelled (a path within the limit as the pool spells it, but past it on a
    disk, gets the look's other line, which gives no count; reasoned, not run on a real pool). The one more is for the
    next digit: with the exact bytes, made right before the backup that writes V9 (or
    V99, ...), that backup looks for no growth, as the path it counts is no longer than the one recorded, and the entry is
    past the limit again at V10, with no line (run at V9, on commit d24d79c; V99 and after reasoned from the same code). Nothing is removed:
    no entry and no row is past the limit then, every version reads whole again, the failed backup's next attempt goes on
    from what it left, and the entry is backed up like any other (run on XFS and on tmpfs, on commit d24d79c, in the states found
    stuck: named only, after failed attempts, the older release's case, a vault really moved and moved back or left there
    behind a shorter link; not run on a real pool). Removing only the entry from the vault by hand does not reliably let
    the job go on: its row stays in the vault database, and the kernel refuses every look by a path past the limit,
    whether anything is there or not (run on 0.55.7: the job still fails at a rename of the entry's folder when the entry
    was removed before any attempt failed, where 0.55.6 went on, and on XFS at a change in its folder after a failed
    attempt; it went on in the other states run). Where the path cannot be made shorter, what works is removing the
    entry from every version (through its folder: `rm` takes no path that long) together with the vault database file
    `.reverberator_manifest.sqlite`: the next backup lists the newest version again and compares every file with the
    vault's copy, once. This loses the entry in every version that shares its copy. Run off a pool, on XFS and on tmpfs,
    on commit 5e44932: 48 of 48 cases (a file or a folder, removed by name or through its top folder, before or after a failed attempt); on
    a pool, where a failed attempt left its tree, it meets the entry "A manifest lost after a cut, on a pool" (a cut copy
    kept for a source that cannot be read at the retry; not run on a pool).
    An entry that no row of the vault database tracks can fail the job's backups as well, when a digit puts it past the
    limit, which the scan cannot see: a move's copy fallback leaves one only where its batch's sweep could not list its
    folder (with its error line), or where a folder above it in the version is not a real folder (with its `Not removing
    <path>: a folder above it in the version is not a real folder` line), and the sweep that next meets it fails every
    attempt (`removing <path> from the
    version failed: <the error>`, here File name too long) until the vault's path is short enough to hold it again, as for
    an entry a version holds past the limit (reasoned from the same code, not run). A full comparison runs no sweep, so such
    an entry waits for the next batch that touches its folder, or for the roll-forward of a batch cut after its hand-over,
    whose sweep takes the whole version (read from the code, not run).
- **Why:** Linux refuses a path past 4,095 bytes on every filesystem, so no version can hold such an entry by its path. Since 0.56.8
  a copy is made in staging and no longer needs the 54 bytes beside its place. Entries in folders of 4,041 to 4,095 bytes
  are still left out, as before: taking them in would change what a version holds. Before 0.55.6 such a path stopped
  every backup of the job until it was gone. An entry is left out before its path grows, while every path still fits, so
  that this release writes no entry into a version past the limit (one already past stays, named): keeping it would mean
  reaching it through folder handles at every place that reads a version by path (the writer, its size counts, the start's
  repair walks, the restore and history among them), and on a mergerfs pool not at all, as mergerfs makes each call with the
  whole path on its disk (reasoned, not run). One a version already holds past the limit can be neither recorded nor removed
  by path, so it is named and left: the vault's path, made short enough again, puts it back within reach whole, where a
  removal through handles would take it out of every version that shares its copy.
- **Revisit when:** a NOT BACKED UP alert names a path too long for the vault.
- **Approved:** 2026-11-09, "Accept: leave it out, warn (Recommended)", for a symlink; widened to every entry whose path in
  the vault passes 4,095 bytes, the copy's temporary name kept as it is (which drops the shorter name the deferred fix had
  planned, which "Fixes round (Recommended)", 2026-11-14, had put in this round): chief's decision, 2026-11-15, on the
  user's pick of 2026-11-09 for the same case in a symlink. Widened to an entry whose path grows past the limit after it was
  backed up, left out before it grows, with the two cases a version already holds past it named and left (Q22, option (a),
  "Leave it out before it grows", in place of the handle fix the deferred entry "An entry past the path limit inside a
  version fails the job's backups when its folder changes" had planned): chief's decision, 2026-11-22, under the user's pick
  of 2026-11-09. Widened to a backup that leaves out, at a growth, an entry beside one already past, and to a removal of
  that entry by hand not letting the job go on (Q29 (a), "Known limitation (Recommended)"): chief's decision, 2026-12-01.

### A backup killed part way can stop a job whose vault holds an entry past the path limit

- **Kind:** known limitation.
- **What the operator sees:** the vault's newest version holds an entry past the path limit (reference line 59: left by a release before 0.55.7 that crossed a digit with it, or by a vault moved or spelled longer). A
  backup that is killed, stopped or out of space part way goes on at the next start when it had changed nothing near that entry (run off a pool, on XFS and tmpfs, a kill before each of the batch's 24 steps). One
  kill among them, between the naming of the new change list and the commit, leaves the entry without its record, as the next start lists the version anew: from then on each start says `Cannot read <path> from the
  vault, treating as create` and `NOT BACKED UP: <path>: ...; left out of this version` of it, though the version holds it, the versions' sizes and the size limit count nothing for it, and, for a file, a return to 0.56.3 fails
  every backup of the job (`OSError: [Errno 36] File name too long`; run with 0.56.3's sum of the rows alone). Two kills still stop the job, at every later start:
  - **The backup had changed something beside the entry:** something in its folder or that folder's attributes, or a folder above it renamed or deleted; where the vault's links stop short (XFS: 1,023 bytes), also
    anything in a folder above it from about that depth on. Such a change can stop the job without a kill too (reference line 59; a change of that folder's attributes does on XFS), and a kill can stop one that would have
    gone through: of a backup that makes a file beside the entry 11 kills in 222 on tmpfs, of one that deletes the whole tree 8 or 9 in 22 on tmpfs and 16 in 22 on XFS, of one that changes the attributes of the
    folder holding a folder past the limit 11 in 212 on tmpfs (run). The line is `Job failed: recording <entry> in <version> failed: ...`,
    `Job failed: cannot make the tree <version> ready for its roll-forward: ...` or, after a traceback, `FAILED: OSError: ...`.
  - **On a mergerfs pool, only a disk's own path is past the limit:** the entry's path fits as the pool spells it, and is too long on the pool's disk, whose path is longer than the pool's mount point. There a kill can
    stop the job whatever the backup had changed, with `Job failed: cannot give back the folder times of <version>: ...`, `Job failed: cannot place the change list of <version>: ...` or, after a traceback,
    `FAILED: OSError: ...` (reasoned, not run on a pool).

  The way out is a shorter path for the vault: move the vault to a shorter path, or, off a pool, give its Vault Path through a shorter link; on a pool, mount its disks at shorter paths, or make the vault's path below
  the pool's mount point shorter. Restart reverberator after each change of the Vault Path, a move or a link. Off a pool the line quotes the path that is too long: take off the bytes it has over 4,095, and one more.
  In the pool's case above the line names the path as the pool spells it, which is within the limit: add to it the bytes the pool's disk path is longer by before counting (reference line 59 says how). Where the entry is a
  folder the line can say `[Errno 5] cannot read <folder> in <version>` instead: the path is the version's and the folder's together. Nothing is lost: every version reads as before, and the job goes on from where the
  kill left it (run off a pool from each kill above that stopped the job, by a link and by a move in turn).
- **Why:** after a kill the start repairs the newest version by path, and Linux refuses a path past 4,095 bytes. It passes over such an entry where the backup had changed nothing near it; where it had, it has to put back what
  the backup changed there, by path. To leave the entry out of the next version through a handle of its folder would end the first case, for 300 to 540 lines where every version is written, and a monitored path of some
  4,000 bytes is rare.
- **Revisit when:** a job is stopped so.
- **Approved:** chief's decision, 2026-12-23 (Q156 (a)); undo words: "a backup must leave out a file whose vault path is too long". The clause on a file that counts nothing after that kill or a lost vault database: chief's decision, 2026-12-23 (Q165 (a)); undo words: "a file with a too long path must count for the size limit".

### A name the vault's filesystem can't hold is left out

- **Kind:** known limitation.
- **What the operator sees:** an entry with a name in its path that the vault's filesystem cannot hold, as below, is left out
  of the version written (a version that held it keeps it). Each backup that meets one logs its NOT BACKED UP line once,
  which alerts (of one cause the first 20 of a backup do, and one line counts the rest: reference line 93), and the rest of the batch is backed up, but in the three cases of the third bullet below, where a write
  fails the attempt with no NOT BACKED UP line; a batch or full comparison that meets only such entries makes no version.
  - Any entry with a name in its path, its own or a folder's above it, that the vault's filesystem does not take (too long,
    or holding bytes that are not UTF-8, which it cannot store), or that on a mergerfs pool is past the limit the pool
    reports, a folder with all under it. A monitored tree on a filesystem that lists longer names holds such entries: ntfs3
    and ntfs-3g (NTFS), exFAT and vfat count names in UTF-16 units and took CJK names of 258 and 765 bytes in the test VM
    (2026-12-08), hfsplus counts them so too (read in the kernel's source, not run: the VM has no mkfs.hfsplus), and a FUSE
    mount can list longer ones; jfs, which reports 255 too, refused both on its default mount in that run. A file renamed to
    such a name leaves the new version without it, the version before keeping it, and renamed back it is copied in; a folder
    renamed to one is left out whole, and the version shows it deleted at its old place. Before 0.55.9 such a name failed
    every backup that met it, at every attempt, until it was gone from the monitored tree. A name is counted in bytes, not
    characters (85 three-byte CJK characters are 255 bytes), against the limit the vault's filesystem reports (its
    `PC_NAME_MAX`, read once a backup: 255 bytes on ext4, XFS and f2fs, measured in the test VM on 2026-12-08, and on tmpfs,
    probed in the design, and taken for btrfs, not run; on a mergerfs pool its disks' smallest that is not 0), and one past
    it is left out, on a mergerfs pool always (but a name whose bytes are not UTF-8, on a pool with a disk that cannot store
    one, gets the cannot-store line instead, below) and off one where the vault refuses it as too long when asked (below:
    one it answers EINVAL or EILSEQ for gets the cannot-store line instead), with `reverberator job <name> NOT BACKED UP:
    <path>: a name in its path is longer than the limit of <n> the vault's filesystem reports; the vault keeps what it holds
    of it, and this version adds nothing of it; with a shorter name, or on a vault whose filesystem takes it, it is backed
    up at its next change or the next full comparison`.
  - Off a mergerfs pool the vault is asked rather than its report trusted, as the report can be wrong either way (in that
    run ntfs3 and ntfs-3g reported 255 bytes and took the longer CJK names, and exFAT and vfat reported 1,530 bytes and
    refused a name of 300 ASCII bytes; a FUSE filesystem can report more than it takes, or nothing): a name past the limit
    it reports, where that is 255 bytes or less, or past 255 bytes, where it reports more or none, and, at any length, a
    name whose bytes are not UTF-8, which NTFS keeps in UTF-16 and refused at 8 and at 300 bytes in the test VM
    (2026-12-08), is created once a backup in a folder of its own in the job vault's `.reverberator_staging` and removed at
    once (a cut's leftover is emptied by the job's next scan); a name of valid UTF-8 within that threshold is not asked, but
    on a vault the mount table types ntfs3 or fuseblk (NTFS; ntfs-3g on a block device shows as fuseblk, run in the test VM; any FUSE block mount that sets no subtype does too, and is asked too: reasoned, not run), cifs or smb3 (a Windows share), or `fuse` (an ntfs-3g mounted straight on an image file, run in the test VM, 2026-12-13), a name of a class NTFS refuses when mounted with
    `windows_names` (a reserved character, `" * : < > ? |`; a backslash; a control character, 0x01 to 0x1F; a last space or dot; a
    device name, CON, PRN, AUX, NUL, COM1 to COM9 or LPT1 to LPT9, alone or with an extension, in any case) is judged by one
    probe a backup for its class, of a fixed name of the class (`a:b`, `a\b`, `a` and 0x01, `a.`, `CON`), each name asked of each
    class it is of, and left out with the cannot-store line below where the vault refuses the class (EINVAL, from ntfs3 with
    the option and ntfs-3g with `-o windows_names` for every name of these classes in the test VM, 2026-12-09 and
    2026-12-13), backed up where it takes it (both drivers without the option, 2026-12-09). A share mounted without `posix`
    refuses a backslash, at every look and create (EINVAL), and sends the other reserved characters, a control character and
    a last space or dot as other characters (the client's source, read in Linux 7.0); a server that finds a name invalid is
    answered for with ENOENT, which counts as a refusal too (run in the container against a stand-in, not on a share). The vault's type decides where
    a class is asked, as the option is in the mount table for ntfs3 alone. This class rule is round 0.56's, under the
    user's Q60 (a) answer below (a name the vault's filesystem cannot store is left out, with its line), with Q65's three
    cases below where it does not reach. A name past that threshold, or whose bytes are not UTF-8, is asked by its own
    bytes alone, whatever its class: taken, it is backed up; refused, it is left out by what the vault answers, as below.
    One the vault refuses there as too long is left out, with the
    line above where it passes the reported limit, else with `reverberator job <name> NOT BACKED UP: <path>: the vault's
    filesystem refused a name in its path (File name too long); ...` and the same tail; one it cannot store (EINVAL or
    EILSEQ: in that run ntfs3 answered EINVAL and ntfs-3g EILSEQ for a name of 300 bytes that is not UTF-8, and for one of
    8; or ENOENT, from a share whose server finds a name invalid, as above) is left out with
    `reverberator job <name> NOT BACKED UP: <path>: the vault's filesystem cannot store a name in its
    path (<the error>); the vault keeps what it holds of it, and this version adds nothing of it; with a name the vault's
    filesystem can store, or on a vault whose filesystem takes it, it is backed up at its next change or the next full
    comparison`; one it takes is backed up, as before 0.55.9 (a filesystem that keeps a name's bytes as they are, such as
    ext4, XFS or f2fs, is taken to hold one that is not UTF-8: reasoned, not run for a name of 255 bytes or less); and any
    other error of that try fails the attempt (`cannot ask the filesystem of <job vault> whether it takes a name of <n>
    bytes: <error>`).
  - Where the class rule above does not reach, a name of a class NTFS refuses with `windows_names` is not left out: its
    write fails the attempt, as on 0.55.9, in three cases (a known limitation, Q65 (a), approved below). (i) On a mergerfs
    pool no class is asked (a probe would land where the create policy puts it), so such a name is judged by the pool's
    limit as any name, and a backup that writes it where the create policy puts it on an NTFS disk of the pool mounted with
    the option (`windows_names` with ntfs3, `-o windows_names` with ntfs-3g) fails the attempt, as does every attempt that
    puts it there again, until the name is renamed or removed in the monitored tree, or that disk is listed `NC` in the pool's list (`user.mergerfs.branches`, `<disk>=NC`: mergerfs makes nothing new on
    such a disk, and what it holds is read, changed and deleted as before): the job then goes on by itself at its next retry, the name on another disk, and a later backup and a restore of it work (run in the test VM on ntfs3, 2026-12-25). (ii) Off a pool, a
    vault of a type the rule does not count is not asked, and where it refuses such a name its write fails the attempt the
    same way; none that does is known. (iii) Off a pool, a
    name of such a class that a version holds from before the option was set (backed up while the vault took it) stops the
    job's attempts that write it anew, a file, a link and a folder alike, with the line `cannot write <entry> anew: ...` and
    its way out, the vault mounted without the option for one backup that records the name's delete or its rename to a name
    the vault takes with the option, then mounted with it again (a remount alone records nothing): "On a mergerfs pool, a
    name a version holds that the rules now refuse is kept as it is, except its delete and its move to a name the rules
    accept" gives that line in full and the same way out. In (i) and (ii) the attempt fails with that line too, round 0.56's
    plain line in place of the raw error: `held_name_line()` judges by the name alone, so a name no version holds gets it,
    its "anew" inexact there (reasoned from the code, not run). Off a pool the rule judges the name of a delete or of a
    move's source as any other: while the option is on, the delete of such a name is not recorded, the newest version
    keeping it, with its line (reasoned from the code), and neither is its move to another such name, with a line for each
    name; recorded while the option is off, that move gives the newest version the new name, held again, which stops the
    next attempt that writes it anew once the option is back (the move's two cases run in the container). Its move to a
    name the vault takes, while the option is on, records the target and keeps the source, its delete refused as above, so
    the newest version holds both names until a backup made with the option off records the source's delete (reasoned
    from the code, not run), as the delete of a held name stays in it until the option is off. Chief's decision, 2026-12-15 (Q86).
  - On a vault the mount table types ntfs3, whatever its options, and on a mergerfs pool with an ntfs3 disk at the job vault's
    place (by the disks' types, with nothing written), a name holding a backslash, which Linux allows, is left out too, a folder
    with all under it, once every other rule above let it through (off a pool after the class rule, so with `windows_names` a
    backslash gets the cannot-store line above, `(Invalid argument)`; no class is asked on a
    pool, whose ntfs3 disk gives this line whatever its options), with `reverberator job <name> NOT BACKED UP: <path>: a name in
    its path holds a backslash, which the vault's filesystem (ntfs3) reads back as a slash in the vault's links[, on the pool's
    disk <disk>]; the vault keeps what it holds of it, and this version adds nothing of it; renamed without a backslash, or on a
    vault whose filesystem keeps it, it is backed up at its next change or the next full comparison`. Why: ntfs3, mounted without
    `windows_names` (with it, it refuses such a name at its create: off a pool the class rule above leaves it out), stores such a name, but
    reads a backslash in the vault's own links to it (the hand-over's forward link, an unfold's, the scan's put-backs)
    back as a slash (round 0.56's VM red R1, 3 of 3; with and without the option, V-R1, 2026-12-15), so a version holding it
    would not read as it was backed up once handed over; the line has its own end, as the name can be stored. ntfs-3g keeps the
    text, so a fuseblk vault mounted without the option backs such a name up (with it the class rule above applies, as for ntfs3);
    0.56 and before backed it up on ntfs3 too. One a version already holds is "On
    an ntfs3 vault, or a pool with an ntfs3 disk at its place, a name holding a backslash that a version already holds keeps its
    last copy, and the versions before read it slashed".
  - On a vault that takes two names that differ in case alone for one (a share, unless its server tells upper case from lower; an ext4 or f2fs folder with casefold, which takes two ways to write an
    accent for one too), of two such names in one folder of the monitored one, `Makefile` and `makefile`, or a folder `Sub` and a file or a link `sub`, one is left out, a folder with all under it.
    The vault's filesystem decides which names are one: of two that the server tells apart (`straße` and `STRASSE`) both are held. The one that the newest version holds already stays, a file saved
    by way of a second one (the old one moved aside, a new one made) too; of two new ones the one that the backup puts there first is held: a folder, made at once, before a file or a link whose copy is not yet in place (copies are put in place a part at a time, reference line 81, and at a batch's end). A new one that cannot be read, and one that the skip list leaves out, takes no place. `reverberator job <name> NOT BACKED UP: <path>: the vault's
    filesystem takes two names for one: sub beside Sub; the vault keeps what it holds of it, and this version adds nothing of it; renamed, or on a vault whose filesystem tells the two apart, it is
    backed up at its next change or the next full comparison` comes at each backup that meets it, a start among them, once for each name left out, `<path>` (past the first 20 in the log file alone: reference line 93). Way out: rename one of the two, or remove
    it, and the next backup holds what is there then, each entry as it is, with no restart. `history` and `restore` of the name left out show and give the other one's entry, and say so on stderr (`V5
    holds Makefile there, not makefile: the vault's filesystem takes both names for one`), as they do of a version made before a rename in case alone (`mv readme README`). Such a rename copies
    nothing, but on a share that shows other modes or owners than the monitored files have, where what is renamed is copied again whole, as at every rename there ("A vault on a CIFS share keeps no owners"; run in the
    test VM with other modes); where it was made while the daemon was down, it is backed up as a new copy.
    Of two new names both are copied once and counted by the Backup Size Limit, and one copy is let go: where both are large, older versions can go for the second. The first start on a vault that an
    older release wrote puts the newest version right; what its older versions lost then stays lost. What stays, and costs no older version anything:
    - Two names that differ in a character that shows nothing (one that Unicode lists as ignorable: a soft hyphen, a zero-width space or joiner, U+FE0F, which asks for a heart's picture, among them), which
      ext4 and f2fs with casefold take for one: one is left out with its line, but once the one held is removed or renamed, new versions lack the other until its next change or the next start. Of such a pair
      that an older release backed up the newest version keeps one file for both, with no line, until one of them is removed and the daemon started again.
    - On a vault whose server lists a name otherwise than it was written (one that takes an accent apart, as HFS+ does), a second name that the server lists as the held one is written over it, with no line
      in that backup; from the next start the name held is the second one, and the line names the first. Older versions keep theirs (run on a stand-in only).
    - On a vault that takes two ways to write an accent for one and tells the cases apart (ZFS with normalization; asked from 0.56.8 on), one of two such names is left out in the same way, but `history` and
      `restore` do not say that they show the other one's entry: "history and restore do not say that a vault takes two ways to write an accent for one" (a known limitation).
    - On a mergerfs pool whose disk with the vault database tells upper case from lower while another disk does not, the newest version holds one file for both names, one of the two, with no line, and a restore of the name that the version does not list
      can place a broken link, exit 0, with no line (reasoned).
    - A folder renamed and removed in one batch reads `deleted`, with nothing below it counted or named by `--files`, as on a vault that tells the two names apart: the change list holds the folder's row
      alone. The version before holds it all.
    - On a share, a look at a folder of the vault by its other spelling makes the kernel's client give up the server's file numbers on that mount until it is mounted anew, with three lines in the kernel's
      log (`Autodisabling the use of server inode numbers`). The versions stay right (run on a real share).
    - Once the one held is renamed away, the next version can still lack the other, with its line, until its next change or a start: "Two names that differ in case alone, on a vault that takes them for one: two states at the
      edge".

    (Run in the container on a stand-in for a share and for a folder with casefold, with a cut at each step of a batch, but what says reasoned. In the test VM, 2026-12-25, as root, on real folders with
    casefold, ext4's and f2fs's, and on a real share of Samba's: renames in case, second names and starts, each version read by hand and restored whole: right in each.)
  - A restore onto a target that cannot store a name (NTFS, for a name whose bytes are not UTF-8) is in "A symlink the vault
    can't hold is left out".
- **Why:** a version holds an entry by its own name, browsable with plain tools, so a name the vault's filesystem refuses
  cannot be held without a second name form (a shortened name and a map back), which every reader of a version would then
  need. The second of two names that the vault takes for one would need such a form too: over the first one's file it would put its own contents under that name, which a restore then hands out.
  What a vault takes is its own answer, so off a pool it is asked by doing, as a link's text is: a lookup would not
  do, as vfat answers ENOENT to an lstat of an absent name past its limit and File name too long only to its create (run in
  the test VM, 2026-12-07); a name whose bytes are not UTF-8 is one NTFS refused at 8 and at 300 bytes in the run of
  2026-12-08, as it keeps names in UTF-16, while ext4 and the like are taken to store it as it is, so it is asked the same
  way, whatever its length (the length a name is asked at is the rule's; the run measured the two sizes); the try costs two
  folder opens, a mkdir, a create, an unlink (for a name taken) and an rmdir in staging per distinct such name a backup
  meets, and no try for any other name (one of valid UTF-8 within the threshold costs one look at its characters, none for
  an ASCII one), but on a vault of a type named above one per class of name NTFS reserves that a backup meets, five at
  most, and one search of each path for the five (about 1 µs for a path of 56 bytes, measured in a container in round
  0.56's build).
- **Revisit when:** a NOT BACKED UP alert names a name that a monitored tree holds and its vault cannot, two such names on a vault that takes them for one among them, or a job's attempt
  fails at such a name (Q65's cases above), or ntfs3 keeps a link's backslash.
- **Approved:** Widened to an entry with a name longer than the limit the vault's filesystem reports, a folder with all
  under it, as the deferred entry "A name longer than the vault's filesystem takes is not left out" planned for the round
  after 0.55.7 under the user's pick of 2026-11-09 ("Accept: leave it out, warn (Recommended)") for an entry the vault
  cannot hold: built in round 0.55.9 (its spec's Call 7): chief's decision, 2026-12-09. Off a pool, the vault asked by doing
  about a name past the limit it reports; on a pool, such a name left out, and one a version holds kept as it is, with the
  line: the user's answer, 2026-12-07 (through chief), "Ask the vault first (Recommended)" (Q48 (a)). Off a pool, a name
  past 255 bytes on a vault reporting more, or nothing, asked the same way, and left out with the probe's line when refused:
  the user's answer, 2026-12-07 (through chief), "Ask there too (Recommended)" (Q55 (a)). A name the vault's filesystem
  cannot store left out with its NOT BACKED UP line, the job going on: the user's answer, 2026-12-08 (through chief, a
  dialog pick), "Leave it out, warn (Recommended)" (Q60 (a)), whose text read "such a name is left out with its NOT BACKED
  UP line (the vault's filesystem cannot store the name) and the job goes on"; widened: the user's answer, 2026-12-15 (Q102 (a),
  "Leave them out, with the line (Recommended)"), whose text was "On an ntfs3 vault every new name holding a backslash is left
  out with its NOT BACKED UP line (for a folder, everything below it). 0.56 backed these up. A version then always reads as it
  was backed up."; it widens their pick of 2026-11-09 and Q60 (a), said of a name the vault cannot hold or store, to cover
  names the vault's own links misread, which the vault can store (the question said so).
  Q65's three cases, a name of a class NTFS refuses with windows_names whose write fails the attempt where the class rule
  does not reach: chief's decision, 2026-12-09 (Q65 (a)); undo words: "read ntfs3's windows_names option on a pool".
  The state of a held reserved name's move to a name the vault takes, with the option on, keeping both names in the newest
  version: chief's decision, 2026-12-15 (Q86 (2)); undo words: "drop the old name when a held reserved name moves to a name the vault
  takes".
  The second of two names that differ in case alone, on a vault that takes the two for one, left out with its line: chief's decision, 2026-12-24 (Q179 (a)), on the user's pick of 2026-11-09, "Accept: leave it out,
  warn (Recommended)"; undo words: "stop after the first step". What stays there (but the points to be mended), the count of both names, and the renames copied again on a
  share: chief's decision, 2026-12-25 (Q206 (a)); undo words: name the one to be mended.
  Round 0.55.9's clauses: chief's decision, 2026-12-09 (undo words: "take 0.55.9's pending clauses out of the limitation
  entries").

### A Samba share lists a few names that Windows reserves under short ones

- **Kind:** known limitation.
- **What the operator sees:** only where the vault is on a share of a Samba server. The server stores a file or folder named as Windows names its devices (`CON`, `aux.c`, `nul.txt`, `LPT1`; not `COM5` or `com5.c`) and
  lists it under a short name of its own, `aux.c` as `AHY9U3~9.C` say. Every version keeps what such a file held, it opens there by its own name, and `history` and `restore` of its own path find it; a backup killed part
  way kept that text, and the job went on, at each moment run but one: a daemon killed between the two renames that hand a FOLDER so named over to an older version (milliseconds), and started again within about a second,
  leaves the older versions without that folder; the newest has it, and the job goes on (from 0.56.7; a power cut is not that case). What goes by the listing shows the short name: a look into a version's folder, and **a restore of the folder, which gives the file under the short name**, exit 0, with no word. Restore such a file by its own path, or rename it. Do not put a file
  under the short name beside it, as that restore of the folder gives: the server takes the two for one, and the newest version holds the second one's text as `aux.c`, with no line.
  `mangled names = no` for the share in the server's smb.conf, set before the first backup, ends all of this. Set where the vault holds versions already, it hides such files in those made before from a person who follows their
  links by hand, unchanged ones too, as the links lead to the short name, which the server then no longer finds; `history` and `restore` give them all the same, and a restore of the folder may write `aux.C` for `aux.c`.
  Taken back, the server finds the short names again. What an older version lost before this release stays lost. A server set to `mangling method = hash`, not the default, lists another form of short name, which is not
  told: such files are handled there as before this release, whose older versions could show a file's newer text or lack it, and the job can fail at every start, as the sweep of a version's folder does not know that form (read in the source of Samba 4.22 and of this program, not run). Run in the test VM on Samba 4.22, on the default mount and `noserverino`, 2026-12-25 to 2026-12-27.
- **Why:** a folder's links are made by the names it lists, and only the server knows which name a short one stands for.
- **Revisit when:** somebody restores such folders often.
- **Approved:** chief's decision, 2026-12-26; undo words: "a restore of a folder names the files it met under short names". The moment in which an older version loses such a folder: chief's decision, 2026-12-27; undo words:
  "leave folders so named out of a vault on a Samba share".

### Two names that differ in case alone, on a vault that takes them for one: two states at the edge

- **Kind:** known limitation.
- **What the operator sees:** the vault is on a share, or in a folder with casefold, and the monitored folder holds two names that differ in case alone; the second is left out with its line. (1) Two new names of that kind, made in
  one backup together with a third between them, can fail every backup until one of the two is renamed; where one of the two is a file moved onto the other, the version made can hold one file's text under the other's name, with no
  line, until the next start. (2) Once the held one of two such names is renamed away, the next version can still lack the other, with its line, until it changes or reverberator starts anew. No version made before loses anything.
  (1) was run on a stand-in of a share, (2) on a real one, 2026-12-26; both are as in the releases before.
- **Why:** each mend that was tried cost more than it gave, and one made a new fault on a real share.
- **Revisit when:** a vault on such a filesystem has to take trees with many such names.
- **Approved:** chief's decision, 2026-12-26; undo words: "name the one to be mended".

### history and restore do not say that a vault takes two ways to write an accent for one

- **Kind:** known limitation.
- **What the operator sees:** on a vault that takes two ways to write an accent for one and tells the cases apart, as ZFS with normalization does, asked for a name that differs from the held one in how an accent is written alone, one that was left out with its line or one typed so, `history` and `restore` read the held one's
  entry with no word of the other name. `history` can then list a version as `changed` in which nothing changed, and of a folder can leave versions out. `restore` from an older version than the last that changed the entry can place a broken link that
  leads into the vault, exit 0 (all run on a stand-in, not on ZFS; so in the releases before). Way out: give the name as the version's folder lists it.
- **Why:** the commands ask a vault by the case of its own names alone, as they write nothing there. And where they are told that names are one, they take a name in other letters for the one typed with no look, which would answer for `readme` with
  `README` on such a vault.
- **Revisit when:** such a vault is known.
- **Approved:** chief's decision, 2026-12-27; undo words: "history and restore ask for the name as the vault holds it".

### On a mergerfs pool, a name is judged by the pool's limit and its disks' filesystem types

- **Kind:** known limitation.
- **What the operator sees:** on a vault on a mergerfs pool, an entry with a name in its path that the pool's rule below
  refuses is left out of the version written (a version that held it keeps it), and so is a symlink whose text is not UTF-8
  where its copy onto the disk the create policy picks is refused (below). Each backup that meets one logs its NOT BACKED UP
  line once, which alerts (of one cause the first 20 of a backup do: reference line 93), and the rest of the batch is backed up, but for the second bullet's case, where a write fails the
  attempt with no such line; a batch or full comparison that meets only such files and folders makes no version; a symlink
  left out so makes one that changes nothing ("A batch whose only changes are left out can still commit a version").
  - On a mergerfs pool the reported limit decides alone for a name of valid UTF-8 (but one holding a backslash, which a pool with an ntfs3 disk at the job vault's place leaves out at any length from round 0.56.1: "A name the vault's filesystem can't hold is left out"), as the try's create would land on the
    disk the pool's create policy picks, not where a name is held: so on a pool of disks that count names in UTF-16 units
    (NTFS), names past the 255 bytes they report are left out too, though the disks could hold them; and a pool with a disk
    that takes shorter names than the pool reports meets "A vault that reports a longer name limit than it takes stops the
    job at a longer name". A name whose bytes are not UTF-8 is judged on a pool by the filesystem types of its disks
    instead, whatever its length, as the encoding is each disk's filesystem's and a write lands on whichever disk the create
    policy picks: the types are those of the mount table the backup has read, and nothing is written on
    any disk to ask. Where a disk of the pool, at the job vault's place on it (a disk mounted under a branch there counts),
    is of the type ntfs3 or fuseblk, the name is left out, at any length, with `reverberator job <name> NOT BACKED UP:
    <path>: the vault's filesystem cannot store a name in its path (its bytes are not UTF-8, which <type> on the pool's disk
    <its mount point> does not store); <the same tail>`, naming the pool's first such disk; with none, the name is judged by
    the pool's limit like any name, backed up within it and left out by it past it. ntfs3 and ntfs-3g refused such a name in
    the test VM (2026-12-08), and the mount table names an ntfs-3g mount of a block device (a loop device for an image)
    fuseblk (run in the test VM, 2026-12-09); one mounted straight on an image file it names `fuse` (run in the test VM,
    2026-12-13), which the rule does not count, so such a disk is one of another type, below (this one is measured, as none of the others below is); fuseblk is the type a FUSE
    mount from a block device shows when it sets no subtype, not only ntfs-3g's, so a fuseblk disk of another filesystem
    counts too, whatever it holds (reasoned from the kernel's naming of such mounts, not run; a FUSE block mount that sets a
    subtype may show as `fuseblk.<subtype>`, which the rule does not count: from memory of the kernel's `show_type()`, not
    checked). A pool that mixes such a disk with one that keeps a name's bytes as they are leaves out a name the second
    could hold, with its line (run in the test VM, 2026-12-09, on a pool of an NTFS disk, first, and an ext4 one, under
    `category.create=ff`, with ntfs3 and with ntfs-3g: the name left out with the line naming the NTFS disk and its type,
    and kept where both disks were ext4). Chief's decision, 2026-12-09, on the main session's call of 2026-12-08, after a
    design check, beyond the user's Q60 answer (whose words are "the vault's filesystem cannot store the name"): the name
    left out of a pool that mixes such a disk with one that holds it, above, and a name left out too, where 0.55.8 backed it
    up, on a pool whose NTFS-typed disk can store it or is never written to: an ntfs3 disk mounted with an 8-bit character
    set (its `iocharset` option), which can store such a name, and a fuseblk disk that is not NTFS (both read from the
    drivers, not run); and an NTFS disk mergerfs never creates on, one mounted read-only (ntfs-3g mounts a hibernated disk
    so) or a branch set RO or NC, where the write could not have failed (reasoned from mergerfs's docs, not run). The rule
    reads the mount table's types, never an option or a branch mode. Chief's decision, 2026-12-09, as well, on the main
    session's calls beyond the user's Q60 answer: the next sentence, a symlink's text not judged by disk type, and the held
    names kept as they are, below, in "On a mergerfs pool, a name a version holds that the rules now refuse is kept as it
    is, except its delete and its move to a name the rules accept". A symlink's text is not judged by disk type: on a pool a
    link is never probed or judged beforehand, and one whose text is not UTF-8 is left out only where its copy onto the
    disk the create policy picks is refused (EINVAL or EILSEQ), with the link's line above (run in the test VM, 2026-12-09,
    a link of such a text beside a change on a pool whose first disk was ntfs3 or ntfs-3g). A disk of another type that
    refuses such names is not recognised (none is measured; ZFS with its `utf8only` option is one, from memory, not
    checked): a write of such a name that the create policy puts on it fails the attempt at each backup that the policy puts
    it there (pfrd, the default since mergerfs 2.41.0, picks a disk at random, weighted by free space; mfs the one with the most), until the name
    is renamed or removed in the monitored tree, as before 0.55.9: a known limit (Q61 (a), approved below), and the disk's
    type joins the list once such a disk is in a pool and its answer is measured; pools of ext4, XFS, f2fs or btrfs keep
    backing such names up as 0.55.8 does. Run in the container with a fake pool (each disk a folder with its type in
    a fake mount table), and in the test VM (above).
  - A name of a class NTFS refuses with `windows_names` is not asked on a pool: its write on an NTFS disk mounted with the
    option fails the attempt (Q65's case (i) in "A name the vault's filesystem can't hold is left out", with its way out, that disk listed `NC`, which serves the disk of another type above too: reasoned there), but for one holding a backslash where a disk of the pool is ntfs3: it is left out with its line, as above.
- **Why:** On a pool no try is made for a name of valid UTF-8, so the reported limit decides there alone, but for a backslash and an ntfs3 disk (a try's create
  would land on the disk the create policy picks, not always where a name is held, so its answer would not be exact); and
  for a name whose bytes are not UTF-8 nothing is tried at all, as a try written behind mergerfs lands on a disk and makes
  what it needs there (its folders, which stay, on a disk that lacked them; a write on a disk the pool keeps writes off:
  reasoned from the code, not run), while the encoding is the filesystem type's, which the mount table already names: a
  look for each disk's place in the table the backup has read. Reading types keeps a
  list: a type is added once its answer is measured.
- **Revisit when:** such names are backed up onto a pool of disks that count names in UTF-16 units, or a disk of a type not
  measured that refuses names whose bytes are not UTF-8 is in a vault's pool (its type then joins the list once such a disk
  is in a pool and its answer is measured: Q61 (a)).
- **Approved:** Widened to an entry with a name longer than the limit the vault's filesystem reports, a folder with all
  under it, as the deferred entry "A name longer than the vault's filesystem takes is not left out" planned for the round
  after 0.55.7 under the user's pick of 2026-11-09 ("Accept: leave it out, warn (Recommended)") for an entry the vault
  cannot hold: built in round 0.55.9 (its spec's Call 7): chief's decision, 2026-12-09. Off a pool, the vault asked by doing
  about a name past the limit it reports; on a pool, such a name left out, and one a version holds kept as it is, with the
  line: the user's answer, 2026-12-07 (through chief), "Ask the vault first (Recommended)" (Q48 (a)). A name the vault's
  filesystem cannot store left out with its NOT BACKED UP line, the job going on: the user's answer, 2026-12-08 (through
  chief, a dialog pick), "Leave it out, warn (Recommended)" (Q60 (a)), whose text read "such a name is left out with its NOT
  BACKED UP line (the vault's filesystem cannot store the name) and the job goes on". On a pool, a disk of another type that
  refuses names whose bytes are not UTF-8 is not recognised (a write of such a name the create policy puts on it failing the
  attempt), a known limit: the user's answer, 2026-12-09, "Known limitation (Recommended)" (Q61 (a)), whose text, as they
  saw the option, read "One clause in the limitations entry and README; the disk's type joins the list once such a disk is
  in a pool and measured. Pools of ext4, XFS, f2fs or btrfs keep backing such names up as 0.55.8 does."
  The pool rule's other clauses, the main session's calls in the body above, and the rest of round 0.55.9's clauses: chief's
  decision, 2026-12-09 (undo words: "take 0.55.9's pending clauses out of the limitation entries").

### On a mergerfs pool, a name a version holds that the rules now refuse is kept as it is, except its delete and its move to a name the rules accept

- **Kind:** known limitation.
- **What the operator sees:**
  - On a pool, a name a version already holds that the pool's rule now leaves out (the rule of "On a mergerfs pool, a name is
    judged by the pool's limit and its disks' filesystem types": one past the limit the pool reports, held before
    a disk with a shorter name limit joined the pool, which lowers the pool's report to that disk's; or one whose bytes are
    not UTF-8, of any length, backed up before 0.55.9 onto such NTFS disks, or while the pool had no such disk) is kept as
    it is: a change to it is not backed up, with that entry's NOT BACKED UP line at each backup that meets it, and the newest version keeps
    its last copy (it reads as before the change). The delete of such a name is backed up, with no line (the entry is
    recorded into the version before, and the newest no longer holds it), and so is a move from it to a name the rules
    accept (a rename in the version, the old name gone from the new one; to a name they refuse too, the newest version holds
    neither name: the known limitation "A held name moved to a name the rules refuse is in the newest version under neither
    name"), as a delete writes no name and the entry stays on the disk that holds it: for its delete and a move's source a
    name the version holds is judged by the path's 4,095 bytes alone, whether it is past the limit the pool reports or its
    bytes are not UTF-8. A name the version does not hold stays refused: nothing of it is there to remove, and a look at a
    name on no disk of a pool answers ENOENT (run through mergerfs 2.42.0 on pools of an NTFS disk and an ext4 one, with
    names that are not UTF-8, in the test VM, 2026-12-09: the calls through the pool, not the daemon's delete). The main
    session's calls of 2026-12-09, beyond the user's Q60 answer: C-ag, the delete of a name whose bytes are not UTF-8
    (chief's decision, 2026-12-09), and C-ah, that of a name past the pool's fallen limit, which reverses what Q56 (a) said
    of the delete (kept, so the newest version holds the name the tree no longer has, and the way out below could not work),
    the user's answer, 2026-12-09, "As built (Recommended)" (Q63 (a)); run in the container with a fake pool, and in the
    test VM a look, a link, a rename and an unlink of a 200-byte name held past a limit that fell to 60 reached the disk
    that holds it and worked, under pfrd and epmfs (below). One whose path in the next version would pass 4,095 bytes is
    removed from it by the growth scan, as any entry grown past the limit is, moved or not (a move then copies it where it
    lands, and the old place is not kept); and the delete of a folder above it takes it with that folder, with no line of
    its own, as the delete does in the tree. Where the vault answers File name too long for such a copy (or EINVAL or EILSEQ
    to the look at a name that is not UTF-8: the same line follows any OSError of a look at the vault's copy), full
    comparisons also log `Cannot read <path> from the vault, treating as create` (a row with no record yet) or `Error
    comparing <path>: ..., treating as modify` (its extended attributes compared), or, for a row an older release left
    unchecked, `Vault copy at <path> does not match its record, copying again`, at error level, before its NOT BACKED UP
    line. Its own changes fail nothing, but a write that makes such a name anew where mergerfs puts it on the shorter disk
    (its folder made real in a version for a sibling's change, its entries made again there; under a create policy that
    keeps paths with `ignorepponrename` not true, set so during a backup (else the job waits first: "A vault's pool set to keep paths during a backup can
    fail the attempt or break the pool"), also a link or rename of it into a folder that disk lacks, which answers EXDEV and
    is copied) fails the attempt, as before 0.55.9, and as every attempt's start comparison meets that change again, each
    attempt fails where the create policy puts the name on that disk again (pfrd, the default since mergerfs 2.41.0, picks a disk at random,
    weighted by free space; mfs the one with the most), so the job's backups can stop until the name is renamed or removed
    in the monitored tree, which works (its delete is backed up, above) except where the forward link of a name the version
    still holds lands on the disk that refuses it, before the batch's delete applies (the stop and its way out, below).
    Reasoned from the code and mergerfs's docs; in the test VM, on a pool of an ext4 disk holding a 200-byte name and a disk
    of 60-byte names, which reports 60, a look, a link, a rename and an unlink of that name within its folder all reached
    the ext4 disk and worked, under pfrd and epmfs.
  - On a vault on a mergerfs pool that has, or gains, a disk of a type that cannot store a name whose bytes are not UTF-8
    (ntfs3, or fuseblk: ntfs-3g on a block device; one on an image file shows `fuse` and is not counted), a monitored name of such bytes that a version already holds (backed up before 0.55.9, or while the
    pool had no such disk, onto a disk that keeps a name's bytes as they are) stays in the vault as it is: the rule leaves
    its changes out (above), with its line at each backup that meets it. But the vault writes that name anew where the
    create policy puts it: the forward link each backup's hand-over makes in the version it hands over, for every top-level
    entry; an unfold's links (and a folder of its own when a link's text is too long), which a change beside the name, or
    below it, makes when it makes the name's folder real in the version before; a record's own folder made in staging
    (`hard_link_tree()`'s mkdir); a folder renamed onto the name (`exchange_in()`); and the scan's put-backs after a cut. On
    the NTFS disk that write answers EINVAL (ntfs3) or EILSEQ (ntfs-3g), and a forward link whose text holds the name is
    refused alike (a link text that is not UTF-8: ntfs3 EINVAL, ntfs-3g EILSEQ, run in the test VM, 2026-12-09). The attempt fails with one line, in place of the traceback or the
    wrapper's raw text 0.55.9 gave: `Job failed: cannot write <entry> anew: <error>; the vault's filesystem (a disk of its
    pool, on a pool) cannot store that name or a link's text holding it; for a name a version holds from before,
    docs/limitations.md, "On a mergerfs pool, a name a version holds that the rules now refuse is kept as it is, except its
    delete and its move to a name the rules accept", gives the way out` (this entry), where `<entry>` is the name's path
    below its version (a folder made in staging for an entry of the version before is named by that entry too, as its mkdir carries the entry's path; the staged path below the job vault only where no entry's path is known). No version is made, and the
    version before stays whole: the hand-over's links come before its first rename; off a pool the backup's name rule is
    asked of the name a folder's rename writes (the last name of its path) before the folder is renamed into the version before, so
    a name it refuses stops the attempt there with the line, that folder not renamed and the version before keeping its link
    (round 0.56.1); and a folder's rename refused is undone by renaming
    its link back from staging. An undo refused too leaves the link in staging for the next scan's put-back, which from 0.56.7 makes that
    link anew in staging and hard links it in: off a pool it meets the same refusal, on a pool where the new link lands on a disk that
    refuses the name, so the version before reads without that folder until the name can be written. Off a pool that route (route A:
    a cut attempt that left the held name's parent real in the version before while the name could still be written,
    windows_names off, then the option turned on before the next attempt, which carries the cut tree on) stops before the
    folder's rename since round 0.56.1 (nothing is renamed at the held name; the records the attempt made before it stopped stand, those of
    its siblings and of the batch's other entries, each a staged copy renamed into the version before onto a name the vault takes, which
    reads the same as the forward link it replaced; run in the container with a stand-in for ntfs3, for a device name and a last dot, and
    on ntfs3 in the test VM, 2026-12-17, with windows_names, for CON and a.: it stopped before any rename); a fresh attempt writes the name first, in staging,
    and is refused there (run in the container with the same stand-in); on ntfs3 with windows_names, a rename out of such a
    name goes and one onto it is refused (the test VM, on 0.56's code, the design's probe V-Q86). On a pool route A stops before
    anything of the version before moves from round 0.56.2 (spec section 10): the folder going into the version before is first
    renamed onto its own name inside staging, which lands on the disks the rename onto the version before lands on, so a disk
    that refuses the name refuses it there, and the attempt fails with the line above, or, where one disk took the name and
    another kept its part, with `Job failed: a disk of the pool refused the name of <entry> when its folder was renamed onto it
    in staging (or is read-only): the version before is as it was; where the disk refused a name a version holds from before, docs/limitations.md,
    "On a mergerfs pool, a name a version holds that the rules now refuse is kept as it is, except its delete and its move to
    a name the rules accept", gives the way out`, the version before whole either way (run in the container with a stand-in
    pool, for a name that is not UTF-8, a device name and a last dot; VM probe V-B2 ran that rename through mergerfs 2.42.0 in
    the test VM, 2026-12-19: an NTFS disk holding the whole folder refused it and nothing moved; holding a part with entries in
    it, mergerfs answered done and that part stayed, which the look after it finds (V-B2 (ii); a part holding only a file
    stayed too, run in the test VM, 2026-12-20); holding a bare part, an empty folder, mergerfs removed it and the rename went
    on (V-B2 (i)), so the folder lands in the version before on the disk that took the name and the attempt goes on (run
    through an attempt on a disk of 60-byte names holding the bare part, a 120-byte name's delete committing, in the test VM,
    2026-12-20, on 0.56.1 and on this round's code: VM probe V-B6's second half); the
    daemon on a real pool, VM probe V-B6, ran in the test VM on 2026-12-20 (beb75ee): on 0.56.1 the version before lost its
    link, on this round's code it stayed whole in 20 of 20 runs, for CON and for a., and the VM gate runs it again on the final code).
    Route B stays: on ntfs3, or on a pool, a kill or power cut between the two renames that take a folder into the version
    before, and that name refused before the next start (`windows_names` turned on; on a pool a disk that refuses it where the
    create policy writes): every attempt fails with the line above at the scan's put-back of the folder's link (from 0.56.7 a
    link made in staging and hard linked in: on a pool it goes through where the create policy puts that link on a disk that takes the
    name, run in the container with a stand-in pool), the version
    before reads without that folder, and history and restore warn of the cut (reference line 171; history exits 1: restore's
    warning is the same check, reasoned). The way out for a name `windows_names` refuses is the NTFS disk mounted without it
    until an attempt commits, which puts the folder back, the version before whole again (run on 0.56.1's code in the test VM,
    2026-12-19, VM probe V-B5: off a pool, the vault on ntfs3, and on a pool of an ntfs3 disk listed first and an ext4 one under
    `category.create=ff`, the cut made by a stand-in that raised after the link's rename, which leaves the state a kill does:
    reasoned; also run in the container with a stand-in for ntfs3 on this round's code, and on ntfs3 in the test VM by the
    design's probe V-Q86, on 0.56's code); then mounted with it again, the held name standing as above with its own way out
    (reasoned, not run). On a pool, as V-B5 ran it (under ff, the NTFS disk first, the option turned on over the disk holding the
    version before and the cut batch's tree), a disk that takes the name listed first puts the folder back (the version before
    reads whole again, and history stops warning), but is no way out alone: the attempts still fail with the line above, as the
    cut batch's own record of an entry below that folder, staged on the NTFS disk where the batch's tree
    is, is renamed onto its place there, which needs the folder on that disk (V-B5: three more attempts failed so, a staged
    hard link's rename onto V0's p/CON/x refused with EINVAL), until the NTFS disk is mounted without the option too, after
    which the next attempt committed. A put-back landing on such a disk with no act, where the create policy happens
    to pick one, leaves the same failure there (reasoned). Where the refusing disk does not hold the cut batch's tree (a disk of
    shorter names listed first under ff after the cut, or an NTFS disk put first for a name that is not UTF-8, the tree's entries
    sitting on a disk that takes the name), the NTFS option does nothing for the name, which stays refused by its length or its
    bytes whatever the option, and the way out is a disk that takes the name first in the pool's list under
    `category.create=ff`, for one attempt, then the order (and the policy) put back: that attempt puts the folder back, and the
    records it redoes land on that disk, so it commits (reasoned, not run). Why not fix: without RENAME_EXCHANGE no order of acts leaves the
    version before whole at every step, a skeleton of real folders in every version would cost every backup, and going on
    would drop the folder for good. Two states stay on a pool besides, each a stop and never a silent loss (reasoned from the
    code): a second rename that fails for another cause while the disk holding the link now refuses the name, whose undo is
    then refused, as in route B; and a held name above the folder, refused by a disk that holds part of the folder but not
    the version before's folders above it, which fails the attempt with the look's line (`a disk of the pool left part of
    <path> behind when it was renamed onto <path> ...`), the version before put back whole. The undo onto a name that is not
    UTF-8 on an NTFS disk was not refused (the test VM, the night of 2026-12-13 to 12-14). Chief's decision, 2026-12-15 (Q86);
    route A off a pool stopped before the folder's rename and the two routes deferred: chief's decision, 2026-12-15 (Q99 (a));
    undo words: "run the design check of the two cut routes in this round". Route B's clause, and route A on a pool stopped
    by the rename inside staging: chief's decision, 2026-12-17 (Q121 (a)).
    Every attempt whose writes meet the name fails so: under ff with the NTFS disk first, every attempt that makes a
    version, for a name at the top level, and every one whose change meets its folder, for a name below; under pfrd
    (the default since mergerfs 2.41.0) those whose write lands on the NTFS disk, at random, weighted by free space. So Q60's answer, that
    such a name is left out with its line "and the job goes on", is not delivered for a name a version holds: the job stops
    until the way out. The same holds for a name past the limit of a pool whose limit fell (a disk of shorter names joined
    it): the write that makes it anew on the shorter disk answers ENAMETOOLONG, and the line names it, but for a long-named
    file or link below the top level, which `unfold()` keeps real by a hard link, landing on the disk that holds it, so its
    batch commits (read from the code and run in the container with a stand-in that refuses the name by its length, for a
    file; a link takes the same call, not run, and a real pool's landing is not run). And off a pool, on a vault on NTFS mounted with windows_names, a name of a class it reserves (a reserved
    or control character, a last space or dot, a device name) that a version holds from before the option fails alike, at
    the hand-over's link and at a hard link of it. The way out: on a pool where a disk that takes the name holds it, list the disk that refuses it `NC` (`<disk>=NC` in `user.mergerfs.branches`): mergerfs makes nothing new on that disk, so
    the name is written on another at the next retry, with nothing to put back (run for a name no version held, 2026-12-25; reasoned for a held one). Or put a disk that stores the name first in the pool's list
    (`user.mergerfs.branches`) for one backup that records the name's delete, or its rename to a name the vault takes, in
    the monitored tree, then put the order back; under a create policy other than ff the order may not decide where a write
    lands (ff takes the first disk in the list with room; epff the first one that holds the path, so the order decides
    there among the disks that hold it; `all` and `epall` create like ff and epff, but their mkdir, mknod and symlink apply to
    all the disks (all found, for epall), so the order decides nothing for a forward link or a folder; `newest` picks by mtime; the
    rest by free or used space, or at random: mergerfs's policy table), so for that one backup also set `category.create=ff` with
    that disk first, then set both back. The held name's move to another name the rules refuse is recorded by that backup as
    its delete and the new name left out, so the newest version holds neither (the known limitation "A held name moved to a
    name the rules refuse is in the newest version under neither name"). A sibling's change alone with that disk first does
    not help. For a name past a fallen limit, its delete or its rename to a name the vault takes is backed up wherever the
    writes land off the shorter disk (run in the container with a stand-in for the shorter disk; the look, link, rename and
    unlink of a held name that reached the disk holding it, in the test VM, are above). Off a pool, mount the vault without windows_names for one backup that records the
    name's delete or its rename to a name the vault takes with the option (a remount alone records nothing), then with it
    again: Q65's case (iii) in "A name the vault's filesystem can't hold is left out". The way out is run in the test VM on
    a pool, 2026-12-17, 16 cases (a file and a folder, at the top level and below it, the delete and the rename, on ntfs3 and ntfs-3g), the order put back after it and two more backups made
    (`tests/test_pool_writer.py`); its pfrd variant is reasoned, not run. The remount off a pool ran there too, by round 0.56's record, with the delete, on both drivers (`tests/test_privileged.py`); in the container the line runs for each door above with a fake pool whose NTFS disk refuses
    what makes the name (`tests/test_long_paths.py`).
- **Why:** the name rule of round 0.55.9 is asked where a monitored entry comes into a backup, before anything is written
  for it; these writes come from what a version already holds. Three routes that keep the job going were weighed in round
  0.56 and not picked: a held file kept by a hard link in the version before, a folder keeping the stop (Q66 (c)); the same,
  and a held folder leaving the newest version (Q66 (a)); and files leaving it too (Q66 (b)). Each changes what the
  versions hold, and the folders' routes were found wrong or costly in three re-reads; leaving the link unwritten would drop
  an entry from the version before without a word, which is worse than a failed attempt. The stop with one plain line is
  the smallest change, and nothing is lost silently. On 0.55.8, which has no name rule, the same writes failed alike.
  Nothing records the limit the versions were written under, so a pool's limit that falls is not seen as a fall; a name held
  past it is kept and named at every backup that meets it rather than stopping the job, which would hold back every backup
  for a copy kept and named, and only a write of that name anew on the shorter disk fails, loudly.
- **Revisit when:** a vault goes on NTFS mounted with windows_names, or on a mergerfs pool with an NTFS disk; a pool holding a
  vault gains a disk with a shorter name limit; an operator meets the line and the way out does not serve; or mergerfs can be
  told to put a name only where it can be stored.
- **Approved:** the user's answer of 2026-12-09, "take 1 for all reverberator questions here", whose first option for Q66
  was (d): "A plain line and the stop (recommended). The traceback becomes one line naming the entry and the way out. The
  job stays stopped until you do a manual step: put a disk that accepts the name first in the pool for one backup that
  records the name's delete or rename, then put it back. This is the smallest change and nothing is lost silently. It goes
  against your Q60 pick ("the job goes on") for these held names." The off-pool case of a reserved name held from before
  windows_names: chief's decision, 2026-12-09 (Q65 (a)). The delete of a held name backed up on a pool: C-ag, for a name whose bytes
  are not UTF-8 (chief's decision, 2026-12-09, on the main session's call, beyond the user's Q60 answer); for a name past
  the limit, C-ah, the user's answer, 2026-12-09, "As built (Recommended)", Q63 (a).
  The move of a held name to another name the rules refuse, in the newest version under neither name ("A held name moved to
  a name the rules refuse is in the newest version under neither name"): the same answer, whose first option for Q67 was
  (b): "Known limitation (recommended if [Q66] is the stop). Renaming in place would not help, because the renamed name
  would stop the next backup anyway. The deferred fix then does not come."
  Off a pool, the vault asked by doing about a name past the limit it reports; on a pool, such a name left out, and one a
  version holds kept as it is, with the line: the user's answer, 2026-12-07 (through chief), "Ask the vault first
  (Recommended)" (Q48 (a)).
  A name a version holds past the limit of a pool whose limit fell kept as it is and named at each backup that meets it, a
  write of it anew on the shorter disk failing the attempt: the user's answer, 2026-12-07 (through chief), "Known limitation
  (Recommended)" (Q56 (a)); its delete, and a move from it to a name the rules accept, are backed up, the main session's
  call C-ah, 2026-12-09: the user's answer, 2026-12-09 (through chief, a dialog pick), "As built (Recommended)" (Q63 (a); in
  the body above).
  The main session's calls in the body above, and the rest of round 0.55.9's clauses but C-ah's (above): chief's decision,
  2026-12-09 (undo words: "take 0.55.9's pending clauses out of the limitation entries").
  The undo of a folder's rename refused too, leaving the version before without that folder, on the one
  route its body named (route A): chief's decision, 2026-12-15 (Q86 (3)); the round after 0.56 probes that route; undo words: "probe and fix
  the refused undo's cut route before 0.56 rolls out". Round 0.56.1 probed it and, off a pool, stopped route A before the folder's
  rename (run in the container with a stand-in for ntfs3; the test VM's run is the round's gate); the two routes left (route B;
  route A on a pool) deferred, the body naming them: chief's decision, 2026-12-15 (Q99 (a)); undo words: "run the design check
  of the two cut routes in this round".
  Route B a clause of this entry, its way out as VM probe V-B5 ran it, and route A on a pool stopped by the rename inside
  staging (prototype R, built on VM probe V-B2's answer): chief's decision, 2026-12-17 (Q121 (a)).

### A held name moved to a name the rules refuse is in the newest version under neither name

- **Kind:** known limitation.
- **What the operator sees:** on a mergerfs pool, a name a version already holds that the name rule now leaves out (one past
  the limit of a pool whose limit fell, or one whose bytes are not UTF-8 on a pool with an NTFS disk), a file, a link or a
  folder, moved in the monitored tree to another name the rules refuse: a file inside a held folder past a fallen limit
  renamed to another name past it, `mv d\xff/a d\xff/b` inside a held folder of such a name on an NTFS pool, a held long
  name renamed to another long name, a held folder renamed to another name that is not UTF-8. Where a disk of the pool
  refuses the write of the held name anew (the NTFS or shorter disk first under ff; under pfrd where the write lands there),
  the attempt stops first, as for any held name that is written anew (a held long-named file or link below the top level is part (5)'s own exception: `unfold()` keeps it by a hard link on the disk that holds it), with the line `cannot write <entry> anew: ...`, until the way out of "On a
  mergerfs pool, a name a version holds that the rules now refuse is kept as it is, except its delete and its move to a name
  the rules accept"; the one backup of that way out, or any backup where nothing refuses that write, records the move as
  follows. The source's delete is backed up (a held name's delete is: the main session's calls C-ag, chief's decision,
  2026-12-09, and C-ah, the user's answer, 2026-12-09, "As built (Recommended)", Q63 (a)) and the target is left out with
  its NOT BACKED UP line, so the tree has the new name and the newest version has neither it nor the old one: a restore of
  the newest version lacks the entry, and the version before keeps it under the old name. It is in no later version while
  the tree holds it under a name the rules refuse, and it goes with the version before once that is pruned. Before C-ah the
  source was kept in the newest version under its old name, as Q56's "kept as it is". The sentences that say a move from a
  held name is a rename in the version hold only for a move to a name the rules accept. Read from the code
  (`renamed_in_place()` asks the rules of the target, and a refused target is replayed as the delete of the source and the
  target's copy, left out); run for this move in the test VM on 0.55.9 (VM N4's baseline, 2026-12-09, mergerfs 2.42.0: a
  held file whose name is not UTF-8 moved to another such name, and a 200-byte name moved to another on a pool reporting
  60, each committed with the newest version holding neither name), for a held folder in the test VM on the branch (Task
  24's run, the night of 2026-12-13 to 12-14, ext4 first: neither name in the newest version, as on 0.55.9), and in the container with a fake
  pool (`tests/test_long_paths.py`: the stop and the way out's backup for a held file, the move of a held folder, a pin
  that passes on 0.55.9, and a tracked name the rules accept moved to a refused one, a delete and a copy left out as for
  any such name, whichever disk holds it);
  the rename itself works through a real pool (a rename of a name held on ext4 to a new non-UTF-8 name, on mergerfs 2.42.0
  with `category.create=ff` in the test VM, 2026-12-09: it landed on the ext4 disk only, even with the NTFS disk first; the
  call through the pool, not the daemon's replay; under pfrd, the default since mergerfs 2.41.0, reasoned, not run). Off a pool, a held name of a
  class NTFS reserves on a vault mounted with windows_names is another case: its move to another such name is not recorded
  while the option is on, its move to a name the vault takes records the target and keeps the source, so the newest version
  holds both names until a backup with the option off records the source's delete (chief's decision, 2026-12-15 (Q86 (2)); reasoned from the code, not run; Q65's
  case (iii) keeps a held name's delete in the newest version the same way, but names no move to a name the vault takes:
  chief's decision, 2026-12-15 (Q86 (2))), and a move to another such name recorded with the option off gives the newest version the
  new name, held again (Q65's case (iii) in "A name the vault's filesystem can't hold is left out"). On an ntfs3 vault, or a
  pool with an ntfs3 disk at its place, a held name holding a backslash moved to another such name is the same case: "On an
  ntfs3 vault, or a pool with an ntfs3 disk at its place, a name holding a backslash that a version already holds keeps its
  last copy, and the versions before read it slashed" gives it.
- **Why:** C-ah took the held name out of the name rule for a delete and a move's source, and left the target to the rules
  as for any new name, so `renamed_in_place()` still takes a refused target out of the rename (the check's pass 1 counts
  such a move a change at its tracked source, looking at no target). A rename in the version works on the disk that holds
  the entry (the probe above), so a held source's move to a target only the name rule refuses could stay a rename; but the
  renamed name would be a held name again, which stops the next backup that writes it anew where a disk refuses it, as every
  held name does ("On a mergerfs pool, a name a version holds that the rules now refuse is kept as it is, except its delete
  and its move to a name the rules accept"), so renaming it in place would not help. The change to `renamed_in_place()`
  it would take is not made; its design, for files and links under another answer on the stop (round
  0.56's Q66 (c) or (a)), is in round 0.56's spec at 86c82ef.
- **Revisit when:** the stop of a held name is lifted (a held file kept going by a hard link in the version before, round
  0.56's Q66 (c) or (a)), as renaming in place then helps (Q67 (a), the design at 86c82ef); or an operator meets such a
  move.
- **Approved:** the user's answer of 2026-12-09, "take 1 for all reverberator questions here", whose first option for Q67
  was (b): "Known limitation (recommended if [Q66] is the stop). Renaming in place would not help, because the renamed name
  would stop the next backup anyway. The deferred fix then does not come." It ends the deferral the user's answer of
  2026-12-09 (through chief, a dialog pick), "As built (Recommended)" (Q63 (a)), had left, whose text read: "One case stays
  deferred to the next round: a held name moved to another refused name is in the newest version under neither name (the
  version before keeps it)." The off-pool windows_names case's move to a name the vault takes, keeping both names:
  chief's decision, 2026-12-15 (Q86 (2)). The pointer to a held backslash name moved to another such name: chief's decision, 2026-12-15 (Q98 (a)
  read with Q102 (a): the user's answers of that day, read together); undo words: "keep a held backslash name's source when its move's
  target is left out".

### A vault that reports a longer name limit than it takes stops the job at a longer name

- **Kind:** known limitation.
- **What the operator sees:** on a vault on a mergerfs pool, the name rule of "On a mergerfs pool, a name is judged by the
  pool's limit and its disks' filesystem types" takes the name limit the pool reports (its disks' smallest that is not 0) at
  its word and asks the vault nothing more, for a name of valid UTF-8 (a name whose bytes are not UTF-8 is judged by the
  disks' filesystem types, as that entry says). A disk of the pool that takes shorter names than that report (a FUSE
  filesystem that reports more than it takes, or nothing) lets a monitored name past what it takes, and within what the pool
  reports, through the rule, and a backup that writes that name where mergerfs puts it on that disk fails at the look or the
  write that meets it, as before 0.55.9 (`Job failed: cannot look at <path> in the version: File name too long; a name in it
  is longer than the vault's filesystem takes, ...`, or another error ending in File name too long). Every attempt starts
  with a full comparison that meets the name again, so each attempt fails where the pool's create policy puts the name on
  that disk again, and the job's backups can stop until the name is renamed or removed in the monitored tree, or that disk is listed `NC` in the pool's list, where nothing new is made on it (reasoned). exFAT and vfat
  report 1,530 bytes (255 × 6) and take 255 UTF-16 units, but hold no symlinks, so a vault on them fails at its first
  forward link whatever the names (read in the code, not run). Off a pool the vault is asked by doing, so a name it refuses
  is left out with its line and the job goes on, but for a name of valid UTF-8 within the threshold, which is not asked:
  on an NTFS vault or a share a name of a class NTFS refuses with `windows_names` is asked after all (one probe a class), as
  "A name the vault's filesystem can't hold is left out" says. Reasoned from the code, not run on such a pool.
- **Why:** what a disk takes is its own answer, which off a pool the vault gives when asked by doing (a lookup would not
  do: vfat answers ENOENT to an lstat of an absent name past its limit, and File name too long only to its create, run in
  the test VM, 2026-12-07); on a pool the try's create lands on the disk the create policy picks, not always the one a
  name is written to, so its answer is not exact there.
- **Revisit when:** such a disk is used in a vault's mergerfs pool.
- **Approved:** the user's answer, 2026-12-07 (through chief), "Ask there too (Recommended)" (Q55 (a): off a pool the vault
  is asked by the same try as for Q48; on a pool, this entry).
  Round 0.55.9's clauses: chief's decision, 2026-12-09 (undo words: "take 0.55.9's pending clauses out of the limitation entries").

### A pool disk with a longer path stops a job whose vault holds an entry only the shorter disks can hold

- **Kind:** known limitation.
- **What the operator sees:** on a vault on a mergerfs pool, a disk whose mount path (its folder's path, in a pool over folders of mounted disks: reference line 77) is longer than the others' and than
  the pool's mount point (with a Vault Path through a link into the pool: longer than the others', with the vault's path
  on it longer than that Vault Path) joins the pool (or the vault's path below the pool's mount point gets longer), so an entry the
  newest version holds within Linux's 4,095-byte limit on the disk that holds it is past it on that longest disk; or, at
  the first backup after the upgrade from 0.55.7 or an older release, which looks once whatever the disks, an older
  release left such an entry on a pool with a disk whose path is longer than its mount point (with a Vault Path through a
  link into the pool: a disk with the vault's path on it longer than that Vault Path), whether its disks' paths differ in
  length or not (one 0.55.6 wrote at the limit before a digit, say, or one already there when a longer disk joined under
  0.55.7). The first backup after that with something to back up looks once at each entry whose path in the version it
  writes is past the limit on the longest disk (at a digit, among them one the newest version holds at the limit there),
  and while one of them is still within the limit on the disk that holds it, every backup that would make a version fails
  before it writes anything in the vault's versions, with `reverberator job <name> FAILED: <n> entries of <version> are
  within Linux's path limit (4,095 bytes) on the pool disk that holds them but past it on the pool's longest disk
  (<disk>), where a write of this backup could put them out of reach; the first is <path>. No backup is made until that
  disk is mounted at a path at least <k> bytes shorter, or the vault's path below the pool's mount point is that much
  shorter; retrying in <N>s` (one entry: `1 entry of <version> is within ... on the pool disk that holds it but past it
  ..., where a write of this backup could put it out of reach; the entry is <path>. ...`; where more than one disk has
  the longest path, it names them all: `... past it on the pool's longest disks (<disk>, <disk>, ...), ... No backup is
  made until each of those disks is mounted at a path at least <k> bytes shorter, or ...`). <version> is the newest
  version, and k is the bytes the longest such entry passes the limit by on the longest disk, and one more for the next
  digit. Only the vault's path below the pool's mount point counts there: a shorter link to the vault, or the pool
  mounted at a shorter path, changes nothing (the count on a disk is that disk's path and the vault's path below the
  mount point, `pool_surplus()`). No version is written or removed (Keep N Versions and the size limits wait), and the
  newest version is not handed over, so the stop puts no entry out of reach. It looks at the newest version only, and
  mends none: where a backup an earlier release made while that disk was in the pool already left older versions reading
  such an entry as missing, with no line, the stop leaves them so (that disk mounted at a path as long as the others'
  brought every such entry back in the run under Why). The stop makes no tree, so each retry (60 s after the first
  failure, doubling to an hour) is an ordinary attempt, the start's comparison of the whole tree (or the roll-forward of a
  tree a cut backup left before, as it stands), and fails the same way, and the job goes on at the first one after each
  disk the line names is mounted at a path that much shorter or taken out of the pool, or the vault's path below the
  pool's mount point is that much shorter. On a pool whose disks' paths differ in length, a disk the line does not name,
  shorter than those by fewer than k bytes, can then be the longest, and the next attempt can stop again, naming it. A
  backup with nothing to back up makes no version, with its usual line, and so does one whose every change is left out (a
  change or delete of only that entry), with its NOT BACKED UP line, as before. A vault off a pool never meets it, nor
  does a pool whose disks' paths are no longer than its mount point (with a Vault Path that does not go through a link
  into it). On a pool whose disks' paths are equally long, and longer than its mount point (or with a Vault Path through a
  link into it), only a backup that writes V10 (V100, ...) can meet it, the first after the upgrade, say, and the way out
  then takes every disk shorter, or the vault's path below the pool's mount point; on any other pool, any backup that
  looks can. An entry past the limit on every disk of the pool reaches no path, and is named and kept as "A path the vault
  can't hold is left out" says. Where such an entry's path still fits as the pool spells it, a backup killed part way can stop the job, whatever it had changed: "A backup
  killed part way can stop a job whose vault holds an entry past the path limit" has the lines and the way out (reasoned, not run on a pool).
- **Why:** mergerfs puts a new folder or link on whichever disk its create policy picks, and a backup that writes in an
  entry's folder makes the version before's folder there (built under a short name in staging, then renamed in) with a
  link to the entry, a path the length rule never measured on that disk. Run on 2026-12-05 on a pool of three f2fs disks
  (mergerfs 2.42.0) with 0.55.7, which did not stop: after a disk 5 bytes longer joined, a backup that made a file beside
  such an entry committed and left V0 and V1 reading the entry as missing, with no line, in 7 of 9 placements (whenever the
  write landed on the longer disk); that disk mounted at a path as long as the others' brought it back in all 7, before any
  backup. Keeping the job running would make the daemon depend on the pool's create policy and on where mergerfs puts a
  rename. An ordinary backup compares two numbers for the check, as before; the check runs only when the length the rule
  counts grew since the last commit (a longer disk, a digit, a moved vault) or that commit was an older release's (the
  first backup after an upgrade), with one look per entry past the limit on the longest disk, and a version commit on a
  pool adds one realpath of the job vault (read from the code, not measured).
- **Not seen (reasoned from the code, not run):** three narrow cases where a write can still leave an older version
  reading such an entry as missing, with no line: a disk with a longer path that joins the pool while a backup runs (up
  to about a second of that backup's writes before the pool check fails the attempt); a backup cut while the longer disk
  was out of the pool and rolled forward after it came back (the roll-forward compares the whole tree again, so likely
  narrower than this); and a pool disk mounted at a path shorter than the pool's own mount point, at a version number's
  new digit, holding an entry exactly at the limit: the new version names it and keeps it past the limit (as "A path
  the vault can't hold is left out" says of an entry a version already holds past the limit), and a later
  write in its folder can put it out of reach in older versions, as on 0.55.7.
- **Revisit when:** an operator meets the line and cannot shorten the path.
- **Approved:** 2026-12-05, the user's answer (through chief) on Q39: "do the recommended option". The three cases not
  seen: the user's answer, 2026-12-07 (through chief), "Known limitation (Recommended)" (Q43 (a)).
  Round 0.55.9's clauses: chief's decision, 2026-12-09 (undo words: "take 0.55.9's pending clauses out of the limitation entries").
  Round 0.56.4's clause on a backup killed part way: chief's decision, 2026-12-23 (Q156 (a)).

### A killed restore copies everything again

- **Kind:** known limitation.
- **What the operator sees:** a folder restore killed (SIGKILL), crashed or cut by a power loss before its sync copies
  everything again when it is run again, rather than keeping what it had copied, and `--accept` is refused (exit 2) until
  that run has finished and synced. A stopped one (Ctrl-C, SIGTERM, SIGHUP) first writes what it restored out to disk,
  saying so, and waits for the disk, which nothing cuts short; the same restore run again keeps that, unless it was itself
  copying everything again, or its write-out failed. A run again that keeps failing for a cause it may fix can never
  finish while the cause stays: the summary and `--accept`'s refusal say to fix the cause and run again, or to move the
  target aside and restore it fresh (only for a target a restore made; otherwise to restore into a new folder instead). The
  reference's restore paragraph says so.
- **Why:** no run can tell afterwards whether the copies reached the disk. A writeback error is reported to a sync through
  a newly opened handle only if no other sync of that disk met it first, and the daemon's own vault flush is one. Keeping
  the copies could end in a restore that says it is done over files that lost their bytes. The cost is time, never wrong
  data.
- **Revisit when:** big restores get killed often.
- **Approved:** 2026-11-09, "Recopy after a kill (Recommended)", with the Ctrl-C wait "Wait for the disk (Recommended)";
  2026-11-09, "Say the way out (Recommended)" for a rerun that keeps failing.

### A folder or file moved into a new folder is copied where it cannot be linked

- **Kind:** known limitation.
- **What the operator sees:** `mkdir new; mv big new/` inside one quiet time reaches the backup as a delete of `big` and
  a copy of `new`, as nothing watched `new` when `big` arrived. From 0.55.8 each regular file of that copy is
  hard-linked from the version before in place of a copy, after a read of both, when the batch deleted an entry named as
  one of the file's folders, or as the file itself, and the file at the same place below that entry is the same, byte
  for byte and in its mode, owner, group, mtime and extended attributes. From 0.56.6 the name does not count where the
  batch deleted one entry alone, so an entry renamed in the move is linked too (`mv big new/other`), and one renamed
  while reverberator was down (`mv big other`). That covers a move to the same or another
  parent folder anywhere in the tree (`mkdir -p a/b; mv big a/b/` too), of a file as of a folder, a move made while
  reverberator was down that kept the entry's name, and a tree deleted and unpacked elsewhere under its own name with
  its times kept. One line says so in the log at each attempt of the batch, before its commit (`Reused <n> files,
  <size>, from <version> by hard links in place of copies: ...`). An unchanged move linked so costs about 0.1 MB on the
  real daemon (102,400 to 106,496 bytes for a 100 MB folder of 1,000 files, 4 KiB for a 100 MB file, where 0.55.7's copy
  took 102.5 MB and 100 MB; measured on the daemon itself in the test container, 96 runs a version over every gap, form,
  place and poke, round 0.55.8's Task 9, d32ee68), and with a size limit the estimate charges nothing for its files, so
  it prunes nothing for them. On a vault kept on the monitored tree's own filesystem where that filesystem clones (XFS
  with reflink, btrfs), the read of both takes its time: such a file is read in both copies, except for a range that is a
  hole in both of two sparse files, before its link, where a copy would be a clone of a few milliseconds
  that writes no data (a 1 GiB file in 3 ms, and compared in 74 ms from the page cache, measured in round 0.55.8;
  cloning there in place of the read is not built): a 1 GiB file took 1.93 s right after a boot (about 1.1 GB/s over the
  two files read) and 0.24 s, then 0.06 s, from the page cache (run in the test VM, 2026-12-08, at 4d8af4b, on XFS with
  reflink, the vault's copy sharing the tree file's extents); the link itself writes no data (beyond the
  decided text, chief's decision, 2026-12-09: the clause on sparse files, the figures of the test VM's run, the 74 ms figure
  of round 0.55.8, the sources of the 0.1 MB figures and the Revisit trigger below for a read before a link noticed in a
  backup's time). Still copied, with no
  line: an entry renamed in the move, or while reverberator was down, when the batch deleted another entry too, or two
  were renamed; two entries of one name deleted in one batch; an entry moved or copied out of a folder the same batch
  deletes (`mkdir n; mv a/b/big n/; rm -r a`; from 0.56.6 not one that lay directly in that folder and kept its name,
  `mv a/big n/`, when that folder is all the batch deleted); a file changed in the move's batch
  (its contents, mode, owner, group, mtime or an extended attribute); a file made in the batch and then moved, unless it
  is the same as the file the rule above finds (`cp -p big tmp; rm big; mv tmp n/big` links it); a tree deleted and
  unpacked again at its own place (each file copied over its old copy, as any change); every file of the move when its
  old place leaves the version after the copy (a batch the maximum delay takes while the move-out still waits for its
  pair, a move landing in the instant a batch is taken, or a folder moved into a new folder after a move out of it in
  the same batch, `mv d/g y; mkdir n; mv d n/d`, or one moved out of a folder that was renamed into a new one at its old name, `mv d d.old; mkdir d; mv d.old/data d/data`: run, 2026-12-27), or in a batch cut before its commit and finished at the next start;
  the second of two new files that match one removed file; and, on a vault that refuses hard links or whose filesystem
  keeps other metadata than the monitored file has (an extended attribute it refuses or sets itself, an owner it cannot
  keep), every such file. Such a copy costs its size (a 100 MB file 100.11 MB), and with a size limit it can prune older
  versions to make room, as on 0.55.7, where every such move is copied.
- **Why:** the watcher drops the events in a folder made during the batch until the batch's copy of that folder runs, the
  move's arrival with them, and a program's `mkdir` and `rename`, one right after the other, leave no moment in which the
  new folder has a watch. 0.55.1 was built to keep the arrival as a move; four reviews and the fix passes after them each
  found an order of events where the version then kept a file's old bytes for good, so 0.55.1 copied, as 0.55 does. From
  0.55.8 the copy proves each file's bytes and metadata by reading them, and links only what it proved, from a file the
  version before alone holds; what it cannot prove, or what changed, it copies. A copy costs space and time; a wrong
  version loses a backup.
- **Revisit when:** a size-limited job's prunes follow such copies often, or renamed moves copied beside another delete
  show up in a real vault; or the read before a link on a cloning filesystem is noticed in a backup's time (a large moved file taking seconds),
  where skipping it for extents the version's copy shares is the reversal Q44 names.
- **Approved:** 2026-11-07, "Drop the feature (Recommended)": 0.55.1 ships with every move into a new folder copied, as on
  0.55, and the no-copy move gets its own design later. Narrowed to what the link cannot cover: 2026-11-26, "Build it
  (Recommended)". The full read before a link on a cloning filesystem: chief's decision, 2026-12-07 (Q44 (a)).
  Round 0.55.9's clauses: chief's decision, 2026-12-09 (undo words: "take 0.55.9's pending clauses out of the limitation entries").

### A batch whose only changes are left out can still commit a version

- **Kind:** known limitation.
- **What the operator sees:** a batch, or a full comparison such as the one at each start, whose only differences are
  entries it leaves out (an unreadable file, an entry whose path or name the vault refuses, a symlink whose text the vault's
  filesystem can't hold, a device node it can't keep) commits no version, but for four cases, each of which commits one version that changes
  nothing; with Keep N Versions, that version pushes the oldest one out:
  - a file readable when the batch is checked and unreadable or gone when it is copied a moment later;
  - on a mergerfs pool, a symlink whose text the vault's filesystem can't hold, with its NOT BACKED UP line: there the
    check counts every symlink as a change, as 0.55.4 did;
  - under Only Sync Attributes, an attribute change of a file whose own path fits the path limit while its folder's path with 55 bytes more does not, where the change comes to a copy: it is left out with its line only then (read from the code, not run);
  - a folder the vault already holds, moved out and back (or made again) with nothing in it changed, whose listing finds
    a name a backup would copy, readable or not: the check counts the folder as a change by the first such name, without
    reading on into it, so the version comes both when every name in it is unreadable (each with its UNREADABLE line)
    and when they are readable and unchanged. A folder that lists no such name (empty, or only names skipped, which have no line,
    or left out, each with its NOT BACKED UP line), or cannot be listed (its UNREADABLE line), makes none.

  A file whose read fails only before its last 64 KiB makes such a version too, at every comparison that meets it: a
  known limitation, in its own entry ("A file whose read fails only before its last 64 KiB makes a version at every
  comparison").
- **Why:** the check that keeps such batches from committing runs before the copy; closing the race would need the check
  and the copy to be one step. On a pool the probe, made in staging, can land on another disk than the link's copy, and
  on a pool of disks with different filesystems it would then leave out a link the vault can hold, which is worse than
  an empty version. For a folder, the check would have to read on into it before the locks until a listed name proved a
  change (a file's tail, a subfolder's listing, and so on down): for one unchanged, its whole tree, which the copy then
  reads again; the version that changes nothing takes one slot under Keep N Versions, and nothing the tree holds is lost.
- **Revisit when:** such empty versions are seen.
- **Approved:** 2026-11-12, "Leave that case out (Recommended)", for a link in a folder whose path in the vault reaches
  4,041 bytes, a case 0.55.6's length rule takes out of this entry; 2026-11-13, on the race: "Accept the race
  (Recommended)"; 2026-11-13, on the pool case: "Widen the entry (Recommended)"; on a folder the vault holds, moved out
  and back: chief's decision, 2026-12-07 (Q49 (a), Q58 (a)).
  Round 0.55.9's clauses: chief's decision, 2026-12-09 (undo words: "take 0.55.9's pending clauses out of the limitation entries").

### A file whose read fails only before its last 64 KiB makes a version at every comparison

- **Kind:** known limitation.
- **What the operator sees:** a regular file larger than 64 KiB that is new or changed since its last good copy (one the vault holds as it is makes no difference, whatever goes bad under it), that opens, whose last 64 KiB read, and whose read
  fails earlier (a bad sector under its first part, say, or a read error of a FUSE or network filesystem there), when
  it is the only difference a full comparison finds or the only entry of a batch, makes one version that changes nothing
  each time, with its UNREADABLE line (the file keeping its last backed-up copy, or, when it is new, left out): at every
  full comparison (every start, each Full Comparison Interval, when events were lost) and at every batch of its events.
  With Keep N Versions each such version pushes the oldest one out: in a probe on 0.55.5 with Keep 3 (a stand-in for cp
  that fails as GNU cp does on a read error; not run on a failing device), three full comparisons left the three kept
  versions holding one content of the file where they had held three. This is not the race the entry above accepts: the
  read fails every time, so it comes back at every comparison. A file that does not open, or whose last 64 KiB cannot be
  read, makes no version, with its UNREADABLE line (0.55.5 made one for every file that opens and cannot be read).
- **Why:** the check before the hand-over (`entries_all_drop_out()`) reads a file's last 64 KiB, the tail every
  comparison reads, which the copy then reads from the cache. Catching the rest needs the whole file read at the check,
  a second read of the first file of every batch, uncached for a large one; or the hand-over taken back when every copy
  of the batch failed, about 40 lines on the commit path where a mistake makes a wrong version, which is the rollback
  path declined on 2026-11-13 for the race ("Accept the race (Recommended)").
- **Revisit when:** one file's UNREADABLE alert repeats at full comparisons and `history` shows a new version each time.
- **Approved:** 2026-11-15, "Known limitation (Recommended)", the user's pick (through chief), shown that it leaves a
  wrong result the rules call always worth fixing and that "Fixes round (Recommended)" (2026-11-14) had put its fix in
  this round.

### A power cut right after a backup hides its version until the next start

- **Kind:** known limitation.
- **What the operator sees:** on a vault off a mergerfs pool, after a power cut within the filesystem's checkpoint
  interval of a backup (on f2fs, whose default is 60 s, about 62 s from the commit, and 87 s once in 67 measured
  batches), that backup's version is not listed until the job's next start scans the vault. `history` and `restore` say so (from 0.56.1: `the vault database names V<n>, whose change list is not in place (a backup cut after its commit): it does not show until the daemon's
  next scan places one, or says how`) and exit 1; `status` says nothing, and reads the vault's size low. The version before is offered as the newest, and it reads right, through its forward links, but a folder restored from it until then is held: it stays private (0700) with
  its marker, and the same restore run again after the daemon's start, with that version's number (`--version <n>`), finishes it. A write error on that backup's last sync is reported at a later sync
  instead of failing that backup. A job that never starts again (removed from the rules, its disk read on another
  system) never lists it. At most one version is hidden, and nothing is lost. On a vault on a mergerfs pool the same
  follows a disk unmounted just as a backup's last flush runs (after its change list is placed), lazily while still in
  use, then a power cut before its last user lets it go and within that disk's writeback or checkpoint interval: the
  list's placement on that disk can be lost, so the version is missing until the job's next start places it. That flush
  names a disk it could not flush in a WARNING (`Could not sync the folder of <list> to disk: <the pool's problem>`; a disk
  the pool lists, or has out of its list, not one that fstab mounts under a branch's folder, which the flush does not count
  as not reached: narrowed 2026-12-09, chief's decision that day, on the main session's wording from Task 16's review). A
  plain unmount writes the disk's data out itself (the kernel syncs a filesystem as its last mount goes: from memory, not
  run), and a disk taken out of the pool's list but still mounted is flushed. Reasoned from the code, not run.
- **Why:** the two folder fsyncs after the commit that would close it cost two f2fs checkpoints a backup (37 KiB of the 455 KiB each one wrote, measured
  on 0.55.5); the commit itself is on the disk, and the start's scan finishes what follows it. On a pool the
  unmounted disk is gone from the namespace, so nothing can flush its folder.
- **Revisit when:** a restore is run from another system right after a power cut, or the version must show before the
  job starts again.
- **Approved:** 2026-11-13, "Accept it (Recommended)"; widened to a disk of a pool unmounted at a backup's last flush:
  chief's decision, 2026-12-07 (Q52 (a)).
  Round 0.55.9's clauses: chief's decision, 2026-12-09 (undo words: "take 0.55.9's pending clauses out of the limitation entries").

### An xattr change made while down, in a folder renamed during the start's walk

- **Kind:** known limitation.
- **What the operator sees:** an extended-attribute-only change made while the daemon is down, to an entry in a folder
  that is then renamed while the start's full comparison walks the tree (between its parent's listing and its own), is
  never compared: the walk finds the folder gone, and the rename's batch compares extended attributes only from its own
  time, then records its matched time past the change. The change is missing from the versions until the entry changes
  again, with no line. Run on 0.55.5's code, before and after its L10 change.
- **Why:** older than 0.55.5, and three things must meet: an xattr-only change made while nothing watched, a rename of
  its folder, and that rename in the moment the walk passes it. Each fix costs more than the case: a second whole-tree
  walk whenever a folder vanishes during a full comparison (three such lines in a week of a live journal, from all
  walks), or a part with its own state carrying the gone folders and the comparison's bound to the rename's batch.
- **Revisit when:** a restore is found missing such a change.
- **Approved:** chief's decision, 2026-11-15, on the user's words on a rare case, "if unable to do this cleanly I think
  it also make sense to put as limitations" (2026-10-26).

### A name its parent lists but the kernel cannot look up drops out of a batch's comparison

- **Kind:** known limitation.
- **What the operator sees:** on a monitored filesystem that can list a name it cannot look up (name trouble on a CIFS
  or sshfs mount, say, whose lstat of the name answers ENOENT every time), a batch whose comparison walks such a name as
  a scope it touched (a folder or a path of the batch's events) takes it as gone: its rows are deleted, so the
  new version lacks it and everything under it, with no line; older versions keep it (0.55.4 does the same). The
  whole-tree walk tells it apart: a folder its parent still lists is not gone, and keeps its ERROR and UNREADABLE lines
  at every walk; the watcher counts such a folder unwatched, so it holds the matched time ("A paused inner mount or an
  unwatched folder holds the matched time").
- **Why:** older than 0.55.5. The scope walks (`iter_scope_entries()`, `scope_path_entry()`) take an lstat's ENOENT as
  gone, which is the normal answer for every folder and file a batch deleted or moved away; asking the parent's listing,
  as the whole-tree walk does on its error path, would list the parent of every path a batch finds gone, on the path
  every delete takes: about 8 ms a batch with a deletion in a folder of 100,000 names, about 0.1 ms in one of 1,000
  (scaled from that measure). And the case needs an event naming the very name the server lists and refuses: an event's
  path is the name a local program used, which on such mounts differs from the one the server lists (a charset it maps,
  a name it mangles), so it is reasoned rare, not seen.
- **Revisit when:** a job monitors a CIFS or sshfs mount.
- **Approved:** 2026-11-15, "Known limitation (Recommended)", the user's pick (through chief), with the watcher's half
  and the whole-tree walk built, shown that "Fixes round (Recommended)" (2026-11-14) had it in this round.

### Two restores into one folder on NFS are not kept apart

- **Kind:** known limitation.
- **What the operator sees:** a restore locks the folder it writes into, so a second run into the same folder is
  refused while the first runs, on NFS as on a local disk. But Linux keeps that lock of an NFS folder with the mount that took it, so two runs of one restore from two machines, or on one machine through a second mount of the
  export (`nosharecache`), both go ahead: the files are right, and the first run ends with a line (`FAILED <path>: ... appeared while restoring; left untouched`), exit 1. Another version, or another path, is refused from every
  machine once the first run's marker is in the folder; two that start in the same moment, before either marker is there, can leave files of both (not tried). Run in the test VM on NFS 4.2 and 3, 2026-12-25; this entry said until
  then that two versions restored there always leave files of both, and until 2026-12-24 that two runs on one machine go ahead there too.
- **Why:** the lock is `flock()` on the folder, which no other machine sees. Keeping the runs apart there needs a
  lock of another kind (a POSIX lock on a lock file of the restore's own in the target, a name kept
  out of the restore's listing), for two machines restoring into one folder at once.
- **Revisit when:** restores into an NFS folder are run side by side from two machines.
- **Approved:** 2026-11-15, "Known limitation (Recommended)", the user's pick (through chief).

### A disk that joins a pool or is mounted under one, and goes again during a restore, is not seen

- **Kind:** known limitation.
- **What the operator sees:** a folder restore into a folder on a mergerfs pool looks at the pool before each 1,000 copies go in
  place, as its walk ends, and before each 1,000 folders get their owners. A disk mounted into the pool, or added to it, while it
  runs stops it at the next of those looks; run it again. One that comes after the last of them stops nothing, and holds nothing of
  the restore. Of each disk the pool listed at the start, those looks and the sync ask whether it was unmounted since, or another
  mounted at it or over the restore's folder on it, and the sync whether it has left the pool with the restore's folder on it: each
  fails the restore. A disk added through mergerfs's control file, or mounted at a disk the pool lists (one not mounted at the
  start, or over one that was) or over the restore's folder on one, and taken out or unmounted again between two of those
  looks, within one batch of copies, is still not seen. Every entry but a folder is copied under a temporary name and
  put in place at the end of its batch, just after the look, so an entry copied onto that disk fails (FAILED,
  naming it) as it is put in place once the disk is gone, and a folder made on it, gone from the pool's view with it, fails the
  restore at its hand-over. What is lost with the restore saying done: in the hand-over that ends a folder restore, between
  two of its looks (once each 1,000 folders) or after the last: the folders' owner, mode and times go onto such a disk where it
  holds the folder (one mounted over the restore's folder on a pool's disk holds the target), and a folder's copy on the
  disk it covers gets none (one on a disk the pool listed at the start and lists no more gets them on that disk itself,
  from round 0.56.3), and is back in the pool's view with the owner and
  mode the restore made it with once that disk is unmounted (by mergerfs's documented policies, not run).
  For a restore run by a user other than root, a disk mounted beyond a folder on a pool's disk that the user cannot
  search, or at the restore's folder there and refusing that user (a FUSE mount root made without allow_other; one
  another user made is refused at the start),
  is told by the mount table alone, which the restore reads at its start and at its sync: one there at the start gets
  the start's warning alone, and the restore says done, exit 0 ("A restore that cannot open its folder's place on a
  pool's disk says done with a warning"); one mounted after the start and still there at the sync fails it; one mounted
  after the start and unmounted again before the sync is not seen, however many batches it stayed, and what the restore
  put in place on it is lost with it. A FUSE mount that refuses the restore's user, root too when another user
  mounted it, at the restore's folder's place on a pool's disk or on the way to it, made after the start and gone again
  before the sync, is not seen either, for the whole restore, not one batch. It takes an operator adding or mounting a
  disk under the pool and taking it out or unmounting it again during a restore they run. Reasoned from the code, not
  run (a disk mounted over one of a pool's disks and unmounted again within one batch, with the renames of 0.56.3 and before through the
  pool, was run on a real mergerfs: each file copied onto it failed at its rename).
  A disk that comes back in the moment that one batch of a restore run again goes in place, after its look, has its files of
  that batch's names replaced: a run again puts its copies over what is there, and through the pool that takes the name off
  every other disk. The restore then fails for that disk; where that was the last batch of a run again that copies everything anew over a vault that may be
  incomplete, it fails for the vault alone and does not name the disk. (Run on the tests' stand-in pool: 3 of the disk's 20 files, with a
  batch of 4; a first run replaces nothing.) So where a disk of the pool is out as you run a restore again, mount none back until the restore is done.
- **Why:** a look per copy would narrow the window, not close it, and a look the kernel refuses sees nothing beyond it: a
  user other than root cannot look beyond a folder they cannot search, and a FUSE mount another user made without
  allow_other refuses every other user, root too, so a look refused there is judged by the nearest folder above it the
  user can look at, and only the mount table, read at the start and the sync, tells a disk mounted there. Closing it
  would take, before the sync, a look through the pool at every entry the restore copied (one lstat each, mostly from
  cache: a million for a whole job of a million files), failing for any it cannot find.
- **Revisit when:** a restore is found to have left copies on a disk that joined the pool, or was mounted under it, and
  went again while it ran, or disks are added to, mounted under and taken out of a pool by a program while restores run.
- **Approved:** chief's decision, 2026-11-22 (Q23 (a), "Known limitation (Recommended)"), the part of the round's
  deferred entry "A disk that joins a pool and leaves it within one restore is not seen" that 0.55.7 keeps; that entry
  was in the round after 0.55.6 by "Fixes round (Recommended)" (2026-11-14); widened: chief's decision, 2026-12-05 (Q35
  (a), a disk mounted at a disk the pool lists or over the restore's folder on one, and for a user other than root beyond
  a folder they cannot search); widened to a FUSE mount that refuses the restore's user, root too, and to a file restore's
  time from its start to its sync: chief's decision, 2026-12-07 (Q42 (a)).
  Round 0.55.9's clauses: chief's decision, 2026-12-09 (undo words: "take 0.55.9's pending clauses out of the limitation entries").
  The clause on a disk that comes back while a batch of a restore run again goes in place: chief's decision, 2026-12-23 (Q163 (a)); undo words:
  "look at each file before a restore run again replaces it".

### A mount over a restore's folder, or inside the restored tree, that comes and goes is not seen

- **Kind:** known limitation.
- **What the operator sees:** a restore, on a pool or off one, looks at its folder (the folder it restores into, or the
  folder holding a restored file): a restore before each 1,000 copies go in place, a file's one copy too, and as a folder's walk ends; every restore at its syncs
  (before a folder restore's hand-over and after it); and a folder restore's hand-over before the first folder it gives
  its metadata, once each 1,000 after, and just before the target's own step (its marker's removal and its metadata).
  Found on another filesystem or mount than the one it began on, or not to be looked at, the restore stops there, or
  fails (`the filesystem holding <folder> changed while the restore ran ...`). A disk mounted over that folder and
  unmounted again between two of those looks is not seen. Every entry but a folder is copied under a temporary name and
  put in place at the end of its batch, just after the look, so an entry copied onto that disk fails (FAILED,
  naming it) as it is put in place once the disk is gone; a folder made on it fails the restore at its hand-over (gone from where
  the restore made it); and the marker not found at the target's step fails it too. What is lost with the restore saying
  done: the target's own owner, mode and times, when the disk is mounted in the moment between the marker's removal and that write
  and unmounted before the sync after (the target keeps the restoring user's owner and mode 0700); and a folder's own
  owner, mode and times, written onto that disk where it holds a folder at that path, when it comes and goes between two
  of the hand-over's looks. A disk mounted over a folder inside the restored tree is never looked at or synced, as the
  looks and the syncs are of the restore's folder and the disks holding it: what the restore put on that disk is not
  known to be on disk when it says done (a power cut before the kernel writes it out can lose it), and once the disk is
  unmounted, what the restore put in place there is out of view (a folder it made there fails the hand-over when the
  disk is gone by then); and while it is mounted over a folder at the hand-over, that folder's owner, mode and times go
  onto the disk's top folder, and the folder keeps the owner and mode the restore made it with once the disk is
  unmounted. A restore's folder that is itself a mount point, unmounted lazily and mounted again at the same point, is
  seen on kernel 6.8 or later; before 6.8 see "Kernels before 6.8 and the pool check". It takes a disk mounted, while a
  restore runs, over the folder it restores into or inside it, which a folder restore keeps private (mode 0700) until it
  ends. Reasoned from the code, not run (the renames of 0.56.3 and before, through a pool onto a disk mounted over one of its disks and
  unmounted again within one batch, were run on a real mergerfs: each file copied onto it failed at its rename).
  A mount that another user makes over the folder in the moment after the restore's last question about it is seen at the
  next look: the restore stops there and says that the filesystem changed, and what was copied meanwhile went to that mount.
  It takes a system where /etc/fuse.conf has `user_allow_other` (off by default) and a folder that others could write in before
  the restore closed it; without that setting the restore fails and nothing goes there (reasoned from fusermount3's source, not
  run).
- **Why:** a look after the target's own metadata (about a statx) would narrow that
  moment to a system call's gap, not close it; and a look at every folder of the tree, or at the mount table, at each
  batch would not see a disk mounted inside it and gone again before that look, nor give the restore a handle opened
  before its writes to sync such a disk through. A user's mount is made by a program running as root, which checked the folder
  earlier, so no question the restore asks is late enough.
- **Revisit when:** a restore is found to have lost entries, or its target's own metadata, to a disk mounted over its
  folder or inside it while it ran, or a program mounts disks inside folders that restores write into; or someone meets
  another user's mount there.
- **Approved:** chief's decision, 2026-12-05 (Q33 (a), a known limitation, the recommended option; with the final
  review's shape, a disk mounted over a folder inside the restored tree). Widened to another user's mount made after the
  restore's last question: chief's decision, 2026-12-22 (Q145 (a)); undo words: "fix Q145 of round 0.56.3 instead".

### A restore that cannot open its folder's place on a pool's disk says done with a warning

- **Kind:** known limitation.
- **What the operator sees:** a restore (of a folder or a file) into a folder on a mergerfs pool opens, at its start, a
  handle of the restore's folder's place on each of the pool's disks (its nearest existing folder there), to sync what it
  writes through. Where the user running it cannot open that place, and no other of those handles is of its filesystem
  (the top folder of the disk holding that place shut to that user, mode 000 say; for a user other than root, a FUSE mount at the place or on the way
  to it that root made without allow_other, one another user made being refused at the start; or, for a user other than
  root, a disk mounted below a folder on that disk that they cannot search, which the mount table names), the restore
  says so at its start, once for each place it cannot open, and goes on:
  `WARNING <path>: could not sync <place or mount point>: <error>; what was restored there is not known to be on disk`.
  The pool (mergerfs runs as root) can put the restore's copies on that disk, which the restore cannot sync, and it says
  done, exit 0 when nothing else failed. The kernel writes those copies out later on its own (when depends on the
  filesystem and its settings, and is not checked here): a power cut before then can lose them, or on f2fs leave a copy
  at its full size, all zeros, after a restore that said done. Run by a user who can open that place (root), the
  restore syncs it. So it has been since 0.55.2, which made restores sync what they write. Read from
  the code (the warning for a disk mounted below such a folder was seen in the test VM).
- **Why:** the restore cannot open a handle of that disk for its user, and a sync through one opened later, by anyone,
  would not report a write error another sync met first. Failing such a restore instead (exit 1, saying to run it as a
  user who can open that place, or as root) would fail every run of it the same until then.
- **Revisit when:** restores are run onto a pool by a user who cannot open a folder on one of its disks, and their
  copies are found lost to a power cut after this warning.
- **Approved:** chief's decision, 2026-12-05 (Q36 (a), a known limitation, the recommended option; with round 0.55.7's
  added shape, a disk mounted below a folder the user cannot search).

### A top folder with more than about 2.9 KiB of extended attributes keeps them out of its record

- **Kind:** known limitation.
- **What the operator sees:** each version's folder keeps a record of the monitored folder's own owner, mode, times and
  extended attributes (trusted.reverberator.root, one extended attribute of the version's folder), which a whole-job
  restore gives the top folder. On an ext4 or f2fs vault, where all of a folder's extended attributes share about 4 KiB,
  a top folder whose own attributes take more than about 2.9 KiB there (the record takes about 1.4 times their size)
  keeps them out of its record, which says so (`"xattrs_left_out": true`), with one line in the log, said once while it
  lasts (`The extended attributes of <folder> do not fit in one attribute of <version folder> (<error>): its record there
  has the owner, mode and times without them, so a whole-job restore gives the top folder none of its extended
  attributes`): a whole-job restore of that version gives the top folder none of them, and its owner, mode and times it
  gets. Files and other folders are not affected. What decides is the write's error (no space, too big), whatever the
  filesystem: an XFS vault's folders take more than ext4's one block, so there only a top folder with attributes past what
  XFS gives is left out. From 0.55.7 the inner mount points are not in the record (they are in the vault database and the job
  vault's .reverberator_inner_mounts), so they take none of its room. While the record leaves them out, a change of those
  attributes alone (a `setfattr` of the top folder, or the removal that makes them fit again) changes nothing the record
  is compared by: no version is made for it and none names it, and the next version made for any other reason records
  the top folder as it is then (with its attributes once they fit). A chmod, chown or touch of it still makes its
  version.
- **Why:** top folders with that many attributes are rare (ACLs and security labels take tens of bytes). Keeping them
  would take the root's attributes stored raw, one attribute each beside the record: room up to about 4 KiB of them on
  ext4 and f2fs, and as much as XFS takes on an XFS vault, through a second record form, read and restored for good,
  for that case. A version made for a change of those attributes alone would restore none of them; noticing one would
  take a digest of them in a record that leaves them out (a new field and a hash).
- **Revisit when:** a top folder with more attributes than that is backed up, or a whole-job restore is found missing
  them.
- **Approved:** chief's decision, 2026-11-22 (Q20 (a), "Known limitation (Recommended)"), the part of the round's
  deferred entry "A top folder with many inner disks loses its own extended attributes from its record" that 0.55.7 keeps;
  that entry was in the round after 0.55.6 by "Fixes round (Recommended)" (2026-11-14). Widened to a change of those
  attributes alone making no version (Q31 (a), "Known limitation (Recommended)"): chief's decision, 2026-12-01.

### A disk already out of a pool's list when the daemon first looks is not seen

- **Kind:** known limitation.
- **How to avoid it:** name each disk in the pool's branches by its path, not by a wildcard that matches only while the disk is mounted (`/mnt/disk*/media`). mergerfs keeps a missing disk in its list then, and the job waits for it by
  name (from mergerfs's docs and the code, not run); what is left is a disk taken out of the list by hand before the daemon first looks.
- **What the operator sees:** on kernel 6.8 or later the daemon waits for a disk taken out of a mergerfs pool's list
  (through mergerfs's control file, still mounted) once it has seen the pool's mount list that disk in this boot, and
  `history` and `restore` warn of such a disk of the job vault's pool (not of a monitored or an inner pool's) as the daemon's pool-disks.json holds it; from round 0.56.3 a
  restore also says of such a disk of the pool it restores onto, a monitored one too, what it still holds at the restored place, its exit code unchanged. A disk already out of the list at
  the daemon's first look after a reboot, or at its first start after the upgrade to 0.55.7, is in no record: the daemon
  does not wait for it, and the commands do not warn of it: while the daemon refuses nothing, `history` exits 0 with nothing said of the disk, as does `restore` of a
  folder from the newest version. Once the daemon has refused the vault (the cases below), both repeat its line and exit 1 (from round 0.56.2), and in the first case below, where the vault database is on a listed disk and the version's folder shows, they warn of themselves (from round 0.56.1). Both read what the pool shows, so a file whose copies are on it is "never backed up", or, once V0 is pruned, held by no kept version:
  `history` says so, and `restore` of that file, or of a folder no kept version shows, prints the same line and
  exits 2; from an older version, a folder's forward link into a copy on that disk reads as missing, that entry's FAILED line,
  and the restore exits 1 (the cases below; the exit codes are read from the code, not run). Meanwhile backups run on
  the pool without that disk, as the
  pool's check judges the listed disks only: on a monitored pool the start's comparison takes that disk's files for
  deleted, and the versions made while it is out lack them (`history` shows them deleted there); under Keep N Versions or
  a size limit the older versions holding their last copies can be pruned meanwhile, so while the disk stays out longer
  than those versions last, its unchanged files are in no version, with no line. Once the disk is listed again in a
  monitored pool, the watcher sees it in the pool's list at its next look (a minute at most) and the job's next batch
  compares the whole tree, which copies them back (from 0.55.9; before it, nothing started that comparison). From 0.56 a
  mergerfs pool mounted inside the monitored folder (or under a disk of the monitored folder's pool, which shows it inside the
  folder; not one that a user other than root or the daemon's serves and root cannot look at, as any user can give a mount of their own that type)
  makes the job wait for such a disk, from the first batch that sees the pool mounted there (the monitored folder's own pool is
  waited for between batches too; an inner pool's wait is made at each batch's start), and this limit holds for it the same way: a disk already out of its list at that first look is not waited for,
  nor, with the kernel's unique mount ids (6.8 or later), is one still out when the pool is mounted again, which ends a wait for
  it, so the job's next comparison of the pool's folder takes that disk's files for deleted. The
  monitored pool's case, and this inner pool's outcome (a disk out at the first look, or still out at the remount, not
  waited for, its files taken for deleted), are reasoned from the code; what is run is the comparison when the disk is
  listed again, for an inner pool too, in the tests on a stand-in pool and in the test VM on a real one. On a vault on a pool, what the backups do while such a disk is out
  depends on which of the vault's own files it holds (run in the test VM, 2026-12-08, on a pfrd pool of two disks, two
  runs for each case, the vault's files where pfrd put them or put by hand on the disks; the first and third cases on
  round 0.55.9's branch at 4d8af4b, the second at 0fe5baf):
  - The newest version's change list on it, with the vault database on it or on a listed disk: every attempt fails until
    the disk is listed again, so no version is made meanwhile, and `history` lists the versions whose lists show alone: where none shows (V0 the only version, in the runs of 2026-12-08), it says of every file that no kept version holds it and that there is none, a file
    whose copies are on the listed disk too. Once the daemon has refused the vault, `history` and `restore` repeat that refusal and exit 1 (from round 0.56.2; `history` run in the container on the tests' stand-in pool, 2026-12-24, in three states); before that they exit 0 with no warning where the vault database is on the disk that is out
    too, or the version's folder does not show. From round 0.56.1, with the database on a listed disk and the version's
    folder showing, `history` and `restore` warn that the vault database names that version, whose change list is not in
    place (the text names a disk of the vault's pool out of its list as a cause, beside a backup cut after its commit), and
    exit 1 (a restore of a path no version shows, 2, after the warning; read from the code, not run). The runs did not log where the list sat; the
    lines say it was not there. The first attempt can fail otherwise than the later ones: with the database on the
    listed disk it logged the open's FAILED line naming the journal. The VM test took the disk out of the
    list before it started the daemon (the interval was not logged), so the names of the pool that the kernel still cached
    (mergerfs's `cache.entry` and `cache.attr`, a second by default) are a likely cause (reasoned): a start with the disk
    already out may take the later attempts' path at once (0.55.9's runs logged `V0 ... has no change list, and the
    latest committed version cannot be told` or `the manifest ... records V0 ... as committed, but its change list is
    not there`). From round 0.56.1, with the database on a listed disk, those attempts are refused with `the manifest of
    <job vault> records <version> as committed, but its change list is not at its name, <list name>, in the job vault or in
    a private folder. A disk out of the pool's list can hide it: list every disk of the pool; ...`, or, with that version's
    folder on the disk out too, where another version or a folder with no change list shows, `the manifest of <job vault>
    records <version> as committed, but its folder does not show, which a disk out of the pool's list can hide. List every
    disk of the pool; ...` (with none showing, as when the lone version's folder and list are both on the disk out, the
    `no version folder on a pool:` line below), removing nothing (the scan's repair of a cut rename, before it, may have renamed a staged skeleton), whose way out moves the database out, so the price the Q117 (ii) clause below names for a file of inner mount points lost with the disk holds after it as well (reasoned from the code, not run), and once the disk is listed again the job goes on (read from
    the code; the texts run in the container on the tests' fake pool). With the database on the disk out, from the release after 0.55.9 on, wherever the staging folder
    is (reasoned from the code, and the refusals and their way outs run in the container: on a real V0 backed up by the
    harness, its list, link, database and journal then moved away, staging moved away or left, and on the tests' fake pool
    for a vault of two versions whose newer list, database and journal were moved away, staging moved away or left): where
    no version's change list shows (the run's vault held V0 alone, its list, link, database and staging on the disk out)
    every attempt is refused with `no change list: <job vault> holds version folders but no change list, and its vault
    database is not there or gives no layout, so which versions were committed cannot be told`, nothing is written, and the
    line's way out, if it is still refused once every disk is listed, is to move the private folders the line names, where one
    shows, and then the version folders out of the job vault,
    keeping them, and to restart reverberator if it has been running since it last listed them (it refuses a vault that shows
    no committed version once it has listed versions in it, `... not starting it again`; run in the container: the same daemon
    refused, restarted backs up); where a version's list shows with a version folder, every attempt is refused with `no vault database on a pool: <job
    vault> is on a mergerfs pool and holds versions but no vault database, which a disk out of the pool's list can hide with the
    newest version's change list` (unless its links are 0.54's: a vault of two or more versions with no staging folder gets the line
    about its links first, which sends it to reverberator 0.55.9), nothing is written, no second database either, and the line's way out, if it is still refused
    once every disk is listed, is an empty file made at the database's path, with a file that is no database there (it counts as
    none there) moved aside first, keeping it (a disk out can hide the newest version's list
    together with the database, and reading the vault without the database, which records what was committed, makes a second
    database on a listed disk; 0.56 then took that version's folder for a cut batch's tree and rolled it forward over what it
    committed, run: a file deleted since lost, one changed again since read wrong, and two lists for that version once the disk
    is listed again; from round 0.56.1 the scan refuses that folder, removing nothing (its steps before may have finished a cut rename, renamed a pending previous list, or placed a list, which removes that list's own emptied private folder), with `<version> in <job vault> has no
    change list, and neither the vault database nor current_version says it is a backup cut off ...` and a step that keeps it, the
    empty file's way out leading there too, as `current_version`, read on each listed disk, names that folder, which its commit
    made it name, or shows on none: read from the code, run in the container on the tests' fake pool). Where the database shows
    on a listed disk and records a version, but no version folder shows (the disk out holds every version folder and list), the
    scan refuses the vault too, with `no version folder on a pool: the vault database of <job vault> records <version> as
    committed, but no version folder shows, which a disk out of the pool's list can hide`, nothing removed (the staging repair before it may have finished a cut rename) and the version not forgotten:
    once every disk is listed the job goes on over the vault as it was, and with every disk listed and the versions and their change
    lists removed by hand (a list left showing with its folder removed is refused by the scan's listing, `<list> in <job vault>
    names no folder there, and is not below the oldest committed version`, with its way out on a pool, below, before the `no version folder on a pool` line), or the disk holding them is lost for good (a disk reaches this only once it is out of the pool's list: while it is listed and missing, the job waits for it, as for any missing disk), the way out is the database moved
    aside, keeping it, and an empty file in its place, which starts the job at V0, after a restart of reverberator where it has
    listed the versions since (then `... shows no committed version, though this daemon found versions in it: not starting it again`
    until it restarts; run in the container on the tests' fake pool). Where a private
    `.reverberator-change-list-*` folder, of either prefix, holds a change list of the version the database names (the version's only
    copy this scan can see, which the next attempt's removal of the private folders would take once the database names none), the
    sixth text names that folder to be moved out first (`... move <private folder>, which holds a change list of <version>, out of the
    job vault, keeping it, and move <database> in the job vault aside, keeping it, and make an empty file in its place, and the next
    attempt goes on, or names what is next`, with no such clause where none holds one; T-B names the same folders in its own form,
    `<private folder> (its change list)`), and the job then starts at V0 exact with no second refusal (run in the container on the
    tests' fake pool); where the database is moved aside and the empty file made first, the next attempt removes that private folder
    with the list it holds, and the job starts at V0. A list of another version is named by no step: its folder does not show, and it
    goes once the database names none, as such a list goes off a pool. Where every version folder and the database are on the disk
    out while a change list shows on a listed disk (at the top of the job vault or, from round 0.56.2, a whole one in a private
    `.reverberator-change-list-w-*` folder, which the line then names: `holds change lists (one in the private folder <folder>) but no
    version folder ...`, or `holds a change list (in the private folder <folder>) but no version folder ...` where that list is the only
    one shown, the way out then saying `its change list` and `keeping it`), every attempt is refused before the database is opened (from the fix wave of 2026-12-14 in round 0.56, round 0.56's first build refusing it only at the scan, after the open had made an empty database, as that round's review ran it in the container: the record of commit 2a845c1; with the private folder, from round 0.56.2), staging shown
    or not, with `change lists with no version folder on a pool: <job vault> is on a mergerfs pool and holds change lists but no
    version folder and no vault database, which a disk out of the pool's list can hide` (`holds a change list` where one shows), nothing written (but the rollback of a hot journal beside a file at the database's path that is no database, which the look opens read-write: reasoned from the code, not run) and no second database (its
    own opening, as a status card cuts a reason at 40 characters and the sixth text's `no version folder on a pool:` would read
    alike there); the line's way out, if it is
    still refused once every disk is listed, is to move a file at the database's path that is no database first (with the lists out, the
    next attempt's open would remove it), then the change lists, out of the job vault, keeping them, which starts the job at V0, with a restart of reverberator too where it has
    made or listed versions in this vault since it started (run in the container on the
    tests' fake pool: refused twice at both doors, staging hidden and shown; the disk listed again, the job backs up on the vault as it
    was, one database; the versions gone for good, the lists moved out, a new V0).
  - An older version's folder on it while its change list shows on a listed disk, with the database and a newer version showing:
    from round 0.56 the scan keeps that list and the backups go on, and once the disk is listed again that version reads whole (run in
    the container on the tests' fake pool); before, the scan deleted the list as what a prune cut after its folder went leaves, so the
    folder came back with no list and every attempt failed until a person moved it out. So on a pool a prune cut or stopped after its
    folder went (a kill, a power cut, a disk out at its flush), or the oldest version's folder removed by hand, leaves its change list for good, a change list (its version's rows) whose contents nothing reads, with no line
    (run in the container on the tests' fake pool; off a pool the scan deletes it with an error line, as before). A
    change list whose folder is out and whose number is not below the oldest version that shows is refused by the scan with `<list> in <job vault>
    names no folder there, and is not below the oldest committed version`, removing nothing (the repair of a cut rename before it may have renamed a staged skeleton); on a pool the line goes on with the cause
    and the way out: `. A disk out of the pool's list can hide its folder: list every disk of the pool; if it is still refused with
    every disk listed, move that list out of the job vault, keeping it`. So a kept list is one below the oldest version that
    shows (one such list for each cut prune): a version's folder hidden between shown versions is refused by the gap line, below, as
    on 0.55.9, until the disk is listed.
  - What stays from round 0.56, three states of a disk out at the daemon's first look (the first is the one Q79 (a) names; the
    other two are marked below):
    - Every version folder, every change list and the database on the disk out (the run's job vault had its staging folder and the
      link there too; a create policy that keeps paths, epmfs say, can place a job vault so): nothing the daemon keeps across boots
      says the disk was ever listed, so that look cannot tell the vault from a new one. It reads the job vault as new, the first backup
      makes a V0 and a second database beside the hidden ones, and once the disk is listed again there are two databases and two V0
      folders, and every attempt fails with the scan's own refusal of two version folders of one number until a person moves out what the line names (run
      in the container on the tests' fake pool, a second apart so the names differ).
    - An older version's folder on the disk out with its change list kept, and a prune meanwhile (Keep N Versions or a size limit),
      which removes the oldest version that shows, the one the hidden version's links lead into: once the disk is listed again the
      scan refuses the vault for the gap, `versions are missing in <job vault> between the committed versions <n> and <m>, of which
      <k> are there. List every disk of the pool first, as one out of its list can hide a version; if it is still refused, move the
      versions numbered below <g> (their folders and change lists) out of the job vault, keeping them, and the next attempt goes on, or
      names what is next` (<g> the
      last missing number; off a pool the line starts `Move the versions numbered below <g>`), removing nothing (the repair of a cut rename before it may have renamed a staged skeleton), until a person does
      (run in the container on the tests' fake pool, on both sides of the pool: the versions below the gap moved out, the scan reads
      the rest). What that version shared with the pruned one is gone with it, as the prune would have taken the older version
      first. Meanwhile `history` can list that version, whose list shows, with no row for a file it shared with the pruned one (its
      links lead nowhere), and show that file as created in the version after, with no warning (the disk is one the daemon never saw
      listed, so `history` has no record of it; read from the code, not run). Chief's decision, 2026-12-15 (Q85).
    - Only the `current_version` link, or the staging folder, or the file of inner mount points, or entries a person put in the job
      vault that are no version folder or change list, showing on a listed disk while
      every version folder, change list and the database are on the disk out: the daemon's first look reads the job vault as new,
      as in the first state, since nothing a refusal can key on shows; the first backup makes a V0 and a second database on a listed
      disk, and once the disk is listed again there are two V0 folders, and every attempt fails with the scan's refusal of two version
      folders of one number until a person moves out of the job vault, keeping it, what the line names: from 0.56.4 every number that is
      doubled, at once, and of two V0 whose backups both ended the later. The job then goes on over either of the two databases (the pool
      shows one, by the order of its disks), and every version that stays reads as before (run in the container on the tests' stand-in
      pool, V0 to V3 on each side, with each database). No version is lost: the hidden ones are
      on the disk that was out (read from the code, not run). Chief's decision, 2026-12-15 (Q85).
  - What stays from round 0.56.1: the empty file of the `... records <version> as committed, but its change list is not at its
    name ...` line's step made before every disk is listed, against the line's order (list every disk of the pool first), while the
    disk holding that version's real change list is out. Where that list is at its name on the disk out, once the disk is listed
    again one list shows (mergerfs lists one entry per name), the copy the pool's search policy reads; with the empty one read,
    `history` shows of that version only what its folders tell (from 0.56.8 of a folder that what changed in it cannot be told), with no warning, and every version reads exact. Where that list waits
    in a private `.reverberator-change-list-*` folder on the disk out, once the disk is listed again the scan removes that folder as
    an unfinished attempt's, and the version keeps the empty list for good, with the same `history`. Nothing in the tree is lost,
    only that version's rows (both reasoned from the code, not run). Fixing it at its root needs a record of a pool's disks kept across
    boots (the Why below). Chief's decision, 2026-12-15 (Q90 (1) and Q107 (a)).
  - What stays from round 0.56.2, Q114's clause: from round 0.56.2 a backup cut between its change list's rename to its name and its
    commit point, or whose database write failed at the commit, is kept as it was made, on any vault (the next scan places its list, whatever the vault database names,
    but for three cases that a refusal holds: two at the layout check, before any scan (on a pool, a first backup's lone V0 over a database
    removed outright, by the line opening `no change list:`, which off a pool the layout check lets pass from round 0.56.2, the scan
    placing its list (Q124 (b), chief's decision of 2026-12-20: run in the container), and, on a pool, a lost database with an older
    version's list showing, by the line opening `no vault database on a pool:`, until the empty file is made), and the third, on a pool, a
    whole list where neither the database nor any version folder shows, or where the database records a version that none shows for, by the lines opening `change lists with no version folder
    on a pool:` and `no version folder on a pool:`, until the disk is listed again or a person takes their way out; and but for one that the scan does not keep: on a pool, a list whose version folder
    does not show (the next clause);
    a power cut between the rename and its private folder's flush can lose the rename, and the list is then at its temporary name,
    removed with its folder, the cut undone as one before the rename: the tree rolled forward, or, where the folder is a first
    backup's lone V0 or holds nothing but links to itself or with no text, the folder removed and that version made again by the next backup;
    on a pool, where that version's folder does not show, the cut keeps V-S1-c's outcome, as the clause below says of a list at its
    temporary name); the price
    of it is on a pool only. The option the user picked, as they saw it: "after such a cut, if the disk holding the list is not in the pool's list when the daemon starts and is listed again
    while the roll-forward runs, the next start places the list over the half-reverted tree, and that version reads as a mix, with no
    line." This entry's own account of it: the scan, not seeing the list, reverts the tree for a roll-forward; the pool's check fails
    that attempt once the disk is listed again; the next attempt's scan places the list beside the tree the roll-forward began, at the
    size one walk of the version folder gives (run in the container on the tests' stand-in pool, the private folder moved out of the
    pool's view and the roll-forward cut by a stand-in at its first replay, where the pool's check would fail it: placed, and the next
    version exact). Run on a real pool too (the test VM, 2026-12-19, on this round's code at 89c2371, Task 3b: mergerfs 2.42.0 over two
    f2fs disks; the roll-forward killed at its first replay, and the daemon's own attempt failing as the pool's check met the disk
    listed again): the list was placed over the half-reverted tree, the version reading neither backup's state where the revert had
    reached (a file the backup changed, at the version before's content, and a file new in the tree since, absent, as the roll-forward had
    not made it yet), and the next version exact. So the version reads as a mix, as the option's words put it, but not with no line: the
    placement prints its one WARNING, `Placing the change list of <version> from <private folder>: the vault database does not name
    <version>, and that folder holds a whole list of it`, as at the scan's placement of a list the vault database does not name, and no
    line says that the tree was half-reverted or that the version reads as a mix.
  - What stays from round 0.56.2, Q117 (i)'s clause, Q114's state one cut further: where the roll-forward that began while that disk was
    out was itself cut once its own change list had its name (before its commit point or after it), and the disk is listed again only
    then, two change lists of that version wait. The next start places one of them (the first by its private folder's name) and removes
    the other, with the removal's line, and its WARNING says that several waited (`Placing the change list of <version> from <private
    folder>: the vault database does not name <version>, and private folders hold 2 whole lists of it, which a disk out of the pool's list
    at an earlier start leaves (or a copy made by hand): one is placed, and <version> may read as a mix of the backups that wrote them`).
    That version then reads as a mix of the two backups wherever the disk that was out holds a file the first of them wrote that the
    tree then removed (whatever the pool's order, as the roll-forward's revert and comparison act on what the pool shows, so the second
    backup's delete never reaches that disk and no other disk holds the file: reasoned from the code, not run), or that changed again
    before the second, where that disk comes before the disk holding the second's copy in the pool's order (the pool shows the first
    listed disk's copy: mergerfs's default search policy, `ff`; run); otherwise every file reads as the second backup made it,
    whichever list is placed. Run in the test VM on this round's code at 89c2371 (probe V-S1-b, 2026-12-19:
    mergerfs 2.42.0 over two f2fs disks, `category.create=ff`, the two private folders' order forced both ways): with the disk holding the
    list alone, listed again at the end (not run at the front), every file read as the second backup made it; with it also holding the first backup's copy of a file changed again, that
    file read as the second backup made it where the disk was listed again at the end, and as the first backup wrote it where it was listed
    again at the front, the version's top folder and that file's folder then carrying the first backup's times; the version after exact
    in every run, with no refusal and no other line. Not run: a file removed, not changed, before the second backup, another search
    policy, the create policy pfrd, a third disk, a power cut, and `history` of that version, whose rows are
    the placed list's own, so that `history` of a folder may count the first backup's changes for that version (reasoned). And where a
    later attempt got past its write of the job vault's file of inner mount points (`.reverberator_inner_mounts`), in this state or in
    Q114's one-list state above where the roll-forward wrote that file and stopped before its own list had its name, an inner disk that
    the earlier attempt was the first to remember, unmounted before the later one and still unmounted at the next comparison, reads as a
    folder emptied: its files are out of the next version, with no line (reasoned from the code, not run). Nothing is refused, and no step
    is a person's.
  - What stays from round 0.56.2, Q117 (ii)'s clause, as round 0.56.7 left it (Q189 (a)): a backup cut once its change list had its name, its version folder then wholly on
    the disk out while its private folder shows from a listed disk (VM probe V-S1-c, 2026-12-17). The scan removes that list as an unfinished attempt's, as it does off a pool
    (`Removing unfinished change list: <private folder>`), and the job goes on; from 0.56.2 to 0.56.6 it kept the list and refused every attempt until a person moved it out, for
    good with a dead disk. The next backup makes the cut version's number again from the tree as it is then: what the version before led to in the folder that does not show is
    counted in one WARNING (`<n> entries of <version>, <the first> the first, are gone from <job vault> ...`) and copied again, a file changed twice since the cut loses its first
    state, and the versions that show read short wherever they led into that folder, for good where its disk is lost. With the disk listed again before that backup, the cut version is
    finished from the tree as it is then, and every version reads whole (all run in the container on the tests' stand-in pool, for a V3 and a first backup's V0; on a real pool, the VM's
    gate). Where the vault database and every version folder are on the disk out too (a
    create policy that keeps paths can place them all there), so that no version and no database show, the refusal comes from the layout
    check before the database is opened, writing nothing but the rollback of a hot journal beside a file at the database's path that is no database, which its look opens read-write (reasoned from the code, not run; else the open would make a second database and its journal on a listed disk,
    which once that disk is listed again could shadow the real one), and it is the `change lists with no version folder on a pool:` line
    of Q79 (a) above, with one parenthesis naming the private folder (`holds change lists (one in the private folder <folder>) but no
    version folder ...`, `holds a change list (in the private folder <folder>) ...` for a single list), with its way out: a file at the database's path that is no database first, then the change lists, moved out of
    the job vault, keeping them, and a restart of reverberator where it has made or listed versions in this vault; the job then starts at V0
    (run in the container on the tests' stand-in pool, moving the private folder out, or its list alone, the scan then removing the
    emptied folder).
    Where a way out leaves the database holding no set of inner mount points (the sixth text's
    and T-B's, which move the database aside and have it made anew) and the job vault's file of them (`.reverberator_inner_mounts`) was lost with the disk too, with a newest
    version that shows whose root record is from 0.55.7 on (such a record holds no set), every attempt after it fails in
    `remembered_inner_mounts()` with its own line, naming the file and what to write: `<job vault>/.reverberator_inner_mounts is not there
    and the vault database lost the inner mount points it held: which inner disks are unmounted cannot be told; mount the job's inner disks,
    then write {"v": 1, "inner_mounts": []} into it to go on`, until a person writes the file (with no version showing it does not fail: no
    set is wanted). That is reasoned from the code, not
    run. With the disk of the first sentence listed again
    after the next backup, there are two version folders of one number, and every attempt is refused until the step its line gives, from 0.56.4, is done: the line names every
    number that is doubled, and what to move out of the job vault, keeping it, all at once. The folder that stays is the one that the version
    before it leads into, the first made where it leads into more than one (the first hand-over took every entry that had not changed, so
    a later one can only take what the version before still held itself); where that one has no change list, the line gives its whole list in a
    private folder, to be moved to its name, or the empty file to make (it then reads as far as its backup got). An entry that the version before,
    or an older one, read through a folder that goes out is missing from it, which is what the line's last words say (`older versions can then read
    short where they led into what goes out`): none where nothing was put back as it was before the second folder was made; some where a file
    was; and up to most of them, whichever goes, where the last backup was itself cut, the most right after it took the version before over. What
    went out still holds them, so keep it as long as versions from before it are kept. To keep every version whole instead, leave the folders where
    they are: rename the whole job vault, keeping it, and restart reverberator; it starts a new vault with a whole copy, and the old one reads with
    plain tools, though `history` and `restore` no longer look there (run in the container on the tests' stand-in pool, 2026-12-23, each folder of a
    number kept in turn in 731 states: a backup cut at each of its changes to the vault, or whole, and what was made meanwhile whole or cut; the
    folder that the line keeps left the versions before the least short in every one, and every version made meanwhile or after was whole; at 21 of
    them, a cut between the two renames that record a folder, the versions before lack that folder whichever stays); where it held more
    (other versions, the vault database), the states under "What
    stays from round 0.56" above (two folders of one number, a gap among the numbers, two database files of which the pool shows one),
    not run. `history` of a folder that the empty file keeps shows of that version only what its folders tell, and a version that an empty list keeps counts 0 bytes and 0 inodes in the Backup Size Limit and in status until it is pruned, so the limit is passed by what it holds.
  - What stays from round 0.56.2, Q131 (b)'s clause, a cut before the list is whole: on a pool, a backup cut before its change list had its name
    (inside the list's write, a list at its temporary name, or earlier) whose version folder a disk out of the pool's list at the daemon's first look
    hides keeps 0.56.1's outcome: the scan removes what is left of the list with its private folder (`Removing unfinished change list: <private
    folder>`) and goes on, as it does for any list that is no whole one. The version before then reads short wherever it led into that folder. From
    0.56.4 the comparison that follows says so in one WARNING (`<n> entries of <version>, <the first> the first, are gone from <job vault> (a backup cut part way
    had moved files of it into <folder>), or on a disk out of the pool's list: ...`), and the next backup copies what went, so the versions made meanwhile are
    whole; that is once more what the disk holds of it, in space and for a size limit. With the disk listed again before that backup has begun its
    version, the cut one is finished, and nothing is copied twice; once it has, the two folders of one number stop every attempt until the step the line
    gives is done (above) (run in the container on the tests' stand-in pool, 2026-12-23; on a real pool, not run). Where the vault database and every
    version folder are on the disk out too, the open of the database makes a second one on a listed disk first, the layout check not
    refusing a list at its temporary name: reasoned from the code, not run. Off a pool nothing changes: no disk there can hide a folder.
    Nothing is refused and no step is a person's until the second folder of a number stops the attempts.
  - What stays from round 0.56.2, Q117 (iii)'s clause: in the third state under "What stays from round 0.56" above (every version
    folder, change list and the database on the disk out, a stale `current_version` showing on a listed one), the first look also
    removes `current_version` on each listed disk, as for a vault started over, with a WARNING naming the link and saying a disk out of
    the pool's list can hide the versions (`Removing <job vault>/current_version: it names <version>, and no version of <job vault>
    shows, which a disk out of the pool's list can hide`); the first backup's commit names its V0 either way, and once the disk is
    listed again what follows is that state's, as above (reasoned from the code; the removal and its WARNING run in the container on
    the tests' fake pool, for a vault started over by hand).
  - What stays from round 0.56.2, Q117 (iv)'s clause: if the way out of `no version folder on a pool:` is taken while a disk is still
    out of the pool's list and holds a copy of `current_version` (the line's own order is to list every disk first), a first backup cut
    before its change list is stopped once that disk is back: `current_version`, read on each disk, then names a version other than that
    V0, so the scan refuses V0 with T-C (`<V0> in <job vault> has no change list, and neither the vault database nor current_version says
    it is a backup cut off ...`) until V0 is moved out as its line says; nothing is lost (reasoned from the code, not run).
  - The vault database on it and the newest version's change list on a listed disk: from the release after 0.55.9 on, every
    attempt is refused with the `no vault database on a pool` line above, nothing is written and no second database is made,
    until the disk is listed again (run in the container on the tests' fake pool: the database and its journal moved away,
    every list and staging showing; once they showed again the job backed up on its database). The runs, on 0.55.9: the daemon took the vault for one
    to convert (`Converting job vault: V0 (1 of 1)`) and made a second database on a listed disk. With the file of
    inner mount points (`.reverberator_inner_mounts`) on a listed disk, the backups went on meanwhile: the first made a
    version that copied again each file whose copy in the version before was on the disk out, with no change in the tree,
    and `history` of such a file showed that version alone. With that file on the disk out, every attempt failed (`Job
    failed: ... .reverberator_inner_mounts is not there and the vault database lost the inner mount points it held:
    ...`, with its advice to write the file) until the disk was listed again, no version was made meanwhile, and `history`
    of a file whose copies were on the disk out said it was never backed up; the first attempt after the listing went on,
    so the file need not be written, and listing the disk again made its advice needless.
  - Only files on it, the database and the newest version's change list on a listed disk: the first attempt can fail as
    the first case's did with the database listed, then the backups go on. From 0.56.4 the first comparison
    looks at what the newest version still holds: one WARNING counts what is gone and
    names the first entry (`<n> entries of <version>, <the first> the first, are gone from <job vault>, or on a disk out of the pool's
    list: ...`), and the next version holds each of those files again, copied from the monitored folder. That takes
    their space once more, which a size limit can prune old versions for, and `history` of such a file shows the versions made since alone while the
    disk is out; once it is listed again the versions before read what they held (run in the container on the tests' stand-in pool). Before 0.56.4 only
    a file changed lately was copied again, with an ERROR line (`Error comparing <path>: [Errno 2] No such file or directory: <its copy in the
    vault>, treating as modify`; 14 files in one run, all of them new); any other was left out of every later version, with no line.
  - Once the disk is listed again no version and no file was lost in these runs (on 0.55.9, which with the staging folder on
    a listed disk could also read a vault whose database and newest list were on the disk out as design R and roll that
    version forward, or remove a lone V0, reasoned from the code), `history` shows every version, and the job goes on with no restart (`RECOVERED after <n> failed attempts` where they failed). Where 0.55.9 converted the vault
    (the second case), two `.reverberator_manifest.sqlite` files stay: the old one on the disk that was out, frozen at
    the version it held, and the new one on the listed disk, with every later version; the pool shows the first listed
    disk's, and nothing merges or removes the other. What a later start that reads the old one first does was not
    run, and is reasoned from the code: where the disks are listed in another order, it meets a manifest that does not
    describe the newest version, which the code lists anew from the vault (`Manifest does not describe <version>, listing
    it to read from the vault`); where the disk with the new database goes out again, a restart in the same boot waits for
    that disk, as the daemon's record of the boot holds both disks once the disk was listed again, so it never reads the old
    database, and after a reboot it is this entry's own case again (the disk is in no record then), what follows depending
    on what that disk holds, and not the first case's failing attempts (reasoned from the code, not run): the old database
    records `r` and names the version it froze at, so the daemon reads it at once and goes on over it where that version's list
    shows; the versions made while the disk was out are on the disk that is out again, so they do not show, and the next backup
    makes the version after the newest one that shows, whose number that disk holds (the first version made while it was out), which
    two folders of one number fail every attempt on, until the step of their line is done, once it is listed; and where the folder of that same
    number shows but its list does not, the scan takes the folder for a cut backup's tree and rolls it forward over what that version
    committed (more than one such folder, or one of another number, is refused, and nothing is rolled forward). Where backups went on while the disk was out (the second case on 0.55.9 with
    the file of inner mount points on a listed disk, and the third), the change list of the version made before the disk
    went out was renamed from what the pool showed meanwhile, so its name keeps a size and an inode count that are too
    low, through the later versions and the listing of the disk (0.00 B and 10 inodes where 86.13 KiB and 24 were right,
    with only files out; where 87.30 KiB and 24 were, in the second case); where every attempt failed meanwhile (the
    first case, and the second with that file on the disk out), its name was right after the listing in the first case,
    where the list sat on the disk that was out and nothing renamed it, and after the first backup that followed the
    listing in the second, and the test's check of the vault found no wrong list. The code takes each version's size and
    inodes from that name, so a size limit counts the version low until it is pruned (reasoned: no size limit was run). The
    second case ran on 0.55.8 too (16310f3's reverberator.py), in both placements of the inner mount points' file, with the
    same daemon log lines and files (the test's check of the vault differs in one line that was not looked into:
    `current_version` not found, in 0.55.8's run with that file on the disk out only). This paragraph on a vault on a pool,
    which the decided text left to the VM run (the second database a conversion leaves
    and the size count that stays low included), is chief's decision, 2026-12-09.
- **Why:** the record is per boot, keyed by the mount ids a boot renews, so nothing the daemon keeps says the pool listed
  a disk before its first look; a record kept across boots would hold disks taken out on purpose while the machine was
  off (reasoned).
- **Revisit when:** a disk out of a pool's list at boot goes unnoticed.
- **Approved:** chief's decision, 2026-12-07 (Q51 (a)).
  Round 0.55.9's clauses: chief's decision, 2026-12-09 (undo words: "take 0.55.9's pending clauses out of the limitation entries").
  The sentence on a pool mounted inside the monitored folder (its wait, and this limit for it): round 0.56's call under Q72 (a), the
  user's answer, 2026-12-09 (through chief), "The whole job waits (recommended)".
  Q79 (a): the user's answer, 2026-12-14, "Two more conditions (Recommended)" (the change list kept on a pool, the refusal of change
  lists with no version folder and no database, and the states that stay). The second and third states under What stays (a prune
  while an older version's folder is hidden, and only the link, staging or the inner mounts' file showing): chief's decision,
  2026-12-15 (Q85 (a)); undo words: "add a third condition for a pool vault that shows only its link or a hand-made entry".
  Round 0.56.1's corrections to its code (the finish line's quotes, and the "roll it forward over what it committed" clause of the
  fifth text's reason): chief's decision, 2026-12-15 (spec Call 13); undo words: "show me the three corrected limitation entries
  before they merge".
  Corrected in round 0.56.1 (Task 8: history and restore warn and exit 1 in its first case).
  The empty file made before every disk is listed, under What stays (round 0.56.1): chief's decisions, 2026-12-15, Q90 (1); undo words: "keep the pool's disk list across boots", and Q107 (a); undo words: "keep a private folder whose list an empty list at its name
  could stand for".
  Q114's clause: the user's answer, 2026-12-17 13:11 PST (Q114 (a), "Finish, never undo (Recommended)").
  Q117 (ii)'s clause: the user's answer, 2026-12-25 (Q189 (a), "Take it out (Recommended)"), which ends the refusal of chief's decision of 2026-12-17 (Q117 (ii) (c)).
  Q117 (i)'s clause: chief's decision, 2026-12-17 (Q117 (a)), written from VM probe V-S1-b (2026-12-19); undo words: "refuse a pool job
  whose cut folder has several whole lists and name each".
  Q117 (iii)'s clause: chief's decision, 2026-12-17 (Q117 (a)); undo words: "leave a stale current_version on the listed disks at the
  first look".
  Q117 (iv)'s clause: chief's decision, 2026-12-17 (Q117 (a)); undo words: "make the sixth text's way out safe in either order".
  Q114's clause, a lone first backup off a pool placed: chief's decision, 2026-12-20 (Q124 (b)); undo words: "refuse a lone first backup
  whose whole list waits after the vault database was removed by hand, as a clause of the first-look entry".
  Q131 (b)'s clause, a cut inside the list's write on a pool left to the removal as on 0.56.1: chief's decision, 2026-12-21 (Q131 (b)),
  in place of chief's decision of 2026-12-20 (Q127 (a)) that refused such a list; undo words: "keep Q127's refusal and the stop as built
  in round 0.56.2, with the step added to the stop's line".
  The same clause from round 0.56.4, what went told and copied again on a pool too, so that the backups made meanwhile are whole: chief's decision,
  2026-12-23 (Q167 (a)): "a backup that silently lacks files is a wrong result, and the reason for accepting it is gone". It ends the known limitation of a
  cut backup's folder removed by hand on a pool (Q135 (a), chief's decision of 2026-12-22). Undo words: "leave the cut backup on pools as a limitation".
  The clause on which of two folders of one number stays, and what then reads short: chief's decision, 2026-12-23 (Q166 (a)); undo words: "older versions must read through both folders of one number".

### A vault's pool set to keep paths during a backup can fail the attempt or break the pool

- **Kind:** known limitation.
- **What the operator sees:** from 0.56 the job waits before it writes while its vault's mergerfs pool has a create
  policy that keeps paths, or may (a list, one reverberator does not know, or none given), with `ignorepponrename` not
  true, and while the policy or `ignorepponrename` cannot be read (reference line 62). A pool set so during a backup, after
  the job vault's wait that comes before the backup's writes (while the backup then waits for its monitored folder or for
  a restore's lock, or writes), `ignorepponrename` set false or such a policy set, is not seen until the job vault's next
  wait, before the next batch or attempt. Until then, from 0.56.8, a copy or a kept link is made in the job vault's
  staging folder and cannot be renamed into a folder that the staging folder's disk lacks, and that fails the attempt
  (`Job failed: the vault refuses a rename across its disks: [Errno 18] Invalid cross-device link: ...`), after that move's
  WARNING, where the copy stood in for a move whose rename was refused (`Not renaming <source> to <target>: the vault
  refuses that rename (Invalid cross-device link); ...`); keeping an entry in the version before across the
  disks fails it too (`Job failed: recording <path> in <version before> failed: [Errno 18] Invalid cross-device
  link: ...`), and so does a folder rename that leaves a part behind (`a disk of the pool left part of <folder> behind
  ...`, or, for the first rename of a folder going into the version before, which is inside staging, `a disk of the pool
  refused the name of <entry> when its folder was renamed onto it in staging (or is read-only): ...`); no committed version is wrong
  but for one link (below): the new one stays cut, with no change list, and what is left in staging, a link or a
  folder, is removed by the next attempt's scan; and the next attempt waits. That link: in this window a symlink whose text holds a
  backslash, held on a disk (ext4, say) where the job's staging folder is not, is kept by a copy (`link_or_copy()`, as its hard link
  answers EXDEV); where the copy lands on an ntfs3 disk of the pool that also holds the version before's folder, the version before reads
  that link back with a slash for each backslash (`a\b` as `a/b`), with no line, and a restore gives it back so (reasoned from the code; of
  it the test VM ran only, V-B4 in docs/progress/r0562.md, a link refused at the link limit (`EMLINK`, not `EXDEV`), copied, and the copy
  on ntfs3 read back with the slash: not run are the `EXDEV` trigger, the missing line and the restore; it needs the setting changed by hand during a backup, a backslash in a link's text and an ntfs3 disk in the pool, together). An action policy of the pool that acts on one
  disk (`category.action` listing anything but `all`, `epall` or `erofs`), set after the job vault's wait passed, fails the attempt at
  the first folder rename it splits of those the backup's writer, its prune and its hand-over make (each looked at after it;
  the scan's own renames are not: its repair's finish renames run on each disk itself, not through the pool, and the two it
  makes through the pool, clearing staging and the repair of a name that is a folder on one disk and something else on another,
  leave a part with no wrong version on a pool of two disks, as the roll-forward compares the tree: reasoned), and the next
  attempt waits for it; a folder the backup removes under such a policy can keep a part on one disk as it was, which the
  version committed holds unless the batch's sweep of what no row tracks meets it, and a folder it changes (a mode, an owner,
  times or extended attributes, through the pool) keeps the old ones on the other disks' parts, which no sweep meets, as the sweep takes
  only entries no row tracks (reasoned, not run; the sweep not traced). The policy `erofs` acts on no disk: by mergerfs's docs it
  refuses the write itself. Set after the job vault's wait passed, most writes of a backup it refuses fail the attempt, and the next
  attempt waits on the setting as above; a few go on with an error line (the prune keeps the oldest version; the scan keeps a
  staging folder it could not clear), and a mode, owner or time it refuses on a monitored entry's copy is logged and retried at a
  later comparison, the batch committing (a symlink's time is not retried); an extended attribute it refuses is logged the same
  way and tried once more, at the next comparison that meets the entry, and then left, the copy keeping its old ones, where the
  copy's mode, owner and mtime match the entry's (read from the code). Run in the test VM on mergerfs 2.42.0 (pool-P1): the `EROFS` refusal of
  a rename; the rest is reasoned from mergerfs's docs and the code, not run. Run in the test VM on a pool kept under epmfs from
  its start (round 0.55.9's code, before round 0.56's wait existed, mergerfs 2.42.0) for the copy, the WARNING and the record's failure; a setting
  changed during a backup is reasoned from the code. Where the entry kept across the disks is a folder
  holding a file whose name a version holds past the limit of a pool whose limit fell ("On a mergerfs pool, a name a version
  holds that the rules now refuse is kept as it is, except its delete and its move to a name the rules accept"), kept entry
  by entry, or where a scan puts such a file back into a cut batch's tree, the file's hard link answers EXDEV and it is
  copied, and the copy fails on a disk of shorter names: `Job failed: keeping <source> by a copy, as it cannot be hard
  linked ([Errno 18] Invalid cross-device link: ...), failed`, the raw line, not the held-name line, which passes over an
  EXDEV error (read from the code, not run); the name left the monitored tree with its folder, so the held-name entry's way
  out does not apply: the next attempt waits on the pool's setting, as this entry says, and once the pool keeps no path its
  roll-forward records the folder again (reasoned). With `link-exdev` or `rename-exdev` at anything but `passthrough`
  as well, a pool so set during a backup breaks on mergerfs 2.42.0: the
  backup's first link (`link-exdev`) or rename (`rename-exdev`) across the pool's disks after it aborts mergerfs inside
  the call (a rename did so on the split layout the backup's moves make, with `ignorepponrename` false; the same rename on a
  flat layout answered EXDEV with no abort: run; the run's evidence added to the decided text, chief's decision, 2026-12-09), the attempt fails (`Job failed: ...: Transport endpoint is not connected`, under `rename-exdev` after an
  ERROR line `Failed to move <source> to <target>` with a traceback), and the pool answers every program with `Transport
  endpoint is not connected` until it is mounted again. The way out is to mount it again: while reverberator runs, a
  plain `umount` answers `target is busy` (run, with the test's backup thread idle and during a backup; the daemon's
  open vault database being why: reasoned) until the job waits for the vault, from round 0.56.7 holding nothing on it then (at its next attempt, after the retry delay: read from the code, not run on mergerfs), so wait for that, or take the pool off with `fusermount3 -uz <pool>` and mount it, or stop
  reverberator first (run with the test's own backup thread stopped before the mount and a new one started after it, a
  stand-in for the daemon, not with the service stopped). A value set at runtime is gone after the mount, and the next attempt rolls the cut backup forward by
  itself, every version right, once the pool's mount options keep no path or set `ignorepponrename=true` (where they keep
  paths without it, the job waits first, naming `ignorepponrename`: reasoned from the code, as the runs mounted the pool
  with `passthrough` on round 0.55.9's code); meanwhile `history` through the new mount answers as before. What
  stays in `.mergerfs_rename_exdev/` at the top of a disk: nothing under `link-exdev`; under `rename-exdev`, the file or
  folder the rename moved (below it, the entry's path below the pool's root), an extra name of a file the version before
  holds (for a folder, of the files it holds: a direct folder rename was run and left the folder there, the backup's own
  folder move is reasoned), which no version needs: remove it by hand. Run in the test VM, 2026-12-08, on mergerfs
  2.42.0 and the branch at 4d8af4b, an epmfs pool over two disks, each option set to `rel-symlink` right after a
  backup's wait, the one symlink mode run (`abs-base-symlink`, `abs-pool-symlink` and `abs-symlink` are reasoned to
  abort alike, as mergerfs's documentation differs between the modes only in the target), the pool mounted again with
  the test's own backup thread stopped before the mount and a new one started after it: the cut backup rolled forward
  with every version and a restore of the newest right, under `rename-exdev` both before and after the leftover's
  removal, and the next backup committed; the plain `umount`, the lazy one and `history` through the new mount were run
  on a pool that had not aborted, with the test's backup thread idle and during a backup. The roll-forward with the
  daemon still running through a lazy mount, an option set later in the backup and a policy set while a mode is are
  reasoned from the code (a failed attempt's next one starts again from the vault's path). A restore into a folder on
  such a pool runs its own renames and links in its target, which no wait covers: one that crosses the pool's disks
  while a mode is set meets the same abort (reasoned; each stays within one folder, so rarely). On a mergerfs that fixed
  the abort, that backup's links across the disks would be symlinks, an older version showing the tree's later bytes
  with no line, and a rename a symlink into the hidden folder (reasoned). Beyond the decided text of Q50 (a), chief's
  decision, 2026-12-09: the way out by stopping reverberator first (run with that stand-in, as above), the run's evidence
  of the split layout's rename above, and, reasoned from the code, the roll-forward through a lazy mount, an option set
  later in the backup and a policy set while a mode is.
- **Why:** the pool's settings are read at the job vault's wait, before a backup's writes; reading them again at every
  pool check of a backup's steps is not built, for an operator changing a live pool's setting during a backup. On 2.42.0
  a symlink mode aborts the pool inside mergerfs's call, never making a symlink, where no check of ours runs; a symlink
  needs a future mergerfs that fixes the abort.
- **Revisit when:** a mergerfs release fixes the abort (then each link a record makes is compared with its source's
  inode, as `link_kept()` does for its own link, in `link_or_copy()`, which `keep_entry()` calls for every record link), or a vault's pool is
  seen set to keep paths, or given an action policy that acts on one disk, during a backup.
- **Approved:** chief's decision, 2026-12-07 (Q50 (a)); widened: chief's decision, 2026-12-15 (Q94 (a)); undo words: "check
  the pool's options at every sync"; widened: chief's decision, 2026-12-15 (Q100 (a)); undo words: "give a held file's failed
  copy on a pool the held-name line".
  Round 0.55.9's clauses: chief's decision, 2026-12-09 (undo words: "take 0.55.9's pending clauses out of the limitation entries").
  Narrowed to a pool set to keep paths during a backup, with the copies, the WARNING and the record's failure it then
  meets (from "A copy made where the vault refused a hard link" and the deferred entry "A record across a pool's disks
  under a create policy that keeps paths fails every attempt", closed by the wait): the wait is Q64 (a), the user's answer,
  2026-12-09 (through chief), "The job waits (recommended)"; the narrowing of the text is round 0.56's call.
  The clause of a link whose text holds a backslash, copied in this window onto an ntfs3 disk and read back slashed in the version
  before: chief's decision, 2026-12-20 (Q128 (a)); undo words: "read back link_or_copy()'s copy of a link whose text holds a backslash
  and fail the attempt where it reads back slashed". Widened to an attempt that fails where a copy was made with a WARNING: chief's
  decision, 2026-12-28 (Q251 (a)); undo words: "a copy straight in its place for such a pool".

### A folder deleted and made again beside a run of failed opens is taken as there

- **Kind:** known limitation.
- **What the operator sees:** a walk of the monitored tree (the watcher's, at a start or for a folder made or moved in,
  and a full comparison's) judges a run of subfolders whose open failed by one listing of their parent, taken when the
  run ends (0.55.6 listed the parent at each failed open). Each folder is handed on before it is opened, so the run lasts
  as long as the walk's own work on the folders before it (the watcher's watches, a comparison's reads). A folder whose
  open failed because it was just deleted, and which is made again under the same name before that listing (`rm -rf
  out/*; mkdir out/obj` while a walk inside `out` lags behind the deletion), is taken as there though it could not be
  opened: `Error scanning <folder>: [Errno 2] ...` (an error line, which alerts), and in the watcher `Not watching
  unreadable folder <folder>: ...` until the folder's own create event watches it, or the first backup after it reads
  (from 0.55.9, the watcher looks at it again at each backup); in a comparison its UNREADABLE line, and the job's matched
  time held until it is read again. No row is lost and no version is wrong. Reasoned from the code, not run.
- **Why:** it takes a delete and a create of one name in the same moments as a run of deletions, and it heals by
  itself. Opening such a name once more at that listing, and taking a folder that then opens for gone (0.55.6's verdict
  for a folder made again), would take a folder whose open fails once and then works (FUSE name trouble) for gone too,
  and a comparison would record its files deleted.
- **Revisit when:** an `Error scanning ... [Errno 2]` line names a folder that exists.
- **Approved:** chief's decision, 2026-12-01 (Q28 (a), "Known limitation (Recommended)").
  Round 0.55.9's clauses: chief's decision, 2026-12-09 (undo words: "take 0.55.9's pending clauses out of the limitation entries").

### A job vault path past 474 bytes stops every backup at the vault database

- **Kind:** known limitation.
- **What the operator sees:** the vault database is `.reverberator_manifest.sqlite` in the job vault, and SQLite (3.46.1,
  the one Python 3.13 ships) opens a database whose real path, links followed, is at most 504 bytes, so a job vault whose
  real path passes 474 bytes fails every backup of the job at the database's open, with a line naming the limit and the
  bytes to take off; a vault moved past it fails at the scan the same way. `history` and `restore` of it still show its versions, and once the daemon has refused the vault they repeat its line and exit 1 (from round 0.56.2, run in the container; before the daemon has looked, nothing is said, exit 0).
  Way out: move the vault, or shorten a folder's name above it, then point the job at the new place and restart reverberator (reference line 71).
  Measured with SQLite 3.46.1 (2026-12-01; the exact limit, 504 bytes opening and 505 failing,
  2026-12-06): a link to the folder, a relative path after a `chdir` and a `/proc/self/fd/<n>/` path each failed the same. As old
  as the database (0.55).
- **Why:** the limit is SQLite's, set when it is built (its unix file layer's path limit), and Python's `sqlite3` cannot
  pick another file layer. Moving the database out of the job vault to a short path would change a stored format (the
  database travels with the vault) for a rare case: vault paths are mostly tens of bytes.
- **Revisit when:** a job's vault path has to be longer than that.
- **Approved:** chief's decision, 2026-12-01 (Q30 (a), "Known limitation (Recommended)").
  Round 0.55.9's clauses: chief's decision, 2026-12-09 (undo words: "take 0.55.9's pending clauses out of the limitation entries").

### A top folder's record that cannot be written twice in a row makes a version that changes nothing

- **Kind:** known limitation.
- **What the operator sees:** a backup whose version would hold no change but the monitored folder's own owner, mode, times
  or extended attributes (a fresh backup, not one that finishes a cut one, whose change list holds no row of any kind, its
  reading of the folder changed, and the job's record trouble not already 'failed'), and whose record of them on the
  version folder cannot be written (an error writing trusted.reverberator.root other than no room: EIO, a quota's EDQUOT,
  say), fails its attempt: the record's error line (`Cannot keep the metadata of <folder> on <version folder>: <error>;
  ...`), then a FAILED alert, `cannot write the record of <folder>'s own metadata on <version folder>
  (trusted.reverberator.root), and the backup holds nothing else; the next attempt goes on with it; do not remove that folder by
  hand: it can hold the only copy of files that older versions show`, where 0.55.8 committed
  an empty version with that line. The first retry, 60 s later (each further failure in a row doubles the wait), rolls the
  tree that attempt handed over forward and writes the record again. When that write fails too, the roll-forward commits as
  0.55.8 did: a version that changes nothing, keeping the version before's record (its error line not repeated); under
  Keep N Versions or a size limit the oldest went at the first attempt. That takes the write failing at two attempts in a
  row while the hand-over's copy of the record worked at the first: a passing error twice, or, reasoned, a pool disk
  refusing what staging's disk takes (an error that lasts fails at the hand-over first, with no version, as on 0.55.8; a
  record grown past a folder's room is trimmed, not failed, as no space, E2BIG and ERANGE write it without the folder's
  extended attributes, while a quota's EDQUOT fails it). A batch cut after its hand-over (a kill, a power cut) and rolled
  forward is no fresh batch, which the rule that fails the attempt asks for: its roll-forward's own failing write commits the
  empty version at its first failure, and the empty-folder retry that follows logs `No differences after delta` and a
  recovery while the folder still differs from the record (chief's decision, 2026-12-09, on the main session's wording
  from the final review of round 0.55.9: the roll-forward's commit at its own first failure is run in the tests, after a
  failed attempt's hand-over, with the write stood in to fail; a kill or a power cut before it not run). At
  most one such version each daemon run, but for that one and for a fresh batch whose entries all vanish before their copy,
  with the folder changed, while the trouble mark says 'failed' (it commits one each time, as 0.55.8 did), and one more each
  time a write that worked fails twice in a row again: with the trouble mark set (kept in memory only), such a backup commits
  as 0.55.8 did. For a monitored folder that holds nothing, the failed attempt has pruned the oldest under Keep N Versions, its
  empty tree is removed by the next scan, the retry makes no version and no failure (the trouble mark holds a backup of the
  folder's change alone before it waits for the locks), and the folder's change waits, as in the window below, for a
  backup with a change or a restart: the vault holds one version fewer than a run with no error, one failed attempt each
  daemon run, no empty version. One more way to the same empty version: the folder's metadata put back to the kept record
  before the retry; the roll-forward commits whatever it holds, an empty change list then. And, as on 0.55.8, a backup with
  other changes whose record write fails commits its version without the folder's new owner, mode, times or extended
  attributes, and the job's record trouble then keeps every backup of the folder's change alone from waiting for the
  locks: its new metadata is in no version, and history shows no change of the top folder, until a later backup with a
  change that survives its check writes the record, or a restart; a whole-job restore meanwhile gives the old metadata.
  Run in the tests with the write stood in to fail (EIO); not seen on a real disk.
- **Why:** failing every roll-forward too would retry the job, backed off up to once an hour, each retry a whole-tree
  comparison and a FAILED alert, on an idle job until the write works or another change comes; the version made instead
  is 0.55.8's, and a record that cannot be written twice is a vault disk failing. The put-back way would need a
  roll-forward with nothing in it not to commit, and its cut tree to go: a change to every roll-forward for a change undone
  within a retry's wait. A backup with other changes is not failed for the folder's record: that would hold back a
  version of real changes for the top folder's metadata alone.
- **Revisit when:** such empty versions, or a top folder's metadata missing from versions, are seen with a disk that is not
  failing.
- **Approved:** chief's decision, 2026-12-07 (Q54 (a)).
  Round 0.55.9's clauses: chief's decision, 2026-12-09 (undo words: "take 0.55.9's pending clauses out of the limitation entries").

### A file restore killed or cut by a power cut during its copy leaves its partial copy

- **Kind:** known limitation.
- **What the operator sees:** a restore of a file (not a folder) killed (SIGKILL, the OOM killer) or cut by a crash or
  power cut during its copy leaves the hidden `.<32 hex digits>.reverberator-partial` beside the target, as large as the
  copy got, and no later restore of that file removes it (a resumed or accepted restore of the folder holding it may);
  restored in place, the next backup keeps it until it is removed and that version pruned. From round 0.56.7 a FIFO, a socket or a device node restored alone into a folder that others can write in, and killed or
  cut so, leaves a hidden folder of that form, with the entry in it. A stop (Ctrl-C, SIGTERM,
  SIGHUP, an error) removes it from 0.55.9 on (`restore_entry()`'s `stop_copies()` discards it by its path, as
  `finish_restore_copies()` does a failed copy's). Remove the file by hand. The kill and the power cut are read from the
  code, not run; the stops are run in the tests.
  A folder restore killed (not stopped with Ctrl-C) in one of two moments is not picked up by a run again. Before its marker is
  in place it leaves its folder empty or with one such hidden file; after its marker is gone, a whole copy whose top folder
  still has mode 0700 (on a pool, on one of its disks at least). The run again says that the target already exists, or for a
  whole job in place that it is not empty (where the root was left empty, it goes on); in place below the job's root it moves what is there aside and starts afresh. Each
  moment is one small file's flush, or a few system calls, long. Remove that file or folder, or set the top folder's mode and
  owner by hand; or restore into another folder. 0.56.2 does the same (run in the container, a kill before each change).
- **Why:** telling a dead run's leftover from a running copy takes a partial name fixed per target and a lock held through
  the copy; restores may write into one folder at once (the command locks are shared), and `cp -a` replaces the locked
  file for a symlink, which needs a route of its own. A folder restore's marker covers its partial copies already, but for
  those two moments: the first needs one more excuse in the check that a folder is empty; for the second the marker would have
  to go later, which changes the folder's times and leaves a marker in a folder that is its owner's again.
- **Revisit when:** such a file is found after a kill, or something kills file restores; for the folder restore's two moments,
  someone meets one.
- **Approved:** chief's decision, 2026-12-07 (Q47 (a)).
  Round 0.55.9's clauses: chief's decision, 2026-12-09 (undo words: "take 0.55.9's pending clauses out of the limitation entries").
  The folder restore's two moments: chief's decision, 2026-12-22 (Q144 (a)); undo words: "fix Q144 of round 0.56.3 instead".

### A touch of the top folder just before a backup reads it is kept but not named

- **Kind:** known limitation.
- **What the operator sees:** a backup reads the monitored folder's own owner, mode, times and extended attributes once,
  at its look under the locks (or at its commit when the look could not read them), and that one reading is both the
  version's record of the top folder and what names it in the version's change list. A change of only the top folder's
  mtime (a `touch`) made from the moment the backup took its events to that reading (the waits for the disks, any
  comparison before the locks, the wait for the locks, which a restore can lengthen, and, for a reading at the commit,
  the copies), in a backup that is neither a full comparison nor a roll-forward and holds no event of the top folder
  itself, is in that version's record, so a restore of the version gives it, but no version names it: `history` of the
  top folder shows no row for it, and the backup its own event brings finds the record already holding it and makes no
  version. A chmod, chown or setfattr of the top folder in that window is named (those are compared in every backup).
  Read from the code and seen in a probe in the test container (2026-12-01).
- **Why:** naming it would take either the top folder's mtime compared in every backup, which names the top folder in
  every backup that creates, deletes or renames anything in it (its mtime moves then), or a version made on the top
  folder's own event when its record already holds the change, which makes versions that change nothing.
- **Revisit when:** a top folder's `history` is found missing a change its versions hold.
- **Approved:** chief's decision, 2026-12-01 (Q32 (a), "Known limitation (Recommended)").

### A daemon not run as root cannot search its own vault copy of a folder of mode 0644 or 000

- **Kind:** known limitation.
- **What the operator sees:** run reverberator as root, as its service unit does; run as another user, it warns at its
  start (`reverberator is not run as root, ... file permissions can cause errors`). A version keeps a monitored folder's
  mode, so such a daemon cannot search its own copy of a folder made 0644 or 000, and the job's backups then stop, failing
  at every attempt (from the first one for 0644; for 000 once the folder is opened again, as the batch that made the version
  commits), even after the folder is opened again; no lost vault database is needed (run in the test container as
  a user other than root, 2026-12-09, and pinned by two tests run so):
  - A folder made 0644 while the daemon was down (`chmod 644 d`): the start's full comparison cannot look at d's files and
    keeps their copies (an UNREADABLE line each), gives the version's copy of d mode 0644, and fails the attempt with a
    traceback (`FAILED: PermissionError: [Errno 13] Permission denied: '<version folder>/d/<file>'`: the version's size
    count looks at those copies). Every attempt after it fails with `FAILED: cannot make the tree <version folder> ready for
    its roll-forward: [Errno 13] Permission denied: ...`, d opened again (`chmod 755 d`) or not.
  - A folder made 000 while the daemon runs: the backup of that change makes a version holding d at 000. Once d is opened
    again, every attempt fails with `FAILED: cannot look at <version folder>/d in the version: [Errno 13] Permission
    denied: ..., and the next attempt goes on, or names what is next`. A prune of such a version fails no attempt: prune_version() renames the
    version to the staging folder, as the version's own folder is the daemon's, and its removal there logs `Cannot remove
    <staged>, what is left of <the version's path>, for now: <cause>` once, at the prune, and each scan after it logs `Cannot
    remove <staging folder>/<name> for now: <cause>` (on a pool, `Cannot remove <staging folder>/<new name>, what is left of
    <staging folder>/<name>, for now: <cause>`), with the space not given back (reasoned from the code, not run).
  - **Way out**, run in the test VM from the 0644 state (2026-12-09) and from the 000 state (Task 24 of round 0.56,
    2026-12-14), starts with the monitored d opened again (`chmod 755 d`); from that stuck state, opening d alone changes
    nothing. Then one attempt run as root commits and leaves that version's copy of d at the mode it had (0644, or 000: the
    older version's copy stays shut, so a later prune of it by a daemon run as another user logs the `Cannot remove` lines
    above, at the prune and at every scan after it); or a daemon that stays another user goes on once its copy in the version folder the FAILED line
    names is searchable and writable by its owner: `chmod u+rwx <version folder>/d` commits and leaves the older version's copy at
    0700 (from 0644 the run was `chmod u+x`, which gives the same mode, 0744, as `u+rwx` there), its real mode 000 gone with it; `chmod u+rx` for
    a copy of 000 does not commit (the unfold gives the folder it builds the copy's mode and moves it into the previous
    version, which the kernel refuses an owner who cannot write it: `FAILED: recording d in <version folder> failed: [Errno
    13] Permission denied: ...` at every attempt). Neither works with d still shut: one attempt as root then commits but leaves
    the copy at 0644 (000: at 000), and once d is opened the next attempt fails with `FAILED: cannot look at <version
    folder>/d/<file> in the version: [Errno 13] ...` (000: `.../d in the version`); the chmod of the copy alone is undone
    (the copy is made 0644 again, and the job fails as before). A daemon run as another user again can meet it again
    wherever a folder is shut again.
  - A monitored folder owned by that user whose mode lacks owner write (`chmod 555 d`) sticks it too: the built copy gets that
    mode, the first batches commit, and then every change under the folder, and every full comparison, fails at the rename
    into the version before (`FAILED: recording d in <version folder> failed: [Errno 13] Permission denied: ...`) until one
    attempt run as root commits (run in the test VM, Task 24 of round 0.56, 2026-12-14, on 0.55.9 and on the branch alike).
    The same clause is in the reference. Chief's decision, 2026-12-15 (Q83).
  - Under such a daemon a refused attribute's retry on a copy without owner write (its source has none, and the copy's mode is set
    right after the refused attribute) sets nothing and clears the mark, with no line: the extended-attribute writes of the retry
    fail EACCES, which the copy of attributes passes over, so the attribute stays missing from the version (reasoned from the code,
    not run; as root, the service's way, mode bits do not stop such a write). Chief's decision, 2026-12-15 (Q86).
- **Why:** a daemon that is not root working inside copies that shut out their owner would touch every look and write
  inside a version (the size count, record reads, the roll-forward's preparation, unfolds, links, copies and prunes), each
  opening the copy's mode and putting it back, with the scan repairing a mode a cut left open: a design round for a mode the
  service does not run in. The fix planned before (the size count failing with the folder named, or counting the rows' own
  sizes) unsticks nothing (reasoned): the next attempt fails at the roll-forward's preparation or at an unfold whatever the
  size count does, and counting the rows' own sizes would commit the batch, then stall at the first change under d and leave
  the unreadable files out of the size count silently.
- **Revisit when:** reverberator is to run as a user other than root.
- **Approved:** chief's decision, 2026-12-09 (Q68 (a)); undo words: "a design round for a daemon not run as root".
  The 0555 folder: chief's decision, 2026-12-15 (Q83 (a)); undo words: "make a daemon not run as root handle a folder without owner
  write". The retry without owner write: chief's decision, 2026-12-15 (Q86 (1)); undo words: "write a line when a refused attribute's
  retry sets nothing under a daemon not run as root".

### multiCMD looks at a running command about 600 times a second in its first seconds

- **Kind:** known limitation.
- **What the operator sees:** while a command the daemon runs (a cp or an rm) is under a second old, the multiCMD library
  (1.80) wakes the thread that watches it about every 1.6 ms, as 1.51 did for a command's whole life: about 590 wakeups a
  second, and about 1.25 times 1.79's CPU for that second (multiCMD's own measurement; 1.79 wakes as 1.51 does, as it reports) and
  about 1.4 times 1.51's (run here: 4.1 against 2.9 ms, medians of runs of the first second), where 1.51 costs about 5 ms of CPU a
  second of a command's life by the measurement made for round 0.56's spec, and about 2.5 ms by the run here (126.1 ms over 50 s;
  2.95 ms in the first second). Past that second it waits a 600th of the command's age between its looks, at most 0.1 s: about 138
  wakeups a second at 3 to 6 s, 27 at 20 s, about 10 once it has run a minute (multiCMD's measurements). So a long copy costs
  a fraction of what it did: over the first 50 s of a `sleep 55`, 2,940 wakeups and 26 ms of CPU on 1.80 against 29,552 and 126 ms on
  1.51 (run here, one run each; the counts are the watching thread's: 1.80's `AsyncExecutor.wait()` also wakes the thread that waits
  10 times a second while copies run, so a copy past a minute costs about 20 wakeups a second, not 10; multiCMD measured that wait at under
  0.04% of a core and keeps it). Nothing is wrong with a result; it is a cost the user asked to keep small ("as light and as fast as
  possible").
- **Why:** 1.80 keeps the old steps for a command's first second so that a short command returns as fast as before, the
  user's condition for the change (2026-12-09: "2ms to 100ms for short commands is not acceptable. but 60s to 60.1s is
  fine."). A wait on the process's end (a pidfd), which would wake nothing there, is not in 1.80, and nothing in it can be
  set: the fix belongs at the source, in multiCMD, not in a workaround here.
- **Revisit when:** a multiCMD release wakes less in a command's first seconds; the floor then moves to it. `cp` and `rm` close
  their output when they exit, so the watch of a command of theirs is woken at once (read from 1.80's source, not run). There is little to win: a short `cp` or `rm` ends after
  some 11 to 15 looks in all (multiCMD's measurement), and only a command of a second or more makes the 600, once, for some 4 to 15 ms of CPU.
- **Approved:** chief's decision, 2026-12-13 (Q80 (a)); undo words: "keep reverberator's multiCMD floor at 1.51 and the
  polling entry deferred".

### On a mergerfs that gives no branch modes, a disk set read-only by its mode alone is not seen

- **Kind:** known limitation.
- **What the operator sees:** from round 0.56 a disk of a vault's pool that is read-only and holds part of a job's folder
  in the vault makes that job wait (reference, mergerfs pools): read-only by its mount (statvfs's `ST_RDONLY`) or by its mode
  in the pool's list (`=RO` in `user.mergerfs.branches`, read at each look of a job vault). On a mergerfs that gives no
  `user.mergerfs.branches` (it answers ENODATA; 2.42.0 gives it, as `<path>=RW`) the modes cannot be read, so a disk set
  read-only by its mode alone, and not by its mount, is not seen: the job goes on there as on 0.55.9, and mergerfs's renames
  pass over that disk and answer done, so a folder rename can move only the writable disks' part. The look after each folder
  rename on a pool (a record's, a folder move's, the prune's, and from round 0.56.1 each of the hand-over's two renames, its
  tree's and its skeleton's) finds a part left behind and fails the attempt, the hand-over's with `a disk of the pool left
  part of <version> behind when it was renamed to <next version> (a disk read-only by its mode where the pool gives no
  modes, or a rename policy that picks one disk): the next attempt's scan finishes the rename`, and not to remove that folder by hand (for the
  skeleton, `a disk of the pool left part of the skeleton of <version> in staging when it was renamed in`, then the same cause, and the scan's finish), and
  that scan renames each disk's part on the disk itself, past mergerfs's modes. As the look fails the attempt, no hand-over commits a version past such a
  split, where 0.56 committed one that read wrong (run on 0.55.9 with a disk remounted read-only, in the test VM for round
  0.56: 12 of 80 batches, pfrd, 24 files, wrong lines that stayed after the disk was writable again and a full comparison
  ran; mergerfs's docs pass over a branch whose mode is RO as over one mounted read-only, so the mode case is reasoned the
  same, its split not run; the look run on the tests' stand-in pool in round 0.56.1). While the mode stays RO, no hand-over
  of a version with a part on that disk commits: each such attempt fails so, the next one after the retry delay (60 s after
  a first failure, doubling to 1 h), and the versions read short from that failure until the next scan finishes the rename,
  as after any cut between the hand-over's renames (reference, mergerfs pools). The roll-forward that scan leaves makes no
  hand-over, so it can commit the failed attempt's version where none of its own steps meets that disk (reasoned from the
  code, not run). History and restore do not warn of such a disk; from round 0.56.1 they warn of the hand-over or the record it
  cut, until that scan finishes it (reference, mergerfs pools). The daemon logs one INFO line, once per pool and run:
  `Pool <pool> gives no user.mergerfs.branches, so a disk of it set read-only by mode is not seen`. A disk read-only by its
  mount still makes the job wait there.
- **Why:** such a mergerfs does not say a branch's mode, and a wait for it could never clear: it would stop every job on a
  pool that 0.55.9 runs. No mergerfs is known on which this can happen: 2.25.0 (2018-11-07) brought the modes and `user.mergerfs.branches`, which shows them, together, and 2.24.2
  has neither (read in their source), so a pool that gives no such attribute has no mode to miss.
- **Revisit when:** such a pool is met.
- **Approved:** chief's decision, 2026-12-13 (Q75 (a)); undo words: "make a job wait on any pool whose disks' modes cannot
  be read". Round 0.56.1's correction to its code (the hand-over's looks: a split fails the attempt, which the next scan
  finishes, in place of a committed version that reads wrong): chief's decision, 2026-12-15 (spec Call 13); undo words: "show
  me the three corrected limitation entries before they merge".

### An extended attribute that an attribute sync of a file cannot give is left out without a line

- **Kind:** known limitation.
- **What the operator sees:** where the attributes of a file are synced alone, an extended attribute that the vault does not take is left out of the version,
  with no line and no retry, and a restore gives the entry back without it; every release so far does this. It is so when the monitored
  entry answers its get, or the vault its set or a removal, with EPERM, ENOTSUP, ENODATA, EINVAL or EACCES (CPython's
  `shutil.copystat()` passes over those of a get and a set, and `drop_xattrs_missing_from()` those of a removal). Of a copy that a backup makes, and of a folder that it gives its mode and attributes, a WARNING says it, from 0.56.8 on (reference line 74). Loud too, of such a sync and of a folder: a listing refused with an errno its caller does not pass over (EPERM and EACCES among them, on every listing) and
  any other error of a set (ENOSPC, EDQUOT, EIO) log an ERROR line and mark the entry for one retry ("A folder whose extended
  attributes alone fail to copy keeps the wrong ones"), except that where a folder is recorded into the version before
  (`TreeWriter.copy_folder_meta_onto()`) a vault that refuses the listing fails the attempt instead, loudly, as on 0.55.9; an owner, a mode or a time that cannot be kept is reported too, except on a mount that answers success and keeps nothing (ntfs-3g without `permissions`: "On ntfs-3g mounted without permissions, a mode or an owner is not kept") and for a time a mount keeps only to its own unit, with no line (100 ns on NTFS and on a CIFS share: "On a vault on NTFS or a CIFS share, a change inside one 100-ns unit is not found"), and so is
  an ACL that cp itself cannot keep (the WARNING `Copied <file> to <copy> without all of its metadata: <cp's line>`, or the ERROR
  line), but an ACL is an extended attribute, and one that an attribute sync meets with one of the five errnos above is left out
  silently like any other.
- **Why:** telling it would need both sides' attributes read after every sync, against "as light and as fast as possible"
  (2026-11-03); a probe at a job's start would tell only of a vault that takes no attribute at all.
- **Revisit when:** a restore is found missing attributes.
- **Approved:** the user's answer, 2026-12-14 (Q76 (a)), "Known limitation (Recommended)", whose text was "One README line:
  such an attribute is dropped silently. Telling it would need both sides' attributes read after every copy."; it narrows
  their pick of 2026-11-09, "Accept: leave it out, warn (Recommended)", said of an entry the vault cannot hold, to leaving such
  an attribute out without the warning. The ntfs-3g exception to "an owner, a mode or a time that cannot be kept is reported
  too": chief's decision, 2026-12-15 (Q101 (a)); undo words: "report a mode or an owner that ntfs-3g without permissions does
  not keep". A file copied whole says so again since 0.56.8, as they picked on 2026-11-09: chief's decision, 2026-12-27; undo words: "0.56.7 waits for a WARNING in another form". A link, a FIFO, a socket, a node and a folder that a backup gives its attributes say so too since 0.56.8.

### On a vault on NTFS or a CIFS share, a change inside one 100-ns unit is not found

- **Kind:** known limitation.
- **What the operator sees:** from round 0.56.1 a monitored file's or folder's time is compared with the time the vault keeps
  at the unit of the vault's filesystem type, as the batch's mount table names it: 100 ns on ntfs3, and on fuseblk, as ntfs-3g's
  mount of a block device shows (both drivers cut a copy's time to 100 ns: the test VM's run of 2026-12-14), so a full
  comparison that finds nothing makes no version there (run in the container against a stand-in for the cut: no version in three
  full comparisons on ntfs3, at the daemon's 10-s margin; and in the test VM, 2026-12-17: no version in five full comparisons on
  each setup, on ntfs3 with and without `windows_names` and on ntfs-3g with `permissions`, each with Only Sync Attributes on and
  off, the copy's time read back cut to 100 ns on both drivers; run with the comparison's margin at 0 s, not the daemon's 10 s,
  so the daemon's 10-s margin was not run there); a time before 1970 on ntfs-3g is the exception (below). So on an NTFS vault, or a mergerfs pool
  with an NTFS disk at the vault's place (then for every file of the job), a change inside one 100-ns unit that keeps the size
  and the last 64 KiB is not found: a change made with no event (while reverberator was down, or through a mapping) by a full
  comparison; and a touch that moves the mtime inside one unit, nothing else changed, which an attrib event alone reports, makes
  no version on ntfs-3g with `permissions`, and from round 0.56.2 none on ntfs3 either (both reasoned from the code, not run). On a pool with one NTFS disk, a file whose copy is on another disk, which keeps ns,
  then keeps its old time in the version, 1 to 99 ns off the monitored one, after a full comparison or a touch alone in its
  batch; a touch in a batch that makes a version for other changes is synced with them, which sets the monitored time exactly
  on that copy (the new time is found there; an NTFS copy takes the cut one; reasoned from the code, not run). So too on any
  other vault whose mount shows as fuseblk (the type a FUSE mount from a block device shows when it sets no subtype, reasoned,
  not run; one that sets a subtype may show otherwise, from memory of the kernel, not checked; only ntfs-3g was measured). CIFS
  is recognised too: a share keeps 100 ns (measured on one share, a Samba share in the test VM with SMB 3.1.1 and no unix
  extensions, 2026-12-17: a time read back cut to 100 ns, the type cifs in the mount table; that SMB carries times in 100-ns
  units, so no CIFS mount keeps finer, is from the protocol, not run on other versions); a share whose server keeps coarser
  times is copied again at each full comparison, as below (by the code, not run). smb3, the same driver mounted with
  `-t smb3`, is recognised too (its unit read in Linux 7.0's source, not measured). So too on a CIFS share: a change made with no event that
  keeps the size and the last 64 KiB and moves the time inside one 100-ns unit is not found by a full comparison, where before
  0.56.1 every full comparison copied such a file again (by the code, not run on a share); a share's cut of a time before 1970
  is not measured. On ntfs-3g a file time before 1970 that is not a whole second reads back truncated toward zero, to the whole
  second (its `ntfs2timespec()` in `include/ntfs-3g/ntfstime.h`, read from its source as of its release 2026.12.17, unchanged in
  substance since 2010, and that function compiled alone: -1.5 s gives -1 s; measured on a mount in the test VM, 2026-12-17,
  with one value: a time of -0.123456789 s read back as 0), so on an ntfs-3g vault such a file is copied again at every full
  comparison, a version each that changes nothing (measured on 0.56 and on round 0.56.1's code alike: one version at each of
  three full comparisons), and its versions give it a time up to 1 s later (that run's copy read back 0); a
  restore from them does the same (reasoned from the code, not run). A folder's time reads back the same way, by the source;
  what a full comparison then does with such a folder is not checked. ntfs3 reads such a time back floored to 100 ns and makes
  no version (the same run). A filesystem typed other than ntfs3, fuseblk, cifs or smb3 that
  keeps coarser times is not recognised: ext2 and ext4 made with 128-byte inodes keep whole seconds (measured in the test VM,
  2026-12-17; with 256-byte inodes ext2 and ext4 keep ns there, on the test VM's kernel). On such
  a vault a time differing below its unit is copied again at each full comparison, a version each that changes nothing, as on
  NTFS before 0.56.1 (by the code, not run); under Keep N Versions each such version pushes an older one out, so history
  shrinks to the last N full comparisons. An ntfs-3g mount made straight on an image file shows as `fuse` (its type run in
  the test VM) and is not recognised either, as in the name entries above: by the code every full comparison there makes a
  version holding every file as modified, as round 0.56 did on every NTFS vault (that result is not run).
- **Why:** the vault cannot hold the finer time, and every other route costs every vault, against "as light and as fast as
  possible" (2026-11-03): a probe of the unit, a write every batch, or a comparison at 100 ns on every vault, which would give
  every vault this limit; all for a change with no event inside 100 ns that keeps the size and the tail (the approved "A
  rewrite made while down that keeps size and mtime" is the same class). The time before 1970 on ntfs-3g: such times are likely rare
  (a judgment, not measured), a rule in the time compare for one driver's read-back would be a second rule beside the unit's, and
  the fix belongs in ntfs-3g (reported upstream as `tuxera/ntfs-3g#253`, posted on the user's answer of 2026-12-20, "yes post
  it").
- **Revisit when:** a vault goes on a filesystem with coarser times, or such a change is found missed; for the time before 1970,
  a vault goes on ntfs-3g with such files, or an ntfs-3g release reads such a time back floored, which would come from the report
  `tuxera/ntfs-3g#253` (https://github.com/tuxera/ntfs-3g/issues/253).
- **Approved:** chief's decision, 2026-12-15 (Q96 (a)); undo words: "probe the vault's time unit once a batch". The CIFS
  clause: chief's decision, 2026-12-17 (Q110 (a)); undo words: "take CIFS out of the time-unit table". The time before 1970 on
  ntfs-3g: chief's decision, 2026-12-17 (Q109 (a)); undo words: "on a fuseblk vault compare a time before 1970 at the second,
  toward zero".

### On ntfs-3g mounted without permissions, a mode or an owner is not kept

- **Kind:** known limitation.
- **What the operator sees:** on a vault on ntfs-3g mounted without `-o permissions` (its default), chown and chmod answer
  success and keep nothing (probed in the test VM, 2026-12-15: chmod, chown and `chown -h`), and every entry shows the mount's
  mode and owner, 0777 root:root (the test VM's runs of 2026-12-14 and 2026-12-15). So every full comparison makes a version
  with an attribute row for each entry whose mode or owner is not the mount's (run in the test VM on round 0.56.1's code,
  2026-12-17, with one such entry: three full comparisons, each a version holding that entry's attribute row alone): a link owned by a user other
  than root among them, which loses its owner (the test VM's run of 2026-12-14; ntfs3 keeps the owner). Under Keep N Versions
  each such version pushes an older one out, so history shrinks to the last N full comparisons. Versions give the mount's mode
  and owner, with no line (run in the same test: 0777 root:root in every version, no line naming a mode, an owner or
  permissions); so does a restore for every entry below the folder it restores into (reasoned from the code, not run), while a
  whole-job restore, run as root with a record it can read (reference line 151), gives its top folder the record's mode, owner and
  mtime, from a vault on ntfs-3g without `permissions` too (Task 10's; run in the test VM, 2026-12-17: 0750, the monitored
  root's owner and its mtime). The
  step: mount ntfs-3g with `-o permissions`, which keeps owners and modes, across a remount too (so the probe of 2026-12-15
  reported; its output is not kept here, and the remount is not run again); reference line 75 says so.
- **Why:** the fix is a mount option the operator sets; the other routes cost a write every batch (a probe once a batch on a
  fuseblk vault, a chmod in staging read back, to warn of it or to compare a mode and an owner only where the vault keeps
  them), against "as light and as fast as possible" (2026-11-03).
- **Revisit when:** a vault goes on ntfs-3g.
- **Approved:** the user's answer, 2026-12-15 (Q97 (a), "README line, no code (Recommended)"), whose text was
  "reverberator's recommendation: the README and the limitation entry say to mount ntfs-3g with `-o permissions`; no code,
  and nothing warns at run time."; it narrows their pick of 2026-11-09, "Accept: leave it out, warn (Recommended)", said of
  an entry the vault cannot hold, to leaving a mode and an owner that ntfs-3g without the option does not keep without the
  warning (the question said so).

### A vault on a CIFS share keeps no owners

- **Kind:** known limitation.
- **What the operator sees:** on a vault the mount table types cifs (or smb3, the same driver), the share keeps no owners, and without SMB3's POSIX extensions
  no modes either. Run in the test VM, 2026-12-20, on one Samba 4.22.11 share over SMB 3.1.1 (loopback, guest, `force user = root`,
  kernel 7.0.14), with a job whose monitored tree held files of modes 0600, 0644 and 0755 owned by 0, 1000 and 65534 (round 0.56.2's
  code, Task 19's session A): without unix extensions (mounted `nounix`, with `uid=1000,gid=1000,file_mode=0644,dir_mode=0755`)
  every entry shows the mount's mode and owner, and chmod and chown answer success and keep nothing, so every full comparison makes a
  version holding an attribute row for each entry whose mode or owner is not the mount's (three full comparisons, one such version each,
  of 8 rows; no line names a mode or an owner); with SMB3's POSIX extensions (Samba's `smb3 unix extensions = yes`, mounted `-o
  posix`) modes are kept and owners are not (chown answers `Invalid argument` as guest, as a Samba user, and with `noperm` or
  `cifsacl`; with `idsfromsid` it answers success and the new owner reads back from the client's cache alone, the server's file
  keeping its own), so every full comparison still makes such a version, of a row for each entry not owned by the owner the share
  shows (6 rows), and each copy of such an entry logs `Copied <file> to <copy> without all of its metadata: cp: failed to preserve
  ownership for '<...>': Invalid argument` (a WARNING), cp clearing the copy's group and other bits. Under Keep N Versions each such
  version pushes an older one out, so history shrinks to the last N full comparisons. A share takes no `trusted.*` attribute, with
  or without `posix` (`user.*` is taken), so the monitored root's own record is not kept: the first backup after each start of the
  daemon logs `[ERROR] ... Cannot keep the metadata of <monitored root> on <version>: [Errno 95] Operation not supported: '<version>'; the
  version keeps the record its folder holds, or with none a whole-job restore of it gives the top folder the version folder's own owner and times, and closes it to other users (mode 0700)`, and a whole-job restore then gives the
  top folder the version folder's own owner and times and, from round 0.56.7, mode 0700, with a WARNING (from that line, not run). Two mount options are needed for a first
  version at all: `nobrl`, as the vault database otherwise answers `database is locked` in each of the three journal modes tried (delete, wal and truncate), and `mfsymlinks`, as
  the vault's own links otherwise fail (`Operation not supported` without `posix`; with it, `Permission denied` once a folder of the
  name a link holds is there in the same folder, as for `current_version`); reference line 78 names them. A time is kept to 100 ns ("On
  a vault on NTFS or a CIFS share, a change inside one 100-ns unit is not found"). Not run: a server that keeps owners (Samba with the
  share's users mapped, or Windows' SID mapping), other servers' locking and links, and a mount option beyond those named.
- **Why:** the share cannot keep the owners, and without `posix` the modes; a code route (on a vault typed cifs, compare no owner,
  and no mode without `posix`) would need to know what the share keeps, a probe of the vault each batch, against "as light and as fast
  as possible" (2026-11-03), the same trade the user made for ntfs-3g without `permissions` (Q97 (a), "README line, no code").
- **Revisit when:** a vault goes on CIFS.
- **Approved:** chief's decision, 2026-12-20 (Q130 (a)); undo words: "on a vault typed cifs, compare no owner, and no mode without
  posix". As the user's Q97 (a) for ntfs-3g, it narrows their pick of 2026-11-09, "Accept: leave it out, warn (Recommended)", said of an
  entry the vault cannot hold, to leaving an owner (and, without `posix`, a mode) that a CIFS share does not keep without the warning.

### On an ntfs3 vault, or a pool with an ntfs3 disk at its place, a name holding a backslash that a version already holds keeps its last copy, and the versions before read it slashed

- **Kind:** known limitation.
- **What the operator sees:** on a vault the mount table types ntfs3, or a mergerfs pool with an ntfs3 disk at the job vault's
  place, mounted without `windows_names`, a name holding a backslash that a version already holds (backed up by 0.56 or before,
  or while the vault's disk was of another type) is kept as it is: its changes are left out with the line `NOT BACKED UP:
  <path>: a name in its path holds a backslash, ...` ("A name the vault's filesystem can't hold is left out") at each backup
  that meets them, and the job goes on (0.56 backed them up). Its delete is backed up, and so is its rename to a name with no
  backslash, or its folder's: the newest version then holds it under that name, or not at all. The vault's own links to it
  still read back slashed (the hand-over's forward link, an unfold's), so every version before the newest reads that entry as
  the slashed path: a dangling link, or another entry there (round 0.56's VM red R1, 3 of 3, for the link; the held name's
  change, delete and rename run in the container, with a stand-in that reads a link's backslash back as a slash; not run in
  the test VM). The step: rename or remove such names in the monitored tree (reference line 76). Such a name moved to another
  name holding a backslash, or renamed inside a held folder whose name holds one (`mv 'd\e/x' 'd\e/y'`), is in the newest
  version under neither name: the source's removal is backed up and the target left out with its line, as "A held name moved
  to a name the rules refuse is in the newest version under neither name" says of a pool (a file moved so, and a rename inside such
  a folder, run in the container with that stand-in; not run in the test VM); rename it, or that folder, to a name with
  no backslash to keep it. With `windows_names`, off a pool, such a name is the held reserved name of "A name the vault's
  filesystem can't hold is left out" (Q65 (iii), Q86), whose way out is reference line 64's (a backup with the option off), so
  the job going on holds without the option.
- **Why:** a stop protects nothing here: ntfs3 reads a link's backslash back as a slash whatever its options (probed, V-R1), so
  no option turned off for one start is a way out. Q66 (c)'s hard link at each hand-over would keep a file right in the version
  before, but it is a second path, for files alone (one link per such file per hand-over, not measured), while a folder stays
  wrong under every option; one rule and a reference line saying to rename or remove such names is the simpler route.
- **Revisit when:** a vault on ntfs3 holds such names.
- **Approved:** the user's answer, 2026-12-15 (Q98 (a), "The job goes on (Recommended)"), whose text was "A known limitation:
  the name's changes are left out with the line; the README says to rename or remove such names."; it goes against their Q66
  (d) pick of 2026-12-09 ("A plain line and the stop") for these names, as the question said. Such a name moved to another
  name holding a backslash, or renamed inside a held folder whose name holds one, in the newest version under neither name:
  chief's decision, 2026-12-15 (Q98 (a) read with Q102 (a)); undo words: "keep a held backslash name's source when its move's
  target is left out".

### On an ntfs3 vault a device node is left out, and a node a version already holds, or a monitored ntfs3 tree holds, reads 0:0 after a mount

- **Kind:** known limitation.
- **What the operator sees:** from round 0.56.2, on a vault the mount table types ntfs3, or a mergerfs pool with an ntfs3 disk at the job
  vault's place, a character or block device node whose number is not 0:0 is left out of every version with the line `NOT BACKED UP:
  <path>: the vault's filesystem (ntfs3) may be read under a kernel before Linux 7.1, whose ntfs3 does not read a device number back once it
  loads the node again; the vault keeps what it holds of it, and this version adds nothing of it` (on a pool `(ntfs3 on the pool's disk
  <disk>)`), on every kernel, once per backup that meets it (it has no row, so each full comparison meets it again), a backup whose only
  changes are such nodes makes no version, and the size estimate charges such a node nothing (reference line 23; run in the container against
  a stand-in that answers a FIFO's lstat as a node's, as mknod needs root there; the test VM's test V6, run in Task 19's session B on
  ce795e6's code under Linux 7.0.14: its ntfs-3g and ntfs3 cases 20 of 20 on the branch and failing on 0.56.1, its monitored ntfs3 case a
  pin). A batch whose mount table cannot be read has no such rule, as it has none of the name rules that read the table, and
  copies such a node (reasoned from the code, not run). A node at 0:0 is kept:
  an overlayfs whiteout is a real `c 0:0`, which reads back right. A node a version already holds (backed up by 0.56.1 or before, or while
  the vault's disk was of another type) stays as it is and reads 0:0 once the vault is mounted again, so a restore of it makes `c 0:0` or
  `b 0:0`, exit 0, with no line (V-LX2 (c), the test VM on Linux 7.0.14, 2026-12-19, on 0.56.1's code); a change of it is left out with
  the line. On the monitored side, a tree on ntfs3 reads its nodes 0:0 once that tree is mounted again, and they are backed up as they
  read, to any vault, with no line (V6's monitored case, run onto an ext4 vault in Task 19's session B: the nodes read 0:0 after the tree's
  remount, V0 holds them so and a restore gives them so; other vaults reasoned): the source's driver lost the number before any
  reader. A node can be made again by hand after a restore (`mknod`); a vault on ext4, XFS or f2fs, or on ntfs-3g with `permissions`
  (V-LX2 (b)), keeps device numbers. On ntfs-3g without `permissions` (its default, which keeps no mode or owner: "On ntfs-3g mounted
  without permissions, a mode or an owner is not kept") device nodes were not measured, and this rule does not cover it (fuseblk is no type
  of the rule).
- **Why:** ntfs3 writes a node's number into its `$LXDEV` attribute and, before Linux 7.1, cannot read it back once it loads the inode
  again: its lookup of `$LXDEV` asks with a length one byte too long (`sizeof("$$LXDEV") - 1`, in v7.0.14's `fs/ntfs3/xattr.c`), which
  bb82fe0872de ("fs/ntfs3: fix $LXDEV xattr lookup", first in Linux 7.1, not in 7.0.y) fixes. A version holding such a node would read as
  `c 0:0` after the vault's next mount and restore so with no line; left out, the line says so. The rule holds on every kernel: a vault
  written under a fixed kernel may be read under one without it, and a gate on the running kernel would judge the writer, not the reader.
  A monitored tree's nodes read 0:0 at the source, before any reader, so leaving them out would lose the node too.
- **Revisit when:** Linux 7.1 or later, which carries that fix, is the common kernel.
- **Approved:** chief's decision, 2026-12-20 (Q126 (a)), for the vault side, a node at 0:0 kept (chief's note: an overlayfs whiteout is a
  real `c 0:0`, which reads back right); the monitored half (no rule, a monitored ntfs3 tree's nodes backed up as they read): chief's
  decision left it to the main session, left out only where its own filesystem is ntfs3 by the mount table "or that half is dropped and
  the entry says so" (chief, 2026-12-20), and the main session's pick (2026-12-20) dropped it within that grant, as this entry says. Undo words: "leave device nodes on an ntfs3 vault as they are, with one
  README line that ntfs3 loses device numbers on a remount".

### A pool's folder counts as a disk only with mergerfs's branch marker

- **Kind:** known limitation.
- **What the operator sees:** from round 0.56.2 a mergerfs pool whose disks are folders of mounted disks, not their mount points
  (`/mnt/disk1/media:/mnt/disk2/media`), holds its jobs with `disk <folder> of pool <pool> is not mounted` (or `disks <folder>, <folder>
  of pool <pool> are not mounted`), as on 0.56.1, until each such folder carries mergerfs's branch marker (`touch
  <folder>/.mergerfs.branch`, or the attribute `user.mergerfs.branch` with any value or none, made while its disk is mounted; reference line
  77); a folder of the root filesystem, or one held by a bind mount of a root-filesystem folder, is never taken for a disk by its marker,
  while a branch that is itself the root of a bind mount counts as its own disk while it is mounted, marker or none (the bind mounts
  below, reference line 77). Marked, such a
  pool is judged at every look as a pool of mount points is (run in the test VM, 2026-12-20, V-A4 to V-A8: a vault on such a pool, a lazy
  unmount, a failed f2fs disk under a marked folder, the whole-job restore, and the user's Q72 (a) wait for a disk out of an inner pool's
  list, which ends when the disk is listed again or the pool is mounted again without it; each failed on 0.56.1 at the wait). A marker in
  the folder a disk leaves when it is out (its bare mount point, on another mounted disk), made, copied or written there (a `touch`, a
  copy, or a write through the pool that lands in it while the disk is out), is taken for the disk: the pool then writes to the disk
  beneath, hidden once the disk is back, and the marker stays, so each later outage reads as there too (run in the test VM, 2026-12-20, V-A9
  (i): a marker touched in such a folder on another mounted disk was taken for the disk, 7 of 10 files written through the pool landed in
  it, and they and the marker stayed there, out of the pool's view, once the disk was mounted again; a second outage read as there too; a
  step whose view of the pool was taken before the outage failed once with `was mounted again during this step`). A bind mount made then,
  over that folder, is taken for the disk too (its root is a mount root, judged as 0.56.1 judges it), stays on the folder beneath after the
  disk is mounted again, and the pool goes on writing there until the bind is undone (run in the test VM, 2026-12-19, V-A9 (ii), on 0.56.1's
  code, which judges a bind the same way: a file made through the pool landed on the folder beneath, not on the disk). Where the monitored
  tree holds the pool's root (the monitored folder is the pool's root, or the pool is mounted inside it), the marker file is an entry of the
  tree and is backed up with it (run in the test VM, 2026-12-20: V-A2's batch half, and V-A8), and a pool root emptied for a whole-job
  restore in place (reference line 137) loses it with the rest, after which the pool waits until it is marked again (reasoned, not run); the
  attribute never reaches a version, and neither form makes a version or an error line at a batch with nothing changed (run, V-A2's batch
  half). On a kernel before 6.8 a disk mounted again under a running step is not seen by that step, as for a disk at a mount point
  ("Kernels before 6.8 and the pool check"; reasoned from the code, not run).
- **Why:** nothing the kernel reports tells a folder of a disk from the mount point the disk leaves when it is out; only something stored
  on the disk can, and reverberator writing that itself would vouch for whatever is there; mergerfs's docs suggest locking a bare mount
  point (`chattr +i`, or mode 0000) so nothing lands in it, which reference line 77 names. Q118's design (round 0.56.2's spec section 9) reads
  mergerfs's own marker, on the folder, at every look, and stores nothing, so the daemon and the commands decide alike, a boot's first look
  included; design check A advised against the pool record first planned (a record of each folder branch's disk as first listed), which
  would fill an identity check from the thing it checks, is empty at a boot's first look, and would let a command with no record file
  decide otherwise than the daemon.
- **Revisit when:** mergerfs reports whether a branch is on its intended filesystem, or such a pool is met.
- **Approved:** chief's decision, 2026-12-17 (Q119 (a)); undo words: "do not count a marked folder as a disk: a pool of folder branches
  waits, as on 0.56.1". The bind sentence as run (V-A9 (ii)): chief's decision, 2026-12-20 (Q125 (a)); undo words: "also hold a pool
  whose bind branch's source is on the root filesystem's device". This entry replaces the deferred "The pool check judges each disk by
  the mount at its root" (deferred by chief's decision of 2026-12-15, Q103 (a)), fixed in round 0.56.2 by Q118 (a) (chief's decision,
  2026-12-17); its other residue is a clause of "Vault disks mounted outside fstab" (Q120 (a)).

### A full vault disk can stop its jobs until a person frees a little

- **Kind:** known limitation.
- **What the operator sees:** the disk that holds the vault database has some KB free and no more when a backup is finished. The backup fails with
  `database or disk is full`, and so does every attempt after it, until a person frees on that disk some 30 KiB plus up to about 6% of the vault
  database's size (reasoned: some 5 MiB for one of 800,000 entries, whose database is 84 MiB), and 100 to 200 bytes more for each file that backup
  added (more with long paths); the next attempt then goes on by itself. No version is lost. 0.56.3 and older releases need at least the vault
  database's own size there (some hundred KB for a few thousand files, 84 MiB for 800,000 entries).
  And once, at an upgrade from 0.56.2 or older: a vault's disk with no free space at all when 0.56.3 or later first opens a job's vault database that an older release made: the job's attempts fail with
  `database or disk is full: cannot open the vault database ...` until a few KB are free on that disk; then all goes on by itself. It can happen once, at the upgrade. 0.56.2 in that
  state prunes for its limits first and goes on, where a limit asks for a prune (reference line 31: keep some space free on the vault's disk).
- **Why:** the version's change list has its name by then, so the scan that follows the failure, or the next attempt's, keeps the version, and that attempt's first comparison
  lists the vault database anew from the vault. SQLite writes nothing without its journal beside the database (21 KiB at 3,000 entries, 105 at
  800,000), and the database grows by the rows of what the backup added and, where it grew over many backups, by a few percent of its size (run on a
  full tmpfs: one of 3.6 MiB grown over 20 backups went on with 256 KiB free and not with 192; one of 308 KiB after a backup that added 1,500 files
  with 256 KiB and not with 128, after 15,000 with 2 MiB and not with 1). A prune before the listing would not
  end it by itself: the backup that failed had already pruned for its limits (run), so it would have to take a version that Keep N or the size limit keeps.
  At the upgrade: 0.56.3 writes two small things into the vault database before its first prune (0.56.4 the first alone): a column for the room a sparse file's copy takes, and the number of the folder that holds the
  newest version's files. Doing without them until they can be written needs a second form of every statement that names them, about 12 lines, for one moment in a vault's life.
- **Revisit when:** a job meets it.
- **Approved:** the full disk as a backup ends: chief's decision, 2026-12-23 (Q157 (a)); undo words: "when a vault disk is full, drop the oldest version and go on". The one at the upgrade: chief's decision,
  2026-12-22 (Q136 (a)); undo words: "fix Q136 of round 0.56.3 instead".

### Versions made by 0.56.2 or older keep the sizes they were named with

- **Kind:** known limitation.
- **What the operator sees:** from 0.56.3 a file of 1 MiB or more counts the room its copy takes ("Size estimates leave out a version's own small blocks"). A version that an older release made, and that alone holds a
  large sparse file (one replaced or deleted since), still counts that file's length, as its change list's name does. So on a job near its size limit some of the oldest versions can still be
  pruned early after the upgrade, as they were before it. New versions are counted right, and it ends once the old ones are pruned.
- **Why:** each older version would have to be walked once to be counted again.
- **Revisit when:** a job loses versions to it.
- **Approved:** chief's decision, 2026-12-22 (Q137 (a), with the sentence in reference line 31); undo words: "fix Q137 of round 0.56.3 instead".

### A restore does not ask the disks of a pool that is itself a disk of the pool

- **Kind:** known limitation.
- **What the operator sees:** nothing. Before it writes, a restore asks on each disk of a mergerfs pool whether another user can change a folder on the way to it, and refuses where one can (reference line 142). Where one of
  those disks is a mergerfs pool of its own, or is mounted on a folder of another pool, it asks that pool's view alone: a folder that another user can change on one of that pool's disks is not told, and what a
  restore run as root writes there can go to another place. Restore into a folder off such a pool where other users have rights on its disks. 0.56.2 asks no disk at all.
- **Why:** it takes a pool built on a pool, and another user with rights on an inner disk; asking at every depth adds a part to each step of the restore.
- **Revisit when:** someone runs such a pool.
- **Approved:** chief's decision, 2026-12-22 (Q140 (a)); undo words: "fix Q140 of round 0.56.3 instead". The clause on a disk mounted on a folder of another pool: chief's decision,
  2026-12-22 (Q150 (a)); undo words: "close Q150's two states in 0.56.3".

### A restore knows the disks of a pool by their names alone, and one that 0.56.2 began names none

- **Kind:** known limitation.
- **What the operator sees:** nothing. A folder restore onto a mergerfs pool notes in its marker the disks it began on, by their names in the pool's list; run again, or accepted, it refuses any other disk that holds something at the
  restore's place (reference line 148). Two states get past that, and files that such a disk holds at the restore's place are then replaced by the version's, with no word:
  - a restore that 0.56.2 or an older release left unfinished names no disks, so each counts as one it began on, as on 0.56.2: a disk that was out then and came back before the restore is run again with 0.56.3
    is not refused, but where other users can write in its part and it holds something;
  - another disk mounted, between a stopped restore and its run again, under the name of one the restore began on; so too a disk that was out as the restore began where nothing told so (an unmarked folder of
    another mounted disk: reference line 150) and is mounted there again since.

  Before you run such a restore again, look that the pool's disks are the ones it began on; or restore into a new folder.
- **Why:** nothing 0.56.2 wrote tells the disks, and refusing every restore it left would stop the sound ones. No number that a filesystem gives is known to stay the same over a reboot on every type a pool can hold
  (from memory, not run), and swapping two disks under one name in the middle of a restore is an act of the operator's own.
- **Revisit when:** it is reported.
- **Approved:** chief's decision, 2026-12-22 (Q142 (a) and Q143 (a)); undo words: "fix Q142 of round 0.56.3 instead", "fix Q143 of round 0.56.3 instead". The clause on a disk that was out
  as the restore began: chief's decision, 2026-12-22 (Q150 (a)); undo words: "close Q150's two states in 0.56.3".

### A second pool over the same disks can go by a restored folder's old mode for up to a second

- **Kind:** known limitation.
- **What the operator sees:** nothing. A restore makes its folder private (mode 0700) before it copies, and refreshes what its own mergerfs pool knows of it. A second pool mounted over one of the same disks remembers the mode it
  saw last for its cache time (1 second by default), so a user who could write in that folder before the restore began can, for that second and through that second pool, still change what is in it.
  Reasoned from mergerfs's source, not run; 0.56.2 has it too.
- **Why:** it takes two pools over the same disks, a folder others could write in, and a race of one second; closing it means finding every other pool and asking each.
- **Revisit when:** someone meets it, or runs such pools with folders others can write in.
- **Approved:** chief's decision, 2026-12-22 (Q146 (a)); undo words: "fix Q146 of round 0.56.3 instead".

### A job whose monitored folder is replaced by a link backs up what the link leads to

- **Kind:** known limitation.
- **What the operator sees:** where a folder on a job's path is replaced by a link, the daemon backs up what the link leads to (but for one whose real path is the job's own vault, in it or above it, which it waits out), a running daemon within a minute or two, a stopped one at its next start; so too where such a link is then
  pointed elsewhere. The next version shows the old files as deleted (the older versions keep them). A running daemon logs `The monitored folder <path> is no longer the folder its watch was set on (another device and inode): watching the folder at that path once it is ready`, or
  `Watch root disappeared for <path>; waiting for filesystem recovery`. The row keeps the path as you wrote it. A job whose path goes through a link of your own goes by the folder it led to as the daemon started, and each start follows it anew. Where another user can change such a link,
  each start logs `Warning: Rule <job> has Path Monitoring <path>, where the link <link> is another user's, or lies in a folder another user can change: the job goes by what it leads to, now <folder>`. Write a job's path without `..`: one with it, behind such a link, is backed up from where the link led as the daemon started, but no command finds the job. Without it, the path in the row is then the job's path: its change lists
  name the files by it, and `history` and `restore` find the job by it, or by `--job <job>`. They do not find it by the folder's real path, nor by a relative path typed inside the folder, which stands for the real path. A restore in place refuses the job (`Not restoring in place: on the
  way of <job>'s path, the link <link> is another user's, or lies in a folder another user can change; ...`). A link to another filesystem than the one the row's Monitoring File System Signature names is not followed: the job waits, with its alert, until that cell is set to `auto` and reverberator is restarted; so for a link of your own too. An `auto` there stays `auto` while another user can change a link on the path: each start then takes the signature of where the link leads.
  Such a folder can be replaced, and such a link pointed elsewhere, by root, by the owner of the folder it lies in and by whoever can write there (in a sticky folder, as `/tmp` is, by the owner of the entry, not by all who can write): only a job on a path that another user can change
  meets this with no doing of yours. Keep the vault of such a job closed (reference line 27). After any of these lines, look where the job's path leads (`readlink -f <path>`): where that is not the folder you mean, remove the link (`rm <link>`), give your folder its name back (`mv -T <folder> <link>`),
  see that the path in the job's row is right, and start the daemon again. The destination of a restore is asked the same of each link on it, as it is typed, and so is a PATH that leads to a job's folder through a link; a PATH below the path in a job's row is not, as that path is yours.
- **Why:** the daemon cannot tell which of the two folders you mean: a link left there on purpose, as after the data was moved to another disk, looks just like one put there by mistake.
- **Revisit when:** a job meets it.
- **Approved:** chief's decision, 2026-12-23 (Q158 (a)); undo words: "a turned link on a job's path must stop the job".

### The vault put in the place of the folder it backs up is not always seen

- **Kind:** known limitation.
- **What the operator sees:** the monitored folder is lost, and the job's folder in the vault, or a version in it (`current_version`, say), is put in its place, to have the files back at once: by a link to it, which the job sees and waits out; by a link to its place on one disk of the vault's mergerfs pool, or, off a pool, by `mount --bind`, which it does not see. It then backs the vault up
  into itself: the vault grows, and with Keep N versions or a size limit the versions that held the folder are pruned for the new ones. Never put the vault in the folder's place: restore the folder. Where it was done, stop the daemon at once, take the link or the mount away, restore the folder from the last version made before it (`--version N`), and
  start the daemon again. A Monitoring File System Signature in the row, as `auto` fills it in at the first start, holds the job back where the vault is on another filesystem than the folder was. (Run on a real mergerfs pool in the test VM, 2026-12-24, the link to one disk; a bind mount of the pool's folder waited there. The bind mount off a pool is
  reasoned, not run. 0.56.3 does the same by its code.)
- **Why:** the job goes by the real paths, and these have another one.
- **Revisit when:** someone meets it.
- **Approved:** chief's decision, 2026-12-23 (Q168 (a)); undo words: "catch a vault mounted over its own folder".

### A job whose own folder in the vault is a link into the folder it backs up waits, also where its skip list leaves that place out

- **Kind:** known limitation.
- **What the operator sees:** the job's folder in the vault (`<Vault Path>/<job>`) is a link to a place inside the monitored folder, and the skip list leaves that place out. 0.56.3 backed such a job up; from 0.56.4 on it waits, with its `FAILED: waiting` line after 15 minutes and each hour, and nothing is backed up. Stop the daemon, move the job's folder out of the
  monitored folder, point the link at its new place, and start the daemon again. (Run in the container on both releases, 2026-12-23.)
- **Why:** the daemon asks where the folders lie before it reads the skip list, and without the pattern such a job backs its vault up into itself (0.56.3: 3,108 entries in 14 s).
- **Revisit when:** someone has such a job.
- **Approved:** chief's decision, 2026-12-24 (Q169 (a)); undo words: "let such a job through when its skip list covers the place".

### A vault copied without its times shows its oldest kept version by the time of the copy

- **Kind:** known limitation.
- **What the operator sees:** of a vault that was copied without its times (`cp -r`), once the versions older than the newest one at the copy are pruned, or where the vault had one version alone, `history` shows that version with the time of the
  copy and `(begun <time>)` with the right one, and `--at` with a time between the two is refused. Way out: `--version N`; copy a vault with its times (`cp -a`, `rsync -a`). It goes with that version.
- **Why:** a version's time is its change list's, believed only where it lies between the version's own folder and the next one's, and where the same is so of the newest one before it whose list is not empty. Beside the oldest one kept nothing is left that says the copy's time is wrong.
- **Revisit when:** someone meets it.
- **Approved:** chief's decision, 2026-12-26; undo words: "the folder's name says the time of a vault's one version", "the oldest version always reads by its folder's name".

### A version made before 0.56.5, while its job went by another path, is read by the path of today

- **Kind:** known limitation.
- **What the operator sees:** the path in a job's row was edited, say from `/srv` to `/srv/data`, or back. Of a version that 0.56.4 or an older release made before that, `history` of a folder says that what changed cannot be told, or, where every name in its change list lies inside today's path, leaves the version out or lists it with another folder's changes. It can leave out every version but the oldest, which
  a restore with no `--version` then takes without asking (`The one version that differs: ...`). A restore from such a version can give another folder's files: `/srv/data/sub` of it is what was `/srv/sub`. It says that they may be another folder's (`V1 was made while the job went by another path: ...`), but only where a name in the version's change list lies
  outside today's path: so never after a change to a folder above the old one, and never of a job's first version. The files of the path typed are at their place below the old one, which `--job` reaches: `--job NAME data/sub` after a change from `/srv` to `/srv/data`, `--job NAME sub` after the reverse. Versions made by 0.56.5 or a later release are told right, whatever the path is changed to, but one whose change list is damaged, or is an empty file made by hand as a refusal's step has it: history reads it by today's path, and a restore from it says that the list does not tell under which path it was made. So does a restore of one whose list cannot be read, of which history says that.
- **Why:** a version holds places below its job's path, its change list names whole paths, and an older release wrote nowhere which path that was. Telling it from the files and the list together was built and dropped: on random jobs it was wrong for 7 of 5,615 such versions, but for 106 of 1,051 where two versions were kept and 105 of 561 where one was, each a line that names a wrong folder or none (run). Such versions go by themselves as the job's are pruned.
- **Revisit when:** somebody meets it.
- **Approved:** chief's decision, 2026-12-24 (Q183 (a)); undo words: "guess the path for older versions too".

### A default ACL on the folder restored into stays on what is restored below it

- **Kind:** known limitation.
- **What the operator sees:** the folder a restore goes into has a default ACL (`setfacl -d`): its entries are taken on by the files and folders made below it, and stay on them beside the version's own owner and mode, so a user the ACL
  names keeps rights the version did not give (run in the container, off a pool; on a pool the ACL can be on one disk's folder alone). 0.56.2 does the same. Where that is not wanted, take the default ACL off before the restore: `setfacl -k <folder>` (`-b` would take the folder's own access ACL too), noting it first with `getfacl` where it is to be set again after.
- **Why:** it is what a default ACL is for, and a copy made there with `cp -a` takes the entries on too. Taking it off what is restored would undo one that an administrator set on purpose; on a pool it would also take a look at each restored entry, as a disk's folder can be made while the restore copies.
- **Revisit when:** someone finds a user with rights that a restore gave through one.
- **Approved:** chief's decision, 2026-12-23 (Q153 (a)); undo words: "a restore must take a folder's default ACL off what it restores".

### Two names that differ in case alone, restored onto a filesystem that does not tell them apart

- **Kind:** known limitation.
- **What the operator sees:** a folder holding two such names (`Makefile` and `makefile`) is restored onto exFAT, FAT or a Windows share, which can hold only one of them. The restore names the second,
  `FAILED <path>: ... appeared while restoring; left untouched; restore that entry alone into another folder`, and finishes without it, exit 1. Two folders whose names differ so become one, with the files of both and the owner and mode of one of them.
  A restore run again, after a stop or a failure, puts the second file over the first with no word: onto such a filesystem, rather than run it again, restore into an empty folder again, or onto a filesystem that tells
  upper case from lower. Up to 0.56.3 every such restore did so, exit 0. The vault holds both all the while. (Run on exFAT and on a Samba share in the test VM, 2026-12-23.)
- **Why:** a run again replaces what the run before left, and cannot tell that from the other name without listing the folder for each entry it replaces.
- **Revisit when:** someone meets it.
- **Approved:** chief's decision, 2026-12-23 (Q154 (a)); undo words: "a restore run again must name both files of such a pair"; widened from a stopped restore to any run again: chief's decision, 2026-12-23 (Q162 (a)); undo words: "a restore run again must not put one name over another". The owner and mode of one of two such folders: chief's decision, 2026-12-24 (Q180 (a)); undo words: "refuse the second folder".

### A read-only file restored onto a mergerfs pool with a Windows share among its disks comes out hidden and writable

- **Kind:** known limitation.
- **What the operator sees:** a file that nobody may write (mode 0444, as git's objects have), restored alone or with its folder onto a mergerfs pool, lands on a disk of the pool that is an SMB share: its contents are right, but it is hidden and no longer
  read-only there, exit 0, with no line. (Run on a pool with a Samba share in the test VM, 2026-12-24; in 0.56.3 only a file restored alone meets it: read, not run.) Way out: restore into a folder off that pool, on the share itself too, where the file keeps its mode; or set the attributes on the share.
  Restored alone onto the share itself, such a file can, in two rare moments, replace with no line a file that another machine made there while it copied: one whose name differs in case alone, where a program on this machine lists the folder just as the copy ends, or one of any name made in the few milliseconds of the last step
  (read in the kernel's source; the outcome run on a stand-in). Restore such a file into a folder where no other machine writes. 0.56.4 leaves that file and says so, but there every read-only file restored alone comes out hidden and writable.
- **Why:** on a pool a copy goes in place by a hard link, and its hidden name is removed after, as a rename there takes the name off every other disk, and so the files of a disk that comes back while the restore runs. The server refuses to remove a read-only name, so the client takes the read-only attribute off, sets the
  hidden one and removes it then; both names are one file, which keeps the change (read from the client's and Samba's source). Making each read-only copy writable before its link, and read-only again after it, would be two more calls for each such file on every pool. Off a pool such a file restored alone, and no other, goes in place by a rename that refuses a taken name, so that it has one name all the while; a share's client asks its server to replace all the same, so there the refusal is this machine's knowledge alone.
- **Revisit when:** somebody has such a pool, or loses a file on a share so.
- **Approved:** chief's decision, 2026-12-24 (Q172 (a)); undo words: "restore read-only files right on a pool with a share". The two moments on a share itself: chief's decision, 2026-12-24 (Q182 (a)); undo words: "leave a lone read-only file on a share as in 0.56.4".

### A job can wait for a pool that another user's mount hides or stands in for

- **Kind:** known limitation.
- **What the operator sees:** a job backs nothing up, with a `FAILED: waiting` line that names the mount, for as long as a user who can mount inside its monitored folder keeps one of three mounts there: one of a pool's type that gives no
  list of its disks (`the disks of pool <pool> cannot be listed: <error>`), one over root's own pool, or one that lists a disk that is not there (run in the container on the running backuper; 0.56.2 too). A user's mount that root
  cannot look at is left out (reference line 82). Unmount it, or leave its folder out by the job's skip list and restart reverberator.
- **Why:** whatever such a mount is asked, that user answers. Going on where it gives no list was tried: over root's own pool the next version then records every file of that pool as deleted, with no line (run). A job waits as a whole.
- **Revisit when:** a job meets it.
- **Approved:** chief's decision, 2026-12-23 (Q159 (a)); undo words: "another user's mount must never hold a job".

### A cut backup with a part of its folder on a disk out at the daemon's first look is finished without that part

- **Kind:** known limitation.
- **What the operator sees:** on a mergerfs pool a version's folder can have a part on each disk. A backup is cut part way, and at the daemon's next start one of the disks with a part of its folder is out of the pool's list
  and in no record ("A disk already out of a pool's list when the daemon first looks is not seen"). The part that shows is taken for the whole and finished. Where the part that is out holds files that had not changed since the version before, one WARNING counts them
  (`<n> entries of <version>, <the first> the first, are gone from <job vault>, or on a disk out of the pool's list: ...`), and the version is whole, as those files are copied again; but the
  versions before it lack them for good, also once the disk is listed again, as its part then belongs to the finished version. Where it holds only new copies of files that the cut backup had changed, no line comes, and no older version lacks anything (run on a real pool in the test VM, 2026-12-25).
  Either way that part still holds the old copy of each file that was copied again, and the pool shows the copy of the disk listed first (mergerfs's default search policy): where that disk
  comes first, a file that changed meanwhile reads as it was at the cut backup, in that version and those after it, with no line, until it changes again (run on that pool too: listed last, it reads as it is now). Where a file or a folder that is on that disk alone is one the version before leads to by a link
  of its own (any at the top of the tree, and deeper where a file beside it changed since, as `d/sub` and `d/sub.txt` after a change of `d/x.txt`), every
  attempt fails after that WARNING
  until the disk is listed again (`<its place in the version before> forwards to <its place in the cut one>, which is not there. If a disk is missing, it comes back at the next attempt; ...`), and nothing is lost: list the disk, and do not remove
  the link that line speaks of. (Run in the container on the tests' stand-in pool, a backup cut at seven places of its replay; on a real pool only what is said so above.)
- **Why:** the scan makes the version before ready for the roll-forward before anything asks whether the cut folder is whole. The look that the roll-forward makes would tell it there, but not on which
  disk the part is: the job would then wait for a disk it cannot name, and a way out for one that is gone for good has to come with it.
- **Revisit when:** it is met, or a vault goes on a pool.
- **Approved:** chief's decision, 2026-12-24 (Q177 (a)); undo words: "stop the job until every disk is listed".

### Files taken out of the newest version by hand while the daemon runs are told at its next start

- **Kind:** known limitation.
- **What the operator sees:** off a mergerfs pool, files or folders removed by hand, or by another program, from inside the newest version while the daemon runs: no comparison
  of the whole tree says so, and each version made until the daemon's next start lacks them, but for what changes in the monitored folder meanwhile, which is copied as ever. That start, or the attempt
  after a failed one, tells the loss in one WARNING, and the next backup copies what is missing (run in the container). A file put into the newest version by hand stays there as long. Way out: restart
  the daemon after a change made by hand in the newest version. What goes in another way is told as before: a cut backup's folder, a disk of the vault's pool, another filesystem in the vault's place.
  What the server of a share or of NFS loses behind its one mount (a disk of a pool of its own gone, or a restored copy in the disk's place) is told at the next start too, as what a hand took out.
- **Why:** 0.56.4 looked before each comparison, which reads every folder of the newest version at each full comparison interval: 7 to 8.5 s for 100,000 from a cold disk (run in the test VM, 2026-12-24, one f2fs
  disk), minutes for a very large tree on a hard disk (reasoned, not run). Between two looks only a hand inside the vault, or a file server behind its one mount, can have taken anything out. 0.56.3 never looked for files.
- **Revisit when:** files taken out so were missed.
- **Approved:** chief's decision, 2026-12-24 (Q175 (a)); undo words: "look at each comparison". The sentence on the server of a share or of NFS: chief's decision, 2026-12-24 (Q181 (a)); undo words: "look at each comparison on a network filesystem".

### A mergerfs pool that another user mounted is not asked disk by disk

- **Kind:** known limitation.
- **What the operator sees:** the monitored folder is on, or holds, a mergerfs pool that a user other than root or the daemon's own mounted. reverberator backs it up and waits for its disks as for any pool, but where one of its
  disks cannot read a folder, what only that disk holds there is recorded as deleted in the new version, with no line, and Keep N Versions or a size limit can later remove its last copies, as on every pool before round 0.56.6. Where the vault
  itself is on such a pool and one of its disks cannot read a folder, a backup that changes or deletes something in it can leave older versions without what that disk holds there, for good, with no line. Way out:
  mount the pool as root (an fstab line does).
- **Why:** which disks to ask is the pool's own word, so the word of whoever serves it, and it is taken from root and the daemon's user alone.
- **Revisit when:** a pool that is backed up has to be another user's.
- **Approved:** chief's decision, 2026-12-25; undo words: "ask such a pool's disks too, and trust the list". For this one case it goes against the user's words of 2026-10-23, "neither side's gap is ever recorded as deletions or acted
  on", which they are told. For the vault: chief's decision, 2026-12-26; undo words: "ask such a pool's disks too, and trust the list"; it goes against the same words.

### A disk of the vault's pool that cannot read a folder stops the job's backups

- **Kind:** known limitation.
- **What the operator sees:** the vault is on a mergerfs pool, and one of the pool's disks cannot read a folder of the vault that a backup needs (the newest version's own folder where something changes, the staging folder and the
  job's own folder at every start). The job then makes no backup at all, of its other folders neither: each attempt says FAILED, names the disk and the folder, and is tried again. It goes on by itself once the disk reads the folder
  again, or after the disk is taken out of the pool for good. A folder of the vault that no change reaches stops nothing.
- **Why:** what such a disk holds is in the versions, and to go on without it is to record it as gone: until 0.56.6 the backup went on, and older versions could lose what that disk held.
- **Revisit when:** a pool has to run for long with such a disk; backing up the other folders meanwhile wants a design of its own.
- **Approved:** chief's decision, 2026-12-26; undo words: "back up the other folders meanwhile".

### Two mergerfs pools without a name are not told apart

- **Kind:** known limitation.
- **What the operator sees:** a mergerfs pool mounted with no `fsname=` names itself by the list of its disks, so a File System Signature filled in from `auto` was that list, and each change of the disks held the job up. From 0.56.7
  the cell gets `mergerfs`, which every pool answers to: another pool mounted in the place of the one that is meant is taken for it. A bare mount folder is still told. Way out: give the pool a name of its own (`fsname=` in its mount
  options), then set the cell to `auto` once and restart reverberator.
- **Why:** such a pool has nothing else to be known by that stays when its disks change.
- **Revisit when:** somebody swaps two such pools at one place.
- **Approved:** chief's decision, 2026-12-26; undo words: "the list of the disks stays in the row".

### A mergerfs pool that has another mergerfs pool as one of its branches

- **Kind:** deferred.
- **What the operator sees:** the disks of such an inner pool are asked as the outer pool's own are, so one that cannot read a folder loses nothing (reference line 89). But one that is not mounted at
  all is not waited for, and a FAT one that is pulled while it stays mounted is not looked for, though FAT then lists a folder that it cannot read as an empty one: what only that disk holds is
  recorded as deleted in the new version, with no line, and Keep N Versions or a size limit can later remove its last copies. Where the vault is on such a pool, a backup that changes or deletes
  something in a folder of the newest version can leave older versions without what that disk holds there, for good, and a restore ends with exit 0 without it. And as reverberator starts to watch, or
  a folder is moved in, the inner pool's disks are not asked for the folders that the pool did not show: changes in one of those wait for the next start. Until this is mended, list the disks
  themselves as the outer pool's branches.
- **Why:** to wait for such a disk as for one of the outer pool's would stop, for good, each job that is backed up today from a pool over a pool of folders without mergerfs's branch marker (reference line 77).
- **Revisit when:** the release after 0.56.8: a pool's state takes in the pools below it, and the release says who has to set the marker first.

### history and restore --at while a disk of the vault's pool cannot list a folder

- **Kind:** known limitation.
- **What the operator sees:** a vault on a mergerfs pool, one of whose disks cannot read a folder of a version. `history` of a path in that folder can show versions that did not hold it, says `cannot be read in the vault` where
  the path was deleted, and can show a `deleted` row for a path that was never deleted, with a warning that what the version holds cannot be read, exit 1. `restore --at` can then pick such a version and fail (`FAILED <path>: unreadable in the vault`), exit 1, though an older
  version holds a copy: name that one with `--version`.
- **Why:** reverberator cannot tell whether that disk holds the path, so it does not take it for absent, which would hand out an older copy with no word. The version's own change list could say that the path was
  deleted.
- **Revisit when:** it misleads somebody.
- **Approved:** chief's decision, 2026-12-27; undo words: "ask the version's change list whether the path was deleted".

### A FAT disk on a mapped or loop device, or a card in a reader, pulled without an unmount, reads as emptied

- **Kind:** deferred.
- **What the operator sees:** a FAT disk on a mapped or loop device, an encrypted stick or one under LVM say, mounted at or inside the monitored folder, is pulled while it stays mounted. FAT then lists a folder that it
  cannot read as an empty one, and the mapped device can stay when the stick under it is gone, so nothing says that it is: what the stick held is recorded as deleted, and Keep N Versions or a size limit can later remove
  its last copies. The same for a FAT disk on any device where there is no /sys/dev/block, as in a container without it, and for an SD card pulled out of a card reader that stays plugged in, as the reader keeps its device's entry (reasoned, not run). Until this is mended, unmount such a disk before pulling it.
- **Why:** a disk is taken for gone once /sys/dev/block has no entry for its device, and a mapped or loop device has its own entry, which the pull can leave (reckoned from how these devices behave; not run).
- **Revisit when:** the release after 0.56.8.

### What one disk of a mergerfs pool does not list at the moment something is new waits for the next comparison

- **Kind:** known limitation.
- **What the operator sees:** the monitored folder is on a mergerfs pool, or has one inside it, and one of its disks fails a read just as reverberator meets something new. (a) A file or folder that no version holds yet, which
  a comparison did not get from the pool: no line says so, and it is in no version until it changes, or until the next comparison of its folder (each start makes one of the whole tree, and each Full Comparison Interval).
  (b) A folder just made (`mkdir -p`, `cp -r`, an archive unpacked) whose own subfolder the look at its event did not get: that subfolder is not watched until the next start: a change in it waits for that, or for a comparison of the whole tree,
  and a file moved into it is recorded as deleted where it was. Nothing that a version holds is taken for deleted by the read that failed, and a folder that was there before the start, or that is moved in, is asked of each disk
  (reference line 89). Way out: after a read error of a disk of the pool, restart reverberator once the disk reads again.
- **Why:** mergerfs gives no error, so only a question to each disk tells. A comparison asks it only about what it did not find again, which costs nothing where nothing went; of a folder just made it would cost a look at each disk for each
  (0.15 to 0.25 ms a folder on 20 disks, measured on a stand-in pool), for a read that has to fail in that very moment.
- **Revisit when:** somebody meets it.
- **Approved:** chief's decision, 2026-12-27; undo words: "ask each disk about each new folder".

### A symlink like the vault's own that a version before 0.56.7 holds

- **Kind:** known limitation.
- **What the operator sees:** from 0.56.7 a symlink of the monitored folder that has the form of the vault's own links (`../V7--<time>/x`, as an old version copied with `cp -a` holds them) is kept
  with `./` before it. The versions made before the update hold it as it is. Where its text is exactly its own path in a version after the one that holds it, it is taken for the vault's own: a restore of
  a folder it is in says `FAILED <path>: not in V<k>: ...` for it, exit 1, at every try, and leaves the folder private until `--accept`; every other such link comes back, one whose own text had `./` before
  that form with one `./` less. The first backup after the update keeps those of the newest version anew. The older versions go in time as any do.
- **Why:** nothing in those versions tells such a link from the vault's own, and versions are not rewritten.
- **Revisit when:** such a version has to be kept for good.
- **Approved:** chief's decision, 2026-12-25 (Q210 (a)); undo words: "leave it as it is, the failing restore as a known limitation".

### A vault that lies in the monitored folder has its forward links copied once more by the first backup of 0.56.7

- **Kind:** known limitation.
- **What the operator sees:** a vault, or a copy of one, that lies inside the monitored folder: the first backup after the update copies each of its links that has the form of the vault's own links (its forward links) once more (up to
  0.56.7 a `cp` each; from 0.56.8 reverberator makes the link), and that version's change list has a `modify` for each. Its files, and its other links, are not copied again.
- **Why:** each of those is kept with `./` before it from then on, so that none can be taken for this vault's own.
- **Revisit when:** such a vault has so many links that this first backup takes too long.
- **Approved:** chief's decision, 2026-12-25 (Q210 (a)); undo words: "leave it as it is, the failing restore as a known limitation".

### A vault that lies in the monitored folder, copied out of a version by hand, has ./ before its forward links

- **Kind:** known limitation.
- **What the operator sees:** a version holds those links of a vault inside the monitored folder that have the form of the vault's own links (its forward links) with `./` before each. Copied out by hand (`cp -a`), that vault browses as before, but
  reverberator reading the copy as a vault takes those links for the user's: its older versions read short. `reverberator restore` gives the vault back as it was.
- **Why:** `cp` copies a link's text as it is.
- **Revisit when:** someone needs such a copy read without a restore.
- **Approved:** chief's decision, 2026-12-25 (Q210 (a)); undo words: "leave it as it is, the failing restore as a known limitation".

### A disk on a pool's disk inside the monitored folder, mounted again with its old mount id, can have folders with no watch

- **Kind:** known limitation.
- **What the operator sees:** the monitored folder is on a mergerfs pool, and a disk is mounted under one of the pool's disks below it. It is unmounted and mounted again before the watcher takes the table, and the
  kernel gives the new mount the id the old one had: folders below the disk's top can have no watch until the next start, so a change in them is in no version until then, or until the next comparison of the whole tree (a
  Full Comparison Interval makes one). A backup that ran meanwhile compares the disk once. Way out: restart reverberator. (Read from the code, not run.)
- **Why:** off a pool the disk's watches go with it, which tells that it went. Here the watch on the path the pool shows is the pool's own, which stays.
- **Revisit when:** it is seen once.
- **Approved:** chief's decision, 2026-12-27; undo words: "mend the remount case".

### What was written beside a pool's inner disk that /etc/fstab does not name waits for the next full comparison once the disk is retired

- **Kind:** known limitation.
- **What the operator sees:** the monitored folder is on a mergerfs pool, and a disk is mounted at a folder below one of the pool's disks by hand, by a mount unit or by zfs, with no line for it in /etc/fstab. It is
  out, and a program writes into its folder: the pool puts the file on another disk. The backup says `NOT BACKED UP` for that folder. Once the disk is mounted again, the next backup takes the file. But where the disk stays away and is
  retired, its empty folder removed or given files of its own, as that line says, the file is in no version, and the disk's own files stay in the new ones, until the whole tree is compared: at the next start, or by the job's Full
  Comparison Interval (all run in the container on the tests' stand-in pool, 2026-12-27). Way out: restart reverberator once the disk is retired; a line for the disk in /etc/fstab ends it, as such a folder is compared by itself, right after
  the backup that finds the line gone.
- **Why:** nothing but fstab tells a disk that is only out from one that a person took away for good. With the folder compared by itself for every disk, one file written into the bare folder had the disk's own files
  recorded as deleted while it was out (run).
- **Revisit when:** somebody meets it.
- **Approved:** chief's decision, 2026-12-26; undo words: "a full comparison of the job once such a disk is back". What was asked then said that the file waits once the disk is mounted again too, which does not happen: narrowed, chief's decision, 2026-12-27.

### An idle job does not wait for a failed disk that holds its own folder in the vault alone

- **Kind:** known limitation.
- **What the operator sees:** a disk of its own is mounted at a job's folder in the vault (<Vault Path>/<Job Name>), and it fails while no backup of the job runs: the job holds its database on it, so a plain `umount` answers
  `target is busy` until the job's next backup, which waits for the disk and holds nothing on it then. Way out: change a file in the monitored folder, or stop reverberator.
- **Why:** an idle job looks at the disk of its Vault Path, not at one below it; a look at the job's folder would read the mount table at every poll of every job.
- **Revisit when:** somebody has a disk mounted at a job's own folder in the vault.
- **Approved:** chief's decision, 2026-12-27; undo words: "look each time".

### A set in a Skip List File with a backslash, a slash or a class in it is not read as git reads it

- **Kind:** known limitation.
- **What the operator sees:** such a set fits other names than it does to git, so an entry that git would leave out is backed up, or one that git would keep is left out: `*` and then `![[:digit:]]*` does not
  keep the files whose names begin with a digit, `[a\]b]` leaves out a file named `ab]` and none named `a`, and `[a/b]` leaves out neither `a` nor `b`. With a pathspec older than 1.1 a `[` that nothing closes stands for itself (`photos[2019` leaves out an entry of that name), where git passes the line over. Way out: write the characters themselves or a range, such as `[0-9]`. (Run in the
  container beside git 2.47.3, on pathspec 0.12.1 and 1.1.1, 2026-12-26.)
- **Why:** pathspec reads such a set its own way, as in every release. To read it as git does takes a reader of sets of our own, with the 12 classes, for a kind of set that a skip list hardly holds: it belongs in pathspec.
- **Revisit when:** someone's list holds such a set, or pathspec reads them as git does.
- **Approved:** chief's decision, 2026-12-26; undo words: "read such sets as git does".

### A program that writes on into a file whose name is gone holds its job's backups back

- **Kind:** deferred.
- **What the operator sees:** a file of the monitored folder is deleted while a program has it open, a log taken away from under its writer, say, and the program writes on: each write counts as a change at the name that is gone, so the folder
  does not come to rest, and the change of any other file waits with it, up to the job's Maximum snapshot interval (a day by default), for as long as the program writes more often than the Minium one. (Run on XFS and on a mergerfs pool,
  2026-12-25: with a write each 0.3 s another file's change was in no version for the 30 s of the run, and 1.2 s after the last write it was there.) Way out: have the program open its file anew (a signal, or a restart of it), or leave that
  file's name out by the skip list, as such a file holds nothing back.
- **Why:** the kernel can leave such events out (`IN_EXCL_UNLINK`), but then hides the changes of a file that is still there under another name as well (run). Idea: a write to a path that is no longer there counts as nothing.
- **Revisit when:** the release after 0.56.8.

### A disk of the monitored pool that fails while a first version copies its files

- **Kind:** deferred.
- **What the operator sees:** the monitored folder is on a mergerfs pool, and one of its disks stops answering between the moment a first version lists its files and the moment it copies them. The pool then answers that nothing is there, so such a
  file counts as one that was deleted meanwhile: it is not in the version, and the only line, if any, says that its source no longer exists (run on a stand-in pool; so in the releases before, by their code). In a later version such a file is told of, and one that a version holds already stays, but where a
  folder is renamed in the batch in whose middle the disk fails, after the disks were asked: that version can lack it under either name, with no line naming it (run on a stand-in pool). The versions before keep it. Once the disk can be read, the next
  full comparison, or a start, backs the file up.
- **Why:** whether a file is gone is asked of the pool, not of each of its disks, once a copy failed, and the disks are asked for a folder's place once, before the batch.
- **Revisit when:** the release after 0.56.8: one question, asked in one place, of the path and on a pool of each disk.

### While a disk of the monitored pool cannot be read, a file that changed to another of the same size, time and end can keep its old contents in the versions, and one whose extended attributes alone changed its old ones

- **Kind:** deferred, new with this release.
- **What the operator sees:** the monitored folder is on a mergerfs pool, and a folder is removed, replaced or renamed while a disk of it fails the look at its place. A file of that backup that holds other contents than the version's copy, at the
  same size and time and with the same last 64 KiB, can be taken for unchanged: the versions keep the old contents. So it is, too, for what a later backup compares in place of following the changes: at the first backup after a disk that failed is back, what is under the folders that are compared then (the one that a removed or moved folder was in, a moved one's new name,
  and the whole tree where something went missing at the top of the pool), and the whole tree at each backup while the failing disk cannot look at a folder that it alone holds right in the monitored folder (run on a stand-in pool). So can one that differs in its extended attributes alone: they keep the old ones (run on a stand-in pool). It stays so once the disk is
  back, until the file changes again. Way out: change the file; `touch` does it.
- **Why:** such a backup compares what it touched with the newest version instead of following the changes, and a comparison takes a file of the same size, time and last 64 KiB for the same.
- **Revisit when:** the release after 0.56.8, whose comparison reads a file's change time and birth time.

### A folder renamed on a pool while a disk of it fails whose folders the kernel still remembers

- **Kind:** deferred.
- **What the operator sees:** a disk of the monitored folder's mergerfs pool that has failed can go on answering for its folders from the kernel's memory while its files cannot be read. A folder renamed then is renamed on the other disks alone, and
  what only the failing disk holds in it is in the new versions under neither name, with an `UNREADABLE ...; left out of this version` line for the old one; the versions before keep it (run in the test
  VM on ext4; so in the releases before). Once the disk can be read it is backed up again, but not by itself: by the next start or whole comparison, or once it changes (run on a stand-in pool). Way out: rename no folder on such a pool until the disk is out or replaced; `restore` from a version made before.
- **Why:** the disk answers the look at the folder's place, so the rename is followed, and a file that the failing disk alone holds there cannot be copied under either name.
- **Revisit when:** the release after 0.56.8: a file that cannot be read keeps what the version before held under its name.

### A first version on a distant Samba vault takes longer than up to 0.56.7

- **Kind:** deferred.
- **What the operator sees:** with the vault on a Samba share some milliseconds away, a first version of many small files takes about a third longer than in 0.56.7 (2,000 files, 5 ms away: 172 s where it took 132, in the test VM). With the vault there, changed files do not, nor does an NFS vault (test VM); for a monitored folder on such a share see reference line 81.
- **Why:** a copy is made in staging and renamed into the version, and the share's client asks for both folders anew at each rename (reasoned, not measured).
- **Revisit when:** the release after 0.56.8: the rename by the staging folder's own handle, once the client's counters have shown that it saves the requests.

### Two disks of a pool, each with a disk mounted at the same place below it, and one of the two is unmounted

- **Kind:** deferred.
- **What the operator sees:** the monitored folder is on a mergerfs pool, and below two of the pool's disks another disk is mounted at the same path (`/mnt/d1/data/sub` and `/mnt/d2/data/sub`), so the pool shows both as one folder. Where one of them
  is unmounted, that folder still counts as mounted: at the next comparison the files of the missing one are recorded as deleted, with no line, and Keep N Versions or a size limit can later remove their last copies (run on a stand-in pool; so in
  the releases before). The same happens, with no line, to a disk mounted at the monitored folder's own place on a pool's disk, or above it, that is pulled while it stays mounted, and to a disk mounted below a disk of a pool that is itself mounted inside the monitored folder, pulled or unmounted (run on stand-ins; so in the releases before). Way out: stop reverberator before such a disk is unmounted or pulled and start it once the disk is back; two disks at one place can instead be listed as branches of the pool themselves; `restore` brings the files back from a version made before.
- **Why:** the pool shows one folder for both, and the folder is asked, not each place below it.
- **Revisit when:** the release after 0.56.8: each such mount is then remembered by its own place, and what one that is out held stays.

### A disk hidden under a disk that was mounted later

- **Kind:** deferred.
- **What the operator sees:** a disk is mounted inside a folder of the monitored folder (`box/usb`), and another one is then mounted over that folder (`box`). Where the first is a USB stick that was pulled without an unmount, what the later disk has
  in its own `box/usb` is in no version while the dead mount is there: a `NOT BACKED UP` line at the start of each backup says so, though it names the stick. What the stick held stays in the new versions meanwhile where the later disk has a folder
  at `box/usb`, or nothing there. Where it has a file or a link there, the next start or whole comparison records the stick's files as deleted and takes that in their place. With the stick deeper (`box/sub/usb`), a later disk that has no `sub/`, or a
  file of that name, has them recorded as deleted at once. The line goes on saying that the folder is paused. Way out: unmount `box`, then `box/usb`, and mount the later disk again, or restart the machine. Once the dead mount is gone, what the stick
  held is recorded as deleted unless the later disk has an empty `usb/` there. The versions made before keep it (`restore`). Where the first disk is well, what it held is recorded as deleted as soon as the later one is mounted over it, whatever that
  one has there, with no line, as in every release (run on stand-ins). Way out: mount them in the order of their paths.
- **Why:** the mount table names a hidden mount like any other, and it is asked by its path.
- **Revisit when:** the release after 0.56.8: the path itself is asked which mount it shows.

### A device path as a File System Signature

- **Kind:** known limitation.
- **What the operator sees:** a File System Signature cell holds a device path (`/dev/sdb1`): written by hand, or by a release before 0.56.7 where `lsblk` had failed at the job's first start. The job runs on whatever disk has that name: the right one as a
  rule, another where the names were swapped, whose contents are then the next version (run). A WARNING at each start names such a cell (not one under `/dev/disk/`, nor one whose name is a link at that start, as a name under `/dev/mapper/` is while its volume is open: a link that a mount does not record names no disk, and such a job waits and says so). 0.56.6 made no backup of such a job any more once `lsblk` answered, on the right disk too.
  Way out: write `auto` and restart. The program writes no such cell from 0.56.7 on.
- **Why:** a device path does not say which disk it was, so the choice is this or a job that stands still for good.
- **Revisit when:** somebody meets it.
- **Approved:** chief's decision, 2026-12-27; undo words: "stop a job whose signature is a device path, as 0.56.6".

### A folder with a very long name, moved aside by a restore in place, and a skip list line that spells its name

- **Kind:** known limitation.
- **What the operator sees:** `restore --in-place` of a folder whose name is longer than 220 bytes (0.56.6 refused it): the folder that is there is moved aside under a name cut to 255 bytes with its ending, so a line of the Skip List File that spells the whole
  name does not fit it, and what that line left out is in the next version, until that version goes (run with 221 and 240 bytes). A shorter name is told by its ending, and stays left out. Way out: remove the folder that was moved aside
  once you have looked at it, or end the line with `*`.
- **Why:** a name that was cut does not say what it was.
- **Revisit when:** somebody meets it.
- **Approved:** chief's decision, 2026-12-27; undo words: "judge the moved folder by the name of the restored one".

### A file written or deleted by another spelling than its folder lists, in a monitored folder that takes both for one

- **Kind:** deferred.
- **What the operator sees:** the monitored folder takes two names that differ in case alone for one (a Samba share), the vault tells them apart, and a program names a file otherwise than the folder lists it. It writes in
  place (`echo >> README` where the folder lists `readme`): the next versions hold both names, `readme` with the old contents and `README` with the new, until the next start (run in the test VM: on a Samba share; on vfat and exFAT, which tell the write by the name listed, it does not happen). It deletes
  (`rm README`): `readme` stays in the versions until the next start. A file that it moves onto another by that spelling is held by both the same way (reasoned). So is a folder that could not be listed, renamed in case alone and listed again meanwhile. A file that is removed or moved away and then made
  anew goes by the name that the folder lists (run on a stand-in). One made anew and then renamed in case alone, after a file of the other spelling was removed (`rm notes`, a new `Notes`, `mv Notes NOTES`), can be held under both names, `Notes` and `NOTES`,
  until the next start: a share's client can answer from memory that nothing is at the other spelling (run on a stand-in). On a FAT disk mounted `shortname=lower`, which lists some names in lower case that were typed in capitals, a file renamed to such a name (`mv README README~`, listed `readme~`) is held by the name as it was typed until the next start, its
  contents right (run in the test VM).
- **Why:** an event tells the name that was typed. The folder's listing is asked about a name that a delete or a move took away (the comparison after it), not about the one a move gave, and a write in place names nothing that was taken away: asking about each written file would cost a look at
  every one. A delete by another spelling leaves no name to look up at all: the version's rows would have to be asked by their letters.
- **Revisit when:** the release after 0.56.8.
