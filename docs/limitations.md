# Known limitations and deferred work

What reverberator does not do or does not see, what that costs you, and the way out. Each known limitation has the user's OK or chief's, with its date. Reviewers read this file first and don't raise these entries again. What was run or read for an entry stands under its name in [progress/limitations-evidence.md](progress/limitations-evidence.md).

Words that many entries use:

- **Whole comparison:** reverberator compares the whole monitored folder with the newest version. It does so at each start, at the attempt after a failed one, and at the job's **Full Comparison Interval** (column 13 of its rule, `1d` say; none by default). So what waits for one is found after a restart.
- **A version that changes nothing** takes no space to speak of, but it takes a place under Keep N Versions: the oldest version goes for it.
- **The `NOT BACKED UP` line,** `reverberator job <name> NOT BACKED UP: <path>: <why>`: the entry is left out of the new version, the rest is backed up, and a version that holds the entry keeps it. The line comes at each backup that meets the entry, and it raises an alert (of one cause the first 20 of a backup do, and one line counts the rest).
- **A failed attempt** is tried again after 60 s, then after twice as long each time, up to an hour.
- **A pool** is a mergerfs pool, and its **list** is the list of its disks (`user.mergerfs.branches`).
- **The vault database** is `.reverberator_manifest.sqlite` in the job's folder in the vault.
- **A change list** is the file `V<n>--….modified_contents.nsv` beside a version.
- **V0** is the first version.
- **A cut backup** was ended by a kill, a power cut or a full disk; the daemon's next scan finishes it.
- **A scan** is the daemon's look through the vault, at each attempt.
- **A batch,** in a name, is what one backup takes.
- **Round 0.55.9's clauses,** where an approval names them: chief's decision, 2026-12-09.

Find it under:

- [Changes that are found late, or not at all](#changes-that-are-found-late-or-not-at-all)
- [Moves and renames](#moves-and-renames)
- [Names, paths, links and files that the vault cannot hold](#names-paths-links-and-files-that-the-vault-cannot-hold)
- [Owners, modes, times and attributes](#owners-modes-times-and-attributes)
- [Size limits, full disks and versions that change nothing](#size-limits-full-disks-and-versions-that-change-nothing)
- [Disks that are out, fail or are mounted another way](#disks-that-are-out-fail-or-are-mounted-another-way)
- [mergerfs pools](#mergerfs-pools)
- [Kills, power cuts and a vault changed by hand](#kills-power-cuts-and-a-vault-changed-by-hand)
- [history, status and restore](#history-status-and-restore)
- [Who can read a vault, and reading it by hand](#who-can-read-a-vault-and-reading-it-by-hand)
- [Vaults that an older release wrote](#vaults-that-an-older-release-wrote)
- [Time and CPU](#time-and-cpu)

## Changes that are found late, or not at all

### Files written through mmap

- **Kind:** known limitation.
- **What the operator sees:** the kernel tells nothing of a write through mmap.
  - A file that is written only so (a chat app's MMKV files, say) is backed up at its next normal write or whole comparison.
  - A comparison copies a file whose modification time moved; of one that shows another change time alone it compares the first and the last 64 KiB. A
    store between them is missed until the modification time next moves, where it went into a part still waiting to be written from an earlier store,
    or where that time was put back after it.
  - A copy that 0.46 or older made after such a write (old bytes under the new time) stays wrong until the file is written again.
  - A store that moves no time of the file: "A change that the kernel's own time of a file does not show".
- **Way out:** a Full Comparison Interval for such a job; `touch` for one file.
- **Why:** no flag of inotify or fanotify tells of such a store, and the kernel moves the file's time only at the first store into a part that is
  already on the disk.
- **Revisit when:** a kernel interface reports mmap stores, or a job's files are seen stale this way.
- **Approved:** 2026-10-26, "let's defer. let's see if we can catch something, or if we can know if a file is mmaped"; 2026-10-27: "should we trust
  mtime change as indication of file is changed to just do the copy? this way we only do one read and one write not three reads and one write in most
  cases", then "Keep it, round 11 (Recommended)", and for the scheduled comparison "Configurable per job and default off"; 2026-10-28, on what is left
  after 0.47: "Known limitation, as listed (Recommended)".

### A large file changed in its middle alone, its time put back, beside a folder that moves

- **Kind:** deferred, to the release after 0.56.13.
- **What the operator sees:** a program changes a file of more than 128 KiB between its first and last 64 KiB, and puts its size and modification time
  back. Where that falls together with one of these, the versions can keep the file's old contents, with no line, until it is written again:
  - a backup begins right as a folder that the file is in is made or moved, or its folder is compared anew, as after a disk below it came back;
  - its folder is moved into another one, which leaves the monitored folder, is changed there and comes back, all in one backup;
  - its folder is moved by way of a place where the skip list leaves a part of it out.

  Any other change is backed up, as it moves the file's time. So it is in 0.56.11 and 0.56.12 too. Nobody is known to have met it.
- **Way out:** `touch` the file.
- **Why:** only the write's own event tells of such a change, as a comparison reads the first and last 64 KiB of a file whose size and time are the
  same; and in these states the comparison's answer takes the place of the event.
- **Revisit when:** the release after 0.56.13 is built.

### A file with more than one name, changed through one of them

- **Kind:** known limitation.
- **What the operator sees:** `a` and `b` in the monitored folder are one file (hard links), and a program writes into it through `b`, or changes its
  mode or owner so. The next version holds the change under `b`, and `a` as it was, with no line. A change through a name outside the monitored folder
  makes no version at all. The next whole comparison backs the file up under each of its names here. A program that saves into a new file and renames
  that over `b` is not concerned.
  - A start of a job that holds such files and has no Full Comparison Interval says so in one WARNING (from 0.56.5),
    `Files with more than one name (hard links) in <path>: <N>, each name counted. ...`; not the start that makes the first version or finishes a cut
    backup. On an NTFS disk that Windows wrote, a short 8.3 name can count as a second one.
  - In the vault such a file takes its size once for each of its names here, and counts so against the size limit: a tree made with `cp -al` takes its
    whole size again.
- **Way out:** a Full Comparison Interval for such a job (column 13 of its rule).
- **Why:** the kernel names only the name that was used, and nothing in the vault says which other names the file has. One copy for one file is a
  design of its own, for later.
- **Revisit when:** a job is seen to need the other names sooner than its interval gives them.
- **Approved:** chief's decision, 2026-12-24 (Q184 (a)). What it takes in the vault: chief's decision, 2026-12-25.

### Changes made outside the watched folder

- **Kind:** known limitation.
- **What the operator sees:** a change that is not made through the watched folder is backed up only at the next whole comparison: one made straight
  on a disk of a pool (`/mnt/pool_disks/<disk>/...`), and one that another machine makes on a network share. Two more cases:
  - On a Windows or Samba share a change made by this machine can wait too, where the share is mounted with `noserverino` or the kernel has logged
    `Autodisabling the use of server inode numbers`, as after a folder was renamed in case alone.
  - With Only Sync Attributes, the change is in a file's first 64 KiB and keeps its size and time, and the file gets a new mode, owner or extended
    attribute before that comparison. Then only the attributes are backed up, and the changed bytes wait until the file is written again (not for a
    file of 64 KiB or less).
- **Way out:** give the job a Full Comparison Interval. From 0.56.11 a start says so for a network share whose job has none.
- **Why:** the kernel tells only of what is changed through the watched folder. To read each copy's start at a change of attributes would read much of
  the vault for a `chmod -R`.
- **Revisit when:** a job monitors a network filesystem, or files are changed on a pool's disks directly.
- **Approved:** 2026-10-27, "Known limitation (Recommended)". Widened by chief's decision, 2026-12-27, and by chief's decision, 2026-12-30 (Q271).

### Something removed can stay in the new versions: on NFS while a program has it open, and by another spelling than its folder lists

- **Kind:** known limitation.
- **What the operator sees:** the new versions go on holding a file or folder that is gone, until the next whole comparison. Nothing is lost.
  - On a monitored NFS share a file is removed while a program of this machine has it open. The NFS client calls it `.nfs...` until it is closed; the
    versions keep it under its own name, and can hold that other one beside it (`.nfs*` in the skip list keeps those out).
  - The monitored folder takes two names that differ in case alone for one (a Windows or Samba share, FAT, an ext4 folder with casefold), and
    something is removed or moved away by another spelling than the folder lists (`rm README` for `readme`). A `chmod` of a folder by another spelling
    is in no new version until then, too, and an empty folder of the other name stands beside it. A new folder that FAT mounted `shortname=lower`
    lists in lower case is held by the name that was typed.
  - On such a share a file can be held under both names: written, moved onto or renamed by another spelling after the client saw the name removed
    (`rm notes`), or written just as the share was mounted; or where a folder could not be listed, was renamed in case alone and could be listed
    again. Else a file written by another spelling is held by the name listed (from 0.56.11).
- **Way out:** give the job a Full Comparison Interval.
- **Why:** the kernel tells the name that was typed, or that the NFS client gave, and nothing says what the folder called it.
- **Revisit when:** somebody meets it with something that has to be out of the versions sooner.
- **Approved:** chief's decision, 2026-12-30 (Q270).

### A folder shown at two places by a bind mount is watched under one name

- **Kind:** known limitation.
- **What the operator sees:** after `mount --bind data mnt`, both in the monitored folder, a change made through either name is in the next version
  under one of the two alone; the other follows at the next whole comparison. It is `mnt/` where the mount was made while the daemon runs, else the
  one that its walk at the start met last. It can be `data/` although a mount of it is there: once one of two mounts of `data` goes, or a folder that
  holds a mount point of it is moved into a folder made right before (`mkdir new; mv box new/`).
  - Once the mount goes, `data` alone is watched again and compared with the vault, with one line. Where `data` lies on an NFS share it can go without
    a watch then, until the next start.
  - Where the mount was made by another spelling than the folder lists (`DATA` for `data`), the whole tree is compared instead.
  - A file mounted over a file (`mount --bind a b`) raises no event at `b`: its changes are there at the next whole comparison.
- **Way out:** leave the mount point out by the skip list; then the folder is watched at its own name throughout.
- **Why:** the kernel gives a folder one watch, whatever names it has, and a change under both names would be stored twice each time.
- **Revisit when:** somebody has such a mount and needs both names in each version.
- **Approved:** chief's decision, 2026-12-27. The sentence on an NFS share: chief's decision, 2026-12-27. Widened to a folder shown that is on an NFS
  share, wherever the mount point is: chief's decision, 2026-12-28 (Q249 (a)).

### A rewrite that keeps size and time can be missed by a whole comparison

- **Kind:** known limitation, already in 0.45.
- **What the operator sees:** a file is rewritten in place, or replaced by another one of the same owner, at the same size and with its time put back,
  and it changed only between its first and its last 64 KiB. Where a whole comparison takes the place of the events, that change is missed, with no
  line, until the file changes again. (A file of 128 KiB or less is compared whole.) So it is with a change made
  - while reverberator was down, or right before a stop, a kill or a failed backup, which drop what was not backed up yet;
  - while reverberator sets its watches anew after the kernel's event queue ran over (some 0.15 s for 17,200 folders);
  - as a disk of the vault's pool goes, comes or is mounted again, or while the job waits for a disk;
  - just as a Full Comparison Interval falls due (a VeraCrypt container that puts its time back, say);
  - beside a folder that is removed, replaced or renamed while a disk of the monitored pool fails, or just as such a disk answers again;
  - below a disk mounted inside the monitored folder, while a backup that copied the file was cut, with that disk out at the next start.
- **Way out:** `touch` the file.
- **Why:** the change time tells that such a file was touched, but a new mode or name or a hard link moves it too: to read such files whole would read
  the whole tree after a `cp -al` of it.
- **Revisit when:** such rewrites are seen in practice.
- **Approved:** 2026-10-27, "Defer to round 11 (Recommended)"; then, on a check of the whole file, "why do we bother?" and "Drop it, known limitation
  (Recommended)"; 2026-10-28, on a stop, "Widen it (Recommended)"; 2026-11-09, on the queue that ran over, "Accept: one sentence (Recommended)";
  2026-11-13, "Drop resume (Recommended)", and, on the cut backup, "Add it to the rewrite entry (Recommended)". A disk of the vault's pool that comes
  or goes: chief's decision, 2026-12-24 (Q170 (a)); the wait for a disk: chief's decision, 2026-12-27. Narrowed to what is between the two ends: the
  user, 2026-12-27, "our comparison does last 64KiB. maybe let's do first and last 64KiB? this should close similar holes significantly smaller and
  still without the need to fully read the file." A comparison that takes the place of the events: chief's decision, 2026-12-30 (Q273).

### A change that the kernel's own time of a file does not show

- **Kind:** known limitation.
- **What the operator sees:** a whole comparison opens a file only when Linux shows that something about it changed: its `Change:` time (`stat FILE`),
  which no program can put back, or its inode number. A change that shows in neither is not backed up until the file changes again:
  - a rewrite at the same size whose modification time was put back, on a FAT disk, and on sshfs and other mounts that show the modification time in
    place of the change time; on exFAT only across a restart of the machine;
  - what a program writes into a file that it holds mapped into memory: on a RAM disk, and elsewhere where its last write to that place is over a
    minute old and still not on the disk (a very busy disk, a laptop set to write late);
  - the last seconds before a power cut, where the bytes reached the disk and their time did not;
  - a file in a read-only image that was rebuilt with the same times;
  - on a mount that shows no change time at all, a change of extended attributes alone. There each start reads the last 64 KiB of each file, and
    misses what was rewritten before them at the same size with the time put back.

  A sector that goes bad under an unchanged file is not noticed.
- **Way out:** `touch` the file. To have every file opened once, run this as root, then restart reverberator:

  ```sh
  python3 -c "import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.execute('UPDATE entries SET ctime_ns = NULL'); c.commit()" '<Vault Path>/<job name>/.reverberator_manifest.sqlite'
  ```
- **Why:** to tell these, every file would have to be opened at each start.
- **Revisit when:** a restore is found missing such a change.
- **Approved:** the user's answer, 2026-12-27 (Q196), "Build it (Recommended)". The mapped write that is not on the disk after a minute, and exFAT:
  chief's decision, 2026-12-28 (Q254 (a)).

### A folder that cannot be watched waits for a later backup

- **Kind:** known limitation.
- **What the operator sees:** what is written in a folder that reverberator cannot read, or cannot watch, waits for the first backup after the folder
  can be read and watched again, or for the next whole comparison. A folder whose watch is refused for good (by SELinux, say) can hold the ones after
  it back by one backup each. Nothing is lost while a folder can be read again. Of one that never can be, the vault keeps what it holds, and an
  `UNREADABLE` line names it.
  - **The kernel's limit on watches,** `fs.inotify.max_user_watches`: as root reverberator raises it where it is met. Where it may not (not run as
    root, or in a container), the folders past the limit stay without a watch, and one line counts them,
    `NOT BACKED UP: what changes in <n> folders of <path> and all under them, the first <folder>: the limit fs.inotify.max_user_watches of this host is met, ...`.
    Only the first of them is tried at each backup, so the files in the others wait for the whole comparison.
- **Way out:** let reverberator read the path (its mode, SELinux, the options of the mount). If you do not need it, put it into the skip list: what
  the vault holds of it then leaves the new versions, and its last copy goes with the older ones. Where the limit is met, run the command that the log
  gives (`as root on the host, sysctl -w fs.inotify.max_user_watches=<n>`); to keep it over a restart of the machine, write the line
  `fs.inotify.max_user_watches=<n>` into `/etc/sysctl.d/60-inotify.conf`.
- **Why:** such a folder is looked at again at each backup. A timer of its own would cost 1,440 looks a day for each folder on a tree where nothing
  changes.
- **Revisit when:** files missing from versions are traced to a folder left unwatched.
- **Approved:** 2026-10-27, "Known limitation (Recommended)"; widened by chief's decision, 2026-12-07 (Q53 (a)). Round 0.55.9's clauses.

### A name its parent lists but the kernel cannot look up drops out of a batch's comparison

- **Kind:** known limitation.
- **What the operator sees:** a monitored filesystem lists a name that it then cannot look up (trouble with names on a Windows share or sshfs). Where
  a backup looks at that name for a change of its own, it takes the entry as gone: the new version lacks it and everything below it, with no line.
  Older versions keep it. A whole comparison tells it apart and keeps it, with its ERROR and `UNREADABLE` lines.
- **Way out:** rename the entry on the server; `restore` it from an older version.
- **Why:** "not there" is the normal answer for everything that was deleted, so to ask the folder above would cost each delete a listing. The state is
  not known to have happened.
- **Revisit when:** a job monitors a CIFS or sshfs mount.
- **Approved:** 2026-11-15, "Known limitation (Recommended)", the user's pick (through chief), with the watcher's half and the whole-tree walk built,
  shown that "Fixes round (Recommended)" (2026-11-14) had it in this round.

### A folder deleted and made again beside a run of failed opens is taken as there

- **Kind:** known limitation.
- **What the operator sees:** `rm -rf out/*; mkdir out/obj` just as reverberator walks `out`: a folder that was deleted and made again in that moment
  is taken as there, though it could not be opened. An alert says `Error scanning <folder>: [Errno 2] ...`, and
  `Not watching unreadable folder <folder>: ...` or an `UNREADABLE` line can follow. No version is wrong, and it is watched again at the latest after
  the next backup.
- **Way out:** none needed.
- **Why:** it heals by itself. To take such a folder for gone would, on a mount whose opens fail now and then, record its files as deleted.
- **Revisit when:** an `Error scanning ... [Errno 2]` line names a folder that exists.
- **Approved:** chief's decision, 2026-12-01 (Q28 (a), "Known limitation (Recommended)"). Round 0.55.9's clauses.

### A changed file whose copy cannot be read waits for its next change

- **Kind:** known limitation.
- **What the operator sees:** a changed file cannot be read as the backup copies it (a disk's error, or an NFS or SMB server that was away for a
  moment). One `UNREADABLE` line says so, and the versions hold its last copy until the file changes again or the next whole comparison. A file that
  was closed to the daemon is not concerned, as the `chmod` that opens it is a change of its own.
- **Way out:** `touch` the file, or restart reverberator.
- **Why:** to read it once more at once helps only with an error that is gone within a moment. To do so at the next backup makes a version that
  changes nothing where it fails again.
- **Revisit when:** somebody meets it on a network folder.
- **Approved:** chief's decision, 2026-12-27.

### A file that cannot be read, or a folder that cannot be listed, and was moved

- **Kind:** known limitation.
- **What the operator sees:** reverberator cannot read a file or list a folder (a disk's error, or a mode that keeps its user out), and it is moved in
  a way that a backup has to copy anew: into a folder made just before, in a swap of two, or while reverberator was down. (A folder that is only
  renamed while reverberator runs takes all along.)
  - A **file** is in the new version as its last backed-up copy, found in the version before by its size and time; the `UNREADABLE` line says where
    that was. None is found where
    - it was also changed since its last backup, or given to another owner, or a backup came between its going and its coming;
    - it was made while its last backup ran, or a copy that kept its time put it there since (`cp -p`, a move from another disk);
    - its size and time cannot be read either;
    - the vault keeps no owners (a Samba share) and reverberator runs as root, but for files of the owner that the share shows;
    - two copies fit it equally, or the one that fits goes to another such file;
    - it has another name now and its time is a whole second (unpacked files, memory cards).

    The line then ends `left out of this version`; or, where another file had that name, `keeping its last backed-up copy`, and that copy is the other
    file's.
  - What is found can be the copy of another file of the same owner, size and time, where no version held this one yet (one made by `cp -a`, say). The
    version holds that copy until the file can be read and the whole tree is compared. Where the other file was written to since, the version holds
    that text at both names, and a later move of either can find neither.
  - A **folder** is in the new version with what could be listed of it. What else it held is in the versions before alone, and goes with them.
  - Two folders changed places, and each holds a folder of the same name, one of which cannot be listed just then: the new versions show the *other*
    folder's files under that name, until it can be listed. The versions before are right.
- **Way out:** `restore` from the version before; once it can be read, `touch` the file or restart reverberator.
- **Why:** what cannot be read cannot be compared. Size and time tell a file, and cost nothing until a read fails; a folder has its time alone.
- **Revisit when:** somebody meets one of these.
- **Approved:** the user, 2026-12-29: "Yes, as written (Recommended)" (Q261). The point on a vault that keeps no owners: chief's decision, 2026-12-30
  (Q266). The point on two folders that changed places: chief's decision, 2027-01-01 (Q299).

### A file edited during a full comparison is copied twice

- **Kind:** known limitation, already before 0.47.
- **What the operator sees:** an edit made while a whole comparison runs is in that comparison's version, and the next backup copies the file once
  more into another version. No result is wrong.
- **Why:** the mend would sit in the heart of the backup, a risk that one version more is not worth.
- **Revisit when:** it costs noticeable space.
- **Approved:** 2026-10-28, "Known limitation (Recommended)".

### A live database's files are copied one at a time

- **Kind:** known limitation.
- **What the operator sees:** the files of a database that an application goes on writing (SQLite's file with its `-wal` and `-shm`, a PostgreSQL or
  MySQL folder) are copied one after the other. A version can hold them from different moments, or one copied in the middle of a write. Restored, such
  a copy may lack the newest changes or not open at all.
- **Way out:** back up a dump that the database itself makes, and leave the live files out by the skip list.
- **Why:** files that change together need one instant for all: a filesystem snapshot, or the database's own copy. Every file-level backup (restic,
  rsync, borg) has the same limit.
- **Revisit when:** a monitored folder lives on a filesystem with snapshots, or someone needs a live database backed up that cannot be dumped.
- **Approved:** 2026-11-02, "Known limitation + README line (Recommended)", after the user asked "for general user's use case, should we accept as
  limitation? or should we plan / rig something up?".

### A program that writes on into a file whose name is gone holds its job's backups back

- **Kind:** known limitation.
- **What the operator sees:** a log is removed while a program goes on writing into it, or removed and made anew (`rm log; touch log`), or another
  file is moved over it. While the program writes more often than the Minimum snapshot interval, the job's other changes wait, up to its Maximum
  snapshot interval (a day by default).
- **Way out:** restart the program, or have it open its log anew; or leave the log out by the skip list, as such a file holds nothing back.
- **Why:** nothing tells a file that is gone from one that is still there under another name (`ln log log.1; rm log`), whose writes have to be backed
  up.
- **Revisit when:** somebody meets it with a program that cannot be made to open its file anew.
- **Approved:** chief's decision, 2026-12-30 (Q272).

### A set in a Skip List File with a backslash, a slash or a class in it is not read as git reads it

- **Kind:** known limitation.
- **What the operator sees:** a set (`[...]`) of that kind fits other names than it does to git, so an entry is backed up that git would leave out, or
  the other way round. `*` and then `![[:digit:]]*` does not keep the files whose names begin with a digit, `[a\]b]` leaves out a file named `ab]` and
  none named `a`, and `[a/b]` leaves out neither `a` nor `b`. With a pathspec older than 1.1 a `[` that nothing closes stands for itself
  (`photos[2019`), where git passes the line over.
- **Way out:** write the characters themselves or a range, such as `[0-9]`.
- **Why:** the library pathspec reads such a set its own way, and the mend belongs there.
- **Revisit when:** someone's list holds such a set, or pathspec reads them as git does.
- **Approved:** chief's decision, 2026-12-26.

### A job whose monitored folder is replaced by a link backs up what the link leads to

- **Kind:** known limitation.
- **What the operator sees:** a folder on a job's path is replaced by a link, or a link there is pointed elsewhere. The next versions hold what the
  link leads to and show the old files as deleted; the older versions keep them. A running daemon follows within a minute or two
  (`The monitored folder <path> is no longer the folder its watch was set on ...`, or `Watch root disappeared for <path>; ...`), a stopped one at its
  next start. A link of your own that was there at the start is followed anew only at the next start.
  - Such a folder can be replaced, and such a link pointed elsewhere, by root, by the owner of the folder it lies in and by whoever can write there
    (in a sticky folder, as `/tmp` is, by the owner of the entry, not by all who can write): only a job on a path that another user can change meets
    this with no doing of yours.
  - Where another user can change such a link, each start warns,
    `Warning: Rule <job> has Path Monitoring <path>, where the link <link> is another user's, or lies in a folder another user can change: ...`, and a
    restore in place refuses the job.
  - A link to another filesystem than the one that the row's Monitoring File System Signature names is not followed: the job waits until that cell is
    set to `auto` and reverberator is restarted.
- **Way out:** look where the job's path leads (`readlink -f <path>`). If that is not the folder you mean, remove the link (`rm <link>`), give your
  folder its name back (`mv -T <folder> <link>`), look at the path in the job's row, and start the daemon again. Keep a job's path below folders that
  only root or you can change, and write it without `..` and without a link that another user can change; `history` and `restore` find the job by the
  path in its row, or by `--job <job>`. Keep the vault of a job on such a path closed to others.
- **Why:** a link that was left on purpose, as after the data was moved to another disk, looks like one put there by mistake.
- **Revisit when:** a job meets it.
- **Approved:** chief's decision, 2026-12-23 (Q158 (a)).

## Moves and renames

### Some moves are copied instead of renamed

- **Kind:** known limitation.
- **What the operator sees:** the versions are right, but what was moved is written to the vault once more, in full, and a Backup Size Limit can
  remove older versions for that room. It happens when these come within one backup (the fourth at any time):
  - Two names are swapped, `mv a t; mv b a; mv t b` or `mv --exchange a b`: both are copied, with no warning. Of a file swapped with a folder one is
    copied, with an ERROR line,
    `Not renaming … to …: … is a folder in the version, as an earlier move of the batch left it; doing delete & copy instead` (or `is not a folder`).
  - Another change came between: `mv a/f g; mv a A; mv g h` (h is copied), `mv D/sub t; rm -r D; mv t D` (the files of D), `mv d D; mv D/k z; rm -r D`
    (z). A WARNING says `Not renaming … to …: its source or the folder it goes into is not in the version; copying it instead`, or
    `…; it has left that place since, so only its source goes from the version`, and `Not tracking <path>: source no longer exists` can come beside
    it.
  - A folder is moved into the one that took its place, `mv site site.old; mv site.new site; mv site.old site/old`: both are copied, with
    `Not renaming … to …: its new place is inside its old one in the version; copying it instead` (no line where site.new was made just before). Moved
    into an empty new folder (`mv D x; mkdir D; mv x D/D`), its files are linked, unless a backup begins between the renames.
  - Something comes back out of a folder that has left the monitored folder, `mv X /out/X; mv /out/X/sub sub`, however much later: copied as anything
    from outside is, mostly with no line.
  - Something is renamed inside a folder that was itself just moved, swapped or replaced. An INFO line can say so,
    `Copying <path>, moved from <path>: a watch of the move is not settled`.
- **Way out:** none needed; none of these lines raises an alert.
- **Why:** to follow every order of moves is a large change, for one more copy in rare cases. A watch that may name a wrong place is not trusted: a
  version once kept a file's old bytes for good that way.
- **Revisit when:** the log shows such copies often, or swaps or moves of large folders are seen to cost a job real versions.
- **Approved:** swaps: 2026-10-26, "Known limitation (Recommended)"; 2026-10-29, "Correct the entry (Recommended)". A change between: 2026-10-26,
  "Known limitation (Recommended)"; 2026-10-29, "Widen the known limitation (Recommended)", twice. A folder that left: 2026-11-09, "Accept: copy
  (Recommended)", then "Approve as corrected (Recommended)"; 2026-11-10, "Add the sentence (Recommended)"; 2026-11-11, "Widen the entry
  (Recommended)"; narrowed 2026-11-26, "Build it (Recommended)". Its own old place: 2026-10-29, "Known limitation (Recommended)", "One warning, copy
  (Recommended)" and "Correct the wording (Recommended)"; a backup between the renames: chief's decision, 2026-12-06. Round 0.55.9's clauses.

### A folder or file moved into a new folder is copied where it cannot be linked

- **Kind:** known limitation.
- **What the operator sees:** `mkdir new; mv big new/` with no backup in between reaches the backup as a delete of `big` and a copy of `new`. Each
  file that is the same as before, byte for byte and in its mode, owner, group, time and attributes, is hard-linked from the version before in place
  of a copy (from 0.55.8): the move takes next to no space, and one line says so,
  `Reused <n> files, <size>, from <version> by hard links in place of copies: ...`. Both files are read for it, some 2 s for 1 GiB, also where the
  vault's filesystem could clone them. Copied all the same, with no line:
  - an entry renamed in the move, or while reverberator was down, where the backup holds another delete or another renamed entry (else it is linked,
    from 0.56.6); and two entries of one name deleted in one backup;
  - an entry moved out of a folder that the same backup deletes (`mkdir n; mv a/b/big n/; rm -r a`), but for one that lay right in that folder and
    kept its name, where nothing else was deleted;
  - a file that was changed beside the move, one that was made and moved in the same backup, and the second of two new files that match one removed
    file;
  - a tree deleted and unpacked again at its own place;
  - the whole move, where a backup begins just then, where something was moved out of the folder right before (`mv d/g y; mkdir n; mv d n/d`), or
    where the folder goes back into a new one of its old name (`mv d d.old; mkdir d; mv d.old/data d/data`);
  - every file on a vault that refuses hard links, or that keeps other attributes or owners than the monitored files have.

  Such a copy costs its size, and a Backup Size Limit can remove older versions for it.
- **Way out:** make the new folder first, and move into it once a backup has been made.
- **Why:** a folder made just now has no watch yet when something is moved into it. To keep such a move was built once, and versions then kept a
  file's old bytes for good in some orders of events.
- **Revisit when:** a size-limited job's prunes follow such copies often, or renamed moves copied beside another delete show up in a real vault; or
  the read before a link is noticed on a cloning filesystem (Q44 names the reversal).
- **Approved:** 2026-11-07, "Drop the feature (Recommended)": 0.55.1 ships with every move into a new folder copied, as on 0.55, and the no-copy move
  gets its own design later. Narrowed to what the link cannot cover: 2026-11-26, "Build it (Recommended)". The full read before a link on a cloning
  filesystem: chief's decision, 2026-12-07 (Q44 (a)). Round 0.55.9's clauses.

### A move landing in the same instant a batch is taken

- **Kind:** known limitation.
- **What the operator sees:** a change beside a move can reach the vault one version late. The next version has it, and nothing is lost for good but
  what cannot be read in such a folder ("A file that cannot be read, or a folder that cannot be listed, and was moved").
  - A backup begins in the moment of a move into a new folder or out of the monitored folder (`mkdir d; mv f d/f`): its version, rarely the next one
    too, still shows `f` at its old place.
  - A folder is renamed right after something in it changed, or while the backup runs: that version lacks the changed file, or the whole folder where
    the change was to the folder itself.
  - Two folders are swapped by one rename, or a folder moves while reverberator is still reading a folder just made or moved: what changes in it right
    then can miss that version. The next one copies the folder whole once more, with an INFO line,
    `Copying <path>: its changes came at another path until the event queue ran empty`.
- **Way out:** none needed.
- **Why:** the kernel tells a move in two halves, and a backup can fall between them.
- **Revisit when:** it is seen on the live jobs, or a live tree shows long stretches with no empty queue.
- **Approved:** 2026-10-27, "Known limitation (Recommended)"; widened 2026-11-05, "Known limitation (Recommended)". The third point: 2026-11-09,
  "Accept: next version (Recommended)", then "Approve as corrected (Recommended)".

### One folder renamed back and forth thousands of times in one batch

- **Kind:** known limitation.
- **What the operator sees:** the work grows with the square of the trips: 3,000 round trips of one folder, with one file written in it at each, take
  14 s of CPU, 6,000 take 57 s. For a folder of 5,000 subfolders 12,500 trips add some 460 s, as each move walks the folder again. Even 50,000 moves
  of different paths stay under a second.
- **Why:** nobody has met it.
- **Revisit when:** a real workload does this.
- **Approved:** 2026-10-26, "Known limitation (Recommended)".

## Names, paths, links and files that the vault cannot hold

### A name the vault's filesystem can't hold is left out

- **Kind:** known limitation.
- **What the operator sees:** an entry with a name in its path that the vault's filesystem cannot hold is left out, a folder with all under it, with
  its `NOT BACKED UP` line. Renamed to such a name, it is gone from the new version. Off a pool:
  - A name longer than the filesystem takes: 255 bytes on ext4, XFS, f2fs and btrfs, which is 85 Chinese or Japanese characters. A disk on NTFS, exFAT
    or vfat can hold longer ones. `a name in its path is longer than the limit of <n> the vault's filesystem reports; ...` or
    `the vault's filesystem refused a name in its path (File name too long); ...`.
  - A name whose bytes are not UTF-8, on a vault on NTFS. `the vault's filesystem cannot store a name in its path (<the error>); ...`.
  - A name that Windows reserves, with the same line, where a Windows share or an NTFS vault mounted with `windows_names` refuses it: one with
    `" * : < > ? |`, a backslash or a control character, one that ends in a space or a dot, or a device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1` to
    `COM9`, `LPT1` to `LPT9`, with an ending or without). A share as a rule refuses the backslash alone.
  - A name with a backslash, on every vault on ntfs3, as its links read back with a slash.
    `a name in its path holds a backslash, which the vault's filesystem (ntfs3) reads back as a slash in the vault's links...`.

  Where the vault cannot be asked whether it takes such a name, the attempt fails:
  `cannot ask the filesystem of <job vault> whether it takes a name of <n> bytes: <error>`.

  While `windows_names` is on, the delete of a reserved name that a version holds is not recorded, and its move to a name that the vault takes leaves
  both names in the newest version, until a backup with the option off.

  Entries of their own tell of a vault on a pool ("On a mergerfs pool, a name is judged by ..."), of a name that a version holds already, on a pool or
  off one, where the job can stop with `Job failed: cannot write <entry> anew: ...` ("On a mergerfs pool, a name a version holds that the rules now
  refuse ..."), of two names that differ in case alone, and of a restore onto such a filesystem ("A symlink the vault can't hold is left out").
- **Way out:** a shorter name or one that the vault takes, or a vault on ext4, XFS, f2fs or btrfs; the entry is backed up at its next change or the
  next whole comparison. A name that must not be backed up goes into the skip list.
- **Why:** a version holds an entry by its own name, to be browsed. Another form of the name would need a map back in everything that reads a version.
- **Revisit when:** a NOT BACKED UP alert names such a name, a job's attempt fails at one, or ntfs3 keeps a link's backslash.
- **Approved:** a name that is too long: chief's decision, 2026-12-09, under the user's pick of 2026-11-09, "Accept: leave it out, warn
  (Recommended)"; off a pool the vault asked by trying: the user's answers, 2026-12-07, "Ask the vault first (Recommended)" (Q48 (a)) and "Ask there
  too (Recommended)" (Q55 (a)). A name that the vault cannot store: the user's answer, 2026-12-08, "Leave it out, warn (Recommended)" (Q60 (a)), whose
  text read "such a name is left out with its NOT BACKED UP line (the vault's filesystem cannot store the name) and the job goes on". A backslash: the
  user's answer, 2026-12-15 (Q102 (a), "Leave them out, with the line (Recommended)"), whose text stands in "A symlink the vault can't hold is left
  out". Reserved names where the vault is not asked: chief's decision, 2026-12-09 (Q65 (a)). A held reserved name in the newest version under both
  names: chief's decision, 2026-12-15 (Q86 (2)). Round 0.55.9's clauses.

### Two names that differ in case alone, on a vault that takes them for one

- **Kind:** known limitation.
- **What the operator sees:** the vault is on a share whose server does not tell upper case from lower, or in an ext4 or f2fs folder with casefold,
  and a monitored folder holds two such names: `Makefile` and `makefile`, or a folder `Sub` and a file `sub`. One is left out, a folder with all under
  it, with its `NOT BACKED UP` line, `the vault's filesystem takes two names for one: sub beside Sub; ...`. The one that the newest version holds
  stays; of two new ones the one that is copied first, a folder before a file. `history` and `restore` of the other name give the held one's entry and
  say so. Casefold takes two ways to write an accent for one too. What older versions lost to an older release stays lost; the first start puts the
  newest one right. No older version loses anything by what follows:
  - Two such names, made in one backup with a third one between them, can fail every backup until one of the two is renamed (two folders: that one
    backup alone). Where one is a file moved onto the other, the new version can hold one file's text under the other's name, with no line, until the
    next start.
  - Once the held one is renamed away, the next versions can lack the other, with its line, until it changes or reverberator starts anew. So it always
    is with two names that differ in a character that shows nothing (a soft hyphen, a zero-width space, U+FE0F). A pair of that kind that an older
    release backed up stays one file, with no line, until one of the two is removed and the daemon started again.
  - On a server that lists a name otherwise than it was written (HFS+ takes an accent apart), a second name can be written over the held one, with no
    line in that backup.
  - On a pool where the disk with the vault database tells upper case from lower and another disk does not, the newest version holds one file for both
    names, with no line, and a restore of the other name can place a broken link, exit 0.
  - On a vault that takes two ways to write an accent for one and tells the cases apart (ZFS with normalization), `history` and `restore` do not say
    that they show the other name's entry. `history` can show a version as `changed` in which nothing changed, and of a folder leave versions out;
    `restore` from an older version can place a broken link, exit 0.
  - A rename in case alone (`mv readme README`) copies the entry whole on a share that shows other modes or owners than the files have, and where it
    was made while the daemon was down; else it copies nothing.
  - Of two large new names both are copied before one is let go, so the backup needs room for both.
  - A folder renamed and removed in one backup reads `deleted`, with nothing below it named by `--files`.
  - On a share, a look into the vault by the other spelling makes the kernel log `Autodisabling the use of server inode numbers`. The versions stay
    right.
- **Way out:** rename or remove one of the two: the next backup holds what is there then, with no restart. Give `history` and `restore` the name as
  the version's folder lists it.
- **Why:** the second name would put its own contents under the first one's. Each mend that was tried for the rare states cost more than it gave.
- **Revisit when:** a vault on such a filesystem has to take trees with many such names, or one that takes two ways to write an accent for one is
  known.
- **Approved:** one of two such names left out: chief's decision, 2026-12-24 (Q179 (a)), on the user's pick of 2026-11-09, "Accept: leave it out, warn
  (Recommended)". What stays there: chief's decision, 2026-12-25 (Q206 (a)). The first two points: chief's decision, 2026-12-26. Accents, for
  `history` and `restore`: chief's decision, 2026-12-27.

### A Samba share lists a few names that Windows reserves under short ones

- **Kind:** known limitation.
- **What the operator sees:** the vault is on a share of a Samba server, and a file or folder is named as Windows names its devices (`CON`, `aux.c`,
  `nul.txt`, `LPT1`; not `COM5` or `com5.c`). The server lists it under a short name of its own, `aux.c` as `AHY9U3~9.C` say. Every version keeps what
  it held, it opens by its own name, and `history` and `restore` of its own path find it. But:
  - A look into a version's folder shows the short name, and **a restore of the folder gives the file under it**, exit 0, with no word. A file of that
    short name in the monitored folder, as a restore of the folder puts it there, takes its place with no line: the newest version then holds the
    second one's text as `aux.c`.
  - A daemon killed just as it hands a folder so named over to an older version, and started again within a second, leaves the older versions without
    that folder; the newest has it. What an older version lost before 0.56.7 stays lost.
  - A server set to `mangling method = hash` (not the default) uses short names that reverberator does not know. The job can then fail at every start,
    and older versions can show a file's newer text or lack it.
- **Way out:** restore such a file by its own path, or rename it. `mangled names = no` for the share in the server's smb.conf, set before the first
  backup, ends all of this. Set later, it hides such files in the older versions from a person who follows their links by hand; `history` and
  `restore` still give them, a restore of the folder maybe as `aux.C`. Set back, all is as before.
- **Why:** a folder's links are made by the names it lists, and only the server knows which name a short one stands for.
- **Revisit when:** somebody restores such folders often.
- **Approved:** chief's decision, 2026-12-26. The moment in which an older version loses such a folder: chief's decision, 2026-12-27.

### A path the vault can't hold is left out

- **Kind:** known limitation.
- **What the operator sees:** an entry whose path below the monitored folder is longer than 3,526 bytes is left out, a folder with all under it, with
  its `NOT BACKED UP` line,
  `its path below the monitored folder is longer than 3,526 bytes; the vault keeps what it holds of it, and this version adds nothing of it; ...`. So
  it is wherever the vault lies.
  - A folder moved to a longer place is renamed as ever. What would be too long in it there leaves the version at that move, with its line, and so
    does, with no line, what the skip list names there. The change list names each deleted, at its old place. An entry on a disk that is out at that
    moment has no line of its own.
  - An entry with a longer path that 0.56.11 or an older release stored stays while it is unchanged, with no line. Changed, it keeps its last copy,
    with the line; deleted, or moved, it goes from its old place as any other. One whose path in the vault is past Linux's own limit: "Entries of
    older releases past Linux's limit on paths".
- **Way out:** a shorter path in the monitored folder.
- **Why:** Linux takes no path of more than 4,095 bytes. The rest is room for the job's folder in the vault (474 bytes at the most), the version's
  folder and a pool's longer disk path, so that one number holds wherever the vault is moved.
- **Revisit when:** a NOT BACKED UP alert names a path too long for the vault.
- **Approved:** the user's answer, 2026-12-25 (Q188 (a)), "One fixed limit (Recommended)", in place of their picks of 2026-12-05 (Q39) and 2026-12-07
  (Q43); before it 2026-11-09, "Accept: leave it out, warn (Recommended)", for a symlink, and for every entry chief's decision, 2026-11-15, on that
  pick.

### Entries of older releases past Linux's limit on paths

- **Kind:** known limitation.
- **What the operator sees:** the newest version holds an entry that 0.56.11 or an older release stored, and its path in the vault is longer than
  4,095 bytes now: the vault was moved, or is spelled, longer since, or the path had just 4,095 bytes and the version's number got a digit more (V9 to
  V10). Nothing that is in the vault is lost.
  - An entry that you delete, move away or name in the skip list **stays in the new versions all the same**, with its `NOT BACKED UP` line at each
    backup, and the job goes on. On a pool, or a filesystem that cannot exchange two names in one step, one attempt can fail first, with
    `File name too long`.
  - A delete, a rename or any change in a folder above it can fail every backup, with `File name too long` in the line
    (`recording <path> in <version> failed: ...`, say), where the path of that folder is too long for the vault's links (1,023 bytes on XFS). So it is
    on a pool, too, with an entry that is past the limit only by its path on the disk that holds it.
  - A backup that is cut part way there can fail each attempt after it in the same way. And a kill right before its commit, or a lost vault database,
    can leave the entry without its record: each start then says `NOT BACKED UP` of it though the version holds it, and no size counts it.
  - `history` says of it `cannot be read in the vault: its path in the vault is past the limit of 4,095 bytes, where no look reaches: ...`, and
    `restore` fails for it, each with exit 1; `restore --version <n>` gives it back from an older version whose path still fits.
- **Way out:** move the vault to a shorter path, or, off a pool, give its Vault Path through a shorter link, or, on a pool where only a disk's own path
  is too long, mount the disk with the longest path at a shorter one; then restart reverberator. Each version reads whole again, and the job goes on.
  - How much shorter: the bytes of the path in the line, less 4,095, and one more; on a pool also the bytes by which the longest disk's path is longer
    than the pool's mount point. Where the next attempt names another path, take off more.
  - Where the path cannot be shorter, remove the entry from every version, by the folder above it (`rm` takes no path that long), together with the
    vault database `.reverberator_manifest.sqlite`; the next backup lists the newest version anew. That loses the entry in every version that shares
    its copy.
- **Why:** Linux refuses such a path at every look and write. To go by the folders' handles in place of paths would be a round of its own, for paths
  that are stored no more.
- **Revisit when:** a job is stopped so.
- **Approved:** chief's decision, 2026-12-31 (Q292 (a)); a deleted entry that stays, and one that is too long only on its disk: chief's decision,
  2026-12-31 (Q295 (a)). A backup cut part way: chief's decision, 2026-12-23 (Q156 (a)); the entry that no size
  counts: chief's decision, 2026-12-23 (Q165 (a)); an entry removed by hand: chief's decision, 2026-12-01 (Q29 (a), "Known limitation (Recommended)").

### A job vault path past 474 bytes stops every backup at the vault database

- **Kind:** known limitation.
- **What the operator sees:** the real path of a job's folder in the vault, with links followed, is longer than 474 bytes. Every backup fails as it
  opens the vault database, with a line that names the limit and the bytes to take off. `history` and `restore` still show the versions; once the
  daemon has refused the vault they repeat its line and exit 1.
- **Way out:** move the vault, or shorten a folder's name above it, then point the job at the new place and restart reverberator. A link to the folder
  does not help.
- **Why:** SQLite opens no database whose path is longer than 504 bytes, and to keep the database elsewhere would part it from the vault it describes.
- **Revisit when:** a job's vault path has to be longer than that.
- **Approved:** chief's decision, 2026-12-01 (Q30 (a), "Known limitation (Recommended)"). Round 0.55.9's clauses.

### A symlink the vault can't hold is left out

- **Kind:** known limitation.
- **What the operator sees:** a symlink whose text the vault cannot hold is left out, with its `NOT BACKED UP` line. Three kinds:
  - The text is too long: on an XFS vault 1,024 bytes and more (ext4 and f2fs take up to 4,095).
    `a symlink whose text or path is longer than the vault's filesystem takes; ...`
  - The text holds bytes that are not UTF-8, on a vault on NTFS.
    `a symlink whose text the vault's filesystem cannot store (its bytes are not UTF-8); ...`
  - The text holds a backslash, on a vault on ntfs3 (Linux's own NTFS driver), which reads it back as a slash.
    `a symlink whose text the vault's filesystem reads back otherwise (a backslash as a slash); ...` Versions that 0.56 made keep such a link,
    slashed. ntfs-3g keeps such a text.

  On a pool, a whole comparison that meets only such links makes a version that changes nothing each time.

  A restore does the same where its target cannot hold a link, or cannot store a name (bytes that are not UTF-8 onto NTFS, a backslash onto a share):
  it restores everything else, names the entry, and exits 1.
  `FAILED <rel>: not restored: the target's filesystem cannot hold a link that long (its text or its path)`,
  `...: the target's filesystem reads a backslash in a link's text back as a slash`, or cp's own words. To run it again does not help, unless a disk
  of the vault's pool was out: then the restore keeps its folder private and offers a run again.
- **Way out:** a shorter text, or a vault (for a restore, a target) on ext4 or f2fs.
- **Why:** a version holds a link as a link, to be browsed. To keep its text another way would add code, and a file would stand where the link was.
- **Revisit when:** someone needs such links kept on an XFS vault, or ntfs3 keeps a link's backslash.
- **Approved:** 2026-11-09, "Accept: leave it out, warn (Recommended)". A text that is not UTF-8: chief's decision, 2026-12-09, under that pick. A
  backslash: the user's answer, 2026-12-15 (Q102 (a), "Leave them out, with the line (Recommended)"), whose text was "On an ntfs3 vault every new name
  holding a backslash is left out with its NOT BACKED UP line (for a folder, everything below it). 0.56 backed these up. A version then always reads
  as it was backed up."; the question named the links too. Round 0.55.9's clauses, a restore's among them. A link with a backslash that a restore's
  target reads back as a slash: chief's decision, 2026-12-17 (Q123 (a)).

### A file longer than the vault's filesystem takes is left out

- **Kind:** known limitation.
- **What the operator sees:** a file that is longer than the vault's filesystem takes is left out, often a sparse disk image: ext4 ends at 16 TiB,
  f2fs at 3.94 TiB (both with 4 KiB blocks). Its `NOT BACKED UP` line says
  `a file longer than the vault's filesystem takes; the vault keeps what it holds of it, and this version adds nothing of it`. A file that grows past
  that length keeps its last copy in the versions.
- **Way out:** a vault on XFS takes it.
- **Why:** the vault's filesystem has no room for its length, however little is in it, and a version holds a file as itself, to be browsed.
- **Revisit when:** somebody's vault meets it and cannot move.
- **Approved:** chief's decision, 2026-12-25, under the user's pick of 2026-11-09, "Accept: leave it out, warn (Recommended)".

### A FIFO, a socket or a device node that the vault's filesystem refuses is left out

- **Kind:** known limitation.
- **What the operator sees:** a FIFO, a socket or a device node that the vault's filesystem refuses (a Windows share, sshfs) is left out, with its
  `NOT BACKED UP` line; a version that holds one keeps it.
- **Way out:** leave such entries out by the skip list, or keep the vault on a Linux filesystem.
- **Why:** a version holds an entry as itself, to be browsed.
- **Revisit when:** somebody needs such entries kept on a vault that refuses their kind.
- **Approved:** chief's decision, 2026-12-26.

## Owners, modes, times and attributes

### Where the vault refuses an owner, a mode or an attribute, each whole comparison can make a version

- **Kind:** known limitation.
- **What the operator sees:** the vault cannot take the owner, the mode, a time or an extended attribute (an access list, say) of an entry. The log
  says so, by an ERROR line with a traceback or the WARNING `Copied <file> to <copy> without all of its metadata: <cp's line>`, and the entry is tried
  once more at the next comparison that meets it.
  - Where its attributes alone fail, it is then left as it is, and a restore gives it back so. The try makes one version that changes nothing (up to
    three, where it came within a minute of the entry's last change).
  - Where its owner, mode or time stays different, every comparison that meets it copies it again, and each makes a version that changes nothing.
    **Under Keep N Versions the old versions go for these.** So does a symlink whose owner is not kept (a daemon that is not root's, or ntfs-3g
    without `permissions`).
- **Way out:** mount the vault so that it keeps owners, modes and access lists, and run reverberator as root.
- **Why:** without a mark no comparison would try a failed copy again, as nothing of the monitored entry changed. To give up for good on a wrong owner
  or mode would take a second mark with rules of its own.
- **Revisit when:** such failures are seen in the log; for the retry within a minute, a log shows such a pair.
- **Approved:** 2026-11-04, "All three (Recommended)"; the one retry: 2026-11-17, "Build the retry (Recommended)"; copied again at each comparison:
  2026-11-26, "Accept it as built (Recommended)". Round 0.55.9's clauses. Files too: the user's answer, 2026-12-09 (Q69 (a)), "The same for files
  (recommended). One retry, then the file is left with whatever attributes the vault did take, and the mark advances. One caveat you already accepted
  for folders: if the failed copy also left the mode or owner wrong, the file is still copied again at each comparison." A FIFO, a socket or a device
  node as a file: chief's decision, 2026-12-15 (Q86 (6)). The two more versions, once: chief's decision, 2026-12-13 (Q77 (a)).

### An extended attribute that an attribute sync of a file cannot give is left out without a line

- **Kind:** known limitation.
- **What the operator sees:** only a file's attributes changed, and the vault refuses one of its extended attributes (an access list is one, too), as
  not permitted or not valid. The versions lack it, with no line, and a restore gives the file back without it. So it is, too, with an attribute that
  the vault keeps none of, where another change is backed up at the same time. Everything else is told: a copy and a folder by a WARNING (from
  0.56.8), a full disk or an I/O error by an ERROR line and one more try.
- **Way out:** a vault on a filesystem that takes the attributes (ext4, XFS, f2fs, btrfs).
- **Why:** to tell it, the attributes of both sides would have to be read after every sync, against "as light and as fast as possible" (2026-11-03).
- **Revisit when:** a restore is found missing attributes.
- **Approved:** the user's answer, 2026-12-14 (Q76 (a)), "Known limitation (Recommended)", whose text was "One README line: such an attribute is
  dropped silently. Telling it would need both sides' attributes read after every copy."; it narrows their pick of 2026-11-09, "Accept: leave it out,
  warn (Recommended)". The exception for ntfs-3g, which answers success and keeps nothing: chief's decision, 2026-12-15 (Q101 (a)). A file copied
  whole says so again since 0.56.8, as they picked on 2026-11-09: chief's decision, 2026-12-27.

### An extended attribute that the vault cannot hold as it is can make a version that changes nothing at a start

- **Kind:** known limitation.
- **What the operator sees:** a vault keeps extended attributes but not this one as it is: there is no room (ext4 and f2fs have some 4 KiB for all of
  one entry), the pool is mounted with `xattr=noattr`, or an NFSv4 server gives an access list back in another form. The next whole comparison then
  makes a version that changes nothing (without room, one more can follow), if since the last one such a file was backed up within a minute of its
  change or got another name (a hard link), or something was made or removed in such a folder. With Only Sync Attributes off the file is copied whole.
  Then it rests until the same happens again.
- **Way out:** a vault on XFS has more room; mount a pool without `xattr=noattr`.
- **Why:** only trying tells. An answer kept from the last try was built, and hid an attribute that was taken away and set again once there was room.
- **Revisit when:** somebody has a vault where each start does this.
- **Approved:** chief's decision, 2026-12-29 (Q256 (a)), widening the user's pick of 2026-12-09 ("One retry, then the file is left with whatever
  attributes the vault did take, and the mark advances").

### On ntfs-3g mounted without permissions, a mode or an owner is not kept

- **Kind:** known limitation.
- **What the operator sees:** the vault is on ntfs-3g without `-o permissions` (its default). `chmod` and `chown` answer success there and keep
  nothing: every entry shows 0777 root:root. So each whole comparison makes a version for the entries whose mode or owner is another, and under Keep N
  Versions the history shrinks to the last N of these. The versions, and what is restored from them, have the mount's mode and owner, with no line;
  only the top folder of a whole-job restore by root gets its own.
- **Way out:** mount ntfs-3g with `-o permissions`.
- **Why:** it is a mount option that you set. To notice it would cost a write at every backup.
- **Revisit when:** a vault goes on ntfs-3g.
- **Approved:** the user's answer, 2026-12-15 (Q97 (a), "README line, no code (Recommended)"), whose text was "reverberator's recommendation: the
  README and the limitation entry say to mount ntfs-3g with `-o permissions`; no code, and nothing warns at run time."; it narrows their pick of
  2026-11-09, "Accept: leave it out, warn (Recommended)" (the question said so).

### A vault on NFS 4.2 can lose the time of each file

- **Kind:** known limitation, of the kernel's.
- **What the operator sees:** the vault is on an NFS mount of version 4.2, and its copies have the time at which they were copied in place of the file's
  own, with no line. A restore gives the files that time. What is in them is right. `cp -a`, `cp -p`, `rsync` and `touch -d` do the same on such a
  mount: the server drops a time that is set back while the client holds the file's times. Seen with Linux 7.0.14 on both sides, and told by others
  from 6.17 on; not every kernel does it.
- **Way out:** mount the vault with `vers=4.1`. To see whether yours does it: `touch -d 2001-01-01 FILE` on the mount, mount it again, and look at the
  file's time. What was written before keeps the wrong time until it changes and is copied again.
- **Why:** no order of writing, flushing or waiting on our side ends it. A mend for the kernel is in review (linux-nfs, September 2026).
- **Revisit when:** that mend is in the kernels that people run.
- **Approved:** chief's decision, 2027-01-01 (Q300).

### A vault on a CIFS share keeps no owners

- **Kind:** known limitation.
- **What the operator sees:** a share keeps no owners, and without SMB3's POSIX extensions no modes. So each whole comparison makes a version for the
  entries whose owner (or mode) is not the share's, and under Keep N Versions the history shrinks to the last N of these. With `posix`, each copy of
  such an entry also logs a WARNING that its owner was not kept, and group and others have no rights on it. The versions, and what is restored from
  them, have the share's owner, and without `posix` its modes. The monitored folder's own record is not kept either: the first backup after each start
  says so, and a whole-job restore then gives the top folder the version folder's owner and times and closes it to others (0700).
- **Way out:** keep the vault on a Linux filesystem where owners count. On a share, mount it with `nobrl` and `mfsymlinks`, without which no first
  version can be made, and with `posix`, where the server has it (Samba: `smb3 unix extensions = yes`), for the modes.
- **Why:** the share cannot keep them, and to learn what one keeps would cost a try at every backup. The user chose the same for ntfs-3g.
- **Revisit when:** a vault goes on CIFS.
- **Approved:** chief's decision, 2026-12-20 (Q130 (a)). As the user's Q97 (a) for ntfs-3g, it narrows their pick of 2026-11-09, "Accept: leave it
  out, warn (Recommended)".

### On a vault on NTFS or a CIFS share, a change inside one 100-ns unit is not found

- **Kind:** known limitation.
- **What the operator sees:** NTFS and Windows shares keep times to 100 ns, so on such a vault, or a pool with an NTFS disk, times are compared at
  that unit (ntfs3, fuseblk, cifs, smb3). A change that moves the time by less, keeps the size and the first and last 64 KiB, and that no event told
  is not found.

  On these vaults a time cannot be kept as it is, so each whole comparison copies the entry again and makes a version that changes nothing. Under Keep
  N Versions the history shrinks to the last N of these versions. It happens with:
  - ntfs-3g, for a file time before 1970 that is not a whole second (reported upstream, https://github.com/tuxera/ntfs-3g/issues/253);
  - ext2 and ext4 made with 128-byte inodes, and a share whose server keeps times to the second;
  - ntfs-3g mounted straight on an image file, for every file.
- **Way out:** another filesystem for the vault; ntfs-3g mounted from a block device.
- **Why:** the vault cannot hold the finer time, and every other route costs every vault: a try of the unit at each backup, or this limit for all.
- **Revisit when:** a vault goes on a filesystem with coarser times, or on ntfs-3g with files from before 1970; such a change is found missed; or an
  ntfs-3g release mends its times.
- **Approved:** chief's decision, 2026-12-15 (Q96 (a)). The CIFS clause: chief's decision, 2026-12-17 (Q110 (a)). The time before 1970 on ntfs-3g:
  chief's decision, 2026-12-17 (Q109 (a)).

### On an ntfs3 vault a device node is left out, and a node a version already holds, or a monitored ntfs3 tree holds, reads 0:0 after a mount

- **Kind:** known limitation.
- **What the operator sees:** before Linux 7.1 ntfs3 loses the number of a device node at the next mount. So on a vault on ntfs3, or a pool with such
  a disk, a device node is left out, whatever the kernel that runs, with its `NOT BACKED UP` line,
  `the vault's filesystem (ntfs3) may be read under a kernel before Linux 7.1, ...`. One that a version holds already reads 0:0, and a restore makes
  it so, with no line. The nodes of a monitored folder on ntfs3 read 0:0 after a mount and are backed up so. A node that is 0:0 (overlayfs uses them)
  is kept.
- **Way out:** make the node again by hand after a restore (`mknod`). A vault on ext4, XFS or f2fs, or on ntfs-3g with `permissions`, keeps the
  numbers.
- **Why:** a vault that is written under a mended kernel may be read under one that is not.
- **Revisit when:** Linux 7.1 or later is the common kernel.
- **Approved:** chief's decision, 2026-12-20 (Q126 (a)), for the vault side, a node at 0:0 kept; the monitored half left to the main session, left out
  only where its own filesystem is ntfs3 by the mount table "or that half is dropped and the entry says so" (chief, 2026-12-20), and dropped by it
  that day.

### On an ntfs3 vault, or a pool with an ntfs3 disk at its place, a name holding a backslash that a version already holds keeps its last copy, and the versions before read it slashed

- **Kind:** known limitation.
- **What the operator sees:** a version from 0.56 or older, or from another disk, holds a name with a backslash, and the vault is on ntfs3 now. The
  entry stays in the newest version as it was last backed up: its changes are left out, with its `NOT BACKED UP` line, and the job goes on. (On a
  vault that is mounted with `windows_names` since, off a pool, it stops: "On a mergerfs pool, a name a version holds that the rules now refuse ...".)
  The older versions show it as a broken link, or as another entry, as ntfs3 reads the backslash in the vault's links as a slash. Its delete is backed
  up, and so is its move to a name without a backslash. Moved to another name with a backslash, it is in the newest version under neither name.
- **Way out:** rename or remove such names in the monitored folder.
- **Why:** ntfs3 reads the links so whatever its options, so to stop the job would protect nothing.
- **Revisit when:** a vault on ntfs3 holds such names.
- **Approved:** the user's answer, 2026-12-15 (Q98 (a), "The job goes on (Recommended)"), whose text was "A known limitation: the name's changes are
  left out with the line; the README says to rename or remove such names."; it goes against their Q66 (d) pick of 2026-12-09 ("A plain line and the
  stop") for these names, as the question said. Such a name moved to another one with a backslash: chief's decision, 2026-12-15 (Q98 (a) read with
  Q102 (a)).

### A vouched chmod keeps a checked copy checked

- **Kind:** known limitation.
- **What the operator sees:** under Only Sync Attributes, two rare losses of a mode, an owner or an attribute, never of a file's contents:
  - The vault's disk loses a copy's new mode or owner after it had said that it was written (up to 0.56.6 also by a write error or a power cut in the
    seconds after the backup). The vault then keeps the old one while its record says the new one, and restores give the old one until the file
    changes again.
  - A backup is killed after it synced a change of extended attributes alone (an access list, too, where the mode stays) onto a file that the version
    before shares. The next start finishes it with the change in both versions, and `history` does not tell it. A `chmod` or `chown` cut so is listed,
    unless the vault database is lost before that start.
- **Way out:** `touch` the file: the next version holds a new copy with its mode, owner and attributes. An older version keeps what it has.
- **Why:** to mark such copies would make the next whole comparison read each one back after a `chmod` of a large tree. Of a killed backup nothing is
  left that tells.
- **Revisit when:** a restore is seen giving an old mode or owner after a power loss or a write error.
- **Approved:** 2026-10-28, "Keep checked, known limitation (Recommended)". The sentences on a killed backup: chief's decision, 2026-12-25 (Q204 (a)).

### A top folder with more than about 2.9 KiB of extended attributes keeps them out of its record

- **Kind:** known limitation.
- **What the operator sees:** the monitored folder itself has more than about 2.9 KiB of extended attributes, and the vault is on ext4 or f2fs, where
  all attributes of one folder share some 4 KiB. The versions then keep the folder's owner, mode and times without them, with one line in the log,
  `The extended attributes of <folder> do not fit in one attribute of <version folder> (<error>): ...`, and a whole-job restore gives the top folder
  none of them. A change of these attributes alone makes no version. Files and other folders are not affected.
- **Way out:** keep them in a file in the monitored folder: as root, in that folder, `getfattr -d -m - . > <file>`. After a restore, in the restored
  folder, `setfattr --restore=<file>` gives them back. Or keep the vault on XFS.
- **Why:** folders with that many attributes are rare. To keep them would take a second form of the record.
- **Revisit when:** a top folder with more attributes than that is backed up, or a whole-job restore is found missing them.
- **Approved:** chief's decision, 2026-11-22 (Q20 (a), "Known limitation (Recommended)"), a part of what "Fixes round (Recommended)" (2026-11-14) had
  put in the round after 0.55.6. Widened to a change of those attributes alone making no version (Q31 (a), "Known limitation (Recommended)"): chief's
  decision, 2026-12-01.

### A top folder's record that cannot be written twice in a row makes a version that changes nothing

- **Kind:** known limitation.
- **What the operator sees:** a backup has nothing new but the monitored folder's own owner, mode, times or attributes, and the vault's disk refuses
  to write their record (an I/O error or a full quota). That attempt fails,
  `cannot write the record of <folder>'s own metadata on <version folder> ...`. Where the next one cannot write it either, it makes a version that
  changes nothing, once in a run of the daemon as a rule. A backup that has other changes goes on without the record: the folder's new owner or mode
  is then in no version, and `history` shows no change of it, until a later backup writes the record or reverberator is restarted.
- **Way out:** look at the vault's disk or its quota, then restart reverberator.
- **Why:** to fail every attempt would stop a job for one folder's mode. A record that cannot be written twice is a disk that fails.
- **Revisit when:** either is seen with a disk that is not failing.
- **Approved:** chief's decision, 2026-12-07 (Q54 (a)). Round 0.55.9's clauses.

### A touch of the top folder just before a backup reads it is kept but not named

- **Kind:** known limitation.
- **What the operator sees:** the monitored folder itself is touched while a backup is under way, and only its time changes. The version holds the new
  time and a restore gives it, but `history` of the folder shows no row for it. A `chmod`, a `chown` or an attribute set in that moment is named.
- **Why:** to name it, every backup that makes, deletes or renames something in that folder would name the folder too.
- **Revisit when:** a top folder's `history` is found missing a change its versions hold.
- **Approved:** chief's decision, 2026-12-01 (Q32 (a), "Known limitation (Recommended)").

### A daemon not run as root cannot search its own vault copy of a folder of mode 0644 or 000

- **Kind:** known limitation.
- **What the operator sees:** run reverberator as root, as its service unit does; run as another user it warns at its start. A version keeps a
  folder's mode, so such a daemon can shut itself out of its own copies. The job then fails at every attempt with `[Errno 13] Permission denied`, also
  once the monitored folder is open again:
  - after a folder was made 0644 while the daemon was down, or 000 and then opened again;
  - after a folder that is the daemon's own lacks write for its owner (0555), at every change below it;
  - after the folder around one that was backed up closed (000) is renamed;
  - after a folder was closed (000) and moved, and the daemon was killed in that backup.

  A removed version that holds such a folder leaves its space taken, with a line at each scan,
  `Cannot remove <staged>, what is left of <the version's path>, for now: <cause>`. An attribute that the vault refused, on a file without write for
  its owner, stays missing with no line.
- **Way out:** open the monitored folder (`chmod 755 <folder>`), then let one attempt run as root. For a daemon that stays another user, `chmod u+rwx`
  on the copy that the `FAILED` line names does it too (not for the 0555 folder), but the older version then holds that mode in place of the real one.
  Neither helps while the monitored folder is still shut.
- **Why:** to work inside copies that shut out their owner touches every look and write in a version: a design of its own for a mode that the service
  does not run in.
- **Revisit when:** reverberator is to run as a user other than root.
- **Approved:** chief's decision, 2026-12-09 (Q68 (a)). The 0555 folder: chief's decision, 2026-12-15 (Q83 (a)). The retry without owner write:
  chief's decision, 2026-12-15 (Q86 (1)). The folder around a closed one, and the kill: chief's decision, 2027-01-01 (Q304 (a)).

## Size limits, full disks and versions that change nothing

A vault that keeps no owners, modes or fine times (NTFS, a Windows share) can make a version at each whole comparison: see [Owners, modes, times and
attributes](#owners-modes-times-and-attributes).

### A vault takes more of the disk than its size limit counts

- **Kind:** known limitation.
- **What the operator sees:** a job's vault takes more room than `status` and its Backup Size Limit say, or passes the limit for a while.
  - Old versions go right after a backup, by what each really takes. So while one runs the vault holds one version more, and can be over a limit by
    it.
  - The versions' own links are in no size: some 4 KiB each on f2fs. One file changed in a folder of 5,000 entries so took 20.6 MB of the disk while
    `status` and the limit saw 4 KiB. An inode limit counts them.
  - A small file counts by its length and takes a whole block, 4 KiB mostly: 2,000 files of 100 bytes count 0.2 MB and take 8 MB (a mail folder, a
    source tree).
  - A folder counts 4 KiB, and a file its length, or the room its copy takes, where it has 1 MiB or more and that is less (a disk image with holes):
    in the newest version only once a backup that is over the size limit has looked at it. Until then `status` can show more than the disk holds, and
    a start can warn that the vault is over its limit; the next backup looks before any version goes.
  - A large file with holes whose copy cannot be looked at (a daemon that is not root's) counts its whole length: versions that would fit can go, down
    to two, with no line that names the file.
  - On ZFS, also behind a network share, a file of 1 MiB or more tells what it takes only some five seconds after it was written. So the newest
    backup's large files count too little when the limit is looked at, and an old version that should go can stay, at each backup, with no line.
    Nothing is lost by it.
- **Way out:** leave room on the vault's disk above the limit: a larger disk ([how](reference.md#after-a-move-to-another-disk)), or a lower limit for
  a new job (on ZFS lower by one backup's large files). A limit lowered on a vault that holds more removes its oldest versions.
- **Why:** what a link takes differs from one filesystem to the next. To look at each large copy at every backup would be work for the few files with
  holes, and to count one that cannot be looked at as nothing would hide the many that have none.
- **Revisit when:** a vault's disk fills ahead of its limit, or versions go for a large file whose copy cannot be looked at.
- **Approved:** the versions' links: 2026-11-06, "Correct the text (Recommended)", under "Known limitation (Recommended)" of 2026-10-26. Old versions
  after the backup: the user's answer, 2026-12-27 (Q198), "After the backup (Recommended)", which ends their picks of 2026-10-26 to 2026-11-26 on the
  size that was worked out before a backup. A large file whose copy cannot be looked at: chief's decision, 2026-12-22 (Q139 (a)). ZFS: chief's
  decision, 2026-12-31 (Q297 (a)).

### A vault down to its two newest versions can pass its size limit

- **Kind:** known limitation, already before 0.47.
- **What the operator sees:** the two newest versions stay after each backup, whatever their size. So a job whose monitored folder has outgrown its
  Backup Size Limit (or its inode limit) keeps these two alone, and its vault stays over the limit. Each such backup says so in one WARNING (from
  0.56.6),
  `No older version is left within the Backup Size Limit: <version> and <version> alone take <size> (limit <limit>). To keep older versions, raise the limit or leave folders out (Skip List File)`.
  Once a backup of the job found the disk full, the older of the two goes too, right before the next backup, until the daemon is started again.
- **Way out:** raise the limit, or leave folders out by the skip list.
- **Why:** to remove the only version would leave no backup, and the one before the newest is the one that a person goes back to.
- **Revisit when:** a job's size limit is close to its tree's size.
- **Approved:** 2026-10-28, "Known limitation (Recommended)".

### Size records rounded to 2 decimals

- **Kind:** known limitation, already in 0.43.
- **What the operator sees:** a version's size stands in its change list's name with 2 decimals (`11.54_MiB`). So after a restart the vault's total
  can be off by up to 0.5% a version, too high or too low, and the oldest version can go slightly early or slightly late. The newest version is summed
  exactly before any version goes for its size (from 0.56.3).
- **Why:** it is small, and with more decimals an upgrade would not find the list of a backup that an older release left cut.
- **Revisit when:** a vault's size limit needs to be met exactly.
- **Approved:** 2026-10-23, "Known limitation (Recommended)".

### Versions made by 0.56.2 or older keep the sizes they were named with

- **Kind:** known limitation.
- **What the operator sees:** a version from such a release that alone holds a large sparse file counts the file's whole length, not the room it
  takes. On a job near its size limit the oldest versions can so go early, as before the update. It ends once the old versions are gone.
- **Way out:** a higher limit until then.
- **Why:** each older version would have to be walked once.
- **Revisit when:** a job loses versions to it.
- **Approved:** chief's decision, 2026-12-22 (Q137 (a), with the sentence in reference line 31).

### A FUSE vault with exchange and cached attributes

- **Kind:** known limitation.
- **What the operator sees:** the vault is on a FUSE filesystem that can exchange two names in one step (`RENAME_EXCHANGE`) and keeps a name's
  attributes for a second. The sizes of versions can then read too low, and so can what the Backup Size Limit counts, with no error. Pools are not
  concerned.
- **Why:** to cover it, the link counts would have to be read anew at every backup of every job.
- **Revisit when:** a vault goes on such a filesystem.
- **Approved:** 2026-11-06, "Accept (Recommended)".

### A batch whose only changes are left out can still commit a version

- **Kind:** known limitation.
- **What the operator sees:** a backup whose only differences are entries that it leaves out (an unreadable file, a name, a path, a link's text or a
  device node that the vault cannot hold) makes no version. In these cases it makes one that changes nothing, and under Keep N Versions the oldest
  version goes for it:
  - A file larger than 128 KiB is new or changed, its first and last 64 KiB read, and the read fails between them (a bad sector, say). This comes back
    at every whole comparison and at each backup of the file, with its `UNREADABLE` line. A file that the vault holds as it is makes no version,
    whatever goes bad under it.
  - A file is readable as the backup checks it and not as it is copied a moment later.
  - On a pool, a symlink whose text the vault cannot hold: at each whole comparison.
  - A folder that the vault holds is moved out and back, or made again, with nothing in it changed.
- **Way out:** put a good copy in the file's place, from an older version say (`restore`). Leave the file out by the skip list only if you do not need
  it: the new versions then lack it, and its last copy goes with the older ones.
- **Why:** the check runs before the copy. To be sure it would have to read each file and folder whole, a second time.
- **Revisit when:** such empty versions are seen, as where one file's UNREADABLE alert repeats and `history` shows a new version each time.
- **Approved:** the race of the second point: 2026-11-13, "Accept the race (Recommended)"; the pool: 2026-11-13, "Widen the entry (Recommended)"; the
  folder: chief's decision, 2026-12-07 (Q49 (a), Q58 (a)). Round 0.55.9's clauses. The read that fails between the two ends: 2026-11-15, "Known
  limitation (Recommended)", shown that it leaves a wrong result the rules call always worth fixing and that "Fixes round (Recommended)" (2026-11-14)
  had put its fix in this round.

### A change of attributes alone makes a version, which takes a place under Keep N Versions

- **Kind:** known limitation.
- **What the operator sees:** a `chmod`, a `chown` or a changed attribute makes a version that holds the same contents as the one before, and under
  Keep N Versions the oldest version goes for it. With Only Sync Attributes on, the default, the older versions share the copy of a file, so they
  show its new mode, owner and attributes too; a folder keeps its own in each. With it off the version comes too, the file is copied whole for it, and
  the version before keeps the old ones.
- **Way out:** a larger Keep N Versions.
- **Why:** `history` shows by it that something changed there, and when.
- **Revisit when:** somebody's versions go for it.
- **Approved:** chief's decision, 2026-12-25 (Q202 (a)).

### A full vault disk can stop its jobs until a person frees a little

- **Kind:** known limitation.
- **What the operator sees:** the vault's disk has only some KB free as a backup ends. The backup fails with `database or disk is full`, and where no
  limit lets an old version go so does every attempt after it. No version is lost. The same can happen once after an update from 0.56.8 or older,
  where the disk has no free space at all (`database or disk is full: cannot open the vault database ...`).
- **Way out:** free some room on that disk; the job then goes on by itself. As a backup ends it takes some 30 KiB, up to about 6% of the vault
  database's size (some 6 MiB for 800,000 entries), and 100 to 200 bytes for each file that the backup added; at an update a few KB.
- **Why:** SQLite writes nothing without room for its journal. To remove a version for that room would take one that your limits keep.
- **Revisit when:** a job meets it.
- **Approved:** the full disk as a backup ends: chief's decision, 2026-12-23 (Q157 (a)). The one at the upgrade: chief's decision, 2026-12-22 (Q136
  (a)).

### A backup that found no room as files were renamed over one another can need room for all of them

- **Kind:** known limitation.
- **What the operator sees:** each attempt fails with `No space left on device`, though what is new would fit by now. The backup that met the full
  disk also moved files onto each other's names, as a rotation does (`dump.1` to `dump.2`, `dump` to `dump.1`), and no old version could go before it:
  no limit let one go, or the disk's free room said too much (a pool whose disks are each nearly full, a quota). Nothing that is in the vault is lost.
- **Way out:** free room for these files whole, beside the new ones, then restart reverberator (by itself the next try can be a day away). Do not
  lower a limit for it before you have reckoned what the old versions would give back: they go for good, and it can still fail.
- **Why:** what a failed backup left is finished by a comparison, which knows no moves. A file found at another place is linked from its old copy only
  once the version has let go of the old name, as two names of one file in a version would change together. In a rotation each name is still held by
  the file before it.
- **Revisit when:** a job fails so after a rotation; or the one comparison before the replay is built, which could order such copies.
- **Approved:** chief's decision, 2026-12-31 (Q291 (a)).

## Disks that are out, fail or are mounted another way

### Vault disks mounted outside fstab

- **Kind:** known limitation.
- **What the operator sees:** a disk that is mounted by hand, by a systemd `.mount` unit or by autofs is not known to be out, unless the job's row
  names its filesystem (a filled File System Signature cell).
  - The vault's disk is out at a start: the Vault Path is made in the bare folder below. Where the disk is mounted later and has no such folder, the
    job waits (`vault filesystem not ready`) until reverberator is restarted. With a signature of `N/A`, or an `auto` not filled in yet, the job backs
    up into the bare folder until the disk is mounted, which then hides those versions. An `auto` filled in there names the wrong disk: the job waits,
    with repeated `FAILED` alerts, until the cell is set to `auto` again.
  - The monitored folder is itself the mount point, its signature is `N/A`, and the disk is unmounted. The running attempt fails
    (`the monitored filesystem changed under <folder>`), but the next one, or a start, takes the bare folder for the monitored one: the new version
    records as deleted what that folder lacks. The older versions keep it all, and once the disk is mounted again it is copied back. With a blank
    signature or `auto` the job is held to the disk that it finds its folder on, at the start or at the first attempt that finds the folder: with the
    disk out and its bare folder there, that is the disk below.
  - The monitored folder is given through a link that is pointed elsewhere: the job goes by where the link led at the start, until the next start.
    Only a link that another user can turn, or that was not there at the start, is followed anew, within a minute.
  - Not so at the job's place on a disk of the monitored pool, or above or below it: from 0.56.10 such a disk is known once a backup has seen it
    mounted, and is paused while it is out. One not seen yet: "A disk that is out while its folder is renamed, and rare mounts". At the job's place on
    a disk of the vault's pool it is still not checked: while it is out, what it holds of the vault does not show.
- **Way out:** list the disk in `/etc/fstab`. Or write `auto` into its signature cell and start reverberator with the disk mounted and the folder
  there: once filled in, the job waits while the disk is out. Or stop reverberator before you unmount the disk, and start it once the disk is mounted
  again.
- **Why:** to know such mounts, reverberator would have to read systemd's units and autofs's maps, and `N/A` asks for no check.
- **Revisit when:** a host keeps a vault, or a monitored folder at its mount point, on such a disk or pool.
- **Approved:** 2026-10-28, "Known limitation (Recommended)", then "Fold into that entry (Recommended)" for the start; 2026-10-29, on the signature,
  "Widen it (Recommended)". The monitored folder at the mount point of a pool: chief's decision, 2026-12-05 (Q38 (a)); of a disk: chief's decision,
  2026-12-07 (Q42 (a)); compared once the disk is back: chief's decision, 2026-12-07 (Q41 (a)), built another way: chief's decision, 2026-12-09. Round
  0.55.9's clauses. The job's place on a pool's disk: chief's decision, 2026-12-17 (Q120 (a)); for the monitored pool it ended with 0.56.10.

### A share that systemd mounts on demand, while its server is off

- **Kind:** known limitation.
- **What the operator sees:** the monitored folder or the vault is on an `x-systemd.automount` share whose mount fails at once while the server is off (a
  refused Samba share, a server name that does not resolve, NFS with `retry=0`). After five such mounts within ten seconds systemd gives the unit up
  (`mount-start-limit-hit`): the job waits on after the server is back, and no version is made of the bare folder. It says so: `status` shows it as
  waiting, with the reason, at once, and the log has `FAILED: waiting <N> min for <path>: ...` after 15 minutes and then each hour. Where a try takes long instead, a
  stop of reverberator waits for several such tries (40 to 100 s with a silent server and a mount timeout of 20 s, over 200 s with a plain NFS line to
  a server that refuses): systemd kills the daemon after its stop timeout, 90 s by default, and the next start goes on as after any kill.
- **Way out,** for a share at `/mnt/share`. Its units are `mnt-share.mount` and `mnt-share.automount`; `systemd-escape -p --suffix=mount /mnt/share`
  prints the name. Put it in quotes, as a `-` in the path comes out as `\x2d`.
  - Once the server is back: `systemctl reset-failed 'mnt-share.automount' 'mnt-share.mount'`, then `systemctl restart 'mnt-share.automount'`.
    reverberator needs no restart.
  - So that systemd never gives up again: `mkdir -p '/etc/systemd/system/mnt-share.mount.d'`, then
    `printf '[Unit]\nStartLimitIntervalSec=0\n' > '/etc/systemd/system/mnt-share.mount.d/limit.conf'`, then `systemctl daemon-reload`. Where it has given
    up already, the two commands above come after it. On the `.automount` unit the setting does nothing. While the server is out it costs some 35 to 60
    mounts and 200 to 350 journal lines a minute.
  - For NFS, `nofail,bg` in place of `x-systemd.automount` mounts by itself once the server is back. With `nofail` alone nothing mounts by itself.
- **Why:** a setting of systemd's own ends it, and a change in reverberator covered only some of its looks.
- **Revisit when:** somebody meets it and no way out serves.
- **Approved:** chief's decision, 2027-01-01 (Q303).

### A disk mounted by hand under an unmounted fstab mount point waits

- **Kind:** known limitation.
- **What the operator sees:** `/etc/fstab` names a mount point that is not mounted, and a disk is mounted below it some other way (by hand, by a
  systemd `.mount` unit, by autofs). A job whose vault or monitored folder is on that disk waits, with a `FAILED: waiting` line that names the fstab
  point.
- **Way out:** put the disk in `/etc/fstab`, or mount the fstab point first.
- **Why:** a folder of the system's disk mounted there must not count, or a vault could land on it. To tell those from a disk needs more rules, for a
  layout that is not in use here.
- **Revisit when:** a host mounts a vault or monitored disk that way.
- **Approved:** 2026-10-29, "Revert it, known limitation (Recommended)".

### A disk that is out while its folder is renamed, and rare mounts

- **Kind:** known limitation.
- **What the operator sees:** a disk inside the monitored folder is unmounted, and then its mount point or a folder above it is renamed
  (`mv box box2`). Reverberator follows the rename and keeps what the disk held. Not in these cases: there the files leave the new versions, with no
  line, and the versions before keep them.
  - The folder went into one made right before (`mkdir new; mv box new/`), or was renamed again while the backup of the first rename ran.
  - Reverberator was stopped, that backup failed, or the whole tree, a folder above the renamed one or the disk's own folder was compared just then.
  - One backup holds two renames of the folder, and another folder took a name that it left (`mv cur old.tmp; mv new cur; mv old.tmp old`), or one in
    it, or moved into it, was renamed between the two.
  - The mount point was renamed onto the empty mount point of another disk that is out.
  - `/etc/fstab` names the disk, and its bare folder holds files: once renamed, it counts as given up.
  - On a pool, another of its disks could not tell what it holds of the folder: a second disk that is out, mounted above it, or one that fails. Or one
    backup holds both the rename and the removal of a folder at or below the mount point, or its move to another place. Or the pool keeps paths and
    renamed a folder above the mount point on some of its disks alone.
  - A user other than root or the daemon's serves the pool, and it is mounted inside the monitored folder, or the disk's bare folder holds a file or
    gets one.
- **Way out:** mount the disk before you rename or move anything; `restore` brings the files back.
- **Also, a disk mounted again at its old name,** after its mount point was renamed while it was out (`umount usb; mv usb usb.bak; mkdir usb`): the
  new versions hold its files at both names, copied a second time, until the empty `usb.bak` is removed.
- **Also, the mode and the owner of a folder while such a disk is out,** where it is mounted below a disk of a pool:
  - A `chmod` of its mount point's folder is in no new version until the disk is back, also one that closes the folder over files written there since.
    (One that closes it is taken in a pool mounted inside the monitored folder, and for the monitored folder itself.)
  - A folder below it that somebody meanwhile opens, gives to another owner or group, or whose access list somebody changes in the users and groups
    that it names or in what it gives them, stays as it was in the new versions until then; in a pool mounted inside the monitored folder, until the
    next whole comparison. Where the disk is mounted at the monitored folder's own place, that is every folder of the job. A list that gives nothing
    to anybody but the owner is taken.
  - In a vault that keeps no access lists, a folder whose list names users or groups counts as having another list, so a change that closes it and
    leaves rights to others waits too: 0755 to 0750 stays 0755, 0700 is taken.
  - **Way out:** mount the disk, or look at these folders' modes and access lists before you let others into a vault or a restored tree.
- **Also, a pool that a user other than root or the daemon's serves:** only the disks that it lists itself are known. **Way out:** let root mount the
  pool.
  - A disk mounted below a disk of another such pool, one that is a branch of it or is mounted below one of its disks, is not known to be out: what it
    held is recorded as deleted while it is.
  - The monitored folder is on such a pool, and a disk's bare folder is empty. After its mount point or a folder above it is renamed the disk's files
    stay, but what changes in that folder on the pool's other disks is in no new version until the disk is mounted at the new name. A `NOT BACKED UP`
    line says so at each backup.
  - A folder above a disk's mount point is renamed there, the disk mounted or not, and one is made at the old mount point before the next backup
    (`mv box box2; mkdir -p box/sub`): what is removed in the new one stays in the new versions, with an `UNREADABLE` line that says how to end it.
- **Also, a disk below a disk of a pool that reverberator has not seen mounted yet,** out at the job's first start, or at the first start of 0.56.11
  after an older version. What the vault holds of it is recorded as deleted, with no line, where the pool put a file into its empty mount point, where
  another disk is mounted at the same place, or where its place is the monitored folder itself or above it. **Way out:** mount it before that start.
- **Also, a mount during a walk:** a mount that comes and goes while reverberator walks the folder it is in can leave its mount point without a watch
  until the next start.
- **Also, a mount point in another spelling:** after `mount /dev/sdx1 MNT` for `mnt/`, where the two are one name, the versions have a second folder
  until the next start, and lose what the disk holds once it is unmounted. **Way out:** mount a disk by the name that is listed.
- **Also, a second disk at one place:** of two disks mounted at one place below two of a pool's disks, only the first is watched. What was changed on
  the second while it was away is in no version until the next whole comparison, with no line. **Way out:** restart reverberator once such a disk is
  back.
- **Also, a mount over a folder of a pool that already holds files,** a disk or an sshfs for an afternoon: once it is unmounted, the folder counts as
  the empty mount point of a disk that is out. What is removed in it stays in the new versions, a `chmod` that closes it is not taken, and where the
  mount was made by the pool's own path and another disk of the pool has an empty folder of that name, what is new in it is in no version. Each backup
  says so. **Way out:** mount over empty folders alone; or the step that the line gives (move the folder aside on its disk and back, then restart).
- **Why:** a backup of the rename takes along what the version holds of the disk; a comparison finds the new name alone, where an unmounted disk's
  empty folder looks like any other.
- **Revisit when:** somebody meets one.
- **Approved:** chief's decision, 2026-12-29 (Q262, Q263). Two renames, and the disk at its old name: chief's decision, 2026-12-29 (Q265). The disk's
  own folder compared: chief's decision, 2026-12-30 (Q266). The mode and the owner: chief's decision, 2026-12-30 (Q267); the access list: chief's
  decision, 2026-12-30 (Q276). A pool inside the monitored folder, and a folder moved to another place: chief's decision, 2026-12-30 (Q277). A pool of
  another user's: the user's answer, 2026-12-30 (Q278 (a), "Known limitations, all three (Recommended)"); its points on files recorded as deleted go
  against their words of 2026-10-23, as the question said. The disk not seen yet: the user's answer, 2026-12-30 (Q279 (a), "Yes, both (Recommended)").
  A mount over a folder that holds files: the user's answer, 2027-01-01 (Q290 (a), "Yes, a known limitation (Recommended)").

### A disk that is dying but not yet failed

- **Kind:** known limitation.
- **What the operator sees:** a job pauses for a failing disk only once its filesystem shuts down (XFS) or tells of a checkpoint error (f2fs), once
  the kernel removes its device (from 0.56.6; btrfs and ZFS do not tell that), or once its mount point cannot be looked at. Until then an attempt that
  meets an error fails and is tried again. What a dying disk of the monitored pool cannot list stays in the new versions, with an `UNREADABLE` line
  that names the disk. Until it answers or is out of the pool:
  - A folder that you remove or move away stays in the new versions at its old place, and one that you rename is copied under its new name as well.
    Both take room, so a Backup Size Limit removes older versions sooner. A file removed by itself goes as usual.
  - A file made where such a folder was, or a folder where a file was, is left out with a `NOT BACKED UP` line: give it another name.
  - Where the disk fails on one folder alone, and the folder above it is renamed and changed again before the next backup, what the disk held there
    can be missing from the new versions; the older ones keep it.
  - A disk that still answers from the kernel's memory is not noticed: what it alone holds in a folder that you rename stays in the new versions at
    the old name.
- **Way out:** copy off the disk what still reads (a vault with `cp -a`), then replace it. On a pool, take it out of the disks in the pool's line in `/etc/fstab` and
  mount the pool again (before Linux 6.8 restart reverberator); until then the job waits for it. What it alone held then counts as deleted: `restore`
  it from the versions before in good time, as Keep N Versions or a size limit removes them. See also "What a failing disk of a monitored pool can
  still take out of the new versions".
- **Why:** to catch it earlier needs SMART or a watch on I/O errors, which is a tool of its own.
- **Revisit when:** a disk fails without its filesystem noticing.
- **Approved:** 2026-10-26, "Known limitation (Recommended)". Widened to what is removed, moved or renamed while such a disk cannot be read, and to an
  entry left out where the version holds one of the other kind: chief's decision, 2026-12-28 (Q255 (a)), by the user's words "A failed read never
  turns into deletions" (2026-10-18).

### Kernels without f2fs's checkpoint status

- **Kind:** known limitation.
- **What the operator sees:** on a kernel whose f2fs has no `stat/cp_status` in sysfs (before about 6.1), a failed f2fs disk is warned of once and
  taken for whole. Its jobs do not pause; they fail on their writes and are tried again. A removed device or a missing f2fs folder in sysfs still
  pauses them.
- **Way out:** a newer kernel (about 6.1 or later).
- **Why:** that file is the only place where f2fs tells of a checkpoint error, and to take a disk that cannot be told for failed would stop its jobs
  for good.
- **Revisit when:** reverberator runs on such a kernel.
- **Approved:** 2026-11-04, "Both (Recommended)".

### A disk that hangs while a renamed folder gets its watches

- **Kind:** known limitation.
- **What the operator sees:** a disk that hangs holds up what waits for it. No result is wrong and nothing is lost.
  - It hangs as reverberator sets the watches of a renamed folder anew: the backup waits, and `status` does not show it. After a forced kill the next
    start compares the whole tree.
  - A disk that is out of the vault's pool's list but still mounted hangs: the job's backup waits until it answers, and only then names the pool's
    trouble.
  - A restore onto a pool asks each disk that was taken out of the list while mounted what it still holds of the restored place. One that hangs holds
    the restore up for 30 s, once; the restore says so and goes on, its exit code unchanged, and what that disk holds is not known.
- **Way out:** a backup that waits goes on once the disk answers; where it never will, restart the machine. After a restore that names such a disk,
  detach it: `umount -l` with the disk's mount point, never `/`.
- **Why:** the wait is what keeps a rename and its folder's changes in one backup, and to show it would add parts for a state that already stalls the
  daemon.
- **Revisit when:** a hung disk during a rename is seen on the live jobs, or a restore is held up by one.
- **Approved:** 2026-11-05, "Known limitation (Recommended)". Round 0.55.9's clauses. The clause of a restore: chief's decision, 2026-12-22 (Q138 (a),
  on the condition that it does not stand still with nothing printed).

### A pulled FAT disk whose device reverberator may not read, or an image file on a pulled disk, can read as emptied

- **Kind:** known limitation.
- **What the operator sees:** a FAT disk mounted at or inside the monitored folder is pulled without an unmount, and what it held is recorded as
  deleted; Keep N Versions or a size limit can later remove its last copies. From 0.56.11 that is left in four cases:
  - there is no /sys/dev/block, whatever the disk;
  - an encrypted stick, or a card in a card reader, whose device stays, and reverberator may not open that device or there is no /dev/block, as in a
    container or without udev;
  - such a disk that is itself a branch of a pool;
  - an image file (a loop device) on the pulled disk, while the kernel still has the part of it that is read in memory.

  Of a pulled disk that is told: where it is the monitored folder itself, a file made just as it is pulled can be in no version until the next start;
  and one below a disk of a pool that answers again is compared only at the next whole comparison.
- **Way out:** unmount such a disk before you pull it.
- **Why:** FAT lists a folder that it cannot read as an empty one, with no error, so only a read of the device tells.
- **Revisit when:** somebody meets it.
- **Approved:** the user's answer, 2026-12-30 (Q274 (a), "Known limitation (Recommended)"). It goes against their words of 2026-10-18, "A failed read
  never turns into deletions", as the question said. The disk that is a branch of a pool, and the two points on a disk that is told, were not in the
  question.

### A disk hidden under a disk that was mounted later

- **Kind:** known limitation.
- **What the operator sees:** a disk is mounted at `box/usb`, and then another one over `box`. What the first held is recorded as deleted, as are the
  files that the later disk hides. Where the first is a USB stick that was pulled without an unmount, its files stay in the new versions, and what the
  later disk has at `box/usb` is in none; a `NOT BACKED UP` line at each backup says so, though it names the stick. With the stick deeper
  (`box/sub/usb`), a change to `box/sub` itself on the later disk takes the stick's files out of the new versions.
- **Way out:** mount disks in the order of their paths. Here, unmount `box`, then `box/usb`, and mount the later disk again, or restart the machine.
  That takes the stick's files out too; `restore` brings them back.
- **Why:** the mount table names a hidden mount like any other.
- **Revisit when:** somebody meets it.
- **Approved:** chief's decision, 2026-12-29 (Q262).

### A device path as a File System Signature

- **Kind:** known limitation.
- **What the operator sees:** a File System Signature cell holds a device path (`/dev/sdb1`), written by hand or by a release before 0.56.7. The job
  runs on whatever disk has that name; where the names were swapped, the next version holds another disk's contents. A WARNING at each start names
  such a cell, but not one under `/dev/disk/`, nor one whose name is a link at that start, as under `/dev/mapper/` while the volume is open (a link
  that a mount does not record names no disk: such a job waits and says so).
- **Way out:** write `auto` into the cell and restart reverberator.
- **Why:** a device path does not say which disk it was, so the choice is this or a job that stands still for good.
- **Revisit when:** somebody meets it.
- **Approved:** chief's decision, 2026-12-27.

### An idle job does not wait for a failed disk that holds its own folder in the vault alone

- **Kind:** known limitation.
- **What the operator sees:** a disk of its own is mounted at a job's folder in the vault (`<Vault Path>/<Job Name>`), and it fails while no backup of
  the job runs. A plain `umount` answers `target is busy` until the job's next backup, as the job holds its database there.
- **Way out:** change a file in the monitored folder, or stop reverberator.
- **Why:** an idle job looks at the disk of its Vault Path, not at one below it. To look there too would read the mount table at every look of every
  job.
- **Revisit when:** somebody has a disk mounted at a job's own folder in the vault.
- **Approved:** chief's decision, 2026-12-27.

### A SnapRAID fix while reverberator runs

- **Kind:** known limitation.
- **What the operator sees:** a replaced disk is mounted, so the jobs go on while `snapraid fix` restores its files. What is not restored yet reads as
  deleted: the versions made meanwhile lack it, each file that comes back is copied again, and Keep N Versions can drop the versions that held it.
- **Way out:** stop reverberator for the fix, and start it when the fix has ended.
- **Why:** nothing tells a disk being rebuilt from one that is whole.
- **Revisit when:** it bites.
- **Approved:** 2026-10-23, "Known limitation, README says stop it (Recommended)".

## mergerfs pools

### A disk already out of a pool's list when the daemon first looks is not seen

- **Kind:** known limitation.
- **How to avoid it:** name each disk in the pool's branches by its path, not by a wildcard that matches only while the disk is mounted
  (`/mnt/disk*/media`). mergerfs then keeps a missing disk in its list, and the job waits for it by name.
- **What the operator sees:** reverberator waits for a disk that was taken out of a pool's list only once it has seen this mount of the pool list it
  (Linux 6.8 or later). A disk that is out of the list at the first look after a restart of the machine, or as the pool is mounted again, is not
  waited for, and `history` and `restore` do not warn of it: they show what the pool shows. With the vault on that pool, a file whose copies are on
  that disk reads as never backed up, and a restore of a folder from the newest version ends with exit 0 without it.
  - **The monitored folder is on that pool,** or has it mounted inside: the disk's files are recorded as deleted, with no line, and Keep N Versions or
    a size limit can remove the last version that held them. Once the disk is listed again they are copied back, within some two minutes.
  - **The vault is on that pool, and only files of it are on the disk:** the backups go on. One WARNING counts what is gone,
    `<n> entries of <version>, <the first> the first, are gone from <job vault>, or on a disk out of the pool's list: ...`, and the next backup copies
    it again, which takes its space once more. Once the disk is listed the versions before read whole again.
  - **The disk holds the vault database, the newest change list or version folders:** every attempt is refused, nothing is removed, and no version is
    made until the disk is listed. The line begins `no vault database on a pool:`, `no version folder on a pool:`,
    `change lists with no version folder on a pool:` or `no change list:`, or says that a folder or a list does not show or that
    `versions are missing in <job vault>`. `history` and `restore` repeat it and exit 1.
  - **The disk holds all of the job's vault:** the vault reads as a new one, and a second V0 and a second database are made. Once the disk is listed
    every attempt fails, for the two V0, until you have moved out what the line names. The versions that were hidden read as before.
- **Way out:** list every disk of the pool; the job then goes on by itself. Only where a disk is gone for good, do the step that the line gives, and
  keep what you move out: older versions can read through it. Where the disk comes back after such a step, or after a backup was made without it, two
  folders can have one version number: the line names all that has to go out, at once. To keep every version whole instead, rename the job's whole
  folder in the vault and restart reverberator: a new vault begins, and the old one is read with plain tools.
- **What no line tells:**
  - A backup that was cut while the disk was out can read as a mix of two backups, with a WARNING at most
    (`Placing the change list of <version> from <private folder>: ...`). The version after it is right.
  - A part of a cut backup's folder is on the disk: the part that shows is taken for the whole and finished. The versions before lack for good what
    lay on that disk (the WARNING above counts it), and a file that changed since can read as it was at the cut backup, in that version and in those
    after it, until it changes again, where the disk comes back as the first in the list. Where every attempt fails with
    `... forwards to ..., which is not there. If a disk is missing, it comes back at the next attempt; ...`, list the disk, and do not remove the link
    that the line speaks of.
  - Where the folder of a cut backup was wholly on the disk, the versions before read short wherever they led into it, for good where the disk is
    lost.
  - An older version whose folder was out while the oldest one that showed was removed lacks what the two shared.
  - The version made before the disk went out can count too small, or as nothing, in `status` and under a size limit until it is gone. Where its
    change list was lost, `history` shows of it only what its folders tell.
  - A disk mounted inside the monitored folder that was out as well can read as emptied. Where the line speaks of `.reverberator_inner_mounts`, it
    says what to write into that file.
- **Why:** what the daemon knows of a pool's disks holds for one mount of the pool, and for one run of the machine. Kept for longer, it would wait for
  a disk that was taken out on purpose while the machine was off.
- **Revisit when:** a disk out of a pool's list at boot goes unnoticed, a cut backup with a part of its folder on such a disk is met, or a vault goes
  on a pool.
- **Approved:** chief's decision, 2026-12-07 (Q51 (a)). Round 0.55.9's clauses. A pool inside the monitored folder: the user's answer, 2026-12-09 (Q72
  (a)), "The whole job waits (recommended)". The refusals, and what stays beside them: the user's answer, 2026-12-14 (Q79 (a)), "Two more conditions
  (Recommended)"; chief's decision, 2026-12-15 (Q85 (a)); chief's decision, 2026-12-15 (spec Call 13). A step taken before every disk is listed:
  chief's decisions, 2026-12-15 (Q90 (1)); and (Q107 (a)). A cut backup is kept as it was made: the user's answer, 2026-12-17 13:11 PST (Q114 (a),
  "Finish, never undo (Recommended)"); chief's decision, 2026-12-20 (Q124 (b)). The cut version whose folder does not show: the user's answer,
  2026-12-25 (Q189 (a), "Take it out (Recommended)"), which ends a refusal of 2026-12-17 (Q117 (ii) (c)). Three rarer states: chief's decision,
  2026-12-17 (Q117 (a)). A cut before the list is whole: chief's decision, 2026-12-21 (Q131 (b)), in place of that of 2026-12-20 (Q127 (a)). What went
  is told and copied again: chief's decision, 2026-12-23 (Q167 (a)), "a backup that silently lacks files is a wrong result, and the reason for
  accepting it is gone". Two folders of one number: chief's decision, 2026-12-23 (Q166 (a)). A part of a cut backup's folder: chief's decision,
  2026-12-24 (Q177 (a)).

### What a failing disk of a monitored pool can still take out of the new versions

- **Kind:** known limitation.
- **What the operator sees:** the monitored folder is on a pool, and one of its disks fails just as a folder that you moved is backed up: its new
  place alone stops reading on that disk within the minutes that a backup gathers changes, or the disk dies in the middle of a backup that moved a
  folder into a new one or made two change places. What that disk alone holds there is in no new version, with no line, until the next whole
  comparison after the disk reads again. The versions before keep it.
- **Way out:** restart reverberator once the disk answers. With a failing disk in a pool, move, rename or swap nothing before it is out.
- **Why:** each disk is asked about a folder's old place, not about its new one: that would cost each backup a question to every disk for each new
  folder.
- **Revisit when:** somebody meets it.
- **Approved:** the user, 2026-12-29: "Yes, as written (Recommended)" (Q261).

### What one disk of a mergerfs pool does not list at the moment something is new waits for the next comparison

- **Kind:** known limitation.
- **What the operator sees:** the monitored folder is on a pool, or has one inside it, and one of the disks fails a read just as reverberator meets
  something new. Nothing that a version holds is taken for deleted by it. But, with no line:
  - A file or folder that no version holds yet, and that the comparison did not get from the pool, is in no version until it changes or until the next
    comparison of its folder.
  - A subfolder of a folder just made (`mkdir -p`, `cp -r`, an archive unpacked) is not watched until the next start. A change in it waits for a whole
    comparison, and a file moved into it is recorded as deleted where it was.
- **Way out:** after a read error of a disk of the pool, restart reverberator once the disk reads again.
- **Why:** mergerfs gives no error, so only a question to each disk tells: at each folder just made, for a read that has to fail in that very moment.
- **Revisit when:** somebody meets it.
- **Approved:** chief's decision, 2026-12-27. Point (a), the first one, as it reads now: the user, 2026-12-29, "Yes, as written (Recommended)" (Q261).

### A disk of a mergerfs pool that is a branch of another pool is waited for only where /etc/fstab names it

- **Kind:** known limitation.
- **What the operator sees:** the monitored folder or the vault is on a pool, one of whose branches is a pool itself, and a disk of that inner pool is
  out. One that `/etc/fstab` names is waited for (from 0.56.11). In these cases it is not, and what it alone holds is recorded as deleted at the next
  start or full comparison, or with a change in the same folder, with no line; Keep N Versions or a size limit can later remove its last copies:
  - `/etc/fstab` does not name it: it was mounted by hand, by a systemd unit or by ZFS, say;
  - it is mounted below one of the inner pool's disks inside the monitored folder;
  - a user other than root or the daemon's serves one of the two pools;
  - the inner pool is a branch by a bind mount of one of its folders, which lists no disks;
  - it is a FAT disk that was pulled without an unmount;
  - it goes and is back while a backup runs.

  With the vault on such a pool, older versions can lose for good what that disk holds in a folder that a backup changes, and a restore ends with exit
  0 without it. A disk that is there but cannot read a folder loses nothing, where root or the daemon's user serves both pools and the inner one lists
  its disks.
- **Way out:** name each disk in `/etc/fstab`, and give the inner pool's own path as the branch; or list the disks themselves as the outer pool's
  branches, as mergerfs's documentation advises.
- **Why:** nothing tells a disk of an inner pool that is out from a plain folder. To wait for each folder without mergerfs's marker would stop, for
  good, jobs that are backed up today.
- **Revisit when:** somebody meets it.
- **Approved:** the user's answer, 2026-12-30 (Q269 (a), "Known limitation (Recommended)"). For this one case it goes against their words of
  2026-10-23, "neither side's gap is ever recorded as deletions or acted on", as the question said. What is said here of the vault, of a pulled FAT
  disk and of a disk that is back within one backup: the user's answer, 2026-12-30 (Q281 (a), "Known limitations, all three (Recommended)"), against
  the same words.

### What waited for a failing disk below another disk's mount point is taken at the next whole comparison

- **Kind:** known limitation.
- **What the operator sees:** the monitored folder is on a pool, and a disk is mounted below one of the pool's disks (`/mnt/disk1/usb`, shown at
  `/srv/pool/usb`). Another disk of the pool has a folder there too, and cannot be read for a while. What you remove, or close with `chmod`, in that
  folder meanwhile is rightly left alone, with one `UNREADABLE` line. But once the disk reads again it is not taken at the next backup, as it is
  everywhere else: the new versions keep what you removed, and the old mode, until the next whole comparison. Nothing is lost.
- **Way out:** restart reverberator once the disk reads again.
- **Why:** a place below a mount point is not asked again, as a mount that no longer answers would hold up every backup. To ask the pool's other disks
  alone takes a list of what was asked, or the whole tree is compared after every backup while the mounted disk itself is what fails.
- **Revisit when:** somebody meets it.
- **Approved:** chief's decision, 2027-01-01 (Q302).

### The mode of a pool's own folder is not held while a disk of an inner pool fails

- **Kind:** known limitation.
- **What the operator sees:** a pool is a branch of another pool, or is mounted inside the monitored folder with such a branch, and a disk of the inner
  one fails while it stays mounted, or is out and `/etc/fstab` does not name it. Where the folders at the top of those disks have different modes, owners
  or access lists, the pool shows those of a disk that answers, and a backup made then takes them for the pool's own folder, with no line. For a
  folder below it the last version's are kept while the disk fails, but not where it is out and not named. In the monitored folder itself the next backup after the disk is well takes the right ones again; for a
  pool mounted inside it the next whole comparison does.
- **Way out:** give the top folders of a pool's disks the same mode, owner and access list. Or restart reverberator once the disk is well.
- **Why:** the disks are asked about a folder by its name in the folder above, and above a pool's own folder there is no disk of it.
- **Revisit when:** somebody meets it.
- **Approved:** chief's decision, 2027-01-01 (Q303).

### A mergerfs pool that another user mounted is not asked disk by disk

- **Kind:** known limitation.
- **What the operator sees:** a pool that a user other than root or the daemon's mounted is backed up, and its disks are waited for, as with any pool.
  But where one of its disks cannot read a folder:
  - with the monitored folder on it, or it mounted inside, what only that disk holds there is recorded as deleted, with no line, and Keep N Versions
    or a size limit can later remove its last copies;
  - with the vault on it, a backup that changes or deletes something in that folder can leave older versions without what that disk holds there, for
    good, with no line.
- **Way out:** mount the pool as root (a line in `/etc/fstab` does).
- **Why:** which disks to ask is the word of whoever serves the pool, and it is taken from root and the daemon's user alone.
- **Revisit when:** a pool that is backed up has to be another user's.
- **Approved:** chief's decision, 2026-12-25. For this one case it goes against the user's words of 2026-10-23, "neither side's gap is ever recorded
  as deletions or acted on", which they are told. For the vault: chief's decision, 2026-12-26; it goes against the same words.

### A disk of the vault's pool that cannot read a folder stops the job's backups

- **Kind:** known limitation.
- **What the operator sees:** one disk of the vault's pool cannot read a folder of the vault that a backup needs. The job then makes no backup at all,
  of its other folders neither: each attempt says `FAILED`, names the disk and the folder, and is tried again. A folder of the vault that no change
  reaches stops nothing.
- **Way out:** mend the disk. Or take it out of the disks in the pool's line in `/etc/fstab` for good and mount the pool again (before Linux 6.8 restart
  reverberator); the job then goes on by itself. The next backup copies again what the newest version had there; the older ones lack it.
- **Why:** what such a disk holds is in the versions, and to go on without it is to record it as gone.
- **Revisit when:** a pool has to run for long with such a disk; to back up the other folders meanwhile wants a design of its own.
- **Approved:** chief's decision, 2026-12-26.

### A job can wait for a pool that another user's mount hides or stands in for

- **Kind:** known limitation.
- **What the operator sees:** a job backs nothing up, with a `FAILED: waiting` line that names the mount, while a user who can mount inside its
  monitored folder keeps one of three mounts there: one of a pool's type that gives no list of its disks
  (`the disks of pool <pool> cannot be listed: <error>`), one over root's own pool, or one that lists a disk that is not there. A user's mount that
  root cannot look at is left out.
- **Way out:** unmount it, or leave its folder out by the job's skip list and restart reverberator.
- **Why:** whatever such a mount is asked, that user answers. To go on without its list was tried: over root's own pool the next version then records
  every file of that pool as deleted.
- **Revisit when:** a job meets it.
- **Approved:** chief's decision, 2026-12-23 (Q159 (a)).

### Two mergerfs pools without a name are not told apart

- **Kind:** known limitation.
- **What the operator sees:** a pool that is mounted with no `fsname=` gets `mergerfs` as its File System Signature (from 0.56.7), which every pool
  answers to. So another pool that is mounted in its place is taken for it. A bare mount folder is still told.
- **Way out:** give the pool a name of its own (`fsname=` in its mount options), then set the cell to `auto` once and restart reverberator.
- **Why:** such a pool names itself by the list of its disks, and each change of the disks would hold the job up.
- **Revisit when:** somebody swaps two such pools at one place.
- **Approved:** chief's decision, 2026-12-26.

### A pool's folder counts as a disk only with mergerfs's branch marker

- **Kind:** known limitation.
- **What the operator sees:** a pool whose disks are folders of mounted disks, not their mount points (`/mnt/disk1/media:/mnt/disk2/media`), holds its
  jobs with `disk <folder> of pool <pool> is not mounted` until each such folder has mergerfs's marker. A folder of the system's disk is never taken
  for a disk.
- **Way out:** `touch <folder>/.mergerfs.branch`, or the attribute `user.mergerfs.branch`, for each folder, while its disk is mounted. Mind three
  things:
  - A marker in the bare folder that a disk leaves when it is out is taken for the disk: the pool then writes there, out of view once the disk is
    back. So is a bind mount over that folder. Lock the bare folder (`chattr +i`), so that nothing lands in it.
  - Where the monitored folder holds the pool's top folder, the marker file is backed up with it, and a whole-job restore in place takes it away: set
    it again. The attribute does neither.
  - Before Linux 6.8 a disk that is mounted again during a backup is not noticed.
- **Why:** only something stored on the disk tells its folder from the mount point that it leaves when it is out. Set by reverberator itself, the
  marker would vouch for whatever is there.
- **Revisit when:** mergerfs reports whether a branch is on its intended filesystem, or such a pool is met.
- **Approved:** chief's decision, 2026-12-17 (Q119 (a)). The bind mount: chief's decision, 2026-12-20 (Q125 (a)).

### A disk on a pool's disk inside the monitored folder, mounted again with its old mount id, can have folders with no watch

- **Kind:** known limitation.
- **What the operator sees:** a disk is mounted below one of the disks of the monitored folder's pool. It is unmounted and mounted again in a moment,
  and the kernel gives the mount its old number. Folders below the disk's top can then have no watch: a change in them is in no version until the next
  whole comparison.
- **Way out:** restart reverberator.
- **Why:** off a pool the disk's watches go with it, which tells that it went. Here the watch is on the pool's own path, which stays.
- **Revisit when:** it is seen once.
- **Approved:** chief's decision, 2026-12-27.

### Kernels before 6.8 and the pool check

- **Kind:** known limitation.
- **What the operator sees:** before Linux 6.8, and where a container's filter blocks `statx`, reverberator cannot tell a mount from a later one at
  the same place. On a pool:
  - A disk swapped very quickly for another may not pause its jobs. What the new one lacks is missing from the versions until the next whole
    comparison.
  - A disk taken out of the pool's list is waited for only until reverberator is restarted. Then the jobs go on without it: its files count as
    deleted, until the disk is back, or, on the vault's pool, a file of the version before can show the new version's bytes, with no line, where a
    backup failed as the disk left. `history` and `restore` do not warn of such a disk.
  - A restore does not see a disk of the pool, or its own folder, that is unmounted lazily and mounted again at the same place while it runs; a copy
    made meanwhile fails by name. Nor does it see a pool's disk that is a bind mount and is unmounted lazily: it says done, and what it wrote there is
    out of view.
- **Way out:** Linux 6.8 or later. On an older kernel list every disk again before you restart reverberator, and unmount nothing while a restore runs.
- **Why:** an older kernel gives no unique number for a mount, and uses the numbers that it gives again. A record kept across a restart could then
  hold a job for good.
- **Revisit when:** reverberator runs on an older kernel.
- **Approved:** 2026-10-26, "Known limitation (Recommended)"; widened: chief's decision, 2026-11-22 (Q21 (a), the disk taken out of a pool's list);
  widened: chief's decision, 2026-12-05 (Q34 (a), a restore's lazy unmounts); widened: chief's decision, 2026-12-07 (Q42 (a), Q51 (a)). Round 0.55.9's
  clauses.

### A vault's pool set to keep paths during a backup can fail the attempt or break the pool

- **Kind:** known limitation.
- **What the operator sees:** a job waits while the settings of its vault's pool keep paths. They are looked at before a backup writes; if someone
  changes them while it runs:
  - A create policy that keeps paths, or `ignorepponrename` set to false: the attempt fails, with
    `Job failed: the vault refuses a rename across its disks: ...`, `Job failed: recording <path> in <version before> failed: ...` or
    `a disk of the pool left part of <folder> behind ...`. The next attempt waits and names the setting. No committed version is wrong by it, but for
    one rare link: a symlink with a backslash in its text, copied just then onto an ntfs3 disk of the pool, reads with a slash in the version before,
    with no line.
  - An action policy that acts on one disk: the attempt fails at the first folder that it splits, and the next one waits. A mode, an owner or a time
    that the backup set can be missing on the other disks, and a folder that it removed can stay in the version with what one disk held of it. Under
    `erofs` most writes fail the attempt.
  - `link-exdev` or `rename-exdev` set to anything but `passthrough` beside a policy that keeps paths: mergerfs 2.42.0 aborts at the next link or
    rename across its disks, a restore's too. Every program then gets `Transport endpoint is not connected` from the pool.
- **Way out:** change such a setting only while no backup runs, and set it back. After an abort mount the pool again: stop reverberator,
  `fusermount3 -uz <pool>`, mount it, start reverberator. The next attempt goes on from what was cut. Remove by hand what is left in
  `.mergerfs_rename_exdev/` at the top of a disk; no version needs it.
- **Why:** to read the settings again at every step is not worth it for someone who changes a live pool in the middle of a backup.
- **Revisit when:** a mergerfs release fixes the abort (each link that a record makes then has to be compared with its source, as it could be a
  symlink), or a vault's pool is seen set so during a backup.
- **Approved:** chief's decisions, 2026-12-07 (Q50 (a)); 2026-12-15 (Q94 (a)); and 2026-12-15 (Q100 (a)). Round 0.55.9's clauses. The wait that
  narrows it: the user's answer, 2026-12-09 (Q64 (a)), "The job waits (recommended)". The link with a backslash: chief's decision, 2026-12-20 (Q128
  (a)). An attempt that fails: chief's decision, 2026-12-28 (Q251 (a)).

### On a mergerfs pool, a name is judged by the pool's limit and its disks' filesystem types

- **Kind:** known limitation.
- **What the operator sees:** on a vault on a pool, a name is left out with its `NOT BACKED UP` line
  - where it is longer than the pool reports, the smallest limit of its disks, also where one disk could hold it;
  - where its bytes are not UTF-8 and one of the disks is ntfs3 or fuseblk (as ntfs-3g shows), also where another disk could hold it, and where that
    disk is read-only or listed `NC`.
    `the vault's filesystem cannot store a name in its path (its bytes are not UTF-8, which <type> on the pool's disk <its mount point> does not store); ...`;
  - where it holds a backslash and one of the disks is ntfs3.

  Other names that a disk refuses stop the job, until the pool puts them on another disk: one that Windows reserves on an NTFS disk mounted with
  `windows_names`, one that is not UTF-8 on a disk of another type that refuses it, and one longer than a disk takes where that disk reports more than
  it takes (a FUSE filesystem). The line is `Job failed: cannot write <entry> anew: ...`, or one that ends in `File name too long`.

  A symlink's text is not judged beforehand; one that is refused is left out with its line, and where it is the only change the backup makes a version
  that changes nothing. A vault on exFAT or vfat fails at its first link, whatever the names, as they hold no symlinks.
- **Way out:** for a name that is left out, another name, or a pool without that disk. For a stopped job, list the disk that refuses the name `NC` in
  the pool's list (`<disk>=NC` in `user.mergerfs.branches`): mergerfs then makes nothing new on it, and what it holds is still read, changed and
  deleted. The job goes on by itself at its next attempt. Or rename the entry in the monitored folder.
- **Why:** a try lands on the disk that the pool picks, not on the one where the name will be written. The types stand in the mount table; one is
  added once its answer is measured.
- **Revisit when:** such names are backed up onto a pool of disks that count names in UTF-16 units, or a disk of another type that refuses such names,
  or takes shorter ones than it reports, is in a vault's pool (Q61 (a)).
- **Approved:** a long name: chief's decision, 2026-12-09, under the user's pick of 2026-11-09, "Accept: leave it out, warn (Recommended)"; the pool's
  limit goes: the user's answer, 2026-12-07, "Ask the vault first (Recommended)" (Q48 (a)); a disk that reports more than it takes: the user's answer,
  2026-12-07, "Ask there too (Recommended)" (Q55 (a)). A name that cannot be stored: the user's answer, 2026-12-08, "Leave it out, warn (Recommended)"
  (Q60 (a)); a pool that mixes disks, and a symlink's text not judged: chief's decision, 2026-12-09. A disk of another type: the user's answer,
  2026-12-09, "Known limitation (Recommended)" (Q61 (a)), whose text read "One clause in the limitations entry and README; the disk's type joins the
  list once such a disk is in a pool and measured. Pools of ext4, XFS, f2fs or btrfs keep backing such names up as 0.55.8 does." Round 0.55.9's
  clauses.

### On a mergerfs pool, a name a version holds that the rules now refuse is kept as it is, except its delete and its move to a name the rules accept

- **Kind:** known limitation.
- **What the operator sees:** a version holds an entry from before, and the vault now refuses its name. The job stops at each attempt that writes the
  name anew, with
  `Job failed: cannot write <entry> anew: <error>; the vault's filesystem (a disk of its pool, on a pool) cannot store that name or a link's text holding it; ...`.
  No version is made, and nothing is lost. It happens
  - on a pool, where a disk was added that takes fewer names: an NTFS disk for a name whose bytes are not UTF-8, or a disk with a shorter limit for a
    long name;
  - off a pool, on an NTFS vault that is mounted with `windows_names` since, for a name that Windows reserves.

  Where the job goes on, a change of such an entry is left out with its `NOT BACKED UP` line and the newest version keeps the last copy. On a pool its
  delete is backed up, and so is its move to a name that the rules accept.
- **Way out:** one of these.
  - On a pool, list the disk that refuses the name `NC` (`<disk>=NC` in `user.mergerfs.branches`). Nothing new is made there, the job goes on at its
    next attempt, and nothing has to be put back. (Tried with a name that no version held, not yet with a held one.)
  - On a pool, put a disk that takes the name first in the pool's list, with `category.create=ff`, for one backup that records the entry's delete, or
    its rename to a name that the vault takes. Then put the order and the policy back. A change beside the entry alone does not help.
  - Off a pool, mount the vault without `windows_names` for one such backup, then with it again. To mount it anew alone records nothing.
- **After a kill or a power cut** between two renames, with the name refused before the next start, the version before reads without the folder that
  held the name until the job goes on; `history` and `restore` warn of it. The way out then is the NTFS disk mounted without `windows_names` until an
  attempt succeeds; or, for a name refused for its length or its bytes, a disk that takes it first in the list under `category.create=ff` for one
  attempt. On a pool the line can also say that a disk `refused the name of <entry> when its folder was renamed onto it in staging (or is read-only)`
  or `left part of <path> behind`: the version before is whole then, and the ways out are the same.
- **Why:** each backup writes every name of the version before anew, as a link or a folder. To leave one out would drop the entry from that version
  without a word; the other ways change what the versions hold.
- **Revisit when:** a vault goes on NTFS mounted with windows_names, or on a pool with an NTFS disk or one with a shorter name limit; the way out does
  not serve; or mergerfs can be told to put a name only where it can be stored.
- **Approved:** the user's answer, 2026-12-09, "take 1 for all reverberator questions here", whose first option for Q66 was (d): "A plain line and the
  stop (recommended). The traceback becomes one line naming the entry and the way out. The job stays stopped until you do a manual step: put a disk
  that accepts the name first in the pool for one backup that records the name's delete or rename, then put it back. This is the smallest change and
  nothing is lost silently. It goes against your Q60 pick ("the job goes on") for these held names." Off a pool: chief's decision, 2026-12-09 (Q65
  (a)). The delete of such a name is backed up: chief's decision, 2026-12-09, and the user's answer, 2026-12-09, "As built (Recommended)" (Q63 (a)). A
  name kept past a limit that fell: the user's answers, 2026-12-07, "Ask the vault first (Recommended)" (Q48 (a)) and "Known limitation (Recommended)"
  (Q56 (a)). Round 0.55.9's clauses. The state after a kill: chief's decisions, 2026-12-15 (Q86 (3)); 2026-12-15 (Q99 (a)); 2026-12-17 (Q121 (a)).

### A held name moved to a name the rules refuse is in the newest version under neither name

- **Kind:** known limitation.
- **What the operator sees:** a version holds an entry whose name the vault now refuses ("On a mergerfs pool, a name a version holds that the rules
  now refuse is kept as it is, ..."), and you move it to another name that the vault refuses. The next backup records the delete of the old name and
  leaves the new one out, with its `NOT BACKED UP` line. So the newest version holds the entry under neither name; the version before keeps it, until
  it is pruned. So it is on a pool, and with a backslash name on ntfs3. Off a pool, on an NTFS vault with `windows_names`, such a move is not recorded
  while the option is on, and one to a name that the vault takes leaves the entry under both names until a backup with the option off.
- **Way out:** give the entry a name that the vault takes; the next backup holds it.
- **Why:** to rename it in the version would not help, as the new name would stop the next backup like the old one.
- **Revisit when:** the stop of a held name is lifted (Q66 (c) or (a)), as renaming in place then helps (Q67 (a)); or an operator meets such a move.
- **Approved:** the user's answer, 2026-12-09, "take 1 for all reverberator questions here", whose first option for Q67 was (b): "Known limitation
  (recommended if [Q66] is the stop). Renaming in place would not help, because the renamed name would stop the next backup anyway. The deferred fix
  then does not come." It ends the deferral of their answer of that day, "As built (Recommended)" (Q63 (a)). Off a pool, both names: chief's decision,
  2026-12-15 (Q86 (2)). A backslash name: chief's decision, 2026-12-15 (Q98 (a) read with Q102 (a)).

### On a mergerfs pool, a folder cloned to another disk can lose setgid

- **Kind:** known limitation.
- **What the operator sees:** on a vault on a pool, a folder that mergerfs makes on one more disk during a backup can lose its setgid bit there (a
  fault of mergerfs: https://github.com/trapexit/mergerfs/issues/1689). The pool may then show the folder without it, and a restore gives it back so.
- **Way out:** look at the setgid bit of shared folders after a restore, and set it again with `chmod g+s`.
- **Why:** to copy all metadata of every folder that a backup writes into would cost every vault, for a fault that a vault on one disk never meets.
- **Revisit when:** a mergerfs release carries the fix (the issue was closed on 2026-11-05), or a vault on a pool relies on setgid folders.
- **Approved:** 2026-11-04, "All three (Recommended)"; narrowed 2026-11-05, "Apply as drafted (Recommended)".

### A folder's own time can be wrong in a version, after a kill and on a monitored pool

- **Kind:** known limitation.
- **What the operator sees:** only the time of a folder, never a file.
  - On a pool, or a filesystem that cannot exchange two names in one step, a kill in the middle of a backup can leave the version folder
    (`V<n>--<time>`) with a moved time. Nothing reads that time.
  - The monitored folder is on a pool: mergerfs moves the time of the folders above a new entry when it makes them on one more disk, and tells nobody.
    A version can lack that time until the next whole comparison.
- **Why:** to mend the first is more code for a value that nothing reads; of the second mergerfs sends no event.
- **Revisit when:** something reads that time, or mergerfs sends an event.
- **Approved:** both: 2026-11-06, "Accept (Recommended)".

### A mergerfs with no forget command

- **Kind:** known limitation.
- **What the operator sees:** on a mergerfs that lacks the command `invalidate-all-nodes`, a folder in the last two versions can show a wrong time
  after a power cut, for good, and an attempt may fail once and go on at the next. No file's contents are wrong.
- **Why:** to mend it each folder's time would have to be read on every disk, for a mergerfs that is not in use here.
- **Revisit when:** someone runs such a mergerfs.
- **Approved:** 2026-11-06, "Accept (Recommended)".

### Two pools out at once are reported one after the other

- **Kind:** known limitation.
- **What the operator sees:** where a disk of the vault and one of the monitored folder are both missing, the waiting line names one pool; once that
  one is back, a second line names the other. Nothing is lost.
- **Why:** each wait is for one path, and one wait for both would be a part more for a rare case.
- **Revisit when:** the two-step report confuses.
- **Approved:** 2026-10-26, "Known limitation (Recommended)".

## Kills, power cuts and a vault changed by hand

### A power cut right after a backup hides its version until the next start

- **Kind:** known limitation.
- **What the operator sees:** the power goes within about a minute of a backup. Until the job's next start its version is not listed. `history` and
  `restore` say so, `the vault database names V<n>, whose change list is not in place (a backup cut after its commit): ...`, and exit 1; `status` says
  nothing and reads the vault's size low. The version before reads right and is offered as the newest, but a folder restored from it stays private
  (0700). Nothing is lost, and at most one version is hidden.
  - A job that never starts again (removed from the rules, its disk read on another machine) never lists it.
  - On a pool the same can follow where a disk is unmounted lazily just as a backup ends, and the power goes before its last user lets it go. A
    WARNING, `Could not sync the folder of <list> to disk: <the pool's problem>`, names it.
  - An error of the disk at that backup's last write is reported at a later one.
- **Way out:** start the daemon; the monitored folder need not be there for that. A restore that was held is finished by the same restore run again
  with that version's number (`--version <n>`).
- **Why:** to close it would cost two more checkpoints of f2fs at each backup, and the backup itself is on the disk.
- **Revisit when:** a restore is run from another system right after a power cut, or the version must show before the job starts again.
- **Approved:** 2026-11-13, "Accept it (Recommended)"; widened to a disk of a pool unmounted at a backup's last flush: chief's decision, 2026-12-07
  (Q52 (a)). Round 0.55.9's clauses.

### A manifest lost after a cut, on a pool

- **Kind:** known limitation.
- **What the operator sees:** the vault database (the manifest, `.reverberator_manifest.sqlite`) is lost after a backup was cut by a kill or a power
  cut: two faults at once.
  - On a pool the cut can leave a folder's record on one disk and not on another, and the start cannot tell a removed entry from a new one. An older
    version can lack entries, or hold links that lead nowhere, with no error.
  - On a pool, a file that the cut backup had just copied, and that cannot be read at the retry, keeps that copy until it changes again, with wrong
    bytes where the cut damaged it. Its `UNREADABLE` line ends `keeping the copy a cut backup made of it, which may be damaged`. Off a pool the file
    is left out, with its line.
  - The start goes on by itself where `current_version` tells that the cut folder is a backup that was cut off. Else every attempt is refused, nothing
    is removed, and the line says what to do:
    `<version> in <job vault> has no change list, and neither the vault database nor current_version says it is a backup cut off ...`. On a pool the
    job stops before that, as a disk out of the list can hide the database: `no vault database on a pool: ...`, or `no change list: ...` where no
    version's list shows.
- **Way out:** the step that the line names. On a pool list every disk first; if the job is still refused, make an empty file at the database's path,
  or move out what the line names, and keep it.
- **Why:** a mend would need links that carry their own path, a new format for a layout that no vault here uses.
- **Revisit when:** a vault goes back on a pool.
- **Approved:** 2026-11-06, "Accept (Recommended)". The cut copy that is kept: chief's decision, 2026-11-15, on the user's words "Support pools with a
  limitation" (2026-11-04). Off a pool: chief's decisions, 2026-12-15 (Q105 (a); spec Call 13). The link read on each disk: chief's decision,
  2026-12-15 (Q106 (a)). A whole list is placed: the user's answer, 2026-12-17 (Q113 (a), "Finish, never undo (Recommended)"); of a lone first backup
  too: chief's decision, 2026-12-20 (Q124 (b)).

### On a vault without hard links, a cut backup can cost an older version a file

- **Kind:** known limitation.
- **What the operator sees:** where the vault's filesystem refuses hard links, a backup keeps a file for the version before by a copy, and while a
  backup is cut that copy can be the only one. That older version's file can then be wrong: with no alert, where another program's sync of the disk
  met the copy's write error first; or after a `VAULT WRITE ERROR` on that disk. After such a cut the next start copies back what the backup had
  recorded, a deleted folder whole. A disk too full for that fails every attempt until there is room. The newest version can keep such a copy as well,
  of a file on a disk inside the monitored folder that was out at that start.
- **Way out:** keep the vault on a filesystem with hard links (ext4, XFS, f2fs, btrfs). Free some room where an attempt fails for it.
- **Why:** no other copy of those bytes exists.
- **Revisit when:** a vault ever shows refused hard links.
- **Approved:** 2026-11-09, "Known limitation (Recommended)", then "Widen the entry (Recommended)" for the second way; 2026-11-13, "Widen the entry
  (Recommended)"; widened to a pool that keeps paths by chief's decision, 2026-11-24, on the user's words "Support pools with a limitation"
  (2026-11-04), a part that went again with Q64 (a), the user's answer, 2026-12-09, "The job waits (recommended)".

### After a crash, a folder whose row holds no record can keep the backup's time

- **Kind:** known limitation.
- **What the operator sees:** a crash falls just between a change in a folder of the version before and the call that gives the folder its time back,
  and the vault database holds no record of that folder (it was lost, or the folder could not be read). A restore of that version then gives that one
  folder the backup's time. Files and other folders are not affected.
- **Why:** to keep the time elsewhere would need one more write to the disk for each folder.
- **Revisit when:** it is seen.
- **Approved:** 2026-11-04, "Known limitation".

### f2fs can keep a symlink with no text

- **Kind:** known limitation.
- **What the operator sees:** the vault is on a pool of f2fs disks, and a power cut fell while a release before 0.56.7 mended a cut backup. One link
  of the version before can then have no text (`readlink` answers ENOENT; fsck does not see it). Each start fails, with
  `cannot make the tree <folder> ready for its roll-forward: [Errno 2] No such file or directory: '<link>'; ...`. Until the link is gone, `history`
  warns, a restore of that entry or of a folder it is in says `FAILED <path>: unreadable in the vault: the pool did not show ...`, and both exit 1.
- **Way out:** remove that link by hand, and nothing else: the next start gives it back.
- **Why:** the fault is the kernel's; the user sent a report and a patch to the f2fs maintainers and list on 2026-12-21. No start of this release
  leaves such a link.
- **Revisit when:** a kernel carries the fix: then the code that passes over such a link can go (docs/deps.md).
- **Approved:** chief's decision, 2026-12-26.

### Files taken out of the newest version by hand while the daemon runs are told at its next start

- **Kind:** known limitation.
- **What the operator sees:** off a pool, files are removed from inside the newest version while the daemon runs, by hand, by another program, or by
  the server of a share that lost a disk behind its one mount. Nothing says so, and the versions made until the daemon's next start lack them, but for
  what changes in the monitored folder meanwhile. That start, or the attempt after a failed one, tells the loss in one WARNING, and the next backup
  copies them again. A file that was put into the newest version by hand stays as long.
- **Way out:** restart the daemon after a change made by hand in the newest version.
- **Why:** to look at every comparison would read each folder of the newest version: 7 to 8.5 s for 100,000 folders from a cold disk.
- **Revisit when:** files taken out so were missed.
- **Approved:** chief's decision, 2026-12-24 (Q175 (a)). The sentence on the server of a share or of NFS: chief's decision, 2026-12-24 (Q181 (a)).

### The vault in the place of the folder it backs up, or in it by a link

- **Kind:** known limitation.
- **What the operator sees:** two states:
  - The monitored folder is lost, and the job's folder in the vault, or a version in it, is put in its place, to have the files back at once. By a
    link to it the job sees that and waits. By a link to its place on one disk of the vault's pool, or, off a pool, by `mount --bind`, it does not: it
    backs the vault up into itself, and the versions that held the folder go for the new ones. (A filled Monitoring File System Signature holds the
    job back where the vault is on another filesystem.)
  - The job's folder in the vault is a link to a place inside the monitored folder. The job waits, with its `FAILED: waiting` line after 15 minutes
    and each hour, also where the skip list leaves that place out.
- **Way out:** never put the vault in the folder's place: restore the folder. Where it was done, stop the daemon at once, take the link or the mount
  away, restore the folder from the last version made before (`--version N`), and start the daemon again. In the second state, stop the daemon, move
  the job's folder out of the monitored folder, point the link at its new place, and start the daemon.
- **Why:** the job goes by the real paths, and it asks where the folders lie before it reads the skip list.
- **Revisit when:** someone meets it.
- **Approved:** the first: chief's decision, 2026-12-23 (Q168 (a)). The second: chief's decision, 2026-12-24 (Q169 (a)).

### A vault copied without its times shows its oldest kept version by the time of the copy

- **Kind:** known limitation.
- **What the operator sees:** a vault was copied without its times (`cp -r`). Once the version that was the newest then is the oldest one kept (or the
  only one), `history` shows it with the time of the copy, and with the right one as `(begun <time>)`. `--at` with a time between the two is refused.
- **Way out:** `--version N`. Copy a vault with its times (`cp -a`, `rsync -a`).
- **Why:** the version's own time is told by the versions beside it, and beside the oldest one nothing is left that says the copy's time is wrong.
- **Revisit when:** someone meets it.
- **Approved:** chief's decision, 2026-12-26.

### A vault that lies in the monitored folder is kept with ./ before its forward links

- **Kind:** known limitation.
- **What the operator sees:** a vault, or a copy of one, lies inside the monitored folder. From 0.56.7 the versions hold each of its forward links
  with `./` before it.
  - The first backup after the update to 0.56.7 or later makes each of these links once more, and `history` shows a `modify` for each. Its files and
    other links are not copied again.
  - Copied out of a version by hand (`cp -a`), that vault browses as before, but reverberator takes those links for the user's: its older versions
    read short.
- **Way out:** `reverberator restore` gives the vault back as it was.
- **Why:** so none of these links can be taken for this vault's own. `cp` copies a link's text as it is.
- **Revisit when:** this first backup takes too long for the number of links, or someone needs such a copy read without a restore.
- **Approved:** both: chief's decision, 2026-12-25 (Q210 (a)).

## history, status and restore

### history can name a place a file only passed through

- **Kind:** known limitation.
- **What the operator sees:** one backup holds the move of a folder and the move of a file in or out of it, through a name that was overwritten or
  removed meanwhile. `history` can then name a place that the file only passed through. So it is where a name was made again between two moves, or a
  target was moved and removed. Restores are right.
- **Why:** the change list keeps one row for a chain of moves, in no true order. A mend needs another format of the list.
- **Revisit when:** someone meets it on a real tree, or the format of the list's rows changes for another reason.
- **Approved:** 2026-11-06, "Accept (Recommended)".

### status can show one version fewer during a hand-over

- **Kind:** known limitation.
- **What the operator sees:** on a pool, or a filesystem that cannot exchange two names in one step, `status` can show one version fewer while a
  backup puts its new tree in place. `history` and `restore` wait for that and read right.
- **Way out:** ask `status` again.
- **Why:** a `status` that waits could hang behind a backup, and it is what one runs when things look stuck.
- **Revisit when:** something reads that count to make a decision.
- **Approved:** 2026-11-06, "Accept (Recommended)".

### History and restore say nothing of a refusal the daemon has not made yet

- **Kind:** known limitation.
- **What the operator sees:** while the daemon refuses a job's vault, `history` and `restore` repeat its line, with its time, and exit 1. They judge
  nothing themselves, so:
  - A vault was changed by hand into a state that the daemon will refuse (a version's folder and its change list moved away, say), and the daemon has
    not looked since: it is stopped, or runs with no scan since, or has just started. The commands then say nothing and exit 0, though what they show
    may be short: a file that only the missing version holds reads as never backed up, and a restore of an older version can lack files.
  - A refusal that you put right is still repeated until the daemon looks again, at its next attempt, at most an hour later.
- **Way out:** start or restart the daemon: its scan tells.
- **Why:** the daemon alone judges a vault. A judgement of the commands' own was built first, and each review found it at odds with the daemon's.
- **Revisit when:** a refusal state is found that arises with the daemon running and no scan to follow.
- **Approved:** chief's decision, 2026-12-20 (Q129 (1)).

### history and restore --at while a disk of the vault's pool cannot list a folder

- **Kind:** known limitation.
- **What the operator sees:** one disk of the vault's pool cannot read a folder of a version. `history` of a path in it can then show versions that
  did not hold it, says `cannot be read in the vault` where the path was deleted, and can show a `deleted` row for one that never was, with a warning,
  exit 1. `restore --at` can pick such a version and fail (`FAILED <path>: unreadable in the vault`), exit 1, though an older version holds a copy.
- **Way out:** name the older version with `--version`.
- **Why:** reverberator cannot tell whether that disk holds the path. To take it for absent would hand out an older copy with no word.
- **Revisit when:** it misleads somebody.
- **Approved:** chief's decision, 2026-12-27.

### A killed restore copies everything again

- **Kind:** known limitation.
- **What the operator sees:** a folder restore is killed, crashes or is cut by a power cut. Run again, it copies everything again, and `--accept` is
  refused (exit 2) until that run has ended. A restore that you stop (Ctrl-C, SIGTERM, SIGHUP) first writes out what it copied, says so and waits for
  the disk; the same restore run again keeps that, unless it was itself copying everything again or its write-out failed.
- **Way out:** run it again. Where it goes on failing, mend the cause that the summary names, or move the target aside and restore it fresh; into a
  target that no restore made, restore into a new folder instead.
- **Why:** no run can tell afterwards whether the copies reached the disk. The cost is time, never wrong data.
- **Revisit when:** big restores get killed often.
- **Approved:** 2026-11-09, "Recopy after a kill (Recommended)", with the Ctrl-C wait "Wait for the disk (Recommended)"; 2026-11-09, "Say the way out
  (Recommended)" for a rerun that keeps failing.

### A file restore killed or cut by a power cut during its copy leaves its partial copy

- **Kind:** known limitation.
- **What the operator sees:** a restore is killed (SIGKILL, the OOM killer) or cut by a power cut. One that you stop (Ctrl-C, SIGTERM, SIGHUP) cleans
  up after itself.
  - The restore of one file leaves a hidden file `.<32 hex digits>.reverberator-partial` beside its target, as large as the copy got. The restore of a
    single FIFO, socket or device node into a folder that others can write in leaves a hidden folder of that form. No later restore of that file
    removes it, and in a monitored folder the next backup keeps it.
  - The restore of a folder, killed just as it begins or just as it ends, is not picked up by a run again: that says that the target exists, or that
    it is not empty. What is there is an empty folder with one such hidden file at most, or the whole copy, whose top folder still has mode 0700.
- **Way out:** remove the hidden file by hand. For a folder, remove what is there, or set the top folder's mode and owner where the copy is whole; or
  restore into another folder.
- **Why:** to tell a dead run's leftover from a copy that is running takes a fixed name and a lock, and several restores may write into one folder at
  once.
- **Revisit when:** such a file is found after a kill, something kills file restores, or someone meets one of the folder restore's two moments.
- **Approved:** chief's decision, 2026-12-07 (Q47 (a)). Round 0.55.9's clauses. The folder restore's two moments: chief's decision, 2026-12-22 (Q144
  (a)).

### A disk mounted, unmounted, added to a pool or taken out while a restore runs is not always seen

- **Kind:** known limitation.
- **What the operator sees:** a restore looks at its folder, and at the disks of its pool, before each 1,000 copies go in place, before each 1,000
  folders get their owners, and at its syncs. A disk that changed meanwhile stops it or fails it, with a line that names the disk or the folder. Not
  seen is
  - a disk that came and went between two looks. A file copied onto it fails by name. What can be lost so, while the restore says done, is the owner,
    the mode and the time of folders;
  - a disk mounted over a folder inside the restored tree: what the restore writes there is out of view once it is unmounted, and that folder can keep
    the restore's own owner and mode;
  - for a restore that is not root's, a disk mounted below a folder that this user cannot search, or a FUSE mount that refuses this user (root too,
    where another user made it), if it came after the start and went before the end, however long it stayed. What the restore put in place on it is
    lost with it, files too, and the restore says done;
  - a disk that comes back just as a restore that is run again puts its copies in place: up to one batch of the files that it holds of these names is
    replaced. The restore then fails for that disk.

  A mount that another user makes over the folder right after a look (it takes `user_allow_other` in /etc/fuse.conf, off by default, and a folder that
  others could write in before) stops the restore at the next look, and what it copied meanwhile is on that mount.
- **Way out:** while a restore runs, mount, unmount, add or take out no disk at its folder, inside it or in its pool. Where a disk is out as you run a
  restore again, mount none back until it is done. After a restore that failed so, run it again.
- **Why:** more looks would make the moment shorter, not close it, and a look at every folder of the tree would cost each restore.
- **Revisit when:** a restore is found to have left copies, or its target's own metadata, on a disk that came and went while it ran; a program does
  such mounts while restores run; or someone meets another user's mount there.
- **Approved:** a disk that joins a pool and goes again: chief's decision, 2026-11-22 (Q23 (a), "Known limitation (Recommended)"), a part of what
  "Fixes round (Recommended)" (2026-11-14) had planned; one mounted over the folder or at a disk of the pool: chief's decision, 2026-12-05 (Q35 (a));
  a FUSE mount that refuses the user: chief's decision, 2026-12-07 (Q42 (a)). Round 0.55.9's clauses. A disk that comes back in a restore run again:
  chief's decision, 2026-12-23 (Q163 (a)). A mount over the folder or inside the tree: chief's decision, 2026-12-05 (Q33 (a)); another user's mount:
  chief's decision, 2026-12-22 (Q145 (a)).

### Two restores into one folder on NFS are not kept apart

- **Kind:** known limitation.
- **What the operator sees:** a second restore into the same folder is refused while the first runs, on NFS too. But the lock is known only to the
  mount that took it. So two runs of one restore from two machines, or through two mounts of the export (`nosharecache`), both go ahead: the files are
  right, and the first run ends with `FAILED <path>: ... appeared while restoring; left untouched`, exit 1. Another version or path is refused from
  every machine once the first run has its marker in the folder; two that start in the same moment can leave files of both.
- **Way out:** run one restore into a folder at a time.
- **Why:** no other machine sees the lock, and one that it would see is a part of its own, for two machines that restore into one folder at once.
- **Revisit when:** restores into an NFS folder are run side by side from two machines.
- **Approved:** 2026-11-15, "Known limitation (Recommended)", the user's pick (through chief).

### A restore that cannot open its folder's place on a pool's disk says done with a warning

- **Kind:** known limitation.
- **What the operator sees:** a user other than root restores into a folder on a pool, and cannot open that folder's place on one of the pool's disks
  (its top folder is closed to them, or a mount there refuses them). The restore says so at its start,
  `WARNING <path>: could not sync <place or mount point>: <error>; what was restored there is not known to be on disk`, goes on, and says done with
  exit 0. The pool can have put copies on that disk. The kernel writes them out later; a power cut before that can lose them, or on f2fs leave them at
  their full size, all zeros.
- **Way out:** run the restore as root, or run `sync` as root before you rely on it; `sync` does not say whether a write failed.
- **Why:** the restore cannot write out a disk that its user cannot open. To fail it would fail every run of it the same.
- **Revisit when:** restores are run onto a pool so, and their copies are found lost to a power cut after this warning.
- **Approved:** chief's decision, 2026-12-05 (Q36 (a), a known limitation, the recommended option; with round 0.55.7's added shape, a disk mounted
  below a folder the user cannot search).

### What a restore onto a mergerfs pool does not ask

- **Kind:** known limitation.
- **What the operator sees:** nothing. Before it writes, a restore closes its folder to others and looks on each disk of its pool whether another user
  can change a folder on the way. Two states get past it:
  - One of the pool's disks is a pool itself, or is mounted on a folder of another pool. A folder that another user can change on one of that inner
    pool's disks is not told, and what a restore run as root writes there can go to another place.
  - A second pool is mounted over one of the same disks. It remembers the folder's old mode for its cache time (a second by default), so a user who
    could write in that folder before can still change what is in it for that second.
- **Way out:** where other users have rights on such disks, restore into a folder off the pool.
- **Why:** both take pools over pools, and other users with rights on their disks. To ask at every depth, or to find every other pool, is one more
  part in each step of a restore.
- **Revisit when:** someone runs such pools with folders that others can write in.
- **Approved:** the pool in a pool: chief's decision, 2026-12-22 (Q140 (a)); the clause on a disk mounted on a folder of another pool: chief's
  decision, 2026-12-22 (Q150 (a)). The second pool: chief's decision, 2026-12-22 (Q146 (a)).

### A restore knows the disks of a pool by their names alone, and one that 0.56.2 began names none

- **Kind:** known limitation.
- **What the operator sees:** nothing. A restore onto a pool notes the names of the disks it began on; run again, it refuses any other disk that holds
  something at the restore's place. Where that does not tell, files on such a disk are replaced by the version's, with no word:
  - the restore was begun by 0.56.2 or older, which noted no disks, and a disk that was out then is back (a folder there that others can write in is
    still refused);
  - another disk was mounted meanwhile under the name of one that the restore began on; or a disk that was out at the beginning, with nothing to tell
    so, is back.
- **Way out:** before you run such a restore again, look that the pool's disks are the ones it began on; or restore into a new folder.
- **Why:** nothing that 0.56.2 wrote tells the disks. No number of a filesystem is known to stay the same over a restart on every type that a pool can
  hold.
- **Revisit when:** it is reported.
- **Approved:** chief's decision, 2026-12-22 (Q142 (a) and Q143 (a)). The clause on a disk that was out as the restore began: chief's decision,
  2026-12-22 (Q150 (a)).

### A default ACL on the folder restored into stays on what is restored below it

- **Kind:** known limitation.
- **What the operator sees:** you restore into a folder that has a default ACL (`setfacl -d`). What is made below it takes its entries on, beside the
  version's own owner and mode, so a user whom the ACL names has rights there that the version did not give.
- **Way out:** `setfacl -k <folder>` before the restore; note the ACL first with `getfacl` if you want it back (`-b` would take the folder's own
  access ACL too).
- **Why:** it is what a default ACL is for, and `cp -a` does the same.
- **Revisit when:** someone finds a user with rights that a restore gave through one.
- **Approved:** chief's decision, 2026-12-23 (Q153 (a)).

### Two names that differ in case alone, restored onto a filesystem that does not tell them apart

- **Kind:** known limitation.
- **What the operator sees:** a folder that holds `Makefile` and `makefile` is restored onto exFAT, FAT or a Windows share, which can hold only one of
  them. The restore names the second, `FAILED <path>: ... appeared while restoring; left untouched; restore that entry alone into another folder`,
  goes on without it, and exits 1. Two folders with such names become one, with the files of both and the owner and mode of one. A restore that is run
  again puts the second file over the first with no word. The vault holds both all the while.
- **Way out:** restore onto a filesystem that tells upper case from lower, or restore that entry alone into another folder. Do not run such a restore
  again: begin anew in an empty folder.
- **Why:** a run again replaces what the run before left, and cannot tell that from the other name without listing the folder for each entry.
- **Revisit when:** someone meets it.
- **Approved:** chief's decision, 2026-12-23 (Q154 (a)); widened from a stopped restore to any run again: chief's decision, 2026-12-23 (Q162 (a)). The
  owner and mode of one of two such folders: chief's decision, 2026-12-24 (Q180 (a)).

### A read-only file restored onto a mergerfs pool with a Windows share among its disks comes out hidden and writable

- **Kind:** known limitation.
- **What the operator sees:** a file that nobody may write (0444, as git's objects) is restored onto a pool and lands on a disk that is an SMB share.
  Its contents are right, but it is hidden there and no longer read-only, exit 0, with no line. On the share itself its mode is kept; but a single
  such file, restored alone, can there replace with no line a file that another machine made in that very moment: one whose name differs in case
  alone, or any in the last few milliseconds.
- **Way out:** restore into a folder off that pool, or set the attributes on the share. Restore a single such file where no other machine writes.
- **Why:** on a pool a copy gets its name by a hard link and loses its hidden name after. The share refuses to remove a read-only name, so its client
  changes the file's attributes first.
- **Revisit when:** somebody has such a pool, or loses a file on a share so.
- **Approved:** chief's decision, 2026-12-24 (Q172 (a)). The two moments on a share itself: chief's decision, 2026-12-24 (Q182 (a)).

### A folder with a very long name, moved aside by a restore in place, and a skip list line that spells its name

- **Kind:** known limitation.
- **What the operator sees:** `restore --in-place` moves the folder that is there aside, under a name with an ending. Where the name is longer than
  220 bytes it is cut, so a line of the Skip List File that spells the whole name does not fit it, and what that line left out is in the next version.
- **Way out:** remove the folder that was moved aside once you have looked at it, or end the line with `*`.
- **Why:** a name that was cut does not say what it was.
- **Revisit when:** somebody meets it.
- **Approved:** chief's decision, 2026-12-27.

## Who can read a vault, and reading it by hand

### World-readable change lists

- **Kind:** known limitation.
- **What the operator sees:** whoever can get into a job's folder in the vault can read its change lists (`V<n>--…modified_contents.nsv`): the name
  and the size of every backed-up file, also in a job that holds secrets. The folder of a new job is closed to all but the daemon's user, usually root
  (0700, from 0.56.4), where the vault's filesystem keeps modes. One that is there keeps its mode, and each start warns of one that others can get
  into. The vault database is always closed to others (0600, from 0.56.7), but the names of deleted files can stay in it after every version that held
  them is gone.
- **Way out:** `chmod 700 <Vault Path>/<job name>` (after `chown root`, where the folder is another user's). Open a vault only to users you trust, and
  keep it below folders that are root's.
- **Why:** the user chose to keep the lists readable, and who may get into a vault is yours to say. A closed vault takes from others only the browsing
  by hand.
- **Revisit when:** a vault is shared with users who must not see other jobs' file names, or whom you do not trust.
- **Approved:** 2026-10-23, "Known limitation"; a new job's vault made for root alone from 0.56.4: the user's answer, 2026-12-23, "Close new vaults
  (Recommended)", which leaves a vault that is opened to others, or was before, as it is; the vault database for root alone from 0.56.7: the user's
  answer, 2026-12-27, "Close both (Recommended)". The names of deleted files: chief's decision, 2026-12-23 (Q164 (a)).

### Versions more than 40 back cannot be browsed by hand

- **Kind:** known limitation.
- **What the operator sees:** a path in a version leads through up to one link for each version that is newer, and each symlink in the vault's own
  path counts too. Past 40 links (about 20 while Docker changes mounts) the kernel answers "too many levels of symbolic links".
- **Way out:** `restore` and `history` read every version.
- **Why:** to point the links anew would cost writes at every backup.
- **Revisit when:** a job keeps more than 20 versions and is browsed by hand.
- **Approved:** 2026-11-04, "Known limitation".

## Vaults that an older release wrote

### The conversion from 0.54 judges links by their text

- **Kind:** known limitation.
- **What the operator sees:** this release refuses a vault that 0.54 wrote, and says to run reverberator 0.55.9, which converts it once. Until that
  conversion has ended, a symlink of yours whose text has the form of a 0.54 link (`a/U -> ../../V<n-1>--<timestamp>/a/U`, say) is taken for the
  vault's own: it reads, restores and is converted as the file it names. After the conversion no link is judged by its text.
- **Why:** nothing in a 0.54 vault tells such a link from the daemon's own, and a new record for it would serve a format that is going away.
- **Revisit when:** a change to the layout check needs the refusal changed, or the user says no 0.54 vault is left anywhere.
- **Approved:** 2026-10-22, "Leave it (Recommended)"; 2026-11-04, "Accept for the conversion"; 2026-11-06, "Accept (Recommended)" for reading a vault
  before its conversion; its Revisit: the user's answer, 2026-12-15 (Q95 (a), "Keep the refusal (Recommended)"), whose text was "Nothing changes: a
  0.54 vault is refused, its way out naming 0.55.9. The refusal stays until a change to the layout check needs it changed, or you say no 0.54 vault is
  left anywhere."; it keeps the refusal past their "Keep it one release" of 2026-11-04, as the question said.

### A copy lost before the upgrade restores as a broken link

- **Kind:** known limitation.
- **What the operator sees:** a file's copy was already lost when 0.55.9 converted a vault of 0.54. The older versions that held it restore it as a
  broken link, with no `FAILED` line. The conversion logged one error line for each,
  `<path> of <version> is a chain that leads nowhere (...): its copy was lost before the conversion, so it stays the link`, which raises no alert.
- **Why:** to keep the `FAILED` line would mean carrying a rule of 0.54 for ever.
- **Revisit when:** such files are found on a real vault.
- **Approved:** 2026-11-06, "Accept, log line only (Recommended)".

### A version made before 0.56.5, while its job went by another path, is read by the path of today

- **Kind:** known limitation.
- **What the operator sees:** the path in a job's row was changed, say from `/srv` to `/srv/data`. For versions that 0.56.4 or older made before that:
  - `history` of a folder says that what changed cannot be told, or leaves the version out, or lists it with another folder's changes. It can so leave
    out all but the oldest one, which a restore with no `--version` then takes without asking (`The one version that differs: ...`).
  - A restore can give another folder's files: `/srv/data/sub` of such a version is what was `/srv/sub`. It says so
    (`V1 was made while the job went by another path: ...`), but not after a change to a folder above the old one, and never of a job's first version.
  - Of a newer version the same holds only where its change list is damaged or an empty file made by hand; a restore then says that the list does not
    tell.
- **Way out:** ask by the job: `--job NAME data/sub` after a change from `/srv` to `/srv/data`, `--job NAME sub` after the reverse.
- **Why:** an older release wrote nowhere which path a version was made under. A guess was built and dropped: where two versions were kept it was
  wrong for one in ten.
- **Revisit when:** somebody meets it.
- **Approved:** chief's decision, 2026-12-24 (Q183 (a)).

### A symlink like the vault's own that a version before 0.56.7 holds

- **Kind:** known limitation.
- **What the operator sees:** a symlink in the monitored folder has the form of the vault's own links (`../V7--<time>/x`, as an old version copied
  with `cp -a` holds them). From 0.56.7 it is kept with `./` before it; the versions made before hold it as it is. Where its text is exactly its own
  path in a later version, it is taken for the vault's own: a restore of a folder it is in says `FAILED <path>: not in V<k>: ...`, exit 1, at every
  try, and leaves the folder private until `--accept`. Every other such link comes back; one whose own text had `./` before that form comes with one
  `./` less.
- **Way out:** `--accept` ends such a restore; make the link again by hand. The older versions go in time as any do.
- **Why:** nothing in those versions tells such a link from the vault's own, and versions are not rewritten.
- **Revisit when:** such a version has to be kept for good.
- **Approved:** chief's decision, 2026-12-25 (Q210 (a)).

## Time and CPU

### multiCMD looks at a running command about 600 times a second in its first seconds

- **Kind:** known limitation.
- **What the operator sees:** nothing but a little work of the CPU: while a `cp` or an `rm` that the daemon started is under a second old, the
  multiCMD library looks at it some 600 times a second, then ever less often, about 10 times a second after a minute. That costs some 4 to 15 ms of
  CPU, once, for each command of a second or more; a short one ends after some 11 to 15 looks.
- **Why:** so a short command returns as fast as before, the user's condition for the change (2026-12-09: "2ms to 100ms for short commands is not
  acceptable. but 60s to 60.1s is fine."). The mend belongs in multiCMD.
- **Revisit when:** a multiCMD release wakes less in a command's first seconds; the floor then moves to it.
- **Approved:** chief's decision, 2026-12-13 (Q80 (a)).

### A first version on a distant Samba vault takes longer than up to 0.56.7

- **Kind:** known limitation.
- **What the operator sees:** the vault is on a Samba share some milliseconds away. A first version of many small files takes up to a third longer
  than with 0.56.7: 172 s in place of 132 for 2,000 files at 5 ms. Later backups do not, nor does a vault on NFS.
- **Why:** a copy is made in a staging folder and renamed into the version, and the share's client asks for both folders anew at each rename.
- **Revisit when:** somebody makes first versions on such a share often.
- **Approved:** chief's decision, 2026-12-30 (Q275).
