# Progress: closed

The closed rows, the answered and decided questions and the releases of docs/progress.md, moved here word for word on 2026-12-19 (6d1728f) on the user's words of that day, through chief: "cleanup / archive their progress file so they don't explode their context". New closed lines are added at the top of "Closed", newest first, as before.

First written on 2026-11-14, with 0.55.5 live (main 720e518), from every spec and plan in `docs/superpowers/`: each
part's state was taken from the code and the commits, not from notes. An audit against the user's own messages
(2026-11-14) added P16, Q8 (closed the same day) and three candidates, moved P9 to the candidates, and corrected P7, P8,
Q5 and the closed list. On 2026-11-14 the user picked the fixes round as the next work: round 0.55.6, branch `r0556`.

## Questions answered or decided, by round

Round 0.55.6's questions, from its spec (`specs/2026-11-14-r0556-design.md` section 26, 1e96eeb, where each is written
out at length), are all closed: the user answered Q9, Q13, Q14 and Q15, and chief decided Q10 to Q12 (2026-11-15).

- Round 0.55.9's questions (Q41 to Q63) are all answered or decided (Closed).
- The round after 0.55.9 (P1, P2): its spec's questions, written out at length in its "Questions for the user". Q64 to Q70 and Q72
  to Q74 are answered or decided (2026-12-09: Closed); Q75 and Q77 decided by chief (2026-12-13: Closed); Q76 and Q79 answered by the
  user (2026-12-14: Closed); Q83, Q85, Q86 and Q88 decided by chief (2026-12-15: Closed). No vault of the user's is on a pool or NTFS.
- The round after 0.56: its spec's questions Q89 to Q106, written out at length in its "Questions for the user"
  (`specs/2026-12-15-r0561-design.md`; Q91 withdrawn into a deferred entry; Q92 and Q93 folded into Q103). Chief decided eleven
  (2026-12-15: Closed; each with its undo words in the spec's "Decided" line). The user answered the other four, Q95, Q97, Q98 and
  Q102, each on its recommended option (2026-12-15: Closed); the plan, written for the parts that did not wait on them, gains
  their parts before the build. Q105 came back to chief (2026-12-15: its condition failed at the plan's check, a kill during the change list's write
  leaving a partial list at its name) and was decided again, (a2): the list written under a temporary name first, after a design
  check of that write; Call 13's part for chief is decided (both Closed). None holds 0.56's roll-out.

## Closed

- P34 (closed with 0.56.7, 2026-12-27; its commits: `docs/progress/r0568.md`; its history: `docs/progress/p34.md`), the row as it stood:
  **P34. Release 0.56.7: the faults that reviews found.** Behind it: the user's word of 2026-12-24 to read again what was on hold. State: FINISHED on branch `r0568` (f4df32cd: the gated program, with main's last docs commit merged in on 2026-12-27); every review and every test run is through. Next: the user's yes (Q235) and their answer to Q221, then the roll-out, the push, the release, and its record `docs/progress/r0568.md`. The row's history, word for word (the three releases it was cut into; 0.56.6; each task of 0.56.7): `docs/progress/p34.md`.
- P40 (closed with 0.56.9, 2026-12-29; its reviews and runs: `docs/progress/r0570.md`), the row as it stood:
  **P40. Release 0.56.9, part "start": a start that opens only what changed.** Behind it: Q196, "Build it (Recommended)" (2026-12-27), and the user's words of that day on the birth time and the first and last 64 KiB. A row keeps each file's inode number, change time and birth time; what has its own is not opened; of the rest the first and the last 64 KiB are compared. Measured on a prototype: a comparison of 100,000 unchanged files takes 3.7 s of CPU where it takes 6.3 to 6.8 (the one start after the update 7.7). State: its build spec was written and checked on 2026-12-27, and is revised on top of part "copies" (2026-12-28; run on a prototype: a later start over 100,000 unchanged files takes 3.4 s of CPU for 5.5 and 6.4 s by the clock for 13.6, the one start after the update 7.2; the program gets some 170 lines shorter); checked by a fresh reader on 2026-12-28 (1,200 random walks, none wrong; five corrections, all taken); Q253 and Q254 (Closed); a read-only count on the live jobs goes to chief before its roll-out. Its FIRST HALF IS BUILT on branch `r0570` (c464c154, 2026-12-28: what a row keeps of a file, the first 64 KiB, the birth time; a later start over 40,000 unchanged files takes 1.67 s of CPU for 3.29; 400 random walks right; whether a first version costs a little more is not settled), reviewed, with a fix round; the SECOND HALF IS BUILT too (ea726cd5, 2026-12-29: what it replaces is out, some 340 lines; an attribute that the vault never takes makes no version). Its review is all but whole: no fault in what went, two in the answer on attributes (an access list on a vault on XFS, `btrfs.compression`), to be mended in a round. Both are mended and what brought them was taken out again by a fresh look; its last review (2026-12-29) finds no fault, 4,300 random walks right; the documents are written, 0.56.8 is merged in, and the whole suite on d4f5fcf6 passes (18,939, nothing new). Run in the test VM on 2026-12-29, no fault of the program's: 18 states of extended attributes on real filesystems, an NFSv4 vault among them; there and back with the three releases before; a full disk; numbers over a remount; a cold later start over 44,000 files reads 12 MiB of the monitored disk in place of 419 and takes 22 s for 41 (the one start after the update 1,419 MiB, 66 s); the whole suite as root (19,625 passed; nine cases that root alone runs were wrong by their own fault, mended, cc894010, and one test that failed by its timing). Two entries on extended attributes say what was seen there. The read-only count on the live jobs is made and with chief (2026-12-29: its first start would take up only what changed since each job's last backup). Its last runs on a real pool and a real share passed that day too: the full sweep of cuts 62 of 62, the writer, a disk that fails (52 states), a pool that is well under load: no version wrong, no file lost. The version number is set (3233bb79); the release note and the record are written. Next: Q264, after 0.56.8 is live; the push branch. It is 0.56.9 alone (Q259, Closed).
- Q264 (the roll-out of 0.56.9): the user's answer, 2026-12-29, 20:44:18 PST: "Now" (not the option that was recommended). Live since 20:45:04 PST that day. The question, word for word:
  **Q264 (open, 2026-12-29; for the user): may 0.56.9 go live? (0.56.8 is, since 2026-12-29, 17:16:07 PST.)** What it brings: a start, and each full comparison, opens only what changed: a later start over 44,000 files on a cold cache read 12 MiB of the monitored disk in place of 419 and took 22 s in place of 41 in the test VM. It also finds changes that older releases missed (an access list changed while the service was down, a file whose first 64 KiB were rewritten under its old time). The one start after the update opens everything once: it reads some three times as much and takes longer. A read-only count on the live jobs (2026-12-29) says that this start finds only what changed since each job's last backup, so it makes no extra version. Nothing in the rule file has to change; it can go back to 0.56.8 or 0.56.7.
  - (a) A day after 0.56.8, if the service has shown nothing wrong by then (Recommended): each release is seen by itself.
  - (b) Now.
  - (c) When the user is there, or not yet.
  Waits on it: the roll-out of 0.56.9 and the push after it.
- Q261 (row P42): the user's answer, 2026-12-29, 20:46:34 PST: "Yes, as written (Recommended)": all three texts are known limitations. The question, word for word:
  **Q261 (open, 2026-12-29; for the user, as it leaves their word of 2026-10-18 unkept for folders; for the round of deferrals after 0.56.9).** A file that cannot be read, and was moved or renamed, will keep its last backed-up copy in the new versions. As the program is, it is left out of them where the backup has to copy it anew, and once the versions before are pruned its last copy is gone. In 650 random runs the program as it is had something wrong in 621, the new form in 276, most of them old wording or what the first text tells; nothing readable was wrong or missing in any. The user's words: "A failed read never turns into deletions" (2026-10-18). They are kept for files. For a FOLDER that cannot be listed and is moved they are not: what could not be listed of it stays out of the new versions, as in every release so far. That half was built and taken out again: only a folder's time tells it, which two folders share that one `mv` touched, and it put another folder's files under one that had never moved. (Its words were changed on 2026-12-29, 20:38 PST, after the final review: two points of the first text more exact, and a fourth text gone, as what it told is as in 0.56.9 again.) May these be the known limitations, in these words?
    1. New, "A file that cannot be read, or a folder that cannot be listed, and was moved":
       - **What the operator sees:** reverberator cannot read a file or list a folder (a disk's error, or a mode that keeps its user out), and it is moved in a way that a backup has to copy anew: into a folder made just before, in a swap of two, or while reverberator was down. A folder that is only renamed while reverberator runs takes all along.
         - A **file** is in the new version as its last backed-up copy, found in the version before by its size and time; the `UNREADABLE` line says where that was. None is found where
           - it was also changed since its last backup, or given to another owner, or a backup came between its going and its coming (a folder renamed again before the backup of its first rename had ended, say);
           - it was made while its last backup ran, or a copy that kept its time put it there since (`cp -p`, a move from another disk);
           - its size and time cannot be read either;
           - two copies fit it equally, or the one that fits goes to another such file;
           - it has another name now and its time is a whole second (unpacked files, memory cards).
           The line then ends `left out of this version`; or, where another file had that name, `keeping its last backed-up copy`, and the copy there is that other file's.
         - What is found can be the copy of another file of the same owner, size and time, where this one was there before the last backup and no version held it (one made by `cp -a`, say; on a filesystem that gives no time of birth, as NFS, one made since too). The version holds that copy until the file can be read and the whole tree is compared, as at a start. Where the other file is still there and was written to since, the version holds that text at both names, and a later move of either can find neither.
         - A **folder** is in the new version with what could be listed of it. What else it held is in the versions before alone, and goes with them (Keep N Versions, a size limit).
         Way out: `restore` from the version before; once it can be read, `touch` the file or restart reverberator.
       - **Why:** what cannot be read cannot be compared. Size and time tell a file, and cost nothing until a read fails. A folder has its time alone, which two folders share that one `mv` touched, and another one's files under its name would read as a backup.
       - **Revisit when:** somebody meets one of these.
    2. "What a failing disk of a monitored pool can still take out of the new versions", a deferral until now, shortened to what is left of it:
       - **What the operator sees:** the monitored folder is on a mergerfs pool, and one of its disks fails while a moved folder is backed up: the folder's new place alone stops reading on that disk within the minutes that the backup gathers (the job's minimum to maximum snapshot delay), or the disk dies in the middle of a backup that moved a folder into a new one or made two change places. What that disk alone holds there is in no new version, and no line says so, until the next start or whole comparison after the disk reads again (run on a stand-in pool). The versions before keep it. Way out: restart reverberator once the disk answers. With a failing disk in a pool, move, rename or swap nothing before it is out.
       - **Why:** each disk is asked about a folder's old place, not about its new one: that would cost every backup on every pool a question to each disk for each new folder.
       - **Revisit when:** somebody meets it.
    3. "What one disk of a mergerfs pool does not list at the moment something is new waits for the next comparison", approved before, its point (a) says a little more: "(a) Something that no version holds yet and that a comparison did not get from the pool: a file or folder that was not listed, or a folder that this disk alone holds and that stopped answering as the comparison came to it. No line says so, and it is in no version until it changes, or until the next comparison of its folder (each start makes one of the whole tree, and each Full Comparison Interval)."
  - (a) Yes, all three (Recommended): what cannot be read can only be known by its size and time, and to ask each disk of a pool about each new folder would cost every backup on every pool.
  - (b) Folders too, but only where the version before held nothing at the new name and the error is a disk's, not a mode's: some 25 lines more, and still a guess by the folder's time.
  - (c) Name what has to be otherwise.
- Q265 (row P42): chief's decision, 2026-12-29, (a), in place of that part of Q262 and Q263; the user is told of the one state that is worse than 0.56.9; undo words "the disk mounted again at its old name is mended before that release". The question, word for word:
  **Q265 (open, 2026-12-29; chief may decide; the entry of Q262 and Q263 once more).** The final review changed the part on disks inside the monitored folder: one loss that the entry "A disk that is out while its folder is renamed, and rare mounts" tells is ended, and two states are to be told more exactly. May it read so?
    - Out: "Also, a pool's disk mounted at another path" (what such a disk held stays now, as in 0.56.9).
    - The point on a folder renamed twice before one backup goes on: "or it was renamed twice and a folder in it, or one that was moved into it, was renamed between the two;" (as old as the program).
    - New, and worse than 0.56.9, though nothing is lost: "**Also, a disk mounted again at its old name:** where its mount point was renamed while it was out (`umount usb; mv usb usb.bak; mkdir usb`) and the disk is then mounted at `usb` again, the new versions hold its files at both names, and the vault copies them a second time, until the empty `usb.bak` is removed."
  - (a) Yes (Recommended): nothing recorded says that the disk mounted at `usb` is the one that went along with `usb.bak`; a guess would lose the files of the first where it is another disk.
  - (b) No: name the one that has to be mended first.
- P41 (closed with 0.56.8, 2026-12-29; its commits, reviews and runs: `docs/progress/r0569.md`), the row as it stood:
  **P41. Release 0.56.8, part "copies": copies made from opened files.** Behind it: "as light and as fast as possible" (2026-11-03: one look for a whole path in place of one for each folder on the way), and "Accept: leave it out, warn (Recommended)" (2026-11-09): the WARNING on an extended attribute that the vault refuses comes with it (Q234: put off from 0.56.7 by one release). State: designed twice (2026-12-27): each entry is opened once, and one `cp` is given up to 64 opened files, in place of a copy loop in the program (the first form) and of a `cp` a file (today). Tried inside the program: 1,000 changed files take 0.29 s of CPU in place of 1.27, a first version of 20,000 small files 4.1 s in place of 23; one changed file costs what it cost; small batches on a network share take longer. Checked by a second fresh reader; BUILT on 2026-12-27 on branch `r0569c` (7910a0b0; measured on the final form: a first version of 20,000 small files 25.3 -> 4.9 s of CPU, 1,000 changed ones 1.39 -> 0.42); its first reviews are in (2026-12-27: it reaches the goal, no simpler route found; four points hold its merge, all in the walk and in one function on extended attributes); run in the test VM on that day (real shares, pools, a second user, power cuts), which confirmed them; its fix round is done (d58183b5, 2026-12-28; in the test VM the power cuts and the root tests pass again; what a first version and 1,000 changed files cost is as before the round; the whole suite on that commit: 18,047 passed, one new failure, a test of the watcher known since 2026-12-27 to fail now and then, as it expects two events in one read: mended on branch `r0569d`); Q251 (Closed) is one entry's words; its second reading is whole (2026-12-28: the mends of the first hold, no version was wrong in any run; it found a cheaper way to walk a large tree, taken: 1.18 times what the walk cost before the round where it was 1.58, and fewer lines); a second fix round is done on branch `r0569e` (e7390ab0, 2026-12-28; the program 17 lines shorter by it; the walk of a large tree costs 1.24 times what it did before the first round, where it was 1.52; the rest as before), with every point that held the merge ended and shown in the test VM, on a real pool too, and one rule taken out again that did more harm than good; a third, short reading and a last round of a few lines are done (f146e235), and it is MERGED into `r0569` (787c0fe9, 2026-12-28); what is left of it for the release after: one question in one place whether a file is gone or can only not be read (a pool's disk that dies while a first version copies its files), and a rename that costs a request more on a distant Samba vault.
- Q257 (the roll-out of 0.56.8): the user's answer, 2026-12-29, 17:14:57 PST: "Roll out when the last runs pass (Recommended)". Live since 17:16:07 PST that day. The question, word for word:
  **Q257 (open, 2026-12-29; for the user): may 0.56.8 go live?** What it brings: backups of many small files take about a quarter of the CPU (four minutes of heavy work on a pool: 56 to 68 s in place of 222 to 239); a pulled USB stick, a pool with a failing disk and a renamed folder that holds a disk no longer lose files from the new versions. Nothing in the rule file has to change. The live service is stopped for some seconds, and its library multiCMD goes from 1.83 to 1.88 with it. It can go back to 0.56.7: nothing stored changes its form.
  - (a) Roll out when the last runs pass (Recommended): the whole suite on the final code and the power-cut and pool runs in the test VM: all have passed on 2026-12-29. Reviewed five times; the root gate found one fault on a real pool, which is mended and shown there.
  - (b) Roll out when the user is there: the same, but the restart waits for their word.
  - (c) Not yet.
  To know with it: in a few rare states 0.56.8 does worse than 0.56.7, all on a monitored mergerfs pool while a disk of it fails: a folder moved in the minutes before the failure, and a changed file that kept its size, time and last 64 KiB. The versions made before keep what was there; later releases narrow this, and do not promise to end it. One more, off a pool: a disk mounted over the folder of a pulled stick's dead mount has its own folder there left out, with a line. Waits on it: the roll-out, the push to the public repo after it (chief's OK), the release note.
- Q263 (row P42): chief's decision, 2026-12-29, (a): the point reads as written; undo words "that state is mended first". The question, word for word:
  **Q263 (open, 2026-12-29; chief may decide; one line more in Q262's first entry).** The last review of that part found one more state, as old as the program: two disks inside the monitored folder of a mergerfs pool are out, the one mounted above the folder in which the other is mounted, and that folder is renamed (`mv top/box top/box2`). The files of the lower one stay in the new versions under the old name, with a line, and leave them with no line once the other disk is back. May the entry's point on "one backup gets both" read so?
       - on a mergerfs pool, another of its disks could not tell what it holds of the folder as it was renamed (a second disk that is out, mounted above that folder, or a disk that fails), or one backup gets both the rename and the removal of a folder at or below the mount point of a disk that is out;
  - (a) Yes (Recommended): two disks in trouble and a rename beside; the way out is the entry's (mount the disks first).
  - (b) No: it is to be mended first.
- Q262 (row P42): chief's decision, 2026-12-29, (a): the three texts as written are the known limitations of the round of deferrals after 0.56.9, in place of Q260's five; the user is told in plain words with the way out (mount the disk before renaming or moving anything). Undo words: the user names the case that may not stay, and that one is mended before the round is released. The question, word for word:
  **Q262 (open, 2026-12-29; chief may decide; for the round of deferrals after 0.56.9).** The reviews of what is built for disks mounted inside the monitored folder found more ways in which such a disk's files leave the new versions than Q260 named, nearly all as old as the program (each was run on 0.56.9's code too). The likeliest is `umount` and then `mkdir new; mv box new/`. The user's words stand against it: "A failed read never turns into deletions" (2026-10-18); an unmounted disk is not a failed read, but it looks like one to an operator. May these be the known limitations, in these words, in place of Q260's?
    1. "A disk that is out while its folder is renamed, and rare mounts":
       - **What the operator sees:** a disk inside the monitored folder is unmounted, and then its mount point or a folder above it is renamed (`mv box box2`). Reverberator follows the rename and keeps what the disk held, but not in these cases, where it leaves the new versions, with no line:
         - the folder went into one made right before (`mkdir new; mv box new/`);
         - reverberator was stopped, that backup failed, or the whole tree, or a folder above the renamed one, was compared just then;
         - the folder was renamed again while the backup of the first rename ran;
         - a folder was renamed twice before one backup, and another took a name that it left (`mv cur old.tmp; mv new cur; mv old.tmp old`), as where two folders change names;
         - the mount point was renamed onto the empty mount point of another disk that is out;
         - `/etc/fstab` names the disk, and its bare folder holds files: once renamed, it counts as retired;
         - on a mergerfs pool, one backup gets both the rename and the removal of a folder at or below the mount point of a disk that is out;
         - on a mergerfs pool that keeps paths, the pool renamed a folder above the mount point on some of its disks alone.
       - **Also, a pool's disk mounted at another path:** while a disk mounted below it is out, and another disk of the pool has files in that folder, what the disk that is out held leaves the new versions, with no line.
       - **Way out:** mount the disk before you rename or move anything. The versions before keep its files (`restore`).
       - **Also, a mount during a walk:** a mount that comes and goes while reverberator walks the folder it is in can leave its mount point without a watch until the next start.
       - **Also, a mount point in another spelling:** where upper and lower case are one name, mount a disk by the name that is listed. After `mount /dev/sdx1 MNT` for `mnt/` the versions have a second folder until the next start, and lose what the disk holds once it is unmounted.
       - **Also, a second disk at one place:** of two disks mounted at one place below two of a pool's disks, reverberator watches the first alone: what was changed on the second while it was away is in no version until the next start or whole comparison, with no line. Way out: restart reverberator once such a disk is back.
       - **Why:** the replay of a rename takes along what the version holds of the disk. A comparison finds the new name alone, where an unmounted disk's empty folder looks like any other, and a move into a folder made right before is told as a removal and a new folder. A mount below a pool's disk is remembered by its own path. A mount that comes and goes between two mount tables is in none of them, and the watcher follows one mount at a path.
       - **Revisit when:** somebody meets one.
    2. "A disk hidden under a disk that was mounted later":
       - **What the operator sees:** a disk is mounted at `box/usb`, and then another one over `box`. What the first held is recorded as deleted, as the files are that the later disk hides: mount them in the order of their paths. Where the first is a USB stick that was pulled without an unmount, its files stay in the new versions, and what the later disk has at `box/usb` is in none: a `NOT BACKED UP` line at the start of each backup says so, though it names the stick. With the stick deeper (`box/sub/usb`), a change to `box/sub` itself on the later disk (its attributes, or its removal) takes the stick's files out of the new versions. Way out: unmount `box`, then `box/usb`, and mount the later disk again, or restart the machine. That takes the stick's files out too; `restore` brings them back.
       - **Why:** the mount table names a hidden mount like any other.
       - **Revisit when:** somebody meets it.
    3. One clause more in "Size estimates leave out a version's own small blocks": "From round 0.56.10 it also leaves out what is found after the replay in a folder that the same backup renames, as all that a disk holds which was mounted in it right then."
  - (a) Yes (Recommended): what is left needs a disk that is out and a rename that reverberator cannot follow; a comparison knows no rename, and each small mend that was tried broke a state that is right.
  - (b) Name the one that may not.
- Q258 to Q260 (rows P40 and P42): chief's decisions, 2026-12-29, each (a): Q258 all three texts stand as written, undo words "name the one that may not stand"; Q259 0.56.9 is part "start" alone, as soon as it has passed its run in the test VM and the count on the live jobs, and the deferrals are the release after it, first what a move or a failing disk can still take out of the new versions (it replaces the half of Q236 that put the rest of "small" into the same release), undo words "both in 0.56.9, as Q236 had it"; Q260 all five are known limitations of the round of deferrals, the user told that state 2 is new against 0.56.8, undo words "name the one that may not", and for state 2 "keep 0.56.8's behaviour there". The questions, word for word:
  **Q258 (open, 2026-12-29; chief may decide; for the release after 0.56.8, part "start").** Three texts in `docs/limitations.md` say a little more than was approved. May they stand?
    1. "A change that the kernel's own time of a file does not show" (Q196 and Q254) names one case more: a mount that shows no change time at all, where a change of extended attributes alone, or a rewrite before the last 64 KiB, is missed. 0.56.8 misses the rewrite too.
    2. "A folder whose extended attributes alone fail to copy keeps the wrong ones": the retry comes within a minute, where the approved text said 10 seconds.
    3. "A full vault disk ...": with not one page free, the first start after this update fails until a few KB are free; the approved text said so of the update to 0.56.3 alone.
  - (a) Yes, all three (Recommended): each is rare or lasts one start, and ending it needs a part of its own.
  - (b) Name the one that may not.
  **Q259 (open, 2026-12-29; chief may decide; the order of work).** Q236 has the release right after 0.56.8 hold part "start" and the rest of "small". Part "start" is built, reviewed and written up on 2026-12-29 and needs its run in the test VM and the count on the live jobs; the rest of "small" is some 15 deferrals, most of them found on 2026-12-28 and 12-29 and not designed yet.
  - (a) 0.56.9 is part "start" alone, as soon as it has passed; the deferrals are the release after it, and their design starts now (Recommended). What the user gets sooner: a start that takes half the CPU and opens nothing that did not change.
  - (b) Both in 0.56.9, as Q236 has it: one roll-out less, some days later.
  What comes in the deferrals first, either way: what a move or a failing disk can still take out of the new versions (one rule for several entries).
  **Q260 (open, 2026-12-29; chief may decide; for the round of deferrals after part "start").** A disk mounted inside the monitored folder will be known by its own place, so that a renamed folder or another disk no longer takes its files out of the versions. In 4,000 random runs on the tests' stand-in pools the files of a disk that was out were lost in 1,563 as the program is, in 48 with the new form. May what is left be known limitations?
    1. A disk is unmounted and a folder above its mount point is renamed. Where reverberator compares in place of following the rename (it was stopped, that backup failed, or the whole tree was compared just then), or two folders changed names with each other, what the disk held leaves the new versions, with no line. The versions before keep it. Way out: mount the disk first.
    2. The same where a disk of a mergerfs pool is mounted at another path while a disk mounted below it is out and another disk of the pool has files in that folder. 0.56.8 keeps them there; this state is new.
    3. On a filesystem that takes upper and lower case for one, a disk mounted at `MNT` where the folder is listed as `mnt`: the versions have a second folder until the next start, and lose what the disk holds once it is unmounted. Way out: mount it by the name that is listed.
    4. A USB stick that was pulled without an unmount, with another disk mounted over the folder above it: what the later disk has at the stick's folder is in no new version, with a `NOT BACKED UP` line at each backup. If the first disk is well, what it held is recorded as deleted, as what a mount hides is.
    5. A mount that comes and goes while reverberator walks its folder can leave the bare folder without a watch until the next start.
  - (a) Yes, all five (Recommended): each takes two rare things at one time, no small change ends one.
  - (b) Name the one that may not.
- Q256 (2026-12-29; for the release after 0.56.8, part "start"): an entry whose extended attributes the vault cannot hold as they are (no room; a mergerfs vault mounted with `xattr=noattr`; an NFSv4 server that gives a list back in another form) can make a version that changes nothing at a start or full comparison, if since the last one such a file was backed up within a minute of its change or got a hard link, or something was made or removed in such a folder; with Only Sync Attributes off such a file is copied whole. A known limitation? (a) yes, or (b) keep the vault's answer beside each entry. Chief's decision, 2026-12-29: (a). It widens the user's pick of 2026-12-09 (Q69: "One retry, then the file is left with whatever attributes the vault did take, and the mark advances"): still left so, tried anew after such a later change. Undo words: "keep the vault's answer beside each entry".
- Q253 to Q255 (rows P40 and P42): chief's decisions, 2026-12-28, each (a), told to the user: Q253 the release note says to set Only Sync Attributes to True for that start, or to have room for one more copy, on the condition that the read-only count on the live jobs goes to chief before the roll-out, and that the user hears it first where a live job is touched; undo words "at that start attributes are compared only where they changed since the last version"; Q254 the limitation in those words, with the two added cases (chief tells the user what Q196 said that came out smaller); undo words "a list of filesystem types whose files are always read"; Q255 what the version holds stays, and the new entry is left out with a `NOT BACKED UP` line, by the user's words "A failed read never turns into deletions" (2026-10-18); undo words "the new folder is taken in and the file stays in the older versions alone". The questions, word for word:
  **Q253 (row P40; chief may decide). The first start after the update to a start that opens only what changed can copy a whole tree again, for a job with Only Sync Attributes off. Say so in the release note, or build something?** It happens where the vault never took an attribute that each file of the job has, for example a folder on an NFSv4 mount with a vault on a local disk. That first start compares all attributes once, finds each file different, and with Only Sync Attributes off a file with other attributes is copied whole. The operator sees one long backup of the tree's size, once; where the vault has no room for it, that job's backups fail until there is some. With the setting on (the default) it is one version with many lines and no copy. The user was told on 2026-12-27 (Q196): "The first start after the update still reads everything, once, and may make one version for attributes that the vault never had"; whole copies were not named. Before the roll-out a read-only count on the live jobs shows whether any is touched.
  - (a) The release note says to set Only Sync Attributes to True for that start, or to have room for one more copy (Recommended): no code for one start ever. (b) At that start attributes are compared only where they changed since the last version, as today: no such version and no copies; some 20 lines that no later start uses, and what the vault lacks stays missing.
  **Q254 (row P40; chief may decide). The limitation that comes with that start, in its last words: approved?** With Q196, "Build it (Recommended)" (2026-12-27), the user accepted what is no longer found where a change moves neither a file's change time nor its number: a write through a memory map in a RAM disk, a time that a power cut lost, a rewrite with its time put back on sshfs or FAT, a read-only image rebuilt in place, and a sector that goes bad under an unchanged file. The design as measured adds two: a write through a memory map whose bytes are still not on the disk a minute after the last one (a very busy disk, or a laptop set to write late), and exFAT, across a restart of the machine alone. Such a change is backed up once the file changes again. Two things that Q196 said came out smaller: of the "four limitations that you accepted end" two end whole and two by half; and "a fraction of the time" is about a third less CPU and half the time by the clock (measured on 100,000 files; no unchanged file is opened, as was said).
  - (a) Yes, in these words (Recommended). (b) A list of filesystem types whose files are always read: eight lines, to be kept up for ever.
  **Q255 (row P42; chief may decide). A pool with a disk that fails: a new folder gets the name of a file that only the failing disk may hold. Which of the two stays in the backup?** One name can hold only one of them. Today, told by an event, the folder is taken in and the file leaves the new versions, with no line; found by a start, the file stays and the folder is left out, with no line either. From 0.56.8 it would be one rule, both ways: what the version holds stays, and what came in its place is left out with a `NOT BACKED UP` line, once a batch, until the disk can be read or is taken out of the pool, or the new entry gets another name. The user's words: "A failed read never turns into deletions" (2026-10-18). The price: on such a pool any `rm f; mkdir f` leaves the new folder out of the backup meanwhile, as the disk cannot say that it did not hold `f`. With it goes one known limitation, for the same time: what is removed or moved away stays in the new versions at its old place, and a renamed folder is copied into the vault anew, so it takes its room twice.
  - (a) What the version holds stays, and the line names what is left out (Recommended). (b) The new folder is taken in, and the file is in the older versions alone, where Keep N Versions can remove its last copy; one line more.
- Q252 (row P42), a monitored share mounted with `noserverino`: chief's decision, 2026-12-28, (a): a known limitation, with the way out `serverino` or a Full Comparison Interval; undo words "compare such mounts in full on a timer by default". The question, word for word:
  **Q252 (row P42; chief may decide). A monitored folder on a Windows or Samba share, mounted with `noserverino`: the kernel can stop telling of its changes.** Seen in the test VM (2026-12-28), with no reverberator in it: once the kernel has let go of its caches (`echo 3 > /proc/sys/vm/drop_caches`; that a machine short of memory does the same is reasoned, not run), inotify reports nothing more of such a folder. Its changes are then in no version until the next full comparison or start, with no line. On a share mounted with the server's own file numbers (`serverino`, the default) it goes on telling. So in every release. The user did not ask for it, and nobody here is known to have such a mount. Way out: mount with `serverino`, or give the job a Full Comparison Interval. What waits for it: a new entry in `docs/limitations.md`.
  - (a) A known limitation with that way out (Recommended): the numbers are the mount's to give, and the program cannot ask the kernel whether a watch still tells. (b) A WARNING at the start where a job's folder is on such a mount: some ten lines, for a mount option that nobody is known to use.
- Q249 to Q251 (rows P42 and P41), the words of two entries in 0.56.8: chief's decisions, 2026-12-28, each (a): Q249 the same known limitation with the sentence made true, "where the folder shown is on an NFS share", undo words "compare the whole tree where such a mount goes"; Q250 one clause in that entry for an access list alone, undo words "the comparison after an umount reads every attribute of that folder"; Q251 the same known limitation on a pool set to keep paths, wider by 0.56.8's failed attempt (chief tells the user, as the attempt now fails where it copied with a WARNING), undo words "a copy straight in its place for such a pool". The questions, word for word:
  **Q249 (row P42; chief may decide). A folder shown twice by a bind mount, where the folder shown is on an NFS share: the entry says too little.** Q246 (Closed, 2026-12-27) asked about the case "both on an NFS share". The review found that it is enough for the folder shown to be on one: a share mounted at `nas/`, and a folder of it bound at `mnt/` in a local tree. After the `umount` that folder can go without a watch until the next start: its changes are in no version until then, with no line, as in every release so far. The user did not ask for it, and nobody here is known to have such a mount. Way out, as before: leave the mount point out by the skip list. What waits for it: one sentence of the entry.
  - (a) The same known limitation, with the sentence made true: "where the folder shown is on an NFS share" (Recommended). (b) A deferral: compare the whole tree where such a mount goes; on a large share that is minutes of reading at each `umount`.

  **Q250 (row P42; chief may decide). The same bind mount: an access list alone, changed while the mount is there.** With `mount --bind data mnt`, a `setfacl` on a file of `data` is in the versions under `mnt/` alone. After the `umount` 0.56.8 compares `data` with the vault, but a comparison reads extended attributes only of what changed since about the version before the newest. So with two versions made in between, `data/` keeps the old access list in the versions until the file changes again, with no line; its contents are right. It is the rule for attributes that is approved for hard links already. The user did not ask for it. Way out: the skip list, as above. What waits for it: one clause of the same entry.
  - (a) A known limitation, one clause in the entry (Recommended). (b) A deferral: the comparison after an `umount` reads every attribute of that folder: some lines, and one more read a file.

  **Q251 (row P41; chief may decide). A pool set to keep paths while a backup runs: from 0.56.8 that attempt fails, where it copied with a WARNING.** The approved entry on such pools (`ignorepponrename` set false, or a create policy that keeps paths) tells what happens when the setting is changed in the middle of a backup, after the job looked and before its next look. Up to 0.56.7 a move between the disks was copied then, with one WARNING, and its bytes were stored twice. From 0.56.8 a copy is made in the job vault's staging folder and renamed into its place, and such a pool refuses that rename: the attempt fails with `Job failed: the vault refuses a rename across its disks: ...`; nothing is lost, no version is wrong, and the job waits at its next look, as before. The user did not ask for it; it takes a change of the pool's setting in the minutes of a backup. What waits for it: the entry's word of approval.
  - (a) The same known limitation, wider by this (Recommended). (b) A copy straight in its place for such a pool: a second way to write each copy, for that moment alone.
- Q246 to Q248 (row P42), what the small mends of 0.56.8 leave: chief's decisions, 2026-12-27, each (a): Q246 a known limitation, one sentence in Q244's entry, undo words "compare the whole tree where a mount on NFS goes"; Q247 a deferral with a plan for the release after 0.56.8 (the user's words of 2026-10-23 stay the measure), the way out by fstab in the entry until then; Q248 a known limitation, undo words "history and restore ask for the name as the vault holds it". The questions, word for word:
  **Q246 to Q248 (row P42; chief may decide). Three rests of the small mends in 0.56.8, to be written down as known limitations.** Each mend ends the larger part of its fault; these are what it leaves. None was asked for by the user, nobody here is known to meet one, and nothing waits for them but the entries' last words.

  **Q246. A folder shown twice by a bind mount on an NFS share.** 0.56.8 watches and compares such a folder again once the mount goes, by what the mount table says of it. NFS names no folder in that table. So where both are on an NFS share, the folder can go without a watch after the `umount` until the next start: its changes are in no version until then, with no line, as in every release so far. Way out: leave the mount point out by the skip list. It narrows Q244 (Closed), whose first point said that nothing is missed any more once the mount goes. (The other rest found then, a folder renamed in the moment it is bound, heals within a minute and is not in the entry.)
  - (a) A known limitation, one sentence in Q244's entry (Recommended). (b) A deferral: compare the whole tree where a mount on NFS goes, which for a large share is minutes of reading at each umount.

  **Q247. Two disks of a pool, each with another disk mounted at the same place below it, and the one that is unmounted has no line in /etc/fstab.** With a line there 0.56.8 keeps the missing disk's files in the versions and says that it is out. Without one, nothing tells the bare folder of a disk that is out from the empty folder that mergerfs itself makes on another disk, so its files are recorded as deleted at the next comparison, with no line. The user's words are "neither side's gap is ever recorded as deletions or acted on" (2026-10-23): this is a state where that does not hold. Way out: give each of the two a line in /etc/fstab, `noauto` where it is not to be mounted at the start.
  - (a) A deferral with a plan (Recommended, for those words): the release after 0.56.8 remembers each such mount by its own place, not by the folder that the pool shows, so one that was there and is gone is known without fstab. Its size is looked at first. (b) A known limitation, with the way out above.

  **Q248. `history` and `restore` on a vault that takes two ways to write an accent for one (ZFS with normalization).** The daemon asks for it from 0.56.8 on. The two commands do not: asked for a name written the other way they read the entry that is held with no word of it, `history` can list a version in which nothing changed, and `restore` from an older version can place a broken link, exit 0 (run on a stand-in). Way out: give the name as the version's folder lists it.
  - (a) A known limitation (Recommended): no such vault is known, and telling the commands made `history README` answer for `readme` there. (b) A deferral.
- Q198 (row P43), old versions go after a backup, by what it really took: the user's answer, 2026-12-27 (a tap, 15:44:01 PST, through the session that coordinates): "After the backup (Recommended)" (the option's text there: "Old versions go at each backup's end, by what it really took."). They were told what they would notice, and that it ends their picks on size estimates ("Known limitation (Recommended)", 2026-10-26). For the release after the next. The question, word for word:
  **Q198 (the user). Old versions go after a backup, by what it really took, not before it by a guess?** Today they are removed first, for what a backup is thought to need. The guess is often too high (a file that cannot be read; small files counted up to eight times), and a backup that then fails has already cost its versions, for good. If they go after the backup, no version is lost for a guess, nor for a backup that fails on its own; some 200 lines of the program go.
  You would notice: while a backup runs, the vault can be over its limit, or hold one version more than Keep N, by that one backup. Where the disk has no room for that, the backup fails once, with the disk full for up to a minute for everybody on it, then lets old versions go as today and tries again. A limit well below the disk's size never meets this. The rule file's words, "Keep purging old versions until 1 left if vault size exceed this limit", stay true at each backup's end, with two kept as today.
  It touches your picks on size estimates ("Known limitation (Recommended)", 2026-10-26), which end with it.
  - (a) After the backup (Recommended). (b) Before it, as today, with the guess's worst errors mended.
- Q235, the roll-out of 0.56.7: the user's answer, 2026-12-27 (picked at 14:29 PST, through the session that coordinates): "Roll out, cell set (Recommended)"; the question as they read it named the five rare states in which 0.56.7 does worse than 0.56.6. Done the same day, 14:42:43 PST. The question, word for word:
  **Q235 (the user's: the roll-out of 0.56.7). Roll it out?** It mends the faults that reviews had found in 0.56.6 and before: vaults on a pool, a disk that fills up, restores that end short or without an end, the picking of a version, the rule file, skip lists as git reads them (Q221, asked beside this). Its reviews are through; the last test runs end in the morning of 2026-12-27. The answer counts if all of them pass; after a failed one you are asked again. At the restart each job compares its folder once, some minutes, as at every restart.
  One thing would change for one of the jobs here: files that a skip list leaves out no longer hold a backup back, so that job would make some three to five versions a day where it makes one now, and the versions it keeps would reach back one or two days in place of five (looked at on 2026-12-27; the others go on as they are). One cell of its row, the quiet time set to a day, keeps it as it is.
  - (a) Roll it out, with that cell set so (Recommended). (b) Roll it out and leave the row alone: more versions, reaching back less far. (c) Not yet.
- Q221 (row P34), a skip list read as git reads a .gitignore: the user's answer, 2026-12-27 (picked at 14:29 PST, the same way): "Git's reading, with a warning (Recommended)". As built. The question, word for word:
  **Q221 (row P34, the user's). A skip list is read exactly as git reads a .gitignore: for some lists something that was backed up until now then stays out. All right?** The README has always promised git's reading. Until now a list that says what to keep (`*`, `!*/`, `!*.jpg`) left out every folder, with no line: that is mended (built, in review, branch `r0568t`; 20,000 random lists agree with git; each question costs a third to a half less). The other side: to the old reading a `!` line for a folder reached all that is in it. With `/*` and `!/www/**` the folder `www` was backed up and is not any more (git wants `!/www/` too); with `cache/` and `!/www/` the same for `www/cache`. Your own two lists change nothing: both releases were asked about each of the 527,761 names in the two folders, and answer alike for every one (run, 2026-12-27).
  - (a) Git's reading, with a WARNING at the first start that names what a list leaves out now, and a line at the top of the release note (Recommended). Older versions keep what they hold.
  - (b) The old reading for `!` lines of folders beside it: nothing is left out that was in before, and the README says where it differs from git.
  (Its side limit, character sets that hold a backslash, a class or a slash, which are read as pathspec reads them, is a known limitation: chief's decision, 2026-12-26; the report to pathspec stays a draft until the user's word for its text.)
- Q245 (row P34), three rare states in which 0.56.7 does worse than 0.56.6: chief's decision, 2026-12-27. 1: (a), a known limitation, and a WARNING at a start for a signature cell that holds a device path is a deferral for the release after it; undo words: "stop a job whose signature is a device path, as 0.56.6". 2: (a), a known limitation; undo words: "judge the moved folder by the name of the restored one". 3: (b), a deferral, mended in a coming release; undo words: "leave the long symlink on XFS as a known limitation". The question, word for word:
  **Q245 (row P34; chief may decide). Three rare states in which 0.56.7 does worse than 0.56.6 and no mend is planned: known limitations?** Found by the last outside reading, each run on both releases. The release note names all three; two others of that kind have a mend planned and stand as deferrals. None was asked for by the user; none loses a version that is there. Until this is answered they are open findings, and the roll-out does not wait for it.
  1. **A device path (`/dev/sdb1`) in a File System Signature cell.** 0.56.6 wrote one there where `lsblk` had failed at a job's first start, and from the next start on it made no backup of that job any more, on the right disk too. 0.56.7 runs the job on whatever disk has that name now: the right one as a rule, another where the names were swapped. The program never writes such a cell any more. Way out: write `auto` and restart.
  2. **`restore --in-place` of a folder whose name is longer than 220 bytes.** 0.56.6 refused it. 0.56.7 moves the folder that is there aside under a cut name, so a skip list line that spells the whole name does not fit it: what the line left out is in the next version, until that version goes. Way out: remove the folder that was moved aside, or end the line with `*`.
  3. **A symlink that was itself copied out of a vault, with a text of 1,022 or 1,023 bytes, restored onto XFS:** it is not restored; the restore names it and ends with exit 1, the rest comes back. A clause in the entry on symlinks that are too long for a filesystem.
  - (a) All three as they are (Recommended): in 1 the choice is this or a job that stands still for good, as the cell cannot tell the right disk from a wrong one; 2 and 3 are met by nobody we can name. (b) Mend 2 (the moved folder is judged by the name of the restored one beside it: some ten lines) or 3 (the link's text is put right before `cp` makes it, not after).
- Q244 (row P42), a folder that a bind mount shows a second time inside the monitored folder: chief's decision, 2026-12-27: (a), a known limitation in the words of the question, with the skip list as the way out; it takes the place of Q219's. Undo words: "tell which of the two names is the folder's own". The question, word for word:
  **Q244 (row P42; chief may decide; it takes the place of Q219, decided on 2026-12-26). A folder that a bind mount shows a second time inside the monitored folder: less is mended than Q219 said. All right as a known limitation?** Q219 (a) rested on this: "From 0.56.7 `data` is watched all the time", and only the copy under the mount's name comes a comparison late. That part was taken out of 0.56.7, as its rule picked the wrong name in some states. What 0.56.8 brings in its place is smaller. With `mount --bind data mnt`, both in the monitored folder:
  - **Once `umount mnt` is typed** (mended): `data` is watched again and the tree is compared, so nothing made or changed meanwhile is missed any more. Until now it was, silently, until a restart.
  - **While the mount is there** (stays): a change is in the next version under one of the two names alone. Where the mount was made while reverberator runs, that is `mnt/`, so `data/` stays old in the versions until the next start or full comparison. Nothing is lost: the change is in the version, under the other name.
  - **Rare rests** (stay): `data` moved away while it is bound, or another disk mounted over it, can leave what `mnt/` shows unwatched until the next start; and a single file mounted over a file raises no event, so its change waits for the next start or full comparison.
  Way out for all of it: leave the mount point out by the skip list; then `data` is watched at its own name throughout. Nobody here is known to have such a mount.
  - (a) A known limitation in these words (Recommended): following both names would store each change twice. (b) A deferral: tell which of the two names is the folder's own, which failed twice in review.
- Q237 to Q243 (row P42), seven leftovers: chief's decision, 2026-12-27. Q237, Q239, Q240, Q241, Q242: (a) each, known limitations in place of their deferrals. Undo words: Q237 "a third form once the copies are made from opened files"; Q239 "ask the version's change list whether the path was deleted"; Q240 "ask each disk about each new folder"; Q241 "mend the remount case"; Q242 "look each time". Q238: (a), unless asking such a vault with the look that upper and lower case have already is a small change (some tens of lines), then (b), a deferral; undo words: "ask such a vault about its names". Q243: (b), a deferral, built in a coming release, as a restore that can put the older of two files there is a wrong result; undo words: "leave the case-only rename as a known limitation". The questions, word for word:
  **Q237 to Q243 (row P42; chief may decide). Seven leftovers that would become known limitations.** Six are deferrals whose time has come (their entries stand in `docs/limitations.md`), the last is new. None was asked for by the user. Nothing waits for them; until each is answered it stays an open finding. In each, (a) is recommended: write it down as a known limitation.

  **Q237. A changed file whose copy cannot be read waits for its next change.** A disk error, or a network folder that was away for a moment: one UNREADABLE line, which alerts, and each version keeps the file's last copy until it changes again or reverberator starts anew. Two mends were built for 0.56.7 and taken out: one made a version that holds no change each time the read failed again, the other held up a stop. Way out: `touch` the file.
  - (a) As it is (Recommended). Looked at again when somebody meets it on a network folder. (b) A third form, once the copies are made from opened files.

  **Q238. A vault that takes two ways of writing an accent for one name but tells upper from lower case (ZFS with normalization).** Of two such names one's contents are read for the other's, with no line; of a folder and a file so named each start makes a version again, and under Keep N Versions old ones go for it. Seen on a stand-in, never on a real one; nobody is known to have such a vault. Way out: rename one of the two.
  - (a) As it is (Recommended). Looked at again when such a vault is used. (b) Ask such a vault about its names, as is done for upper and lower case.

  **Q239. `history` and `restore --at` while a disk of the vault's pool cannot list a folder.** They can show versions that did not hold the path, with a warning and exit 1, and `restore --at` can fail there though an older version holds a copy. Nothing is lost: `restore --version N` takes the right one.
  - (a) As it is (Recommended). Looked at again when it misleads somebody. (b) Ask the version's own change list whether the path was deleted.

  **Q240. What one disk of a pool does not list at the very moment something is new waits for the next comparison.** A file no version holds yet, or a folder just made, where one disk of the pool fails a read in that instant: it is backed up at the next comparison or start, and no line says so. Nothing that a version holds is taken for deleted. Asking every disk about every new folder would cost 0.15 to 0.25 ms each on 20 disks, for ever.
  - (a) As it is (Recommended). Way out: restart reverberator once the disk reads again. (b) Ask each disk about each new folder.

  **Q241. A disk mounted below one of a pool's disks, unmounted and mounted again within a moment, with the same mount number,** can have folders that are not watched until the next start. Read in the code, never seen.
  - (a) As it is (Recommended). Way out: restart reverberator. (b) A mend, not designed.

  **Q242. An idle job does not notice that a disk holding only its own folder in the vault has failed:** `umount` answers "target is busy" until a file changes or reverberator stops. To notice it, every job would have to look at that folder every three seconds for ever, against "as light and as fast as possible" (2026-11-03).
  - (a) As it is (Recommended). (b) Look each time.

  **Q243 (new). A file or folder renamed in upper and lower case alone, in a monitored folder that takes both for one name (a Windows share, FAT, exFAT), stays in the next versions under its old name beside the new one, until the next start.** Nothing is missing from a version, and the next start puts it right. But a version made in between, restored onto such a share, can put only one of the two there, and that can be the older one; the restore then says FAILED for the other. Way out: restart reverberator after such a rename.
  - (a) As it is (Recommended). Looked at again when somebody backs up such a folder. (b) Build it: some 10 to 15 lines in two places.
- Q236 (rows P40 to P42), which release the copies made from opened files go out in: chief's decision, 2026-12-27: (a). Undo words: "the start that opens only what changed first, as 0.56.8". Chief tells the user that this start comes one release later than the record of Q196 said; if they say so, the order turns. The question, word for word:
  **Q236 (rows P40 to P42, chief's). Copies made from opened files: a release of their own, first, or together with the other two parts?** Two decisions meet here. Chief's of 2026-12-25: first the faults (0.56.7), then the copies from opened files "as a release of its own", then what can go; its reasons are in the agent's private notes. And the record of the user's yes to a start that opens only what changed (Q196, 2026-12-27): "For the release after 0.56.7". On 2026-12-27 the agent began all three parts as one release without asking; the designs go on, each to stand alone, and nothing is merged together before the answer.
  - (a) The copies first, as 0.56.8, with the WARNING of Q234; of the small tasks only those that are ready by then and touch nothing of it. The start that opens only what changed, and the other small tasks, in the release right after it: one release later than was recorded (Recommended: it keeps the first decision and its reasons, and each release stays small enough to review in few rounds).
  - (b) All three in one release: one restart and one gate fewer, but the copies wait for the slowest part.
  - (c) The start first, as recorded for Q196, then the copies.
- Q234 (row P34), the WARNING on a refused extended attribute, one release later: chief's decision, 2026-12-27: (a). Undo words: "0.56.7 waits for a WARNING in another form". The question, word for word:
  **Q234 (chief may decide; it takes back Q185 (a) for one release). The WARNING on an extended attribute that the vault refuses comes one release later. All right?** Decided on 2026-12-25 on the user's pick of 2026-11-09 ("Accept: leave it out, warn (Recommended)"), and built for 0.56.7 by another form of `cp`'s options. The final review ran it: in that form a file with more attributes than the vault takes, and an access list beside them, counted as not copied, and its job made no backup. 0.56.6 does not have this, as its `cp` says nothing. No small mend ends all of it.
  - (a) 0.56.7 leaves such an attribute out in silence, as 0.56.6 does and as the user accepted on 2026-12-14 ("Known limitation (Recommended)", Q76); the WARNING comes in the release after it, whose copies are made from opened files, where the program knows itself what it could not keep (Recommended; built so now, as the release cannot go out with the other form).
  - (b) 0.56.7 waits for a WARNING in another form.
- Q233 (row P34), one moment in which a Samba share loses a folder named as a device from older versions: chief's decision, 2026-12-27: (a). Undo words: "leave folders so named out of a vault on a Samba share". The question, word for word:
  **Q233 (chief may decide; row P34, a known limitation for 0.56.7). A vault on a Samba share: one moment in which an older version loses a folder that is named as Windows names its devices (`CON`, `aux`). All right?** The mend of this release (Q213) was run on a real share again, 2026-12-27: with two mounts, at every moment tried but one each version keeps what such an entry held. The one: the daemon is killed between the two renames that hand such a FOLDER over to an older version (milliseconds, and only as something in that folder changed), and is started again within about a second. The Samba client still shows the old link then, the start takes it for whole, and the older versions lack that folder; the newest has it, and the job goes on. A power cut is not that case, as the client's memory goes with it. A line that was built against it holds in the tests' stand-in and not on the real share: it goes out again.
  - (a) A known limitation: a clause in the entry on such names (Recommended). A third mend in the same place would be one more guard for a state of milliseconds.
  - (b) Folders so named are left out of a vault on a Samba share, each with its line: nothing is lost in an older version, as nothing is ever kept of them.
- Q232 (row P34), what another machine writes on a monitored share: chief's decision, 2026-12-27: (a). Undo words: "a daily comparison by itself for jobs on a network share". The question, word for word:
  **Q232 (chief may decide; row P34, a limitation that says too little). A folder on a network share: what another machine writes there is backed up only at the next start, or at the job's Full Comparison Interval, which is off by default.** The kernel tells a program only of changes made on its own machine. It was always so (0.56.6 the same; read in the code by the final review); the entry on it speaks of extended attributes alone and adds "Content changes are still caught", which reads as if at once. The short README and the reference say it from 0.56.7 on. The entry was approved on 2026-10-27 in its narrower form.
  - (a) The entry says it too (Recommended): "Changed contents raise no event either: they are backed up at the next start, or at the job's Full Comparison Interval."
  - (b) Beside (a), such a job gets a comparison a day by itself: safer for who reads nothing, but each one lists the whole share. For the next release, if wanted.
- Q231 (row P34), a LICENSE file in the repo: chief's decision, 2026-12-27: (a). Undo words: "no LICENSE file". The question, word for word:
  **Q231 (chief may decide). A LICENSE file in the repo?** pyproject.toml says GPL-3.0-or-later, and the new short README names it, but the text of the licence is not in the repo, so GitHub shows none, and who takes the program has not been given a copy, which the licence itself asks for.
  - (a) The unchanged text of the GNU GPL version 3 as LICENSE, with 0.56.7 (Recommended): it says what the repo says already.
  - (b) As it is.
- Q230 (row P34), the limitation on a pool's inner disk, narrowed: chief's decision, 2026-12-27: (a). The question, word for word:
  **Q230 (row P34, a correction). Q227's limitation is smaller than I told you.** The question said that a file written beside a pool's inner disk that /etc/fstab does not name waits for the next full comparison once the disk is mounted again. That was wrong: run now on the tests' stand-in pool, the next backup takes the file. It waits only where the disk stays away for good and its folder is retired. The entry is narrowed so, and says that the question had it otherwise.
  - (a) The narrower entry stays (Recommended). (b) No entry: the state is too rare.
- Q229 (row P34), a rewrite at the same size with its old time put back, while a job waits for a disk: chief's decision, 2026-12-27: (a). Undo words: "keep what was noted during the wait". The question, word for word:
  **Q229 (row P34, a known limitation for 0.56.7). A file that is rewritten at the same size with its old time put back, while its job waits for a disk, is missed. All right?** From 0.56.7 on a job whose disk was away compares the whole tree once it is back, and drops what it had noted meanwhile, as that comparison finds it (before, a folder renamed during the wait was copied twice). A comparison goes by size, time and the last 64 KiB: a rewrite that keeps all three is not seen, as after a start today ("A rewrite made while down that keeps size and mtime", an approved limitation, which this widens by one state).
  - (a) A known limitation: one clause more in that entry and in the README (Recommended). Few programs put a file's time back after a change, and only the time of the wait counts.
  - (b) What was noted during the wait is kept and gone through after the comparison: such a file is found, and a folder renamed meanwhile is copied twice, as before.
- Q199 (row P34), a short README in front: the user's answer, 2026-12-27 (a tap, 02:10:27 PST, through the session that coordinates): "Yes, a short README (Recommended)" (the option's text there: Nothing is lost; the old text is the reference). For 0.56.7. The question, word for word:
  **Q199 (row P34, the user's). A short README in front, and today's text behind it as the reference?** README.md begins with "Design decision", is 219 KB in 169 lines, and says nowhere how to install the program or write a rule. Somebody who finds it on GitHub gives up; you yourself look for one sentence in lines of up to 28,000 characters. A new README of some 10 KB would say what the program is, how to install it, how to write one rule, how to look and restore, and what to do when a disk fills. Today's text moves to docs/reference.md with no line changed, so nothing is lost; what is found by "README line 97" today is found there. Your words: "easy browse / restore" (2026-11-04).
  - (a) Yes: the short one in front, today's as docs/reference.md (Recommended).
  - (b) The short text at the end of today's README, with a pointer to it in line 1.
  - (c) As it is.
- Q196 (row P34), a start that opens only the files that changed: the user's answer, 2026-12-27 (a tap, 02:08:34 PST, through the session that coordinates): "Build it (Recommended)" (the option's text there: Unchanged files are no longer opened; the first start after the update reads everything once). For the release after 0.56.7. The question, word for word:
  **Q196 (the user). A start, or a daily comparison, opens only the files that changed. All right?** Today each one opens every file and reads its last 64 KiB, also where size, time, mode and owner say that nothing changed: for 800,000 files some gigabytes of reads, and most of a minute of CPU. Instead the vault's database notes each file's inode number and its change time, which the kernel moves at every write and which no program can set back. Where both are as they were, the file is not opened.
  You would notice: a start should take a fraction of the time (reckoned, not measured), and four limitations that you accepted end. The first start after the update still reads everything, once, and may make one version for attributes that the vault never had.
  What is no longer found, in a file's last 64 KiB: a write through a memory map in a RAM disk; one whose time a power cut lost; on an sshfs mount or a FAT stick a rewrite with its time put back; a change in a read-only disk image that was rebuilt in place. And a sector that goes bad under an unchanged file is not met at each start any more.
  It touches your picks of 2026-10-27 and 28 on memory-mapped files ("Known limitation, as listed (Recommended)"); your words: "as light and as fast as possible" (2026-11-03).
  - (a) Build it (Recommended). (b) Leave the reading as it is.
- Q228 (row P34), the wait after a backup that ran out of space: chief's decision, 2026-12-26: (a), the reason for the 24 written beside the number. Undo words: "the usual wait of at most an hour for a backup that ran out of space". The question, word for word:
  **Q228 (row P34; chief may decide). A large backup that ran out of space tries again after up to a day, not within the hour. All right?** Today a backup too large for its disk (600 GB, 400 free) copies until the disk is full, and what it copied stays there until the next try begins, so the other jobs on that disk fail in the pauses too (run). From 0.56.7 on that room is given back at once. That part needs no question. The other part: the next try comes no sooner than 24 times what the copying took, a day at most. A batch that copied for seconds is tried within the hour, as today; one that filled 400 GB in 44 minutes comes again after 17.6 hours: 0.5 TB written a day, not 5.5 (reckoned). You would notice: somebody who makes room early for such a large backup waits for the rest of that time, or restarts reverberator, which tries at once; the FAILED line says both, and when the next try comes.
  - (a) So (Recommended): the disk is not written for nothing all day, and the line names the way out.
  - (b) The usual wait, an hour at most: room made is used within the hour, and a backup that never fits writes to its disk nearly all the time.
- Q227 (row P34), what is written beside a pool's inner disk that /etc/fstab does not name: chief's decision, 2026-12-26: (a), a known limitation, as in 0.56.6. Undo words: "a full comparison of the job once such a disk is back". The question, word for word:
  **Q227 (row P34, a known limitation for 0.56.7). A disk inside a mergerfs pool that /etc/fstab does not name was out for a while: what was written into its folder meanwhile waits for the next full comparison. All right?** The disk was mounted by hand, by a mount unit or by zfs at a folder of one of the pool's disks. While it is out, a program writes into the folder and the pool puts the file on another disk. The backup says NOT BACKED UP for that folder; once the disk is back, the file is in no version until the whole tree is compared (a start, or the job's Full Comparison Interval). So it is in 0.56.6 too; for a disk that /etc/fstab names 0.56.7 compares the folder by itself.
  - (a) A known limitation (Recommended): the line says it, a restart ends it, and a line for the disk in /etc/fstab ends it for good. To compare such a folder by itself was built and taken out: one file that landed in the bare folder had the disk's own files recorded as deleted while it was out (run).
  - (b) A full comparison of the job once such a disk is back: nothing waits, and each such outage costs a look at every file.
- Q226 (row P34), the oldest version of a vault that was copied without its times: chief's decision, 2026-12-26: (a), one entry with Q224's. Undo words: "the oldest version always reads by its folder's name". The question, word for word:
  **Q226 (row P34, a known limitation for 0.56.7). A vault copied without its times: the oldest version shows the time of the copy. All right?** It widens what Q224 decided for a vault with one version alone. From 0.56.7 on a version's time is when its backup ended, which its change list's own time says. In a vault copied with `cp -r` every list has the time of the copy; the versions beside each other give that away, and each reads by its folder's name, as today. The oldest one kept has none before it to tell by: once the versions older than the newest at the copy are pruned, `history` shows that one with the copy's time and "(begun ...)" with the right one, and `--at` with a time between the two is refused (run).
  - (a) A known limitation, one entry with Q224's (Recommended): the right time is shown beside it, `--version N` takes it, and it goes with that version. A vault copied with its times (`cp -a`, `rsync -a`) never has it.
  - (b) The oldest version always reads by its folder's name: then a first backup that took days shows only when it began, which is what this change is there to mend.
- Q225 (row P34), a socket, a FIFO or a device node that the vault's disk refuses: chief's decision, 2026-12-26: (a), a known limitation. Undo words: "the job waits until such an entry is removed or skipped". The question, word for word:
  **Q225 (row P34; chief may decide). A socket, a FIFO or a device node that the vault's disk refuses (a share, FAT, sshfs) is left out with a line: a known limitation?** Today such an entry makes the job fail at every attempt, for good. Built (branch `r0568f`): it is left out, named, and tried again at the next change, as a name the vault cannot hold ("Accept: leave it out, warn (Recommended)", 2026-11-09).
  - (a) Yes (Recommended). (b) The job waits until the entry is removed or skipped by a list, as today.
- Q224 (row P34), a vault with one version, copied without its times: chief's decision, 2026-12-26: (a), a known limitation. Undo words: "the folder's name says the time of a vault's one version". The question, word for word:
  **Q224 (row P34; chief may decide). A vault with ONE version, copied to another disk without its times (`cp -r`), shows the time of the copy as that version's: a known limitation?** From 0.56.7 a version's time is when its backup ended (built, branch `r0568l`), told by the times of its files on the vault. With two versions or more a copy without times is seen, and the old way of telling is used; with one there is nothing to compare. Way out: copy a vault with its times (`cp -a`, `rsync -a`).
  - (a) Yes (Recommended). (b) No: the folder's name says the time then, as today, for every vault with one version.
- Q223 (row P34), the first 20 entries of a cause as alerts: chief's decision, 2026-12-26: (a): 20 alerts a cause, the rest in the log and one count; it narrows the user's pick of 2026-11-09, which they are told; under `--no_log` the count line says that the entries are named nowhere. Undo words: "each entry an alert, as before". The question, word for word:
  **Q223 (row P34; chief may decide). A backup names the first 20 entries of each cause that it leaves out as alerts, the rest in its log file and as one count: all right?** Today each such entry is an alert of its own: 3,000 files with a name the vault cannot hold are 3,000 alerts and 12 MiB in the journal, at every backup that meets them. Built (branch `r0568c`): 20 a cause, then `NOT BACKED UP: 2,980 more entries with a path too long, most of them in <folder>; each is named in the log`. It narrows your pick of 2026-11-09, "Accept: leave it out, warn (Recommended)": past the 20th an entry is named in the log file alone, and nowhere where the daemon runs with `--no_log`.
  - (a) Yes (Recommended). (b) Each entry an alert, as today.
- Q222 (row P34), a link with no text that an older release left on an f2fs pool: chief's decision, 2026-12-26: (a), a known limitation; the user is told, as it is worse than 0.56.6 in that one state; the start's line says the one command that removes the link. Undo words: "the start mends such a link itself, as 0.56.6 did". The question, word for word:
  **Q222 (row P34; chief may decide). A link with no text that an older release left on an f2fs pool: each start fails until that link is removed by hand. All right as a known limitation?** The kernel's f2fs can lose a symlink's text in a power cut. From 0.56.7 no start of reverberator leaves such a link any more (run: 0 of 3.3 million, over 3,000 cuts). One that a release before left there was written again by 0.56.6 at the next start; now the start says which link it is, and removing it is enough. It takes a vault on a pool of f2fs disks, a cut inside one system call, and the update before the next start. You have no such vault.
  - (a) Yes (Recommended): mending it by itself wants code that replaces what stands at a link's place, for a state that no longer comes about.
  - (b) No: the start mends it, as 0.56.6 did.
- Q220 (row P34), docs/lessons.md may pass 80 KB: chief's decision, 2026-12-26: (a), up to 90 KB, no line merged or moved; it rests on the user's pick of the same day for another project's file of this kind, and is no answer of theirs for this one. Undo words: "keep it under 80 KB". The question, word for word:
  **Q220 (the user, by RULES.md: "ask the user before the file passes 80 KB"). docs/lessons.md passes 80 KB with 0.56.7: may it?** It holds one line for each change of an API or a format, 120 so far, and is read whole before a design. It stands at 79.4 KB; the parts of 0.56.7 that are built bring some 2 KB more. The 80 KB were what one read of Claude Code returned, measured on 2026-11-15; today a read returns up to 25,000 tokens, by the tool's own words, which is some 95 KB of such text (reckoned, not measured). Until it is decided the new lines wait in the reports; their full entries are in docs/lessons-full.md already.
  - (a) Yes, up to 90 KB (Recommended): still one read, and no line lost or merged.
  - (b) No: the oldest lines whose part of the program is gone move to docs/lessons-full.md, where their story is.
- Q219 (row P34), a folder that a bind mount shows a second time: chief's decision, 2026-12-26: (a), a known limitation. Undo words: "follow both names at once". The question, word for word:
  **Q219 (row P34; chief may decide). A folder that a bind mount shows a second time inside the monitored folder: watched under its own name, the copy under the mount's name a comparison late. All right as a known limitation?** With `mount --bind data mnt`, both in the monitored folder: until 0.56.6, once `umount mnt` is typed, nothing that changes in `data` is backed up until a restart. From 0.56.7 `data` is watched all the time (built, in review). What stays: the kernel gives a folder one watch, so a change is in the next version under `data/`, and under `mnt/` only after the next start or full comparison. Way out: leave the second one out by the skip list. You have no such mount that I know of.
  - (a) Yes (Recommended): following both would store each change twice.
  - (b) No: both at once, for a watch map of two names a folder.
- Q218 (row P34), a mergerfs pool without a name gets `mergerfs` as its signature: chief's decision, 2026-12-26: (a), a known limitation that two such pools are not told apart. Undo words: "the list of the disks stays in the row". The question, word for word:
  **Q218 (row P34; chief may decide). A mergerfs pool mounted without a name (`fsname=`): one such pool put in the place of another is not told apart. All right as a known limitation?** Such a pool names itself by the list of its disks, so today a row filled from `auto` stops every job on it for good once a disk is added. From 0.56.7 the row gets `mergerfs`, which every pool answers to. A wrong pool at that place would be taken for the right one; a bare mount folder is still told. Way out: give the pool a name in its mount options, and set the cell to `auto` once.
  - (a) Yes (Recommended). (b) No: the list of disks stays, and each change of the disks wants the cell set to `auto`.
- Q217 (row P34), a path through one's own link: the disk's signature goes into the row: chief's decision, 2026-12-26: (a), as in 0.56.6; it narrows Q200 (a). Undo words: "the link is followed to any disk". The question, word for word:
  **Q217 (row P34; chief may decide; it narrows Q200 (a), chief's decision of 2026-12-25). A path in the rule file that goes through one's own link: does the row get the disk's signature, as today?** Q200 keeps the path as it is written, and each start follows the link. Built so, the signature too was asked anew at each start and never written. The review ran what follows from that: the row says `/photos`, a link to `/tank/photos` on a disk that /etc/fstab does not name; at a boot the daemon starts before that disk is there and takes the bare folder for the photos: the newest version comes out empty, then the job waits until a restart. 0.56.6 waits and goes on by itself.
  - (a) The signature is written, as in 0.56.6 (Recommended, and built so meanwhile). The price: a link turned to a folder on another disk is not followed by itself: the job waits, with its alert and a line, until that cell is set to `auto`; on the same disk the link is followed. A wait that is said, once in years, against an empty version at a boot that nobody is told of.
  - (b) As built first: the link is followed to any disk, and the README says that such a row wants a signature typed by hand.
- Q216 (row P34), two small limits of two names that differ in case alone: chief's decision, 2026-12-26: (a), both written down. Undo words: "name the one to be mended". The question, word for word:
  **Q216 (row P34; chief may decide). The same kind of vault, two names that differ in case alone: two small limits, all right as known limitations?** Both were there before; the first was run on the stand-in of a share, the second on a real one. No version is lost in either.
  1. Two new names that differ in case alone, made in one backup together with a third between them: every backup fails until one of the two is renamed. Where one of the two is a file moved onto the other, the version made can hold one file's text under the other's name, with no line, until the next start.
  2. Of two such names, once the held one is renamed away, the next version can still lack the other, with its line, until it changes or the next start.
  - (a) Yes, both written down (Recommended): each mend tried cost more than it gave, and one made a new fault on a real share.
  - (b) Name the one to be mended.
- Q215 (row P34), the same vault on a pool that another user mounted: chief's decision, 2026-12-26: (a), one sentence in the entry on such pools; the user is told, as it goes against their words of 2026-10-23 for that one case. Undo words: "ask such a pool's disks too, and trust the list". The question, word for word:
  **Q215 (row P34; chief may decide). The same vault on a pool that a user other than root (or the daemon's) mounted is not asked disk by disk: a known limitation, as Q212 decided for monitored folders?** There the old behaviour stays: a backup that changes or deletes something in a folder one disk cannot read can leave older versions without what that disk holds there, with no line. Way out: mount the pool as root. It goes against your words of 2026-10-23 ("neither side's gap is ever recorded as deletions or acted on") for this one case.
  - (a) Yes, one sentence in that entry (Recommended). (b) Ask such a pool's disks too, and trust the list.
- Q214 (row P34), a vault on a pool while one of its disks cannot read a folder: chief's decision, 2026-12-26: (a), a known limitation: the job makes no backup meanwhile. Undo words: "back up the other folders meanwhile". The question, word for word:
  **Q214 (row P34; chief may decide). A vault that itself lies on a mergerfs pool, while one of the pool's disks cannot read a folder: the job makes no backup at all. All right as a known limitation?** From 0.56.7 such a job asks each disk before it takes a name of the vault for gone. Where a disk cannot answer for a folder that the backup needs, each attempt says FAILED, names the disk and the folder, and is tried again; the job's other folders wait too. It goes on by itself once the disk reads the folder again, or after the disk is taken out of the pool for good. A folder of the vault that no change reaches stops nothing. Until 0.56.6 the backup went on, and older versions could lose what that disk held. Your words: "A failed read never turns into deletions" (2026-10-18).
  - (a) Yes (Recommended). (b) No: back up the other folders meanwhile, and leave the one out with a line; that wants a design of its own.
- Q213 (row P34), what is left on a Samba share after the mend: chief's decision, 2026-12-26: (a), a known limitation: a look into a version and a restore of the folder show the server's short name. Undo words: "a restore of a folder names the files it met under short names". The question, word for word:
  **Q213 (row P34; chief may decide). A vault on a Samba share: files named as Windows names its devices (`aux.c`, `CON`, `nul.txt`): what is left after the mend, all right as a known limitation?** The server keeps such a file under its own name and lists it under a short one (`AHY9U3~9.C`), and reverberator goes by the list. In every release so far older versions lost what such a file held, once it changed or went (run on a real share, 2026-12-26). The design check of 2026-12-26 found the mend: eight lines, no look more, no new form in the vault: a link of the vault's own is known by either name. It is built for 0.56.7 (branch `r0568s`) and takes the WARNING out again that was made for this. A second fault of the same kind was found on the way: a new or renamed FOLDER so named, or a kill in the middle of its backup, stopped the job for good, and a kill could cost the older versions such a file's old text; it is as old as the program's sweep, and eight more lines end it. Run on a real share with both (2026-12-26): every version keeps the file, `history` and `restore` find it by its own path, also after `mangled names` was changed and changed back; 22 of 22 states with a new folder, a rename or a kill pass, of which 18 failed before.
  What is left: a look into a version's folder, and a restore of the FOLDER, show the short name, exit 0, with no word: the contents are right, the name is not. `mangled names = no` for the share, set before the first backup, ends that; set later, it hides such files in the older versions from a person who follows their links by hand (the program still finds them). You have no vault on a share.
  - (a) Yes, a known limitation, in the README and its entry (Recommended).
  - (b) A restore of a folder says in one line that it met such names (some three lines more).
- Q211 (row P34), the roll-out of 0.56.6: the user's answer, 2026-12-26: "Roll out when runs pass (Recommended)" (as they saw it: it restarts by itself once the last test runs have passed, is checked and published; if a run fails, nothing goes live and they hear why). The question, word for word:
  **Q211 (row P34, the user's, asked on 2026-12-25). Roll out 0.56.6?** The small release: a mend for folders on a mergerfs pool (its note says what), and what is built and reviewed beside it. A restart of the service, about two minutes until the first passes are done; only once the gate's last runs have passed.
  - (a) Roll it out as soon as they have passed (Recommended).
  - (b) Wait.
  Asked once more on 2026-12-26, as one run of the whole suite had hung by a test's own fault (mended, and run again clean): the user's answer, about 13:33 PST: "Roll it out now (Recommended)" (as they saw it: it restarts onto 0.56.6 when no disk hangs, is checked, and is published).
- Q212 (row P34), a mergerfs pool that another user mounted is not asked disk by disk: chief's decision, 2026-12-25: (a), a known limitation with its entry. Undo words: "ask such a pool's disks too, and trust the list". The question, word for word:
  **Q212 (chief may decide). A pool served by another user than root is not asked: written down as a known limitation?** If a monitored folder holds a mergerfs pool that some other user mounted themselves, reverberator does not go by that pool's own list of disks, because that list is whatever that user writes. So for such a pool the old behaviour stays: what one of its disks cannot read counts as deleted. That goes against your words of 2026-10-23 ("neither side's gap is ever recorded as deletions or acted on") for this one case. (a) Keep it so, with an entry in the limitations (Recommended). (b) Ask such a pool's disks too, and trust the list.
- Q210 (row P34), a user's symlink that has the form of the vault's own links, kept with `./` before it: chief's decision, 2026-12-25: (a), built, its three limits as known limitations. Undo words: "leave it as it is, the failing restore as a known limitation". The question:
  **Q210 (row P34, chief's; one task of the release after 0.56.6 waits for it). A symlink of the monitored folder that has the form of the vault's own links is kept with `./` before it: three small limits, all right?** Where such links come from: `cp -a` of an old version into a folder that is backed up (README, the line on copying a version by hand). Today a restore of that folder's first version then ends with FAILED lines, exit 1, at every try. With `./` before its text the link leads where it led, browsing is the same, and a restore gives it back as it was. What stays: (1) versions made before the update keep such links as they are, and age out; (2) a vault that itself lies in a monitored folder has each of its links copied once more at the update; (3) such an inner vault copied out of a version by hand, not by `reverberator restore`, browses right, but reverberator does not read that copy as a vault.
  - (a) Yes, build it, the three as known limitations (Recommended).
  - (b) Leave it as it is, and the failing restore as a known limitation.
- Q209 (row P34), a name changed only by a character that shows nothing: chief's decision, 2026-12-25: (a), a known limitation, one sentence in that entry; it comes with the release that has the change, the one after 0.56.6. Undo words: "the rename is told by a look and a listing for each file, as today". The question, word for word:
  **Q209 (row P34, chief's; nothing waits on it but the text). A name that is changed only by a character that shows nothing is copied again, on a vault that takes two spellings for one: all right as a known limitation?** Example: a file with a heart in its name, renamed to the same name with the heart as a picture sign, on a vault in a folder of ext4 or f2fs with casefold. Today that is a rename in the version; from 0.56.6 the file is copied once more and no version is wrong. It comes with a change that makes `history` and `restore` right straight after a rename in case on a Windows share, and spares thousands of listings where many files are renamed so.
  - (a) Yes, one sentence in the entry on such names (Recommended).
  - (b) No: the rename is told by a look and a listing for each file, as today.
- Q208 (row P32), a job that holds many files with more than one name: chief's decision, 2026-12-25: (a), it stays without a Full Comparison Interval. Undo words: "set `1d` for that job". The question, word for word:
  **Q208 (the user's; nothing waits on it). One of your jobs holds many files that go by more than one name (hard links). Leave it as it is, or compare its whole folder once a day?** 0.56.5 says so in one WARNING at each start. Where such a file is changed in place through one name, the backup has the new contents under that name alone, and the old ones under the others until the next start or full comparison. Looked at on 2026-12-25: they are build outputs, git's own objects and copies inside two projects, which are replaced rather than changed in place, and then nothing is missed. A Full Comparison Interval of `1d` (column 13 of the job's rule) closes the gap for one comparison of the whole folder a day: some minutes of reading and most of a minute of CPU. Your words: "as light and as fast as possible" (2026-11-03).
  - (a) Leave it as it is (Recommended).
  - (b) Set `1d` for that job.
- Q207 (row P1), the roll-out of 0.56.5: the user's answer, 2026-12-25 (through the session that coordinates the others): "Roll out now (Recommended)": (a). The question, word for word:
  **Q207 (row P1, the user's). Roll out 0.56.5 now?** It is built, reviewed and through its gate. What it changes for you: a size limit written with a comma or a space no longer costs versions (your four are written right, and read the same before and after); a folder that changes while it is backed up is backed up right; `history` and `restore` stay right after a job's path is changed. The daemon does less at each comparison. What you would notice: one restart of some minutes, each job makes its first look as after every start, and maybe a new WARNING line at the start (files with more than one name; a folder on the way to a vault that another user could change). The way back to 0.56.4 was run: 11 of 11 states.
  - (a) Roll out now, by the runbook: copy of the rule file, restart, health check, then the push and the release note (Recommended).
  - (b) Wait, for a time you name.
- P28 (closed with 0.56.5, 2026-12-25; its commits: `docs/progress/r0566.md`), the row as it stood:
  **P28. On a vault that does not tell upper case from lower, no version loses anything through a second name.** Graver than its entry said (run in the test VM, 2026-12-24): a rename that changes the case alone, or a new folder `sub` beside `Sub`, can take the first out of every version, older ones too. Two steps: A, older versions never lose anything: MERGED on `r0566` (2026-12-24), reviewed three times, its run on a real share and folders with casefold waits for the test VM; B, the second of two such names is left out with its line, as the user picked for what a vault cannot hold ("Accept: leave it out, warn (Recommended)", 2026-11-09; Q179 (a), chief's decision, 2026-12-24): BUILT on `r0566g`; its reviews held it (three times a newest version came out wrong where the monitored folder had moved on since the batch), and a design check names a simpler rule: the version itself, asked at the place about to be written, says who holds a name. Rebuilt so, in two halves (`r0566g`: what a backup holds; `r0566h`: `history` and `restore`, its first fix round done, in its second review). On real filesystems in the test VM (2026-12-24): its tests pass on ext4 and f2fs with casefold; on a Samba share they fail, as the share's client goes on for a second saying that a name is there which has gone (measured): being mended. The first half is BUILT with that mend (2026-12-25, `r0566g` caa6848), in its first review; the second half's review held it for one short round (on a share `history` can show a version as changed that did not change the file), which has begun with the merge of the first. Both halves are MERGED with each other (`r0566n`, 2026-12-25) after one fix round and a design check: a rename in case alone is a real rename in the vault now, by way of staging; the first version of any job puts its copies in place before a name is judged. Its re-review held it for one mend (a folder that changes while it is backed up), which is being built. All parts of 0.56.5 (rows P28 to P32, P36, P37) are merged with each other on the round's branch, `r0566m`; its first tests, before the last two merges, show nothing new (2026-12-25: 3,070 pass, no failure that the released program does not have there). Run in the test VM on 2026-12-25, as root, on ext4 and f2fs with casefold and on a real share: every version read by hand and restored whole is right. What a share still does is written down (Q206 (a); two points of it go to the round after, where this part gets a step back: it cost some three times what was reckoned). The re-review is in: it may be merged, with one point that held the release (`history` and a restore below a folder whose name the left-out one of two took). A fresh look at that part settled it: the names that two versions list decide, one expression. The fix round and that mend are reviewed again, with nothing found in the program, and MERGED on `r0566m` (2026-12-25); the suite (15,975 pass in the container, 16,673 as root in the test VM) shows nothing new.
- P29 (closed with 0.56.5, 2026-12-25; its commits: `docs/progress/r0566.md`), the row as it stood:
  **P29. History and restore after a change of a job's path.** Each version is read by the path its job went by then; a restore says whose files it hands out, where today it hands out another folder's with no word. State: a first build (`r0566b`) guessed the path from the files and is dropped after its reviews; built anew, each version writes down the path its job went by: MERGED on `r0566` (2026-12-24), reviewed twice; a cold reading on f2fs and a share wait for the test VM. Q183 (a).
- P30 (closed with 0.56.5, 2026-12-25; its commits: `docs/progress/r0566.md`), the row as it stood:
  **P30. A restore run again onto a filesystem that takes `Sub` and `sub` for one folder; a read-only file restored alone onto a Windows share.** State: MERGED on `r0566` (2026-12-24), reviewed twice; its tests on real filesystems wait for the test VM. Q180 (a), Q182 (a).
- P31 (closed with 0.56.5, 2026-12-25; its commits: `docs/progress/r0566.md`), the row as it stood:
  **P31. A lighter comparison of the whole tree, and its look on a CIFS vault.** The newest version's folders are read once a start, not at each comparison (Q175 (a), chief's decision); links that a share lists as files are told apart; the monitor thread's wake-ups (Q176 (a), chief's decision). State: MERGED on `r0566` (2026-12-24), reviewed twice; its tests on real disks and a share wait for the test VM. Q181 (a).
- P32 (closed with 0.56.5, 2026-12-25; its commits: `docs/progress/r0566.md`), the row as it stood:
  **P32. A file with more than one name, changed through one of them.** Its other names keep the old contents until the next start or full comparison: a known limitation with the Full Comparison Interval as its way out, and one line a start where it matters (Q184 (a), chief's decision, 2026-12-24). State: BUILT on `r0566i` in its shorter form, reviewed, its three sentences put right, MERGED on `r0566m` (2026-12-25).
- P36 (closed with 0.56.5, 2026-12-25; its commits: `docs/progress/r0566.md`), the row as it stood:
  **P36. A Backup Size Limit with a comma or a space in it is no longer read as a few bytes; small faults beside it.** `1,500GB` was read as 1 byte and 500 GB, so the first backup pruned every version but the newest; a cell that is not understood sets no limit now and says so. Behind it: found by a reading of row P35 (2026-12-25); a loss for good. State: BUILT on `r0566k`, two fix rounds done, its closing review says it may be merged (2026-12-25), less one part that goes to the round after; the small faults beside it are told with the release.
- P37 (closed with 0.56.5, 2026-12-25; its commits: `docs/progress/r0566.md`), the row as it stood:
  **P37. The tests' instruments tell the truth again.** Since 2026-12-13 a killed batch's `cp` ran on to its end in the crash tests, so no test met a half-written copy; none ever killed a first backup; six more. Behind it: found by a reading of row P35 (2026-12-25); the user's "Bring both back (Recommended)" (2026-11-08, the release gates). State: BUILT on `r0566l`, tests only, and MERGED on `r0566m`; its review's points are mended (`r0566u`), reviewed again and MERGED too (2026-12-25), and the gate may rest on them; 0.56.5's gate ran with them on 2026-12-25, as root in the test VM: the crash and power-loss tests in full, 121 and 179 pass, the full pool sweep exact in every version. One gap they showed is old and no loss (after a power cut on a pool that also loses the vault database, `history` lacks new folders of one version): a deferred entry, its mend ready for the round after. The one they showed (older than this round; with Only Sync Attributes on, a chmod or chown whose backup is cut was in no change list) is mended on `r0566o`, two lines; thousands of cuts besides come back exact.
- Q204 (row P37), a cut change of extended attributes alone: chief's decision, 2026-12-25: (a), a known limitation. Undo words: "keep a hash of the attributes in each row of the database". The question, word for word:
  **Q204 (row P37, chief's; nothing waits on it but the release). A change of extended attributes alone whose backup was cut is told by no change list: a known limitation?** Example: with Only Sync Attributes on, `setfacl` on a file, and the machine loses power while that backup is made. The next start finishes the version, and the file has its new access list in it; but `history` never says that the file changed. A `chmod` or `chown` cut the same way is told from 0.56.5 on, unless the vault's database was lost in the same cut. Why not mend it: the database keeps no extended attributes, so nothing is left to tell the change by; to keep them would make it larger for every file. No version is wrong. Way out: none needed; `getfattr` on the two versions shows it. (a) A known limitation, in the entry "A vouched chmod keeps a checked copy checked", where its sentences stand (recommended). (b) A design that keeps a hash of the attributes in each row.
- Q206 (row P28), seven small limits of a vault that takes two names that differ in case for one: chief's decision, 2026-12-25: (a), all seven are known limitations. Undo words: name the one to be mended; it is work for the release after. The question, word for word:
  **Q206 (row P28; 0.56.5 waits for it). Seven small limits of a vault that takes `Sub` and `sub` for one name: all right as known limitations?** Such a vault is a Windows share, or a folder of ext4 or f2fs made to fold case; you have none. The release mends the loss there (0.56.4 can take files out of every version); these are what stays. No older version loses anything by any of them. They stand in the text already, and nobody had said yes to them (found by the final review):
  1. Two names that differ in a character that shows nothing (a zero-width space, say): one is left out with its line, and once the other is gone it comes back only at its next change or the next start.
  2. A server that lists names otherwise than they were written (HFS+ takes accents apart): the second of two such names is written over the first, with no line in that backup; the next start says it.
  3. A mergerfs pool of which one disk folds case and another does not: the newest version holds one file for both names, with no line, and a restore of the other name can place a broken link.
  4. A folder renamed and removed within one backup reads `deleted` in `history`, without what was in it; the version before has it all.
  5. Of two new names both are counted for a Backup Size Limit, so older versions can go for the one that is then left out.
  6. On a share, a folder looked at by its other spelling makes Linux stop using the server's file numbers on that mount until it is mounted again (three lines in the kernel's log); the versions stay right.
  7. On a share that shows other modes than your files have (the default mount), a renamed folder is copied again whole; 0.56.4 does the same.
  - (a) Known limitations, all seven (Recommended): rare, none loses an older version, and mending them needs more code for vaults you do not have.
  - (b) Say which of them shall be mended; that one becomes work for the release after.
- Q205 (row P32), attributes alone, changed through one name of a file that has several: chief's decision, 2026-12-25: (a), a sentence in that entry. Undo words: "each start reads the attributes of every file with several names". The question, word for word:
  **Q205 (row P32, chief's; nothing waits on it but the release). A change of extended attributes alone, made through one name of a file that has several, is not found under its other names by the next start: part of the same known limitation?** Q184 (a) says that the other names keep their old contents until the next start or full comparison; for the contents, the mode and the owner that is so. For an access list or a capability alone it is not: once the backup of that change has been made, no start looks at the other names' attributes again (with a Minimum snapshot interval over 10 s; the default is 60). Example: `setfacl` through `b`, a hard link of `a`: the vault's `a` stays without the list until `a` changes otherwise. Way out: `touch` the file, or leave it to the round that notes each file's change time (Q196), which ends it. (a) A sentence in that entry (recommended). (b) Mend it now: each start would read the attributes of every such file.
- Q203 (row P34), a disk inside a pool inside the monitored folder: chief's decision, 2026-12-25: (a), a known limitation. Undo words: "mend the two-level pool case (some 12 lines)". The question, word for word:
  **Q203 (row P34, chief's). A disk inside a pool inside the monitored folder, taken out: its files read as deleted, with no line. A known limitation?** It takes two levels: a mergerfs pool mounted inside the monitored folder, and another disk mounted below a folder of one of that pool's disks, which is then unmounted. Nobody known has it. The way out: list that disk in the pool, or give the pool's folder a job of its own. To mend it takes some 12 lines in ten places.
  - (a) Yes, a known limitation (Recommended). (b) Mend it.
- Q202 (row P34), a version for attributes alone: chief's decision, 2026-12-25: (a), a known limitation. Undo words: "a change of attributes alone makes no version of its own". The question, word for word:
  **Q202 (row P34, chief's). A change of mode, owner or attributes alone makes a version that reads like the one before it, and takes a place under Keep N Versions: a known limitation?** Example: Keep 5, and a nightly job that touches the attributes of one file: every second version holds no other contents than its neighbour, so five versions reach back half as far. (It is so with Only Sync Attributes on, the default: older versions share the one copy, whose attributes change with it.) What such a version is worth: `history` shows who changed what, and when. The way out: a larger Keep N, or that option off.
  - (a) Yes, a known limitation (Recommended). (b) Make the change in place, with no version: it is then in no `history`.
- Q201 (row P34), a first backup that is cut begins again: chief's decision, 2026-12-25: (a), a known limitation, said in the README and in `status`. Undo words: "a cut first backup must go on from where it stopped". The question, word for word:
  **Q201 (row P34, chief's). A first backup that is cut begins again from nothing: a known limitation, said in the README and in `status`?** Example: 4 TB to copy, and after nine hours the machine restarts, or a second job is added, which needs a restart: the nine hours are thrown away, with no line. It is so by design since 0.56, and no document says it plainly. To keep what was copied, the program would have to trust files that a power cut may have damaged, or keep its books as it goes: a design of its own. Later versions are not touched by this: a cut one is finished. Looked at again when somebody's first backup never ends.
  - (a) Yes, a known limitation, with `status` saying "the first backup is being made since ..." (Recommended). (b) A design for the next round.
- Q200 (row P34), a path in the rule file through one's own link: chief's decision, 2026-12-25: (a), the path stays as written and each start follows the link; it narrows Q186 (a). Undo words: "write the resolved path into the row at the first start, as before". The question, word for word:
  **Q200 (row P34, chief's). A path in the rule file that goes through one's own link: leave it as it was written?** Example: the row says `/photos`, root's link to `/disk1/photos`. The first start writes `/disk1/photos` over it. A year later the photos move to a larger disk and the link is turned: the job goes on over the old folder, shows `running`, and no line says so; new photos are in no version. If the row keeps `/photos`, each start follows the link as it is then. You would notice: once the link is turned, the next start copies the whole new folder, and under a size limit old versions go for it. A line of the program and two sentences of the docs go. It narrows chief's decision on what is written back into a row (2026-12-25), which names "the resolved path".
  - (a) Leave the path as written (Recommended). (b) Write it back, as decided.
- Q195 (row P36), a file longer than the vault's filesystem takes: chief's decision, 2026-12-25: (a), an entry of its own under the user's pick of 2026-11-09. Undo words: "a file too long for the vault's filesystem must be backed up some other way". The question, word for word:
  **Q195 (row P36, chief's; nothing waits on it but the release). A file longer than the vault's filesystem takes is left out of each version with a line: a known limitation of its own?** Example: a sparse disk image of 17 TB in a folder whose vault is on ext4, which ends at 16 TiB. Until 0.56.4 such a file stopped the whole job for good; from 0.56.5 on it is left out, each batch that meets it says `NOT BACKED UP: ...`, and everything else is backed up. What cannot be helped: the filesystem has no room for its length, however little is in it. The way out: a vault on XFS. It follows the user's pick for what a vault cannot hold ("Accept: leave it out, warn (Recommended)", 2026-11-09), whose entries so far speak of links and names. (a) An entry of its own, approved by that pick (recommended). (b) A clause in the entry on links. (c) No entry: README line 97 says it.
- Q194 (row P34), the journal that one failed look empties: chief's decision, 2026-12-25: (a), the two-word mend; the known limitation of Q178 (a) goes with it. Undo words: "leave it as the known limitation of Q178". The question, word for word:
  **Q194 (row P34). With `--journal`, one failed look at `journal.tsv` empties it. Mend it after all?** Q178 (a) (chief's decision, 2026-12-24) made it a known limitation, as the mends known then were a journal writer of our own or 5.7 MiB more for every daemon. A smaller one has turned up: two words changed, no line more. Nothing reads that file, and the README does not name the option.
  - (a) Mend it so; the entry goes (Recommended).
  - (b) Take the journal out: `--journal` stays accepted and does nothing; some 25 lines go.
  - (c) As decided.
- Q193 (row P34), the idle wake-ups that only wait for something to end: chief's decision, 2026-12-25: (a), both polling loops go. Undo words: "keep the 3-second looks". The question, word for word:
  **Q193 (row P34). An idle daemon with four jobs wakes some 266 times a minute. Take out the 100 or so that only wait for something to end?** Nobody sees it, and the gain is small: some 0.4 hours of one core a year (measured on a busy host, so roughly). It is a candidate that was never agreed; the monitor thread's share was decided alone (Q176 (a), chief's decision, 2026-12-24). Your words: "every little bit will sum up to a lot over days month years" (2026-11-03). The main thread would hear a stop at once, not within 3 seconds; each job's supervisor would sleep until one of its threads ends, in place of looking every 3 seconds.
  - (a) Both, 24 lines in and 19 out (Recommended): a polling loop goes.
  - (b) The supervisors' alone, 13 in and 15 out.
  - (c) As it is.
- Q190 (row P33), a public tag for 0.55.9: the user's answer, 2026-12-25 (picked on the card of the session that coordinates the others): "Tag it v0.55.9 (Recommended)": (a), on 68ffb80. Pushed 2026-12-25. The question, word for word:
  **Q190. A public tag for 0.55.9?** Who comes from 0.54 is told to run 0.55.9 once first, but the repo has no tag of that name; the newest before v0.56.4 is v0.54.1. The release's commit is 68ffb80.
  - (a) Tag it `v0.55.9` (Recommended).
  - (b) Name the commit in the refusal's line and the README.
- Q189 (row P33), the refusal of a change list whose folder does not show on a pool: the user's answer, 2026-12-25 (picked on the same card): "Take it out (Recommended)": (a). It touches their "Finish, never undo" of 2026-12-17, as the question says. Built in the round after 0.56.5. The question, word for word:
  **Q189. On a pool, a start that refuses a change list whose folder does not show: take that refusal out?** Since 0.56.4 a start finds what is missing from the newest version, says it and copies it again, so the refusal has lost its reason (75 lines; six cases run without it, every new version exact). What is lost: where the disk is back before the next backup, a file that changed twice since the cut loses its first state. It touches your answer of 2026-12-17, "Finish, never undo", whose text says that a backup cut there is kept as it was made; the refusal itself was chief's decision (Q117).
  - (a) Take it out (Recommended).
  - (b) Keep it.
- Q188 (row P33), one fixed limit for long paths: the user's answer, 2026-12-25 (picked on the card of the session that coordinates the others): "One fixed limit (Recommended)": (a). It takes the place of their picks of 2026-12-05 (Q39) and 2026-12-07 (Q43). Built in the round after 0.56.5. The question, word for word:
  **Q188. One fixed limit for long paths, in place of the rules that follow the vault's place?** Today a path is judged with the vault's own path before it, so entries can grow past the limit when a vault moves, and some 430 lines and 32 KB of docs deal with that. In its place: a path of more than 3,526 bytes below the monitored folder is left out, with its line, wherever the vault lies. What is lost: files with paths of 3,526 to about 4,040 bytes, backed up today, would be left out. None of your folders comes near it (counted). It takes the place of what you picked on 2026-12-05 (Q39, "do the recommended option") and 2026-12-07 (Q43, "Known limitation (Recommended)"), and widens "Accept: leave it out, warn (Recommended)" (2026-11-09).
  - (a) One fixed limit (Recommended): "simpler and smarter is better".
  - (b) As today.
- Q192 (row P33), three of chief's own decisions that the reading of the limitations would reverse: chief's decision, 2026-12-25, each on its own. *A mergerfs that gives no branch modes:* (a), the code for it goes (it reverses Q75 (a)). *Device nodes on an ntfs3 vault:* (b), against the recommendation: the rule stays, as most kernels in use are older than 7.1 and without it a node comes back wrong there; the entry gets "revisit when 7.1 or later is the common kernel". *A job that backs its own vault up:* (b), the known limitation stays. The question, word for word:
  **Q192. Three of chief's decisions that the reading would reverse.** Each on its own; recommended: (a) for the first two, (b) for the third.
  - *A mergerfs that gives no branch modes* (Q75 (a), 2026-12-13): no such mergerfs exists; it had modes and the list that shows them from one release on (2.25.0, 2018). (a) Take out the code, the INFO line, three tests and the README's clause, some 20 lines of code; (b) leave them.
  - *Device nodes on an ntfs3 vault* (Q126 (a)): a node is left out with a line, as ntfs3 read its number back wrong; Linux 7.1 and later read it right, so there the rule leaves out what the vault would keep. (a) Take the rule out, some 120 lines of code and 150 of tests, for one README sentence (on an older kernel a node comes back without its number); (b) leave it.
  - *A job that backs its own vault up, by a bind mount or a link on one disk of a pool* (Q168 (a), 2026-12-23): one rule by the mount table would see both, 12 lines, once a batch. (a) Build it; (b) leave the known limitation: the filesystem signature that is filled in by itself stops the job already where the vault is on another filesystem.
- Q191 (row P3), the no-copy move without its last figure: chief's decision, 2026-12-25: (a), the row is closed as done and says why the figure cannot be had. Undo words: "keep P3 open until a timing exists". The question, word for word:
  **Q191 (row P3). Close the no-copy move without its last figure?** The link works on live backups: three batches since 2026-12-23 reused 876, 873 and 845 files. The figure asked for, the time of such a batch against a like one that copied, cannot be had from them: the links are under 2% of each batch, and no like batch exists.
  - (a) Close the row (Recommended).
  - (b) Keep it open.
- Q187 (row P33), the vault's disks flushed before every commit: chief's decision, 2026-12-25: (a), built in the round after 0.56.5; the two entries go only if the power-loss tests on btrfs in the test VM pass. Undo words: "flush only after a batch that copied something". The question, word for word:
  **Q187. The vault's disks flushed before every commit, not only after a batch that copied something?** One state goes (which copies are unsynced), 5 lines fewer, and with it, as far as can be told by reading, two limitations: a vault on btrfs, and a first version of folders alone on a pool. You accepted them on 2026-11-05 ("Known limitation (Recommended)") and 2026-11-06 ("Accept (Recommended)"). The cost: one flush more for a batch that copies nothing. The power-loss tests on btrfs in the test VM come before the entries go.
  - (a) Build it; the entries go if those tests pass (Recommended).
  - (b) As today.
- Q186 (row P33), the row of defaults: chief's decision, 2026-12-25: (a), a job's row gets back only what the daemon found. Undo words: "fill every default into a job's row, as before". The question, word for word:
  **Q186. The row of defaults in the rule file reaches a job once. Let it go on reaching it?** Today a job's row is written back with every default filled in, so a later change of the defaults row (Keep N versions, a size limit) does nothing for the jobs that are there. You accepted that on 2026-10-28 ("Known limitation (Recommended)"). A form that writes back only what the daemon itself found out (the cleaned name, the resolved path, the signatures) is 8 lines shorter than today's (tried). A row that is filled in already keeps its values until its cells are emptied.
  - (a) Write back only what the daemon found (Recommended).
  - (b) As today.
- Q185 (row P33), an extended attribute that the vault does not take: chief's decision, 2026-12-25: (a), said in one WARNING a file, back to the user's pick of 2026-11-09, "Accept: leave it out, warn (Recommended)". Undo words: "leave a refused attribute silent". The question, word for word:
  **Q185. An extended attribute that the vault does not take is left out with no line. Say it now?** You accepted that on 2026-12-14 ("Known limitation (Recommended)", Q76), on a text that was wrong: it said that telling it would need both sides' attributes read after every copy. For copies it does not: `cp` knows, and only the short form of its options keeps it quiet. Spelled out it names the attribute, at no cost (run with a stand-in for the refusal; five lines, and restores say it too). Who meets it: a file with more attributes than the vault's filesystem takes, some 4 KiB on ext4 and f2fs, as large Mac or Samba ones. What stays silent: a vault that takes no attributes at all.
  - (a) Say it, in one WARNING a file (Recommended): it goes back to your pick of 2026-11-09, "Accept: leave it out, warn (Recommended)".
  - (b) Leave it silent, with the entry's reason put right.
- P3, the no-copy move into a new folder: DONE, released in 0.55.8 (2026-12-06), closed on 2026-12-25 (Q191 (a), chief's decision). Its last figure, the time of the first linked move against a like copy, cannot be had: the linked files are under 2% of each live batch, and no like batch exists. The row, word for word:
  **P3. The no-copy move into a new folder.** Source: `specs/2026-11-23-no-copy-move-design.md` and `plans/2026-11-23-no-copy-move.md`;
  the known limitation "A folder or file moved into a new folder is copied whole". Behind it: the user's pick 2026-11-12, "Fixes +
  lightness, one round (Recommended)", offered with "the no-copy move into a new folder gets its own design round after", and their Q24
  (a), "Build it (Recommended)" (2026-11-26). State: RELEASED in 0.55.8 (2026-12-06); open for one thing: the cold figure from the live
  backups (the replay time of the first linked move against the same job's latest like copy before it, spec section 9), which waits for
  the first `Reused` line in the daemon's log: there are three since 2026-12-23 (876, 873 and 845 files), and the figure cannot be told from them (Q191). The row's history, word for word:
  `docs/progress/p3.md`.
- Q171 (round 0.56.4), the roll-out: the user's answer, 2026-12-24 (through the session that coordinates the others): "Install it now (Recommended)": (a). The question, word for word:
  **Q171 (round 0.56.4). Roll out 0.56.4 now?** Its reviews and gates are through (`docs/progress/r0565.md`). What you get: a large batch takes a fraction of the memory (a first version of 300,000 files peaks at 65 MiB in place of 473); a stop is heard within 3 seconds while a backup runs; a restore onto a pool keeps the files of a disk that is mounted back meanwhile; files missing from the newest version are told and copied again; new vaults and a new log folder are closed to other users. The roll-out: the rule file backed up, main fast-forwarded, one restart, whose first pass compares every tree once, a health check, then the push. Going back to 0.56.3 was run in five states. What waits on it: the push, and rows P26 and P27.
  - (a) Roll out now (Recommended).
  - (b) With the host's next reboot: one restart fewer, the push a day later.
- P27 (closed with 0.56.4, 2026-12-24): new vaults are made for the daemon's user alone, and a start names one that others can get into. The user's pick, 2026-12-23: "Close new vaults (Recommended)". A new log folder is made so too (chief's decision, 2026-12-24). Commits: `docs/progress/r0565.md`.
- P26 (closed with 0.56.4, 2026-12-24), the row as it stood:
  **P26. The restore in today's form: what its reviews left, fixed where a small fix is there, else asked as a known limitation.** Source: the findings of round 0.56.3's reviews that were left to row P25's new form, which is not built (Closed, 2026-12-22). Behind it: the user's answers of that day, "Fill it in place, as today" and "Close it itself, as today" (Q147, Q148). State: SORTED on 2026-12-23 (27 findings: 12 fixed by three small changes, 2 known limitations, Q153 and Q154, decided that day (Closed): the second's entry is written with the build, with its way out, 12 no issue, 1 a design of its own: the deferred entry on a path given through a link); a prototype ran the same day in the container: on the stand-in pool a disk that came back lost files in 28 of 72 cases on 0.56.3 and in none with A and B. BUILDING on branch `r0565` (from 0.56.3 as gated). The changes, for the round after 0.56.3:
  - A: each file is put in place by a hard link, which replaces nothing, in place of a rename: a pool's disk that is mounted back while a restore copies keeps its files, and a folder of the operator's at a file's name is never removed.
  - B: the look at the pool's disks comes before a batch is put in place, not after it, and stops the restore where a disk has come back or joined: what a run again needs, as it does replace.
  - C: a disk that /etc/fstab names inside the restored folder and that is not mounted is refused where the version holds files there; a whole job about to be refused for space is judged by what its newest version really takes; three printed ways out put right.
  BUILT (15 code lines more; 0 of 72 cases lose a file) and reviewed on 2026-12-23: its fix round, which also refuses a folder's restore in place while another disk is mounted inside it, was reviewed the same day. A second, small one: `--accept` stopped part way hands nothing over, and one rule takes the place of the questions asked of a disk that comes late: one that was not there when the restore began, and is there now, stops it. Its re-review cleared it for the test VM and found one part to take out: what a restore's last sync asks of a disk that joined, which had the same restore run again copy everything. A closing pass took it out with the last small points, and the marker of a stopped restore stays on the disk that holds it: MERGED on `r0565` on 2026-12-23, some 40 code lines fewer than before it. On a real pool in the test VM on 2026-12-23 and 24: its tests pass as root, a disk that comes back keeps its files. It closes with 0.56.4's release.
- Q184 (the round after 0.56.4), a file with more than one name, changed through one of them: chief's decision, 2026-12-24: (a), a known limitation, said in the README with the Full Comparison Interval as the way out; with it, if it costs no more than a counter, one line a start for a job that holds such files and has no interval. Undo words: "compare the whole folder when such a file changes". The question, word for word:
  **Q184 (the round after 0.56.4). A file with more than one name in the monitored folder (hard links), changed through one of them: its other names keep the old contents in the newest version. A known limitation?** Found on 2026-12-24 by a review of row P28, run with the daemon on an ordinary vault: `a` and `b` are one file, a program writes through `b`: the next version holds `b` new and `a` as it was, with no line; the next start, or the next full comparison (Full Comparison Interval, off by default), puts `a` right. Older than this round. The kernel's watch names only the name that was used, and nothing in the vault says which other names the file has. You did not ask for this; your words: "I want this to be as light and as fast as possible" (2026-11-03). What waits on it: one entry and one line in the README, for 0.56.5.
  - (a) A known limitation, said in the README, with its way out: a Full Comparison Interval for such a folder (Recommended).
  - (b) Compare the whole tree after each batch that changes a file with more than one name: right at once, but such a folder is walked at every change.
- Q183 (row P29, the round after 0.56.4), versions made before 0.56.5 under another path: chief's decision, 2026-12-24: (a), a known limitation, in place of Q174's. Undo words: "guess the path for older versions too". The question, word for word:
  **Q183. Q174 anew, as its ground was wrong: a restore of a version made before 0.56.5, while the job went by another path, can still hand out another folder's files with no word. A known limitation?** Q174 said "1 or 2 in 2,000 versions", by a rule that guessed the path from the files; the reviews broke that rule (an oldest version that is kept alone was told wrong up to one time in three), so it is not built. In its place each version made from 0.56.5 on writes down the path its job went by, and is told right every time (23,806 checks, none wrong). Versions made before that hold nothing of the kind: they stay as 0.56.4 shows them, with one line more where a name in their list lies outside today's path, and go by themselves as a job's versions are pruned. Looked at again if somebody meets it. Their words: "easy browse / restore" and "simpler and smarter is better".
  - (a) Yes (Recommended): exact for every version from now on, nothing guessed.
  - (b) Guess for the older versions too, by a better rule: right in all but 7 of 5,615 while every version is kept, wrong for one in ten where two are kept; some 25 lines, slower on long vaults, and wrong at times for a job whose path never changed while a disk of its pool is out.
- Q182 (row P30, the round after 0.56.4), a read-only file restored alone onto a Windows share: chief's decision, 2026-12-24: (a), a known limitation. Undo words: "leave a lone read-only file on a share as in 0.56.4". The question, word for word:
  **Q182. A read-only file restored alone onto a Windows share can, in two rare moments, replace a file that another machine made there while it copied, with no line: a known limitation?** One whose name differs in case alone, where a program here lists the folder just as the copy ends; or any name made in the few milliseconds of the last step itself (read in the kernel's source; the outcome run on a stand-in). 0.56.4 leaves that file and says so, but there every read-only file restored alone comes out hidden and writable (run in the test VM). Every other file goes as in 0.56.4. The entry this round mends was a deferred one ("Fixes round (Recommended)", 2026-11-14).
  - (a) Yes (Recommended).
  - (b) Leave the fault as it is in 0.56.4: hidden and writable, and nothing is ever replaced; its way out is a restore of the folder the file lies in.
- Q181 (row P31, the round after 0.56.4), files a file server loses behind one mount: chief's decision, 2026-12-24: (a), the entry says it. Undo words: "look at each comparison on a network filesystem". The question, word for word:
  **Q181. Q175's limit is a little wider than it said: not only a hand takes files out of the newest version unseen.** A vault on a file server (SMB, NFS) lies behind one mount here: when the server itself loses one of its disks, nothing on this machine shows it, and from this round on the next start tells what is missing, where 0.56.4 tells it at the next comparison of the whole tree (reasoned). For a vault on a disk or a mergerfs pool of this machine nothing changes. None of the user's vaults is on a file server.
  - (a) Say it in the entry (Recommended).
  - (b) Look at each comparison where the vault is on a network filesystem: the program would have to know such filesystems by a list of their names.
- Q180 (row P30, the round after 0.56.4), two folders that differ in case alone, restored as one: chief's decision, 2026-12-24: (a), the entry gets the clause. Undo words: "refuse the second folder". The question, word for word:
  **Q180. An accepted limit gets a clause: two folders whose names differ in case alone, restored onto a filesystem that takes them for one, become one folder "with the files of both".** They do, and with the owner and mode of the one met first (run in the container on a stand-in; 0.56.3 and 0.56.4 the same). The entry (approved 2026-12-23) does not say that. Their words: "easy browse / restore" (2026-11-04).
  - (a) Add "and the owner and mode of one of them" (Recommended).
  - (b) Refuse the second folder: its files are then not restored there, with a line for each.
- Q179 (row P28, the round after 0.56.4), the second of two names that differ in case alone: chief's decision, 2026-12-24: (a), it is left out with its line, on the user's pick of 2026-11-09 for what a vault cannot hold. Undo words: "stop after the first step". The question, word for word:
  **Q179. On a vault that takes `Makefile` and `makefile` for one name, shall the second of two such names be left out, with a line that says so?** Such vaults are SMB shares, by default, and folders of ext4 or f2fs made to fold case; the user has none. The first step is built in any case: today a rename of case alone, or a new `sub` beside `Sub`, can take files out of every version (run in the test VM on all three, 2026-12-24), and after it no older version loses anything. This asks about the newest version, where two such names still share one file. Their words, on an entry the vault cannot hold: "Accept: leave it out, warn (Recommended)" (2026-11-09), and "simpler and smarter is better" (2026-11-03).
  - (a) Yes, as the pick of 2026-11-09 says (Recommended): the name the vault holds already stays right, the other is left out and named in a NOT BACKED UP line at each backup that meets it, which alerts, and it is backed up once the first goes. `history` and `restore` of the one left out show the first one's, and say so. The price: 46 lines and the note of the two commands (some 12), for a kind of vault the user does not have.
  - (b) Stop after the first step, no more code, a known limitation: of two such names the newest version keeps one file, the last one written, with no line, and a restore of the other gives its bytes, exit 0. When one of the two is deleted, new versions lack the other until the daemon's next start. And a file moved away while a new one takes its name in other case, within one batch (`mv readme old`, a new `README`), is kept with the new one's contents until it changes again, with no line. Looked at again when somebody meets it.
- Q178 (row P1, the round after 0.56.4), the journal with a tsvz older than 5.21: chief's decision, 2026-12-24: (a), a known limitation. Undo words: "ask for tsvz 5.21". The question, word for word:
  **Q178. With `--journal` and a tsvz older than 5.21, one look at `journal.tsv` that fails starts the file anew: a known limitation, with the upgrade as its way out?** The fix is tsvz's own, and every new install brings it. Asking for 5.21 would put it on every daemon: its import takes 7.4 MiB of memory where 3.39's takes 1.7. Nothing reads that file. It is a deferred entry now.
  - (a) Yes (Recommended), no code: `pip install -U tsvz` where `--journal` is used.
  - (b) Ask for 5.21 now, at the price above.
- Q177 (row P1, the round after 0.56.4), a cut backup on a pool finished while a disk with a part of it is out: chief's decision, 2026-12-24: (a), a known limitation. Undo words: "stop the job until every disk is listed". The question, word for word:
  **Q177. A backup on a mergerfs pool that was cut, and is finished while a disk with a part of its folder is out since before the daemon's first look: a known limitation?** Either every attempt fails until the disk is listed again, and nothing is lost; or the version is finished with those files copied again, one WARNING counts them, and older versions lack what was on that disk, also once it is back, when a file changed meanwhile can read as either copy. A refusal in the second case would stop the job for a disk nobody can name. It is a deferred entry now; no vault of the user's is on a pool. Their words: "Support pools with a limitation" (2026-11-04).
  - (a) Yes (Recommended), no code.
  - (b) The job stops there until every disk is listed, with a way out for a disk that is gone for good: some 10 lines and one more state in the vault.
- Q176 (row P31, the round after 0.56.4), the monitor thread's wake-ups: chief's decision, 2026-12-24: (a), the one line. Undo words: "leave the 3-second wake-ups". The question, word for word:
  **Q176. The monitor thread of an idle daemon wakes every 3 seconds for a look that is due once a minute: let it sleep until then?** Nobody asked for it (it is under Candidates). One line, about 20 wake-ups a minute fewer of some 330 with four jobs; the CPU it saves is hardly measurable. Their words: "every little bit will sum up to a lot over days month years" (2026-11-03).
  - (a) Yes (Recommended): that one line, and nothing more. The other waits of 3 s stay: taking them all away wants 37 lines in the watcher and the supervisor, for some 1.2 hours of one core a year in the one run there is.
  - (b) Leave it.
- Q175 (row P31, the round after 0.56.4), files taken out of the newest version by hand, told at the next start: chief's decision, 2026-12-24: (a), once a start, a known limitation. Undo words: "look at each comparison". The question, word for word:
  **Q175. A file taken out of the newest version by hand while the daemon runs is told, and copied again, at the daemon's next start: a known limitation?** 0.56.4 looks at the newest version's folders before each comparison of the whole tree, 0.56.3 never looked for files. With the change it looks once a start (on a pool at each comparison, as now). In return a job with a Full Comparison Interval no longer reads those folders at each one (7 to 8.5 s for 100,000 folders from a cold disk). The price: a daemon that runs for months tells such a removal months later, and the versions made until then lack the file. Their words: "as light and as fast as possible" (2026-11-03); they never asked for the look.
  - (a) Yes (Recommended): once a start.
  - (b) At each comparison, as in 0.56.4.
- Q174 (row P29, the round after 0.56.4), another folder's files after a change of a job's path, in two rare cases: chief's decision, 2026-12-24: (a), a known limitation. Undo words: "note each change of a job's path". The question, word for word:
  **Q174. After a change of a job's path a restore can still hand out another folder's files with no word, in two rare cases: a known limitation?** Today it does so every time; the fix has it say whose files it hands out. Left are a first version from before the fix whose path was changed right after it, and a version in which only modes, owners or times changed, where the old and the new path both hold an entry of that name (1 or 2 in 2,000 versions of random jobs). Nothing in the vault tells more. Looked at again if somebody meets it. Their words: "easy browse / restore" (2026-11-04).
  - (a) Yes (Recommended), no more code.
  - (b) The daemon also notes each change of a job's path in the vault database: some 12 lines and one more thing stored; it ends the second case for versions made from then on, not the first.
- Q173 (row P1, the round after 0.56.4), a restore onto a disk that is full to the last block: chief's decision, 2026-12-24: (a), a known limitation. Undo words: "build the fix for the full disk". The question, word for word:
  **Q173. A restore onto a disk that is full to the last block once its last file is in place ends with exit 1, though every file is there: a known limitation?** The line names the cause; the same restore run again copies everything again and ends once there is room. Rare: mergerfs makes no new file on a disk with less than 4 GB free, by default. The fix that was drafted could leave a stopped restore that no command finishes (run by two readers), so it is out. Looked at again if somebody meets it. It is one of the deferred entries ("Fixes round (Recommended)", 2026-11-14).
  - (a) Yes (Recommended), no code.
  - (b) Build it all the same: exit 0 on such a disk, and a restore stopped at that moment can only be begun afresh.
- Q172 (row P30, the round after 0.56.4), a read-only file restored onto a pool with a Windows share among its disks: chief's decision, 2026-12-24: (a), a known limitation. Undo words: "restore read-only files right on a pool with a share". The question, word for word:
  **Q172. A read-only file restored onto a mergerfs pool that has a Windows share among its disks comes out hidden and writable where it lands on the share, with no word: a known limitation?** 0.56.4 made this wider: it meets every read-only file of any restore onto such a pool, in 0.56.3 only a file restored alone (both run in the test VM, 2026-12-24). On a pool a copy goes in place by a hard link, as a rename there takes the files of a disk that comes back. Way out: restore off that pool. Looked at again when somebody has such a pool. The user did not ask for it; their words: "Support pools with a limitation" (2026-11-04).
  - (a) Yes (Recommended), no code.
  - (b) Make each read-only copy writable before its link and read-only after it: two more calls for each such file on every pool.
- Q170 (row P1, round 0.56.4), one more way into the accepted limit on a rewrite that keeps size and mtime: chief's decision, 2026-12-24: (a), the entry and the README widened by a clause. Undo words: "keep the events when a pool's disk comes or goes". The question, word for word:
  **Q170 (round 0.56.4). An accepted limit gets one more way in: widen its entry by a clause?** "A rewrite made while down that keeps size and mtime" (docs/limitations.md; approved 2026-10-27 and widened four times since, for a stop, a kill, a failed backup and an event queue overflow): a file rewritten at the same size, with its time set back, changed only before its last 64 KiB (an encrypted container can be), is missed where a full comparison takes the place of its event, until it changes again. From 0.56.4 a running job whose vault is on a mergerfs pool begins again, as at a start, once a disk of that pool went, joined or was mounted again, and so drops the events it had just taken: the same gap, one more trigger, as rare as such a disk. What waits on it: the clause in the entry and in the README; the release can go with it.
  - (a) Widen the entry by that clause (Recommended): the whole comparison finds every other change, and the two rare things have to fall together.
  - (b) Mend it: hold the events taken and replay them after the comparison, some ten lines in the busiest loop of the daemon.
- Q169 (row P1, round 0.56.4), a job whose own folder in the vault is a link into the folder it backs up: chief's decision, 2026-12-24: (a), a known limitation. Undo words: "let such a job through when its skip list covers the place". The question, word for word:
  **Q169 (round 0.56.4). One rare set-up that 0.56.3 backs up waits from 0.56.4 on: written down as a limit, or let through?** A job no longer backs its vault up into itself: it waits where the folder it backs up is, holds or lies in its own folder in the vault. That takes in one set-up that worked: the job's folder in the vault (`<Vault Path>/<job>`) is a link to a place INSIDE the folder it backs up, and the job's skip list leaves that place out. Such a job now backs nothing up and says so (after 15 minutes, then each hour) until its folder in the vault is moved out and the link points there. None of the live rows is so (looked at 2026-12-23). What waits on it: the entry in `docs/limitations.md`, not the release; README and the commit say it already.
  - (a) A known limitation (Recommended): the question is asked before the skip list is read, and without the pattern the same set-up fills the vault with itself (0.56.3: 3,108 entries in 14 s).
  - (b) Let it through: the wait reads the skip list too, some ten lines more in the one place every job passes.
- Q168 (row P1, round 0.56.4), a vault mounted over the folder it backs up: chief's decision, 2026-12-23: (a), a known limitation, written down once the test VM has run both ways. Undo words: "catch a vault mounted over its own folder". The question, word for word:
  **Q168 (the round after 0.56.3). A backup vault mounted over the folder it backs up: written down as a limit, or caught?** From this round a job whose lost folder was replaced by a link into its own vault waits, where it backed the vault up into itself until, with a limit on versions or size, the good ones were pruned. Two rarer ways to do the same are still not seen: the vault, or a version, mounted at the folder's place with `mount --bind`, and a link to the vault's place on ONE disk of a mergerfs pool (`/mnt/disk1/...`). 0.56.3 does all of it. (Reasoned from the code; the test VM runs both before anything is written down.) What waits on it: the entry in `docs/limitations.md`, not the release.
  - (a) A known limitation (Recommended): the entry says what happens, not to put the vault in the folder's place, and the way back. No one rule catches both at no more code, and both take a deliberate act of root's.
  - (b) Catch them in the next round: the daemon looks at what the folder holds (a version's own mark, the pool's disks) at each batch, some ten to fifteen lines.
- Q167 (row P1, round 0.56.4), a backup made on a pool while the disk with a cut backup's files is out: chief's decision, 2026-12-23: (a), mended in 0.56.4; the clause of Q131 (b) and the limitation of Q135 (a) go with it, as "a backup that silently lacks files is a wrong result, and the reason for accepting it is gone". Undo words: "leave the cut backup on pools as a limitation". The question, word for word:
  **Q167 (row P1; round 0.56.4, part E4). A backup made on a mergerfs pool while the disk with a cut backup's files is out lacks every unchanged file, and says nothing. Mend it now, though two limitations accepted it?**
  You see a normal backup. It lacks the unchanged files that had been moved into the cut backup's folder on that disk, and so does every later one, until that disk is back and a person has done the step of a refusal; for good where the disk died.
  It takes a vault on a mergerfs pool, a backup cut part way (a crash, a power cut) and its disk then missing from the pool's list as the daemon first looks. None of your vaults is on a pool. Off a pool 0.56.3 already sees it and copies what is missing.
  It was accepted twice as a known limitation: chief's decision of 2026-12-21 (Q131 (b)) and of 2026-12-22 (Q135 (a), undo words "fix the cut backup on pools too"), as the way known then cost one more flush to the disk at every backup. A run over 691 states (2026-12-23) found the cheap way: each disk of the pool numbers the folder itself.
  - **(a) Mend it in 0.56.4 (Recommended).** The scan asks on a pool what it asks off one: about as many lines go as come. The next backup then copies again, once, what is out with the disk, with one WARNING. Both limitations go. One test more on a real pool.
  - (b) In the round after. Until then the step of the refusal that follows also moves the vault database out, on a pool; the holes in the backups made meanwhile stay.
  - (c) Refuse there until every disk is listed. Backups stop until a person acts, for good with a dead disk, which the user's answer of 2026-12-17 took out ("A backup cut in that window is kept as it was made", Q113 (a)).
  What waits on it: the merge of round 0.56.4's part E4 and its session in the test VM. It is being built for (a) on a branch of its own, not merged.
- Q166 (row P1), two version folders of one number, and what reads short: chief's decision, 2026-12-23: (a), a clause of the approved entry; the line itself says, from round 0.56.4, that older versions can read short. Undo words: "older versions must read through both folders of one number". The question, word for word:
  **Q166 (row P1; 0.56.3's docs and round 0.56.4's part E4). Two folders of one version number, back after a pool's disk was away: may the versions before them read short in rare places, as a known limitation?** You see every backup of that job refused, with the two folders named. From 0.56.4 the line says which one to move out. Mostly every version then reads as before.
  It does not where the version before leads into both folders (a file was put back as it was before the second was made), or where one of them is a backup cut in the moment between two renames (3 of 47 places run): some files or one folder are then missing from the older versions. The folder moved out still holds what it held.
  It takes a pool's disk that is missing from the pool's list when the daemon first starts, with that version on it, a backup made meanwhile, and the disk back. Why not fix it: the older versions rest on two folders, and only one can stay. You did not ask for it. None of your vaults is on a pool. Looked at again if it is met. It holds nothing.
  - (a) Yes (Recommended): a clause of the approved entry on a disk that is out of the pool's list when the daemon first looks; the line itself says that the versions before can read short.
  - (b) Let both folders stay, and older versions read through either: a design of its own in every reader of a version.
- Q165 (row P1, round 0.56.4), a file past the path limit that no longer counts for the size limit after one kill or a lost vault database: chief's decision, 2026-12-23: (a), a clause in the two entries. Undo words: "a file with a too long path must count for the size limit". The question, word for word:
  **Q165 (row P1, round 0.56.4's part E2). A file whose path is too long for Linux can stop counting for a job's size limit. A clause of two known limitations?** You see a vault that goes over its size limit by that file's size, and at each start two lines that say the file was left out, though the newest version holds it.
  It takes such a file in the vault already (left by a release before 0.55.7, or a vault moved to a longer path) and one of two events: a backup killed in the moment between the naming of its change list and its commit, or a vault database that was lost. After any other kill the file goes on counting. The way out is the entry's: a shorter vault path.
  Why not fix it: no call reaches such a file, so its size can only be remembered, and both events lose the memory of it. You did not ask for it. None of your vaults held such a file when it was looked at. Looked at again if a job meets it. It holds nothing.
  - (a) Yes (Recommended): a clause in "A backup killed part way can stop a job ..." and in the entry on what the size limit counts.
  - (b) Ask the file's size through a handle of its folder: some lines more in the sum of a version, for a state that is rare.
- Q155 (row P1), the roll-out of 0.56.3: the user's answer, 2026-12-23, picked in the dialog of the session that coordinates the others: "Roll out now (Recommended)". The question, word for word:
  **Q155 (row P1): roll out 0.56.3 now?** It is built, finally reviewed and gated (`docs/progress/r0563.md`).
  What changes for you: a restore onto a mergerfs pool gives every folder its owner and mode on each disk, and it refuses, before it changes anything and with the way out printed, where files would land under a disk that is not mounted, where a folder's move aside could leave a part behind, or where another user could change what it writes. A large sparse file (a core dump, say) counts what it really takes against
  a job's size limit, so fewer old versions go early. The newest version's folder removed by hand is noticed, and its files are copied again. What it costs: one restart of the service (about 45 seconds until every job has had its first pass, as last time), and at the first start one walk of each job's newest version. Going back to 0.56.2 works, from an idle daemon. New known limitations: the entries of docs/limitations.md
  approved on 2026-12-21 to 12-23 (Q135 to Q150, Q153; chief's decisions but for the user's own). Looked at on 2026-12-22: no live job would lose an old version early at the restart, and every vault disk has ample free space.
  One thing to know of the gates: one test of the whole suite failed at the gated commit, as it expected the older behaviour as root; it was corrected and its file run again, not every gate, as no line of the program changed.
  Waits on it: the merge into main, the restart, the push.
  - (a) Roll out now (Recommended): merge, back up the rule file, restart the service, check it, then push once chief has looked at the scrub.
  - (b) Not yet: 0.56.2 goes on as it is; say what it should wait for.
- Q164 (row P1, round 0.56.4), the names of deleted files in the vault database: chief's decision, 2026-12-23: (a), the clause in the approved entry and the README's sentence. Undo words: "wipe the names of deleted files from the vault database at once". The question, word for word:
  **Q164 (row P1, round 0.56.4's part E3). May the names of deleted files stay readable in the vault database after their versions are pruned?** A clause of a known limitation you approved on 2026-10-23, "World-readable vault database and change lists": any local user who can reach the vault can read the names and sizes of all that is backed up.
  Today, on Debian, SQLite writes zeros over what a delete frees, so a name is gone once its row is. That wiping is one of the two reasons why a full vault disk needs the database's own size free (84 MiB at 800,000 entries) before its job goes on. From 0.56.4 it wipes only where that writes nothing more, so names stay until SQLite uses their place again (run: 83 of 200 files deleted here and there in a job of 40,000; of 5,000 deleted from neighbouring folders about 3,800). You did not ask for it in words. Looked at again when a vault is shared with users who must not see other jobs' names, as the entry says.
  It holds nothing: the part is built so, and is changed back by one line.
  - (a) Yes (Recommended): the clause in that entry and one sentence in the README.
  - (b) Go on wiping all: a full disk then needs the database's size free, as today.
- Q163 (row P26, round 0.56.4), a pool's disk that comes back in the moment a restore run again puts a batch in place: chief's decision, 2026-12-23: (a), a known limitation, a clause of the entry on a disk that joins a pool during a restore. Undo words: "look at each file before a restore run again replaces it". The question, word for word:
  **Q163 (row P26). A pool's disk that comes back in the moment a restore run again puts a batch in place loses its files of that batch's names. A known limitation?** You see the restore fail and name that disk; its own files of those names, 1,000 at most, are replaced by the version's. A first run replaces nothing. A restore onto your pool can meet it, so your two jobs with a folder there. A look for each file narrows the moment and does not close it. Looked at again if it is met.
  - (a) Yes (Recommended), a clause of the entry on a disk that joins a pool during a restore: mount none back until it is done.
  - (b) A look before each file: one more call a file, a shorter moment, not none.
- Q162 (row P26, round 0.56.4), a restore run again after any failure, and two names that differ in case: chief's decision, 2026-12-23: (a), Q154's entry in the wider words, with both ways out; and one line of the README or of the restore's help on it, where it speaks of exFAT, FAT or a Windows share. Undo words: "a restore run again must not put one name over another". The question, word for word:
  **Q162 (row P26). A restore run again after any failure puts the second of two names that differ in case over the first. Q154's limitation, in wider words?** Onto exFAT, FAT or a Windows share, which holds only one of `Makefile` and `makefile`, the first run names the second as FAILED; a run again, for whatever cause, puts it over the first with no word. Q154 (2026-12-23) spoke of a stopped restore alone. The way out is the same: restore into an empty folder instead, or onto a filesystem that tells upper case from lower. The vault holds both.
  No job of yours meets it in a restore to a Linux disk. A fix lists the folder for each file replaced. Looked at again if someone meets it.
  - (a) Yes, the wider words (Recommended).
  - (b) List the folder in a run again: about 5 lines, slow in a folder of many files.
- Q161 (E1, round 0.56.4), the C library's memory allocator for Python: chief's decision, 2026-12-23: (a), no; the rest of E1 goes on. Undo words: "use the C library's allocator". The question, word for word:
  **Q161 (E1). Should Python use the C library's memory allocator (`PYTHONMALLOC=malloc`, one line in the unit)?** An idea of November, never agreed, for all four jobs. It costs about 4% more of the daemon's own CPU at every batch (run: twenty batches of 100 files, five times side by side: 3.36 to 3.85 s with Python's, 3.48 to 4.02 with the C library's, more each time). It buys idle memory after a large batch: 26 to 28 MiB in place of 32 to 54 once the rest of E1 is in (50 to 63 today); after small ones next to nothing. Your words: "every little bit will sum up" (2026-11-03): the CPU is spent all day, idle memory a host can swap out.
  - (a) No (Recommended): the rest of E1 brings most of it, at no cost.
  - (b) Yes: the least idle memory, for those 4%.
- Q160 (E7, round 0.56.4), a backup killed between two steps and its new folder then removed by hand, off a pool: chief's decision, 2026-12-23: (a), a known limitation, a clause of the pool's entry. Undo words: "copy the files again when the new folder of a killed backup was removed". The question, word for word:
  **Q160 (E7). A backup killed between two steps and its new folder then removed by hand, off a pool: a known limitation?** You see nothing: the files that had not changed are then in no version, old or new, until each changes. It takes a vault on ntfs3, NFS, an older ZFS or FUSE (none of yours is), that kill, that removal, and one single entry at the top of the monitored folder. A fix is 12 lines for four things that must meet. Looked at again if a vault goes on one.
  - (a) Yes (Recommended), a clause of the entry you have for a pool; every line that names such a folder now says not to remove it.
  - (b) The fix: the next backup copies the files again and says so; older versions still lack them.
- Q159 (E6, round 0.56.4), a user who can mount inside a monitored folder can hold its job: chief's decision, 2026-12-23: (a), a known limitation; no code changes. Undo words: "another user's mount must never hold a job". The question, word for word:
  **Q159 (E6). A user who can mount inside a monitored folder can hold its job. A known limitation?** You see no backup and a `FAILED: waiting` line that names the mount, while it stands. Unmount it, or leave its folder out by the skip list. Only a job whose monitored folder holds another user's folders meets it. Whatever we ask such a mount, that user answers. Looked at again if it is met. Your words: "The whole job waits" (2026-12-09).
  - (a) Yes (Recommended); no code changes.
  - (b) Never wait for a pool that another user serves: 6 lines go, and nobody can hold a job; a disk out of such a pool, or such a mount over your own pool, then reads as files deleted.
- Q158 (E5, round 0.56.4), the daemon goes on following a link on a job's monitored path: chief's decision, 2026-12-23: (a), a known limitation. The entry says who can turn such a link, and that the row is to be looked at after a start whose log has that line. Undo words: "a turned link on a job's path must stop the job". (Chief's decision again, the same day, as a running daemon follows such a link too, not its next start alone: (a) stands, and from 0.56.4 the row keeps the path as it was written. Undo words: "don't follow a link in the place of a job's folder".) The question, word for word:
  **Q158 (E5). The daemon goes on following a link on a job's monitored path. A known limitation?** The path in a job's row is resolved at every start and by every command. If a folder on it is replaced by a link, the next start backs up what the link leads to: the next version shows the old files as deleted, older ones keep them, the log says `has dirty Path Monitoring. Changing to <path>`, and the row holds the new path. Until that start a restore in place refuses such a link.
  Only a job on a folder that another user can replace meets it. The daemon cannot know which of the two you mean. Looked at again if a job meets it.
  - (a) Yes (Recommended): after a start whose log has that line, look at the row.
  - (b) A later design: the row keeps the path as you wrote it, and a turned link stops the job until you say which tree is meant.
- Q157 (E3, round 0.56.4), a full vault disk can still stop its jobs until a person frees a little: chief's decision, 2026-12-23: (a), a known limitation, one entry with the full disk at the first start. Undo words: "when a vault disk is full, drop the oldest version and go on". (Its figures were too low, as the build's review found the same day: some 30 KB and up to about 6% of the vault database's size must be free, so some 5 MB for a job of 800,000 entries (reasoned from runs of up to 40,000 files), and 100 to 200 bytes more for each file the failed backup added.) The question, word for word:
  **Q157 (E3). After the fix a full vault disk can still stop its jobs until a person frees a little. A known limitation?** You see `database or disk is full` at every attempt; no version is lost. It takes about 30 KB for a small job and 100 KB for your largest, where today it takes some 84 MB. Any of your jobs can meet it, if its disk has a few KB left just as a backup ends. SQLite cannot write with less. Looked at again if a job meets it.
  - (a) Yes (Recommended), one entry with the one you have on a full disk at the first start.
  - (b) The daemon then removes the oldest version, below what Keep N asks for: it goes on by itself, and history gets shorter than you set.
- Q156 (E2, round 0.56.4), a cut backup beside a file whose path in the vault is too long: chief's decision, 2026-12-23: (a), the small fix; the larger design is dropped. The entry in docs/limitations.md says which kill can still stop the job, and the way out. Undo words: "a backup must leave out a file whose vault path is too long". The question, word for word:
  **Q156 (E2). A backup killed over a file whose path is too long: the small fix, or the larger design?** Such a file's path in the vault is longer than Linux allows (4,095 bytes), left by a release before 0.55.7 or by a vault moved to a longer path. Today a backup killed while the newest version holds one stops that job at every start until the vault's path is shorter. None of your vaults held one when it was looked at. Your words: "Accept: leave it out, warn (Recommended)" (2026-11-09); with (a) it stays in the newest version, named, as today.
  - (a) The small fix (Recommended), 14 lines: off a pool, the kill of a backup that changed nothing near that file no longer stops the job; one that did still can. The larger design is dropped.
  - (b) The design: the first backup leaves the file out, for 300 to 540 lines added and removed where every version is written; once the older versions are pruned the vault holds the file no more.
  - (c) Neither: a known limitation; the way out is a shorter vault path.
- Q154 (row P26, the round after 0.56.3), one file of a pair of names that differ in case alone, after a stopped restore run again: chief's decision, 2026-12-23: (a), a known limitation, on one condition: the entry and the README name the way out (after a stopped restore onto such a filesystem, restore into an empty folder again, or onto one that tells upper case from lower); the entry says it was read from the code, not run, unless it is run. Undo words: "a restore run again must name both files of such a pair". The question, word for word:
  **Q154 (row P26, the round after 0.56.3): where a filesystem does not tell upper case from lower, may a restore that was stopped and run again leave one file of a pair such as `Makefile` and `makefile`, as a known limitation?**
    What the operator sees: such a folder restored onto exFAT, FAT or a Windows share, which can hold only one of the two. From the next round on a restore names the second one, leaves the first alone and ends with exit 1; one that was stopped and is run again puts the second over the first with no word. Up to 0.56.3 every such restore does that, exit 0. The vault holds both all the while. (Read from the code, not run on such a filesystem.) Why
    not fix it: a run again replaces what the run before left, and telling that from the other name takes a listing of the folder for each entry it replaces. You did not ask for it, and none of your words speaks of it. Revisit when: someone meets it. Waits on it: the entry in docs/limitations.md only.
    - (a) A known limitation (Recommended).
    - (b) List the folder in a run again: about 5 lines, slow in a folder of many files.
- Q153 (row P26, the round after 0.56.3), a default ACL on the folder restored into passes to what is restored there: chief's decision, 2026-12-23: (a), a known limitation; the README's line with the way out stays. Undo words: "a restore must take a folder's default ACL off what it restores". Its entry in docs/limitations.md was the deferred one. The question, word for word:
  **Q153 (row P26, the round after 0.56.3): may a default ACL on the folder restored into go on passing to what is restored there, as a known limitation?**
    What the operator sees: the folder a restore goes into has a default ACL (`setfacl -d`): the files and folders made below it take its entries on and keep them beside the version's own owner and mode, so a user the ACL names has rights the version did not give. The README says so already, with the way out: take it off before the restore (`setfacl -k <folder>`). Why not fix it: it is what a default ACL is for, and
    taking it off would undo one that an administrator set on purpose; on a pool it would also take a look at each restored entry. It was planned as a fix (a deferred entry of docs/limitations.md). You did not ask for it. It touches "one of the core for reverberator is reuse existing linux features and easy browse / restore" (2026-11-04): this is Linux's own rule for such a folder. Revisit when: someone finds a user with
    rights that a restore gave through one. Waits on it: the entry's kind.
    - (a) A known limitation (Recommended).
    - (b) Take the ACL off what is restored: about 10 lines, and on a pool a look at each entry.
- P25, a restore that works in a folder of its own and puts what is whole in place at the end: DROPPED on the user's answers of 2026-12-22 to Q147 and Q148, both against the recommendation: "Fill it in place, as today" (its text: "With today's checks and the gaps they leave.") and "Close it itself, as today" (its text: "No extra step; the rare gaps with another user in the folder at that moment stay."). Its spec
  (three times read, twice revised) stays on branch `r0564` as a record only. Not to be proposed again without new evidence, such as a real restore that went wrong. What it would have ended is row P26. The row, word for word:
  **P25. A restore works in a folder of its own and puts what is whole in place at the end.** Source: the fourth design check of round 0.56.3 (2026-12-22, `t8d-design4-report.md` beside the build's record, its prototype in `t8d-design4/`); its spec is written (2026-12-22, branch `r0564`, `specs/2026-12-22-r0564-restore-design.md`), was checked by three fresh readers (the shape holds, no simpler one found), revised the same day (e89e3ea), read once more by three (worth building, for what the operator sees, not for the code's size), revised a second time (4dd059e: a run again after the last step has begun always ends the restore) and that change read once more (no order of steps loses or overwrites a file; words are being put right); runs on a real pool are owed before its build (its section 13). Behind it: "simpler and
  smarter is better" (2026-11-03) and "one of the core for reverberator is reuse existing linux features and easy browse / restore" (2026-11-04). State: PROPOSED as the first part of the round after 0.56.3; its build waits for Q147, Q148 and Q151 (Q152 comes with it). Why: about three in five of the findings of eight reviews need one property of today's restore, that
  it fills a folder that can already stand on a disk; in a new folder with a name of its own none of them has a state left, and the code gets shorter (13,239 to 13,169 code lines on the latest prototype, 70 fewer; the first draft's 214 fewer lacked what its readers found missing). What it ends: a disk of a pool that is mounted back while a restore copies has its files of the same names deleted (until then a warning says to leave it out), and what
  Q142 to Q144 and Q146 leave.
- Q147 (row P25), should a restored folder appear at its place only once all of it is there: the user's answer, 2026-12-22: (b), "Fill it in place, as today". The question, word for word:
  **Q147 (row P25, the round after 0.56.3): should a restored folder appear at its place only once all of it is there?**
    What the operator sees: today a folder's restore fills the folder at its place from the first file on, and one that stops leaves it there half filled. With (a) the restore works in a hidden folder beside that place and renames it there at the end; until then nothing at the place changes, and with `--in-place` the old folder stays usable until the new one is whole. Run the same restore
    again to go on, or with `--accept` to put in place what there is; to give up, remove the hidden folder. What it costs: where one file of a folder cannot be copied (or the vault may be incomplete), nothing stands at the place yet: the restore says so; the same restore again tries that file once more, and as long as it fails only `--accept` puts in place what there is, where today the rest is there already; a person cannot look at what is restored under its own name before the end; a single file takes eight or nine flushes to the disk more; in place nothing stands at its name for 1 to 30 ms on a fast disk, against 5 to 39 today (five runs); paths are up to 63 bytes longer meanwhile (Q152); a restore that an older release left unfinished starts again. What it touches: "easy browse / restore"
    (2026-11-04). Why: nothing that stands at the place, on any disk of a pool, is then ever taken over, written over or deleted. Waits on it: P25's build.
    - (a) Yes: only once it is whole, a file the same way: the old one stays in place until the new one is whole (Recommended).
    - (b) No: fill the folder at its place, as today, with today's checks and the limits they leave.
- Q148 (row P25), should a whole job's restore in place be refused where other users can write in the monitored folder: the user's answer, 2026-12-22: (b), "Close it itself, as today". The question, word for word:
  **Q148 (row P25, the round after 0.56.3): should a whole job's restore in place be refused where other users can write in the monitored folder, with the one command that closes it printed?**
    What the operator sees: today the restore closes such a folder itself (mode 0700) while it copies and gives it the version's mode at the end. With (a) it says who can write there and prints `chmod go-w <folder>`; run again after that, it goes on, and the folder has the version's mode at the end. It refuses what works today: a shared folder (mode 2775, say) made ready for a restore. Why: ten findings of the
    reviews come only from the restore closing such a folder itself, on each disk, while a user may have it open; every other folder a restore writes into is refused in that state already. Your rule it touches: "never refuse what is actually safe": here it is not safe while they can write. Waits on it: P25's build.
    - (a) Refuse, with the command printed (Recommended).
    - (b) Close it itself, as today.
- Q151 and Q152 (row P25), whether a backup leaves out the restore's hidden folder, and an entry within 63 bytes of the path limit: fell away unanswered with P25, 2026-12-22. The questions, word for word:
  **Q151 (row P25, the round after 0.56.3): should a backup leave out the hidden folder a restore works in?**
    What the operator sees: while a restore runs in a folder that a job monitors, or lies there unfinished, no version of that job holds the hidden folder `.<32 hex digits>.reverberator-restoring`; what is restored is backed up once, when it is in place. Without it each file is copied into the vault as it comes, and a stopped restore stays in the versions made meanwhile, as the half-filled
    target does today. What it costs: a rule of the daemon's own (a name it passes over), 57 ns an entry of the daily comparison. It touches "as light and as fast as possible" (2026-11-03). You did not ask for it. Waits on it: section 6 of the spec (`specs/2026-12-22-r0564-restore-design.md`, branch `r0564`) alone.
    With (a) what a stopped restore has made is in no backup until it is finished; it is all in the vault already, and every later restore into the same folder names what was left. And anyone who can write in a monitored folder can give a folder of theirs such a name: it is then left out of the backup.
    - (a) Leave it out (Recommended).
    - (b) Back it up like any folder.
  **Q152 (row P25, the round after 0.56.3): may a restore leave out an entry whose path comes within 63 bytes of the system's limit, as a known limitation?**
    What the operator sees: `FAILED <path>: File name too long`, exit 1, the rest in place; the way out is a target with a shorter path. It takes an entry whose path is about 4,000 bytes long and a target whose own path is longer than the version folder's in the vault. Why not fix it: such an entry would need a second way of copying (by a path relative to its folder) and a second form of each look at it. It touches "easy
    browse / restore" (2026-11-04); for an entry the vault cannot hold you picked "Accept: leave it out, warn (Recommended)" (2026-11-09). You did not ask for it; it comes with Q147 (a) alone. Revisit when: someone meets it. Waits on it: its entry in docs/limitations.md only.
    - (a) A known limitation (Recommended).
    - (b) Copy such an entry by a relative path.
- Q150 (P1, round 0.56.3), the entries of Q140 and Q143 cover one rare state more each than the questions asked: chief's decision, 2026-12-22: (a), both clauses stay. Undo words: "close Q150's two states in 0.56.3". The question, word for word:
  Asked: may the entries of Q140 and Q143 cover one rare state more each than the questions asked?
  Q140's entry also covers a disk of the pool that is mounted on a folder of another pool: a restore does not ask that other pool's disks. Q143's also covers a disk that was out as the restore began with nothing to tell it (its bare mount point lies on another mounted disk, and /etc/fstab does not name it): the restore takes it for one it began on, so files it holds at that place are replaced once it is back. What the operator sees, in both: nothing.
  Found by the last security reviews (run on the stand-in pool, not on a real one); 0.56.2 has both. Why not fix them: the restore's new shape (row P25) ends the second, and the first needs a pool on a pool. You did not ask for either. Revisit when: the round after 0.56.3. Waits on it: those two clauses of docs/limitations.md, which are taken out again if the answer is no.
  - (a) Yes, both clauses stay (Recommended).
  - (b) No: take the clauses out, and close the two states in 0.56.3.
- Q149 (P1, round 0.56.3), on a ZFS vault a large file replaced within seconds of its backup can count near nothing against the size limit: chief's decision, 2026-12-22: (a), a known limitation, a clause in "Size estimates leave out a version's own small blocks". Undo words: "count a copy younger than 60 seconds by its length". TAKEN OUT on 2026-12-23: the test VM shows that the state does not come about: ZFS (2.3.9 with module 2.4.4) shows 512 bytes for a new copy of 1 MiB right after the copy and its full room right after a `syncfs`, which every backup makes before its commit; ntfs3 with `delalloc` shows it at once. The question, word for word:
  Asked: keep, as a known limitation, that on a ZFS vault a large file replaced within seconds of its backup can count near nothing against the size limit?
  What the operator sees: nothing at once: a job with a size limit can keep more than the limit allows. It takes a vault on ZFS (or on ntfs3 mounted with `delalloc`), a file of 1 MiB or more that one backup copies and the next replaces or deletes, and the two within about 5 seconds of each other, before the filesystem has counted the copy's blocks; the older version's size then leaves
  that file out for good. Reasoned from ZFS's documentation, not run. 0.56.2 counts such a file by its length. Why not fix it: counting a copy that young by its length would delete versions that fit where the file is sparse, which is what this round mends. It touches the goal of the part, which you did not ask for in words: it was met on your own service on 2026-12-21, where you picked
  "Raise it to 35% now (Recommended)". Revisit when: a vault on ZFS passes its limit. Waits on it: a clause in the approved entry "Size estimates leave out a version's own small blocks" of docs/limitations.md only.
  - (a) A known limitation (Recommended).
  - (b) Count a copy younger than 60 seconds by its length, on every filesystem: a sparse file rewritten by backups that close together counts too much in those versions.
- Q146 (P1, found in round 0.56.3, older), a second mergerfs pool over the same disks can go by a restored folder's old mode for up to a second: chief's decision, 2026-12-22: (a), a known limitation. Undo words: "fix Q146 of round 0.56.3 instead". Its entry in docs/limitations.md comes with the round's docs pass. The question, word for word:
  Asked: keep, as a known limitation, that a second mergerfs pool over the same disks can go by a restored folder's old mode for up to a second?
  What the operator sees: nothing. A restore makes its folder private (mode 0700) before it copies, and refreshes what its own pool knows of it. A second pool mounted over one of the same disks remembers the mode it saw last for its cache time (1 second by default), so a user who could write in that folder before the restore began could, within that second and through
  that second pool, put a link in place of something the restore just made. Reasoned from mergerfs's source, not run; 0.56.2 has it too. Why not fix it: it takes two pools over the same disks, a folder others could write in, and a race of one second; closing it means finding every other pool and asking each. You did not ask for it. Revisit when: someone meets it, or runs such pools with
  folders others can write in. Waits on it: the entry in docs/limitations.md only.
  - (a) A known limitation (Recommended).
  - (b) One look at the folder through every other pool that lists the disk, right after it is closed.
- Q145 (P1, found in round 0.56.3, older), a mount another user makes over a restore's folder in the moment after the restore's last question is seen only at its next look: chief's decision, 2026-12-22: (a), a known limitation. Undo words: "fix Q145 of round 0.56.3 instead". Its entry in docs/limitations.md comes with the round's docs pass. The question, word for word:
  Asked: keep, as a known limitation, that a mount another user makes over a restore's folder in the moment after the restore's last question is seen only at its next look?
  What the operator sees: nothing until that look (after each 1,000 copies, and at the syncs), where the restore stops and says the filesystem changed; what was copied meanwhile went to that user's mount. It takes a system where /etc/fuse.conf has `user_allow_other` (off by default), a folder that others could write in before the restore closed it, and a mount begun
  before that and held back. Without that setting the restore fails and nothing goes there. Reasoned from fusermount3's source, not run. Why not fix it: the mount is made by a program running as root that checked the folder earlier, so no question the restore asks is late enough. You did not ask for it. Revisit when: someone meets it. Waits on it: a clause in the approved entry "A mount over a restore's folder, or
  inside the restored tree, that comes and goes is not seen" of docs/limitations.md, which speaks of disks only.
  - (a) A known limitation (Recommended).
  - (b) A look at the mounts after every copy: slower for each restore, and still a moment left.
- Q144 (P1, found in round 0.56.3, older), a folder restore killed at its very start or its very end is not picked up by a run again: chief's decision, 2026-12-22: (a), a known limitation. Undo words: "fix Q144 of round 0.56.3 instead". Its entry in docs/limitations.md comes with the round's docs pass. The question, word for word:
  Asked: keep, as a known limitation, that a folder restore killed at its very start or its very end is not picked up by a run again?
  What the operator sees: a restore killed (not stopped with Ctrl-C) before its marker is in place leaves one small hidden file, or, after its marker is gone, a whole copy whose top folder still has mode 0700; the run again says the folder is not empty, or already there. Each moment is one small file's flush or a few system calls long. The way out: remove that file, or set the top
  folder's mode and owner by hand; or restore into another folder. 0.56.2 does the same (run). Why not fix it: the first needs one more excuse in the check that a folder is empty; for the second, the marker would have to go later, which changes the folder's times and leaves a marker in a folder that is its owner's again. You did not ask for it. Revisit when: someone meets it.
  Waits on it: a clause in the approved entry "A file restore killed or cut by a power cut during its copy leaves its partial copy" of docs/limitations.md, which now says that a folder restore's marker covers this.
  - (a) A known limitation (Recommended).
  - (b) Fix both.
- Q143 (P1, round 0.56.3), a restore knows a pool's disk by its name in the pool's list alone: chief's decision, 2026-12-22: (a), a known limitation. Undo words: "fix Q143 of round 0.56.3 instead". Its entry in docs/limitations.md comes with the round's docs pass. The question, word for word:
  Asked: keep, as a known limitation, that a restore knows a pool's disk by its name in the pool's list alone?
  What the operator sees: nothing. If, between a stopped restore and its run again, another disk is mounted under the name of one the restore began on, files that disk holds at the restore's place are replaced by the version's. Why not fix it: no number a filesystem gives is known to stay the same over a reboot on every type a pool can hold (from memory, not run),
  and swapping two disks under one name in the middle of a restore is an act of the operator's own. You did not ask for it. Revisit when: it is reported. Waits on it: the entry in docs/limitations.md only (one with Q142's).
  - (a) A known limitation (Recommended).
  - (b) Write a filesystem's number beside the name where its type keeps one.
- Q142 (P1, round 0.56.3), a restore onto a pool which 0.56.2 left unfinished is picked up without knowing which disks it began on: chief's decision, 2026-12-22: (a), a known limitation. Undo words: "fix Q142 of round 0.56.3 instead". Its entry in docs/limitations.md comes with the round's docs pass. The question, word for word:
  Asked: keep, as a known limitation, that a restore onto a pool which 0.56.2 left unfinished is picked up without knowing which disks it began on?
  What the operator sees: nothing, unless a disk of the pool that was out when 0.56.2's restore ran came back before the restore is run again with 0.56.3: then files on that disk at the restore's place are replaced by the version's, as 0.56.2 does. A restore begun with 0.56.3 names its disks and refuses such a disk instead.
  Why not fix it: nothing 0.56.2 wrote tells, and refusing would stop every sound one. You did not ask for it. Revisit when: never, it ends with the last such restore. Waits on it: the entry in docs/limitations.md only.
  - (a) A known limitation (Recommended).
  - (b) Refuse to pick up any restore 0.56.2 left unfinished on a pool: it is begun again in a new folder.
- Q140 (P1, round 0.56.3), a restore does not ask the disks of a pool that is itself a disk of the pool: chief's decision, 2026-12-22: (a), a known limitation. Undo words: "fix Q140 of round 0.56.3 instead". Its entry in docs/limitations.md comes with the round's docs pass. The question, word for word:
  Asked: keep, as a known limitation, that a restore does not ask the disks of a pool that is itself a disk of the pool?
  What the operator sees: nothing. Before it writes, a restore asks on each disk of a mergerfs pool whether another user could change a folder on the way to it; where one of those disks is a mergerfs pool of its own, it asks that pool's view alone. A user who can write on a disk of the inner pool could then lead files a root restore writes to another place.
  Why not fix it: it takes a pool built on a pool and another user with rights on an inner disk, and asking at every depth adds a part to each step of the restore. 0.56.2 asks no disk at all. You did not ask for it. Revisit when: someone runs such a pool. Waits on it: the entry in docs/limitations.md only.
  - (a) A known limitation (Recommended).
  - (b) Ask the inner pool's disks too.
- Q139 (P1, round 0.56.3), a large sparse file whose copy in the vault cannot be looked at still counts its full length: chief's decision, 2026-12-22: (a), a known limitation. Undo words: "fix Q139 of round 0.56.3 instead". Its entry in docs/limitations.md comes with the round's docs pass. The question, word for word:
  Asked: keep, as a known limitation, that a large sparse file whose copy in the vault cannot be looked at still counts its full length?
  What the operator sees: on a job near its size limit, versions that would fit are deleted, down to two, at each backup, and no line names the file. It takes all of these at once: a limit that lies between what the files take and their lengths; a sparse file of 1 MiB or more that no backup at the limit had looked at yet (after the upgrade, that is
  every one); and a copy that cannot be looked at, as it lies in a folder a daemon not run as root cannot search, or at a path past the system's limit of 4,095 bytes (that one for root too). 0.56.2 counts every such file so. Run on 2026-12-22 in both states. Why not fix it: counting such a file as nothing would be worse for the common file, one without holes, whose
  length is right: the vault would stay over its limit by all of them for as long as the folder stays shut. It touches the goal of the part (versions that fit are kept), which you did not ask for in words: it was met on your own service on 2026-12-21, where you picked "Raise it to 35% now (Recommended)"; that service runs as root. Revisit when: a job loses versions to it.
  Waits on it: a clause in the approved entry "Size estimates leave out a version's own small blocks" of docs/limitations.md only.
  - (a) A known limitation (Recommended).
  - (b) Count such a file as nothing, and let the vault pass its limit by it.
- Q138 (P1, round 0.56.3), a restore onto a pool waits for a disk that hangs, though it was taken out of the pool's list: chief's decision, 2026-12-22: (a), a known limitation, ON ONE CONDITION: a disk that hangs and was taken out of the pool for it is the very moment someone runs a restore, so the restore must not stand still with nothing printed. Either a line before the look names the disk and the way out (`umount -l <disk>`), or, where 0.56.2 finishes a restore in that state, or a helper process with a time limit costs little, that is built instead, the main session's call. The call: the look with a time limit, as 0.56.2 looks at no such disk (read). Undo words: "Q138 as it was asked, with nothing printed". The question, word for word:
  Asked: keep, as a known limitation, that a restore onto a pool waits for a disk that hangs, though it was taken out of the pool's list?
  What the operator sees: a disk of a mergerfs pool stops answering (it hangs, it does not fail), is taken out of the pool's list while still mounted, and a restore onto that pool then stands still, with nothing printed, until the disk answers or is unmounted (`umount -l <disk>`). The new line that tells what such a disk still
  holds looks at it once. A disk that fails with an error is no such case: it gets its line and the restore goes on. Why not fix it: a look that hangs in the kernel cannot be ended by the program that made it; the other way is a line for every disk out of the list whether it holds a copy or not. Revisit when: someone meets it.
  You did not ask for it. Waits on it: a clause in the approved entry "A disk that hangs while a renamed folder gets its watches" and half a sentence in the README.
  - (a) A known limitation (Recommended).
  - (b) No look: a restore onto a pool names every disk out of its list, each time, as one that may hold a copy.
- Q137 (P1, round 0.56.3), versions made by 0.56.2 or older keep their old sizes until they are pruned: chief's decision, 2026-12-22: (a), a known limitation. Undo words: "fix Q137 of round 0.56.3 instead". Its entry in docs/limitations.md comes with the round's docs pass; before the roll-out one look at the live service: whether each vault disk has free space, and whether any job there would lose an old version early at its size limit. The question, word for word:
  Asked: keep, as a known limitation, that versions made by 0.56.2 or older keep their old sizes until they are pruned?
  What the operator sees: from 0.56.3 a large sparse file counts the space its copy takes; a version an older release made, and which alone holds such a file (one replaced or deleted since), still counts the file's length, so on a job near its size limit
  some of the oldest versions can still go early after the upgrade, as they do today; new versions are counted right, and it ends once the old ones are pruned. Why not fix it: each older version would have to be walked once to be counted again. It touches the goal of the part (versions that fit are kept), which you did not ask for in words: it was met on
  your own service on 2026-12-21, where you picked "Raise it to 35% now (Recommended)". Revisit when: a job loses versions to it. Waits on it: the entry in docs/limitations.md only.
  - (a) A known limitation, with the README's sentence (Recommended).
  - (b) Count every older version again once, at the first batch that would prune for size.
- Q136 (P1, round 0.56.3), a vault disk with no free space at all when 0.56.3 first starts stops that vault's jobs until a few KB are freed: chief's decision, 2026-12-22: (a), a known limitation. Undo words: "fix Q136 of round 0.56.3 instead". Its entry in docs/limitations.md comes with the round's docs pass; before the roll-out one look at the live service: whether each vault disk has free space, and whether any job there would lose an old version early at its size limit. The question, word for word:
  Asked: keep, as a known limitation, that a vault disk with no free space at all when 0.56.3 first starts stops that vault's jobs until a few KB are freed?
  What the operator sees: a job's attempts fail with `database or disk is full: cannot open the vault database ...` until some KB are free on the vault's disk; then all goes on by itself, and it can happen once, at the upgrade. 0.56.2 in that
  state prunes for its limits first and goes on, where a limit asks for a prune. Why not fix it: 0.56.3 writes two small things into the vault's database before its first prune (a column for what a sparse file takes, and the number of the folder that holds the newest files), and doing without them needs a second form of every statement that names
  them, about 12 lines, for one moment in a vault's life. You did not ask for it. Revisit when: a job meets it. Waits on it: the entry in docs/limitations.md only.
  - (a) A known limitation; the README's upgrade words say to have some free space on the vault's disk (Recommended).
  - (b) Fix it: both writes may fail, and the older counting stands until they succeed.
- Q141 (P1, the round after 0.56.2), another user's own mount that misleads a restore run as root where `user_allow_other` is set: WITHDRAWN before an answer by the main session, 2026-12-22: the restore now refuses a place under a FUSE mount another user serves, on a pool and off (option (b), ab67286), as a security review found the
  same mount misleading it without that setting too.
  Asked: keep it as a known limitation?
  What the operator sees: nothing. With that setting (off by default) a user can mount a filesystem of their own over a folder they can write in, and it can answer root's questions about owner and mode with anything, so a restore can take that folder for a safe one and write into it. The same holds on a pool and off one, and in 0.56.2.
  Why not fix it: the restore can only ask the folder, and it is the mount that answers. You did not ask for it. Revisit when: someone runs with that setting and users they do not trust. Waits on it: the entry in docs/limitations.md only.
  - (a) A known limitation (Recommended).
  - (b) Refuse a restore below any mount another user made, by the mount table.
- Q135 (P1, the round after 0.56.2), a cut backup's folder removed by hand from a vault on a mergerfs pool: chief's decision, 2026-12-22: (a), a known limitation, with a warning added: one README line beside what it says about pools, and the same in the line the daemon already writes about a cut backup, as "leave it out, warn" (the user's pick, 2026-11-09) asks for a word and the files would be missing in silence. Undo words: "fix the cut backup on pools too". Entry: docs/limitations.md, "A cut backup's folder removed by hand, on a pool". The question, word for word:
  Asked: keep, for a vault on a mergerfs pool, a cut backup's folder removed by hand as a known limitation?
  What the operator sees, only where the vault itself is on a mergerfs pool: a backup is cut part way (the daemon stopped during it), its new version folder, which
  has no change list yet and looks like a leftover, is removed by hand, and the next version lacks files that did not change since, with no line; they
  come back when they change, or once the vault's database is removed. This round ends the same state on every other vault, with a warning and the files copied
  again. Why not on a pool: the fix knows the folder by its inode number, and mergerfs numbers a folder by its name. Your four vaults are each a disk mounted alone, so none can meet it. Revisit when: a vault on a pool meets
  it. You did not ask for it; the words it touches: "Support pools with a limitation" (2026-11-04) and "Accept: leave it out, warn (Recommended)" (2026-11-09), as here nothing
  warns. Waits on it: the entry in docs/limitations.md only; the build does not.
  - (a) A known limitation, for vaults on a pool (Recommended).
  - (b) Fix it there too: the database forgets the version before each backup hands its folder over, and names it again at the end: one more flush to the disk at every
    backup of a vault on a pool, and a whole read of the newest version after a cut one.
- Q134 (P1, the round after 0.56.2), widen the approved known limitation "Kernels before 6.8 and the pool check" by a clause on a folder restored in place: WITHDRAWN before
  anyone answered it, 2026-12-21. The restore now warns of a disk out of the pool's list in every form and refuses none, and the approved entry says already that before 6.8 a
  restore does not warn of one. The question as it stood, word for word:
  **Q134 (row P1, the round after 0.56.2): widen the approved known limitation "Kernels before 6.8 and the pool check" by one clause?** What the
    operator sees, only on a Linux kernel before 6.8: a disk of a mergerfs pool is taken out of the pool's list while still mounted, then a
    folder is restored in place. The restore moves the listed disks' parts of the old folder aside and says done; the other disk's part stays
    where it is, and once that disk is listed again its old files show in the restored folder: those the version does not hold, and, where that
    disk comes back ahead of the restored one in the pool's list, an old copy in place of a restored file of the same name. Nothing says so.
    Nothing is lost: both copies are on their disks. This round fixes the same state on 6.8 and later. Why not there: the fix reads the daemon's record of a pool's disks, which it
    writes only where the kernel gives unique mount ids; the approved entry already says why a record kept without them would do harm (a
    restart is that kernel's way to let a disk go). This host runs 7.0, so it is not reached here. Revisit when: reverberator runs on an older
    kernel (the entry's own). The user did not ask for it; the words it touches: "Support pools with a limitation" (2026-11-04). Waits on it:
    the entry's clause only; the build does not.
    - (a) Widen the entry by that clause (Recommended).
    - (b) On such a kernel, refuse every in-place restore of a folder onto a pool, as the state cannot be seen.
- Q133 (P1, the round after 0.56.2), keep "restore --in-place of a symlink on a pool asks about its folder" as a known limitation: WITHDRAWN
  before anyone answered it, 2026-12-21. The spec's second review found its "why not fix" wrong: a link moved aside needs none of the pool's questions but
  whether a disk is missing (run in the container: on two disks, under a policy that moves one of them, the first run fails aloud, the second
  finishes, nothing lost), so both refusals go with the round's fix and nothing is left to accept. The question as it stood, word for word:
  **Q133 (row P1, the round after 0.56.2): keep "restore --in-place of a symlink on a pool asks about its folder" as a known
    limitation?** What the operator sees: an in-place restore of a symlink on a mergerfs pool asks the pool about the link's folder, not
    the link, so two rare states are refused (exit 1, nothing moved) where the move would be whole: a member disk read-only that holds
    the folder but not the link, and a link on one disk under an action policy that acts on one disk (`func.rename=epmfs`, say). The
    reason printed is true. Three ways out work: the link moved aside by hand (`mv link link.mine`), then the same restore (run: exit 0,
    nothing asked); a restore of the link into a folder; or the pool put right (the policy set to epall serves every folder on the pool;
    a remount serves the folders with a part on that disk). Why not fix: asking the link's own place needs a no-follow branch in the pool
    look that the daemon's wait, its guards and every command's warning share, for two states that need a member disk read-only or a
    non-default policy; no smaller exact route was found (design check, 2026-12-21). Your pool is on mergerfs's default policies, so
    only the read-only state could reach you. Revisit when: such a restore is met. The user's words it touches: "Support pools with a
    limitation" (2026-11-04); it turns a deferred entry into a known limitation. Waits on it: the entry's kind and README line 136's
    pointer and text; nothing is built either way.
    - (a) A known limitation, its entry and README naming the three ways out (Recommended).
    - (b) Fix it this round: the look asks the link's own place on each disk.
    - (c) Deferred again, to the round after this one.
- P24, the f2fs report (a checkpoint inside `symlink(2)` keeps a link with no target) and its patch: SENT by the user themselves on
  2026-12-21, 17:37 PST, by git send-email from their own address, to the two f2fs maintainers and both public lists, the patch as a reply to the report
  with the user's own Signed-off-by; never to be sent again. The texts are those of 2026-12-17, unchanged. Behind it, the user's words of 2026-12-17:
  "you can mail them. for the kernel list, make sure we conform with their rule." Replies come to the user's mail; where one needs an answer, it is
  drafted for the user, who sends it. What the vault does about the fault stays as docs/limitations.md has it (the deferred entry "f2fs can
  keep a symlink with no text") until a kernel carries the fix. The row as it stood, word for word: `docs/progress/p24.md`.
- P7, the live measurement after design R: done, 2026-12-21, by its closing reading. After a batch of 129,970 entries the busiest job's
  vault disk wrote for the batch alone (60.1 GiB, done by 13:30 for a batch at 13:19) and nothing in the hours after it; between batches the
  four vault disks write nothing, and the background garbage collection, off since 2026-12-15 on the user's Q17 answer, has not moved a block since
  reading E. Behind it: the user's words 2026-11-04, "ok, let me know the write numbers when it's done". The readings:
  `docs/progress/p7.md`.
- Q132, roll out 0.56.2 (P1; branch `r0562`, built and gated): (a). The user's answer, Mon 2026-12-21 about 13:58 PST (through chief,
  a dialog pick), "Roll out now (Recommended)", the option's text as they saw it: "reverberator merges the round into main, backs up
  the rule file, restarts the live service by its runbook and checks its health; then it pushes after the leak check, on chief's OK."
  The question named the gates green again in the test VM on the final fix head, by the main session's report (not rerun by chief),
  the way back to 0.56.1 in all six states, and for the live jobs: a backup cut while its change list is placed is finished, never
  undone; a prune cut after its rename is finished by the next scan; history and restore warn of a waiting list and repeat the
  daemon's last refusal. Carried out 2026-12-21 14:03 PST (P1's row; the record `docs/progress/r0562.md`). The question's full text
  is in docs/progress.md at c5d1a4c.
- Q112 (Q109 (a)'s upstream report: ntfs-3g's `ntfs2timespec()` reads a time before 1970 that is not a whole second back truncated
  toward zero): the user's answer, 2026-12-20 (about 17:09 PST, typed to chief after chief showed them the whole text with its fixed
  hunk header): "yes post it". Chief posted it at 17:10 PST from the draft (`.worktrees/r0561/.superpowers/q109/ntfs3g-report-draft.md`,
  git-ignored; its title line as the title, its body from its version line down): https://github.com/tuxera/ntfs-3g/issues/253.
  Before it: the test VM's run (2026-12-20) filled the draft's version line (ntfs-3g 2022.10.3) and ran its ten shell lines as written,
  all as it says; chief read it whole against upstream (the file byte-equal at the 2026.12.17 release and on `edge`; no issue or pull
  request on it; no rule on AI-written reports) and found one defect, the patch's hunk header, which the main session fixed alone and
  checked with `git apply --check` against the release's file. The entry's "Revisit when" gains the issue (Task 19c). Replies reach the
  user's mail; nothing more is posted there without their word for that exact text. The open question's full text is in
  docs/progress.md at d7f0748.
- Q124 to Q130 (round 0.56.2; spec §1, §2, §7, §8, §9 and §12, and Task 19's VM gate), chief's decisions, Sun 2026-12-20 17:01 PST
  (not the user's words; the user may reverse each; a limitation's Approved field says "chief's decision, 2026-12-20"; chief read the
  questions as written and did not run their figures or probes again; the questions' full text is in docs/progress.md at 73111bd).
  - Q124 (b): off a pool, the layout check lets a lone V0 pass where a private folder of the write's mark holds a whole list of it, so
    the scan places it as any later version's (Task 1c). Chief: the user's answer of 2026-12-17 points this way and (a) would narrow it.
    Undo words: "refuse a lone first backup whose whole list waits after the vault database was removed by hand, as a clause of the
    first-look entry".
  - Q125 (a): the bind sentence as run, in the entry and README line 77 ("a bind mount made then stays on the folder beneath after the
    disk is mounted again, and the pool goes on writing there until the bind is undone"); the rest of Q118 (a) and Q119 (a) as decided
    (Task 15's docs commit). Undo words: "also hold a pool whose bind branch's source is on the root filesystem's device".
  - Q126 (a) for the vault side: on an ntfs3 vault, or a pool with an ntfs3 disk at the vault's place, a character or block device node
    is left out with its NOT BACKED UP line; the known limitation approved by this decision (Task 14b's device part). The monitored-side
    half was not decided as written: "0:0 is no device" does not hold, as an overlayfs whiteout is a real character device 0:0 (chief
    read one on the host under Docker's overlay2), which 0.56.1 backs up and restores right; chief left the half to the main session:
    left out only where its own filesystem is ntfs3 by the mount table, or dropped with the entry saying so. The main session's pick
    (2026-12-20, a Call to confirm): dropped; a monitored ntfs3 tree's nodes read 0:0 after a remount and are backed up as they read
    (the source's driver lost the number before any reader; leaving them out would lose the node too). Chief's note taken: on an ntfs3
    vault a node whose own number is 0:0 reads back right, so it is kept; only a node with another number is left out. Undo words:
    "leave device nodes on an ntfs3 vault as they are, with one README line that ntfs3 loses device numbers on a remount". Whether
    mainline's ntfs3 reads `$LXDEV` back was the main session's own call to read; a draft for its maintainers only as a question row.
    Read 2026-12-20 (the files themselves, from the kernel's own trees): mainline fixed it in bb82fe0872de, "fs/ntfs3: fix $LXDEV
    xattr lookup" (2026-04-07, first in Linux 7.1; no stable tag), the one-line change of the lookup's length from
    `sizeof("$$LXDEV") - 1` to `sizeof("$LXDEV") - 1`; v7.0.14's own `fs/ntfs3/xattr.c` still has the long length (line 1034). No
    report is needed; the entry's "Revisit when" names the fix (kernels that read such a vault, 7.1 and later or a backport). The rule
    stays as decided on every kernel (a vault written on a fixed kernel may be read on one without it; the main session's call, a Call
    to confirm).
  - Q127 (a): chief's (c) of Q117 (ii) widened to the cut inside the list's write: on a pool, a marked private folder holding the
    temporary name with no folder showing at the number after the newest listed version makes the scan refuse with the same step and
    text, and the layout check so before the database is opened where the database is hidden with the versions (Task 1c). Undo words:
    "leave a cut inside the list's write on a disk out of the pool's list as a clause of the first-look entry, as 0.56.1".
  - Q128 (a): one clause in the approved entry "A vault's pool set to keep paths during a backup can fail the attempt or break the
    pool" and README line 62, marked reasoned, not run: in that window a symlink whose text holds a backslash, copied onto an ntfs3 disk,
    reads back with a slash for each backslash in the version before, with no line (Task 19c). Undo words: "read back link_or_copy()'s
    copy of a link whose text holds a backslash and fail the attempt where it reads back slashed".
  - Q129 (1), in place of Q115 (a): history and restore repeat the refusal the daemon recorded (the daemon keeps its vault scan's last
    refusal, text and time, in the job's status record until a scan reads the vault; the commands add it to their warning, exit 1, a
    folder restore held); §12's two rules and the version key's read at every check go; the known limitation in it (nothing said until
    the daemon's scan has refused; a refusal put right by hand repeated until the next scan) approved by this decision. Chief's note:
    the repeated line says how to have the daemon look again (a restart), as a folder restore is held on a refusal that may already be
    put right. c94a676 reverted (345fe8f), Task 18 rebuilt. Undo words: "history and restore work out T-B's and T-C's states
    themselves, as spec §12 of 2026-12-17 writes them".
  - Q130 (a): a vault on a CIFS share: a README line (mount with `nobrl` and `mfsymlinks`, and `posix` where the server has it; owners
    are not kept, so each full comparison makes a version for entries not owned by the mount's owner; the root's record is not kept)
    and a known limitation approved by this decision, as the user's Q97 (a) for ntfs-3g; revisit when a vault goes on CIFS (Task
    19c). Undo words: "on a vault typed cifs, compare no owner, and no mode without posix".
- Q131 (round 0.56.2; the main session's two calls R-T1c-1 and R-T14bd-1 in approved entries, reworded 2026-12-21 after the round's
  final review quoted the user's words of 2026-12-17 that its second call reversed on a pool): chief's decision, Mon 2026-12-21 02:37
  PST: (b), in place of chief's own Q127 (a). Q127's code, tests and docs are reverted in the final review's fix wave (the numbered
  private folder name, its key and refusal, the kept skeleton's stop, and their README, limitations and lessons clauses go); Q124 (b) and
  Q117 (ii) (c)'s refusal of a whole list stay; the cut inside the list's write on a pool keeps 0.56.1's outcome, written as a clause of
  the approved first-look entry. Chief's why: built, Q127 (a) needed a stop that puts back, for one state on a pool, the stop the user's
  answer of 2026-12-17 removed (Q113 (a)), which its question had not named; (b) keeps their words and takes parts out. Undo words (the
  user's own word, as they would put back a stop their answer removed): "keep Q127's refusal and the stop as built in round 0.56.2, with
  the step added to the stop's line".
- Q122 (spec §8: a backslash link held on a pool disk, whose hard link for the version before that disk refuses, its copy landing on the
  pool's ntfs3 disk): Not an issue, the main session's ruling of 2026-12-19 under chief's note of 2026-12-17 (a Call to confirm). VM probe
  V-B4 (the first VM session's second part; `docs/progress/r0562.md`): through the pool the link stays on the disk holding it, its text
  kept, in every policy, and ntfs3 takes hard links of symlinks; a refusal comes only at the link limit (EMLINK at 65,000 on ext4; NTFS's,
  so ntfs-3g's, about 1,024, from memory), or for a daemon not run as root (EPERM), outside README's "run reverberator as root" (Q68 (a)).
  The link limit, read from the code (a side note asked, 2026-12-19): an older version holds an unchanged link by a forward link, not a
  hard link (`unfold()`, a forward link for each entry; a hard link only where the forward text is too long, some 800 folders deep on
  f2fs); a batch that changes or removes the link keeps the old inode in the version before alone (`record()`); only a move adds a lasting
  name (`hl_record()`: the version before keeps one while the tree renames the inode, and for a folder `hard_link_tree()` links each
  entry under it), so one link's count is one more than the kept versions in which a batch moved that link or a folder above it (Task 17's
  review, 2026-12-20). Reaching NTFS's limit takes about a thousand such moves, every one of those
  versions kept, on a pool mixing an ntfs-3g or ext4 disk that holds it with an ntfs3 disk the copy lands on: none known. A disk
  answering hard links with ENOSYS (sshfs) in a vault's pool beside an ntfs3 disk was not run and is none known. The deferred entry "A link
  copied inside a pool onto an ntfs3 disk ..." closed as Not an issue with Task 17 (e3924ba, 2026-12-20). EXDEV, which the closing left
  to the approved entry "A vault's pool set to keep paths during a backup can fail the attempt or break the pool", is Q128 (that entry's
  "no committed version is wrong", for a backslash link copied onto an ntfs3 disk in its window). The open question's full text is in
  this file at 15e8c52.
- Q121 (a)'s condition (route B's two ways out run before its clause; chief's decision of 2026-12-17): held, 2026-12-19
  (V-B5, `docs/progress/r0562.md`): both ways put the version before's folder back. For chief to see (a Call to confirm): only way out (1), the NTFS disk mounted
  again without `windows_names`, lets the job go on; way out (2), a disk that takes the name listed first, puts the folder back (V0 reads
  whole, `history` exits 0) but every attempt still stops with the plain line until (1), as the cut batch's own copy is staged on the
  NTFS disk. The clause is written so; V-B2 held, so route A on a pool is prototype R (Task 16), the main session's call.
- Q115, Q117 to Q121 and Q123 (the round after 0.56.1; spec §1, §3, §6, §9, §10 and §12), chief's decisions, Thu 2026-12-17 22:07
  PST (not the user's words; the user may reverse each; a limitation's Approved field says "chief's decision, 2026-12-17"; chief read
  the questions section whole, the short answers of design checks A and B and A's second opinion; the questions' full text is in this
  file at de904b4). Q122 stays open (its line above).
  - Q115 (a): history and restore warn under T-B and under T-C, each by its rule, as §12 writes them (Task 18). Undo words: "leave
    history and restore silent while the daemon refuses with T-B or T-C, with one README line". Chief's note, not a condition: if the
    build's reviews find one more behaviour finding in this part, a fresh agent checks it before another fix round (the agent rules'
    step back), weighing "the commands print the refusal the daemon itself recorded" as one candidate.
  - Q117 (a) for (i), (iii) and (iv): three clauses of the approved first-look entry, in place of chief's earlier "several: T-C naming
    each" (Q105 (a)). Condition for (i): its clause is written from VM probe V-S1-b; where the probe shows more than the question said
    (a wrong read in another version, a refusal, files out of two versions as V-S1-c showed for (ii)), back to chief before it is
    written. (iv)'s one sentence for the sixth text (also remove `current_version` on every disk of the pool) is the main session's
    wording. Undo words: (i) "refuse a pool job whose cut folder has several whole lists and name each"; (iii) "leave a stale
    current_version on the listed disks at the first look"; (iv) "make the sixth text's way out safe in either order".
  - Q117 (ii) (c), the main session's recommendation since V-S1-c: on a pool a whole change list whose folder does not show is kept
    and the job refused with "list every disk of the pool", one branch of Task 1's removal, its own commit. It fixes the wrong result
    V-S1-c showed and keeps the user's "A backup cut in that window is kept as it was made" (2026-12-17); it adds a refusal, which
    chief tells the user as chief's. The entry and the README say plainly that it also refuses where the folder is really gone, and
    how to go on then. Undo words: "on a pool, remove a change list whose folder does not show and make that version again from the
    tree, as 0.56.1 does".
  - Q118 (a), in place of chief's own Q103 (a) plan (the pool record): mergerfs's branch marker, read at every look, nothing stored,
    no printed hint, a folder held by the root filesystem never taken by its marker. Condition: V-A1, V-A2's first half, V-A3 and
    V-A9 (ii) run before the part is built; where one shows what Q119's entry does not say, back to chief. Undo words: "build the
    pool record as planned for a pool's folder branches" (for (b): "also count a folder on a disk that /etc/fstab names without a
    marker").
  - Q119 (a): the known limitation "A pool's folder counts as a disk only with mergerfs's branch marker" as written. Undo words: "do
    not count a marked folder as a disk: a pool of folder branches waits, as on 0.56.1".
  - Q120 (a): the clause in "Vault disks mounted outside fstab". Undo words: "keep a record for a disk mounted outside fstab at a
    job's place on a pool's disk".
  - Q121 (a) for route B: a clause of the approved held-name entry, which says that it widens the user's Q66 (d) stop to a cut's
    put-back. Condition: both ways out run in the first VM session before the clause is written; where one does not put the folder
    back, back to chief. Route A on a pool is the main session's call as a fix: (i), prototype R, if V-B2 holds (chief does not take
    (ii), a wrong result left as a clause); S, if it comes to that, is a new row. Undo words: "build a full skeleton of real folders
    in every version on two-rename vaults".
  - Q123 (a): a link whose text holds a backslash, restored onto an ntfs3 target, is a failure ("not restored: ..."), exit 1, no run
    again offered, as the entry's sibling clauses; the deferred entry "A restore onto an ntfs3 target writes a backslash in a link's
    text as a slash" closes. Undo words: "on a restore onto an ntfs3 target leave such a link out with a warning and exit as for a
    warned entry".
- Q116 (the round after 0.56.1, a second route to Q114's mixed version through a failed removal), withdrawn by the main session on
  2026-12-17 before chief answered: it rested on the main session's ruling R62-2 (several whole lists of a cut folder rolled forward),
  withdrawn as going against the user's "A backup cut in that window is kept as it was made"; the design check of §1 that followed
  leaves no such route (Q117).
- Q7, the upstream report to the f2fs list (a checkpoint inside `symlink(2)` keeps a link with no target), held since the user's
  "Not yet, keep it open" of 2026-11-14: the user's words of Thu 2026-12-17 about 13:18 PST (through chief, on this report and another
  together): "you can mail them. for the kernel list, make sure we conform with their rule." It became row P24; the user sends it
  themselves.
- Q113 and Q114 (the round after 0.56.1; the design check of the recovery path's flushes, Ruling F-SB, its report the git-ignored
  `.superpowers/after-0561/design-check-report.md` of the worktree `.worktrees/r0561`; the questions' full text is in this file at
  a9722f6): both (a). The user's answer, Thu 2026-12-17 13:11 PST (through chief, after chief read the check's report; a tap on the
  card), "Finish, never undo (Recommended)", the option's text as they saw it: "In the round after: a whole change list is always
  placed, whatever the database names. The gate, the stop (a refusal that waits for a person, where 0.56 went on), the flush, two
  printed refusals and five test functions go. A backup cut in that window is kept as it was made (today it is undone and redone from
  the tree at the retry, so a file changed twice loses its first state). Nothing more on a batch. Its price is one new known
  limitation, on a pool only: after such a cut, if the disk holding the list is not in the pool's list when the daemon starts and is
  listed again while the roll-forward runs, the next start places the list over the half-reverted tree, and that version reads as a
  mix, with no line. It needs a cut in a window of milliseconds plus that disk's absence and return; it is written as a clause of the
  approved entry "A disk already out of a pool's list when the daemon first looks is not seen"; not fixed because the daemon cannot see
  a disk it was never shown, and a record of reverted trees would be a guard that a restart loses; revisit when a vault goes back on a
  pool. No vault of yours is on a pool." Built in the round after 0.56.1 (P1's row): Q114's clause is written with that build, its
  Approved line naming this answer; it changes one clause of chief's Q105 (a) and the texts that quote it. The companion (the database's
  record of inner mounts counts only where it names the newest version) and the builder's questions are the main session's calls
  (chief, 2026-12-17).
- Q111, roll out 0.56.1 (P1; branch `r0561`, built and gated): (a). The user's answer, Thu 2026-12-17 13:05 PST (through chief, a
  dialog pick), "Roll out now (Recommended)", the option's text as they saw it: "Merge r0561 into main, back up the rule file, restart
  the live service by its runbook and check its health, then push after the leak check on chief's OK; multiCMD stays at 1.83." The
  question named the gates as the main session's report (not rerun by chief), the three changes for the live jobs, the one more
  checkpoint and about 22 KiB of a batch that only deletes, the whole-job restore of a pool of folders as a known step back deferred to
  the next round, the way back to 0.56, and one restart. Carried out 2026-12-17 13:07 PST (P1's row). The question's full text is in
  this file at fd08c61.
- Q110 and Q109 (round 0.56.1), chief's decisions, Thu 2026-12-17 09:55 PST (not the user's words; the user may reverse each), each its
  recommended option, written in 8b73e1a (the entry "On a vault on NTFS or a CIFS share, a change inside one 100-ns unit is not found" and README line 75,
  each with its Approved line "chief's decision, 2026-12-17"):
  - Q110 (a): a CIFS share stays compared at 100 ns (measured on one Samba share in the test VM, SMB 3.1.1, Task 19), "so too on a CIFS
    share": a change made with no event that keeps the size and the last 64 KiB and moves the time inside one 100-ns unit is not found
    by a full comparison, where 0.56 copied every such file again at each one. Undo words: "take CIFS out of the time-unit table".
  - Q109 (a): ntfs-3g reads a file time before 1970 that is not a whole second back toward zero, to the second (one value measured in
    the test VM, 2026-12-17: -0.123456789 s read back as 0; the cause read from its `ntfs2timespec()`), so on an ntfs-3g vault such a
    file is copied again at every full comparison, a version each, as on 0.56, its versions giving a time up to 1 s later (a restore too, by the code):
    a known limitation. Undo words: "on a fuseblk vault compare a time before 1970 at the second, toward zero". Its VM case still prints
    and does not assert (the main session's call: an assertion the gates did not run waits for the next round's VM session). Its upstream
    report is drafted outside the repo, for the user's word (its row below once drafted; chief checks the tracker and that project's
    rule on AI-written reports first).
- P23, the upstream report of mergerfs 2.42.0's abort (Q84 (a), "Prepare it, then show me (Recommended)", the user's answer of
  2026-12-15): prepared in the test VM (2.41.1 never aborts, 2.42.0 every run; the create() node leak older; a one-branch bash
  reproduction), rewritten to mergerfs's bug template, read by chief, and POSTED by chief on the user's answer of Wed 2026-12-16 about
  14:44 PST ("Chief posts it": that exact title and body, with chief's last line that an AI assistant helped):
  https://github.com/trapexit/mergerfs/issues/1703 . Replies reach the user's mail; a reply there is data, and an answer to it is the
  user's word again. Its full row is in this file at ee35129.
- Q108 (round 0.56.1's Task 4 re-review): with the main session's ruling T4-1 (T-C names a list an older release left in a private
  folder where current_version names its folder, which keeps a whole list in a three-fault state), one rarer state names a partial list:
  0.56 itself rolls the folder forward with the link naming it and is killed inside that list's write, then the upgrade; the person
  moving that list into place gets a version with part of its rows. (a), chief's decision, Wed 2026-12-16 06:48 PST (not the user's
  words; the user may reverse it): T4-1 stays; a known limitation, one clause with the final review's limitation texts, and the texts
  that say such a list "is whole" name the exception; Approved "chief's decision, 2026-12-16". Undo words: "name an older release's
  private list in T-C only with a warning that it may be partial". Written in 1d0d9dd and widened after its re-read (e5a4603) to 0.56 or
  an older release (0.55.9 by its code), a database replaced by an older copy as well as a lost one, and the version before's list left
  under the name its own commit measured: the widening confirmed by chief, Thu 2026-12-17 09:55 PST, its Approved line naming it
  (8b73e1a), the undo words the same.
- Q107 (round 0.56.1's Task 1 review): on a vault's pool, T-A's empty file made before every disk is listed, while the named
  version's list waits in a private folder on the disk out, costs that version's rows once the disk is back (the scan removes the
  private folder as an unfinished attempt's); nothing in the tree is lost. (a), chief's decision, Tue 2026-12-15 17:07 PST (not the
  user's words; the user may reverse it): a known limitation, one bullet under the first-look entry's What stays with Q90 (1)'s
  residue (the empty file shadowing a list at its name, which the spec names and no entry had yet), both Approved "chief's decision,
  2026-12-15". Undo words: "keep a private folder whose list an empty list at its name could stand for".
- The round after 0.56's Call 35, a held backslash name moved to another name holding a backslash (or renamed inside a held backslash
  folder): (a), chief's decision, Tue 2026-12-15 14:59 PST (not the user's words; it reads their answers of that day on Q98 and Q102
  together; the user is told and may reverse it): the newest version holds it under neither name (the source's removal backed up, the
  target left out with its line); one sentence in Q98's entry, README line 76 and a pointer in the held-name entry, each Approved
  "chief's decision, 2026-12-15", written with Task 11a. Undo words: "keep a held backslash name's source when its move's target is
  left out". Calls 36 and 37 seen by chief, told to the user as the main session's calls.
- P2, the 0.54 reader, prune and conversion code removed (the user's pick "Keep it one release", 2026-11-04): released in 0.56
  (2026-12-15), built as round 0.56's Task 2 (59231e2, 2026-12-13: reverberator.py 22,756 to 20,130 lines, 146 tests of 0.54
  removed); a 0.54 vault is refused before any write, its way out naming 0.55.9 (kept: Q95 (a), the user's answer of 2026-12-15).
- Q87, Q81, Q84, Q95, Q97, Q98 and Q102, the user's answers, Tue 2026-12-15 between 13:17 and 13:30 PST (their picks in chief's
  dialogs, after their "anything needs me?"; each the recommended option; the questions' full text is in this file at d4cd650 and, for
  Q95 to Q102, in `specs/2026-12-15-r0561-design.md`), each option's text as they saw it:
  - Q87 (a), roll out 0.56: "Roll out now (Recommended)" = "reverberator merges the round into main, backs up the rule file, installs
    multiCMD 1.83 in the live service's environment (it holds 1.51), restarts the service by its runbook and checks its health, then
    pushes after my leak check." The question named the gates on the final code with the 11 expected reds, the way back run in the
    test VM, and that the later findings are each the same in 0.55.9.
  - Q81 (a), the Python floor: "3.11 and newer (Recommended)" = "As built: 0.56 says it needs Python 3.11 or newer, so no supported
    setup is slowed. A machine with only 3.9 or 3.10 cannot install 0.56. The floor can come down later if multiCMD gets cheaper
    there." Its marks in docs/deps.md and the lessons name this answer.
  - Q84 (a), the mergerfs report: "Prepare it, then show me (Recommended)" = "reverberator runs the script once on mergerfs 2.41.1 in
    its test VM, to say whether 2.42.0 brought the crash (your pick is the OK for unpacking that package there). I then read the whole
    text against private details and show it to you. One issue, the memory find as its own section. Posted only on your yes for that
    exact text." The work is row P23.
  - Q95 (a): "Keep the refusal (Recommended)" = "Nothing changes: a 0.54 vault is refused, its way out naming 0.55.9. The refusal stays
    until a change to the layout check needs it changed, or you say no 0.54 vault is left anywhere." The question quoted their "Keep it
    one release" of 2026-11-04 and said keeping the refusal goes past it.
  - Q97 (a): "README line, no code (Recommended)" = "reverberator's recommendation: the README and the limitation entry say to mount
    ntfs-3g with `-o permissions`; no code, and nothing warns at run time." The question quoted their "Accept: leave it out, warn
    (Recommended)" of 2026-11-09, and the second option was labelled as the one that keeps that pick. Chief's Q101 (a) follows it.
  - Q102 (a): "Leave them out, with the line (Recommended)" = "On an ntfs3 vault every new name holding a backslash is left out with
    its NOT BACKED UP line (for a folder, everything below it). 0.56 backed these up. A version then always reads as it was backed up."
  - Q98 (a): "The job goes on (Recommended)" = "A known limitation: the name's changes are left out with the line; the README says to
    rename or remove such names." The question quoted their Q66 (d) pick of 2026-12-09 and said the recommendation goes against it.
    Chief's note (2026-12-15, 14:59 PST): the dialog's text of this option was shortened and left out the question's "its delete or
    rename out leaves the newest version without it"; chief tells the user so.
- P19, design R's hard-link records on a mergerfs pool that answers a cross-disk link with a symlink (checked in the test VM
  on mergerfs 2.42.0, 2026-11-23; its upstream report, Q26, dropped at the user's word 2026-12-08): released in 0.55.9 (2026-12-09,
  main 0a4281d) as that round's Tasks 19 (the job vault's wait for a symlink mode, 063f89d) and 20 (one WARNING for a move between
  a pool's disks, 303f36a); what it leaves is the known limitation "A symlink mode set on a vault's pool during a backup breaks the
  pool" (Q50 (a)). Its full row is in this file at d7ab3a8. Closed late (2026-12-15): the row was not moved at the release.
- P21, a monitored folder that is itself a mount point goes blind after its disk is mounted again (Q41 (a), chief's decision
  2026-12-07): released in 0.55.9 (2026-12-09, main 0a4281d) as that round's Task 9 (50c7baa..1ef4a0b, its VM tests run in Task
  21). Its full row is in this file at d7ab3a8. Closed late (2026-12-15), as P19.
- Q89, Q90, Q94, Q96, Q99, Q100, Q101, Q103, Q104, Q105 and Q106 (the round after 0.56), chief's decisions, Tue 2026-12-15 (after
  09:42 PST), each its recommended option (not the user's words; the user may reverse each; a limitation's Approved field says
  "chief's decision, 2026-12-15"; each question and its undo words are in `specs/2026-12-15-r0561-design.md`): Q89 (a), T-A refuses
  off a pool too; Q90 (1), no record of a pool's disks across boots; Q94 (a) and Q100 (a), sentences in Q50's entry and README line 62;
  Q96 (a), a known limitation, the coarse filesystems named only once checked; Q99 (a), the two cut routes deferred with a design
  check planned; Q101 (a), the ntfs-3g exception in Q76's entry, worded after Q97; Q103 (a), deferred with the pool record planned,
  README line 78 saying the Q72 (a) wait does not end for a pool of folders; Q104 (a), the wait reads `category.action`, if the
  build's VM session shows mergerfs's shipped settings do not wait; Q105 (a), the fix now, if the build's sweep reads right every
  state the rule read right; Q106 (a), `current_version` read on each listed disk, if VM test 1 holds, else (c). Each condition
  that fails goes back to chief.
- Q105 again and spec Call 13's part for chief (the round after 0.56), chief's decisions, Tue 2026-12-15 (about 10:45 PST; not the
  user's words): Q105 (a2) replaces (a), whose condition failed at the plan's check: the change list written under a temporary name in its
  private folder and renamed after its fsync and the folder's, a design check of that write first, then (a) on it, with its conditions
  (undo words: "defer the change list's write under a temporary name to the round after"); Call 13: the first-look entry's quotes and
  "roll it forward" clauses, "A manifest lost after a cut, on a pool" off a pool and Q75's entry corrected to the round's code (undo
  words: "show me the three corrected limitation entries before they merge").
- Q83, Q85, Q86 and Q88 (round 0.56), chief's decisions, Tue 2026-12-15 04:17 PST, each its recommended option (not the user's words;
  the user may reverse each; a limitation's Approved field says "chief's decision, 2026-12-15"; the questions' full text is in this
  file at bd36835):
  - Q83 (a): the 0555 clause in the Q68 entry and its README line stand. Undo words: "make a daemon not run as root handle a folder
    without owner write".
  - Q85 (a): both states stand under the first-look entry's "What stays", under the user's Q79 (a). Undo words: "add a third
    condition for a pool vault that shows only its link or a hand-made entry".
  - Q86: (1) the retry without owner write stands ("write a line when a refused attribute's retry sets nothing under a daemon not
    run as root"); (2) a held reserved name's move to a name the vault takes, both names kept, stands ("drop the old name when a held
    reserved name moves to a name the vault takes"); (3) the refused undo's clause stands, narrowed to its cut route, the probe of
    that route a part of the round after 0.56 ("probe and fix the refused undo's cut route before 0.56 rolls out"); (4) and (5) the
    marks came out, no limitation added ("show me the removed pool clauses and the inner-pool sentence"); (6) the FIFO, socket and
    device clause stands, and as it extends the user's Q69 (a) its Approved field says chief's decision ("treat a FIFO, a socket and a
    device node's refused attributes apart from files'"). The quoted words undo each.
  - Q88 (a): the kept change list as built. Chief read the dialog the user answered on 2026-12-14: it did not hold the words "small
    file" (its option said "the scan keeps a change list whose folder does not show"), so their pick did not rest on them; chief
    tells them the list's real size. Undo words: "run a design check of the first-look part before any more code there".
- Q82, on a vault on NTFS every full comparison makes a version for every file (round 0.56's VM session, 2026-12-14; the full question in
  this file at ad102d6): (a), deferred to the round after 0.56, the main session's call, 2026-12-14: a deferral needs no asking (RULES,
  "Deferrals don't need asking"), and the fix is planned for the next round; its deferred entry and README line are written in round
  0.56's fix wave, in one NTFS group with R1 and R2 (the final review's). The user may say "fix it now".
- Q76 and Q79 (round 0.56), the user's answers, Mon 2026-12-14 between 14:01 and 14:08 PST (their picks in chief's dialog, each the
  recommended option; the questions' full text is in this file at 6e4df19), each option's text as they saw it:
  - Q76 (a), an extended attribute the vault does not take is left out without a log line: "Known limitation (Recommended)" = "One
    README line: such an attribute is dropped silently. Telling it would need both sides' attributes read after every copy." They were
    told it narrows their pick of 2026-11-09, "Accept: leave it out, warn". Its entry and README line are written in round 0.56's
    Task 26.
  - Q79 (a), a vault on a disk pool at the daemon's first look after a boot: "Two more conditions (Recommended)" = "reverberator's
    recommendation: the scan keeps a change list whose folder does not show; on a pool with no database the check refuses where a
    change list shows and no version folder does. The approved entry names the states that stay." The options beside it: "Remember the
    pool's disks" and "Widen the entry, no code". Built in round 0.56's Task 26.
- Q75, Q77 and Q80 (round 0.56), chief's decisions, Sun 2026-12-13 21:22 PST, each its recommended option (not the user's words; the
  user may reverse each; a known limitation's Approved field says "chief's decision, 2026-12-13"; the questions' full text is in this
  file at 94ffd05):
  - Q75 (a): a disk set read-only by mode alone, on a mergerfs that gives no `user.mergerfs.branches`: a known limitation for such a
    mergerfs and a README line naming the release from which modes are read. Undo words: "make a job wait on any pool whose disks'
    modes cannot be read".
  - Q77 (a): a refused attribute retried within 10 s after its change makes two versions that change nothing, once: a known
    limitation, one clause in the folder entry and the README's retry line (now line 58). Chief told the user it as chief's, as it bears
    on their Q69 (a) and "Build the retry". Undo words: "add a retried-and-refused row value so a refused attribute is tried only once".
  - Q80 (a): take multiCMD 1.80: the floor `multicmd>=1.80`, the pin measured past about 40 s of a command's age, the polling entry a
    known limitation for a command's first seconds; on the user's words of 2026-12-09, "yes as long it is a pure improvement, or within
    the ball park to the previous timing then I am good for multiCMD". Task 23 is free. Undo words: "keep reverberator's multiCMD floor
    at 1.51 and the polling entry deferred".
- Q78, a live job's tree over its size limit kept one version (read 2026-12-12; details in the private notes):
  answered by the user, 2026-12-12 about 22:05 and 22:07 PST (through chief): first "1. maybe use % instead of actual raw size?" on
  "Raise to 160G" (their own edit and restart), then "you can use 20% for both size and inode? 25 even works if want to leave some
  room" (chief's edit at their word): the rule reads `20%,i20%` of the vault's disk (190.77 GiB, 1.96 M inodes), restart 22:08:38;
  the job's next pass (22:09) kept every version, the oldest included, with no ERROR or WARNING.
- The round after 0.55.9's questions (its spec, `specs/2026-12-09-r0560-design.md`, where each is written out at length):
  - The user's answers, Wed 2026-12-09 about 21:50 PST (in chief's tab, on chief's plain-text explanation with the recommended option
    first each time; their words: "take 1 for all reverberator questions here"), each option's text as they saw it:
    - Q64 (a): "The job waits (recommended). Before writing anything it says "waiting" and names the exact setting to change. The
      cost: it also waits on such a pool that happens to work today (the vault never spanned disks) and on a mergerfs too old to
      report its settings."
    - Q66 (d): "A plain line and the stop (recommended). The traceback becomes one line naming the entry and the way out. The job
      stays stopped until you do a manual step: put a disk that accepts the name first in the pool for one backup that records the
      name's delete or rename, then put it back. This is the smallest change and nothing is lost silently. It goes against your Q60
      pick ("the job goes on") for these held names."
    - Q67 (b): "Known limitation (recommended if [Q66] is the stop). Renaming in place would not help, because the renamed name would
      stop the next backup anyway. The deferred fix then does not come."
    - Q69 (a) as the text then stood (the spec before §17's design check): "The same for files (recommended). One retry, then the file
      is left with whatever attributes the vault did take, and the mark advances. One caveat you already accepted for folders: if the
      failed copy also left the mode or owner wrong, the file is still copied again at each comparison." So files get the folder's
      mark and one retry, on the design check's design (the hold gone). The main session's note: the design check (bcdba38, 19:32
      PST, before the answer, but after the text chief read) had changed the recommendation to no retry for files, as cheaper (a
      stored-format change, -1 in file rows; cp -a reports no attribute failure, so a copied file's mark fires only for cp's owner,
      mode or times lines and for an attribute sync's ERROR), not as wrong: the user's pick is built. Reversed by "no retry for files".
    - Q70 (a), with a condition. Their words: "combined? 2ms to 100ms for short commands is not acceptable. but 60s to 60.1s is fine."
      (about 21:30), then, after chief's answer from the spec's §21 (a command's end wakes the pidfd wait at once; only a stop request
      and a timeout can be up to 0.1 s late): "yes as long it is a pure improvement, or within the ball park to the previous timing
      then I am good for multiCMD." So the multiCMD patch carries a measured test that a short command's return is no slower than on
      multiCMD 1.51, and takes the untimed wait if multiCMD's source allows it. Another session builds it (chief's order of work), with
      its own review and chief's push OK; this round raises its floor and pin once the release exists (§21), and until then that part
      stays deferred.
    - Q72 (a): "The whole job waits (recommended). It says "waiting" and names the pool and disk; nothing in that job's tree is backed
      up meanwhile. The wait ends when the disk is listed again, or when you remount the inner pool without it, which then records its
      files as deleted. Fewest parts."
  - Chief's decisions, Wed 2026-12-09 20:40 PST (not the user's words; the user is told and may reverse them), each the recommended
    option; a known limitation's Approved field says "chief's decision, 2026-12-09":
    - Q65 (a): one known-limitation entry for all three places. Reversed by "read ntfs3's windows_names option on a pool".
    - Q68 (a): a known limitation widened to the probes, and the README line "run reverberator as root". Reversed by "a design round
      for a daemon not run as root".
    - Q73 (a), only if the VM sweep still shows the abort after the per-disk rename: a known limitation until mergerfs fixes it; the
      upstream report stays a draft for the user's word. Reversed by "keep the mergerfs abort a deferral". Not needed (round 0.56's VM
      session, 2026-12-13: the cut at the hand-over's tree rename with an outside look made no abort in 4,800 runs on 0.55.9 or the
      branch, 0 wrong); the entry "The scan's repairs still move or remove folder names behind a mergerfs pool" is closed (f80778e).
    - Q74 (a): the hold is released for a folder whose place in the version holds a file or link. Reversed by "keep the hold for a
      folder whose place holds a file". §17's design check carries it out and goes one step further, for chief: no hold is left at all,
      and such a folder loses its rows and is made again at the next comparison.
  - Chief's correction of the same day (the spec's Q74 once said the user had said the undo words of chief's 2026-12-09 decision on
    round 0.55.9's clauses; they had not, and that decision stands): already made in the spec at 8110cac; every other use of those
    words is as the undo words.
- Q62, roll out 0.55.9 (P1; branch `r0559`, built and gated): (a), roll out: merge `r0559` into main, back up the rule file, restart
  the live backup service by the runbook, health check; then the push after a healthy restart, with chief's OK after the scrub. The
  user's answer, Wed 2026-12-09 12:08 PST (through chief, a dialog pick), "Roll out (Recommended)", the option's text as they saw it:
  "It merges into main, backs up the rule file, restarts the live backup service itself (your allow rule of 2026-12-06) and runs its
  health check; then the push on chief's OK after the leak check. None of your vaults is on a pool or NTFS, where most of the round's
  new behaviour lives." The question named the main session's own calls (C-x, C-aa, C-ab2, C-ac and the record's other API and
  behaviour changes).
- Q63, a held name past a pool's fallen name limit, its delete backed up (round 0.55.9's call C-ah, from its final review): (a), as
  built: the delete and a move from it to a name the rules accept are backed up; Q56 (a)'s "kept as it is" holds for every other
  write. The user's answer, Wed 2026-12-09 12:08 PST (through chief, a dialog pick), "As built (Recommended)", the option's text as
  they saw it: "reverberator's and chief's recommendation: the delete and the move to an accepted name are backed up; the limitation
  you approved stays for everything else. Built, tested and through the gates. One case stays deferred to the next round: a held name
  moved to another refused name is in the newest version under neither name (the version before keeps it)." It narrows their Q56 (a)
  (2026-12-07) for the delete and a move's source.
- Q61, on a vault's mergerfs pool, a disk of a filesystem not known to refuse names that are not UTF-8, which does refuse them (round
  0.55.9, Q60's build, 2026-12-08: Q60's answer is built on a pool by the disks' filesystem types, read from the mount table with no
  write on any disk; a name whose bytes are not UTF-8 is left out on a pool with an ntfs3 or ntfs-3g disk, both run in the test VM; a
  disk of another type that refuses such names is not recognised, and a write of such a name landing on it fails the attempt at every
  backup until the name is renamed, as before 0.55.9): (a), a known limitation, one clause in "A symlink or a path the vault can't hold
  is left out" and README line 23; revisit when such a disk is in a vault's pool. The user's answer, Wed 2026-12-09 about 00:46 PST
  (through chief, a dialog pick), "Known limitation (Recommended)", the option as they saw it: "One clause in the limitations entry and
  README; the disk's type joins the list once such a disk is in a pool and measured. Pools of ext4, XFS, f2fs or btrfs keep backing such
  names up as 0.55.8 does." The question quoted their Q60 answer (2026-12-08), which it narrows for that disk only, and "Support pools
  with a limitation" (2026-11-04). Written with round 0.55.9's minor fix round (P1's row).
- Q60, a name the vault's filesystem cannot encode (round 0.55.9's VM session, 2026-12-08: on an NTFS vault a name of bytes that
  are not UTF-8 is refused, ntfs3 with EINVAL, ntfs-3g with EILSEQ, and failed the job's attempt at every backup until renamed): (a).
  The user's answer, Tue 2026-12-08 (through chief, a dialog pick), "Leave it out, warn (Recommended)", the option's text as they saw it:
  "such a name is left out with its NOT BACKED UP line (the vault's filesystem cannot store the name) and the job goes on. Built in
  0.55.9's last fix wave if it still fits, otherwise in the next round."; offered with their pick of 2026-11-09, "Accept: leave it out,
  warn (Recommended)", and with chief's check that no vault of theirs is on NTFS. Built in round 0.55.9 (P1's row).
- Q43, Q48, Q55 and Q56, the user's answers, Mon 2026-12-07 about 15:20 to 15:25 PST (their picks in chief's dialogs, each the
  recommended option, each question carrying the revised text of b63e342 in short, with chief's check that no vault of theirs is on
  such a filesystem or on a pool):
  - Q48, a name a UTF-16 vault holds past the 255 bytes it reports: (a), "Ask the vault first (Recommended)": off a pool the daemon
    briefly makes a file of that name in a probe folder in the vault's staging folder and removes it; refused means left out with
    its line, created means backed up as on 0.55.8; only such long names are probed (built in round 0.55.9's Task 2).
  - Q55, a vault that reports a longer name limit than it takes (a FUSE vault reporting 0 or more; exFAT and vfat cannot be vaults):
    (a), "Ask there too (Recommended)": the same probe; a refused name is left out with its NOT BACKED UP line and the job goes on.
  - Q56, a pool whose name limit falls: (a), "Known limitation (Recommended)": a clause in the entry and the README; the held name is
    kept as it is and named at each batch (the question said a write that makes such a name anew on the short disk can stop the
    job's backups until it is renamed or removed).
  - Q43, the three narrow cases P20 leaves: (a), "Known limitation (Recommended)": the three cases written into the entry as a "Not
    seen" field; nothing is built (written with round 0.55.9's docs).
- Q41, Q42, Q44, Q47, Q49 to Q54 and Q57 to Q59, each decided on its recommended option (a): chief's decisions, 2026-12-07 (each
  written out in full in this file at cd85a04). Their entries are written with round 0.55.9's build, approved "chief's decision,
  2026-12-07".
  - Q41: a monitored folder that is itself a mount point goes blind after its disk is unmounted and mounted again: fixed in round
    0.55.9 (row P21; the question had named 0.55.8, released without it); Q38's entry keeps only the empty version a long unmount
    records. Reversed by "make the blind mount point a known limitation".
  - Q42: the four approved entries (Q35's two clauses, Q38's, "Kernels before 6.8 and the pool check") each gain their clause.
    Reversed by "leave the four clauses out".
  - Q44: P3's full read of a moved file before its link, on a vault kept on the tree's own cloning filesystem: a known limitation,
    one sentence in "A folder or file moved into a new folder is copied where it cannot be linked" and in the README. Reversed by
    "skip the read where the extents are shared".
  - Q47: a file restore killed, or cut by a power cut, during its copy leaves its hidden partial file: a known limitation, with
    README line 70 as its line. Reversed by "build the lock for a killed file restore".
  - Q49: a held folder moved back whose listed names all drop out still makes a version: a clause widening "A batch whose only
    changes are left out can still commit a version". Reversed by "let the check read on into the folder".
  - Q50: a symlink mode set on a vault's pool during a batch: a known limitation, with the way out in the README; option (c) is
    built when a mergerfs release fixes the abort. Reversed by "check the pool's options at every sync".
  - Q51: (i) a clause in "Kernels before 6.8 and the pool check"; (ii) a new known limitation, "A disk already out of a pool's list
    when the daemon first looks is not seen". Reversed by "keep the pool's disk list across boots".
  - Q52: "A power cut right after a backup hides its version until the next start" widened to a vault on a pool. Reversed by
    "flush every disk again once the pool is whole".
  - Q53: "A paused inner mount or an unwatched folder holds the matched time" gains its clause. Reversed by "look at unwatched
    folders every minute".
  - Q54: "A top folder's record that cannot be written twice in a row makes a version that changes nothing", a known limitation.
    Reversed by "fail every attempt until the top folder's record is written".
  - Q57: `docs/lessons-full.md` may pass 80 KB (it is looked up by date and name, never read whole); the 80 KB mark stays for
    `docs/lessons.md`. On the user's words of 2026-11-30 about another project's lessons file, "yes let it pass 80kb." Reversed
    by "split lessons-full.md by date".
  - Q58: Q49's clause also covers a held folder moved out and back, unchanged, holding a readable name (found by the spec's third
    re-read; Q49 as decided named only such a folder whose listed names all drop out): (a), chief's decision, 2026-12-07.
    Reversed by "let the check read on into the folder", as Q49 is.
  - Q59: the backuper's look before every batch skips a path at or under a mount point inside the monitored folder (known from the
    batch's mount table, nothing asked of the path), so a mount there that stops answering stalls no batch that would not stall
    on 0.55.8; such a path waits for a full comparison or its mount's return, as on 0.55.8: (a), chief's decision, 2026-12-07.
    Reversed by "look again at unreadable paths on inner mounts too".
- Round 0.55.6's parts, released in 0.55.6 (2026-11-26), each built and reviewed on branch `r0556` (the record:
  `docs/progress/r0556.md`):
  - P4 to P6, the backuper's dead branch, the lost-manifest branch of `drop_untracked_deletes(newest_path=)` and
    `remove_pending_file()`: removed (Task 3, 926e963), with the unreachable rebuild before `hand_over()` in the round's
    cleanup. Their basis: "simpler and smarter is better" (2026-11-03).
  - P10 to P13, round 22's four first-design parts: the walk without recursion (Task 5, c8eb142), no link followed that
    replaced a folder mid-walk (Task 6, 3869779, f255db9), the walk's catch narrowed to OSError (Task 7, b509e24,
    a2d3a28), "Event name not found" at DEBUG (Task 4, 4670ea0). The user's pick 2026-11-14, "Carry all four
    (Recommended)".
  - P14, spec text behind the code: corrected (Task 17, 8c127fd, d2070f3).
  - P15, every test's layer marker: one layer each, checked at collection (Task 1, 71e4e42..1b5febe).
  - P16, a folder whose own metadata copy failed: the healing check (Task 2, 2dc2fd0..8aed9ab; its results were Q15)
    and the one retry (Task 18, 4652c40, eedbabd); what still repeats is accepted (Q18). The user's picks 2026-11-03,
    2026-11-17 and 2026-11-26.
  - P17, the names-chains spec's four notes: three notes and note 3's microsecond window Not an issue (the round's spec,
    section 17); two restores at once into one NFS folder a known limitation (Q14, the user's pick 2026-11-15).
  - P18, lines for the shared lessons file: written in `docs/lessons.md` and in the shared file's own repo, where they
    stay (the user's pick 2026-11-26, through chief, "The session's own call (Recommended)", for who decides a new
    shared line).
- P20, a disk with a longer mount path joining a vault's pool: the job stops before it writes (Q39 (a)): released in 0.55.8
  (2026-12-06; built on branch `q39`, merged b4d030d). Behind it: the user's answer 2026-12-05 (through chief), "do the
  recommended option". Q43 asks about three narrow cases it does not cover.
- P22, the pool repair renames a hand-over's skeleton in on each disk (found by P3's Task 7 pool sweep): released in 0.55.8
  (2026-12-06; bdf856e..84a249b; the main session's call, a fix at its source).
- Q46, roll out 0.55.8 (P3, P20, P22; branch `r0558`): (a), one restart: main fast-forwarded to `r0558` (2026-12-06 22:02 PST, the rule
  file backed up first), so the user's one restart brings 0.55.8 live with 0.55.7's changes; 0.55.7 never runs alone, which narrows
  Q40's answer; then the health check, the scrub of the new commits, the push on chief's OK, and the cold figure (P3's row). The
  user's answer 2026-12-06 about 21:58 PST (through chief, a dialog pick), "One restart, 0.55.8 (Recommended)", offered with their
  "do the recommended option" of 2026-12-05 quoted. The main session's calls the question listed (P22 built in the round with its
  empty-folder case; a batch's names for any batch that deletes; the narrowed "A move into its own old place can be copied whole"; the
  pool manifest entry's run text; Q25 (a)'s widening; the measured cost of a linked move; "Reused 1 files"; the version number) stand.
- Q45, a move into its own old place when a batch is taken between its renames (round 0.55.8, P3's Task 5: the batch can copy
  the entry whole with either warning, or rename it; the result is right): (a), the approved entry "A move into its own old place
  can be copied whole" and README's lines 19 and 45 widened by that clause, a known limitation, its "Revisit when" kept; chief's
  decision, 2026-12-06. Reversed by "leave the batch-between-renames clause out".
- Q40, roll out 0.55.7 (P1): (a), roll out now by the runbook: merge into main, back up the rule file, restart the live backup
  service, health check; then the push after a healthy restart, with chief's OK after the scrub check. The user's answer
  2026-12-05 21:56 PST (through chief, to a text listing Q40 and Q39 with the recommended option first), "do the recommended
  option".
- Q39, a disk with a longer mount path joining a vault's pool (round 0.55.7, spec 1; the full question in this file at 56560ac):
  (a), the job stops before it writes while its newest version holds such an entry, with a known limitation and a README line;
  built as its own change after the roll-out (P20). The user's answer 2026-12-05 21:56 PST (through chief), "do the recommended
  option"; the question quoted "Support pools with a limitation" (2026-11-04).
- Q33 to Q36 and Q38, round 0.55.7's questions on rare restore and pool shapes (its Task 15 and final review; each written out in
  full in this file at 56560ac), each decided on its recommended option (a), a known limitation: chief's decisions, 2026-12-05. Their
  entries are written before the merge, approved "chief's decision, 2026-12-05".
  - Q33: a mount over a restore's target folder, or over a folder inside the restored tree, made and undone within the moments
    between a batch's renames and its look (or around the target's own metadata write) is not seen: one entry and a README clause.
    Reversed by "look at the target after every entry".
  - Q34: on a kernel before 6.8, a disk unmounted lazily during a restore can go unseen: one clause in the approved entry "Kernels
    before 6.8 and the pool check". Reversed by "read mountinfo's id too".
  - Q35: Q23's entry and its README line widened to a disk mounted at a disk the pool lists, or over the restore's folder on it, and
    unmounted again between two looks. Reversed by "check every restored entry".
  - Q36: a restore by a user other than root on a mergerfs pool that cannot sync its folder's place on one of the pool's disks says
    done, with its warning: one entry and one README line. Reversed by "fail a restore that cannot sync".
  - Q38: a monitored folder that is a pool's mount point mounted outside fstab, with an N/A signature, left unmounted past the job's
    first retry: the approved entry "Vault disks mounted outside fstab" widened by one clause. Reversed by "refuse a monitored mount
    point outside fstab".
- Q37, the owner and time of a user's link written again after a power cut left it with no text (Task 16): withdrawn by the main
  session, 2026-12-05, Not an issue once Task 16's second fix round landed (7a39b23): only a start's own put-back writes a link at its place
  in a version (every other link is written under a staging or temporary name and renamed in), so a link with no text there is a forward
  link, and it is written again as one, owner and time included. The rule that gave the row's own text, and with it the wrong owner and
  time, is gone. The user had not answered it.
- Q28 to Q32, the questions round 0.55.7's build raised, each decided on its recommended option (a), a known limitation: chief's
  decisions, 2026-12-01. The plan's Task 18 writes their entries, approved "chief's decision, 2026-12-01".
  - Q28: a folder deleted and made again while a walk passes a run of failed opens in its parent is judged present (a false
    `Error scanning ... [Errno 2]`, a watch missed until the folder's own event; it heals, no row lost). Reversed by "open such a folder
    once more at the judgement".
  - Q29: the entry "A symlink or a path the vault can't hold is left out" (2026-11-09) widened: a growth that leaves out an entry
    beside one already past the limit fails every attempt until the vault's path is short enough again, and removing such an entry by
    hand does not reliably let the job go on. Reversed by "keep the leave-out candidate whole beside an entry already past".
  - Q30: a job vault path past about 474 bytes fails every backup at the vault database's open (SQLite's path limit): a README
    line and an entry; the failure line naming the limit is deferred to the round after 0.55.7. Reversed by "move the database to a
    short path".
  - Q31: one sentence in the entry "A top folder with more than about 2.9 KiB of extended attributes keeps them out of its
    record" (2026-11-22): a change of those attributes alone makes no version. Reversed by "keep a digest of the attributes".
  - Q32: a touch of the top folder made after a batch took its events and before its look, in a batch with no event of the top
    folder, is kept in that version and named by none. Reversed by "name the top folder on its own event".
- Q26, a report to mergerfs (P19: with a path-preserving create policy and a symlink mode of `link-exdev` or
  `rename-exdev`, mergerfs 2.42.0 aborts on a link or a rename across its disks, `ugid.hpp:87: Assertion 'newuid_ !=
  FUSE_INVALID_UIDGID' failed`): (a), post it. The user's pick 2026-11-26 (through chief), "Post it (Recommended)": the
  user posts the draft from their own account when they like; just before, the agent checks mergerfs's tracker for the
  assertion text and whether a release after 2.42.0 fixed it. The draft stays ready outside the repo (the git-ignored
  `.superpowers/p19/mergerfs-report-draft.md` of the worktree; kept elsewhere if the worktree goes). Dropped at the user's
  word, Tue 2026-12-08 13:57 (through chief, "Drop it (Recommended)"): mergerfs's master branch holds the fix since 2026-10-28
  (its commit "fix: preserve source ownership in EXDEV symlink fallbacks", read by chief from the commits, not run), not yet
  in a release (2.42.0 is the latest); the job vault's wait (round 0.55.9's Task 19) stays until a release after 2.42.0.
- Q18, a folder whose metadata copy fails every time, beyond its extended attributes (P16 step 2, Task 18: when the
  failed copy leaves the folder's mode, owner or mtime different, every later comparison that meets it copies it again
  and makes a version that changes nothing, with its ERROR line, as 0.55.5 does): (a), accept it as built, a known
  limitation; the entry "A folder whose extended attributes alone fail to copy keeps the wrong ones" says so. The
  user's pick 2026-11-26 (through chief), "Accept it as built (Recommended)", narrowing "then left" (2026-11-17) for the
  mode, owner and time cases.
- Q24, whether to build the no-copy move (P3; its spec's questions, `specs/2026-11-23-no-copy-move-design.md`): (a),
  build it, as its own round after 0.55.7, by the spec and plan as written (a file under a folder the batch copies is
  hard-linked from the version before when the batch deleted an entry of the same name and the file at the same place
  below it is the same; every copy the names do not reach stays a copy). The user's pick 2026-11-26 (01:02 PST, through
  chief), "Build it (Recommended)", offered with the design study's finding that it is not urgent on the live host.
- Q19, roll out 0.55.6 (P1): (a), roll out now by the runbook. The user's pick 2026-11-26 (00:57 PST, through chief),
  "Roll out now (Recommended)": merge into main, back up the rule file, restart the live backup service, health check;
  then the push after a healthy restart, with chief's OK.
- Q27, a vault on a mergerfs pool whose create policy is path-preserving (P19, result 1: a move between its disks is
  deleted and copied, the moved bytes stored twice until the version before is pruned, with an ERROR and its traceback
  for each move; every version right): (a), chief's decision, 2026-11-24. The approved entry "A copy made where the vault
  refused a hard link" is widened to such moves, with a README clause, and the round after 0.55.7 logs each one as the
  WARNING "Not renaming ...; copying it instead", with no traceback (the deferred entry "A move between a pool's disks
  logs an ERROR with a traceback"). It keeps "Support pools with a limitation" (2026-11-04). Reversed by "refuse
  path-preserving pools": the pool check would then wait on such a pool, naming `category.create`.
- Q25, the size estimate and a file the no-copy move will link (P3): (a), chief's decision, 2026-11-24, applying only if
  the user picks (a) on Q24, which they did on 2026-11-26: the estimate charges nothing for a file the copy step will find, and
  the approved entry "Size estimates leave out a version's own small blocks" is widened to the overshoot when such a file
  is copied after all (its bytes or extended attributes differ or it changed after the estimate looked; its delete
  removes nothing there; the second of two new files matching one removed file; a failed link, look or read), written
  with P3's build. Reversed by "charge every copy as today".
- Q20 to Q23, round 0.55.7's questions (`specs/2026-11-22-r0557-design.md`, where each is written out at length), each
  decided on its recommended option, the one the spec and plan build: chief's decisions, 2026-11-22. A known limitation's
  approved field says "chief's decision, 2026-11-22"; the plan's Task 18 says what a reversal by the user changes.
  - Q20, a top folder with more than about 2.9 KiB of its own extended attributes on an ext4 or f2fs vault keeps them out of
    its record (a whole-job restore gives it none): (a), a known limitation; such top folders are rare (ACLs and security
    labels take tens of bytes). Reversed by "store them raw".
  - Q21, the wait after a restart for a disk taken out of its pool: (a), the record kept in the state folder too, and
    "Kernels before 6.8 and the pool check" widened. (b) would leave a wrong result in a backup; (a)'s block is loud and a
    remount undoes it, so the README line and the log line say how to let a disk go on purpose. Reversed by "a restart lets
    the disk go".
  - Q22, an entry whose path grows past the 4,095-byte limit: (a), left out before it grows, with its NOT BACKED UP line,
    under the user's pick "Accept: leave it out, warn (Recommended)" (2026-11-09). Reversed by "keep it through folder
    handles".
  - Q23, a disk that joins a pool and leaves it within one batch of a restore's copies: (a), a known limitation (it needs an
    operator to add and remove a disk within one batch of a restore they run). Reversed by "check every restored entry".
- Q15, a folder whose own metadata copy failed (P16, step 2; the healing check's 40 results, Task 2, asked in 5bad9b5):
  setgid is mended at the next full comparison, but a default ACL the folder inherited and its own extended attributes
  usually stay wrong until the folder's own metadata changes. (a), build plan Task 18: the failed folder's row is
  marked, so the next comparison that meets it copies its metadata again, once. The user's answer 2026-11-17 (dialog of
  13:40 to 13:53 PST, through chief), "Build the retry (Recommended)", shown their 2026-11-03 ruling "Not an issue,
  check healing (Recommended)" and that the retry goes beyond it on the check's evidence.
- Q17, f2fs's background GC on the vault disks (P7, readings B and D: after each large batch the busiest vault disk kept
  writing about five hours, the GC rewriting sections still about 94% valid, 4.5 of its 13.1 GiB a day): (a), turn it
  off on the four vault disks only, by fstab and a remount; the other pool members keep it. The user's answer
  2026-11-17 (about 00:05 PST, through chief), "Off on vault disks (Recommended)". P7 says how it is carried out (with
  `nogc_merge`, which kernel v7.0 needs for it to take) and what its next reading should show.
- Q16, the busiest job makes one version a day (P7, reading A: its minimum interval is a quiet time and its tree is
  never quiet for an hour now, so each batch comes at the one-day maximum): (a), keep the rule, one version a day and
  five days of history at Keep 5, no change to the live rule file. The user's pick 2026-11-15 (about 19:12 PST, through
  chief), "Keep the rule (Recommended)".
- Q10, D3 on a pool: (a), widen "A manifest lost in the same cut as a split on a pool" (now "A manifest lost after a cut, on a
  pool") to the cut copy kept over a lost manifest on a pool. Chief's decision, 2026-11-15, on the user's words "Support pools with a limitation" (2026-11-04);
  no vault is on a pool. The entry's approved field says "chief's decision, 2026-11-15".
- Q11, what the length rule leaves out: (a), widen "A symlink the vault's filesystem can't hold is left out" (now "A symlink or a path the vault
  can't hold is left out") to every entry kind, and keep the temporary name. Chief's decision, 2026-11-15, on the user's pick "Accept: leave it out, warn
  (Recommended)" (2026-11-09) for the same case in a symlink; no option keeps such entries, and (b) bought about 34 bytes
  of path for a second name form read for good. The entry says it drops the shorter name that "Fixes round
  (Recommended)" (2026-11-14) had planned; its approved field says "chief's decision, 2026-11-15".
- Q12, an xattr change made while down in a folder renamed during the start's walk: (a), a known limitation. Chief's
  decision, 2026-11-15, on the user's words on a rare case, "if unable to do this cleanly I think it also make sense to
  put as limitations" (2026-10-26): both fixes add a walk, or a part with its own state, for a three-way coincidence. The
  entry's approved field says "chief's decision, 2026-11-15".
- Q9, a file whose read fails only before its last 64 KiB (D1's rest): (a), a known limitation; the round still fixes
  the tail half. The user's pick 2026-11-15 (about 01:37 PST, through chief), "Known limitation (Recommended)", shown
  that it leaves a wrong result the rules call always worth fixing and that "Fixes round (Recommended)" (2026-11-14)
  had put the fix in the round. Revisit when one file's UNREADABLE alert repeats at full comparisons and `history`
  shows a new version each time.
- Q13, a name CIFS or sshfs lists but cannot look up, in a batch's scopes (D13's scope half): (a), a known limitation,
  with the watcher's half and the whole-tree walk built. The user's pick 2026-11-15 (through chief), "Known limitation
  (Recommended)", shown that "Fixes round (Recommended)" had it in the round. Revisit when a job monitors a CIFS or
  sshfs mount.
- Q14, two restores at once into one NFS folder (P17's one case left): (a), a known limitation with one README line.
  The user's pick 2026-11-15 (through chief), "Known limitation (Recommended)". Revisit when restores into an NFS
  folder are run side by side.
- `mv q a; rm a` (the round 13 spec, left "for the user"): Not an issue, the user's pick 2026-11-14, "Not an issue
  (Recommended)": the check after every batch removes the old file; the test comment says so.
- P9, one pass over the watches per folder move by an index of paths: not an agreed part (the user's pick 2026-11-10,
  "Keep the full check (Recommended)"); moved to the candidates on 2026-11-14.
- Q8, rule columns 14 and 15 (Chain Length, Copy threads), asked for on 2026-10-27 and 2026-11-04 and inert since
  0.55: kept accepted and ignored, as the README says, the user's pick 2026-11-14, "Keep them ignored (Recommended)".
- Q5, three of round 22's costs above 0.55.1 (move-outs +7 to 8%, a folder moved out for good 0.3 to 0.7 ms, the
  move-out peak 11.77 MiB against 0.89): accepted, the user's pick 2026-11-14, "Accept them (Recommended)".
- Q6, 0.55.5's calls to confirm (RF2-1 Not an issue; the behaviour changes with no pick of their own; docs text beyond
  the approved wording): kept as built, the user's pick 2026-11-14, "Keep them all (Recommended)".
- Q3 and Q4 became rows P17 and P18 (2026-11-14): work for round 0.55.6, not questions for the user.

Releases, newest first (the spec and plan of each are in `docs/superpowers/`):
- 0.56.6, 2026-12-26 (main ff57267 at the roll-out): the first, small part of the round after 0.56.5. What one disk of a mergerfs pool cannot list is not taken for deleted, in a comparison, in the watcher, in `history` and in `restore`; names a share refuses are left out and the rest is backed up; a job over its size limit says so; a folder deleted whole is recorded in one step. Record: `docs/progress/r0567.md`.
- 0.56.5, 2026-12-25 (main cd2b5c0 at the roll-out): the round after 0.56.4. Names that differ in case alone lose nothing on a vault that takes them for one; each version is read by the path its job went by then; a folder that changes while it is backed up is backed up right; a size limit that cannot be read sets no limit and says so; the newest version's folders are read once a start; the crash tests' instruments tell the truth again. Record: `docs/progress/r0566.md`.
- 0.56.4, 2026-12-24 (the gates on 24b6a6b's code; main ce526b2 at the roll-out, docs and one test after it): the round after 0.56.3. A large batch takes a fraction of the memory (a first version of 300,000 files peaks at 65 MiB in place of 473); a stop is heard within 3 seconds while a backup runs; a restore onto a pool keeps the files of a disk that is mounted back meanwhile; files
  missing from the newest version are told and copied again; each refusal of the scan says what to do; new vaults and a new log folder are closed to other users. Record: `docs/progress/r0565.md`.
- 0.56.3, 2026-12-23 (the gates on 29494c5's code; main 87d1b6c at the roll-out, docs and one test after it): the round after 0.56.2. A restore onto a mergerfs pool gives each folder its owner and mode on each disk itself, refuses before it changes anything where files would land under a disk that is not mounted, where a move aside could leave a part behind or where another user could change what
  it writes, each with its way out, and names in its marker the disks it began on; a sparse file counts what it takes against the size limit; the newest version's folder removed by hand is noticed and its files copied again; a cut backup's removed folder on a pool is told; the scan's older refusals name their private folders. Record: `docs/progress/r0563.md`.
- 0.56.2, 2026-12-21 (the gates on e878ff9's code, run twice; main c5d1a4c at the roll-out, docs only after e878ff9): the round after
  0.56.1, from its spec's sections and the entries 0.56.1 deferred: a commit cut while its change list is placed finished, never
  undone, whatever the database names (Q113 (a), Q114 (a)); a prune cut after its rename finished by the next scan; history and
  restore warning of a whole list that waits and of such a prune, and repeating the daemon's last refusal of the vault; a writing lock
  per job; on a pool, a vault started over by hand losing `current_version` on each disk, `restore --in-place` asking the target's
  pool before its move aside, a folder branch counted as its disk by mergerfs's marker, and a folder taken into the version before
  renamed inside staging first; on ntfs3, the driver's own attributes left out and a restored link read back; its record
  `docs/progress/r0562.md`.
- 0.56.1, 2026-12-17 (the gates on 9a8071e's code; main fd08c61 at the roll-out, reverberator.py changed after 9a8071e in docstrings
  and comments only): the round after 0.56, from its spec's sections and the entries 0.56 deferred: a commit cut part way finished by
  its change list's exact name, the list written under a temporary name, `current_version` read on each listed disk of a pool, history
  and restore warning while a cut backup stands, a vault time compared at the vault's unit, backslash names on ntfs3, the job vault's
  wait reading a pool's action policies; its record `docs/progress/r0561.md`.
- 0.56, 2026-12-15 (code bd36835; main 6fb57e5 at the roll-out): P2, the 0.54 code removed, and the seventeen entries 0.55.9
  deferred, with multiCMD 1.83 and Python 3.11 or newer; its record `docs/progress/r0560.md`.
- 0.55.9, 2026-12-09 (68ffb80; main 0a4281d at the roll-out, pushed): the thirteen entries 0.55.7 deferred, P19's two fixes and P21,
  Q60's names the vault cannot encode, and the pool's once-only names; its record `docs/progress/r0559.md`.
- 0.55.8, 2026-12-06 (128b2de; main 16310f3 at the roll-out, pushed): P3, the no-copy move into a new folder, with P20 and P22;
  rolled out with 0.55.7's changes in one restart (0.55.7 never ran alone, Q46 (a)).
- 0.55.7, built 2026-12-05 (dba36a9): the fourteen entries 0.55.6 deferred; released inside 0.55.8.
- 0.55.6, 2026-11-26 (e166baa; main f055908 at the roll-out, pushed at 3a32c0b): the fixes round, fifteen deferred entries and P4 to P6, P10 to
  P18.
- 0.55.5, 2026-11-14 (9fcbcfa; main 720e518): four deferred fixes and the lightness round.
- 0.55.4, 2026-11-11 (60baf6a): round 22's step back, the watcher's always-probed move.
- 0.55.3, 2026-11-10 (9bbb0f8): the flush round, syncs through handles opened before the writes.
- 0.55.2, 2026-11-09 (bca4b9c): the restore sync, the XFS size estimate, refused long links.
- 0.55.1, 2026-11-07: watcher fixes; the no-copy move dropped ("Drop the feature (Recommended)", 2026-11-07).
- 0.55, 2026-11-06: design R with pools P2 (round 20).
- 0.54.2, 2026-11-05 (b4baf1f): the watcher's take fixes.
- 0.54.1, 2026-11-04 (c6d5b95): backups wait for restores.
- 0.54, 2026-11-04 (eb5f786): folder times kept in every version.
- 0.50 to 0.53, 2026-11-03: rounds 14 to 17 (copy and prune threads, pool power-loss prune); no spec files.
- 0.49 (922413d), 0.48 (cb6ccb3), 0.47 (99a95a1), 0.46 (e7f9c74): rounds 13, 12, 11, 10.
- 0.45 pool disks, 0.44 user links, 0.43 batch replay, 0.42 whole output, 0.41 whole log lines, 0.40 names and chains,
  0.39 status, history and restore, 0.38 reliability, 0.37 skip list; the crash-safety round and the full test suite
  before them.
