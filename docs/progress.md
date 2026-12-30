# Progress

The open work on reverberator: every part of an agreed design, release plan or roadmap that is not finished, one row
each. Read this file whole when a session starts, after every compaction, clear or restart, and before saying how far
the work is or that nothing is left. A row changes in the commit that changes its work, and leaves the open list only as
done (with its commit or release) or as dropped (with the user's words and the date). History and reasoning live in the
specs, plans and commit messages, not here.

## The goal, in the user's words

- 2026-11-03: "I want this to be as light and as fast as possible... cause it is an backup solution, so it is designed
  to always in run the background. so every little bit will sum up to a lot over days month years."
- 2026-11-03: "simpler and smarter is better"
- 2026-11-04: "one of the core for reverberator is reuse existing linux features and easy browse / restore. we can
  introduce more efficient methods if that reduces usage for users that do not need to manually browse the folders and
  do not need to able to copy out entire versions from the backup store"

## Standing decisions

The user's rulings on how the project is worked, as opposed to what gets built. A line changes only on the user's word.
- Questions go to the user through the question tool, with choices: "why are you not asking me questions via the
  tool?" (2026-10-18).
- While the user is away, work goes on and questions wait for their return: "good night. please continue working and
  ask me questions when I am back" (2026-11-04); "keep working until I ask you for questions thanks." (2026-11-07).
- Work happens in a worktree, never in the checkout the live service runs from: "Separate worktree (Recommended)"
  (2026-10-18).
- Each release is merged and rolled out on the user's pick for it; the agent restarts the live service by the runbook
  (rule-file backup, restart, health check): "I restart it with the runbook (Recommended)" (2026-10-23), the latest
  "Roll out now (Recommended)" (2026-11-14). Twice the pick let a release roll out when green without waiting
  ("Merge, restart, then push (Recommended)", 2026-11-07, for 0.55.1; "Roll it out when green", 2026-11-10, for the
  flush round).
- The repo is public: no private hosts, paths, job names or disk details in tracked files or commit messages, and a
  scrub check of the new commits before every push; the user's name and email stay. Their words: "yeah maybe let's
  also scrub the personally identifiable information from the repo" and "you can note my name and that email is public
  so it is fine to keep." (2026-11-05); "Scrub first, then push (Recommended)" (2026-11-06); "Push after scrub
  (Recommended)" (2026-11-14).
- Main is pushed after a healthy restart onto it: "Push after a healthy restart (Recommended)" (2026-10-28).
- The suite runs in parallel: "yeah set up pytest-xdist so the suite runs in parallel" (2026-11-05).
- pytest never runs as root on the host (a hook the user approved on 2026-11-08); root, loop and mount tests run in
  reverberator's own test VM: "A test VM of its own (Recommended)" (2026-11-09).
- The test VM is stopped and cleaned up after a run once it is not needed: "maybe shutdown / clean after your stuff when
  you do not need it anymore" (2026-11-09). It has 8 GB guaranteed, growing to 16 GB while the host has room: "for vm,
  can we set ballooning memory?" and "Balloon 8–16 GB (Recommended)" (2026-11-11).
- Parallel test runs follow a headroom rule: another capped run starts while at least 8 GB would still be free after it
  and memory pressure (full avg60) is under 5; under 5 GB free, or at 5, the newest run stops and goes back in the
  queue. Their words: "maybe let's dynamically adjust how parallel we run stuff?" and "Headroom rule (Recommended)"
  (2026-11-11).
- Release gates include the mergerfs and power-loss tests: "Bring both back (Recommended)" (2026-11-08).
- A cold measurement comes from the live backups after a deploy, not from flushing the host's page cache: "Use the live
  backups (Recommended)" (2026-11-03).

Decisions of the session that coordinates the user's other sessions ("chief") on how this session uses shared usage
limits are kept outside this public repo, in the agent's private notes beside its memory; read them with this file.

## Open parts

**P1. The deferred entries of `docs/limitations.md`.** Source: the entries whose kind is deferred, taken round by round by their "Revisit when". Behind it: a deferral is planned work; the
user's pick 2026-11-14, "Fixes round (Recommended)". State: 0.56.8 LIVE since 2026-12-29, 17:16:07 PST (Q257, the user's answer; its record `docs/progress/r0569.md`); before it 0.56.7 (`docs/progress/r0568.md`) and 0.56.6 (`docs/progress/r0567.md`). What 0.56.5's last session in the test VM owed was run on 2026-12-27 (the cold times of `history` over 300 versions and of the whole-tree comparison, a first version of 100,000 files against 0.56.4, all within their bounds; a real NFS mount), but for the suite on the newest dependencies: still owed. The rounds after it: rows P33, P35, P40, P42 and P43. The row's history, word for word: `docs/progress/p1.md`.

**P33. The known limitations read anew.** Behind it: the user's word of 2026-12-24 to read again what was on hold. Each of the some 100 entries of `docs/limitations.md` is read against the program as it is: no longer true, ended by a simple change or by a part taken out, or its words put right. State: READ on 2026-12-24, in eight areas side by side: two entries are ended by earlier changes, two never held, some fourteen end by small changes (most of them fewer lines than now), and the texts can shrink to a third. BUILT of it and brought onto 0.56.5 on branch `r0567` (2026-12-25), the round's branch: names and times on a Windows share; a job over its size limit says so; a renamed move linked; one look at a pool's disks a batch. Released in 0.56.6 (2026-12-26). Decided for it on 2026-12-25 (chief's decisions, Closed): a refused extended attribute is said (Q185 (a)); a job's row gets back only what the daemon found (Q186 (a)); a flush before every commit, its two entries going only if the btrfs power-loss tests pass (Q187 (a)); the code for a mergerfs without branch modes goes, the ntfs3 rule for device nodes stays with "revisit when 7.1 or later is the common kernel" in its entry, the job over its own vault stays a known limitation (Q192). The user's answer that day: one fixed limit for long paths, "One fixed limit (Recommended)" (Q188). The user's answers too: that refusal on a pool goes, "Take it out (Recommended)" (Q189), and 0.55.9 has its public tag since that day, "Tag it v0.55.9 (Recommended)" (Q190). Next: with rows P42 and P43.

**P40. Release 0.56.9, part "start": a start that opens only what changed.** Behind it: Q196, "Build it (Recommended)" (2026-12-27), and the user's words of that day on the birth time and the first and last 64 KiB. A row keeps each file's inode number, change time and birth time; what has its own is not opened; of the rest the first and the last 64 KiB are compared. Measured on a prototype: a comparison of 100,000 unchanged files takes 3.7 s of CPU where it takes 6.3 to 6.8 (the one start after the update 7.7). State: its build spec was written and checked on 2026-12-27, and is revised on top of part "copies" (2026-12-28; run on a prototype: a later start over 100,000 unchanged files takes 3.4 s of CPU for 5.5 and 6.4 s by the clock for 13.6, the one start after the update 7.2; the program gets some 170 lines shorter); checked by a fresh reader on 2026-12-28 (1,200 random walks, none wrong; five corrections, all taken); Q253 and Q254 (Closed); a read-only count on the live jobs goes to chief before its roll-out. Its FIRST HALF IS BUILT on branch `r0570` (c464c154, 2026-12-28: what a row keeps of a file, the first 64 KiB, the birth time; a later start over 40,000 unchanged files takes 1.67 s of CPU for 3.29; 400 random walks right; whether a first version costs a little more is not settled), reviewed, with a fix round; the SECOND HALF IS BUILT too (ea726cd5, 2026-12-29: what it replaces is out, some 340 lines; an attribute that the vault never takes makes no version). Its review is all but whole: no fault in what went, two in the answer on attributes (an access list on a vault on XFS, `btrfs.compression`), to be mended in a round. Both are mended and what brought them was taken out again by a fresh look; its last review (2026-12-29) finds no fault, 4,300 random walks right; the documents are written, 0.56.8 is merged in, and the whole suite on d4f5fcf6 passes (18,939, nothing new). Run in the test VM on 2026-12-29, no fault of the program's: 18 states of extended attributes on real filesystems, an NFSv4 vault among them; there and back with the three releases before; a full disk; numbers over a remount; a cold later start over 44,000 files reads 12 MiB of the monitored disk in place of 419 and takes 22 s for 41 (the one start after the update 1,419 MiB, 66 s); the whole suite as root (19,625 passed; nine cases that root alone runs were wrong by their own fault, mended, cc894010, and one test that failed by its timing). Two entries on extended attributes say what was seen there. The read-only count on the live jobs is made and with chief (2026-12-29: its first start would take up only what changed since each job's last backup). Its last runs on a real pool and a real share passed that day too: the full sweep of cuts 62 of 62, the writer, a disk that fails (52 states), a pool that is well under load: no version wrong, no file lost. The version number is set (3233bb79); the release note and the record are written. Next: Q264, after 0.56.8 is live; the push branch. It is 0.56.9 alone (Q259, Closed).

**P42. The release after 0.56.9: the deferrals, and what reviews found on the way.** Behind it: "Fixes round (Recommended)" (2026-11-14); chief's decision on the order (Q259, Closed). 0.56.8's part of this row is live (`docs/progress/r0569.md`); the row's history, word for word: `docs/progress/p42.md`. Two parts are built and joined on branch `r0571` (ca854495, 2026-12-29; 10,549 tests pass, nothing new):
  - A disk mounted inside the monitored folder is known by its own place, so that its files stay in the versions while it is out. Reviewed three times; in 4,000 random runs files of such a disk were lost in 1,563 before it, in some 48 with it; on real mounts and a real pool in the test VM 16 of 17 states came out right, where 0.56.9 has 3, and the seventeenth is a loss that its entry tells. What it leaves: Q262 and Q263 (Closed).
  - A file that cannot be read keeps its last backed-up copy in the new versions wherever it was moved. Designed, built, given a simpler form by a fresh look (files alone; a folder that cannot be listed stays out at its new name with its line, as in every release so far), reviewed three times. What it leaves: Q261, open.
  Next: one fault that joining them showed (a place that a disk could not tell of, renamed) is being mended; then the whole suite, the final review with a security review, the test VM (real read errors, a vault on a real pool among it).
  Not designed yet, each with its entry in `docs/limitations.md` ("the release after 0.56.9"): a WARNING where a job's folder is on a share that can stop telling of changes (Q252, Closed); a file removed on NFS while it is open; a pool that is a branch of a pool; a FAT disk pulled without an unmount; a log deleted under the program that writes it; a first version on a distant Samba vault; a name typed in another spelling. They come after the two parts, or with them where one is small.

**P43. The release after those two: what can go.** Behind it: "simpler and smarter is better" (2026-11-03). Old versions go after a backup, by what it really took, not before it by a guess (Q198, the user's answer, 2026-12-27: "After the backup (Recommended)"; it ends the picks on size estimates of 2026-10-26), one limit for long paths (Q188, "One fixed limit (Recommended)", 2026-12-25), the start's scan, the inotify limits, threads and log, what the program never reaches, the documents to a third: some 1,500 lines fewer. State: designed on 2026-12-25; not started; waits for rows P40 to P42; no question open.

**P35. The whole program read anew, by area and by thread.** Behind it: the user's word of 2026-12-24 to look for what was not done yet, and "for the reviews and unfinished works, I think we should still finish them" (2026-12-25). 32 readings: 14 by area, 3 of single changes and of the tests' instruments, 15 that follow one thing through all of it (a cut at each step, an idle day, one file's life, a disk that goes, each error, what can go, ...). State: ALL 32 READ (2026-12-25, 02:45 PST); some 135 points, each checked in the code before anything is done with it. 0.56.5's merged parts read as a whole are sound. Two losses found on the way are mended in 0.56.5: the size limit with a comma (row P36), and **a restore at a terminal that hands out an older copy of a folder without asking, where the folder's parent was swapped or made anew in one backup** (run; `history` leaves that version out; old, on `r0566h`, one line; until then: `restore --version N`). For the round after it, the largest: a start that opens only what changed (each file's own ctime kept in its row; it ends the "matched time" and five limitations; a question goes with it), a deleted folder recorded by one step (released in 0.56.6), a folder that one disk of a pool cannot list taken for deleted (mended in 0.56.6), a skipped file that is written all the time holding back its job's backups (a question goes with it: the user kept one version a day on 2026-11-15, Q16), a first change after a quiet day backed up at once, half-written. Next: with rows P40 to P43, whose specs hold its points.

**P8. Memory at uptime, against 0.55.4's baseline.** Source: `plans/2026-11-13-r0555.md`, Task 15 and the rollout. Behind it: the
user's pick "Trim, shrink, 2 arenas (Recommended)" (2026-11-13). State: a reading after each release (the latest, 0.56.2's about two minutes
after its start on 2026-12-21: resident 114.7 MB, 104.4 MB of it anonymous, none in swap, peak 185.2 MB, not idle); housekeepd takes the reading (case 572, the
user's pick "Leave housekeepd a note (Recommended)"). Next: an idle reading at two days' uptime against 0.55.4's 163 MB anonymous and
150 MB peak, and one at four days; if the anonymous total stays far above README line 118's "near 35 MB", or grows, find what holds the
memory and correct the line or bring it down (housekeepd notes: for 0.56.2 cases 1560 and 1561; on 2026-12-31, case 2053, 0.56.8's from now on). A lead to run down with them (2026-12-21):
systemd's line at 0.56.1's stop, after four days, gave the service's swap peak as 569.7 MB, the highest at any stop since 2026-11-26
(none to 330.3 MB before it); swap holds only anonymous or shared memory, so the service's processes held at least that much at some point, the
daemon or the children it runs (not told apart). On 2026-12-21 the daemon itself went from 36 to 310 MB resident over that
job's daily comparison (a tree of 789,000 entries) and stayed there; its children hold
none of it (sampled 2026-12-21 at a restart, 17:25:05 PST, from which the uptime now counts); the next one, sampled on 2026-12-22 (602,173 entries,
where the day before's had 2,522): the daemon alone peaked at 940 MiB (anonymous, resident and swap), about 1.3 KiB an entry, went back to 312 MiB at the commit and to 258 later, 175 before it: so the peak follows the batch, and what is kept grew by 83 to 138 MiB, live or not given back, not told apart. Its memory peak (13.5 GB) counts the page cache and says nothing here.
Read at 38 hours' uptime on 2026-12-23, idle: 263.5 MB anonymous (13.1 resident, 250.5 in swap), flat for the 13.7 hours since that batch, peak 1,059 MB; no child process in the service. That batch was 717,857 rows, 587,671 of them deletes (folders with many
files removed). So the cause is the batch, and the answer the round after 0.56.3's part E1: its first part and its one release after a batch are merged on branch `r0565` (a delete holds 1,031 bytes an entry before it, 626 after; run), its copies in parts too (a first version of 300,000 files peaks at 65 MiB in place of 473; run).
0.56.8's daemon runs since 2026-12-29 17:16:07 PST: the count of days starts anew there (three minutes after the start, its first passes done: 58.6 MB anonymous resident, 56.7 in swap, peak 134.4 MB). 0.56.7's ran from 2026-12-27 14:42:43 until then (five minutes after the start, its first passes done: 41.3 MB anonymous resident, 59.5 in swap, peak 162.7 MB). 0.56.6's ran from 2026-12-26 13:37:26 until then (two minutes after the start: 121.2 MB anonymous resident, 1.8 in swap, peak 208.5 MB; not idle). 0.56.5's ran from 2026-12-25 17:24:53 PST until then (three minutes after its start: 99.5 MB anonymous resident, 30.3 in swap, peak 204.8 MB; not idle). 0.56.4's ran from 2026-12-24 21:37:02 to the host's restart on 12-25 and from 11:04 on that day. Its first batch, 50,238 entries of the same job right after the start: peak 193.5 MB; right after it 100.5 MB anonymous resident and 44.6 MB in swap (not an idle reading). A restart of the host starts the count again.
Another lead (2026-12-22): the footprint test's daemon keeps some 14 MB more after its burst in about one whole suite of eight (48.6 to 53.0 MB against 35 to 40 alone), on heads far apart; what holds it is not known.
The readings, word for word: `docs/progress/p8.md`.

## Questions waiting for the user

The answered and decided questions, by round and one by one: `docs/progress-closed.md`.

Q136 to Q140, Q142 to Q146, Q149 and Q150 were decided on 2026-12-22, and Q147 and Q148 answered by the user that day; Q151 and Q152 fell away with them; Q153, Q154, Q156 to Q166 were decided on 2026-12-23, Q155 (the roll-out of 0.56.3) answered by the user that day, Q167 and Q168 decided that day too, and Q169, Q170 and Q172 to Q184 on 2026-12-24 (all Closed); Q171 (the roll-out of 0.56.4) answered by the user that day.

Q185, Q186, Q187, Q191 to Q194 were decided on 2026-12-25, and Q188 to Q190 answered by the user that day (all Closed). Q195 and Q200 to Q205 were decided on 2026-12-25 too (Closed). Q206 was decided on 2026-12-25 too (Closed). Q207 (the roll-out of 0.56.5) was answered by the user on 2026-12-25, and Q208 to Q210 decided that day (all Closed). Q211 (the roll-out of 0.56.6) was answered by the user on 2026-12-26, Q212 decided on 2026-12-25 (both Closed). Q213 to Q220 and Q222 to Q228 were decided on 2026-12-26 (Closed). Q199 was answered by the user on 2026-12-27: "Yes, a short README (Recommended)" (Closed; built for 0.56.7). Q229 to Q234 were decided on 2026-12-27 (Closed). Q236 (the order of the next parts) was decided on 2026-12-27 (Closed), and so were Q237 to Q248 (Closed). Q249 to Q255 were decided on 2026-12-28 (Closed). Q256 was decided on 2026-12-29 (Closed). Q258 to Q260, Q262 and Q263 were decided on 2026-12-29 (Closed). Q257 (the roll-out of 0.56.8) was answered by the user that day (Closed). Q261 and Q264 are open (below). Q235 (the roll-out of 0.56.7) and Q221 were answered by the user on 2026-12-27 (Closed). Q196 was answered by the user on 2026-12-27: "Build it (Recommended)" (Closed). Q198 was answered by the user on 2026-12-27 too: "After the backup (Recommended)" (Closed; for row P43). Q197 fell away on 2026-12-25: measured, the jobs it asked about are kept busy by files that no skip list names.

To know, not to decide: "Two restores into one folder on NFS are not kept apart", which you accepted on 2026-11-15 ("Known limitation (Recommended)"), holds less than you were told: run on a real NFS mount (2026-12-27), a second restore of the same machine is refused. Only from another machine, or over a second mount made with `nosharecache`, do two run side by side. The entry says so from 0.56.7 on.

To know, not to decide (2026-12-28): Q252 (Closed), on a monitored Samba share mounted with `noserverino`, rested on a sentence that is not so: "With `serverino`, the default, it goes on telling." Run in the test VM since, three times of three: a client on the default mount can give the server's file numbers up by itself, after a folder was renamed in case alone and then looked for by its old name, and then inotify goes quiet there too once the caches go. So the way out is a Full Comparison Interval alone. The entry says so now, and it is a deferral in place of a known limitation: the release after 0.56.8 gives a WARNING where a job's folder is on such a mount.

**Q261 (open, 2026-12-29, READY; chief may decide; for the round of deferrals after 0.56.9).** A file that cannot be read, and was moved or renamed, will keep its last backed-up copy in the new versions. As the program is, it is left out of them where the backup has to copy it anew, and once the versions before are pruned its last copy is gone. In 650 random runs the program as it is had something wrong in 621, the new form in 276, most of them old wording or what the first text tells; nothing readable was wrong or missing in any. The user's words: "A failed read never turns into deletions" (2026-10-18). They are kept for files. For a FOLDER that cannot be listed and is moved they are not: what could not be listed of it stays out of the new versions, as in every release so far. That half was built and taken out again: only a folder's time tells it, which two folders share that one `mv` touched, and it put another folder's files under one that had never moved. May these be the known limitations, in these words?
  1. New, "A file that cannot be read, or a folder that cannot be listed, and was moved":
     - **What the operator sees:** reverberator cannot read a file or list a folder (a disk's error, or a mode that keeps its user out), and it is moved in a way that a backup has to copy anew: into a folder made just before, in a swap of two, or while reverberator was down. A folder that is only renamed while reverberator runs takes all along.
       - A **file** is in the new version as its last backed-up copy, found in the version before by its size and time; the `UNREADABLE` line says where that was. None is found where
         - it was also changed since its last backup, or a backup came between its going and its coming;
         - a copy that kept its time put it there since (`cp -p`, a move from another disk);
         - its size and time cannot be read either;
         - two copies fit it equally, or the one that fits goes to another such file;
         - it has another name now and its time is a whole second (unpacked files, memory cards).
         The line then ends `left out of this version`; or, where another file had that name, `keeping its last backed-up copy`, and the copy there is that other file's.
       - What is found can be the copy of another file of the same size and time, where this one was there before the last backup and no version held it (one made by `cp -a`, say; on a filesystem that gives no time of birth, as NFS, one made since too). The version holds that copy until the file can be read and the whole tree is compared, as at a start. Where the other file is still there and was written to since, the version holds that text at both names, and a later move of either can find neither.
       - A **folder** is in the new version with what could be listed of it. What else it held is in the versions before alone, and goes with them (Keep N Versions, a size limit).
       Way out: `restore` from the version before; once it can be read, `touch` the file or restart reverberator.
     - **Why:** what cannot be read cannot be compared. Size and time tell a file, and cost nothing until a read fails. A folder has its time alone, which two folders share that one `mv` touched, and another one's files under its name would read as a backup.
     - **Revisit when:** somebody meets one of these.
  2. "What a failing disk of a monitored pool can still take out of the new versions", a deferral until now, shortened to what is left of it:
     - **What the operator sees:** the monitored folder is on a mergerfs pool, and one of its disks fails while a moved folder is backed up: the folder's new place alone stops reading on that disk within the minutes that the backup gathers (the job's minimum to maximum snapshot delay), or the disk dies in the middle of a backup that moved a folder into a new one or made two change places. What that disk alone holds there is in no new version, and no line says so, until the next start or whole comparison after the disk reads again (run on a stand-in pool). The versions before keep it. Way out: restart reverberator once the disk answers. With a failing disk in a pool, move, rename or swap nothing before it is out.
     - **Why:** each disk is asked about a folder's old place, not about its new one: that would cost every backup on every pool a question to each disk for each new folder.
     - **Revisit when:** somebody meets it.
  3. "A move landing in the same instant a batch is taken", approved before, says less is lost now: "A folder that is renamed while a backup that changes something in it runs stays at its old place in that version, and is at the new one in the next. Where reverberator had not yet read of the rename, that version can lack the changed file, or the folder; the next version is right, but for what cannot be read in such a folder."
  4. "What one disk of a mergerfs pool does not list at the moment something is new waits for the next comparison", approved before, its point (a) says a little more: "(a) Something that no version holds yet and that a comparison did not get from the pool: a file or folder that was not listed, or a folder that this disk alone holds and that stopped answering as the comparison came to it. No line says so, and it is in no version until it changes, or until the next comparison of its folder (each start makes one of the whole tree, and each Full Comparison Interval)."
- (a) Yes, all four (Recommended): what cannot be read can only be known by its size and time, and to ask each disk of a pool about each new folder would cost every backup on every pool.
- (b) Folders too, but only where the version before held nothing at the new name and the error is a disk's, not a mode's: some 25 lines more, and still a guess by the folder's time.
- (c) Name what has to be otherwise.

**Q264 (open, 2026-12-29; for the user): may 0.56.9 go live? (0.56.8 is, since 2026-12-29, 17:16:07 PST.)** What it brings: a start, and each full comparison, opens only what changed: a later start over 44,000 files on a cold cache read 12 MiB of the monitored disk in place of 419 and took 22 s in place of 41 in the test VM. It also finds changes that older releases missed (an access list changed while the service was down, a file whose first 64 KiB were rewritten under its old time). The one start after the update opens everything once: it reads some three times as much and takes longer. A read-only count on the live jobs (2026-12-29) says that this start finds only what changed since each job's last backup, so it makes no extra version. Nothing in the rule file has to change; it can go back to 0.56.8 or 0.56.7.
- (a) A day after 0.56.8, if the service has shown nothing wrong by then (Recommended): each release is seen by itself.
- (b) Now.
- (c) When the user is there, or not yet.
Waits on it: the roll-out of 0.56.9 and the push after it.

To know, not to decide (2026-12-28; mended in 0.56.8, live since 2026-12-29): 0.56.7, and each release before it, breaks "A failed read never turns into deletions" (2026-10-18) in one state on a pool, run on a real mergerfs: a disk of the monitored folder's pool fails whole, and while the daemon runs a folder is removed or replaced on that pool: what that disk alone held there is in no new version, with no line, and no later comparison brings it back while the disk fails; the versions before keep it until they are pruned. 0.56.8 keeps it.

To know, not to decide (2026-12-29): Q255 (Closed, (a)) said that where a folder is made at the name of a file that a pool's failing disk holds, the version keeps the file and the folder is left out with a `NOT BACKED UP` line. That holds for the first backup alone: at the next change in that folder it takes the file's place, with no line, and the file is in the versions made before (run on the stand-in pool; 0.56.7 loses the file at once). It is a deferral of 0.56.8, "What a failing disk of a monitored pool can still take out of the new versions"; its mend is tried and goes to the release after.

To know, not to decide: in 0.56.7 the entry on a folder that a bind mount shows twice is a deferral, as the part that kept such a folder watched was taken out of it (as in 0.56.6, then). 0.56.8 is to mend what goes missing once such a mount is unmounted; the rest is a known limitation (Q244, Closed).

## Candidates, never agreed

Kept so they are not lost; none is planned until the user picks it.
- Footprint ideas the 0.55.5 measurement found and did not propose: a compare thread count, the sqlite cache size,
  slimmer watch records, `python -OO` (`PYTHONMALLOC=malloc`: decided against, Q161, Closed).
- One key in place of the restore marker's two (0.55.5's L8: it saves no I/O; "Not this round").
- Size-based skipping (the skip-list spec's non-goal, "a separate, possible later feature").
- One pass over the watches per folder move, by an index of each folder's subfolders held all the time (the round 22
  step back's "could go later by an index of paths"; the code makes both passes, `reverberator.py` :2989, :3438,
  :3652). Not agreed: the user picked "Keep the full check (Recommended)" over such an index on 2026-11-10.
- A way to ask the daemon for a full comparison on demand (offered with 0.43; the user's pick 2026-10-22, "Not now
  (Recommended)").
- Hard links in place of forward links for an older version's unchanged files: noted at the user's request on
  2026-10-21 ("let's also put down a note for a future feature of supporting hard links instead of only using soft
  links"; the names-chains spec, "Future"). Not built: design R refers to unchanged entries by forward links (symlinks)
  and uses hard links only to record moved entries. It would lift the 40-link limit on browsing old versions by hand, at
  about an inode write per unchanged entry per version.
- Two mergerfs oddities round 22's first design saw on a scratch pool and did not run down: a folder mtime a few ms
  off, and `add_watch` through an open parent making the pool list folders that were not there.
- The main thread wakes every 3 seconds too from 0.56.4 on, to hear a stop that the kernel gave to another thread (round 0.56.4's final review: 140 wake-ups a minute
  on an idle daemon in place of 120, CPU not measurable): signal.set_wakeup_fd() and a select would cost none, for some five lines.
- The pool restore tests could put the real syncfs back, as tests/test_restore_power_loss.py does (round 0.55.7's final review).
- A batch that deletes one file writes about twice what a batch that creates one does (round 0.56.1's Task 19, the test VM, an f2fs
  image, a tree of 12,000 files, 0.56's code: 638 KiB against 289 KiB a batch, with fewer checkpoints); not investigated.

## Closed

The closed rows, the answered and decided questions and the releases, newest first: `docs/progress-closed.md` (moved there word for word on 2026-12-19, the user's words of that day through chief: "cleanup / archive their progress file so they don't explode their context").
