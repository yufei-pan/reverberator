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
  (2026-11-11). For a run capped at 1 GB, 5 GB stay free in place of 8, and it stops under 3 in place of 5: "5 GB for runs
  capped at 1 GB (Recommended)" (2027-01-01).
- Release gates include the mergerfs and power-loss tests: "Bring both back (Recommended)" (2026-11-08).
- A cold measurement comes from the live backups after a deploy, not from flushing the host's page cache: "Use the live
  backups (Recommended)" (2026-11-03).

Decisions of the session that coordinates the user's other sessions ("chief") on how this session uses shared usage
limits are kept outside this public repo, in the agent's private notes beside its memory; read them with this file.

## Open parts

**P1. The deferred entries of `docs/limitations.md`.** Source: the entries whose kind is deferred, taken round by round by their "Revisit when". Behind it: a deferral is planned work; the
user's pick 2026-11-14, "Fixes round (Recommended)". State: 0.56.13 LIVE since 2027-01-01, 16:26:50 PST (Q306, the user's answer; its record `docs/progress/r0574.md`); before it 0.56.12 (Q301; `docs/progress/r0573.md`), 0.56.11 (`docs/progress/r0572.md`; it holds 0.56.10, `docs/progress/r0571.md`, which the user skipped, Q268), 0.56.9 (`docs/progress/r0570.md`), 0.56.8 (`docs/progress/r0569.md`), 0.56.7 (`docs/progress/r0568.md`) and 0.56.6 (`docs/progress/r0567.md`). What 0.56.5's last session in the test VM owed was run on 2026-12-27 (the cold times of `history` over 300 versions and of the whole-tree comparison, a first version of 100,000 files against 0.56.4, all within their bounds; a real NFS mount), and so was the suite on the newest libraries, on 2026-12-31: 0.56.11 on multiCMD 1.89, tsvz 5.36, tee-logger 6.61 and xxhash 4.1.0, 19,597 passed and nothing new failed (Python 3.13). The release after 0.56.13: rows P56 and P57; then P54. Rows P33 and P35 were gone through on 2027-01-01 (Closed). The row's history, word for word: `docs/progress/p1.md`.

**P57. No second look after the copies where nothing was renamed.** Behind it: "every little bit will sum up to a lot over days month years" (2026-11-03). After its copies a backup compares all that it touched once more. Only a backup that renamed something, or one that was cut, needs that; for the others the look costs 8 to 16 % of a backup of many files, and nothing of one file's. One line of code. Run as a trial (2027-01-01): 3,033 versions of random histories the same as today's in each, 152 orders of hidden writes right; 8 tests fail, which pin the look itself or change the vault by hand in the middle of a backup. What it gives up: a change that comes while the copies run is then in the next version and not in this one. State: NOT STARTED. The user's answer on Q307 (2027-01-01) has it done by itself. Next: after row P56, on its branch, with the pool and crash tests, which the trial did not run.

**P56. A write in the middle of a large file, its time put back, beside a folder that moves.** Found on 2027-01-01 by the check of row P47's design. It is no fault of the last releases: run on 0.56.11 and 0.56.12 with the same seeds, (1) 22 and 16 of 160, (2) 6 of 32 on both, (3) 21 of 24 on both, (4) 8 of 140 on both. Behind it: of an earlier fault of this kind, "Drop the feature (Recommended)" (the user, 2026-11-07): no version keeps a file's old bytes for good. A file of more than 128 KiB is changed in its middle alone, and the program puts size and time back; only the write's own event tells of it, as a comparison reads the first and last 64 KiB of such a file. In three states that event is lost and the versions keep the old bytes until the file is written again: (1) the batch also scans the folder that the file is in, as where a backup begins right as a folder is made or moved in (the scan drops what was told below it: 12 of 160 random runs of a program that writes all the while; with the told writes kept 2, so there is a second cause); (2) the folder moved into another, which left the monitored folder, was changed there and came back, all in one backup; (3) the folder moved by way of a place where the skip list leaves a part of it out. Beside them (4): after two folders changed places, an entry can be new in a version and have no row in its change list. Nobody is known to have met any of them. State: BEING MENDED on branch `r0575` since 2027-01-01, each with a few lines and tests, for the release after 0.56.13.

**P54. A path that hangs holds up other jobs.** Behind it: "for the reviews and unfinished works, I think we should still finish them" (2026-12-25). Where a job's folder or vault lies on a network or FUSE mount that stops answering, no job starts while it hangs, with no line, as each row's paths are looked at before the first job begins; and a job that waits for its own disk does not go on once that is back, as one thread looks at all disks in turn. Nothing is lost; the changes wait. Found by the reading of 2026-12-25, still so (read again 2027-01-01). State: NOT STARTED. What would end it: each job looks at its own paths in its own thread, and the one thread's looks go (some 70 lines in question). Next: a design of its own, after rows P56 and P57.

**P8. Memory at uptime, against 0.55.4's baseline.** Source: `plans/2026-11-13-r0555.md`, Task 15 and the rollout. Behind it: the
user's pick "Trim, shrink, 2 arenas (Recommended)" (2026-11-13). State: a reading after each release (the latest, 0.56.2's about two minutes
after its start on 2026-12-21: resident 114.7 MB, 104.4 MB of it anonymous, none in swap, peak 185.2 MB, not idle); housekeepd takes the reading (case 572, the
user's pick "Leave housekeepd a note (Recommended)"). Next: an idle reading at two days' uptime against 0.55.4's 163 MB anonymous and
150 MB peak, and one at four days; if the anonymous total stays far above README line 118's "near 35 MB", or grows, find what holds the
memory and correct the line or bring it down (housekeepd notes: for 0.56.2 cases 1560 and 1561; on 2026-12-31, case 2198, asked for 0.56.9's; for 0.56.11 a new note). A lead to run down with them (2026-12-21):
systemd's line at 0.56.1's stop, after four days, gave the service's swap peak as 569.7 MB, the highest at any stop since 2026-11-26
(none to 330.3 MB before it); swap holds only anonymous or shared memory, so the service's processes held at least that much at some point, the
daemon or the children it runs (not told apart). On 2026-12-21 the daemon itself went from 36 to 310 MB resident over that
job's daily comparison (a tree of 789,000 entries) and stayed there; its children hold
none of it (sampled 2026-12-21 at a restart, 17:25:05 PST, from which the uptime now counts); the next one, sampled on 2026-12-22 (602,173 entries,
where the day before's had 2,522): the daemon alone peaked at 940 MiB (anonymous, resident and swap), about 1.3 KiB an entry, went back to 312 MiB at the commit and to 258 later, 175 before it: so the peak follows the batch, and what is kept grew by 83 to 138 MiB, live or not given back, not told apart. Its memory peak (13.5 GB) counts the page cache and says nothing here.
Read at 38 hours' uptime on 2026-12-23, idle: 263.5 MB anonymous (13.1 resident, 250.5 in swap), flat for the 13.7 hours since that batch, peak 1,059 MB; no child process in the service. That batch was 717,857 rows, 587,671 of them deletes (folders with many
files removed). So the cause is the batch, and the answer the round after 0.56.3's part E1: its first part and its one release after a batch are merged on branch `r0565` (a delete holds 1,031 bytes an entry before it, 626 after; run), its copies in parts too (a first version of 300,000 files peaks at 65 MiB in place of 473; run).
0.56.13's daemon runs since 2027-01-01 16:26:50 PST: the count of days starts anew there (three minutes after the start, its first passes done: 102.3 MB anonymous resident, 47.9 in swap, peak 152.2 MB; not idle). 0.56.12's ran from 2027-01-01 02:35:40 PST until then (87 seconds after the start, its first passes done: 79.5 MB anonymous resident, 46.9 in swap, peak 127.5 MB). 0.56.11's ran from 2026-12-30 23:47:21 PST until then (91 seconds after the start, its first passes just done: 63.9 MB anonymous resident, 59.1 in swap, peak 117.2 MB). 0.56.9's ran from 2026-12-30 20:19:00 PST until then (three minutes after the start, its first passes done: 107.2 MB anonymous resident, none in swap, peak 200.0 MB; not idle); and from 2026-12-29 20:45:04 PST to earlier that day (two minutes after the start, its first passes just done, the one start that opens every file among them: 120.6 MB anonymous resident, none in swap, peak 194.2 MB). 0.56.8's ran from 2026-12-29 17:16:07 until then (three minutes after the start, its first passes done: 58.6 MB anonymous resident, 56.7 in swap, peak 134.4 MB). 0.56.7's ran from 2026-12-27 14:42:43 until then (five minutes after the start, its first passes done: 41.3 MB anonymous resident, 59.5 in swap, peak 162.7 MB). 0.56.6's ran from 2026-12-26 13:37:26 until then (two minutes after the start: 121.2 MB anonymous resident, 1.8 in swap, peak 208.5 MB; not idle). 0.56.5's ran from 2026-12-25 17:24:53 PST until then (three minutes after its start: 99.5 MB anonymous resident, 30.3 in swap, peak 204.8 MB; not idle). 0.56.4's ran from 2026-12-24 21:37:02 to the host's restart on 12-25 and from 11:04 on that day. Its first batch, 50,238 entries of the same job right after the start: peak 193.5 MB; right after it 100.5 MB anonymous resident and 44.6 MB in swap (not an idle reading). A restart of the host starts the count again.
Another lead (2026-12-22): the footprint test's daemon keeps some 14 MB more after its burst in about one whole suite of eight (48.6 to 53.0 MB against 35 to 40 alone), on heads far apart; what holds it is not known.
The readings, word for word: `docs/progress/p8.md`.

## Questions waiting for the user

The answered and decided questions, by round and one by one: `docs/progress-closed.md`.

Q136 to Q140, Q142 to Q146, Q149 and Q150 were decided on 2026-12-22, and Q147 and Q148 answered by the user that day; Q151 and Q152 fell away with them; Q153, Q154, Q156 to Q166 were decided on 2026-12-23, Q155 (the roll-out of 0.56.3) answered by the user that day, Q167 and Q168 decided that day too, and Q169, Q170 and Q172 to Q184 on 2026-12-24 (all Closed); Q171 (the roll-out of 0.56.4) answered by the user that day.

Q185, Q186, Q187, Q191 to Q194 were decided on 2026-12-25, and Q188 to Q190 answered by the user that day (all Closed). Q195 and Q200 to Q205 were decided on 2026-12-25 too (Closed). Q206 was decided on 2026-12-25 too (Closed). Q207 (the roll-out of 0.56.5) was answered by the user on 2026-12-25, and Q208 to Q210 decided that day (all Closed). Q211 (the roll-out of 0.56.6) was answered by the user on 2026-12-26, Q212 decided on 2026-12-25 (both Closed). Q213 to Q220 and Q222 to Q228 were decided on 2026-12-26 (Closed). Q199 was answered by the user on 2026-12-27: "Yes, a short README (Recommended)" (Closed; built for 0.56.7). Q229 to Q234 were decided on 2026-12-27 (Closed). Q236 (the order of the next parts) was decided on 2026-12-27 (Closed), and so were Q237 to Q248 (Closed). Q249 to Q255 were decided on 2026-12-28 (Closed). Q256 was decided on 2026-12-29 (Closed). Q258 to Q260, Q262 and Q263 were decided on 2026-12-29 (Closed). Q257 (the roll-out of 0.56.8) was answered by the user that day (Closed). Q265 was decided that day too (Closed). Q264 (the roll-out of 0.56.9) was answered by the user that day (Closed). Q261 was answered by the user that day too (Closed). Q266 and Q267 were decided on 2026-12-30 (Closed). Q268 (the roll-out of 0.56.10) was answered by the user on 2026-12-30: "Skip 0.56.10 (Recommended)" (Closed). Q269, Q274, Q278 and Q279 (for 0.56.11) were answered by the user that day, each with the recommended option (Closed). Q280 (the roll-out of 0.56.11: "Roll out now (Recommended)") and Q281 ("Known limitations, all three (Recommended)") were answered by the user that night (Closed). None is open. Q306 (the roll-out of 0.56.13: "Roll out now (Recommended)") and Q307 (row P47's redesign: "Leave it (Recommended)") were answered by the user on 2027-01-01 (Closed). Q305 was answered by the user on 2027-01-01: "Leave it out (Recommended)" (Closed). Q304 was decided on 2027-01-01 (Closed). Q302 and Q303 were decided on 2027-01-01 (Closed). Q299 and Q300 were decided on 2027-01-01 (Closed). Q282, Q283, Q290, Q296, Q298 and Q301 (the roll-out of 0.56.12) were answered by the user on 2027-01-01 (Closed). Q293, Q295 and Q297 were decided on 2026-12-31 (Closed). Q294 fell away on 2026-12-31: it asked for a known limitation that 0.56.11 does not have (Closed). Q291 and Q292 were decided on 2026-12-31 (Closed). Q270 to Q273 and Q275 to Q277 were decided on 2026-12-30 (Closed). Q235 (the roll-out of 0.56.7) and Q221 were answered by the user on 2026-12-27 (Closed). Q196 was answered by the user on 2026-12-27: "Build it (Recommended)" (Closed). Q198 was answered by the user on 2026-12-27 too: "After the backup (Recommended)" (Closed; for row P43). Q197 fell away on 2026-12-25: measured, the jobs it asked about are kept busy by files that no skip list names.

To know, not to decide: "Two restores into one folder on NFS are not kept apart", which you accepted on 2026-11-15 ("Known limitation (Recommended)"), holds less than you were told: run on a real NFS mount (2026-12-27), a second restore of the same machine is refused. Only from another machine, or over a second mount made with `nosharecache`, do two run side by side. The entry says so from 0.56.7 on.

To know, not to decide (2026-12-28): Q252 (Closed), on a monitored Samba share mounted with `noserverino`, rested on a sentence that is not so: "With `serverino`, the default, it goes on telling." Run in the test VM since, three times of three: a client on the default mount can give the server's file numbers up by itself, after a folder was renamed in case alone and then looked for by its old name, and then inotify goes quiet there too once the caches go. So the way out is a Full Comparison Interval alone. The entry says so now, and it is a deferral in place of a known limitation: the release after 0.56.8 gives a WARNING where a job's folder is on such a mount.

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
- Left of the readings of 2026-12-24 and 12-25, none of them a wrong result (`docs/progress/p33-p35.md`): a change list named by its version alone (a stored
  format); some 185 lines in three places that hold states nobody has met (a private folder of the vault whose version does not show; what a restore
  notes of folders it may not write; a restore's looks by path); a batch's time that grows with the square of a tree's depth; two daemons with a state
  folder each on one vault.
- A full comparison of the whole tree looks up each row by itself: some 2.5 s of 15 at 300,000 files (measured 2027-01-01); walk and rows side by side would spare it, and the temporary table
  (0.6 s) with it. Unreadable folders and paused mounts lean on both.
- Two mergerfs oddities round 22's first design saw on a scratch pool and did not run down: a folder mtime a few ms
  off, and `add_watch` through an open parent making the pool list folders that were not there.
- The main thread wakes every 3 seconds too from 0.56.4 on, to hear a stop that the kernel gave to another thread (round 0.56.4's final review: 140 wake-ups a minute
  on an idle daemon in place of 120, CPU not measurable): signal.set_wakeup_fd() and a select would cost none, for some five lines.
- The pool restore tests could put the real syncfs back, as tests/test_restore_power_loss.py does (round 0.55.7's final review).
- A batch that deletes one file writes about twice what a batch that creates one does (round 0.56.1's Task 19, the test VM, an f2fs
  image, a tree of 12,000 files, 0.56's code: 638 KiB against 289 KiB a batch, with fewer checkpoints); not investigated.

## Closed

The closed rows, the answered and decided questions and the releases, newest first: `docs/progress-closed.md` (moved there word for word on 2026-12-19, the user's words of that day through chief: "cleanup / archive their progress file so they don't explode their context").
