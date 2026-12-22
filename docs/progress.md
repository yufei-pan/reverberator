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

**P1. The deferred entries of `docs/limitations.md`.** Source: the entries whose kind is deferred, taken round by round by their
"Revisit when". Behind it: a deferral is planned work; the user's pick 2026-11-14, "Fixes round (Recommended)". State: 0.56.2 live
(2026-12-21, main c5d1a4c at the roll-out, pushed at 4f4f63e), on Q132 (a), the user's answer of 2026-12-21 (Closed). Round 0.56.2 (the round after
0.56.1) was built by subagent-driven development on branch `r0562` from its spec `specs/2026-12-17-r0562-design.md` and plan
`plans/2026-12-17-r0562.md`, on the user's answers Q113 (a) and Q114 (a), "Finish, never undo (Recommended)" (2026-12-17), and chief's
decisions on Q115, Q117 to Q121 and Q123 to Q131 (Closed): every task done, the final review's one fix wave and its residual pass, the release gates green
twice in the test VM (the second on the fix head e878ff9), the way back to 0.56.1 run in all six states; its record
`docs/progress/r0562.md`. What it leaves for the round after: the six deferred entries whose "Revisit when" names the round after
0.56.2, the record's "For the round after" (the watch test that fails now and then), and the 0.56.2 spec's section 15 item 13 (the
harness's nine 30-s bounds set from the gates' measured waits). The round after 0.56.2 (0.56.3 proposed): BUILDING, on branch
`r0563` from main f2cf03e (paused on the user's hold of 2026-12-21, lifted by them the same day). Its spec,
`specs/2026-12-21-r0563-design.md`, was checked three times by fresh readers with second opinions, its states run in the test VM and its new shapes on
prototypes; its plan is `plans/2026-12-21-r0563.md`. The parts: D1, the newest version's folder removed by hand is told and its files copied again (a vault on a pool
apart: a known limitation with a warning, Q135 (a), Closed); D2 and D7, the test harness's bounds; D3, D4, D5 and D8, a restore refuses where its files would be hidden under a mount point, gives a folder its owner and mode on every disk of a pool, and says what
a disk out of a pool's list still holds; D6, a stray file beside a cut backup no longer stops the job; D9, a sparse file counts what its copy takes against the size limit (met on the live
service, 2026-12-21); F1, a watch test. Tasks: done: 1 (F1, 4ba1672), 2 (D7 acbd329, D2 97456bb, fixes to c757307) and 3 (D6, f4b9fd7,
f14fee7). 4 (D1, b6b9e06, fd25627, 5a0de9e) done. 5 (D9, 2983807, fixes 8dc0b80 and ad69464, and, on a design check in place of a third fix round, the store in a small commit of its own, f2b0f15 and ce5cf82, and 360aa26 for one point the whole suite found on 2026-12-22: no older number stands in where the newest version's sizes cannot be summed) done, joined into `r0563`; what it leaves is asked as Q139. 6 (D8, 7a67ed6, 427c362, on `r0563b`): its fixes 3cc989a and cd07ce4 reviewed, the last points gone
with 7 (D4, cd07ce4, 8c9c73c), its fixes 4fa3671, and 8 (D5, 5adfbe0, on `r0563b`), its fixes 34af180: re-reviewed; on a design check (2026-12-22) the restore now gives a folder its mode and owner on each disk itself, in place of 8's refusal: 8d (d964bc5, on `r0563b`), built, its reviews and a security review in; its fix round 1 (twelve points, `t8d-fix1-brief.md` beside the build's record) is built and its suite clean (feef9fb to 7b6f3b4) on `r0563e`, where the restore's two branches are joined already (e3e2155: 8d and 9); its reviews, all in, ask for more in the same part (how a restore looks at its folder on each disk, and what it changes before it has asked; three findings the security review would not release without), so a design check ran before any further fix (2026-12-22, `t8d-design2/report.md`): the restore will ask everything first by one stricter rule, then change, and a refusal undoes what it changed; built on `r0563e` (a4cb7b3 to 4d46d36) and reviewed: the design holds, the security review would not release it without three more points; its fix round (`t8d-fix4-brief.md`) is built (4837970 to a48aa21), its reviews ask for one rule of it to be changed (a sound restore run again is refused on a pool with a disk that shows one mode), and for smaller points, fixed on `r0563f` (9afbc20 to 2df5382); the design check (2026-12-22, `t8d-design3-report.md`): a restore's marker names the pool's disks it began on, and a run picked up refuses any other disk that holds something at its place, in place of two guesses from modes; built on `r0563f` (694bc79 to 1e50156, `t8d6-fix-report.md`), its suite clean, both reviews in on 2026-12-22: neither would release, and what they found lies in the same part again (what a restore may take over on each disk), so a fourth design check answers from the top before any further fix there (`t8d-design4-brief.md`), while the points beside that part are fixed on `r0563e` (`t8d7-fix-brief.md`; one is the daemon's and older: a user's own FUSE mount inside a monitored folder can make the job wait); what it leaves is asked as Q140 and Q142 to Q146 (Q141 is withdrawn). 9 (D3, 8fdb711, c270dd3, on `r0563d`) done but for its VM test. Not started: one docs pass over the restore's README lines after 9; the join of `r0563e` into `r0563`; 10 (the version), 11 (the test VM's sessions), 12 (the gates and the return to
0.56.2) and 13 (the final review). The plan was checked before Task 3 (8f4a4ca). For the round after 0.56.3: the deferred entries of `docs/limitations.md` whose "Revisit when" names it, the first a vault entry past the path limit, which two replays of an older design check would have the first backup leave out (found by another session, run on today's code on 2026-12-22). Each task's state: `.superpowers/sdd/2026-12-21-r0563/progress.md` in the worktree (git-ignored), and this row at each step. The test VM's timing run and
its look at each filesystem's block count are done (2026-12-22). The row's history (rounds 0.55.6 to 0.56.2), word for word: `docs/progress/p1.md`; each
round's record beside it.

**P3. The no-copy move into a new folder.** Source: `specs/2026-11-23-no-copy-move-design.md` and `plans/2026-11-23-no-copy-move.md`;
the known limitation "A folder or file moved into a new folder is copied whole". Behind it: the user's pick 2026-11-12, "Fixes +
lightness, one round (Recommended)", offered with "the no-copy move into a new folder gets its own design round after", and their Q24
(a), "Build it (Recommended)" (2026-11-26). State: RELEASED in 0.55.8 (2026-12-06); open for one thing: the cold figure from the live
backups (the replay time of the first linked move against the same job's latest like copy before it, spec section 9), which waits for
the first `Reused` line in the daemon's log (none from the deploy to 2026-12-15 09:13 PST). The row's history, word for word:
`docs/progress/p3.md`.

**P8. Memory at uptime, against 0.55.4's baseline.** Source: `plans/2026-11-13-r0555.md`, Task 15 and the rollout. Behind it: the
user's pick "Trim, shrink, 2 arenas (Recommended)" (2026-11-13). State: a reading after each release (the latest, 0.56.2's about two minutes
after its start on 2026-12-21: resident 114.7 MB, 104.4 MB of it anonymous, none in swap, peak 185.2 MB, not idle); housekeepd takes the reading (case 572, the
user's pick "Leave housekeepd a note (Recommended)"). Next: an idle reading at two days' uptime against 0.55.4's 163 MB anonymous and
150 MB peak, and one at four days; if the anonymous total stays far above README line 118's "near 35 MB", or grows, find what holds the
memory and correct the line or bring it down (housekeepd notes for 2026-12-23 and 12-25, cases 1560 and 1561). A lead to run down with them (2026-12-21):
systemd's line at 0.56.1's stop, after four days, gave the service's swap peak as 569.7 MB, the highest at any stop since 2026-11-26
(none to 330.3 MB before it); swap holds only anonymous or shared memory, so the service's processes held at least that much at some point, the
daemon or the children it runs (not told apart). On 2026-12-21 the daemon itself went from 36 to 310 MB resident over that
job's daily comparison (a tree of 789,000 entries) and stayed there; its children hold
none of it (sampled 2026-12-21 at a restart, 17:25:05 PST, from which the uptime now counts); a sampler runs over the next one
(2026-12-22, about 17:30 PST). Its memory peak (13.5 GB) counts the page cache and says nothing here.
Another lead (2026-12-22): the footprint test's daemon keeps some 14 MB more after its burst in about one whole suite of eight (48.6 to 53.0 MB against 35 to 40 alone), on heads far apart; what holds it is not known.
The readings, word for word: `docs/progress/p8.md`.

## Questions waiting for the user

The answered and decided questions, by round and one by one: `docs/progress-closed.md`.

- **Q136 (row P1, round 0.56.3): keep, as a known limitation, that a vault disk with no free space at all when 0.56.3 first starts stops that vault's jobs until a few KB are freed?**
  What the operator sees: a job's attempts fail with `database or disk is full: cannot open the vault database ...` until some KB are free on the vault's disk; then all goes on by itself, and it can happen once, at the upgrade. 0.56.2 in that
  state prunes for its limits first and goes on, where a limit asks for a prune. Why not fix it: 0.56.3 writes two small things into the vault's database before its first prune (a column for what a sparse file takes, and the number of the folder that holds the newest files), and doing without them needs a second form of every statement that names
  them, about 12 lines, for one moment in a vault's life. You did not ask for it. Revisit when: a job meets it. Waits on it: the entry in docs/limitations.md only.
  - (a) A known limitation; the README's upgrade words say to have some free space on the vault's disk (Recommended).
  - (b) Fix it: both writes may fail, and the older counting stands until they succeed.
- **Q137 (row P1, round 0.56.3): keep, as a known limitation, that versions made by 0.56.2 or older keep their old sizes until they are pruned?**
  What the operator sees: from 0.56.3 a large sparse file counts the space its copy takes; a version an older release made, and which alone holds such a file (one replaced or deleted since), still counts the file's length, so on a job near its size limit
  some of the oldest versions can still go early after the upgrade, as they do today; new versions are counted right, and it ends once the old ones are pruned. Why not fix it: each older version would have to be walked once to be counted again. It touches the goal of the part (versions that fit are kept), which you did not ask for in words: it was met on
  your own service on 2026-12-21, where you picked "Raise it to 35% now (Recommended)". Revisit when: a job loses versions to it. Waits on it: the entry in docs/limitations.md only.
  - (a) A known limitation, with the README's sentence (Recommended).
  - (b) Count every older version again once, at the first batch that would prune for size.

- **Q138 (row P1, round 0.56.3): keep, as a known limitation, that a restore onto a pool waits for a disk that hangs, though it was taken out of the pool's list?**
  What the operator sees: a disk of a mergerfs pool stops answering (it hangs, it does not fail), is taken out of the pool's list while still mounted, and a restore onto that pool then stands still, with nothing printed, until the disk answers or is unmounted (`umount -l <disk>`). The new line that tells what such a disk still
  holds looks at it once. A disk that fails with an error is no such case: it gets its line and the restore goes on. Why not fix it: a look that hangs in the kernel cannot be ended by the program that made it; the other way is a line for every disk out of the list whether it holds a copy or not. Revisit when: someone meets it.
  You did not ask for it. Waits on it: a clause in the approved entry "A disk that hangs while a renamed folder gets its watches" and half a sentence in the README.
  - (a) A known limitation (Recommended).
  - (b) No look: a restore onto a pool names every disk out of its list, each time, as one that may hold a copy.
- **Q139 (row P1, round 0.56.3): keep, as a known limitation, that a large sparse file whose copy in the vault cannot be looked at still counts its full length?**
  What the operator sees: on a job near its size limit, versions that would fit are deleted, down to two, at each backup, and no line names the file. It takes all of these at once: a limit that lies between what the files take and their lengths; a sparse file of 1 MiB or more that no backup at the limit had looked at yet (after the upgrade, that is
  every one); and a copy that cannot be looked at, as it lies in a folder a daemon not run as root cannot search, or at a path past the system's limit of 4,095 bytes (that one for root too). 0.56.2 counts every such file so. Run on 2026-12-22 in both states. Why not fix it: counting such a file as nothing would be worse for the common file, one without holes, whose
  length is right: the vault would stay over its limit by all of them for as long as the folder stays shut. It touches the goal of the part (versions that fit are kept), which you did not ask for in words: it was met on your own service on 2026-12-21, where you picked "Raise it to 35% now (Recommended)"; that service runs as root. Revisit when: a job loses versions to it.
  Waits on it: a clause in the approved entry "Size estimates leave out a version's own small blocks" of docs/limitations.md only.
  - (a) A known limitation (Recommended).
  - (b) Count such a file as nothing, and let the vault pass its limit by it.
- **Q140 (row P1, round 0.56.3): keep, as a known limitation, that a restore does not ask the disks of a pool that is itself a disk of the pool?**
  What the operator sees: nothing. Before it writes, a restore asks on each disk of a mergerfs pool whether another user could change a folder on the way to it; where one of those disks is a mergerfs pool of its own, it asks that pool's view alone. A user who can write on a disk of the inner pool could then lead files a root restore writes to another place.
  Why not fix it: it takes a pool built on a pool and another user with rights on an inner disk, and asking at every depth adds a part to each step of the restore. 0.56.2 asks no disk at all. You did not ask for it. Revisit when: someone runs such a pool. Waits on it: the entry in docs/limitations.md only.
  - (a) A known limitation (Recommended).
  - (b) Ask the inner pool's disks too.
- **Q142 (row P1, round 0.56.3): keep, as a known limitation, that a restore onto a pool which 0.56.2 left unfinished is picked up without knowing which disks it began on?**
  What the operator sees: nothing, unless a disk of the pool that was out when 0.56.2's restore ran came back before the restore is run again with 0.56.3: then files on that disk at the restore's place are replaced by the version's, as 0.56.2 does. A restore begun with 0.56.3 names its disks and refuses such a disk instead.
  Why not fix it: nothing 0.56.2 wrote tells, and refusing would stop every sound one. You did not ask for it. Revisit when: never, it ends with the last such restore. Waits on it: the entry in docs/limitations.md only.
  - (a) A known limitation (Recommended).
  - (b) Refuse to pick up any restore 0.56.2 left unfinished on a pool: it is begun again in a new folder.
- **Q143 (row P1, round 0.56.3): keep, as a known limitation, that a restore knows a pool's disk by its name in the pool's list alone?**
  What the operator sees: nothing. If, between a stopped restore and its run again, another disk is mounted under the name of one the restore began on, files that disk holds at the restore's place are replaced by the version's. Why not fix it: no number a filesystem gives is known to stay the same over a reboot on every type a pool can hold (from memory, not run),
  and swapping two disks under one name in the middle of a restore is an act of the operator's own. You did not ask for it. Revisit when: it is reported. Waits on it: the entry in docs/limitations.md only (one with Q142's).
  - (a) A known limitation (Recommended).
  - (b) Write a filesystem's number beside the name where its type keeps one.
- **Q144 (row P1, found in round 0.56.3, older): keep, as a known limitation, that a folder restore killed at its very start or its very end is not picked up by a run again?**
  What the operator sees: a restore killed (not stopped with Ctrl-C) before its marker is in place leaves one small hidden file, or, after its marker is gone, a whole copy whose top folder still has mode 0700; the run again says the folder is not empty, or already there. Each moment is one small file's flush or a few system calls long. The way out: remove that file, or set the top
  folder's mode and owner by hand; or restore into another folder. 0.56.2 does the same (run). Why not fix it: the first needs one more excuse in the check that a folder is empty; for the second, the marker would have to go later, which changes the folder's times and leaves a marker in a folder that is its owner's again. You did not ask for it. Revisit when: someone meets it.
  Waits on it: a clause in the approved entry "A file restore killed or cut by a power cut during its copy leaves its partial copy" of docs/limitations.md, which now says that a folder restore's marker covers this.
  - (a) A known limitation (Recommended).
  - (b) Fix both.
- **Q145 (row P1, found in round 0.56.3, older): keep, as a known limitation, that a mount another user makes over a restore's folder in the moment after the restore's last question is seen only at its next look?**
  What the operator sees: nothing until that look (after each 1,000 copies, and at the syncs), where the restore stops and says the filesystem changed; what was copied meanwhile went to that user's mount. It takes a system where /etc/fuse.conf has `user_allow_other` (off by default), a folder that others could write in before the restore closed it, and a mount begun
  before that and held back. Without that setting the restore fails and nothing goes there. Reasoned from fusermount3's source, not run. Why not fix it: the mount is made by a program running as root that checked the folder earlier, so no question the restore asks is late enough. You did not ask for it. Revisit when: someone meets it. Waits on it: a clause in the approved entry "A mount over a restore's folder, or
  inside the restored tree, that comes and goes is not seen" of docs/limitations.md, which speaks of disks only.
  - (a) A known limitation (Recommended).
  - (b) A look at the mounts after every copy: slower for each restore, and still a moment left.
- **Q146 (row P1, found in round 0.56.3, older): keep, as a known limitation, that a second mergerfs pool over the same disks can go by a restored folder's old mode for up to a second?**
  What the operator sees: nothing. A restore makes its folder private (mode 0700) before it copies, and refreshes what its own pool knows of it. A second pool mounted over one of the same disks remembers the mode it saw last for its cache time (1 second by default), so a user who could write in that folder before the restore began could, within that second and through
  that second pool, put a link in place of something the restore just made. Reasoned from mergerfs's source, not run; 0.56.2 has it too. Why not fix it: it takes two pools over the same disks, a folder others could write in, and a race of one second; closing it means finding every other pool and asking each. You did not ask for it. Revisit when: someone meets it, or runs such pools with
  folders others can write in. Waits on it: the entry in docs/limitations.md only.
  - (a) A known limitation (Recommended).
  - (b) One look at the folder through every other pool that lists the disk, right after it is closed.

## Candidates, never agreed

Kept so they are not lost; none is planned until the user picks it.
- Footprint ideas the 0.55.5 measurement found and did not propose: a compare thread count, the sqlite cache size,
  slimmer watch records, `python -OO`, `PYTHONMALLOC=malloc`.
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
- The monitor thread wakes every 3 seconds (POLL_WAIT_SECONDS) to run a pass that is due once a minute (round 0.55.7's final review,
  2026-12-05; 0.55.6 does the same): waiting for the time left would wake it once a minute on an idle daemon.
- The pool restore tests could put the real syncfs back, as tests/test_restore_power_loss.py does (round 0.55.7's final review).
- A batch that deletes one file writes about twice what a batch that creates one does (round 0.56.1's Task 19, the test VM, an f2fs
  image, a tree of 12,000 files, 0.56's code: 638 KiB against 289 KiB a batch, with fewer checkpoints); not investigated.
- Cases round 22 reasoned about and never ran: a mount below a new folder whose parent moved out, the overflow
  restart's walk meeting a folder made in the batch, the settle's placement window.

## Closed

The closed rows, the answered and decided questions and the releases, newest first: `docs/progress-closed.md` (moved there word for word on 2026-12-19, the user's words of that day through chief: "cleanup / archive their progress file so they don't explode their context").
