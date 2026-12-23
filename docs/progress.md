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
user's pick 2026-11-14, "Fixes round (Recommended)". State: 0.56.2 live (2026-12-21, Q132 (a), the user's answer; its record `docs/progress/r0562.md`). The round after it, **0.56.3**, is built on
branch `r0563` from main f2cf03e: spec `specs/2026-12-21-r0563-design.md`, plan `plans/2026-12-21-r0563.md`, record `docs/progress/r0563.md` (each part D1 to D9 and F1 with its commits; how the restore
on pools came to its shape). Tasks 1 to 10 and 13 (the final review: ready with fixes; its fix wave and one last small pass, to 29494c5) are done. The suite in the container on the final tests: 13,305 passed, and only root's own tests failing, as ever. Left, in this order:
- (Done on 2026-12-23: Task 11, the sessions in the test VM, and Task 12, the release gates and the return to 0.56.2: green, but for one test that expected the older behaviour as root, corrected.)
- The release question to the user, asked as Q155 (2026-12-23); then the look at the live service right before the restart (Q136, Q137), the roll-out and the push.

For the round after 0.56.3 (0.56.4 proposed, branch `r0565`; spec `specs/2026-12-23-r0565-design.md` and plan `plans/2026-12-23-r0565.md` written there on 2026-12-23, twelve tasks, row P8's memory of a large batch first among them; Tasks 1 and 2 building, Task 3 waits for Q156): row P26 first, then the deferred entries whose "Revisit when" names it, the first a vault entry past the path limit, which two replays of an older design check would have the
first backup leave out (found by another session, run on this round's code on 2026-12-22). The row's history, word for word: `docs/progress/p1.md`.

**P3. The no-copy move into a new folder.** Source: `specs/2026-11-23-no-copy-move-design.md` and `plans/2026-11-23-no-copy-move.md`;
the known limitation "A folder or file moved into a new folder is copied whole". Behind it: the user's pick 2026-11-12, "Fixes +
lightness, one round (Recommended)", offered with "the no-copy move into a new folder gets its own design round after", and their Q24
(a), "Build it (Recommended)" (2026-11-26). State: RELEASED in 0.55.8 (2026-12-06); open for one thing: the cold figure from the live
backups (the replay time of the first linked move against the same job's latest like copy before it, spec section 9), which waits for
the first `Reused` line in the daemon's log (none from the deploy to 2026-12-15 09:13 PST). The row's history, word for word:
`docs/progress/p3.md`.

**P26. The restore in today's form: what its reviews left, fixed where a small fix is there, else asked as a known limitation.** Source: the findings of round 0.56.3's reviews that were left to row P25's new form, which is not built (Closed, 2026-12-22). Behind it: the user's answers of that day, "Fill it in place, as today" and "Close it itself, as today" (Q147, Q148). State: SORTED on 2026-12-23 (27 findings: 12 fixed by three small changes, 2 known limitations, Q153 and Q154, decided that day (Closed): the second's entry is written with the build, with its way out, 12 no issue, 1 a design of its own: the deferred entry on a path given through a link); a prototype ran the same day in the container: on the stand-in pool a disk that came back lost files in 28 of 72 cases on 0.56.3 and in none with A and B. BUILDING on branch `r0565` (from 0.56.3 as gated). The changes, for the round after 0.56.3:
- A: each file is put in place by a hard link, which replaces nothing, in place of a rename: a pool's disk that is mounted back while a restore copies keeps its files, and a folder of the operator's at a file's name is never removed.
- B: the look at the pool's disks comes before a batch is put in place, not after it, and stops the restore where a disk has come back or joined: what a run again needs, as it does replace.
- C: a disk that /etc/fstab names inside the restored folder and that is not mounted is refused where the version holds files there; a whole job about to be refused for space is judged by what its newest version really takes; three printed ways out put right.
BUILT (15 code lines more; 0 of 72 cases lose a file) and reviewed on 2026-12-23: its fix round, which also refuses a folder's restore in place while another disk is mounted inside it, was reviewed the same day: not on to the test VM yet. A second, small fix round runs: `--accept` stopped part way hands nothing over, and one rule takes the place of the questions asked of a disk that comes late: one that was not there when the restore began, and is there now, stops it. Next: its re-review, then a real pool in the test VM.

**P27. How the daemon writes its later copies into a version's folders.** Source: a reading of the code around row P26 (2026-12-23), outside its change. State: its design is being written. It touches the same copies as the round after 0.56.3's part E1, item 6; which of the two is built first comes with the design.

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
none of it (sampled 2026-12-21 at a restart, 17:25:05 PST, from which the uptime now counts); the next one, sampled on 2026-12-22 (602,173 entries,
where the day before's had 2,522): the daemon alone peaked at 940 MiB (anonymous, resident and swap), about 1.3 KiB an entry, went back to 312 MiB at the commit and to 258 later, 175 before it: so the peak follows the batch, and what is kept grew by 83 to 138 MiB, live or not given back, not told apart. Its memory peak (13.5 GB) counts the page cache and says nothing here.
Another lead (2026-12-22): the footprint test's daemon keeps some 14 MB more after its burst in about one whole suite of eight (48.6 to 53.0 MB against 35 to 40 alone), on heads far apart; what holds it is not known.
The readings, word for word: `docs/progress/p8.md`.

## Questions waiting for the user

The answered and decided questions, by round and one by one: `docs/progress-closed.md`.

Q136 to Q140, Q142 to Q146, Q149 and Q150 were decided on 2026-12-22, and Q147 and Q148 answered by the user that day; Q151 and Q152 fell away with them; Q153 and Q154 were decided on 2026-12-23 (all Closed).

- **Q155 (row P1): roll out 0.56.3 now?** It is built, finally reviewed and gated (`docs/progress/r0563.md`).
  What changes for you: a restore onto a mergerfs pool gives every folder its owner and mode on each disk, and it refuses, before it changes anything and with the way out printed, where files would land under a disk that is not mounted, where a folder's move aside could leave a part behind, or where another user could change what it writes. A large sparse file (a core dump, say) counts what it really takes against
  a job's size limit, so fewer old versions go early. The newest version's folder removed by hand is noticed, and its files are copied again. What it costs: one restart of the service (about 45 seconds until every job has had its first pass, as last time), and at the first start one walk of each job's newest version. Going back to 0.56.2 works, from an idle daemon. New known limitations: the entries of docs/limitations.md
  approved on 2026-12-21 to 12-23 (Q135 to Q150, Q153; chief's decisions but for the user's own). Looked at on 2026-12-22: no live job would lose an old version early at the restart, and every vault disk has ample free space.
  One thing to know of the gates: one test of the whole suite failed at the gated commit, as it expected the older behaviour as root; it was corrected and its file run again, not every gate, as no line of the program changed.
  Waits on it: the merge into main, the restart, the push.
  - (a) Roll out now (Recommended): merge, back up the rule file, restart the service, check it, then push once chief has looked at the scrub.
  - (b) Not yet: 0.56.2 goes on as it is; say what it should wait for.

The questions below are the next round's (0.56.4), from its spec (`specs/2026-12-23-r0565-design.md`, branch `r0565`) and row P26; its build waits on them part by part, and none of them holds 0.56.3. You asked for none of these limits in words.

- **Q156 (E2). A backup killed over a file whose path is too long: the small fix, or the larger design?** Such a file's path in the vault is longer than Linux allows (4,095 bytes), left by a release before 0.55.7 or by a vault moved to a longer path. Today a backup killed while the newest version holds one stops that job at every start until the vault's path is shorter. None of your vaults held one when it was looked at. Your words: "Accept: leave it out, warn (Recommended)" (2026-11-09); with (a) it stays in the newest version, named, as today.
  - (a) The small fix (Recommended), 14 lines: off a pool, the kill of a backup that changed nothing near that file no longer stops the job; one that did still can. The larger design is dropped.
  - (b) The design: the first backup leaves the file out, for 300 to 540 lines added and removed where every version is written; once the older versions are pruned the vault holds the file no more.
  - (c) Neither: a known limitation; the way out is a shorter vault path.
- **Q157 (E3). After the fix a full vault disk can still stop its jobs until a person frees a little. A known limitation?** You see `database or disk is full` at every attempt; no version is lost. It takes about 30 KB for a small job and 100 KB for your largest, where today it takes some 84 MB. Any of your jobs can meet it, if its disk has a few KB left just as a backup ends. SQLite cannot write with less. Looked at again if a job meets it.
  - (a) Yes (Recommended), one entry with the one you have on a full disk at the first start.
  - (b) The daemon then removes the oldest version, below what Keep N asks for: it goes on by itself, and history gets shorter than you set.
- **Q158 (E5). The daemon goes on following a link on a job's monitored path. A known limitation?** The path in a job's row is resolved at every start and by every command. If a folder on it is replaced by a link, the next start backs up what the link leads to: the next version shows the old files as deleted, older ones keep them, the log says `has dirty Path Monitoring. Changing to <path>`, and the row holds the new path. Until that start a restore in place refuses such a link.
  Only a job on a folder that another user can replace meets it. The daemon cannot know which of the two you mean. Looked at again if a job meets it.
  - (a) Yes (Recommended): after a start whose log has that line, look at the row.
  - (b) A later design: the row keeps the path as you wrote it, and a turned link stops the job until you say which tree is meant.
- **Q159 (E6). A user who can mount inside a monitored folder can hold its job. A known limitation?** You see no backup and a `FAILED: waiting` line that names the mount, while it stands. Unmount it, or leave its folder out by the skip list. Only a job whose monitored folder holds another user's folders meets it. Whatever we ask such a mount, that user answers. Looked at again if it is met. Your words: "The whole job waits" (2026-12-09).
  - (a) Yes (Recommended); no code changes.
  - (b) Never wait for a pool that another user serves: 6 lines go, and nobody can hold a job; a disk out of such a pool, or such a mount over your own pool, then reads as files deleted.
- **Q160 (E7). A backup killed between two steps and its new folder then removed by hand, off a pool: a known limitation?** You see nothing: the files that had not changed are then in no version, old or new, until each changes. It takes a vault on ntfs3, NFS, an older ZFS or FUSE (none of yours is), that kill, that removal, and one single entry at the top of the monitored folder. A fix is 12 lines for four things that must meet. Looked at again if a vault goes on one.
  - (a) Yes (Recommended), a clause of the entry you have for a pool; every line that names such a folder now says not to remove it.
  - (b) The fix: the next backup copies the files again and says so; older versions still lack them.
- **Q161 (E1). Should Python use the C library's memory allocator (`PYTHONMALLOC=malloc`, one line in the unit)?** An idea of November, never agreed, for all four jobs. It costs about 4% more of the daemon's own CPU at every batch (run: twenty batches of 100 files, five times side by side: 3.36 to 3.85 s with Python's, 3.48 to 4.02 with the C library's, more each time). It buys idle memory after a large batch: 26 to 28 MiB in place of 32 to 54 once the rest of E1 is in (50 to 63 today); after small ones next to nothing. Your words: "every little bit will sum up" (2026-11-03): the CPU is spent all day, idle memory a host can swap out.
  - (a) No (Recommended): the rest of E1 brings most of it, at no cost.
  - (b) Yes: the least idle memory, for those 4%.
- **Q162 (row P26). A restore run again after any failure puts the second of two names that differ in case over the first. Q154's limitation, in wider words?** Onto exFAT, FAT or a Windows share, which holds only one of `Makefile` and `makefile`, the first run names the second as FAILED; a run again, for whatever cause, puts it over the first with no word. Q154 (2026-12-23) spoke of a stopped restore alone. The way out is the same: restore into an empty folder instead, or onto a filesystem that tells upper case from lower. The vault holds both.
  No job of yours meets it in a restore to a Linux disk. A fix lists the folder for each file replaced. Looked at again if someone meets it.
  - (a) Yes, the wider words (Recommended).
  - (b) List the folder in a run again: about 5 lines, slow in a folder of many files.
- **Q163 (row P26). A pool's disk that comes back in the moment a restore run again puts a batch in place loses its files of that batch's names. A known limitation?** You see the restore fail and name that disk; its own files of those names, 1,000 at most, are replaced by the version's. A first run replaces nothing. A restore onto your pool can meet it, so your two jobs with a folder there. A look for each file narrows the moment and does not close it. Looked at again if it is met.
  - (a) Yes (Recommended), a clause of the entry on a disk that joins a pool during a restore: mount none back until it is done.
  - (b) A look before each file: one more call a file, a shorter moment, not none.

## Candidates, never agreed

Kept so they are not lost; none is planned until the user picks it.
- Footprint ideas the 0.55.5 measurement found and did not propose: a compare thread count, the sqlite cache size,
  slimmer watch records, `python -OO` (`PYTHONMALLOC=malloc` is asked as Q161).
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
