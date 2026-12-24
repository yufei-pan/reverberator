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
user's pick 2026-11-14, "Fixes round (Recommended)". State: 0.56.3 LIVE (2026-12-23, Q155 (a), the user's answer; its record `docs/progress/r0563.md`: each part with its commits, the gates, the roll-out), pushed the same day at a1f4707. Next: the round after it.

For the round after 0.56.3 (0.56.4 proposed, branch `r0565`; spec `specs/2026-12-23-r0565-design.md` and plan `plans/2026-12-23-r0565.md` written there on 2026-12-23, twelve tasks, row P8's memory of a large batch first among them; its questions, Q156 to Q166, decided that day (Closed); all its tasks merged there, with them the fix of a stop that a start could lose and two tasks more: a job whose lost folder became a link into its own vault waits, where it backed the vault up into itself; a restore looks at no name in its own new folder before its copy. The final review of the whole branch, a security review beside it, one fix pass and its re-review: done on 2026-12-24, nothing open. The release gates and the return to 0.56.3 in the test VM: through on 2026-12-24 (its record `docs/progress/r0565.md`). Next: the user's pick for the release, Q171. The round after it, 0.56.5 proposed, has begun on branch `r0566`: rows P28 to P31): row P26 first, then the deferred entries whose "Revisit when" names it, the first a vault entry past the path limit, which two replays of an older design check would have the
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
BUILT (15 code lines more; 0 of 72 cases lose a file) and reviewed on 2026-12-23: its fix round, which also refuses a folder's restore in place while another disk is mounted inside it, was reviewed the same day. A second, small one: `--accept` stopped part way hands nothing over, and one rule takes the place of the questions asked of a disk that comes late: one that was not there when the restore began, and is there now, stops it. Its re-review cleared it for the test VM and found one part to take out: what a restore's last sync asks of a disk that joined, which had the same restore run again copy everything. A closing pass took it out with the last small points, and the marker of a stopped restore stays on the disk that holds it: MERGED on `r0565` on 2026-12-23, some 40 code lines fewer than before it. On a real pool in the test VM on 2026-12-23 and 24: its tests pass as root, a disk that comes back keeps its files. It closes with 0.56.4's release.

**P27. How the daemon writes its later copies into a version's folders.** Source: a reading of the code around row P26 (2026-12-23), outside its change. State: ANSWERED by the user on 2026-12-23; what they picked is built, reviewed and merged on `r0565`. It closes with 0.56.4's release, whose record holds their words.

The round after 0.56.4 (0.56.5 proposed), rows P28 to P31. Source: the deferred entries of `docs/limitations.md` that name it; specs `specs/2026-12-24-r0566-restore-design.md` and `specs/2026-12-24-r0566-daemon-design.md` on branch `r0566`, both checked by fresh readers on 2026-12-24. Behind them: "Fixes round (Recommended)" (2026-11-14).

**P28. On a vault that does not tell upper case from lower, no version loses anything through a second name.** Graver than its entry said (run in the test VM, 2026-12-24): a rename that changes the case alone, or a new folder `sub` beside `Sub`, can take the first out of every version, older ones too. Two steps: A, older versions never lose anything: BUILDING on `r0566`; B, the second of two such names is left out with its line, as the user picked for what a vault cannot hold ("Accept: leave it out, warn (Recommended)", 2026-11-09; Q179 (a), chief's decision, 2026-12-24): next, once A, P29 and P31 are merged.

**P29. History and restore after a change of a job's path.** Each version is read by the path its job went by then; a restore says whose files it hands out, where today it hands out another folder's with no word. State: a first build (`r0566b`) guessed the path from the files and is dropped after its reviews; BUILDING anew on `r0566f`: each version writes down the path its job went by (Q183).

**P30. A restore run again onto a filesystem that takes `Sub` and `sub` for one folder; a read-only file restored alone onto a Windows share.** State: MERGED on `r0566` (2026-12-24), reviewed twice; its tests on real filesystems wait for the test VM. Q180, Q182.

**P31. A lighter comparison of the whole tree, and its look on a CIFS vault.** The newest version's folders are read once a start, not at each comparison (Q175 (a), chief's decision); links that a share lists as files are told apart; the monitor thread's wake-ups (Q176 (a), chief's decision). State: BUILDING on `r0566d`.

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
Read at 38 hours' uptime on 2026-12-23, idle: 263.5 MB anonymous (13.1 resident, 250.5 in swap), flat for the 13.7 hours since that batch, peak 1,059 MB; no child process in the service. That batch was 717,857 rows, 587,671 of them deletes (folders with many
files removed). So the cause is the batch, and the answer the round after 0.56.3's part E1: its first part and its one release after a batch are merged on branch `r0565` (a delete holds 1,031 bytes an entry before it, 626 after; run), its copies in parts too (a first version of 300,000 files peaks at 65 MiB in place of 473; run).
0.56.3's daemon runs since 2026-12-23 13:43:33 PST: the count of days starts anew there (housekeepd reads it on 2026-12-25).
Another lead (2026-12-22): the footprint test's daemon keeps some 14 MB more after its burst in about one whole suite of eight (48.6 to 53.0 MB against 35 to 40 alone), on heads far apart; what holds it is not known.
The readings, word for word: `docs/progress/p8.md`.

## Questions waiting for the user

The answered and decided questions, by round and one by one: `docs/progress-closed.md`.

Q136 to Q140, Q142 to Q146, Q149 and Q150 were decided on 2026-12-22, and Q147 and Q148 answered by the user that day; Q151 and Q152 fell away with them; Q153, Q154, Q156 to Q166 were decided on 2026-12-23, Q155 (the roll-out of 0.56.3) answered by the user that day, Q167 and Q168 decided that day too, and Q169, Q170 and Q172 to Q179 on 2026-12-24 (all Closed).

**Q171 (round 0.56.4). Roll out 0.56.4 now?** Its reviews and gates are through (`docs/progress/r0565.md`). What you get: a large batch takes a fraction of the memory (a first version of 300,000 files peaks at 65 MiB in place of 473); a stop is heard within 3 seconds while a backup runs; a restore onto a pool keeps the files of a disk that is mounted back meanwhile; files missing from the newest version are told and copied again; new vaults and a new log folder are closed to other users. The roll-out: the rule file backed up, main fast-forwarded, one restart, whose first pass compares every tree once, a health check, then the push. Going back to 0.56.3 was run in five states. What waits on it: the push, and rows P26 and P27.
- (a) Roll out now (Recommended).
- (b) With the host's next reboot: one restart fewer, the push a day later.

The round after 0.56.4 again: four from its reviews. None holds the build.

**Q180. An accepted limit gets a clause: two folders whose names differ in case alone, restored onto a filesystem that takes them for one, become one folder "with the files of both".** They do, and with the owner and mode of the one met first (run in the container on a stand-in; 0.56.3 and 0.56.4 the same). The entry (approved 2026-12-23) does not say that. Their words: "easy browse / restore" (2026-11-04).
- (a) Add "and the owner and mode of one of them" (Recommended).
- (b) Refuse the second folder: its files are then not restored there, with a line for each.

**Q181. Q175's limit is a little wider than it said: not only a hand takes files out of the newest version unseen.** A vault on a file server (SMB, NFS) lies behind one mount here: when the server itself loses one of its disks, nothing on this machine shows it, and from this round on the next start tells what is missing, where 0.56.4 tells it at the next comparison of the whole tree (reasoned). For a vault on a disk or a mergerfs pool of this machine nothing changes. None of the user's vaults is on a file server.
- (a) Say it in the entry (Recommended).
- (b) Look at each comparison where the vault is on a network filesystem: the program would have to know such filesystems by a list of their names.

**Q182. A read-only file restored alone onto a Windows share can, in two rare moments, replace a file that another machine made there while it copied, with no line: a known limitation?** One whose name differs in case alone, where a program here lists the folder just as the copy ends; or any name made in the few milliseconds of the last step itself (read in the kernel's source; the outcome run on a stand-in). 0.56.4 leaves that file and says so, but there every read-only file restored alone comes out hidden and writable (run in the test VM). Every other file goes as in 0.56.4. The entry this round mends was a deferred one ("Fixes round (Recommended)", 2026-11-14).
- (a) Yes (Recommended).
- (b) Leave the fault as it is in 0.56.4: hidden and writable, and nothing is ever replaced; its way out is a restore of the folder the file lies in.

**Q183. Q174 anew, as its ground was wrong: a restore of a version made before 0.56.5, while the job went by another path, can still hand out another folder's files with no word. A known limitation?** Q174 said "1 or 2 in 2,000 versions", by a rule that guessed the path from the files; the reviews broke that rule (an oldest version that is kept alone was told wrong up to one time in three), so it is not built. In its place each version made from 0.56.5 on writes down the path its job went by, and is told right every time (23,806 checks, none wrong). Versions made before that hold nothing of the kind: they stay as 0.56.4 shows them, with one line more where a name in their list lies outside today's path, and go by themselves as a job's versions are pruned. Looked at again if somebody meets it. Their words: "easy browse / restore" and "simpler and smarter is better".
- (a) Yes (Recommended): exact for every version from now on, nothing guessed.
- (b) Guess for the older versions too, by a better rule: right in all but 7 of 5,615 while every version is kept, wrong for one in ten where two are kept; some 25 lines, slower on long vaults, and wrong at times for a job whose path never changed while a disk of its pool is out.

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
- Cases round 22 reasoned about and never ran: a mount below a new folder whose parent moved out, the overflow
  restart's walk meeting a folder made in the batch, the settle's placement window.

## Closed

The closed rows, the answered and decided questions and the releases, newest first: `docs/progress-closed.md` (moved there word for word on 2026-12-19, the user's words of that day through chief: "cleanup / archive their progress file so they don't explode their context").
