# Progress

The open work on reverberator: every part of an agreed design, release plan or roadmap that is not finished, one row
each. Read this file whole when a session starts, after every compaction, clear or restart, and before saying how far
the work is or that nothing is left. A row changes in the commit that changes its work, and leaves the open list only as
done (with its commit or release) or as dropped (with the user's words and the date). History and reasoning live in the
specs, plans and commit messages, not here.

First written on 2026-11-14, with 0.55.5 live (main 720e518), from every spec and plan in `docs/superpowers/`: each
part's state was taken from the code and the commits, not from notes. An audit against the user's own messages
(2026-11-14) added P16, Q8 (closed the same day) and three candidates, moved P9 to the candidates, and corrected P7, P8,
Q5 and the closed list. On 2026-11-14 the user picked the fixes round as the next work: round 0.55.6, branch `r0556`.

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

**P1. The deferred entries of `docs/limitations.md`.** Source: the entries whose kind is deferred. State: round 0.55.6
(branch `r0556`), which took the entries whose "Revisit when" named the round after 0.55.5, is released (2026-11-26:
Closed; its build, measurements, rulings and Calls to confirm are in `docs/progress/r0556.md`, its ledger in the
git-ignored `.superpowers/sdd/2026-11-15-r0556/progress.md` of the worktree). Next: round 0.55.7, its fourteen deferred
entries for the round after 0.55.6: its spec (`specs/2026-11-22-r0557-design.md`, 2026-11-22) is written, checked by
fresh agents four times and revised after each (a step back redesigned two parts that drew findings in every round);
its questions Q20 to Q23 are decided, each on its recommended option (chief's decisions, 2026-11-22; Closed); its plan
is written (`plans/2026-11-22-r0557.md`, 20 tasks, on those options: a table at its top and a [Q<n>] mark on each task
say what another answer would change). Building since 2026-11-28 on branch `r0557` (worktree `.worktrees/r0557`, from main 446f4a5) by
subagent-driven development; its ledger is the git-ignored `.superpowers/sdd/2026-11-22-r0557/progress.md` there. Done:
Tasks 1 to 3 (the walk; the length rule counts the next version; the growth scan, 5d936d2 and its fix 4b2cc5d), each
reviewed and fixed; Task 4 (the bound at a folder move, 5794ead..5031646), reviewed, redesigned after a step back (the growth
scan takes every row at its place whatever the batch moves; the bound only leaves out, its lines the batch's check's) and
fixed; Task 5 (a failed look at the version is no "not there", the version side, 4f33e35..96b985c) reviewed and fixed; Task 6 (a failed look at the monitored tree is taken as there, and one UNREADABLE ending for every folder
line, 6c6296d..dbcb244) reviewed, redesigned after a step back and fixed. Task 7 (history from what the replay applied, 2172c36..cbbaf5d)
built, reviewed and fixed seven times (every round's findings landed in how the replay's evidence says what a version holds; the
last rounds removed every look at the version's rows after the replay as evidence of it). Task 5's version look on a path past the limit says
no attempt can look at it (16deada). A probe then found that removing an entry already past the limit by hand, the remedy the docs and Q29
gave, does not reliably let the job go on; a fresh agent checked that part's design (the agent rules' step back): the way out is the vault's
path made short enough again (run), so its lines, docs and Q29 changed to it (5e44932 to 94e5392), with no code beyond the two lines; a last
wording pass followed (6cab34b). Task 8 (one record of each pool mount's disks, in the daemon, daadc89) and
Task 9 (that record kept across a restart, 8d3f2ed..8310b8d) built, reviewed and fixed. Task 10 (the flush asks the pool's own check, 2b9d00b..dc4dc2a)
built, reviewed and fixed. Task 11 (a paused inner disk looked for on each disk of a pool, 74aac91..744c7e9) built,
reviewed and fixed. Task 12 (the inner mount set out of the root's record, 1fdbdd6..7471c35)
built, reviewed and fixed. Task 13 (every mount table the monitor reads feeds the set, adfc068..b69e5dd) built,
reviewed and fixed. Task 14 (the monitored folder's own metadata makes a version, 70c40fa..8eb819b) built, reviewed,
redesigned after a step back (the batch reads the root once, and that reading is the record and the row) and fixed. Task 15 (a
restore's look, once per batch of copies, 1849cb8..2f036a9) built, reviewed, fixed eleven times, with a design check after the seventh (a
restore by a user other than root judges a place beyond a folder it cannot search by the mount table; the marker's refused folder sync goes
through the claim's handle); its questions are Q33 to Q36 below. Task 16 (a textless link at a put-back place is written again) built,
reviewed and fixed (Q37 withdrawn), Task 17 (the small items), Task 18 (the decided questions' entries), Task 19 (version 0.55.7) and
Task 20 (the test VM gates) done; the final whole-branch review (2026-12-05: ready to merge with fixes), its one fix wave, a residual pass
and their re-reads are done (to dba36a9). The round is built and gated: the whole suite in the container matches main's, and in the test
VM as root it passes, with the pool, crash and power-loss runs (the record: `docs/progress/r0557.md`). Q33 to Q36 and Q38 are decided
(chief's decisions, 2026-12-05: Closed); their entries are written on `r0557` and reach main before the push. Q40 answered (the
user, 2026-12-05: Closed): rolled out inside 0.55.8 by one restart (Q46 (a), 2026-12-06 22:05 PST; healthy; pushed 16310f3). Q39
answered (a): its fix is P20 (released in 0.55.8). The build's questions Q28 to Q32 are decided (chief's
decisions, 2026-12-01: Closed); their entries are written with Task 18. After it: P3's build as its own round (0.55.8, released 2026-12-06 with 0.55.7's changes, Q46 (a)), then the
entries naming the round after 0.55.7 (P19's fixes among them) as round 0.55.9: its spec (`specs/2026-12-06-r0559-design.md`,
2026-12-06) is written from a check of each of its thirteen entries against 0.55.8's code (most probed in the container; the pool
restore's cause run in the test VM), checked by a fresh agent with six second opinions and revised twice (9e0420c, 0f4dbb2, 38bca53, each
revision re-read); the findings of both rounds kept landing in two parts (§5, names longer than the vault takes; §11, what a
batch could not read), so a fresh design check of those two parts (the agent rules' step back) gave their design, written in
7d4963b; re-read and revised a third time (4ba087d); its third re-read (2026-12-07) finds it ready for its plan once a fourth round of
fixes and calls goes in (§11 converging, no new design check; the calls: the pool option wait only under a path-preserving
policy, Q48 split into Q48, Q55 and Q56, a folder restore keeping its marker while a disk is out of the pool's list, the last flush
of a disk still mounted, §9's rule comparing the vault copy too); then the plan. Q57 below is new. Its questions are Q47 to Q54 below; it is built from the merged 0.55.8 on a branch of its own. Two entries wait for upstream fixes. Behind it: a deferral is planned work; the user's pick 2026-11-14,
"Fixes round (Recommended)".

**P2. Remove the 0.54 reader, prune and conversion code.** Source: `specs/2026-11-04-round19-vault-r-design.md` sections
8, 9 ("the 0.54 parts go in a later release") and 12 step 3; `plans/2026-11-05-round20.md`; commit 9ab7949 ("stays for
one more release"). State: not started. Still in 0.55.5: `decrement_stepper`, `VersionMoves`, `vault_chain_hop`,
`parse_chain_text`, `is_prune_temp`, the conversion, 72 lines marked "# goes with the 0.54 reader", the manifest's
`copy_version` column and `monitor_paths` key; six test files build 0.54 vaults (`STILL_054`). About 1,900 lines of code
plus tests. Next: its own round. A lost manifest then needs its layout found another way (`vault_layout()`,
`layout_known()`, `recorded_layout()`, `scan_gets_r_rules()`, `conversion_unfinished()`, the guards in `do_backup()`).
Behind it: the user's pick "Keep it one release" (2026-11-04). Every live vault was converted on 2026-11-06.

**P3. The no-copy move into a new folder: a design round.** Source: `specs/2026-11-12-r0555-design.md`, its opening and
"The user's words"; the known limitation "A folder or file moved into a new folder is copied whole". State: the design
study is done (2026-11-23, read-only; its brief, report and probes in the git-ignored `.superpowers/p3/` of the
worktree). Its route: leave the watcher as it is and act at the copy. When the replay is about to copy a regular file
and a file that left the version in the same batch compares equal in full, with the same mode, owner, mtime and
extended attributes, the previous version's file is hard-linked to the new place (the state a move leaves); anything
else is copied as today, so no order of events can make a version worse than a copy. It costs a read of both files in
place of a write, and no state at rest. A watcher route cannot reach the case: a probe saw a program's back-to-back
`mkdir` and `rename` arrive as an event in 2 of 300 runs, and every fix of 0.55.1 that filled that gap was fooled. On
the live host the study found it not urgent (its report, outside the repo, has the details). Its spec is written (`specs/2026-11-23-no-copy-move-design.md`, ef89365, 2026-11-23, on Q24's recommended
option with the places the other option changes marked [Q24]); where the code differs from the study it follows the
code (the table of released files is fed where each delete is applied, from what that delete took into the version
before; its Calls to confirm list each departure), and it adds Q25. The spec check is done (a fresh agent with the user's words, and five second opinions against the
code): its main finding is that on a vault with two renames (a pool, or no rename exchange) the deletes are recorded
before the replay, so as written nothing would link there while the estimate stopped charging; the spec was revised
from the findings (a8bef37: the feed also comes from those records; the compares run in parallel where the copies run;
Q24 gained a "not now" option and lists exactly what (a) narrows), and re-checked (no step back needed; new findings on
the candidate choice, the compare's timing, the roll-forward, the estimate's shortfalls and the docs texts). Its second
fix round is done (a1f9d7d); its findings kept landing in the same parts (how a candidate is found, the estimate's
prediction), the spec grew to 140 KB, and the lookup it was given misses the main shape below the top of the monitored
folder, so a fresh agent stepped back on the design (the agent rules' "Step back when findings repeat"). Its answer, which
the main session takes: the route stays, and its table of released files, the feed at the deletes and the search by
size and time go; a file is looked up by the names of the batch's deleted entries, at the same place below the deleted
one in the version before, the size books say whether the tree let it go, and the estimate asks the same lookup. It
finds `mkdir new; mv big new/` anywhere in the tree on every kind of job; a move that renames the entry stays a copy.
The spec is rewritten on it (bb67c8d, 2026-11-23; 100 KB from 140), and Q24 and Q25 here from it, kept in step since. Its fresh spec
check found it reaches the goal and that the size books' rule it rests on holds for every way the writer records an
entry; its findings (builder gaps, wording, the cold measurement taken from live backups as the standing decision says,
the compares bounded by `--threads`, one lstat only where a name matches) are fixed (7bc36d4), and a re-review of
the fix found no wrong result; its points (the compare pool's limits and errors, a link's flush and leftovers, test and
text gaps) are fixed in a second round (221a531), with the compare pool kept only if the build measures it faster
than one compare at a time; the review after that round found the findings repeating in the compare, so the last round
removed the parallel compare for one that runs on the replay's own thread, and cut the spec back to 106 KB with every
decision kept (a28f86b, 2026-11-23); a short check of that round found no bug, and a text pass followed (371dbad). The
spec is settled. Its plan is written (`plans/2026-11-23-no-copy-move.md`, 6fdd367, 9 tasks, on Q24 (a) and Q25 (a), with a table
and [Q24]/[Q25] marks for what the other options change), checked twice (nothing that could give a wrong version; the findings on test strength, venues and buildability fixed
in da6288c and ff87dd7, 114 KB, most of it test code); from here the build's own gates check its tests (each test's run
on the base and on its task, the per-task reviews, the final review). Done as a design round (2026-11-23). The build
(Q24 and Q25 are answered: Closed) starts on 2026-12-05, before 0.55.7's roll-out, on chief's decision of that day: branch `r0558`
(worktree `.worktrees/r0558`) from `r0557`, brought onto main again if the roll-out changes `r0557`; by subagent-driven development,
its ledger the git-ignored `.superpowers/sdd/2026-11-23-no-copy-move/progress.md` there. First a check of the plan against 0.55.7's
code, as the plan was written before 0.55.7 was built (done: the plan amended twice to the built code, cd2a5e1 and ce3f256).
Tasks 1 to 3 (the size books by rel and the writer's link verb; the names of a batch's deletes and the look for the old copy; the
full compare) built, reviewed and fixed (8b0b336..c08b028); Task 4 (the copy step links, the estimate leaves those files out, one
line a batch, the docs) built, reviewed, fixed and run as root in the test VM (d465a00..a96ca3f); Task 5 (the real watcher's
batches link what the spec says; its review moved the batch's names to every batch that deletes, so a folder moved into its own
old place links too, and corrected the docs of that shape) built, reviewed and fixed twice (715d1f7..4fbb276); Task 6 (the fuzz's
twin step and the builder's measurements; its review made the batch's names lighter: a million deletes 0.3 MiB of peak in place of
108 MiB) built, reviewed and fixed (4f9bf3e..ba27c59; its finding on a vault on the tree's own cloning filesystem is Q44); Task 7 (the
crash, power-loss and pool tests) built, reviewed and fixed twice (f667358..68de124; its pool sweep over a lost database found a gap in
the pool repair that predates P3: P22); Task 8 (the version number, 128b2de) done. Task 9: the real daemon's measurement is done (a
move into a new folder costs about 0.1 MB of vault, where 0.55.7 copied 102.5 MB for a 100 MB folder; with a size limit nothing is
pruned for it; d32ee68), the 256-seed fuzz passed, the release VM gates on 84a249b pass (2026-12-06). The final whole-branch review (2026-12-06):
ready to merge (its condition, those gates, met), no behaviour or test finding; its wordings applied (5ee2241, 437daee and after: the clauses of
unapproved limits out until their questions are answered: Q43 open; Q45 decided and written). Released in 0.55.8 (Q46 (a): the user's restart 2026-12-06 22:05 PST, healthy; main pushed at 16310f3). Next: after the deploy, the cold figure from the live backups (the replay
time of the first linked move against the same job's latest like copy before it, spec section 9), recorded in this row. Built as its own
round, 0.55.8, with P20 and P22. The main session's calls: build it (the user's pick of 2026-11-12 gave it its own design round), and the
proof is the full compare alone (no inode column: no format change, and an inode cannot show a write through a mapped
page that a compare sees).
Behind it: 2026-11-12, "continue next phase please" and the pick "Fixes + lightness, one round (Recommended)", offered
with "the no-copy move into a new folder gets its own design round after".

**P7. The live measurement after design R.** Source: `plans/2026-11-05-round20.md`, Rollout; the round 19 spec's real
writes after release. State: measuring. To measure on the current release: writes per backup of the busiest job and per day (the vault disks' lifetime write counters) against
the spec's 24 to 36 MiB a cycle and 0.6 to 0.85 GiB a day, f2fs GC's share, prune times, idle CPU, peak memory.
First readings, 2026-11-14 23:01 PST, 0.55.5 at 21 hours. Answered: between backups every vault disk writes 0.0 MiB a
minute (0.54.1: 16); prunes take 0.32 s at the median and 1.90 s at most (0.54.1: 14.3 and 26 s); memory is 19 MB
resident, 87 MB in swap, peak 158 MB. Idle CPU was 0.46% of a core with agents busy in the tree (0.54.1: 0.03%), so
not a quiet reading. Since the host's boot 6.1 days earlier, by the filesystem's own counters, the busiest job's vault
disk took 60 GiB (9.9 GiB a day): f2fs's background GC moved 48 GiB of it (7.9 GiB a day), collecting sections still
about 93% valid, three in four of its blocks node blocks; every program together wrote 9.4 GiB (1.5 GiB a day); the
checkpoints' own areas 1.9 GiB. The other three vault disks took 0.28 to 0.48 GiB a day. The disk is a member of a
storage pool that other programs write to, and the job's manifest lives on it.
Reading A, 2026-11-15 01:28 to 01:55 PST, around the busiest job's daily batch (01:36: a full comparison, 23,002
entries: 28,347 creates, 14,048 deletes, 1,117 modifies, 2,176 attribute changes; the oldest version pruned): the disk
took 5.17 GiB, the daemon's own data writes were 5.28 GiB, so the daemon was nearly its only writer; the GC moved 88 MiB
(2%) in the window. The files the batch copied are 4.63 GiB at their current sizes (2.3 GiB in one project's agent
folder, 1.0 GiB of release evidence, 0.7 GiB in three archives), which leaves about 0.46 GiB for the rest: inodes,
links, the manifest, the deletes. That split is an estimate: a moved file recorded by a hard link would move bytes from
the first figure to the second. Daemon CPU: 32 s for the batch. Against the targets: the spec's 0.6 to 0.85 GiB a day
was 24 hourly batches of 212 to 1,353 entries at 24 to 36 MiB each; the job now makes one batch a day (Q16, kept), whose
overhead of about 0.46 GiB is under the day target, and whose copied bytes are what the tree changed that day.
Why one batch a day: the minimum interval is a quiet time (a batch starts once the tree has gone that long without an
event, or at the maximum interval; the watcher's rule since the first release), and since 2026-11-12 the tree has had
one hour of quiet: the job's versions came at 11:27 on 11-12 (that quiet hour), 11:27 on 11-13 and 01:36 on 11-15 (the
24-hour maximum), and at the restart on 11-14; until 2026-11-09 it made about 24 a day.
Reading B, 2026-11-15 01:56 to 08:00 PST, hourly: after the batch the GC ran about five hours, one call a minute (its 60
s sleep), each moving one 16 MiB section (8 segments) about 94% valid: 4.09 GiB moved, 93% of the disk's 4.38 GiB of
writes in that time (the rest not attributed); from 07:00 it found nothing to move. With the 88 MiB during the batch,
the GC's tail was about 4.2 GiB against the batch's 5.17 GiB, and it gained 67 free segments (134 MiB) on a disk 6%
full: a section holding a few blocks the batch or the prune invalidated is rewritten whole, and `mode=lfs` reuses space
only through the GC. So `background_gc=on` drives it, not a lack of space; f2fs's valid-ratio threshold for the
background GC is set to 80, yet the GC took sections 94% valid (the threshold is for zoned disks; these are not). More
batches a day would likely mean more such tails (not measured), which bore on Q16 (closed: the user kept the rule). The
other three vault disks took 0.3 to 0.7 GiB each from 04:00 to 05:00 PST, 57 to 93% of it GC, while another job backed
up a database dump (the daemon wrote 192 MiB; the rest is not attributed, and the dump's own folder is on the same
pool).
Reading D, the 24 hours from 2026-11-14 23:01 PST: the busiest job's vault disk took 13.1 GiB, 4.5 GiB of it GC (35%);
the other three vault disks took 0.5 to 1.1 GiB each, 67 to 84% of it GC. The day held two of the job's batches: 01:36
PST (23,002 entries, reading A) and 22:41 PST (19,731 entries, 21 hours after the first, so started by an hour of quiet,
not the one-day maximum), whose GC tail falls after the reading. The daemon wrote 9.1 GiB in all and used 163 s of CPU
(0.19% of a core); in the last 15 hours, the second batch included, 28 s (0.05%; 0.54.1 idle: 0.03%). So the daemon's
own share is under the target: about 0.46 GiB a batch beyond the bytes that changed (reading A), and those bytes are the
tree's own changes, 3.5 to 5 GiB a batch now, which the spec's 24 to 36 MiB a cycle (hourly batches of a quieter tree)
did not foresee. P7 has measured all it set out to: writes, the GC share, prunes, idle CPU, memory. Q17's answer (the
user, 2026-11-17): background GC off on the four vault disks.
Carrying it out (a host change, the user's to run): one root script outside the repo, run by the user. It shows the daemon's state, each vault disk's options,
GC thread and counters; backs /etc/fstab up with a date; changes `background_gc=on,gc_merge` to
`background_gc=off,nogc_merge` in the four vault disks' lines only (checked before it writes); remounts each with
`mount -o remount,background_gc=off,nogc_merge <dir>`; then checks /proc/mounts shows both, the disk's `f2fs_gc-<dev>`
thread is gone, and no f2fs kernel line or daemon ERROR came since, and prints the undo. `nogc_merge` is needed too: in
kernel v7.0's f2fs, with `gc_merge` set the GC thread runs whatever `background_gc` says (`__f2fs_remount()` stops it only
when `bggc_mode == BGGC_MODE_OFF && !test_opt(sbi, GC_MERGE)`; `gc_thread_func()` has no check of the mode). No unmount
and no stop of the daemon: a read-write remount applies only the options given (`f2fs_apply_options()` masks by what was
specified), syncs only when going read-only, and changes nothing the daemon's disk checks key on (a mount's id, device,
root, source and type; the disk's ids); it can run mid-batch, waiting at most for the section the GC is moving. Next
reading, after the next large batch and over the 24 hours after: each vault disk's background GC calls and moved blocks
stay flat; the busiest disk stops writing within minutes of a batch's commit (no five-hour tail), and takes about the
batches' own bytes a day (reading D's 13.1 GiB less its 4.5 GiB of GC); the other three take 0.1 to 0.3 GiB a day; dirty
segments grow and free segments shrink by what partly emptied sections hold, with no foreground GC until free sections
run low (months on disks 6% to 31% full). The row closes with that reading.
Behind it: the goal (light), the spec's targets, and the user's words 2026-11-04, "ok, let me know the write numbers
when it's done", with their pick 2026-11-06, "Accept them (Recommended)", on two rehearsal numbers over the plan's lines.

**P8. 0.55.5's memory at the uptime of 0.55.4's baseline.** Source: `plans/2026-11-13-r0555.md`, Task 15 and the
rollout. State: two readings on 2026-11-14: 95 s after the start's last commit, anonymous 104.8 MB, none of it in
swap, peak 158 MB; at 14 hours (15:20), anonymous 91.2 MB (18.5 MB in memory, 72.7 MB in swap), resident 30.9 MB, peak
158 MB. Next: read again at two days' uptime, about 2026-11-16, against 0.55.4's 163 MB anonymous (18 MB in memory,
145 MB swapped) and 150 MB peak. The README (line 90) says idle memory stays near 35 MB, which the tests measured: live,
only the resident part is near it, as swap holds the rest. If the anonymous total stays far above it, find what holds
the memory and correct the line. A reading at 45 hours (2026-11-15 23:01 PST, 20 minutes after a 19,731-entry batch, so not idle): resident 86 MB
(74 MB of it anonymous), 39 MB in swap, peak 158 MB. housekeepd takes the reading (case 572, from 2026-11-16, the user's pick "Leave housekeepd a note (Recommended)"). 0.55.6 replaced 0.55.5
on 2026-11-26 01:24 PST after 12 days; a minute after its first backups it was resident 104 MB, none in swap, peak 178 MB. Behind it: the
user's pick "Trim, shrink, 2 arenas (Recommended)" (2026-11-13).

**P19. Check how design R's hard-link records behave on a mergerfs pool set to answer a cross-disk link with a
symlink.** Source: the review of P3's spec (2026-11-23). mergerfs's `link-exdev` option can make a link across its disks
succeed by writing a symlink in its place. A record that hard-links an entry into the version before (`keep_entry()`
through `link_or_copy()`, on a pool) would then leave a symlink to the tree's file there, and a later change of the tree's
file would show in the older version. State: checked 2026-11-23 in the test VM, on mergerfs 2.42.0 (the host's
version), with each `link-exdev` and `rename-exdev` mode (the probe and its logs are in the git-ignored `.superpowers/p19/`
of the worktree). No mode leaves a symlink where a hard link was asked. Under the create policy the pool tests use (pfrd,
not path-preserving), a link or a rename across disks is made on the source's disk: real hard links, which keep the old
bytes when the tree's file is replaced or removed. Under a path-preserving policy (epmfs) with `link-exdev=passthrough`, a
link answers EXDEV and `link_or_copy()` copies (the entry "A copy made where the vault refused a hard link" says so).
With any symlink mode of either option, mergerfs aborts on the call (an assertion of its own), and the pool is gone until
it is mounted again. Under `rename-exdev`, it has first moved the source into `.mergerfs_rename_exdev/` on the source's
disk, so after a remount the file is at neither name. That is an upstream bug; its report is drafted (Q26). So on this
version the record never takes a symlink. Then 49 real backups on a pool of two f2fs disks (epmfs, pfrd as the
control; a throwaway module in the same folder) gave three results. (1) Under epmfs at passthrough, a tree move between
disks gets EXDEV from `TreeWriter.rename()`; the replay's catch-all logs an ERROR with its traceback and deletes and
copies, and the same attempt commits with every version right. The moved bytes are stored twice until the old version
is pruned, and records across disks are silent copies (the refused-link entry). Every pfrd case passed with no ERROR and
no extra copy. (2) Under `rename-exdev` set to a symlink mode, the attempt fails on the abort. After a remount, the next
one rolls the cut tree forward and commits, every version right, but the file left in `.mergerfs_rename_exdev/` holds
its space for good once the version before is pruned. (3) Under `link-exdev` set to a symlink mode, every attempt needs
the same record's link and kills the mount again: stuck. Buckets: (2) and (3), and the symlink a fixed mergerfs would
make, are deferred to the round after 0.55.7 (the pool check reads both options through the control file and waits,
naming the option: the limitations entry "A vault pool that answers a cross-disk link or rename with a symlink breaks
the pool", and a README line). (1) widened an approved entry, so it was Q27, decided (a) (Closed): the entry "A copy
made where the vault refused a hard link" is widened, with a README clause, and the ERROR becomes a WARNING in the round
after 0.55.7 (the deferred entry "A move between a pool's disks logs an ERROR with a traceback"). An attempt already running when mergerfs dies
fails on the manifest's open error, whose text says to remove the manifest if the error stays. The next attempt does not
reach it: `wait_for_path()` checks the vault path with `os.path.isdir()`, which a dead mount answers False, so the job
waits (read from the code, not run; the run called `do_backup()` directly, so it met the error again). State: checked.
Q26 is answered (the user posts the report: Closed); its fixes ride the round after 0.55.7. The candidate fixes: read the pool's `link-exdev` through its control file, or compare the link's inode with
the source's. No vault is on a pool today. Behind it: the main session's call, on the goal (a version must hold the bytes
it backed up).

## Questions waiting for the user

Round 0.55.6's questions, from its spec (`specs/2026-11-14-r0556-design.md` section 26, 1e96eeb, where each is written
out at length), are all closed: the user answered Q9, Q13, Q14 and Q15, and chief decided Q10 to Q12 (2026-11-15).

- **Q41.** Q38 reopened: a monitored folder that is itself a mount point, with an N/A monitoring signature, goes blind after its disk
  is unmounted and mounted again, even for a second, and nothing says so (round 0.55.7's limitation texts, 2026-12-05: found by
  their writer from the code, confirmed by a re-read and by a test VM run of the real daemon on a mergerfs pool and on a plain
  ext4 disk; 0.55.6 does the same; no live job has this shape). Q38 was decided (chief's decision, 2026-12-05, Closed) on the reading
  that the next attempt records everything deleted and everything is copied back whole once the disk is back. The run shows more:
  (1) unmounted for a minute: the attempt fails, the retry records an empty version, and after the disk is mounted again nothing
  more is backed up (new and changed files missed for over three minutes, no line, no failure) until reverberator is restarted
  (or a Full Comparison Interval, off by default), whose version holds everything; (2) unmounted and mounted again within one or
  two seconds: no attempt fails and no version is recorded, but the job is blind from then on, files written after it never
  backed up, with no line at all (a gap of 0 s recovered). The cause, by reading: when the root watch is lost, the watcher sets it
  again at once on the bare folder under the mount point, and nothing later notices the disk mounted over it (the mount checks
  look only at mounts below the monitored folder). Options: (a) recommended: fix it (row P21, in 0.55.8): the monitor's minute
  pass compares each job's monitored folder (its device and inode, one lstat a minute per job) with the one its root watch was
  set on, and a difference fails the attempt, so the next attempt compares the tree and copies back what it missed, with its
  usual lines; Q38's entry keeps only the empty version a long unmount records; (b) a known limitation, its text corrected to the
  above (backups of such a job can stop silently after any unmount, until a restart). What waits on it: Q38's entry text, which
  says what the code does either way. The user did not ask for it; a backup that stops without a word goes against the goal.
- **Q42.** Four widenings of approved entries the re-read of the limitation texts found by reading (round 0.55.7, 2026-12-05;
  each is how the code already behaves, so a widening writes the limit down): (1) Q35's entry: a FUSE mount that refuses the
  restore's user (root too, when another user mounted it), at the restore's place on a pool's disk or on the way to it, made
  after the start and gone before the sync, is unseen for the whole restore, not one batch; (2) Q35's entry: a file restore onto
  a pool has no look between its start and its sync, so a disk added or mounted in that time and gone again is never judged;
  (3) Q38's entry: a plain disk's mount point behaves as a pool's; (4) "Kernels before 6.8 and the pool check": it holds on any
  kernel where a seccomp filter blocks statx. Options: (a) recommended: widen each entry, a clause each, approved as chief's
  decision; (b) leave them out (the docs then say less than the code does). Nothing waits on them.
- **Q43.** Three narrow cases where Q39's fix (P20) leaves an older version missing an entry, which the option the user picked ("the
  job stops before it writes ... nothing is written and every version reads whole", 2026-12-05) did not name (round 0.55.8, P20's
  reviews, 2026-12-05; each reasoned from the code, not run): (1) a disk with a longer path joining the pool during a batch: up to
  about a second of that batch's writes before the pool check fails the attempt; (2) a batch cut while the longer disk was out of the
  pool and rolled forward after it came back (the roll-forward compares the whole tree again, so likely narrower than this); (3) a
  pool disk mounted at a path shorter than the pool's own mount point, at a version number's new digit, holding an entry exactly at
  the limit: the new version names and keeps it past the limit (the approved entry of Q22), and a later write in its folder can put
  it out of reach in older versions, as on 0.55.7. No vault is on a pool. Options: (a) recommended: a known limitation, the three
  written into the new entry as a "Not seen" field (two of them were written there before this question was answered, and
  were taken out on 2026-12-06 until it is: the final review of round 0.55.8); (b) more checks for each (a look at the pool's disks
  during a batch, a scan at every roll-forward, a check of a disk shorter than the mount point), each for a case that needs an
  operator to change a pool's disks during or around a backup. Nothing waits on it: 0.55.8 can be built and reviewed meanwhile.
  The user's words it narrows: "every version reads whole" (the option's text, 2026-12-05).
- **Q44.** P3's link on a vault kept on the monitored tree's own filesystem, when that filesystem clones (XFS with reflink, btrfs):
  measured in round 0.55.8's Task 6 (2026-12-06). There `cp --reflink=auto` clones a file in milliseconds (a 1 GiB file in 3 ms;
  no data written), and from 0.55.8 a file moved into a new folder is instead compared in full, its two copies read once each
  (about 0.07 s a GiB from the page cache, about 0.7 to 1.4 s a GiB from the disk), before its link. The result is right and
  nothing is written either way; the link also spares the size limit the charge a clone gets for blocks it does not take, and on
  any other layout (a vault on its own disk) the link is as fast as the copy or faster (1 GiB 74 ms against 81 ms; 10,000 small
  files 1.3 s against 4.6 to 5.7 s). Options: (a) recommended: a known limitation, one sentence in the entry "A folder or file moved
  into a new folder is copied where it cannot be linked" and in the README; (b) skip the read where the filesystem's extent map
  shows both files on the same shared extents (about 30 to 40 lines, trusting the map over the bytes, which the design's "when
  unsure, a copy" argues against); (c) clone in that layout instead of linking (gives back the size limit's charge for blocks a
  clone does not take, and an inode a file). What waits: that sentence only; the build goes on. The user's words it bears on: "as
  light and as fast as possible" (2026-11-03).
- Round 0.55.9's questions, Q47 to Q54, from its spec: none holds the build (each section's fix is built either way; an
  answer (a) writes only text; (b) or (c) adds to that section's build, and Q54 (b) drops its section's bound instead).
- **Q47.** A file restore killed, or cut by a power cut, during its copy leaves its partial file. (round 0.55.9's spec, `specs/2026-12-06-r0559-design.md`, 2026-12-06; its section numbers below)
  - **What the operator sees:** a restore of a file (not a folder) killed (SIGKILL, the OOM killer) or cut by a crash or power cut
    during its copy leaves the hidden `.<32 hex digits>.reverberator-partial` beside the target, as large as the copy got, and no
    later restore of that file removes it (a resumed restore of the folder holding it may); restored in place, the next backup
    keeps it until it is removed and that version pruned. A stop (Ctrl-C, SIGTERM, SIGHUP, an error) removes it from this round
    (spec §12). Read from the code, not run.
  - **Why not fix it:** telling a dead run's leftover from a running copy takes a partial name fixed per target and a lock held
    through the copy; restores may write into one folder at once (the command locks are shared), and `cp -a` replaces the locked
    file for a symlink, which needs a route of its own: about 20 to 30 lines for this one case. A folder restore's marker covers
    it already.
  - **Revisit when:** such a file is found after a kill, or something kills file restores.
  - **Options:** (a) Recommended: a known limitation, "A file restore killed during its copy leaves its partial copy", and README
    line 70, which §12 narrows to the kill, as its line (remove the file by hand). (b) The restore makes the partial file itself,
    named from its target (a form `PARTIAL_COPY_NAME` reads), under an exclusive flock while cp writes; a later restore that gets
    the lock without waiting replaces a dead run's file, else it refuses; a symlink needs its own route; one more open and flock
    per file restore; NFS, which cannot flock, no better kept apart than for a folder restore.
  - **What waits on it:** the entry, and line 70's "a known limit"; until then line 70 says the kill as the deferred entry did.
  - **The user's words it narrows:** "Fixes round (Recommended)" (2026-11-14) put the deferred entry in this round, and the entry
    named a kill and a power cut beside the stop: (a) takes those two out of this round's work. The deferral's plan named only
    the stop ("a file restore's stop discards its own partial file"), which §12 builds. It bears on "easy browse / restore"
    (2026-11-04).
- **Q48.** A vault whose reported name limit is not its real one, or falls. (round 0.55.9's spec, `specs/2026-12-06-r0559-design.md`, 2026-12-06; its section numbers below)
  - **What the operator sees:** from this round a name past the limit the vault's filesystem reports, in bytes, is left out, the
    vault keeping what it holds of it (spec §5). Where that report is wrong or falls (reasoned from the drivers and the code, not run;
    the figures read in the kernel's source; E1 prints the pool's and exFAT's): (i) a vault that reports 255 and counts names in
    UTF-16 units (NTFS through ntfs3 or ntfs-3g, hfsplus, jfs; udf unchecked): a name past 255 bytes and within 255 UTF-16 units
    (up to 765 bytes of three-byte characters such as CJK; 86 CJK characters are 258 bytes, and 256 or 257 bytes take mixed
    characters) is left out with its NOT BACKED UP line, where 0.55.8 backs it up (only a tree that itself takes such names meets
    it), and the line's "longer than the 255 bytes the vault's filesystem takes" is untrue there, as the vault counts UTF-16
    units, not bytes; and such names 0.55.8 already backed up there are frozen after the upgrade: a change to one, or its delete,
    is not backed up, with the line, the newest version keeping its last copy. Both are a regression against 0.55.8. (ii) One
    reporting more than it takes (exFAT and vfat report 1,530 bytes, 255 × 6, and take 255 UTF-16 units), or a FUSE vault
    reporting 0: a longer name fails every attempt, as on 0.55.8. (iii) A disk with a shorter limit joining a pool whose versions
    hold longer names: the pool reports the shorter limit, and the rule leaves such a held name as it is: a change to it, or its
    delete, is not backed up, with its line; the next version keeps its last copy (it reads as before the change, or still there
    after the delete), and a move copies it where its new name fits and keeps the old place. Its own changes fail nothing; a
    write into the folder holding it (a sibling's record, the hand-over's copy of that folder) can still fail the attempt, as on
    0.55.8, where mergerfs places it on the short disk (rare); and one whose path in the next version would pass 4,095 bytes is
    removed from it by the growth scan, by path, as any grown entry is. On 0.55.8 a record of such a name that lands on that disk
    can fail every attempt. Each batch that meets one says so; older versions read as before.
  - **Why not fix it:** (i) and (ii): the exact answer is the disk's own, and on a pool it can differ by disk, so (b) is exact off
    a pool only, rests on the drivers' lookup (not checked yet: E1 runs it on an ntfs3 loop in the build's VM session, whatever
    the answer), and leaves (ii). (a) goes against the rules' "something the user asked for that doesn't work is always worth
    fixing": (i) stops backing up names 0.55.8 backed up. It is still recommended, as an NTFS, HFS+ or JFS vault on Linux is
    rare, no version is wrong, and each such name logs its line, which alerts. (iii): nothing records the limit the versions
    were written under, so a fall is not seen as one; stopping every backup while a held name is past it (P20's stop, for names)
    was dropped: the rule fails nothing for the name itself, and it would stop all backups for a copy kept and named, against
    the rules' "fail working, not loud". The rules count a wrong result always worth fixing; here each kept copy is named at every
    batch that meets it, as the approved entry does for an entry a version holds past the path limit. No version is wrong
    unnamed.
  - **Revisit when:** someone backs up such names onto a vault of one of those filesystems, or a pool gains a disk with a shorter
    name limit, or E1's ntfs3 look shows (b) exact.
  - **Options:** (a) Recommended: a known limitation, a clause in "A symlink or a path the vault can't hold is left out" for (i)
    to (iii), and README line 23's clause gains "a vault counting names in UTF-16 units (NTFS) can hold longer ones, which are left
    out too; a name a version already holds past the limit is kept as it is, its changes and its delete not backed up, with the
    line". (b) For (i), off a pool, a name past the reported limit is first looked up under the job vault (an lstat a batch):
    ENAMETOOLONG means refused, and it is left out; any other answer, the vault takes it, backed up as on 0.55.8. It writes
    nothing and off a pool removes (i), frozen names included; on a pool, and (ii) and (iii), unchanged. It rests on the drivers
    refusing a long name at lookup (ntfs3 and hfsplus, from memory), which E1's ntfs3 look checks first.
  - **What waits on it:** the clauses for (i) to (iii) and README line 23's (the base names clause is written with the build, Call
    7); under (b), the look.
  - **The user's words it narrows:** "Accept: leave it out, warn (Recommended)" (2026-11-09): (i) leaves out what the vault could
    hold, and freezes what 0.55.8 backed up there; (iii) keeps a held entry's last copy rather than leaving it out. Each is
    warned of at every batch that meets it.
- **Q49.** A held folder moved back whose listed names all drop out still makes a version. (round 0.55.9's spec, `specs/2026-12-06-r0559-design.md`, 2026-12-06; its section numbers below)
  - **What the operator sees:** from this round the check lists a folder the version holds before counting it a change (spec §9). One
    moved out and back, its metadata unchanged, every listed name of which drops out (each unreadable), still counts as a change
    by its first listed name: the batch commits a version that changes nothing, which under Keep N Versions pushes the oldest out.
  - **Why not fix it:** the check would read on into the folder before the locks (each file's tail, each subfolder's listing),
    reading what the copy reads again, for a folder every entry of which is unreadable. Weighed against it: under Keep N Versions
    the empty version takes a slot, so the oldest restore point goes one version sooner than it would, and with it that version's
    copies of what changed or went since; nothing the tree holds is lost. The rules count data loss always worth fixing; (a) is
    still recommended, as it takes a held folder moved out and back with every listed name unreadable, and the approved entry
    already accepts the same early prune for a batch whose changes are all left out.
  - **Revisit when:** such empty versions are seen.
  - **Options:** (a) Recommended: a clause widening the approved entry "A batch whose only changes are left out can still commit
    a version", as Q42 widens others, and a README line where line 72 went. (b) The check reads on into the folder.
  - **What waits on it:** that clause and the README line.
  - **The user's words:** it widens the entry approved with "Accept the race (Recommended)" and "Widen the entry (Recommended)"
    (2026-11-13); it narrows "Fixes round (Recommended)" (2026-11-14) only for this residue, which the deferral's plan (list the
    folder) does not reach.
- **Q50.** A symlink mode set on a vault's pool during a batch. (round 0.55.9's spec, `specs/2026-12-06-r0559-design.md`, 2026-12-06; its section numbers below)
  - **What the operator sees:** from this round the job waits while its vault's pool has `link-exdev` or `rename-exdev` at anything
    but passthrough (spec §1). One set during a batch, after its wait: on mergerfs 2.42.0 the batch's first cross-disk link or rename
    aborts the pool, every program gets errors until a remount (which loses a runtime setfattr, so the next attempt goes on), the
    attempt fails, and under `rename-exdev` one file or folder stays in `.mergerfs_rename_exdev/` until removed by hand. On a
    mergerfs that fixed the abort, that batch's cross-disk record links would be symlinks (an older version showing the tree's later
    bytes, with no line: `keep_entry()`'s and `hl_record()`'s links through `link_or_copy()` are not checked; only `link_kept()`
    checks the inode and copies), and a rename a symlink into the hidden folder.
  - **Why not fix it:** on 2.42.0 the mode aborts the pool inside mergerfs's call, never making a symlink, and no check of ours
    runs there. A symlink needs a future mergerfs that fixes the abort; then (c) fixes the link side. It takes an operator
    changing a live pool's option during a backup. On a fixed mergerfs the link side is a wrong version with no line, which the
    rules count always worth fixing; (a) is still recommended as on the mergerfs in use no symlink is made, so no version can be
    wrong there, and (c) is built when one is (Revisit when).
  - **Revisit when:** a mergerfs release fixes the abort (then build (c)), or a vault is put on a path-preserving pool.
  - **Options:** (a) Recommended: a known limitation, "### A symlink mode set on a vault's pool during a backup breaks the pool",
    and a clause in README line 64 (which §1 and §2 rewrite), with the way out, run in the build's VM session before it is written:
    mount the pool again (fusermount3 -uz, then mount: this also drops the runtime setfattr, so the job goes on), then remove what
    mergerfs left in `.mergerfs_rename_exdev/` on that disk, which no version needs (the attempt after the remount rolls the batch
    forward, every version right, P19's run; `TreeWriter.rename()` recorded the source into the version before by hard links first,
    so what was moved there holds only other names of that version's inodes). (b) The step's pool checks (the guard's once-a-second
    poll, each sync) also read the options for the guard's job vault: the window narrows to about a second, at two getxattrs per
    check. (c) Also compare each record link's inode with its source, as `link_kept()` does: the link side closes on a fixed
    mergerfs, at two lstats per record on a pool. The rename side and 2.42.0's abort stay: on a fixed mergerfs a move's rename
    across disks would leave the version's target a symlink into `.mergerfs_rename_exdev/`, which the batch's verification,
    comparing the target with the tree, copies over (reasoned), and the moved inode stays in that folder for good.
  - **What waits on it:** the entry and the README clause.
  - **The user's words:** it narrows none: it is one more limitation under "Support pools with a limitation" (2026-11-04).
- **Q51.** Commands do not see a disk out of a pool's list that the daemon never saw listed (before 6.8, any such disk). (round 0.55.9's spec, `specs/2026-12-06-r0559-design.md`, 2026-12-06; its section numbers below)
  - **What the operator sees:** history and restore (spec §4) warn only of a disk the daemon's pool-disks.json holds: one the daemon
    saw the pool list in this boot. (i) Before 6.8 the daemon keeps that record in memory only and writes no file, so commands
    read the pool without a disk out of its list and say nothing, as on 0.55.8. (ii) On 6.8 and later, a disk already out of the
    list at the daemon's first look after a reboot, or at its first start after the upgrade to 0.55.7, is in no record: the
    daemon does not wait for it (README line 81 says so; no approved entry does), and commands do not warn of it either.
  - **Why not fix it:** (i) such kernels have no unique mount ids, so the daemon keeps no file there (a remounted pool can keep
    its old id; 0.55.7's Q21); a file for commands only would hold the last run's record after a restart, until the daemon's
    first look rewrote it. (ii) the record is per boot, keyed by the mount ids a boot renews, so nothing the daemon keeps says the
    pool listed a disk before its first look; a record kept across boots would hold disks taken out on purpose while the machine
    was off (reasoned).
  - **Revisit when:** reverberator runs on an older kernel, or a disk out of a pool's list at boot goes unnoticed.
  - **Options:** (a) Recommended: a clause in the approved entry "Kernels before 6.8 and the pool check" for (i), and README line
    128's clause "a disk out of the pool's list that the daemon saw listed in this boot (from kernel 6.8; before it, none)" (in
    §4's text for that line); for (ii), a known limitation, "A disk already out of a pool's list when the daemon first looks is
    not seen", whose README line is line 81's sentence. (b) For (i), the daemon writes the file on such kernels too, for
    commands only, its start not loading it, so a restart of reverberator, the way out its texts name there, still empties its
    record: a few lines. Right after such a restart, until the daemon's first look at the pool rewrites the file, a command reads
    the last run's record, and warns (exit 1) of a disk that restart let go of. (ii) stays as under (a).
  - **What waits on it:** those clauses, the new entry and README line 128's; Q42's fourth clause widens the same entry, written
    together.
  - **The user's words:** none narrowed. (i) widens the entry approved on 2026-10-26 ("Known limitation (Recommended)"), widened
    since by chief's decisions (Q21 (a), 2026-11-22; Q34 (a), 2026-12-05), which hold the case before 6.8 only; (ii), on the
    daemon's side since 0.55.7, was never asked.
- **Q52.** On a pool, a disk out at a backup's last flush, then a power cut, hides that version until the next start. (round 0.55.9's spec, `specs/2026-12-06-r0559-design.md`, 2026-12-06; its section numbers below)
  - **What the operator sees:** on a vault on a mergerfs pool, a disk taken out of the pool's list just as a backup's last flush
    runs (after its change list is placed) and listed again, then a power cut within that disk's writeback or checkpoint interval
    (on f2fs about 60 s): the list's placement on that disk can be lost, so the version is missing from status, history and
    restore until the job's next start places it (`finish_r_commit()`). From this round that flush names the disk in a WARNING
    (spec §3); it cannot flush a disk the pool no longer lists. Reasoned from the code, not run.
  - **Why not fix it:** the operator sees the approved off-pool case, at most one version hidden and nothing lost; a later flush
    needs state kept for a window of seconds after a disk is taken out by hand during a backup.
  - **Revisit when:** a restore is run from another system right after such a power cut.
  - **Options:** (a) Recommended: a clause widening the approved entry "A power cut right after a backup hides its version until
    the next start" (written for a vault off a pool) to this case, and README line 50 the same. (b) The job remembers in memory
    that its last list flush passed over a disk, and flushes the job vault's folder on every disk once its next look finds the
    pool whole (its next wait's poll or batch): one flag and a few lines, one fsync per disk, only after that WARNING; a power cut
    before that look still hides the version.
  - **What waits on it:** that clause and README line 50's.
  - **The user's words:** it widens the entry approved on 2026-11-13 ("Accept it (Recommended)"); "Fixes round (Recommended)"
    (2026-11-14) put the deferred entry, which named this last flush, in this round; the fix names the disk but cannot flush it.
- **Q53.** A folder that stays unwatched: files written in it wait for a backup. (round 0.55.9's spec, `specs/2026-12-06-r0559-design.md`, 2026-12-06; its section numbers below)
  - **What the operator sees:** a folder the watcher could not walk or watch (unreadable, or its watch failed, at the inotify
    watch limit say) raises no event for what is written in it. From this round the watcher looks at it at each batch taken
    and, once it reads and its watch works, walks it and queues its scan (spec §11). On an otherwise idle tree, files written there
    wait for the first batch of any change and the scan's batch that follows it, or the next full comparison (the next start, a
    failed attempt, or the Full Comparison Interval, off by default), and the matched time holds. A folder whose watch keeps
    failing for want of watches stays unwatched while the limit holds (one walk and one add_watch a take, its `Failed to add
    watch` line once until it is watched); the first take after the limit lifts walks it and queues its scan, and until then
    files written there wait as above. The files are backed up late, not lost. From this round the matched time also holds while
    a path a backup could not read stays so (spec §11): full comparisons meanwhile read the xattrs of everything changed since, as
    that entry says for an unwatched folder.
  - **Why not fix it:** the watcher would have to try its unwatched folders on a period of its loop (which wakes every 3 s at most
    by default), costing for as long as a folder stays unreadable (a root-owned folder under a monitored home, for good), against
    "as light and as fast as possible" (2026-11-03); the retry already closes it at the first batch of any other change. What
    the retry costs now: at each take, one quiet look (an lstat, an open and its listing read through) per topmost unwatched
    folder still failing, and a walk for one that reads.
  - **Revisit when:** files missing from versions are traced to a folder left unwatched.
  - **Options:** (a) Recommended: a clause in the approved entry "A paused inner mount or an unwatched folder holds the matched
    time" (files written in an unwatched folder wait for the first backup after it reads and can be watched, and the scan that
    follows, or the next full comparison), whose "until ... the folder is watched again" gains "(from 0.55.9, the first backup after
    it reads walks it again)", and whose holders gain a path a backup could not read, until a look finds it readable (spec §11); and a
    README line where line 69 went. (b) The watcher also looks at its unwatched folders every 60 s on its loop
    (`FS_RECHECK_SECONDS`, the filesystem monitor's own period), the same look per topmost one, for as long as one stays unreadable:
    1,440 looks a day for each folder unreadable for good; the wait is then a minute at most.
  - **What waits on it:** that entry's text and the README line.
  - **The user's words:** it widens the entry approved on 2026-10-27 ("Known limitation (Recommended)"), whose "Nothing is lost"
    still holds; "Fixes round (Recommended)" (2026-11-14) put the deferred entry in this round, and its plan ("compared whole at
    the first backup that can list it") is built as written; files written later, with no event, are beyond its text.
- **Q54.** A top folder's record that cannot be written twice in a row, or beside other changes. (round 0.55.9's spec, `specs/2026-12-06-r0559-design.md`, 2026-12-06; its section numbers below)
  - **What the operator sees:** from this round a backup of nothing but the monitored folder's own change whose record cannot be
    written fails its attempt, and the roll-forward writes the record again (spec §8). When that write fails too, the roll-forward
    commits as 0.55.8 does: a version that changes nothing, keeping the version before's record, with the record's error line;
    under Keep N Versions or a size limit the oldest went at the first attempt. That takes the write failing at two attempts in a
    row while the hand-over's own write worked both times: a passing error twice, or, reasoned, a pool disk refusing what staging's
    disk takes (an error that lasts fails at the hand-over first, with no version, as on 0.55.8; a record grown past a quota or a
    folder's room is mostly trimmed, not failed). At most one each daemon run, and one more each time a write that worked fails
    again, as on 0.55.8, after one failed attempt (a FAILED alert). One more way to the same empty version, under either option:
    the root's metadata put back to the kept record before the retry; the roll-forward commits whatever it holds, an empty list
    then. And, as on 0.55.8, a batch with other changes whose record write fails commits its version without the root's new
    owner, mode, times or extended attributes, and the job's record trouble (`ROOT_META_TROUBLE` 'failed') then keeps every
    root-only batch from the locks: the root's new metadata is in no version, and history shows no root change, until a later
    batch with a change that survives its check writes the record, or a restart; a whole-job restore meanwhile gives the old
    metadata. Reasoned from the code, not run.
  - **Why not fix it:** failing every roll-forward too would retry the job, backed off up to once an hour, each retry a whole-tree
    comparison and a FAILED alert, on an idle job until the write works or another change comes; the version made instead is
    0.55.8's, and a record that cannot be written twice is a vault disk failing. The put-back way would need a roll-forward with
    nothing in it not to commit, and its cut tree to go: a change to every roll-forward for a change undone within a retry's wait.
    A batch with other changes is not failed for the root's record: that would hold back a version of real changes for the
    root's metadata alone.
  - **Revisit when:** such empty versions, or a root's metadata missing from versions, are seen with a disk that is not failing.
  - **Options:** (a) Recommended: a known limitation, "A top folder's record that cannot be written twice in a row makes a version
    that changes nothing", which also names the window after a batch with other changes, and README line 71 narrowed to it.
    (b) Every attempt fails until the write works (spec §8 without its bound): no empty version from a write that fails; the
    retries above; the entry and README line 71 narrowed to the put-back way and the window.
  - **What waits on it:** the entry, README line 71, and §8's bound.
  - **The user's words it narrows:** the deferral's plan, which "Fixes round (Recommended)" (2026-11-14) put in this round, named
    two ways: "the record written before the prunes, or no version when it cannot be and the batch has nothing else". The first
    is not built (spec §8: its only place before the hand-over is the newest committed version's folder, which would name a root it
    never had through the prunes, and for good after a kill there); (a) keeps the second for the first attempt only.
- **Q57.** `docs/lessons-full.md` passes 80 KB with round 0.55.9's lessons entries. It is 79.3 KB (2026-12-07); the round adds
  about eight entries (an API change each: the name line, the SQLite line, the pool option wait, the move warning, the commands'
  pool warning, history's label, the top folder's FAILED reason, the restore's look), about 6 to 10 KB. Its header says it is looked
  up by date and name, never read whole; `docs/lessons.md` (13.8 KB, one line an entry) is the file read whole. The agent rules ask
  the user before the file passes 80 KB, what one Claude Code read returns. Options: (a) recommended: let it grow past 80 KB, as it
  is looked up, not read whole; (b) move the entries before 2026-11-14 into `docs/lessons-full-2026-10.md`, each header pointing to
  the other, and keep the newer ones; (c) another split the user names. What waits: only the round's lessons commits; the rest of
  the round goes on. No words of the user's are narrowed.
- **Q7.** The upstream report to the f2fs list (a checkpoint inside `symlink(2)` keeps a link with no target) is
  drafted, for the user to send from their own address (the draft is outside the repo). The user, 2026-11-14: "Not
  yet, keep it open".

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
- Cases round 22 reasoned about and never ran: a mount below a new folder whose parent moved out, the overflow
  restart's walk meeting a folder made in the batch, the settle's placement window.

## Closed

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
  `.superpowers/p19/mergerfs-report-draft.md` of the worktree; kept elsewhere if the worktree goes).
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
