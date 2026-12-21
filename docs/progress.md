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
harness's nine 30-s bounds set from the gates' measured waits). The round after 0.56.2 (0.56.3 proposed): PAUSED on the user's hold of
2026-12-21 (all sessions, through chief, to save usage while the subagent model table changes; only their word lifts it). On branch
`r0563` from main f2cf03e. Done: its first spec, `specs/2026-12-21-r0563-design.md` (e31cd85); the spec check by a fresh reader with
three second opinions; two design checks (the scan's parts; what a restore on a pool asks); the test VM's probes of the restore states
on 0.56.2 (both states real). The main session's rulings on all of it, for the spec's revision, are in the worktree's git-ignored
`.superpowers/r0563/rulings.md` (R1 to R23), beside every report they cite; R21: the full pool-cut sweep failed 2 of its 56 tests in the test VM on 0.56.2's code (a crash child past its 3.408-s answer bound, under load), to run down before the harness bounds are set. Next, once the hold lifts: the spec revised from the
rulings by a fresh agent (D1 by the database recording the tree folder's inode; D7, the harness bounds; D8, one pool look before any
write for every restore onto a pool, after a VM probe), its re-read, then the plan. Q133 waits for the user. The row's history (rounds 0.55.6 to 0.56.2), word for word: `docs/progress/p1.md`; each
round's record beside it.

**P3. The no-copy move into a new folder.** Source: `specs/2026-11-23-no-copy-move-design.md` and `plans/2026-11-23-no-copy-move.md`;
the known limitation "A folder or file moved into a new folder is copied whole". Behind it: the user's pick 2026-11-12, "Fixes +
lightness, one round (Recommended)", offered with "the no-copy move into a new folder gets its own design round after", and their Q24
(a), "Build it (Recommended)" (2026-11-26). State: RELEASED in 0.55.8 (2026-12-06); open for one thing: the cold figure from the live
backups (the replay time of the first linked move against the same job's latest like copy before it, spec section 9), which waits for
the first `Reused` line in the daemon's log (none from the deploy to 2026-12-15 09:13 PST). The row's history, word for word:
`docs/progress/p3.md`.

**P7. The live measurement after design R.** Source: `plans/2026-11-05-round20.md`, Rollout; the round 19 spec's real writes after
release. Behind it: the goal (light), the spec's targets, and the user's words 2026-11-04, "ok, let me know the write numbers when
it's done", with their pick 2026-11-06, "Accept them (Recommended)". State: measuring. Readings A, B, D and E taken (2026-11-14 to
2026-12-16); Q17's answer (background GC off on the four vault disks, the user's, 2026-11-17) carried out by the user on 2026-12-15.
Next: the closing reading, after the busiest job's next large batch: that disk's writes in the hours after it and over the day after
(no tail expected); the row closes with it. The readings and their reasoning, word for word: `docs/progress/p7.md`.

**P8. Memory at uptime, against 0.55.4's baseline.** Source: `plans/2026-11-13-r0555.md`, Task 15 and the rollout. Behind it: the
user's pick "Trim, shrink, 2 arenas (Recommended)" (2026-11-13). State: a reading after each release (the latest, 0.56.2's about two minutes
after its start on 2026-12-21: resident 114.7 MB, 104.4 MB of it anonymous, none in swap, peak 185.2 MB, not idle); housekeepd takes the reading (case 572, the
user's pick "Leave housekeepd a note (Recommended)"). Next: an idle reading at two days' uptime against 0.55.4's 163 MB anonymous and
150 MB peak, and one at four days; if the anonymous total stays far above README line 118's "near 35 MB", or grows, find what holds the
memory and correct the line or bring it down (housekeepd notes for 2026-12-23 and 12-25, cases 1560 and 1561). A lead to run down with them (2026-12-21):
systemd's line at 0.56.1's stop, after four days, gave the service's swap peak as 569.7 MB, the highest at any stop since 2026-11-26
(none to 330.3 MB before it); swap holds only anonymous or shared memory, so the service's processes held at least that much at some point, the
daemon or the children it runs (not told apart). Its memory peak (13.5 GB) counts the page cache and says nothing here.
The readings, word for word: `docs/progress/p8.md`.

**P24. The f2fs report: a checkpoint inside `symlink(2)` keeps a link with no target.** Source: Q7 (Closed), the report drafted
2026-11-06 and revised 2026-11-12 with its reproducer, in the git-ignored `.superpowers/f2fs-symlink-report/` of the main checkout.
Behind it, the user's words of 2026-12-17 (about 13:18 PST, through chief, on this report and another together): "you can mail them.
for the kernel list, make sure we conform with their rule." The rule: Linux master's `Documentation/process/coding-assistants.rst`
(its "Procedure for finding and fixing bugs", nine steps) and `generated-content.rst`, with the process documents they name, read
whole: a reproducer; a fix written, built with no new warning, passing checkpatch and verified with the reproducer; committed with a
Fixes tag and no Signed-off-by of the assistant's; the recipients from `scripts/get_maintainer.pl`; whatever could not be done said
plainly; `threat-model.rst` read to say whether it is a vulnerability or a regular bug; the tool's part said openly; and the
assistant never sends anything itself. State: READY for chief to read (2026-12-17): the fix built from the f2fs maintainers' dev tree and verified in the test VM on lockdep kernels (38-byte targets: 1,203 of 23,256 links lost their target before it, none of 25,054 after it), covering targets that fit inline, the rest said plainly; reviewed, its text fixed and re-read; the report folder's `for-chief.md` lists the user's five choices. Planned at the start: the fix built and run with the reproducer on Linux master
(7.4-rc7 still writes the link's target after `f2fs_unlock_op()` in `f2fs_symlink()`, chief's reading); back in the report folder: the
final text, the patch (or plainly why not), the reproducer, the recipients and each of the nine steps, met or not; then one line to
chief, who reads it whole and takes it to the user, who reviews it and sends it from their own mail client (neither chief nor this
session sends it).

## Questions waiting for the user

The answered and decided questions, by round and one by one: `docs/progress-closed.md`.

- **Q133 (row P1, the round after 0.56.2): keep "restore --in-place of a symlink on a pool asks about its folder" as a known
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
