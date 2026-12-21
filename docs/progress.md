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
"Revisit when". Behind it: a deferral is planned work; the user's pick 2026-11-14, "Fixes round (Recommended)". State: 0.56.1 live
(2026-12-17, main fd08c61, pushed a9722f6). Round 0.56.2 (the round after 0.56.1, version 0.56.2 proposed) BUILDING since 2026-12-17
by subagent-driven development on branch `r0562` (worktree `.worktrees/r0562`, from main e4b2801): spec
`specs/2026-12-17-r0562-design.md`, plan `plans/2026-12-17-r0562.md` (Tasks 1 to 20, with 1b and 3b), its ledger the git-ignored
`.superpowers/sdd/2026-12-17-r0562/progress.md` there, its record `docs/progress/r0562.md`; the user's answers Q113 (a) and Q114 (a),
"Finish, never undo (Recommended)" (2026-12-17), and chief's decisions on Q115, Q117 to Q121 and Q123 (Q122 Not an issue; all Closed) behind it. Where it stands
(2026-12-20, 16:54 PST): Task 1 done (a42c252..6bb2975). Task 1b done (6d1728f..488726f): fixed twice, then, its findings every round in
what the refusal tells the person to do, a design check (the agent rules' step back, `.superpowers/design-checks/t1b-wayout-report.md`)
redesigned that part, built in round 3 and re-reviewed (the design holds). Task 14b (spec §7, without its Q126 device part) built out of
the plan's order while Task 1b waited, reviewed and fixed (267bcdc, 6f77c51; DONE but its device part). Task 3 (the companion) built (cc502e9, 89c2371), reviewed
(approved); one combined fix round of Tasks 3 and 14b (6648628, 6d8f7ef), re-reviewed: approved; Task 3 DONE. Task 4 (spec §2: history and restore warn of a whole list that waits; the refusals name the private folders to keep, and move them
first) DONE (4e40d92, 0c5003c, 8f27ada, d541b84; one fix round). Task 5 (spec §3: on a pool a vault started over by hand loses
current_version on each listed disk, after every refusal of the scan) DONE (23525d9 with Task 4's leftovers, 13c37c0, b9393ff, a3b472e;
one fix round, re-review approved). Task 6 (spec §4, the daemon's part: a prune cut after its rename finished by the next scan, or carried to a backup)
DONE (bbb48ff with Task 5's leftovers, d567ab8; review approved; its way back to 0.56.1 run in the container: 0.56.1 reads what it
leaves). Task 7 (spec §4's fifth rule: history and restore warn of such a cut) DONE (585bce5 with Task 6's leftovers, a line before each
finish and the moved part removed by a backup's finish; 608c052; review approved). Task 8 (spec §11: a batch holds a writing lock while
it works on the vault, which history and restore look at in place of the backup lock) DONE (020e336 with Task 7's leftovers, 92b71b7;
review approved; 0.56.1 run in the container beside the new lock file: it never opens it). Task 9 (spec §13, §14: a commit removes its
private folder alone; `orphan_is_cut()` loses a parameter; the pool-cut sweep loses a pass path) DONE (3edd201, d9da0a7). Task 10 (spec
§16: the pool wait's reason names links, times and extended attributes) DONE (2d88e9e, 2db3a80). Task 11 (spec §15: the deferred tests
and the crash harness's items) DONE (582a52e, f326820; its item 12 a deferred entry, c1708c9); its VM tests run in Task 19. Each review
approved with no fix round; each task's leftovers went into the next task's first commit. Task 12 (spec §17's minor items, §18's VM
case, §8's and §9's deferred texts, and the first-look entry's clauses for Q117) DONE (1d7a2ac with Task 11's leftovers, 05ff46b, 20c61b5;
one fix round, f4d2533: Q117 (i)'s clause for a removed file, a VM test's own check; re-review approved). Task 13 (spec §5: restore --in-place onto a pool whose move aside a disk
would split) DONE (e3c4336 with Task 12's leftovers, cbc816e; three fix rounds, 9e8215c, 4676cfa, 907c45d, and a design check after the
first, which redesigned it: the restore asks the target's pool before moving a folder aside, as the job vault's wait asks, and refuses
there with the wait's own reason, in place of a line printed after the split; the last re-review approved, and its step back stopped the
part there). Task 14 (spec §6, chief's decision Q123 (a): a restore reads back a link whose text holds a backslash and fails that entry
where the target reads it back slashed) DONE (d97dc5e with Task 13's leftovers, 2086fe7; one fix round, 83377fa; re-review approved but
wording, which goes into Task 15's first commit); its real-ntfs3 VM test runs in Task 19. Task 15 (spec §9, chief's decision Q118 (a):
a pool's folder branch counts as its disk while it carries mergerfs's branch marker, read at every look) code DONE (cf0d75a with Task
14's leftovers, 6c49e2c; one fix round, 64d30dc; re-review approved); its VM tests V-A4 to V-A8 ran in the test VM (fail at the wait on
0.56.1, pass on the branch, each 20 of 20 after the fix), with V-A2's batch half (neither marker form makes a version or an error line;
the file is backed up as a file of the tree, the attribute never reaches a version) and V-A9 (i) (a marked folder left on another disk
at an out disk's place is taken for the disk, and what the pool writes there is hidden once the disk is back), the record
`.superpowers/sdd/2026-12-17-r0562/t15-vm-report.md` and `t15f-vm-report.md` in the worktree; its docs commit (README line 77, the deps
entry, Q119's and Q120's entries, the lessons) waits on Q125. Task 16 (spec §10, Q121 (a): on a pool a folder taken into the version
before is first renamed onto its own name inside staging, prototype R, V-B2 held; route B its clause in the held-name entry and README
line 64, from V-B5) DONE (8447d8b with Task 15's leftovers, beb75ee, 2699246; one fix round, b0ca9ab; re-review approved); its VM tests
ran in the test VM (the rewritten pool-writer pin and V-B6 fail on 0.56.1 and pass on the branch, the record cases and V-B5's pins pass,
every one 20 of 20 on the branch; a part of a refused folder holding only a file stays on its disk, as one holding a folder, and for a
name every disk takes every part moves wherever the wrapper landed, mergerfs making the wrapper on the other disk), the record
`.superpowers/sdd/2026-12-17-r0562/t16-vm-report.md` and `t16f-vm-report.md` in the worktree; the deferred entry "A cut can leave the
version before without a held name's folder until the name can be written" removed once V-B6 ran (moved here from Task 19's gates).
Task 17 (spec §8, Q122 Not an issue: the deferred entry "A link the vault copies inside a pool onto an ntfs3 disk reads back slashed in an older version" closed, its pointers in "A symlink the vault can't hold is left out" and README line 76 removed) DONE (bb22620 with Task 16's leftovers, e3924ba; review approved, no fix round; its review found Q128). Task 18 (spec §12, Q115 (a): history and restore warn during the daemon's T-B and T-C refusals) BUILT (175bd39 with Task 17's leftovers, c94a676), its review Needs fixes: two behaviour findings in this part (a regression, the version key's number overwritten so history goes silent beside a cut commit, run; T-B's line after a hand-over cut, where the daemon never refuses, run), so, by chief's note on Q115, a design check before any fix round (`.superpowers/design-checks/t18-report.md`): it recommends the commands repeat the refusal the daemon recorded, Q129 below; Task 18 waits on Q129 (c94a676 reverted under its (1) or (3), fixed under (2)). Task 19 (the VM gates) split: session A (items 3 to 8, run on c94a676's code and 905d96e's tests) DONE in the test VM (`t19a1-vm-report.md`, `t19a2-vm-report.md`): every test failing on its base as its comment says, or a pin passing, and passing on the branch, 20 of 20 for those new to the VM; two tests of the restore onto ntfs3 never reached their claim (the target's mount root 0777, which a restore refuses), fixed (905d96e) and run; a non-root user reads the pool's settings, so no refusal (Not an issue, run); a vault on CIFS, Q130 below; V6's ntfs3 cases wait on Q126; session B (items 1 and 2: the daemon's cut paths and the commands' fifth rule, which Task 18 changes) after Task 18. Task 2 (the first VM session, both parts) and Task 3b (V-S1-b and Q114's pin
on a real pool: the gate held, V4 exact in every run) run in the test VM (the record). For chief to see, the main session's calls: Task
14b's reorder; R-W1 (the layout check's Q79 (a) text names a private folder's list) and that text's clause order (the file that is no
database first); R7-4 (every attribute name a filesystem takes copied; a driver's names left out only where compared, recorded or
removed); the approved Q96 entry's two ntfs3 clauses removed and its touch clause; Q117 (i)'s condition read as held (V-S1-b showed the
mix the clause names, under one condition of the pool's order, nothing beyond it); Q114's clause says "with no line" where the run shows
the placement's WARNING (which does not say the tree was half-reverted); and from Tasks 4 to 11: approved docs/limitations.md entries
edited (their wording made true of the code, a few line numbers); printed texts, log lines and a status text changed (each with its lessons
entry); restore refusals of a version or time that does not hold the path now wait for a running backup, to warn of a cut first; a new
lock file per job; and from Task 12: the first-look entry's Q117 clauses as written ((i) from V-S1-b: a file changed again reads as a mix
only where the disk that was out comes before the disk holding the second backup's copy in the pool's order, a file removed whatever the
order, reasoned; (iv) read as the clause alone, no sentence added to the sixth text's way out, as chief's undo words for (iv) name that
change), Q114's clause corrected to the placement's WARNING the run printed, spec §17's three items for chief (the first-look entry's
Approved line, the held-name entry's records, the held-moved entry's Approved as `chief's decision, 2026-12-15 (Q86 (2))`), and four
printed texts (rule (3)'s pool cause only on a pool, T-A's ending, T-C (iii)'s cause with the hand-over named only off a pool, the sample
rule file's comment); and from Task 13: spec §5 built as its design check redesigned it (the restore asks the pool before the move and
refuses where the job vault's wait would wait for that path, with the wait's reason; a disk mounted at the target's own place refused too;
it goes on off a pool, over a mount table that cannot be read, where mergerfs gives no modes, and for a regular file), so a folder
wholly on one disk is refused under a one-disk action policy where 0.56.1 restored it, and whether a non-root user can read a pool's
control file is to be run in Task 19 before that user's refusal is worded; every printed step of the vault scan and the layout check
ends "and the next attempt goes on, or names what is next"; T-C (iii) names what the folder holds and no cause; three quotations of those
texts inside approved docs/limitations.md entries made to match; and from Task 14: Commit A asks the restore's look the mount at the
target's own place first, the target's own fstab rule, and anything but a regular file (a symlink by its folder, so a read-only disk
holding the folder but not the link, or a link on one disk under a one-disk action policy, is refused where its move would be whole: a
deferred entry, its fix a no-follow look in the pool check, not a known limitation); the restore does not ask the daemon's record of a
pool's disks (a deferred entry); the refusal's frame "The problem, as the job vault's wait words it: ... once that is put right, run the
restore again", "<place> is a mount point", the scan's shared look error and the prune's two texts given the one ending, the restore's two
new FAILED lines, the approved symlink entry's restore clause and its Approved field gaining chief's decision of 2026-12-17 (Q123 (a)), one
quotation in an approved entry made to match; and from Task 15: on a pool of marked folders a disk its mount makes read-only is named
by its folder and its remount by the disk's mount point (a printed way out 0.56.1 never gave for a folder), a whole-job restore's new
line "a disk of its pool is not read, and the record of the monitored root may be on it; it gets the version folder's own" (shown in
practice only with `--accept`, as a disk not read already holds a folder restore), the oracle of the tests judging marked folders on its
own reading, and README to name both marker forms (V-A2's batch half); and from Task 16: on a pool a new attempt failure line, "a disk of
the pool refused the name of <entry> when its folder was renamed onto it in staging (or is read-only): the version before is as it was;
..." (named beside the look line where README and the keep-paths entry list a split rename's lines), route B's way out written as V-B5
ran it (the NTFS option off for one start; a disk that takes the name listed first is no way out alone where the refusing disk holds the
cut batch's tree) with the listed-first way out for the other shapes reasoned, not run, V-B6's way out the NTFS option off where design
check B wrote "that disk first", the deferred entry's removal moved ahead of Task 19, and no shared LESSONS.md line (its lines 56, 73 and
126 carry it). Q124 to Q130 below with chief. Next: Task 18 on Q129's answer, then Task 19's session B, then Task 20, Task 15's docs commit on Q125's answer (Task 14b's device part on Q126's answer). The row's history
(rounds 0.55.6 to 0.56.1, and this round to 2026-12-19), word for word: `docs/progress/p1.md`; each round's record beside it.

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
user's pick "Trim, shrink, 2 arenas (Recommended)" (2026-11-13). State: a reading after each release (the latest, 0.56.1's two minutes
after its start on 2026-12-17: resident 114 MB, none in swap, peak 178.5 MB, not idle); housekeepd takes the reading (case 572, the
user's pick "Leave housekeepd a note (Recommended)"). Next: an idle reading at two days' uptime against 0.55.4's 163 MB anonymous and
150 MB peak; if the anonymous total stays far above README line 115's "near 35 MB", find what holds the memory and correct the line.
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

- **Q112** (Q109 (a)'s upstream report, for the user through chief): post the report to ntfs-3g that its `ntfs2timespec()` reads a time
  before 1970 that is not a whole second back truncated toward zero (-0.123456789 s as 0, -1.5 s as -1 s; the time on disk is right by
  its source, so only the read-back is wrong)? The draft, with a one-function floor-division patch offered as untested, is outside the
  repo: the git-ignored `.superpowers/q109/ntfs3g-report-draft.md` of the worktree `.worktrees/r0561` (its notes beside it). Read from
  ntfs-3g's current source (its `edge` branch and newest release, unchanged in substance since 2010) and checked by compiling the two
  functions alone; measured once on a mount (the test VM, 2026-12-17). Its tracker has no issue or pull request on it, no template, and
  no rule on AI-written reports; the draft ends with a line that an AI assistant helped. Before posting, the test VM's ntfs-3g version
  fills its one placeholder, and its shell steps are run as written (the next round's VM session). (a) Post it after that run, chief
  posting the exact text the user saw (recommended: the bug costs any tool that compares times a copy at every run, and the fix is
  small). (b) Do not post it. Waits on it: nothing in the code; the entry's "Revisit when" names an ntfs-3g release that reads such a time
  back floored. Chief, 2026-12-17: once that run has filled the placeholder and the steps ran as written, one line to chief, who then
  reads the draft and takes that exact text to the user. Done 2026-12-20 (16:54 PST): the run filled the placeholder (ntfs-3g 2022.10.3, Debian's 1:2022.10.3-5+deb13u3) and ran the ten lines as written (all as the draft says; the on-disk time -1234568, right), the draft's "What was run" made true; the line sent to chief.
- **Q124** (round 0.56.2, spec §1 and §2, for chief; found by a second opinion on Task 1's residual re-read, 2026-12-19): a first
  backup cut once its change list was whole (from the list's rename to its commit point), then the vault database removed by hand
  before the daemon's next start. The layout check refuses every attempt before any scan, by the line opening `no change list:`, and
  its way out moves the version folder out (with §2, the private folders too, kept); so that whole list is never placed, where the user's
  answer of 2026-12-17 says "a whole change list is always placed, whatever the database names". Nothing is lost: the folders are kept
  aside, and the next backup makes V0 from the tree. Any later version in the same state is placed (an older version's list lets the
  check pass, the open makes a database, the scan places the list); only a lone V0 has no older list. On a pool the "no vault database on
  a pool" refusal holds every version until the empty file is made (the user's Q79 (a)). Round 0.56.1 wrote the state into the deferred
  entry "History and restore say nothing of a whole list that waits ..." and README line 90; it was never asked. (Task 4 removed that
  entry, fixed: history and restore now warn of the waiting list, and the refusal's step names the private folders to keep; the state
  stays in the first-look entry's Q114 clause and README line 81.) (b) The layout check lets
  a lone V0 pass, off a pool, where a private folder of the write's mark holds a whole list of it, so the scan places it as it places any
  later version's (recommended: it keeps the user's words for the first backup as for every other, a few lines on the check's refusing
  path and two tests, nothing on a batch or an idle daemon; built in Task 4, which already changes that refusal's step). (a) A known
  limitation, one clause of the first-look entry and README line 90 as it now reads (the cause is a hand act on the vault's own record,
  and the refusal is loud and keeps everything). Waits on it: Task 4's step for that refusal; nothing else. Words (a) would narrow: the
  user's "a whole change list is always placed, whatever the database names" (2026-12-17), for that state.
- **Q125** (round 0.56.2, spec §9; Q118's condition, for chief: "where one shows what Q119's entry does not say, back to chief"). The
  first VM session's second part (2026-12-19, on 0.56.1's code; the record `docs/progress/r0562.md`) ran V-A1, V-A2's first half, V-A3
  and V-A9 (ii). The design holds: mergerfs lists folder branches as given (V-A1); the marker file shows at the pool's root and the
  attribute never reads through the pool, so README names the file form, as the drafted entry's bracket foresaw (V-A2); mergerfs 2.42.0's
  own start waits by the same marker, docs only (V-A3). One sentence of the drafted entry does not hold for a bind (V-A9 (ii)): a bind
  of a folder made while its disk is out stays on the root disk's folder after the disk is mounted again, so the pool goes on writing
  there, where the draft says such writes are "hidden once the disk is back" (true of a marker in a bare mount point, not of a bind).
  0.56.1 does the same (a bind is a mount root to both). (a) The clause says it as run: "a bind mount made then stays on the folder
  beneath after the disk is mounted again, and the pool goes on writing there until the bind is undone"; README line 77 the same; the
  rest of Q118 (a) and Q119 (a) as decided (recommended: it is the docs' sentence the probe was for, and A-report's planned
  addition). (b) Also hold a pool whose bind branch's source is on the root filesystem's device, as a folder there is never taken by
  its marker (a pool of such binds then waits after the upgrade, where 0.56.1 ran it). Waits on it: Task 15's docs step; its code waits
  only on Q118 as decided.
- **Q126** (round 0.56.2, spec §7; the first VM session's V-LX2, 2026-12-19, for chief): device nodes on an NTFS vault. On ntfs3 every
  character or block device node reads device 0:0 once the vault is mounted again (the kernel 7.0.14 driver looks `$LXDEV` up with a
  length one byte too long, read from its source through a mirror; Linux's current master was not read past one line of xattr.c), so a
  restore of a version read after a remount makes `c 0:0` and `b 0:0` nodes with exit 0 and no line: a wrong result, silent; 0.56.1
  compares no `st_rdev`. The number stays on the disk in `$LXDEV`; the driver cannot read it back. A monitored tree on ntfs3 meets the
  same: its device nodes read 0:0 after a remount, and are backed up so (§7's fresh read, 2026-12-19). (a) On an ntfs3 vault, or a pool
  with an ntfs3 disk at the vault's place, a character or block device node is left out with its NOT BACKED UP line (the driver cannot
  read its device number back), by the mount table's type, as Q102 (a) leaves out a backslash name there; and on the monitored side,
  a character or block device node that reads 0:0 is left out with the same line, on any filesystem, with no look at the mount table
  (0:0 is no device; it is what a monitored ntfs3 tree's nodes read after a remount); README and a known
  limitation say so; revisit when a kernel release reads `$LXDEV` back (recommended: the
  smallest change that ends a silent wrong result, under the user's "Accept: leave it out, warn (Recommended)" of 2026-11-09; built in
  §7's task; nodes already in older versions keep 0:0, which the entry says). (b) A known limitation only: a README line that ntfs3
  loses device numbers on a remount, and ntfs-3g with `permissions` keeps them. Waits on it: §7's task's device part; nothing else. An
  upstream report to the ntfs3 maintainers is the user's word (P24's rule for the kernel list); the main session would first read
  master's code to see whether it is fixed there, and draft nothing before the user's word. Beside it, the main session's call (Fix now
  in §7's task, a Call to confirm): ntfs-3g with `permissions` reports a device node's size as 24, so every full comparison makes a
  version of `modify` rows for each device node; a character or block device node's size is not compared (no filesystem gives one a
  size that means anything).
- **Q127** (round 0.56.2, spec §1, Task 1b's review, 2026-12-19, for chief): Q117 (ii) (c) for a cut one step earlier. Chief's (c)
  keeps a whole change list whose folder does not show on a pool and refuses with "list every disk of the pool" (Task 1b, built). The
  builder and the reviewer found the same outcome V-S1-c showed for a cut inside the list's write (the list still at its temporary
  name), the more likely of the two cuts, as the write takes longer than the step from the rename to the commit point: on a pool, with
  the cut version's folder wholly on a disk out of the pool's list at the daemon's first look, the scan removes the private folder as an
  unfinished attempt's, the next batch makes a second folder of that number and leaves out what the version before reached through the
  hidden one (silently for some files), and once the disk is back every start refuses on two folders of one number. The user's answer
  undoes such a cut (it is before the rename); the undo needs the folder to show. (a) Widen (c): on a pool, a marked private folder
  holding the temporary name, with no folder showing at the number after the newest listed version, makes the scan refuse with the same
  step; once the disk is listed the folder shows and the scan undoes the cut as at any cut before the rename (recommended: the same
  rule and text, a few lines in the same branch; it ends a silent short version; a hand-made private folder holding that name is the
  only other way to reach it); where the vault database is hidden with the versions, the layout check refuses so before the database is
  opened (as Task 1b's fix does for a whole list), else the open writes a second database first. (b) Leave it: a clause of the
  first-look entry, as for 0.56.1. Waits on it: one small change in Task 1b's two branches (the scan's and the layout check's); nothing
  else. Words it bears on: the user's "the stop (a refusal that waits for a person, where 0.56 went on) ... go"
  (2026-12-17); (a) adds a state to chief's refusal, as (c) did.
- **Q128** (round 0.56.2, spec §8; Task 17's review, 2026-12-20, for chief): the approved known limitation "A vault's pool set to keep
  paths during a backup can fail the attempt or break the pool" (chief's decisions Q50 (a), widened by Q94 (a)) says of its window (a
  create policy that keeps paths, or `ignorepponrename` false, set on the vault's pool by hand after the job vault's wait, until the next
  wait) "no committed version is wrong", and README line 62 "every committed version right". Read from the code, not run: in that window
  a symlink whose text holds a backslash, held on a disk (ext4, say) where the job's staging folder is not, is kept by `link_or_copy()`'s
  copy (its hard link answers EXDEV); the copy lands on an ntfs3 disk of the pool that holds staging, and where the version before's
  folder is on that disk too the rename puts it there: the version before then reads that link slashed (`a\b` as `a/b`), with no line,
  and a restore gives it back so. Closing Q122 (Task 17, e3924ba) left EXDEV to that entry, which does not say this. (a) One clause in the
  entry and README line 62: such a link, copied so onto an ntfs3 disk, reads back with a slash for each backslash in the version before,
  with no line (reasoned, not run) (recommended: the entry is otherwise untrue; the window needs a setting changed by hand during a backup,
  staging missing from the link's disk, a backslash in a link's text and an ntfs3 disk in the pool, all together, and the next batch
  waits). (b) Not an issue: no change to the entry, its reason added to Q122's record. (c) Code: read back `link_or_copy()`'s copy of a
  link whose text holds a backslash and fail the attempt where it reads back slashed (Q122's own option (b), not built when Q122 was
  ruled Not an issue). Waits on it: one docs edit (in Task 19's or 20's docs); nothing in the code under (a) or (b).
- **Q129** (round 0.56.2, spec §12; Q115 reopened by the step back chief's note of 2026-12-17 called, for chief; 2026-12-20): how do
  history and restore tell a person that the daemon refuses the vault? Task 18 built Q115 (a) (c94a676: the commands work out T-B's
  and T-C's states from their own reads, the version key read at every command's check with its 1-s wait). Its first review found two
  behaviour findings in this part: a regression (the key's version number overwritten by the staged-links loop, so history goes silent,
  exit 0, where it warned of a backup cut after its commit, run in the container), and T-B's line printed after a hand-over cut, where
  the daemon repairs the state and never refuses (run); its second opinions found more leads of the same kind, and a probe showed the new
  tests' T-B state is refused by another of the daemon's lines, not T-B. Chief's note: "if the build's reviews find one more behaviour
  finding in this part, a fresh agent checks it before another fix round ..., weighing 'the commands print the refusal the daemon itself
  recorded' as one candidate". The design check (`.superpowers/design-checks/t18-report.md`, git-ignored, in the worktree): the warning is
  needed, the commands' own judgement is not; every finding of the spec's three re-reads, the review and the eight slices is that one
  class (a command judging the daemon's states at another time than the daemon), and each later change to the scan would be made twice.
  (1) They repeat the refusal the daemon recorded: the daemon keeps its vault scan's last refusal, text and time, in the job's status
  record (`job-<name>.json`, which history and restore already read at their start) until a scan reads the vault, written inside the scan
  under its locks; history and restore add it to their warning (exit 1, a folder restore held); §12's two rules and the key's read at
  every check go (about 25 lines in, 100 of c94a676's out) (recommended: the daemon decides a refusal and the commands show it, the
  agent rules' principle 10; it ends every finding here; lighter on every command; the operator gets the refusal's own step). Its price:
  nothing is said until the daemon's scan has refused (a vault changed by hand while the daemon is stopped, or running with no attempt
  since, and from its start to the end of its first scan), as on 0.56.1: a known limitation with this decision as its approval; a
  refusal put right by hand is repeated, with its time, until the next scan (the next attempt, at most an hour, or a restart); and it
  widens Q115 (a): every refusal of the vault's scan is repeated, not T-B and T-C alone. Undo words: "history and restore work out T-B's
  and T-C's states themselves, as spec §12 of 2026-12-17 writes them". (2) Keep Q115 (a) as built, with a fix round (the regression, T-B
  passing over the hand-over cut, the verified leads, the tests' states made the daemon's): warns before the daemon has looked; leaves
  the class open and the 1-s wait at every check. (3) Chief's undo words of 2026-12-17: "leave history and restore silent while the
  daemon refuses with T-B or T-C, with one README line" (naming `status` and the log): a known limitation. Waits on it: Task 18 (under
  (1) or (3) a rebuild with c94a676 reverted and 175bd39 kept; under (2) its fix round); Task 20 and the final review after it; Task
  19's VM gates do not wait. Words it touches: chief's Q115 (a), "history and restore warn under T-B and under T-C, each by its rule, as
  §12 writes them" (2026-12-17), and its note; the user's "simpler and smarter is better" and "as light and as fast as possible"
  (2026-11-03) and "easy browse / restore" (2026-11-04), which (1) serves and none of the three reverses.
- **Q130** (round 0.56.2, Task 19's VM gate, 2026-12-20, for chief; a deferred minor of Task 13's review): a vault on a CIFS share. Run
  on a Samba 4.22 share in the test VM (SMB 3.1.1): without unix extensions every entry shows the mount's mode and owner, and chmod and
  chown answer success and keep nothing, so every full comparison makes a version holding an attribute row for each entry whose mode or
  owner is not the mount's (three full comparisons, one such version each, of 8 rows; no line names a mode or an owner); with SMB3's
  POSIX extensions (`-o posix`, Samba's `smb3 unix extensions`) modes are kept but owners are not (chown answers EINVAL with every option
  tried), so an entry not owned by the mount's owner still makes one each time. A vault there also needs `nobrl` (its database reads
  "database is locked" without it, in every journal mode) and `mfsymlinks` (its links fail without it), and each V0 logs "[ERROR] Cannot
  keep the metadata of <root> on <V0>: [Errno 95]" (a CIFS share refuses `trusted.*` attributes). No doc says any of this; no vault of
  the user's is on CIFS. (a) As the user's answer for the same shape on ntfs-3g (Q97 (a), 2026-12-15, "README line, no code"): one README
  line (a vault on CIFS: mount with `nobrl` and `mfsymlinks`, and `posix` where the server has it; owners are not kept, so each full
  comparison makes a version for entries not owned by the mount's owner; the root's record is not kept) and a known limitation, this
  decision its approval; revisit when a vault goes on CIFS (recommended: the same trade the user made for ntfs-3g; the code routes cost
  a probe of the vault each batch). (b) Code: on a vault typed cifs, compare no owner, and no mode without `posix` (read from the mount
  table's options), so no version is made of what the share cannot keep, with a README line for the mount options. Waits on it: one docs
  edit; nothing else.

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
