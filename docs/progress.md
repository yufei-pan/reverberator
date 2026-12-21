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
"Finish, never undo (Recommended)" (2026-12-17), and chief's decisions on Q115, Q117 to Q121 and Q123 (Q122 Not an issue), and on Q124 to Q130 (2026-12-20; Q129 (1) in place of Q115 (a); all Closed) behind it. Where it stands
(2026-12-21, 01:38 PST): Task 1 done (a42c252..6bb2975). Task 1b done (6d1728f..488726f): fixed twice, then, its findings every round in
what the refusal tells the person to do, a design check (the agent rules' step back, `.superpowers/design-checks/t1b-wayout-report.md`)
redesigned that part, built in round 3 and re-reviewed (the design holds). Task 14b (spec §7, without its Q126 device part) built out of
the plan's order while Task 1b waited, reviewed and fixed (267bcdc, 6f77c51; DONE; its device part, on chief's Q126 (a) for the vault side, DONE in 722d4af with Task 1c's leftovers in ff50b4c, review approved, its minor findings into Task 19c's first commit). Task 3 (the companion) built (cc502e9, 89c2371), reviewed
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
entry, Q119's and Q120's entries, the lessons) goes into Task 19c with Q125 (a)'s sentence. Task 16 (spec §10, Q121 (a): on a pool a folder taken into the version
before is first renamed onto its own name inside staging, prototype R, V-B2 held; route B its clause in the held-name entry and README
line 64, from V-B5) DONE (8447d8b with Task 15's leftovers, beb75ee, 2699246; one fix round, b0ca9ab; re-review approved); its VM tests
ran in the test VM (the rewritten pool-writer pin and V-B6 fail on 0.56.1 and pass on the branch, the record cases and V-B5's pins pass,
every one 20 of 20 on the branch; a part of a refused folder holding only a file stays on its disk, as one holding a folder, and for a
name every disk takes every part moves wherever the wrapper landed, mergerfs making the wrapper on the other disk), the record
`.superpowers/sdd/2026-12-17-r0562/t16-vm-report.md` and `t16f-vm-report.md` in the worktree; the deferred entry "A cut can leave the
version before without a held name's folder until the name can be written" removed once V-B6 ran (moved here from Task 19's gates).
Task 17 (spec §8, Q122 Not an issue: the deferred entry "A link the vault copies inside a pool onto an ntfs3 disk reads back slashed in an older version" closed, its pointers in "A symlink the vault can't hold is left out" and README line 76 removed) DONE (bb22620 with Task 16's leftovers, e3924ba; review approved, no fix round; its review found Q128). Task 18 (spec §12: history and restore during the daemon's refusals) first built on Q115 (a) (175bd39 with Task 17's leftovers, c94a676: the commands' own T-B and T-C rules), its review two behaviour findings in this part (a regression, the version key's number overwritten so history goes silent beside a cut commit, run; T-B's line after a hand-over cut, where the daemon never refuses, run), so, by chief's note on Q115, a design check before any fix round (`.superpowers/design-checks/t18-report.md`): it recommended the commands repeat the refusal the daemon recorded, which chief decided (Q129 (1), 2026-12-20); c94a676 reverted (345fe8f, 175bd39 kept), and Task 18 DONE on that design (351a5fe with Task 19's leftovers, bda21b4: the daemon keeps its vault scan's last refusal in the job's status record until a scan reads the vault, and history and restore repeat it with its time and how to have the daemon look again; review approved, no fix round, its minor findings into Task 1c's first commit). Task 19 (the VM gates) split: session A (items 3 to 8, run on c94a676's code and 905d96e's tests) DONE in the test VM (`t19a1-vm-report.md`, `t19a2-vm-report.md`): every test failing on its base as its comment says, or a pin passing, and passing on the branch, 20 of 20 for those new to the VM; two tests of the restore onto ntfs3 never reached their claim (the target's mount root 0777, which a restore refuses), fixed (905d96e) and run; a non-root user reads the pool's settings, so no refusal (Not an issue, run); a vault on CIFS, Q130 (a); V6's ntfs3 cases after Task 14b's device part; session B (items 1 and 2, with the VM tests of Tasks 1c, 5 and 14b's device part) DONE in the test VM on the code after Task 19c (`t19b1-vm-report.md`, `t19b2-vm-report.md`): every test failing on 0.56.1 as its comment says, or a pin passing, and passing on the branch, 20 of 20 for those new to the VM; the pool-cut sweep 0 wrong on both; V-S1-b's V4 exact in all 8 runs (Task 3b's gate held). Task 19 DONE. Task 2 (the first VM session, both parts) and Task 3b (V-S1-b and Q114's pin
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
126 carry it); and from chief's decisions of 2026-12-20: Q126's monitored-side half dropped (chief left it to the main session: a monitored ntfs3 tree's nodes are backed up as they read, 0:0 after a remount), and on an ntfs3 vault a node whose own number is 0:0 kept (it reads back right; chief's note), the rule kept on kernels that carry ntfs3's fix (a vault may be read under a kernel without it); and from Task 18's rebuild: the status record's key `vault_refusal`, the line's words (the daemon's text, the time of its last refused scan, then a restart, its next attempt's time or its start), `status` unchanged, and the first build's lessons entry gone with its revert, a new one written; and from Task 1c: R-T1c-1, Q127's key made the version number the write now puts in its private folder's name (`.reverberator-change-list-w-<n>-<random>`, a stored name: a lessons entry), a temporary name refused only where its number is above the newest listed version and no folder of it shows, as the first key (the number after the newest listed) refused a healthy vault where the disk out held the private folder and not the version (run in the container) or after a failed removal, which the question put to chief had not named; a folder written before the change (no number) removed as on 0.56.1, so a cut made under 0.56.1 before the upgrade keeps 0.56.1's outcome; and from Task 14b's device part: R-T14bd-1, on a pool a skeleton or a first backup's lone V0 whose private folder the scan cannot remove is kept and the attempt fails with `cannot remove the incomplete version ...`, so the next attempt tries both again (kept with no stop, the next backup would make a second folder of that number), its price that a removal that keeps failing stops every attempt where 0.56.1 went on; and the device rule held on every kernel, its line made true of a kernel from Linux 7.1 on, which reads the number back (bb82fe0872de). Q124 to Q130 decided by chief (2026-12-20; the Closed list in `docs/progress-closed.md`), each built in the task named there. Task 1c (Q124 (b): off a pool a lone V0's whole list placed; Q127 (a): on a pool a cut inside the list's write whose folder a disk out hides refused) DONE (32a8cde and 350a0c7 with Task 18's leftovers, d37c927; one fix round, d80001c, f8f4b1a, 35e0202; re-review: every finding addressed, its minor findings into the next task's first commit). Task 19c (Task 15's docs commit with Q125 (a), Q128 (a)'s and Q130 (a)'s docs, Q112's issue in the ntfs-3g entry, with Task 14b's device part's leftovers first) DONE (e297563, 54ec6fc, 64fb1b8, 9db7db4, c4644b0; one fix round, 656d59c, ce795e6: on a pool a disk that leaves during the scan is the pool's wait, not a vault refusal; re-review approved). Task 20: the version 0.56.2 (e03d039 with Task 19c's leftovers, c75a135), its gates run in the test VM on c75a135 (`.superpowers/sdd/2026-12-17-r0562/gate-report.md`): the run back to 0.56.1 read and continued the vault in all six states (the plan's three, and this round's numbered private folder and status record key), the full pool-cut sweep 0 wrong in every shape, the crash and power-loss runs, the NTFS and real-pool tests all passing; one root-only test pinned 0.56.1's removal of a whole list, which the user's answer of 2026-12-17 replaced by its placement, and is to be turned round in the final review's fix wave and run again; one watch test failed now and then as in round 0.56.1's gates, unchanged this round. The final review (Opus, Haiku slices, Neon; Astra at its plan's limit) found the round ready with fixes, not mergeable as it stands: that test (fix it to the state an uncommitted attempt leaves, a list at its temporary name), and Q131, reworded on its finding that Q131's second call puts back, on a pool, a stop the user's answer of 2026-12-17 removed; five minor findings. Next: the Haiku slices' triage, then, on Q131's answer, the one fix wave, that test's VM run, a scoped re-review, then the push request and the merge. The row's history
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
150 MB peak; if the anonymous total stays far above README line 118's "near 35 MB", find what holds the memory and correct the line.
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

- **Q131** (round 0.56.2, for chief; 2026-12-20, from the reviews of Tasks 1c, 14b's device part and 19c): two calls of the main session's
  now stand in approved docs/limitations.md entries, worded "put to chief"; a known limitation needs its OK before it is written, so this
  asks for it. (1) R-T1c-1, Q127's key: chief's Q127 (a) refused a cut inside the list's write where "no folder showing at the number
  after the newest listed version"; built so, it refused a healthy vault where the disk out held the private folder and not the version
  (run in the container) and after a failed removal, states the question had not named (it said a hand-made folder was the only other
  way). The write now puts the version's number in its private folder's name (`.reverberator-change-list-w-<n>-<random>`, a stored name
  0.56.1 reads as before), and the rule refuses only where that number is above the newest listed version and no folder of it shows; a
  folder with no number (a cut made under 0.56.1 before the upgrade) is removed as 0.56.1 removes it, so such a cut keeps 0.56.1's outcome.
  (2) R-T14bd-1, the stop: on a pool, where the scan cannot remove a private folder holding a list of a version it would remove (a
  skeleton, or a first backup's lone V0), it keeps that version and fails the attempt with `cannot remove the incomplete version ...`, so
  the next attempt tries both again (kept with no stop, the next backup would make a second folder of that number; reasoned from the code).
  Its price: a removal that keeps failing (a disk's I/O errors, an immutable flag) stops every attempt where 0.56.1 went on, the line
  naming the folder. (a) Both as built, the entries' clauses approved by this decision (recommended: (1) refuses exactly the state Q127
  (a) was for, and nothing healthy; (2) turns a refusal for ever, which the first build of Task 1c made, into a retrying failure with a
  true line). (b) Q127's undo words for (1) ("leave a cut inside the list's write on a disk out of the pool's list as a clause of the
  first-look entry, as 0.56.1"), which also ends (2). Waits on it: the entries' Approved lines; nothing in the code under (a).
  **Reworded 2026-12-21 after the round's final review** (its Important finding: (2) reverses, for one state on a pool, words of the
  user's, which this question did not quote). The user's answer of 2026-12-17 (Q113 (a), "Finish, never undo (Recommended)"), the
  option's text as they saw it: "The gate, the stop (a refusal that waits for a person, where 0.56 went on), the flush, two printed
  refusals and five test functions go." The stop it removed is 0.56.1's: a private folder holding a list whose removal fails stops every
  attempt until a person moves it. (2) puts that back on a pool, for a skeleton or a first backup's lone V0 whose numbered private
  folder's removal keeps failing (a disk's I/O errors, an immutable flag), and its line names no step (the final review: moving
  the private folder out of the job vault ends it). So (a) reverses those words for that state and needs the user's own word; (b) keeps
  them. The options now: **(b) (recommended now)** Q127's undo words: the numbered private folder name, its key and refusal
  (`whole_list_folder_number()`, `temporary_names_of_hidden_versions()`, the `writing=` branches, the layout check's half) and the kept
  skeleton's stop go, their README, limitations and lessons clauses with them (the code of Q127 reverted in the round's fix wave; Q124
  (b) and Q117 (ii) (c)'s refusal of a whole list stay). Its price: on a pool, a backup cut inside its change list's write whose version
  folder a disk out of the pool's list at the daemon's first look hides keeps 0.56.1's outcome (its list removed with its private folder; the version before
  reads short where it led into that folder, the next version leaves out what it led into, and once the disk is back two folders of one
  number stop every attempt until a person moves one), written as a clause of the approved first-look entry. "No vault of yours is on a
  pool" (the same option's text). Why recommended: simpler (several parts and a stored name go), and no stop the user removed comes
  back. **(a)** both as built, with that step added to the stop's line: that state refused before anything is lost, at the price of the
  stop above; needs the user's word. Waits on it: the round's one fix wave (its scope differs: under (b) a revert of Q127's code, tests
  and docs; under (a) two sentences), then the merge.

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
