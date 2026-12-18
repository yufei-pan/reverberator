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
of a disk still mounted, §9's rule comparing the vault copy too); then the plan. Its questions Q47, Q49 to Q54 and Q57 are decided, each (a) (chief's decisions, 2026-12-07: Closed), and Q41's
fix (P21) joins the round; revised a fourth time (c7b5e61, 2026-12-07: §14 is P21's fix; Q48 split into Q48, Q55 and Q56),
re-read a fourth time, §8 checked by a fresh agent (the agent rules' step back: smaller, no new state), revised a fifth
time (5567013), re-read a fifth time (ready for its plan after one small round, no design check) and revised a sixth time
(91e56b0), re-read on its new parts and revised a seventh time (419f7ac, after a run of its long-name premises in
the test VM); its plan is written (`plans/2026-12-07-r0559.md`, 22 tasks, on the decided options and the
recommended ones of Q48, Q55 and Q56, marked), checked (one reviewer and twelve second opinions) and fixed (21d9720);
building since 2026-12-07 on branch `r0559` (worktree `.worktrees/r0559`, from 21d9720) by subagent-driven development, its ledger the
git-ignored `.superpowers/sdd/2026-12-07-r0559/progress.md` there (every ruling, the items parked for the final review, the Calls to
confirm); Tasks 1 to 8 built, reviewed and fixed (8f0f6f7..50c7baa: the name rule, the vault asked, the folder and attribute drop-outs, the
top folder's record, history's attrib after a move, the backuper's and the watcher's looks at what a batch could not read); Tasks 9
to 20 built, reviewed and fixed (to 303f36a: the monitored mount point (P21), the lost root's attribute reads, a disk listed again in a
monitored pool, the SQLite limit named, a short staged name, a stopped file restore's partial file, a fresh look at a restore's target,
the folder flush asking the pool's check, history and restore reading the pool's record, a held folder restore, the exdev options' wait
(its mergerfs answers probed in the test VM first), one WARNING for a move between a pool's disks); Task 22 (version 0.55.9 and the docs the
user's answers wait on, 70ad32a..9e4fdef) and Task 21 (the session in the test VM, 2026-12-08: the whole suite as root on the branch, the
round's VM tests on 0.55.8, the measurements and probes; its findings fixed: the tests' premises 5a7e308..2cbfe8e, the docs from the runs
58f3d0b..0fe5baf) done. What the VM session found, since: a pool prune's removal failing after a look at the version: a staged folder on
a pool is removed on each of the pool's disks (618b333, after a design check; run in the test VM, reviewed: approved, minor points left);
Q60, a name the vault cannot encode (the user's answer 2026-12-08: Closed): built 88fadb7..5913a03, its pool side rebuilt by the pool's
disks' filesystem types, with no write on any disk (3158b6d, 7f0fcca, after a design check, the agent rules' step back; reviewed:
approved, minor points left; Q61, from its build, answered by the user 2026-12-09 (a): Closed); a vault pool whose database is on a disk out of its list at the daemon's first look gets a second database
(run in the test VM; as on 0.55.8; kept in Q51 (ii)'s entry, its fix with P2); the docs from the runs, reviewed and fixed twice (67133e4..315cc87).
Then (2026-12-09): the VM run of the Q60 tests (green; ntfs-3g's type fuseblk run), one minor fix round (9f2a452, cefbb25), the final
whole-branch review with twenty-two second opinions (ready to merge with fixes, no Critical), its one fix wave and two residual passes with
their re-reads (cb32e39..886f027), and the release gates, whose full pool-cut sweep found a regression of this round: the removal on each
disk made mergerfs 2.42.0 abort when a conversion reused a staging name; after a second design check (the step back) a name now leaves the
pool through the pool, renamed to a once-only name before its removal on each disk (c8c6bf2, reviewed: approved). The round is BUILT AND
GATED: the release gates on c746a1d pass (the whole suite as root, every pool-cut shape 0 wrong, the crash and power-loss runs), and a
last pass of wording and a control test followed (to 68ffb80). Its record: `docs/progress/r0559.md` (the calls for chief, the approved
entries it changed, the seventeen deferred entries, what it leaves). The calls and the clauses it added to approved entries stand,
chief's decisions, 2026-12-09 (written in `docs/limitations.md` and the record), all but C-ah, which the user kept as built (Q63 (a),
2026-12-09: Closed). RELEASED on the user's answer to Q62 (a), 2026-12-09 (Closed): the rule file backed up, main fast-forwarded to
`r0559` (0a4281d), the live service restarted at 12:09:45 PST (healthy: all four jobs' first pass by 12:10:44, no ERROR, WARNING or
traceback), main pushed at 0a4281d on chief's OK after the scrub. Next: the round after 0.55.9, which takes P2 first and the
seventeen entries 0.55.9 deferred (their "Revisit when" names it). Its spec is written (`specs/2026-12-09-r0560-design.md`, with
its tests in `specs/2026-12-09-r0560-tests.md`; 2026-12-09): each entry and P2 checked against 0.55.9's code by a fresh agent with
container probes, two VM probe sessions (one found a read-only disk of a vault's pool can commit versions that read wrong on 0.55.9,
another that a rename through a pool can leave a version short with no error; both fixed in the round), a fresh spec check with seven
second opinions, four re-reads with second opinions and six revisions (7a7a0df to 8110cac); the part on names a version holds that
the vault can no longer write anew drew findings every round and was stepped back twice (a design check; then the stop kept, its line
made in one place; the fourth re-read found only details of that one rule, fixed). The part on an entry whose extended attributes the
vault refuses (§17, with Q69 and Q74) drew findings three rounds running, so a fresh design check (the agent rules' step back,
2026-12-09, with a second opinion) took it: the fix is needed, the state §17 added is not. The matched-time hold on a copy that kept
not all of its metadata goes whole (it is what repeats the versions, and for good after a lost root); the folder's one retry stays as
built, and files get the same mark and one retry (Q69 (a), the user's answer, made on the text before the check, which had
recommended no file retry as cheaper); a folder whose place in the version is not a real folder loses its rows and is made again
(Q74 (a), chief's decision, carried one step further); the mode and times are set after a refused attribute; cp -a reports no
attribute failure (its manual), so a new question, Q76. Q64 to Q70 and Q72 to Q74 are answered or decided (2026-12-09: Closed);
Q75 and Q76 were asked then (neither held the build; both now Closed). Fix round 7 (e615374, 2026-12-12) wrote the check's design, the file mark of Q69
(a) and the answers into the spec (its questions now a short Answers list); a container probe ran the heal on 0.55.9 and on a
throwaway patch first (0.55.9 repeats a version at each full comparison for both refusals under a folder that is not real; the patch
heals each in one or two versions, then none; the file mark mends a one-time failed attribute sync that nothing else mends). Next: a
short re-read of §17 and the answers (re-read 5: the design ready, text points only), fix round 8 on those points (86c82ef, text
only: the margin's remainder, the heal's counts and keys, the mark for FIFOs, sockets and devices as for files, a restore that
accepts cp's two new metadata lines with its warning, each test's margin), and a scoped re-read of its edits (re-read 6: ready after a short text pass; one new question, Q77, below); fix round 9 on
those points (9518272, with Q77 written in the spec); the plan (`plans/2026-12-12-r0560.md`, d1e0a6f, 25 tasks, on the answers and
the recommended options of Q75 to Q77, marked), checked (one reviewer, eight second opinions and a trial one, which also re-read fix
9's edits: no design reopened) and fixed (23683ad; no entry, README line or clause of an open question is written before the user's
answer: the last task writes each one its answer approves). Building since 2026-12-12 on branch `r0560` (worktree `.worktrees/r0560`,
from 984b831: main 0a4281d plus the design commits) by subagent-driven development, its ledger the git-ignored
`.superpowers/sdd/2026-12-12-r0560/progress.md` there (every ruling, the review triages, the Calls to confirm). Task 1 (a 0.54 vault
refused before any write, the commands' one layout read) done (984b831..1d2fb26, 2026-12-13): built, reviewed and fixed five times;
its behaviour findings kept landing in one part (what the daemon does with a vault whose versions nothing it wrote vouches for), so a
fresh design check (the agent rules' step back, 2026-12-13) gave the design built: the daemon's refusals key on the vault database
file, the record the commit point writes, not on the staging folder (on a mergerfs pool a vault of versions with no database is
refused with nothing written, its way out an empty database file once every disk is listed; off a pool a lost database is still read
by its links); its last review's leftovers are parked for the final review (the ledger's t1-parked.md), and one more state at the
approved first-look limitation's root was Q79 (answered (a), Closed). Task 2 (the 0.54 code removed, P2) done (59231e2, reviewed: approved, minor
items deferred to the final review). Task 3 (an error opening the vault database fails the attempt with one line, 86274b6) and Task 4
(a read-only disk of a vault's pool that holds part of the job vault makes the job wait, 8039e4b..1b67a47, fixed once) done, each
reviewed: approved, minor items deferred to the final review, Task 4's VM probe items to Task 24. Tasks 5 to 8 done (2026-12-13), each
reviewed: approved, its minor items deferred to the final review: a look after each folder rename on a pool (332d1cb); the wait on a pool
whose create policy keeps paths, Q64 (a) (33a41db); a disk listed again in a pool mounted inside the monitored folder (6ce61e5); such a
pool holding the job while a disk of it is out, Q72 (a) (4f13afe). Task 8's review found that the pool check judges each disk by the
mount at its root, so a pool over folders holds the job (from 0.56 also one inside the monitored tree; no live job has one): a deferred
entry for the round after 0.56, written with the final review. Task 9's VM probe (Step 0) found NTFS's refused names fall in the four
classes the spec has. Tasks 9 (reserved names on an NTFS-typed vault, 471f9ca) and 10 (a held name stops the attempt with one plain line,
Q66 (d), ccb1d22) done, each reviewed: approved, minor items deferred to the final review (Task 10's five behaviour gaps around the new
line first). The round was held from 2026-12-13 12:33 to 15:34 PST on chief's order (a host emergency outside this project; the live
service ran through it unrestarted, no error). Tasks 11 (the check's "Fixed N differences" after the replay, 9ab8ea8) and 12 (the left-out
entry split in five by case, the held-name stop and a held name's move to another refused name known limitations, Q67 (b), 2fdcab2) done,
each reviewed: approved, minor items (wording and test strength, no behaviour finding) deferred to the final review. Tasks 13 (the
watcher's take goes on after a folder refused for good, 347e4c6), 14 (a file whose look failed is compared alone at the next batch, not
the whole tree, e9e965d), 15 (a copy missing some metadata no longer holds the matched time; files, FIFOs, sockets and devices get the
folder's mark and one retry, Q69 (a), fcaabd7; its Step 0 run in the test VM first: cp 9.7 on a vault without ACLs says "preserving
permissions for", a phrase already listed) and 16 (a folder whose place in the version is a file or a link loses its rows and is made
again, Q74 withdrawn, 31c9f7e) done, each reviewed: approved, minor items deferred to the final review (a few low behaviour ones among
them: a second retry after a cut batch or a moved marked file; a kept watcher top not cleared while nothing is unwatched). Tasks 17
(the mode and times after a refused attribute, 0fc82a6; its Step 0 run in the test VM first; its review found the spec's step 5 rests on
a false premise — cp's two "failed to preserve" lines come only from cp's --parents path, which the daemon never uses — so the final
review's fix wave takes step 5 out) and 18 (the first-version line an error only where staging shows versions were there, 5da7c0f) done,
each reviewed: approved. Tasks 19 (the scan's repair renames a cut hand-over's skeleton on each disk, 218f110; its one Important
finding, a root-only test on the stand-in pool, fixed in b9469e8 and run as root in the test VM: passed), 20 (a name of two kinds in a
cut tree renamed once through the pool, then removed on each disk, 35dad8c; its Step 0 run in the test VM: one rename through mergerfs
2.42.0 moves both parts wherever its rename keeps no paths, a pool the job vault's wait already keeps the scan off) and 21 (the
docs-only sections: two entries closed as not issues, a daemon not run as root a known limitation, Q68 (a), 10a1dd9; its review found
the way out's order wrong and a step unrun, fixed in be579f4) done, each reviewed: approved. Task 22 (a mergerfs reproducer) done in
the test VM (2026-12-14): a script using mergerfs alone aborts 2.42.0; its upstream report drafted, Q84 below. Task 23 (multiCMD 1.80, Q80 (a), f377074) done, reviewed: minor fixes only, its items deferred to the final review (Q81 below from its review). Task 24 (the VM session, 2026-12-13 23:00 to 12-14 00:20 PST) done: every step run on 0.55.9 and the branch, no skip; its tests' own premises (the oracle on NTFS-held entries above all) go to a fix round; Q73's limitation not needed (the cut with an outside look made no abort on 0.55.9 either); its findings Q82 and Q83 (both Closed). Task 25 (the version 0.56, b21faf4; Q75 (a)'s and Q77 (a)'s entries and the §10 repairs' entry closed, f80778e) done, reviewed: approved. All 25 tasks are built and reviewed (Tasks 22 and 24 run and triaged); the VM re-run of Task 24's fixed tests leaves three red on purpose, for the final review (an NTFS link's text with a backslash; an older version's top-folder record missing on a pool disk's part after the way out; the cut window). The final whole-branch review is done (2026-12-14, on a frozen copy at 8361724, with 68 second opinions (the code and the tests, sliced) and one more; another stopped at its plan's limit): ready to merge with fixes, no Critical finding; one Important, every batch looks at each mount inside the monitored tree before the skip list once the host has any mergerfs mount, so a hung inner mount would hold the job with no line (verified by reading); the rest minor, and a triage of every earlier minor item; the three tests the VM left red (R1 to R3) deferred to the round after 0.56, with entries. The second opinions were merged and verified, and the one fix wave on top of Task 26 is done (2026-12-14 to 12-15, 21b8085..f724819: code and tests in two parts, docs in two; it carries the rulings recorded in the ledger: Task 17's step 5 out, Task 20's cache forget out, the restore's two fixes, F1's skip list before any look). Its re-review, with 43 second opinions: ready for the release gates in the test VM, docs fixes before the merge; no design check due before the gates (one is due before any further code round on the first-look part, whose root is Q79's option (b)); its clauses in approved entries are Q86 (Closed). Before go-live it asked one check, done read-only (2026-12-15): no job's monitored tree holds a mergerfs pool, and each live vault reads on 0.56 with no refusal. Then (2026-12-15): residual passes on what each re-review found (A3 with B3, A4, a wording pass, a micro-pass that said less, and a last pass), each re-read with second opinions, the findings by then wording only bar one more state of the first-look part (written under Q85, no code round: the step back's rule); the release gates in the test VM on 2c0343b (the whole suite as root, the pool-cut sweep 0 wrong in every shape, the XFS, crash and power-loss runs; one test's premise stale since the 0.54 reader went, fixed; the eleven reds R1 to R3 deferred with entries; a probe of held top-level folders did not reach Q86 (3)'s state, whose clause stays, narrowed to the one route that reaches it, and marked) and the whole suite again on the final head 048efef: PASSED. The round is BUILT AND GATED; its record: `docs/progress/r0560.md`. Then a final scoped check of the last pass, the record and these rows (docs fixes only). Q83, Q85, Q86 and Q88 are decided by chief (2026-12-15: Closed; their marks written); Q81 is the user's. By chief's order of work (2026-12-15) the release gates ran once more in the test VM on the final code (bd36835; no .py file changed after 048efef) with multiCMD 1.83, the newest release, which the roll-out then installs: PASSED (the record's third gate), their first step a return from 0.56 to 0.55.9 on one vault that read and continued it, also after a commit cut by a kill. Beside them, the design of the round after 0.56 (its spec, a design check of the refusal part, the spec check; no build before 0.56 is live), which also takes the probe of Q86 (3)'s cut route: its spec is written (`specs/2026-12-15-r0561-design.md`, fd52536, 2026-12-15) from four checkers' container and VM probes, two design checks of the refusal part (the agent rules' step back: the second replaced the first's judge and the daemon's own finishes by one rule in the scan, a folder with no change list is a backup cut off only where the commit's own records say so), a spec check, three re-reads and a focused read, each with second opinions, and four revisions; its questions Q89 to Q106 are below (chief decided eleven on 2026-12-15, written in the spec; four are the user's). Its plan is written (`plans/2026-12-15-r0561.md`, 21 tasks, version 0.56.1 proposed) for the parts that do not wait on the user's four, checked (one reviewer, eight second opinions) and fixed; the check found Q105's placement would place a list a kill cut in its write, so Q105 went back to chief and was decided again, (a2): a design check (the agent rules' step back on that part) gave the list's write under a temporary name, renamed and its folder flushed before the commit point, the file of inner mount points first; written into the spec and the plan, re-read with four second opinions and fixed (to ac3236f). Each conditional part (Q104, Q105's cost, Q106) is checked in a short VM step right after its own task. A call of the main session's for chief to see (the plan's Calls to confirm 26): where a private folder holding a list of the tree the scan would roll forward cannot be removed, the job stops, where 0.56 logged and went on; each attempt retries the removal. 0.56 RELEASED on Q87 (a), the user's answer of 2026-12-15 (Closed): the rule file backed up, multiCMD 1.83 installed in the live
service's environment (it held 1.51), main fast-forwarded to `r0560` (6fb57e5), the live service restarted at 13:33:30 PST (healthy:
all four jobs' first pass by 13:35:00, no ERROR, WARNING or traceback); pushed at 6eca346 on chief's OK after the scrub. The round after 0.56: branch `r0561` (worktree `.worktrees/r0561`, from main
6eca346); the user's answers to Q95, Q97, Q98 and Q102 (2026-12-15, each (a)) written into its spec (03ca1b3) and planned (7b15d8e: Tasks
11a and 11b for §3, Q97 in Task 9, Q95 in Task 18), checked (one reviewer, six second opinions), fixed (a5248be), re-read (one reader,
five second opinions) and fixed again (707d522); one link copy inside a pool with an ntfs3 disk deferred (Call 36), and the case of a held
backslash name moved to another backslash name decided by chief (Call 35 (a), 2026-12-15: Closed). BUILDING since 2026-12-15 by
subagent-driven development in that worktree, its ledger the git-ignored `.superpowers/sdd/2026-12-15-r0561/progress.md` there (every
ruling, the deferred minors for the final review, the Calls to confirm). Task 1 (a commit cut after its database named the version is
finished by its list's exact name, else T-A or T-B with a step that keeps every copy) done (6e68a72..00a381d): reviewed, fixed once
(the texts again name every folder the next scan would refuse, as 0.56 did), re-reviewed: approved; its review raised Q107 for chief. Task 2 (a folder with no list is a cut only where the records say so; T-C;
the started-over vault's link) done (94d91c1..fb97c70, 2026-12-16): reviewed (spec met, no behaviour finding), fixed once (a root-only
crash test ported to T-A's step, the sweep checked against each version as committed, T-C's texts and the docs corrected), re-reviewed:
approved but wording, its minor items deferred to the final review. Task 3 (current_version read on each listed disk of a pool,
the highest number taken, Q106 (a)) done (ed05989..3ffd9e5, 2026-12-16): reviewed (approved, minor test gaps), fixed once (the pool
check after the per-disk read tested, the highest link whatever the disks' order, the docs), re-reviewed: approved, wording deferred to
the final review. Its VM step (2026-12-16) held Q106 (a)'s condition: VM test 1 fails on 0.56 and passes on the branch (each disk's
readlink about 1 to 2.5 µs, in the orphan state alone); Task 2's VM test, the lost-manifest pool-cut shape (0 wrong) and the whole
crash harness (75) pass. Two approved entries changed with it ("A manifest lost after a cut, on a pool" and the first-look entry's quote),
on chief's decisions of Q106 (a) and Call 13. Task 4 (the change list written under a temporary name, Q105 (a2); the write's
private folders marked) built, reviewed, fixed once (with the main session's ruling T4-1: T-C names a list an older release left in a
private folder where current_version names its folder, which Q108 below follows up), re-reviewed: approved (079009b..611a7c4, a107c6b;
2026-12-16), wording deferred to the final review. Its cost, chief's condition (2026-12-16, the test VM, an f2fs image made and mounted
as the live vault disks, a tree of 12,000 files, 20 one-file batches a run, three runs each, alternating): per batch, Task 3's code
against Task 4's against a variant that makes the private folder before the copies' flush (so that flush's checkpoint covers it):
foreground checkpoints 3 / 4 / 3 (every batch of every run), KiB written 289.3 / 310.8 / 291.6, the list's own fsyncs 0.74 / 3.09 /
1.39 ms a commit (the new folder fsync 1.46 ms in Task 4 and 0.86 ms in the variant at the median); on a two-disk mergerfs pool,
checkpoints over both disks 15.0 / 16.5 / 15.8 (the variant saves the one where the private folder lands on one disk, 6 commits of 10),
and the mount-table and branch-list reads add about 0.4 ms a commit. Off a pool, a batch that places no copy and is no roll-forward
runs no copies' flush (on a pool every handed-over batch flushes, as does a roll-forward), so there the variant is expected to cost as
Task 4 as first built did, one checkpoint more (reasoned, not measured; Task 19 step 17 measures it). Round 0.55.5's live figures for comparison: 455 KiB and 5 checkpoints a one-file
batch (418 KiB and 3 after its change). Chief's decision on that cost (Wed 2026-12-16 06:48 PST, not the user's words): the
variant is built into Task 4 in one small fix round, as one checkpoint more a batch is not small after 0.55.5 took two out; Task 19 step
17 re-measures it on a batch with a copy and on one that places no copy (the latter measured, not reasoned, and listed in the Calls to
confirm); back to chief if the variant needs a new scan state or a batch with a copy shows the fourth checkpoint. Undo words: "keep the
private folder made inside prepare_change_list()". The variant is built (9d3f5a2, its texts bbb179e), re-reviewed: approved, no new
scan state (an empty marked private folder reads as none). Task 4 done (079009b..bbb179e). Task 6 (a look after each of the hand-over's
two renames on a pool, so a rename that leaves part of a folder on a disk fails the attempt and the next scan finishes it) done
(28fde1d..46dc9ae, 2026-12-16): reviewed (code approved; one test failed as root in the test VM), fixed once (the stand-in pool keeps a
folder's record as mergerfs does), re-reviewed: approved; its five tests pass as root in the test VM; the approved Q75 entry corrected
(no hand-over commits a version past such a split). Task 5 (a lone change list of this release's mark placed where the vault database
names no version or an older one, Q105 (a); a stop where a private folder holding a marked list of a tree cannot be removed) done
(9d41a0d..ad18cd7, 2026-12-16): built (the sweep: ten states that were refused or read wrong now read right, none the other way),
reviewed, fixed twice (the stop for marked folders only, as 0.56 for its own; the pool asked after the stop's look, after the
placement's walk and before the stop refuses; a test of a database put back older), re-reviewed: approved, wording deferred to the
final review. Its VM step (2026-12-16) held Q105 (a)'s condition: the pool-cut sweep's lost-manifest shape 0 wrong on the branch, the
root-only tests and the crash and power-loss files (113) pass. "A manifest lost after a cut, on a pool" corrected for the placement
(chief's decision on Call 13). For chief to see: the stop and the look's refusal are new texts where 0.56 logged and went on (the
plan's Calls to confirm 26). Task 7 (the job vault's wait on a pool reads the pool's action policies, Q104 (a): it holds unless every one
is all or epall) done (20ab8fa..b0c6f47, 2026-12-16): reviewed, fixed once (a list mixing erofs with all or epall gets its own wait reason;
a real-pool test step that could not fail), re-reviewed: approved, wording deferred to the final review. Its VM step (2026-12-16) held
Q104 (a)'s condition: a pool mounted with mergerfs's own settings does not wait; the wait's VM tests pass; the policy read costs about 31
µs (median) a wait poll, on a pool only. Q50's approved entry gained Q94 (a)'s sentence (chief's decision), corrected to the code; the
deferred entry on a rename policy that picks one disk closed as fixed. Task 8 (history and restore warn, and exit 1, while a backup cut
part way that the daemon's next scan finishes stands, spec §7) done (9c4e806..fe3ed0e, 2026-12-16): reviewed, fixed three times (a kept
link whose tree is committed is no cut; a restore of a path the batch it waited for backed up restores it; a deadlock that fix brought,
closed; the main session's ruling after the second round, the step back: the check reads staging and the vault database only beside a
version folder with no change list, so a look that could not look is told only where a cut can stand, and the commands are silent as
0.56 elsewhere; a batch lets go of the restore lock first, so a restore says it waits once), re-reviewed: approved, wording deferred to
the final review. For chief to see: the approved entry "A disk already out of a pool's list when the daemon first looks is not seen"
corrected (history and restore now warn and exit 1 in its first case); a database that cannot be read beside such a folder warns,
exits 1 and holds a folder restore (0.56's commands were silent); a restore of a path no version shows waits for a running batch before
it answers. Task 9 (a monitored time compared with a vault time at the vault's unit, 100 ns where the batch's mount table types the
vault ntfs3 or fuseblk, so an NTFS vault makes no version at a full comparison that finds nothing; ntfs-3g without `permissions` a known
limitation, README line 75 naming `-o permissions`; spec §2, Q96 (a), Q97 (a)) done (831d560..e7c1a56, 2026-12-16): reviewed, fixed
twice (docs, docstrings and tests; a test of the unit at a scan), re-read: approved but wording, deferred to the final review; its VM
tests run in Task 19. The review found ntfs3 lists its own attributes ($LXUID and the like, measured in round 0.56's VM gate), which the
daemon compares as the entry's own, so on ntfs3 the fix is partial (moves copied, attribute-only versions where an attribute compare
runs): the main session's ruling, deferred to the round after 0.56.1 with its entry and a VM probe first; whole on ntfs-3g with
`permissions`. For chief to see: that deferral; the approved Q96 entry rewritten to say so (and an attrib event's touch, the pool case,
fuseblk without a subtype); the Q76 entry's clause for a time a mount keeps to its own unit; Q109 below. Task 10 (a whole-job restore reads the top folder's record by its name, not by the listing, on a pool from each mounted disk's place, the first that decodes; spec §4; the VM's red R2 and its entry closed) done (6a2836b, 2026-12-16): reviewed, approved, its test premises and wording deferred (its VM tests run in Task 19); one gap deferred to Task 18's edit of the pool-check entry: on a pool of folders on mounted disks the record is read from no disk (the main session's call, with the pool record planned there). Task 11 (off a pool, exchange_in() asks the batch's name rule of the name its rename writes before its first act, so a held name the vault now refuses stops with the version before keeping its link; spec §6, Q99 (a)) done (8d5a20b..6f5d35e, 2026-12-16): reviewed, fixed once (the rule asked of the last part, not the whole path; README line 64 names the two deferred routes), re-reviewed: approved but wording; its premise on real ntfs3 is measured in Task 19. For chief to see: the held-name entry's Q86 (3) clause rewritten and the new deferred entry "A cut can leave the version before without a held name's folder until the name can be written". Task 11a (on an ntfs3 vault, or a pool with an ntfs3 disk at the vault's place, a new name holding a backslash is left out with its line; a held one kept until its delete or rename, its changes left out; Q102 (a), Q98 (a), the user's answers) done (d1137ae..5842c7a, 2026-12-16): reviewed (approved), three acceptance tests added, re-read: approved, wording deferred; its VM tests run in Task 19. For chief to see: Q98's known limitation written (its move clause chief's decision), the unstored-name entry widened under Q102 (a). Task 11b (a symlink's copy whose text holds a backslash read back, one the vault gives back otherwise left out with its line on any vault; the restore onto ntfs3 and a link copied inside a pool onto an ntfs3 disk deferred; Q102 (a)) done (66d8af0..2b5bf43, 2026-12-16): reviewed, fixed once (a failed look at a link's source fails the attempt; the read-back's removal and cost tested), re-reviewed: approved but wording, deferred; its VM tests run in Task 19. For chief to see: the new left-out cause on any vault, the symlink entry widened, two new deferred entries. Tasks 12 ("Compared paths match the vault", spec §11) and 13 (drop_entries_under() by a set of folder paths, linear where 0.56's per-file scopes made it quadratic: 3.4 ms against 4.9 s at 10,000 entries and folders, spec §12) done (ce1ea1d, 8b0dc91, 2026-12-16): reviewed, approved. Tasks 14 (walk_again() judges the −1 route by one quiet_look(); the retried walk's failure takes every failed watch's errno, `own` gone; spec §16) and 15 (the tests' _root_looks() records a stat before its table, spec §13) done (1061d5f..690f16e, 2026-12-16): reviewed, Task 14 fixed once (tests and wording), re-read: approved but wording. For chief to see: spec Call 12's race now logs "Could not walk" and holds the folder until its look reads (0.56 took an unlisted name for gone). Tasks 16 (round 0.56's left test items; the crash children's times recorded by module and caller kind for Task 20's deadline; the VM tests of Tasks 9 to 11 made to record their premises) and 17 (comments and docstrings) done (ce616a6..f090da3, 2026-12-16): reviewed, Task 16 fixed twice (tests only), re-read: approved. Task 18 (the docs with no code: Q100 (a)'s sentence, README line 77 for a pool of folders (Q103 (a)), the deferred restore --in-place onto a one-disk rename policy written to the code, the 0.54 entry's Revisit by Q95 (a)) done (ab0fa3e..546651d, 2026-12-16): reviewed, approved, one docs round. Task 19 (the session in the test VM, 2026-12-16 23:57 to 12-17 01:35 PST, in three parts on c122ac6) done: every fix's VM test fails on 0.56 as its comment says (two by another route, and one only once 0.56 is given two names it lacks: their comments go to the docs pass) and passes on the branch, no skip; the conditions held: Q106 (a) (the per-disk read, 0.9 to 2.7 µs a disk), Q105 (a) (the full pool-cut sweep 0 wrong in every shape; on 0.56 the lost-manifest shape read 0 wrong too, so the sweep does not show the state the fix mends, which VM tests 1 to 3 show (whether that shape can reach it is open, for the final review); the plan's line corrected with the docs pass), Q104 (a) (a pool with mergerfs's shipped settings does not wait), and chief's condition on the change list's write (a batch with a copy, off a pool: 3 foreground checkpoints as Task 3's code, 291.7 KiB against 289.2; a batch that places no copy: 3 against 2, 660.2 KiB against 638.4, the one more expected and now measured, for chief; on a pool, folder flushes a commit 5.0 to 6.6); the power-loss test of the list's write 0 wrong on f2fs, ext4 and XFS; the crash children's slowest answer 1.704 s (the pool-cut module), so Task 20's deadline is 3.408 s, no other module's line over it. Measured premises: ext2 and ext4 made with 128-byte inodes keep whole seconds and CIFS 100 ns (Q96 (a)'s names; hfsplus not made); a pool over bind mounts of folders does not wait (README line 77's way out); the restore --in-place deferred entry's sentences run as written; ntfs3 takes a rename inside a held reserved folder (Task 11's fix holds); Q109's case below. One expected red stays, as in 0.56's gates: R3's prune case, its entry deferred. Task 20 (the crash child's answer read with a deadline of 3.408 s, twice the slowest measured, and a child that never answers killed and named) and the docs from the runs done (443c1f5..56a037f, 2026-12-17): reviewed, fixed four times; its review found the deadline could not end a child stuck in a FUSE request mergerfs had taken (the kernel waits such a request out whatever the signal), so the reap is bounded and the test's own mergerfs is killed when it outlives its unmount; the findings of the next two rounds kept landing in the harness's waits, so after the second (the agent rules' step back, the fresh re-reviewer's answer taken as the design check) the pool-cut worker answers in a file, not on a pipe its crash children inherit, and the deadline bounds the child's whole answer; re-read: approved but wording, deferred to the final review. Its review round also compared CIFS at its 100-ns unit (measured in Task 19; the time table's own rule), whose missed-change clause is Q110 below, and corrected the approved Q97 entry to the code (a whole-job restore's top folder keeps its record, run in Task 19), both for chief. Task 21's first step (version 0.56.1, a278abd) done: the whole suite in the container as the base, the docs' and the marks' greps as the plan says. The final whole-branch review (2026-12-17, 6eca346..4561a54: one Opus reviewer, 51 second opinions over 53 slices of the code, and Astra's twelve, each checked against the code by a verifier): ready with fixes, no Critical or Important; its one fix wave (2ea0d27, 93e5b1f: a link whose first look failed read back after its copy; on a pool, the removal of a stale private list flushed before a roll-forward, a state the placement read wrong, for chief under Q105 (a)'s condition; two test fixes; the wording), a residual pass on a gap in that flush and the texts (6decf7b, 8d5d98e) and docs passes (9a8071e, 84786c2, bfce0ca), each re-read with second opinions; two more points about that flush wait for a design check of the recovery path's flushes in the round after (the agent rules' step back). BUILT AND GATED: the release gates in the test VM on 9a8071e's code (2026-12-17): the return to 0.56 read and continued a vault 0.56.1 wrote in every state tried (a clean run, a commit cut past its commit point, a cut in the list's write, T-A's empty file); the whole suite as root, XFS, the full pool-cut sweep (0 wrong in every shape) and the crash and power-loss runs green but the expected red (R3's prune case, deferred) and one red of the test's stand-in pool, bisected to Task 10, fixed in the test (e6a2c7e, reviewed: no real pool can reach it) and run again as root; no code changed after 9a8071e. Q108 (a)'s known limitation, decided by chief on 2026-12-16 and not yet written, written (1d0d9dd). Its record: `docs/progress/r0561.md` (496338b: the measurements, the gates, the Calls for chief, the deferred entries and what the round leaves). Chief's decisions after the gates (Thu 2026-12-17 09:55 PST): Q110 (a) and Q109 (a), each a clause of the NTFS time-unit entry and README line 75, and Q108 (a)'s widening confirmed, written (8b73e1a; no code changed). Before the roll-out, on chief's order, the design check of the recovery path's flushes for the round after 0.56.1 (Ruling F-SB) was done (2026-12-17: no code before the roll-out; the part's design for the round after is Q113 and Q114, now Closed), the ntfs-3g report drafted (Q112) and the shared lessons' eight sharpenings written (no new line). 0.56.1 RELEASED on Q111 (a), the user's answer of Thu 2026-12-17 13:05 PST (Closed): the rule file backed up, main fast-forwarded to `r0561` (fd08c61; reverberator.py changed after the gates' 9a8071e in docstrings and comments only), the live service restarted at 13:07:44 PST (healthy: all four jobs' first pass by 13:08:31, no ERROR, WARNING or traceback, each file the three new versions copied changed after the version before; multiCMD stays at 1.83); pushed at a9722f6 on chief's OK after the scrub (13:14 PST). The round after 0.56.1 (version 0.56.2 proposed): branch `r0562` (worktree `.worktrees/r0562`, from main e4b2801), its spec written (`specs/2026-12-17-r0562-design.md`, 7d3464f, 2026-12-17; 19 sections, each item checked against 0.56.1's code, three probes run in the container; its question Q115 below) from the record's "what it leaves", the entries whose "Revisit when" names the round after 0.56.1, and Q113 (a) with Q114 (a), "Finish, never undo" (the user's answers of 2026-12-17: Closed), checked (a fresh reader and six second opinions; the main session's rulings R62-2 to R62-7) and revised (8163b3a, 138 KB; Q116 from it, below); re-read (one reader, nine second opinions) and its two design checks run (the pool of folders; Q99 (a)'s cut routes), with a third, of §1, after its findings repeated (the agent rules' step back), each with a second opinion; their questions Q117 to Q122 below; the spec's second revision (4af9e02, 122 KB, smaller than the first's 138 KB; its Q123 below) done and re-read (one reader, nine second opinions: the behaviour findings of all three rounds landed in one part, several whole lists of one cut folder on a pool); the step-back check of that part (no rule of its own: one list placed, the first by path, its price one cut beyond the user's) with a second opinion, and a third revision (0b9c5fb) on it, with Q115, Q117, Q119, Q121 and Q123 redrafted; a scoped third re-read (one reader, three second opinions: the rulings carried out, small findings; the step back now names §12, whose findings are put beside Q115 for chief) and a small fourth revision (e76856b, 133 KB). Its plan is written (`plans/2026-12-17-r0562.md`, a15b138, 20 tasks and a Task 3b, version 0.56.2 proposed, on the recommended options of the eight questions open with chief, a table of what each other answer changes and [Qnnn] marks; the first VM session, on 0.56.1's code, early as the main session's Task 2; V-S1-b and Q114's pin on the branch after §1 as Task 3b; the V-A probes that need the marker rule after Task 15's code; §7 only its probe V-LX, its design after it), checked (one reviewer, ten second opinions and a trial one) and fixed (d6f6ec8), re-read (one reader, eleven second opinions) and fixed a last time (037f51d, 190 KB; no further plan read: the build's task reviews and gates check what is left); the spec corrected on the way (9c34e5d, d6f6ec8, c1381c4: V-S1-b and the marker probes after their code, two test expectations, T-A's and T-B's stray clause naming the strays' private folders). BUILDING since 2026-12-17 by subagent-driven development on branch `r0562`, in the plan's order, its ledger the git-ignored `.superpowers/sdd/2026-12-17-r0562/progress.md` there (base fails at 7680b07, 0.56.1's code: 258, all root-only). Task 1 (§1: a whole list of the folder with no list placed whatever the database names; the gate, the stop and the flush gone) done (a42c252, f79dbdf, 2026-12-17): reviewed (approved, no behaviour finding), fixed once (tests that could pass without checking, wording), re-reviewed (every item addressed; thirteen wording leftovers for a residual pass); 0.56.1 reads the state it leaves (the container, its Step 6). Task 2's first part ran in the test VM on 0.56.1's code (2026-12-17): V-LX (ntfs3 lists `$LXUID`, `$LXGID`, `$LXMOD` and on device nodes `$LXDEV`, which hold the owner, group, mode and device; only the compare changes: §7's design next), §5's way out (epall, `mv -T`, the restore again: one folder aside holding all) and V-S1-c (worse than Q117 (ii) said: the main session's recommendation for (ii) is now (c), in Q117 below); its second part (V-A, V-B) next. Held at 89% of the shared allowance on 2026-12-17 (chief's cap 90%); next: the residual pass, Task 3, Task 2's second part. Q112's run in the gates' VM session. Q75, Q77 and Q80 decided by chief (2026-12-13:
Closed); Q76 (a) and Q79 (a) answered by the user (2026-12-14: Closed), built as Task 26 (Q79's two conditions and the
approved entry's states, Q76's entry and README line; e11e197, reviewed: spec met, needs fixes, which join the fix wave; Q85, Closed) beside the final review, which read a frozen copy of the branch at 8361724. Two entries wait for upstream fixes. Behind it: a deferral is planned work; the user's pick 2026-11-14,
"Fixes round (Recommended)".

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
time of the first linked move against the same job's latest like copy before it, spec section 9), recorded in this row. Checked
2026-12-15: no live job's batch has linked a move since the deploy (no `Reused` line in the daemon's log from 2026-12-06 22:05 to
2026-12-15 09:13 PST), so the figure waits for the first one. Not a fault of the link: in the busiest job's four batches the vault still
held (2026-12-12 to 12-14, about 15,000 created and 240,000 deleted rows), no created file had an old copy that the link's own name rule
and look would take (a read-only script), so none was copied that should have been linked. Built as its own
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
Carrying it out (a host change, the user's to run): one root script outside the repo, run by the user. Run by the user on
2026-12-15, 13:34:21 to 13:35:39 PST (checked by chief: each of the four vault disks mounts with `background_gc=off,nogc_merge`,
no GC thread for any of them; the counters before the change are in the private notes). One kernel line, stamped at the script's
start before its first remount: a checkpoint on the busiest job's vault disk blocked for 24 s (13:34:22), while that job's first
backup after 0.56's restart was committing (13:33:52 to 13:35:00); the only such line since 2026-12-12. The next reading: the 24
hours from the change (to about 2026-12-16 13:35 PST), with the busiest job's next large batch in it. It shows the daemon's state, each vault disk's options,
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
Reading E, 2026-12-16 13:39 PST, the 24 hours after the change: each of the four vault disks mounts with `background_gc=off,nogc_merge`
and has no GC thread; no f2fs kernel line and no daemon ERROR since (two watcher WARNINGs of a source gone). Two disks' background GC
counters moved a little from the reading taken at the change (2 and 1 calls, 29 and 14 MiB moved), not attributed (with no GC thread
since, likely in the seconds before each disk's remount); the other two not at all. Writes: the busiest job's vault disk took 0.73 GiB
from just after the restart's first batch to the reading, with one small batch of that job in it (13:37:54, committed in 7 s), and wrote
nothing in the minutes after it (no tail); the other three took 0.12, 0.37 and 1.91 GiB. The day held no large batch of the busiest job,
so the closing reading waits for one: that disk's writes in the hours after it and over the day after.
Behind it: the goal (light), the spec's targets, and the user's words 2026-11-04, "ok, let me know the write numbers
when it's done", with their pick 2026-11-06, "Accept them (Recommended)", on two rehearsal numbers over the plan's lines.

**P8. 0.55.5's memory at the uptime of 0.55.4's baseline.** Source: `plans/2026-11-13-r0555.md`, Task 15 and the
rollout. State: two readings on 2026-11-14: 95 s after the start's last commit, anonymous 104.8 MB, none of it in
swap, peak 158 MB; at 14 hours (15:20), anonymous 91.2 MB (18.5 MB in memory, 72.7 MB in swap), resident 30.9 MB, peak
158 MB. Next: read again at two days' uptime, about 2026-11-16, against 0.55.4's 163 MB anonymous (18 MB in memory,
145 MB swapped) and 150 MB peak. The README (line 115) says idle memory stays near 35 MB, which the tests measured: live,
only the resident part is near it, as swap holds the rest. If the anonymous total stays far above it, find what holds
the memory and correct the line. A reading at 45 hours (2026-11-15 23:01 PST, 20 minutes after a 19,731-entry batch, so not idle): resident 86 MB
(74 MB of it anonymous), 39 MB in swap, peak 158 MB. housekeepd takes the reading (case 572, from 2026-11-16, the user's pick "Leave housekeepd a note (Recommended)"). 0.55.6 replaced 0.55.5
on 2026-11-26 01:24 PST after 12 days; a minute after its first backups it was resident 104 MB, none in swap, peak 178 MB. 0.56 replaced 0.55.9 on 2026-12-15 13:33:30
PST; 90 s after its start, right after the busiest job's first full comparison had made a version, it was resident 196 MB, none in
swap, peak 300 MB (not an idle reading, and not like for like with 0.55.6's, whose first passes made smaller versions). 0.56.1 replaced
0.56 on 2026-12-17 13:07:44 PST; about two minutes after its start, after the four jobs' first passes (the busiest job's version
committed at 13:08:31), it was resident 114 MB, none in swap, peak 178.5 MB (not an idle reading either). Behind it: the
user's pick "Trim, shrink, 2 arenas (Recommended)" (2026-11-13).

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
  reads the draft and takes that exact text to the user.
- **Q115** (the round after 0.56.1, spec §12; for chief under (a) or (b), both fixes; (c) would be a known limitation of a wrong read,
  the user's). While the daemon refuses every attempt with T-B (the vault database names a version whose folder does not show) or T-C
  (a folder with no change list that neither record vouches for), `history` says nothing and exits 0, and a restore of a path only that
  version holds says it was never backed up and exits 2, on 0.56.1 as on 0.56: under T-B the versions before read short wherever they
  led into the missing folder; under T-C a committed version whose list is lost is not shown. The daemon's FAILED line names the state
  and its step. The final review of 0.56.1 declined a warning and left it to this round. (a) Warn in both (recommended), each by a rule
  that reads what the scan reads: every history and restore reads the version key at its cut check, fresh, as 0.56.1's rule (3) reads
  it, but now whatever stands (one read-only open and one query more, a few hundred µs, estimated; rule (3)'s 1-s lock wait, so a
  commit's write is waited out, now at every command's check), and beside a folder with no list one mount-table read and one readlink
  of `current_version` (on a pool, one a disk). With no version kept T-B says nothing (no older version reads short). (b) T-B's
  warning, and T-C's only where `current_version` names the folder; T-B's rule and read as under (a). (c) Neither: a known limitation,
  one README line. To weigh beside (c), the agent rules' step back: this part drew a behaviour finding in each of the spec's three
  re-reads, each low, each in a different rule, each fixed in the text (T-C missing the several-lists refusal and T-B warning with no
  version folder at all; T-C not knowing whether the vault is on a pool; the key carried from the layout read going stale across
  restore's prompt and history's pager), from one cause: a command working out the daemon's refusal states from its own reads, at
  another time than the daemon's. Waits on it: §12 alone, built after the answer. It narrows no word of the user's.
- **Q117** (for chief; spec §1 and §3 after the step back on §1, the git-ignored `.superpowers/design-checks/s1b-report.md` with
  `s1b-haiku.md` of `.worktrees/r0562`; it replaces chief's own Q105 (a) clause "several: T-C naming each"). Four states the round's
  code leaves on a pool, inside the state of the approved entry "A disk already out of a pool's list when the daemon first looks is not
  seen"; the code is the same under each answer (a change under (c) is its own change). The user's words they touch (2026-12-17, Q113
  (a), Q114 (a)): "A backup cut in that window is kept as it was made"; "the stop (a refusal that waits for a person, where 0.56 went
  on) ... go"; "Its price is one new known limitation, on a pool only: after such a cut, if the disk holding the list is not in the
  pool's list when the daemon starts and is listed again while the roll-forward runs, the next start places the list over the
  half-reverted tree, and that version reads as a mix, with no line."
  (i) Several whole lists of one cut folder (Q114's state one cut further): where the roll-forward that began while that disk was out
  was itself cut once its own change list had its name, and the disk is listed again only then, two lists of that version wait; the
  next start places one of them (the first by path; its name measured from its folder, so no size is wrong) and removes the other, its
  WARNING saying several waited. That version then reads as a mix of the two backups wherever the disk that was out holds a file the
  first of them wrote that changed, or was removed, before the second; where it holds none, every file reads as the second backup made
  it, and history of a folder may count the first backup's changes for that version. An inner disk that the first of them was the
  first to remember, unmounted before the second and still unmounted at the next backup, reads there as a folder emptied: its files are
  out of the version after, with no line. Nothing is refused; no step is a person's. "A mix"
  is reasoned until VM probe V-S1-b has run, and the clause is written from it. Readings: the user's price one cut further (same cause
  and outcome, a trigger needing all of theirs and a second cut, a line where theirs has none), so chief's; or a widening (the disk back
  after the roll-forward was cut, not while it ran; a complete second attempt; history's counts), so the user's.
  (ii) A cut folder whose list shows while the folder does not (the folder wholly on the disk out, its list on a listed disk), as on
  0.56.1: the scan removes the list as an unfinished attempt's and the next backup makes that version again from the tree; once the
  disk is back its folder stands beside the new one, two folders of one number, refused until a person moves one out. It contradicts
  "kept as it was made" in words. Readings: inside the entry's state, its cause the user's own "the daemon cannot see a disk it was
  never shown", so chief's; or the user's, as their price names the disk holding the list, not the folder. Its change under (c): on a
  pool a whole list whose folder does not show is kept and the job refused with "list every disk of the pool", as T-A refuses; cost:
  one branch in the removal, and a refusal that waits for a person where the folder is really gone. **What VM probe V-S1-c showed
  (2026-12-17, 0.56.1's code in the test VM, a two-disk mergerfs pool; the round's record will carry it):** worse than the text
  above. The start logs `Removing unfinished change list:` for the private folder; its first batch at once makes a new folder
  numbered 3, and where the version before has a folder that is a forward link into the hidden folder (an unchanged folder of the
  newest version links into the next one's), that older version reads short there (`Error comparing <file>: [Errno 2] ... treating as
  modify`) and the new version holds nothing under it (`Not copying to <V3>/<path>: a folder above it in the version is not a real
  folder; not tracking it`), so those files are out of both versions until they change. A running daemon goes on making versions
  once the disk is listed again, with no line; its next start refuses (`two version folders ... are numbered 3`) until one is moved
  out (moving the cut one out let the job go on; the older version's link into it then dangles for good, reasoned, not read). So the
  "kept as made" price buys no fewer refusals: (a) refuses too, later, after versions that read wrong meanwhile; (c) refuses at once,
  nothing read wrong, and keeps the cut backup as made once the disk is back (the placement finishes it). **The main session's
  recommendation for (ii) is now (c)** (a wrong result is always worth fixing by the rules; the user's "kept as it was made"); its
  code is the one branch named, a forward commit of Task 1's removal (its loop carries `# [Q117]`).
  (iii) §3's link removal in the entry's third case (every version folder, list and the database on the disk out, a stale
  `current_version` on a listed disk): the first look also removes `current_version` on each listed disk, with a WARNING naming the link
  and saying a disk out of the pool's list can hide the versions; the first backup's commit names its V0 either way. Readings: it
  changes nothing the entry says of the outcome; or the entry names neither the line nor the removal, so it changes an approved entry.
  (iv) The sixth text's way out taken against its order (the database moved aside while a disk holding a copy of the link is still out,
  then a first backup cut before its list): that backup is stopped once the disk is back (T-C), until V0 is moved out as its line says;
  nothing is lost. Readings: Not an issue, the line's own order not followed; or a stop an operator can meet, so a known limitation or
  a
  fix. Its change under (c): the sixth text's step also says to remove `current_version` on every disk of the pool (one sentence).
  (a) Recommended for (i), (iii) and (iv): each clause in the approved first-look entry, Approved "chief's decision of <date>", where
  chief judges the user would take it nine times in ten. (b) Ask the user, for those chief does not decide. (c) For (ii) or (iv), the
  change named there: recommended for (ii) since V-S1-c ran (above).
  Waits on it: the entry's clauses and README line 81's mention; (i)'s clause also on V-S1-b. Nothing in the code under (a); under (c) for (ii), one branch of Task 1's removal on a pool, its own commit after the answer.
- **Q118** (spec §9 after design check A, `.superpowers/design-checks/A-report.md` with `A-haiku.md`; for chief, as it replaces
  chief's own Q103 (a) plan, "the pool record"). How does a pool branch that is a folder on a mounted disk (not a mount point) count as
  its disk? The user's words it touches: "Support pools with a limitation" (2026-11-04); "simpler and smarter is better" (2026-11-03);
  their Q72 (a), 2026-12-09. (a) Recommended: mergerfs's own branch marker (`.mergerfs.branch` in the folder, or the attribute
  `user.mergerfs.branch`; mergerfs documents it for its startup wait alone, and the design reads it at every look on reverberator's
  own account): a folder counts while it carries one; nothing is stored, so the daemon and
  the commands decide alike at every look, a boot's first included; about 30 lines; nothing off a pool, about 30 to 40 µs per folder
  branch per look on a pool (the f2fs failure check included). An unmarked folder branch keeps waiting after the upgrade, as on 0.56.1
  (the README names the command; no printed hint, which a second opinion showed would invite a marker in a stale folder), and a folder
  held by the root filesystem is never taken by its marker. It also sees a failed f2fs disk under a folder branch, which 0.56.1 misses.
  (b) The marker or /etc/fstab: pools of folders on fstab disks run with no command, at the price of (a)'s marker result and one more
  wrong result 0.56 does not have
  (a disk mounted outside fstab at a point on another fstab disk, when out, taken for a folder of that disk). (c) The record as
  planned:
  that wrong result only at a boot's first look, a stored field and a second source (the check advises against it). (d) Build nothing:
  the deferred entry becomes a known limitation as it reads. Its VM probes: V-A1, V-A2's first half, V-A3 and V-A9 (ii) before the part is built (on 0.56.1);
  V-A2's batch half, V-A9 (i) and V-A4 to V-A8 once its marker rule is built (0.56.1 waits for good on a pool of folders), before its docs.
- **Q119** (under Q118 (a); a known limitation, chief's decision under "Support pools with a limitation" (2026-11-04) where chief
  judges the user would take it nine times in ten, else the user's OK): "A pool's folder counts as a disk only with mergerfs's branch
  marker". Sees: an unmarked folder branch holds its jobs; a marker in the folder a disk leaves when it is out (its bare mount point),
  made, copied or written there (a touch, a copy, or a write through the pool that lands in it while the disk is out), or a bind mount
  made then, is taken for the disk: the pool then writes to the disk beneath, hidden once the disk is back, and each later outage reads
  as there too; where the monitored folder is the pool's own root the marker file is backed up with the tree (only if VM probe V-A2
  shows it through the pool); on a kernel before 6.8 a disk mounted again under a running step is not seen by that step. mergerfs
  documents the marker for its startup wait alone; the design reads it at every look on its own account. Why not fix: nothing the
  kernel reports tells a folder of a disk from the mount point the disk leaves when it is out; only something stored on the disk can;
  mergerfs's docs suggest locking a bare mount point (chattr +i, or mode 0000), which the README names. (a) Approve as written
  (recommended). (b) Ask the user.
- **Q120** (from design check A; a clause of the approved "Vault disks mounted outside fstab", the user's "Known limitation
  (Recommended)" of 2026-10-28, widened by chief 2026-12-05 and 12-07): a disk mounted outside /etc/fstab at exactly the job's place on
  a pool's disk is not checked; when it leaves, the batch records the files there as deleted (a monitored pool), as for a plain disk
  outside fstab; as on 0.56 and before; one that /etc/fstab names is waited for. (a) The clause there (recommended). (b) A record for
  it, a design of its own.
- **Q121** (spec §10 after design check B, `.superpowers/design-checks/B-report.md` with `B-haiku.md`; for chief: Q99 (a) and Q86 (3)
  are chief's decisions, the stop itself the user's Q66 (d)). Route B of Q99 (a): on ntfs3 or a pool, after a kill or power cut between
  the two renames of a folder going into the version before, and that name refused before the next start, every attempt fails with the
  plain held-name line; the version before reads without that folder, and history and restore warn; the way out (the NTFS option off
  for one start; on a pool a disk that takes the name first, for one start; both run in the first VM session before the clause is
  written) puts the folder back. No code: the window cannot be lost without RENAME_EXCHANGE, and the daemon cannot count on a put-back
  succeeding while the name is refused. (a) A known limitation, a clause of the approved held-name entry (it widens the user's Q66 (d)
  stop, "A plain line and the stop ... nothing is lost silently", to a cut's put-back; recommended where chief judges the user would
  take it nine times in ten). (b) Leave it deferred with no planned fix (a known limitation by the rules all the same). (c) A full
  skeleton of real folders in every version on two-rename vaults (against "as light and as fast as possible"). (d) Ask the user. Route
  A on a pool: (i) recommended by the check, prototype R, about 25 lines in `exchange_in()` on a pool only (the staged folder renamed
  onto its own name inside staging and looked at before the link leaves the version before; fails on 0.56.1, passes on R in the
  container; chief's Q65 (a) stands), built only if VM probe V-B2 shows the staging folder lands on every disk holding the folder, else
  S (the folder built under its name from the start), a narrowing to ask; or (ii), a second opinion's simpler route, no code and route
  A as one more clause of the same entry (a wrong result is always worth fixing by the rules, which favours (i)). The deferred entry
  closes once R is merged and V-B6 has run, route B by its clause.
- **Q122** (spec §8 after design check B; for chief once VM probe V-B4 has run): a symlink whose text holds a backslash, held on a
  pool disk that keeps link texts, whose hard link for the version before that disk refuses (at its link limit: 65,000 on ext4, about
  1,000 on ntfs-3g by memory; a daemon not run as root over another user's link; or a disk that answers hard links with ENOSYS, as
  sshfs does), its copy landing on the pool's ntfs3 disk: that older version reads the link slashed, with no line. (a) Not an issue,
  the deferred entry closed (recommended by the check, once V-B4 shows no running job reaches it). (b) A read-back in
  `link_or_copy()`'s (reusing `finish_copies()`'s read-back of a copied link)
  fallback that fails the attempt (about 8 lines, one new stop). (c) A clause in "A copy made where the vault refused a hard link" (the
  user's OK).
- **Q123** (spec §6, whose code waits on it; for chief: the restore side of the approved "A symlink or a path the vault can't hold is
  left out", whose restore clauses for a link too long and a text not UTF-8 are chief's decision of 2026-12-09). From round 0.56.2 a
  restore onto an ntfs3 target (with or without `windows_names`) of a symlink whose text holds a backslash restores everything else and
  not that link; on 0.56.1 it was restored slashed (a link that leads elsewhere) and counted restored, with no line. Why not restore
  it:
  ntfs3 reads a backslash in a link's text back as a slash, with and without `windows_names` (run in round 0.56.1's VM session), so the
  choices are a slashed link, which is wrong bytes, or none. The user's words it touches: "Accept: leave it out, warn (Recommended)"
  (2026-11-09), said of the vault side. (a) Recommended: the link a failure ("not restored: the target's filesystem reads a backslash in
  a link's text back as a slash"), the restore finishing with exit 1 and no run again offered, as for a link too long; a clause of that
  entry's restore part, chief's decision as on 2026-12-09; the deferred entry "A restore onto an ntfs3 target writes a backslash in a
  link's text as a slash" closes. (b) The link left out with a WARNING of the same text, the rest exiting as for a warned entry (0 where
  nothing failed, the folder handed over): "leave it out, warn" on the restore side. (c) Restore it slashed, with a line naming it. (d)
  Ask the user. Waits on it: §6's code (a FAILED or a WARNING) and its docs.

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
