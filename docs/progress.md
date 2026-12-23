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
f14fee7). 4 (D1, b6b9e06, fd25627, 5a0de9e) done. 5 (D9, 2983807, fixes 8dc0b80 and ad69464, and, on a design check in place of a third fix round, the store in a small commit of its own, f2b0f15 and ce5cf82, and 360aa26 for one point the whole suite found on 2026-12-22: no older number stands in where the newest version's sizes cannot be summed) done, joined into `r0563`; what it leaves is Q139 (Closed). 6 (D8, 7a67ed6, 427c362, on `r0563b`): its fixes 3cc989a and cd07ce4 reviewed, the last points gone
with 7 (D4, cd07ce4, 8c9c73c), its fixes 4fa3671, and 8 (D5, 5adfbe0, on `r0563b`), its fixes 34af180: re-reviewed; on a design check (2026-12-22) the restore now gives a folder its mode and owner on each disk itself, in place of 8's refusal: 8d (d964bc5, on `r0563b`), built, its reviews and a security review in; its fix round 1 (twelve points, `t8d-fix1-brief.md` beside the build's record) is built and its suite clean (feef9fb to 7b6f3b4) on `r0563e`, where the restore's two branches are joined already (e3e2155: 8d and 9); its reviews, all in, ask for more in the same part (how a restore looks at its folder on each disk, and what it changes before it has asked; three findings the security review would not release without), so a design check ran before any further fix (2026-12-22, `t8d-design2/report.md`): the restore will ask everything first by one stricter rule, then change, and a refusal undoes what it changed; built on `r0563e` (a4cb7b3 to 4d46d36) and reviewed: the design holds, the security review would not release it without three more points; its fix round (`t8d-fix4-brief.md`) is built (4837970 to a48aa21), its reviews ask for one rule of it to be changed (a sound restore run again is refused on a pool with a disk that shows one mode), and for smaller points, fixed on `r0563f` (9afbc20 to 2df5382); the design check (2026-12-22, `t8d-design3-report.md`): a restore's marker names the pool's disks it began on, and a run picked up refuses any other disk that holds something at its place, in place of two guesses from modes; built on `r0563f` (694bc79 to 1e50156, `t8d6-fix-report.md`), its suite clean, both reviews in on 2026-12-22: neither would release, and what they found lies in the same part again (what a restore may take over on each disk), so a fourth design check answered from the top (`t8d-design4-report.md`): 0.56.3 ships the restore as it is with the small fixes both reviews asked for; built, reviewed once more (2026-12-22: both reviewers would release it against 0.56.2 once three printed ways out were put right, which they are, 43392bd); the restore's new shape is row P25; what it leaves is Q138, whose condition is built with the round (a look at a disk out of the list ends after a set time), Q140 and Q142 to Q146 (all Closed). 9 (D3, 8fdb711, c270dd3, on `r0563d`) done but for its VM test. The branches are joined into `r0563` (02d36bf, 2cdf542), the docs pass is done and reviewed, 10 (the version, 00ed330) done. Under way since 2026-12-22 evening: 13 (the final review, by the main reviewer and 61 slices), and 11 (the test VM's sessions), which waits for 16 GiB free on the host. Then 12 (the gates and the return to 0.56.2), one fix wave for what they find, and the release question. Before the roll-out, one look at the live service: free space on each vault disk (Q136), and whether a job would lose an old version early at its size limit (Q137). The plan was checked before Task 3 (8f4a4ca). For the round after 0.56.3: the deferred entries of `docs/limitations.md` whose "Revisit when" names it, the first a vault entry past the path limit, which two replays of an older design check would have the first backup leave out (found by another session, run on today's code on 2026-12-22). Each task's state: `.superpowers/sdd/2026-12-21-r0563/progress.md` in the worktree (git-ignored), and this row at each step. The test VM's timing run and
its look at each filesystem's block count are done (2026-12-22). The row's history (rounds 0.55.6 to 0.56.2), word for word: `docs/progress/p1.md`; each
round's record beside it.

**P3. The no-copy move into a new folder.** Source: `specs/2026-11-23-no-copy-move-design.md` and `plans/2026-11-23-no-copy-move.md`;
the known limitation "A folder or file moved into a new folder is copied whole". Behind it: the user's pick 2026-11-12, "Fixes +
lightness, one round (Recommended)", offered with "the no-copy move into a new folder gets its own design round after", and their Q24
(a), "Build it (Recommended)" (2026-11-26). State: RELEASED in 0.55.8 (2026-12-06); open for one thing: the cold figure from the live
backups (the replay time of the first linked move against the same job's latest like copy before it, spec section 9), which waits for
the first `Reused` line in the daemon's log (none from the deploy to 2026-12-15 09:13 PST). The row's history, word for word:
`docs/progress/p3.md`.

**P25. A restore works in a folder of its own and puts what is whole in place at the end.** Source: the fourth design check of round 0.56.3 (2026-12-22, `t8d-design4-report.md` beside the build's record, its prototype in `t8d-design4/`); no spec yet. Behind it: "simpler and
smarter is better" (2026-11-03) and "one of the core for reverberator is reuse existing linux features and easy browse / restore" (2026-11-04). State: PROPOSED as the first part of the round after 0.56.3; its build waits for Q147 and Q148, its spec does not. Why: about three in five of the findings of eight reviews need one property of today's restore, that
it fills a folder that can already stand on a disk; in a new folder with a name of its own none of them has a state left, and the code gets shorter (13,063 to 13,002 code lines on the prototype). What it ends: a disk of a pool that is mounted back while a restore copies has its files of the same names deleted (until then a warning says to leave it out), and what
Q142 to Q144 and Q146 leave.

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

Q136 to Q140 and Q142 to Q146 were decided on 2026-12-22 (Closed). None of the questions below holds 0.56.3.

- **Q149 (row P1, round 0.56.3): keep, as a known limitation, that on a ZFS vault a large file replaced within seconds of its backup can count near nothing against the size limit?**
  What the operator sees: nothing at once: a job with a size limit can keep more than the limit allows. It takes a vault on ZFS (or on ntfs3 mounted with `delalloc`), a file of 1 MiB or more that one backup copies and the next replaces or deletes, and the two within about 5 seconds of each other, before the filesystem has counted the copy's blocks; the older version's size then leaves
  that file out for good. Reasoned from ZFS's documentation, not run. 0.56.2 counts such a file by its length. Why not fix it: counting a copy that young by its length would delete versions that fit where the file is sparse, which is what this round mends. It touches the goal of the part, which you did not ask for in words: it was met on your own service on 2026-12-21, where you picked
  "Raise it to 35% now (Recommended)". Revisit when: a vault on ZFS passes its limit. Waits on it: a clause in the approved entry "Size estimates leave out a version's own small blocks" of docs/limitations.md only.
  - (a) A known limitation (Recommended).
  - (b) Count a copy younger than 60 seconds by its length, on every filesystem: a sparse file rewritten by backups that close together counts too much in those versions.
- **Q150 (row P1, round 0.56.3): may the entries of Q140 and Q143 cover one rare state more each than the questions asked?**
  Q140's entry also covers a disk of the pool that is mounted on a folder of another pool: a restore does not ask that other pool's disks. Q143's also covers a disk that was out as the restore began with nothing to tell it (its bare mount point lies on another mounted disk, and /etc/fstab does not name it): the restore takes it for one it began on, so files it holds at that place are replaced once it is back. What the operator sees, in both: nothing.
  Found by the last security reviews (run on the stand-in pool, not on a real one); 0.56.2 has both. Why not fix them: the restore's new shape (row P25) ends the second, and the first needs a pool on a pool. You did not ask for either. Revisit when: the round after 0.56.3. Waits on it: those two clauses of docs/limitations.md, which are taken out again if the answer is no.
  - (a) Yes, both clauses stay (Recommended).
  - (b) No: take the clauses out, and close the two states in 0.56.3.
- **Q147 (row P25, the round after 0.56.3): should a restored folder appear at its place only once all of it is there?**
  What the operator sees: today a folder's restore fills the folder at its place from the first file on, and one that stops leaves it there half filled. With (a) the restore works in a hidden folder beside that place and renames it there at the end; until then nothing at the place changes, and with `--in-place` the old folder stays usable until the new one is whole. Run the same restore
  again to go on, or with `--accept` to put in place what there is; to give up, remove the hidden folder. What it costs: a person cannot look at what is restored under its own name before the end; paths are up to 63 bytes longer meanwhile, so an entry within that of the system's limit fails; a restore that an older release left unfinished starts again. What it touches: "easy browse / restore"
  (2026-11-04). Why: nothing that stands at the place, on any disk of a pool, is then ever taken over, written over or deleted. Waits on it: P25's build.
  - (a) Yes: only once it is whole (Recommended).
  - (b) No: fill the folder at its place, as today, with today's checks and the limits they leave.
- **Q148 (row P25, the round after 0.56.3): should a whole job's restore in place be refused where other users can write in the monitored folder, with the one command that closes it printed?**
  What the operator sees: today the restore closes such a folder itself (mode 0700) while it copies and gives it the version's mode at the end. With (a) it says who can write there and prints `chmod go-w <folder>`; run again after that, it goes on, and the folder has the version's mode at the end. It refuses what works today: a shared folder (mode 2775, say) made ready for a restore. Why: ten findings of the
  reviews come only from the restore closing such a folder itself, on each disk, while a user may have it open; every other folder a restore writes into is refused in that state already. Your rule it touches: "never refuse what is actually safe": here it is not safe while they can write. Waits on it: P25's build.
  - (a) Refuse, with the command printed (Recommended).
  - (b) Close it itself, as today.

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
