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
on pools came to its shape). Tasks 1 to 10 and 13 (the final review: ready with fixes; its fix wave and one last small pass, to 29494c5) are done. Left, in this order:
- Task 11, the sessions in the test VM (the restore on a real pool, as root and with a second user; D1; D9), waiting for memory on the host.
- Task 12, the release gates and the return to 0.56.2, on the last code commit.
- The release question to the user, the look at the live service right before the restart (Q136, Q137), the scrub and the push.

For the round after 0.56.3: row P25 first, then the deferred entries whose "Revisit when" names it, the first a vault entry past the path limit, which two replays of an older design check would have the
first backup leave out (found by another session, run on this round's code on 2026-12-22). The row's history, word for word: `docs/progress/p1.md`.

**P3. The no-copy move into a new folder.** Source: `specs/2026-11-23-no-copy-move-design.md` and `plans/2026-11-23-no-copy-move.md`;
the known limitation "A folder or file moved into a new folder is copied whole". Behind it: the user's pick 2026-11-12, "Fixes +
lightness, one round (Recommended)", offered with "the no-copy move into a new folder gets its own design round after", and their Q24
(a), "Build it (Recommended)" (2026-11-26). State: RELEASED in 0.55.8 (2026-12-06); open for one thing: the cold figure from the live
backups (the replay time of the first linked move against the same job's latest like copy before it, spec section 9), which waits for
the first `Reused` line in the daemon's log (none from the deploy to 2026-12-15 09:13 PST). The row's history, word for word:
`docs/progress/p3.md`.

**P25. A restore works in a folder of its own and puts what is whole in place at the end.** Source: the fourth design check of round 0.56.3 (2026-12-22, `t8d-design4-report.md` beside the build's record, its prototype in `t8d-design4/`); its spec is written (2026-12-22, branch `r0564`, `specs/2026-12-22-r0564-restore-design.md`), was checked by three fresh readers (the shape holds, no simpler one found), revised the same day (e89e3ea), read once more by three (worth building, for what the operator sees, not for the code's size), revised a second time (4dd059e: a run again after the last step has begun always ends the restore) and that change read once more (no order of steps loses or overwrites a file; words are being put right); runs on a real pool are owed before its build (its section 13). Behind it: "simpler and
smarter is better" (2026-11-03) and "one of the core for reverberator is reuse existing linux features and easy browse / restore" (2026-11-04). State: PROPOSED as the first part of the round after 0.56.3; its build waits for Q147, Q148 and Q151 (Q152 comes with it). Why: about three in five of the findings of eight reviews need one property of today's restore, that
it fills a folder that can already stand on a disk; in a new folder with a name of its own none of them has a state left, and the code gets shorter (13,239 to 13,169 code lines on the latest prototype, 70 fewer; the first draft's 214 fewer lacked what its readers found missing). What it ends: a disk of a pool that is mounted back while a restore copies has its files of the same names deleted (until then a warning says to leave it out), and what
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

Q136 to Q140, Q142 to Q146, Q149 and Q150 were decided on 2026-12-22 (Closed). None of the questions below holds 0.56.3.

- **Q147 (row P25, the round after 0.56.3): should a restored folder appear at its place only once all of it is there?**
  What the operator sees: today a folder's restore fills the folder at its place from the first file on, and one that stops leaves it there half filled. With (a) the restore works in a hidden folder beside that place and renames it there at the end; until then nothing at the place changes, and with `--in-place` the old folder stays usable until the new one is whole. Run the same restore
  again to go on, or with `--accept` to put in place what there is; to give up, remove the hidden folder. What it costs: where one file of a folder cannot be copied (or the vault may be incomplete), nothing stands at the place yet: the restore says so; the same restore again tries that file once more, and as long as it fails only `--accept` puts in place what there is, where today the rest is there already; a person cannot look at what is restored under its own name before the end; a single file takes eight or nine flushes to the disk more; in place nothing stands at its name for 1 to 30 ms on a fast disk, against 5 to 39 today (five runs); paths are up to 63 bytes longer meanwhile (Q152); a restore that an older release left unfinished starts again. What it touches: "easy browse / restore"
  (2026-11-04). Why: nothing that stands at the place, on any disk of a pool, is then ever taken over, written over or deleted. Waits on it: P25's build.
  - (a) Yes: only once it is whole, a file the same way: the old one stays in place until the new one is whole (Recommended).
  - (b) No: fill the folder at its place, as today, with today's checks and the limits they leave.
- **Q148 (row P25, the round after 0.56.3): should a whole job's restore in place be refused where other users can write in the monitored folder, with the one command that closes it printed?**
  What the operator sees: today the restore closes such a folder itself (mode 0700) while it copies and gives it the version's mode at the end. With (a) it says who can write there and prints `chmod go-w <folder>`; run again after that, it goes on, and the folder has the version's mode at the end. It refuses what works today: a shared folder (mode 2775, say) made ready for a restore. Why: ten findings of the
  reviews come only from the restore closing such a folder itself, on each disk, while a user may have it open; every other folder a restore writes into is refused in that state already. Your rule it touches: "never refuse what is actually safe": here it is not safe while they can write. Waits on it: P25's build.
  - (a) Refuse, with the command printed (Recommended).
  - (b) Close it itself, as today.
- **Q151 (row P25, the round after 0.56.3): should a backup leave out the hidden folder a restore works in?**
  What the operator sees: while a restore runs in a folder that a job monitors, or lies there unfinished, no version of that job holds the hidden folder `.<32 hex digits>.reverberator-restoring`; what is restored is backed up once, when it is in place. Without it each file is copied into the vault as it comes, and a stopped restore stays in the versions made meanwhile, as the half-filled
  target does today. What it costs: a rule of the daemon's own (a name it passes over), 57 ns an entry of the daily comparison. It touches "as light and as fast as possible" (2026-11-03). You did not ask for it. Waits on it: section 6 of the spec (`specs/2026-12-22-r0564-restore-design.md`, branch `r0564`) alone.
  With (a) what a stopped restore has made is in no backup until it is finished; it is all in the vault already, and every later restore into the same folder names what was left. And anyone who can write in a monitored folder can give a folder of theirs such a name: it is then left out of the backup.
  - (a) Leave it out (Recommended).
  - (b) Back it up like any folder.
- **Q152 (row P25, the round after 0.56.3): may a restore leave out an entry whose path comes within 63 bytes of the system's limit, as a known limitation?**
  What the operator sees: `FAILED <path>: File name too long`, exit 1, the rest in place; the way out is a target with a shorter path. It takes an entry whose path is about 4,000 bytes long and a target whose own path is longer than the version folder's in the vault. Why not fix it: such an entry would need a second way of copying (by a path relative to its folder) and a second form of each look at it. It touches "easy
  browse / restore" (2026-11-04); for an entry the vault cannot hold you picked "Accept: leave it out, warn (Recommended)" (2026-11-09). You did not ask for it; it comes with Q147 (a) alone. Revisit when: someone meets it. Waits on it: its entry in docs/limitations.md only.
  - (a) A known limitation (Recommended).
  - (b) Copy such an entry by a relative path.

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
