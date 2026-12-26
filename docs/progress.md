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
user's pick 2026-11-14, "Fixes round (Recommended)". State: 0.56.6 LIVE since 2026-12-26, 13:37:26 PST (Q211, the user's answer; its record `docs/progress/r0567.md`: each part with its commits, the reviews, the gate, the roll-out); before it 0.56.5 (`docs/progress/r0566.md`). Owed from 0.56.5's last session in the test VM, which the host's memory ended: the cold times of `history` over 300 versions and of the whole-tree comparison, a first version of 100,000 files against 0.56.4, one run on a real NFS mount (below), the suite on the newest dependencies. The round after it: rows P33 and P34. The row's history, word for word: `docs/progress/p1.md`.

**P33. The known limitations read anew.** Behind it: the user's word of 2026-12-24 to read again what was on hold. Each of the some 100 entries of `docs/limitations.md` is read against the program as it is: no longer true, ended by a simple change or by a part taken out, or its words put right. State: READ on 2026-12-24, in eight areas side by side: two entries are ended by earlier changes, two never held, some fourteen end by small changes (most of them fewer lines than now), and the texts can shrink to a third. BUILT of it and brought onto 0.56.5 on branch `r0567` (2026-12-25), the round's branch: names and times on a Windows share; a job over its size limit says so; a renamed move linked; one look at a pool's disks a batch. Released in 0.56.6 (2026-12-26). Decided for it on 2026-12-25 (chief's decisions, Closed): a refused extended attribute is said (Q185 (a)); a job's row gets back only what the daemon found (Q186 (a)); a flush before every commit, its two entries going only if the btrfs power-loss tests pass (Q187 (a)); the code for a mergerfs without branch modes goes, the ntfs3 rule for device nodes stays with "revisit when 7.1 or later is the common kernel" in its entry, the job over its own vault stays a known limitation (Q192). The user's answer that day: one fixed limit for long paths, "One fixed limit (Recommended)" (Q188). The user's answers too: that refusal on a pool goes, "Take it out (Recommended)" (Q189), and 0.55.9 has its public tag since that day, "Tag it v0.55.9 (Recommended)" (Q190). Next: with row P34.

**P34. The deferred entries and what reviews found on the way, designed for the round after 0.56.5.** Behind it: the same words. State: the deferred entries' designs are written (2026-12-25): four are built (a new file that came by a rename is told as created; no symlink written where a power cut can leave it empty; a copy whose folder was replaced is passed over; one plain line for a replaced vault disk), two entries go, one stays, two more are built (Q193 (a), Q194 (a), chief's decisions, 2026-12-25). The spec is written, checked by a fresh reader and corrected (2026-12-25; from these, row P33's changes, row P35's points and the answers to Q185 to Q194): **three releases.** (1) 0.56.6, the faults, by what a person loses today: a disk of a pool that cannot list a folder; a percentage limit on a job folder that lies on a disk of its own; a first change after a quiet day backed up half-written; one failed read; restores that end short, refused or without an end; six tasks beside the four small changes built already, no stored format changed, some 150 lines more. (2) Copies made from opened files. (3) What can go: a start that opens only what changed, versions pruned after a backup by what it took, one limit for long paths, some 1,500 lines fewer. Not taken in: a file restored in place by way of a second name, which the user refused in Q147 (2026-12-22). (1) is under way since 2026-12-25, and is itself cut in two (chief's decision, 2026-12-25; undo words: "keep the pool mend inside the larger 0.56.6 round"): **0.56.6 is a small release, first: a mend for vaults and folders on a mergerfs pool, with what is built and reviewed (row P33's changes, a deleted folder in one step, nine small mends);** the six tasks of the other faults, and two more from the design checks (names in case; symlinks that have the form of the vault's own, as an old version copied with cp -a holds them), are the release after it. **(1a) 0.56.6 is RELEASED (2026-12-26; its record `docs/progress/r0567.md`).** **(1b) the release after it, 0.56.7,** on branch `r0568`: a vault that itself lies on a mergerfs pool and the names in case are built and reviewed (2026-12-26; the first in its last small round, one run of the second on a real share is owed); the symlinks of that form are being built (branch `r0568k`); then the review and merge of the rules' task (branch `r0567g`), and the other tasks. 0.56.5 is out (2026-12-25). Its final review and its gate added some points: the names in case get a step back first (row P28, Closed: one design question, names asked of a folder's listing); the mend for rows that a version's list lacks after a cut on a pool is ready.

**P35. The whole program read anew, by area and by thread.** Behind it: the user's word of 2026-12-24 to look for what was not done yet, and "for the reviews and unfinished works, I think we should still finish them" (2026-12-25). 32 readings: 14 by area, 3 of single changes and of the tests' instruments, 15 that follow one thing through all of it (a cut at each step, an idle day, one file's life, a disk that goes, each error, what can go, ...). State: ALL 32 READ (2026-12-25, 02:45 PST); some 135 points, each checked in the code before anything is done with it. 0.56.5's merged parts read as a whole are sound. Two losses found on the way are mended in 0.56.5: the size limit with a comma (row P36), and **a restore at a terminal that hands out an older copy of a folder without asking, where the folder's parent was swapped or made anew in one backup** (run; `history` leaves that version out; old, on `r0566h`, one line; until then: `restore --version N`). For the round after it, the largest: a start that opens only what changed (each file's own ctime kept in its row; it ends the "matched time" and five limitations; a question goes with it), a deleted folder recorded by one step (released in 0.56.6), a folder that one disk of a pool cannot list taken for deleted (mended in 0.56.6), a skipped file that is written all the time holding back its job's backups (a question goes with it: the user kept one version a day on 2026-11-15, Q16), a first change after a quiet day backed up at once, half-written. Next: with row P34, whose spec holds its points.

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
0.56.6's daemon runs since 2026-12-26 13:37:26 PST: the count of days starts anew there (two minutes after the start: 121.2 MB anonymous resident, 1.8 in swap, peak 208.5 MB; not idle). 0.56.5's ran from 2026-12-25 17:24:53 PST until then (three minutes after its start: 99.5 MB anonymous resident, 30.3 in swap, peak 204.8 MB; not idle). 0.56.4's ran from 2026-12-24 21:37:02 to the host's restart on 12-25 and from 11:04 on that day. Its first batch, 50,238 entries of the same job right after the start: peak 193.5 MB; right after it 100.5 MB anonymous resident and 44.6 MB in swap (not an idle reading). A restart of the host starts the count again.
Another lead (2026-12-22): the footprint test's daemon keeps some 14 MB more after its burst in about one whole suite of eight (48.6 to 53.0 MB against 35 to 40 alone), on heads far apart; what holds it is not known.
The readings, word for word: `docs/progress/p8.md`.

## Questions waiting for the user

The answered and decided questions, by round and one by one: `docs/progress-closed.md`.

Q136 to Q140, Q142 to Q146, Q149 and Q150 were decided on 2026-12-22, and Q147 and Q148 answered by the user that day; Q151 and Q152 fell away with them; Q153, Q154, Q156 to Q166 were decided on 2026-12-23, Q155 (the roll-out of 0.56.3) answered by the user that day, Q167 and Q168 decided that day too, and Q169, Q170 and Q172 to Q184 on 2026-12-24 (all Closed); Q171 (the roll-out of 0.56.4) answered by the user that day.

Q185, Q186, Q187, Q191 to Q194 were decided on 2026-12-25, and Q188 to Q190 answered by the user that day (all Closed). Q195 and Q200 to Q205 were decided on 2026-12-25 too (Closed). Q206 was decided on 2026-12-25 too (Closed). Q207 (the roll-out of 0.56.5) was answered by the user on 2026-12-25, and Q208 to Q210 decided that day (all Closed). Q211 (the roll-out of 0.56.6) was answered by the user on 2026-12-26, Q212 decided on 2026-12-25 (both Closed). Open: Q199 (the user's, asked on 2026-12-25); Q196 and Q198 (the user's) are for the release after the next, and nothing waits for them yet. Q197 fell away on 2026-12-25: measured, the jobs it asked about are kept busy by files that no skip list names.

**Q199 (row P34, the user's). A short README in front, and today's text behind it as the reference?** README.md begins with "Design decision", is 219 KB in 169 lines, and says nowhere how to install the program or write a rule. Somebody who finds it on GitHub gives up; you yourself look for one sentence in lines of up to 28,000 characters. A new README of some 10 KB would say what the program is, how to install it, how to write one rule, how to look and restore, and what to do when a disk fills. Today's text moves to docs/reference.md with no line changed, so nothing is lost; what is found by "README line 97" today is found there. Your words: "easy browse / restore" (2026-11-04).
- (a) Yes: the short one in front, today's as docs/reference.md (Recommended).
- (b) The short text at the end of today's README, with a pointer to it in line 1.
- (c) As it is.

For the release after that:

**Q196 (the user). A start, or a daily comparison, opens only the files that changed. All right?** Today each one opens every file and reads its last 64 KiB, also where size, time, mode and owner say that nothing changed: for 800,000 files some gigabytes of reads, and most of a minute of CPU. Instead the vault's database notes each file's inode number and its change time, which the kernel moves at every write and which no program can set back. Where both are as they were, the file is not opened.
You would notice: a start should take a fraction of the time (reckoned, not measured), and four limitations that you accepted end. The first start after the update still reads everything, once, and may make one version for attributes that the vault never had.
What is no longer found, in a file's last 64 KiB: a write through a memory map in a RAM disk; one whose time a power cut lost; on an sshfs mount or a FAT stick a rewrite with its time put back; a change in a read-only disk image that was rebuilt in place. And a sector that goes bad under an unchanged file is not met at each start any more.
It touches your picks of 2026-10-27 and 28 on memory-mapped files ("Known limitation, as listed (Recommended)"); your words: "as light and as fast as possible" (2026-11-03).
- (a) Build it (Recommended). (b) Leave the reading as it is.

**Q198 (the user). Old versions go after a backup, by what it really took, not before it by a guess?** Today they are removed first, for what a backup is thought to need. The guess is often too high (a file that cannot be read; small files counted up to eight times), and a backup that then fails has already cost its versions, for good. If they go after the backup, no version is lost for a guess, nor for a backup that fails on its own; some 200 lines of the program go.
You would notice: while a backup runs, the vault can be over its limit, or hold one version more than Keep N, by that one backup. Where the disk has no room for that, the backup fails once, with the disk full for up to a minute for everybody on it, then lets old versions go as today and tries again. A limit well below the disk's size never meets this. The rule file's words, "Keep purging old versions until 1 left if vault size exceed this limit", stay true at each backup's end, with two kept as today.
It touches your picks on size estimates ("Known limitation (Recommended)", 2026-10-26), which end with it.
- (a) After the backup (Recommended). (b) Before it, as today, with the guess's worst errors mended.

To know, not to decide: "Two restores into one folder on NFS are not kept apart", which you accepted on 2026-11-15 ("Known limitation (Recommended)"), does not hold on Linux by the kernel's source: on one machine the second is refused. One run on a real NFS mount, then the entry goes.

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
