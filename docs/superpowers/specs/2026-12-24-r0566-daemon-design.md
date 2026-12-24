# Round 0.56.5, the daemon's parts: one look a start, idle waits, names that differ in case alone, and three deferred entries

For the round after 0.56.4 ("0.56.5" is proposed), on branch `r0566`. Line numbers are of reverberator.py at ce526b2 (0.56.4 as gated), a guide only.

**Run** means run by this spec's writer in the container, on that code or on a prototype; **read** means from the code; **reasoned** is neither. **[added]** marks what the user never asked for. Prototypes and probes: `.superpowers/r0566/daemon/`.

## The user's words

- 2026-11-03: "I want this to be as light and as fast as possible... cause it is an backup solution, so it is designed to always in run the background. so every little bit will sum up to a lot over days month years." and "simpler and smarter is better"
- 2026-11-04: "one of the core for reverberator is reuse existing linux features and easy browse / restore"; "Support pools with a limitation"
- 2026-11-09, on an entry the vault cannot hold: "Accept: leave it out, warn (Recommended)"; 2026-11-14: "Fixes round (Recommended)" (deferred entries are the next round's planned work)
- 2026-12-22, twice against a larger redesign: "Fill it in place, as today" and "Close it itself, as today"

What the user runs: four jobs, every vault an f2fs disk mounted alone; two monitored folders on a mergerfs pool; one job of 600,000 to 800,000 entries. None of these vaults is on a share or a pool: D1 and D2 are what they would notice; D3 is the gravest for whoever has such a vault.

## Summary

| Part | Bucket | What changes | Code lines |
|---|---|---|---|
| D1 | Fix now; what is told later: QD1 | The newest version's folders are read once for each time the vault database is opened, not at each comparison | 4 |
| D2 | A question (QD2): nobody asked for it | The main and the monitor thread sleep until something comes or is due: a third of the wake-ups. All waits of an idle job: 7 in 10 | +6, or +37 |
| D3 | Fix now, after a design check; the words: QD3 | Worse than its entry says: a rename of case alone takes the file or folder out of **every** version. The second name is left out with its line, and nothing of the first is touched | some 50 |
| D4 | Known limitation (QD4) | Nothing | 0 |
| D5 | Fix now, inside D1's look | The look asks for a link where the vault lists links as files | 5 |
| D6 | Fix now, in this program | The journal is made only where none is there; the floor of tsvz stays | 5 |

**What they share.** D1, D5 and a part of D3 are one look: `VaultManifest.hold_to_folder()` (:15731), which goes through the rows and the newest version's folder side by side. D3 needs one more answer of the vault's filesystem at the open of the database, an lstat. Nothing new is kept on the disk, and no table of filesystem types is added.

## D1. Each comparison of the whole tree reads the newest version's folders

**What the operator sees:** the deferred entry of that name. **Run** (3,031 folders, a comparison at the interval, nothing changed): 0.56.3 reads no folder of the vault, 0.56.4 all 3,031 (one `scandir` each, no stat). Besides that both make 7 lstats, one open of the database file and one getxattr.
**Cause:** `delta_generate_backup_entries()` (:17001) calls the look at each comparison of the whole tree.

**What the look finds, and when it can have come about** (read):

| What took entries out | When | Told today | After the change |
|---|---|---|---|
| A cut backup, its folder then gone | before a start or a retry | at that attempt's first comparison | the same: each attempt opens the database anew |
| A disk of the vault's pool that went, came or was mounted again | while the daemon runs | at once: the job drops the database and begins again (:7646) | the same |
| The same on a kernel before 6.8, where the change does not show | while it runs | at the next comparison | the same: on a pool the look stays at each comparison |
| A hand or another program inside the vault, off a pool | while it runs | at the next comparison of the whole tree | at the next start of the daemon, or after the job's next failed attempt |

**Can something the daemon has tell it instead?** No (read): it keeps no watch on the vault, and one for each folder of a version would cost more than the look; a flush tells of writes that failed, not of files removed; the database knows only what the daemon wrote. A record of the folder was tried in three shapes in round 0.56.4 and each could be wrong over a loss.

**Change,** 4 lines: `VaultManifest.held`, False at the open and at `rollback()`; `hold_to_folder()` sets it where no folder failed to be read, so a look that failed is made again; the call becomes `elif not scope_rel and (manifest.pool is not None or not manifest.held)`. The roll-forward's own look (:11193) stays.
**Run** on the prototype: the first comparison after an open reads 3,031 folders, each later one none.
**Cost:** an idle job's disk is left alone at the interval again; a start costs what it does today.

**Test** (container, tests/test_r_scan.py): the backuper with an interval: two comparisons on one open database walk the version once off a pool and twice on the stand-in pool; after a failed attempt once more; after a look that met an unreadable folder, again. Fails today at the first.
`test_files_gone_from_inside_the_newest_version_are_told_and_copied_again[off_a_pool-at_the_next_comparison_of_the_same_attempt]` turns: nothing is said there, and the next start says it. (Run: it and one test of D3's are all that turns in the four files that ask this look.)
**Docs:** README line 91 ("before a backup compares the whole tree (at each start, at the full comparison interval, after lost events)" becomes "at each start and after a failed attempt, on a pool before each comparison of the whole tree"; "taken out again by the next comparison of the whole tree" gets "after a start"); the docstrings of the two functions. The entry goes, or becomes QD1's.

## D2. What wakes an idle daemon

**The brief's two loops are a third of it.** An idle job has three more threads that end their wait every 3 s: its supervisor (`time.sleep()`, :1610), its backuper (:7772) and its watcher (:3922). **Run** (120 s idle, 20 s after the first backup; voluntary context switches and CPU time of every thread):

| | One job: wake-ups, CPU a minute | Four jobs | An idle daemon ends after a stop in |
|---|---|---|---|
| today | 119; 4.1 ms | 398; 9.7 ms | 1.0 s (up to 3) |
| (a) main and monitor | 61; 2.7 ms | 272; 7.6 ms | 1.1 s (up to 3) |
| (b) and the three of each job | 22; 0.7 ms | 116; 1.5 ms | 0.03 s |

In a year today's 9.7 ms are 1.4 hours of one core; (a) saves 0.3 of them, (b) 1.2.

**(a), 14 lines in, 8 out.**
- `fs_signature_monitor.run()` (:7344): one `poller.poll()` for the time left to the next recheck, in place of the loop of 3 s. A mount change and `wake()` end it already; at a stop the thread is a daemon thread that nothing waits for.
- `run_daemon()`: a pipe given to `signal.set_wakeup_fd()`, and `while GREEN_LIGHT.is_set() and None in results: os.read(woken, 4096)` before the join of the supervisors, which stays as it is for the stop itself. Python writes a byte for each signal whichever thread the kernel gave it to; `supervise_job()` writes one as it ends, for a daemon whose every job is stopped.
- **0.56.4's promise** (a stop heard within 3 s while a backup runs) is kept: the main thread hears it at once, and a backup's own loops look at `GREEN_LIGHT` as they do now. `test_a_stop_the_kernel_gives_another_thread_is_acted_on` and all of test_process.py, test_jobs.py and test_fs_monitor.py pass on it (run).

**(b), 48 lines in, 11 out,** (a) among them.
- An idle job's three waits last a minute (20 times `POLL_WAIT_SECONDS`) in place of 3 s, the backuper's no longer than to its next comparison, the watcher's only with no event queued, no half of a move pending and no watch to settle; `JobControl.nudge()` ends them at a stop, a failure of the job and a new mount table (an event for the supervisor, an eventfd beside the inotify handle for the watcher, the flag for the backuper).
- What it can break: a wait that nothing ends takes a minute where it takes 3 s. So an idle job shows `waiting` for a disk that went up to a minute later, and a thread that ends with no word is met up to a minute later. A wake-up cannot be lost otherwise (reasoned: each of the three stays set until its thread has taken it, and the thread looks at its state after that).
- **Run:** nine test files of the jobs, the watcher, the pauses and the process: 485 pass, 8 fail for a stand-in of inotify that has no file handle.

**Test** (container): the daemon as a process, two idle windows of 10 s after its first backup: the main and the monitor thread each wake at most once; a stop to another thread, 50 times beside a job that copies: every exit in under 5 s; a daemon whose every job is stopped exits 3 at once.
**Docs:** the two candidates in docs/progress.md; the comment at :1905.

## D3. Two names that differ in case alone, on a vault that takes them for one

**What the operator sees is worse than the entry.** A stand-in finds a name under any case in the vault, for each call of the program and for its `cp` and `rm` (`folding.py`; it has the two ways a filesystem can answer a rename onto its own name). **Run** on 0.56.4's code, on 0.56.3 alike:

| | What the versions hold after it |
|---|---|
| `Makefile` and `makefile` both there at the first backup | V0 has one file, with `makefile`'s contents, for both |
| `makefile` comes later, or changes | `Makefile` reads `makefile`'s contents in **every version there is**, the ones made before too |
| `mv readme README`, or `mv Photos photos`, while the daemon runs | the file, or the folder with all in it, is in **no version**, older ones included, the new one under neither name. A WARNING says "as removed by hand". The next start copies it into a new version |
| `mkdir sub` beside a folder `Sub` | all of `Sub` is gone from **every version**, with no line; the next start copies it again (0.56.4) or not (0.56.3) |
| the two renames while the daemon is down | right |

What was run on a real share so far is the first row alone. The others need the VM (step 1 below) before the code is written.

**Cause** (read): the replay reaches a version by path. A name with no row finds another row's entry there: `TreeWriter.rename()` (:19342) removes "what stands at" the new name, which is the source itself; `record()` compares a forward link's exact text, finds none for the other spelling, and keeps nothing for the older versions; the sweep (:16785) removes an entry "no row tracks".

**What folds, and how, is the filesystem's answer, never a list of ours.** An SMB share folds unless both ends speak the POSIX extensions or the server says otherwise (0.56.4's Samba share did); ext4 and f2fs by folder (`chattr +F` on an empty one), and a folder made in such a one inherits it (read for ext4 in Linux 7.0's `EXT4_FL_INHERITED`), so every version folder folds where the job's folder does; HFS+, some ZFS and XFS too (reasoned).
exFAT and FAT hold no symlink, so no vault. So the probe is one lstat at the open of the vault database: is it found under its name in upper case? It writes nothing and holds for as long as the database is open.

**The rule: the user's pick of 2026-11-09, by the path that exists.** A name the vault cannot hold is refused by `VaultNames.refused()` (:14136), which every place that writes, removes or estimates asks already, with one line a backup, no version made for it alone, and `history` showing it as never backed up. It gets one step, asked only where the vault folds:
1. **Which of the two is held:** of names in one *monitored* folder that are equal but for case, the one the version holds already, else the first by name. Told by one listing of that monitored folder a backup, kept for the batch. The vault is not looked at: an SMB client that was once told a name is missing can go on saying so after the other case of it came (0.56.4's finding on the restore).
2. **A name the batch removes that has no row is refused too** (`held`, as pools use it today): its removal would take the other's entry. So a change, a delete or a rename of the one left out touches nothing.
3. The line: `NOT BACKED UP: <path>: a name in its path differs in case alone from that of <the other>, and the vault's filesystem takes both for one; the vault keeps what it holds of it, and this version adds nothing of it; renamed, or on a vault whose filesystem tells upper case from lower, it is backed up at its next change or the next full comparison`.

**Three more places** (all behind the same answer):
- **A rename of case alone** (`do_backup()`, before the entries are judged): where two names of a batch are equal but for case, its entries are dropped and the places it touched are compared instead, as is done today for a batch whose events cancel out. That gives deletes, then copies: every version right, at the price of a copy of what was renamed. The names of the batch are enough, as the watcher queues the old name's end before the new name's start (reasoned).
- **The sweep** looks at a touched folder only where the version lists it under that spelling (`named_so()`, 9 lines).
- **The look of D1** drops a row whose name finds another row's entry, so a vault that 0.56.4 or older wrote is put right at the first start: the first name is copied again, the second gets its line.

**Run** on the prototype, ten such states, both kinds of rename: every version reads what the tree held but for the names left out, each with its line; a plain folder rename keeps its files with no copy. The batch, manifest and writer tests and the doctests fail nothing that they do not fail today (166 that need root).

**What stays:**
- Versions made before keep what they lost.
- "Equal but for case" is Python's `casefold()`: two names it takes for one and the server tells apart (`straße`, `STRASSE`) lose the second, with its line; two it tells apart and the vault takes for one (accents composed and decomposed, on ext4 and f2fs with casefold and on HFS+) stay as today.
- A pool that has such a disk beside others: the answer is that of the disk that holds the vault database (reasoned).

**Cost:** nothing on a vault that tells the cases apart but the one lstat an open. On one that does not: a listing of each monitored folder a batch writes in, and a dictionary entry for each.

**Test** (container, on the stand-in, as `tests/folding.py`): the ten states of `d3_states.py`, each version read through the links as such a filesystem reads them; the stand-in asserted reached. Eight of ten fail today. `test_a_name_the_filesystem_lists_otherwise_than_it_was_written_is_no_loss` turns: of its pair one row goes. In the VM as root, step 1.
**Docs:** README line 78's last sentence, line 64 (the names left out) and a line beside 104; the deferred entry goes into "A name the vault's filesystem can't hold is left out" (QD3); a line in docs/lessons.md: a name with no row is never looked up by path on a filesystem that folds case.

## D4. A cut backup finished without the part of its folder on a disk that is out

**Known limitation, no change.** It takes a vault on a mergerfs pool, a backup cut part way, and one of the pool's disks out of its list from before the daemon's first look in that boot until the retry. It is the cut backup's case of an accepted limitation ("A disk already out of a pool's list when the daemon first looks is not seen"), one WARNING counts what is gone, and the version itself is whole. What is lost is in older versions, on the disk that is out.
**The fix looked at** (read): `roll_forward_entries()` refuses on a pool where its look finds entries gone (3 lines). The scan's steps before it only add what they see and are done again by the next scan. But the refusal would stop the job for a disk nobody can name, also where a person removed files from that folder; and where the disk is gone for good, the only step there is today is the vault database set aside with an empty file in its place, which leads on to further refusals, each with a step. A way out in one step is a new kind of file in the vault.
**Docs:** the entry's kind, and its last sentence as the reason.

## D5. On a CIFS vault, files moved out of the newest version stay missing with no line

**Cause.** With `mfsymlinks` the client lists its links as files and corrects itself only at a stat (read, Linux 7.0, fs/smb/client/readdir.c: `couldbe_mf_symlink()` marks the entry for revalidation, "just call those regular files for now"). `version_entries()` (:18503) goes by the listing, so a forward link into a folder that is gone passes for the file.
**Change,** 5 lines, in D1's look alone: before it walks, `hold_to_folder()` lists the job's folder once and asks whether `current_version`, which every commit makes, is listed as the link it is. Where it is not, `version_entries()` asks each entry listed as a file by `DirEntry.stat()` too. No mount option or type is read, so a pool or another client that does the same is covered.
**Cost:** one listing of the job's own folder a look. On such a share a stat for each file, once a start thanks to D1; the client answers from the listing just made but for files of a link's size (read). To be timed in the VM.
**Run** (a stand-in for `os.scandir` whose entries give links as files; a cut backup's folder removed, four files in it): 0.56.4 counts 3 entries of 5 and the next version lacks the two files at the top; the change counts 5 and lacks none. That is the test (container), and it fails today. **Docs:** the entry goes.

## D6. A failed look at the journal starts it anew

**Run,** the released tsvz from PyPI, one look that fails with EIO as a row is added: 3.39 leaves the header and the later rows alone; 5.24 keeps every row. 5.21 brought it: the file is made by an exclusive create, which a file that is there refuses (read).
**Raising the floor** to 5.21, where the user's own tool has the fix, costs every daemon, with `--journal` or not: tsvz went from 2,459 lines in 3.39 to 12,933 in 5.24, and its import takes 7.4 MiB of memory in place of 1.7, for good (run). Against "as light as possible" that is a poor price for a file nothing reads. 5.20 to 5.24 came out within 29 hours.
**So this program makes the file itself,** 5 lines: one helper for the two calls (:8420, :8429) opens `journal.tsv` with `x`, writes the header, passes over an OSError, and appends with `createIfNotExist=False`, as `prepare_change_list()` does from its second part on. **Run** on both releases: no row but the failed look's own is lost, and with 5.24 none.
**A thing to know beside it:** `tsvz>=3.39` gives a new install 5.24 today, which no gate of ours has run. Six test files that read rule files and write and read change lists pass on it, 372 of 372, as on 3.39 (run). The gates should run once on the newest release of each dependency. A ceiling is not proposed.
**Test** (container): `os.stat` of the journal fails once: the rows before it are there. Fails today. **Docs:** docs/deps.md's line on the look; the entry goes.

## Order

1. D1, then D5: the same two functions, one builder. D6 beside them: it touches nothing else.
2. D3 after D1 (it adds to the same look), after its VM step and a design check.
3. D2 last or beside D3: `run_daemon()`, `supervise_job()` and the monitor, (b) also the watcher and `JobControl`; no function is shared with the others.

**A design check by a fresh agent first:** D3 (it asks at every door of a write); D2 only if (b) is picked. **From this spec at once:** D1, D5, D6, D2 (a).

## For the test VM (as root)

1. **D3, before any code.** A Samba share mounted `nobrl,mfsymlinks,nounix`; an ext4 image made with `-O casefold` and an f2fs one with `-O casefold -C utf8`, the job's own folder made by hand, empty, with `chattr +F`. On each, 0.56.4's daemon running, a job with `Photos/a`, `Sub/k` and `readme`:
   - `stat` of the vault database's name in upper case: found on all three, not found on a plain ext4. Found nowhere on the share: the probe needs another form.
   - `mv Photos photos`, `mv readme README`, `mkdir sub`, a version after each; then every version read. Gone as the stand-in says: D3 is built first of the round. Not gone: its rank falls to the entry's, and the stand-in is corrected before the tests are written on it.
   - After the build: the ten states on the three filesystems, with the daemon running and with it down, and the share listed by another program meanwhile.
2. **D5.** On that share, a backup killed after its hand-over, its folder removed: 0.56.4's WARNING lacks the files, the change counts them. The first look at 10,000 files timed: more than 10 s, and the stat goes to files alone whose row could be a link's.
3. **D1** on f2fs, 100,000 folders, the page cache dropped before a comparison at the interval: the disk's reads (`/sys/block/<disk>/stat`): 0.56.4 some 7 s of them, the change none but the database's.
4. **D2:** a stop given to another thread, 300 times right after a start and 40 beside a running backup, as in round 0.56.4: every daemon exits 0. With (b): a disk mounted inside the monitored folder of an idle job is watched at once; one pulled shows as `waiting` within a minute.

Not run here: anything on a real share, a casefold folder, a real pool or as root; the whole suite on the prototypes.

## Questions

**QD1 (D1). Files taken out of the vault by hand while the daemon runs are told at its next start. A known limitation?** From 0.56.4 a job looks at the newest version's folders before each comparison of the whole tree; 0.56.3 never looked. With the change it looks once a start, so a file you or a program remove from the newest version meanwhile is told and copied again after the next start, not at the next daily comparison. In return a comparison leaves the vault's disk alone again. Your words: "as light and as fast as possible" (2026-11-03). You never asked for the look.
- (a) Yes (Recommended): once a start.
- (b) Look at each comparison, as 0.56.4 does: told within a day; 7 to 8.5 s of disk reads a comparison for 100,000 folders, minutes on a hard disk.

**QD2 (D2) [added]. Should an idle daemon sleep until something comes?** Nothing you would see: it is CPU, and little. With four jobs an idle daemon wakes some 400 times a minute, for 1.4 hours of one core a year. Your words: "every little bit will sum up to a lot over days month years" (2026-11-03) and "simpler and smarter is better".
- (a) The two waits that need no new part (Recommended): 6 lines more; a third of the wake-ups go.
- (b) All waits of an idle job too: 37 lines more, in the watcher and the job's supervisor; 7 in 10 go, and an idle daemon stops at once in place of within 3 s. In return an idle job can show a missing disk a minute later.
- (c) Leave it.

**QD3 (D3). On a vault that takes `Makefile` and `makefile` for one name, the second is left out, with its line. In the words of your pick for what a vault cannot hold?** "Accept: leave it out, warn (Recommended)" (2026-11-09). The one the vault holds already stays; at a first backup it is the first by name. Each full comparison names the other again, which alerts. A folder renamed in case alone is copied whole there. None of your vaults is such a one; shares are, by default.
- (a) Yes (Recommended).
- (b) Only stop the losses in older versions, and let the vault keep one file for both, as today: some 30 lines in place of 50; one of the two is then never backed up, with no line.

**QD4 (D4). A cut backup on a pool, finished while a disk with a part of it is out: a known limitation?** Older versions then lack what was on that disk, also once it is back; one WARNING counts it. It takes a vault on a mergerfs pool (none of yours is), a cut backup, and a disk already out when the machine started. Your words: "Support pools with a limitation" (2026-11-04). Looked at again if it is met.
- (a) Yes (Recommended), no code.
- (b) The job stops there until every disk is listed, with a way out for a disk gone for good: some 10 lines and a state more in the vault. It also stops where someone removed files from that folder by hand.

## Calls to confirm

- D1: on a pool the look stays at each comparison, for kernels before 6.8.
- D3: which of the two names is held is told from the monitored folder, by `casefold()`, not by asking the vault for each pair; the entry's own words are too mild, and its line in README should say what is lost until the fix is out.
- D5: the vault's own `current_version` tells how links are listed, not the mount options.
- D6: the floor of tsvz stays at 3.39 though the fix is in 5.21; the gates run once on the newest dependencies.
