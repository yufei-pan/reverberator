# Round 0.56.5, the daemon's parts

For the release after 0.56.4 ("0.56.5" is provisional), on branch `r0566`. History and restore have their own spec. Line numbers: reverberator.py at ce526b2 (0.56.4 as gated), a guide only.

**Run**: by this round's spec writers and checkers in the container, on that code or a trial copy. **Run in the VM**: on real filesystems, 2026-12-24. **Read**: from the code. **Reasoned**: neither. **[added]** marks what the user never asked for. Trial copies: `.superpowers/r0566/daemon/`, `check-d3/` (D3) and `rev/` (D1, D5); not to be pasted: each condition gets the test that fails without it, then its line.

## The user's words

- 2026-11-03: "I want this to be as light and as fast as possible... cause it is an backup solution, so it is designed to always in run the background. so every little bit will sum up to a lot over days month years." and "simpler and smarter is better"
- 2026-11-04: "one of the core for reverberator is reuse existing linux features and easy browse / restore"; "Support pools with a limitation"
- 2026-11-09, on an entry the vault cannot hold: "Accept: leave it out, warn (Recommended)"

What the user runs: four jobs, every vault an f2fs disk mounted alone. They would notice D1 at most, where a job has a Full Comparison Interval; D3 is the gravest for others.

## Summary

| Part | Bucket | What changes | Code lines |
|---|---|---|---|
| D3 A | Fix now, first | A second name that differs in case alone takes nothing out of an older version | 17 |
| D3 B | Q179; a task of its own | The second name is left out, with its line; `history` and `restore` say whose entry they show | 89, and point 9's (drafted: 46, and some 12) |
| D1 | Fix now; a rest to accept (Q175) | The newest version's folders are read once a start, not at each comparison of the whole tree | 5 |
| D5 | Fix now | Links that a share lists as files are told apart | 3 |
| D2 | Q176 [added] | The monitor thread sleeps until its next look is due | 1 for 3 |
| D4, D6 | Known limitations (Q177, Q178) | Nothing | - |

## D3. Two names that differ in case alone, on a vault that takes them for one

**Which vaults:** an SMB share, unless its server tells the cases apart; a folder of ext4 or f2fs with casefold (`chattr +F`); HFS+, some ZFS and XFS (reasoned).

**What the operator sees** on 0.56.4, the daemon running (run in the VM):

| | ext4 and f2fs with casefold | a Samba share |
|---|---|---|
| `mv Photos photos`, `mv readme README` | in no version any more, the older ones included; a WARNING, "as removed by hand" | not in the new version, the one before keeps it; for the folder an ERROR with a traceback |
| `mkdir sub` beside `Sub` | Sub's files are gone from every version, with no line | the same |
| the next start | copies what is there into a new version; the older ones stay short | the same |

A second file: `makefile` made beside `Makefile`, and every version reads `makefile`'s contents under both names (run on the share).

**Cause.** The replay reaches entries by path, and a name with no row finds another row's. `TreeWriter.rename()` (:19342) removes what stands at the new name, which is the source itself. `record()` (:19143) keeps an entry for the older versions only where `forwards()` (:18779) finds the link of that very spelling. The sweep (:16785) removes what no row tracks.

### A. The older versions never lose anything

With no probe of the vault, and no question.
1. **`TreeWriter.forwards()` gives the name whose link it found,** in place of yes or no: `rel` by the link's exact text, as today; or, where the filesystem found another name's link at `rel`, the name in that link's text. `record()` and `ensure_real()` go on with that name, so the record stands where the version lists the entry. Another name is believed only where all three hold:
   - the text is a forward link of this batch by `staged_forward_rel()`'s strict parse;
   - at each part of the way that differs, the folder lists the very entry found at `rel` under the text's name (`listed_as()`): by the inode number the listing gives, or, where it gives that number to none (a client of a share can number an entry anew under each name), by their letters, the same but for case or for how an accent is written;
   - no folder of the version lists `rel` itself.
   Without them a link of the monitored tree that happens to have such a text would name another entry.
2. **The sweep removes nothing that no folder lists under that name:** it is another name's entry.
3. **`put_back_recorded()`** (:10827) leaves in the cut tree what the version before finds under another spelling. Else the start after a cut folder rename can fail once: `cannot make the tree ... ready` (10 of 37 cuts, run).

**Not a yes or no in `forwards()`:** links would be written under the second spelling, and `restore`, which follows a link by its exact text, gives a broken one (run). **Not a rename through a temporary name:** on a share the client can answer "done" to the second rename without doing it (read). So such a rename is a copy, with today's WARNING (`Not renaming ...; copying it instead`).

**Run** on the trial copy, in each way such a filesystem answers a rename: what the VM ran is right in every version; no older version changed in any state; none of 140 cuts left a version wrong or a start failing.
**Cost** on a vault that tells the cases apart: a listing for an entry the sweep would remove. To be measured with 10,000 deletes in one folder and in 1,000: over 5% of the batch, it becomes one listing a folder.

**What the newest version still does after A alone** (run):
- Of `Makefile` and `makefile` it keeps one file, one of the two, by the order of the batch, under one name, with no line. Of a folder `Sub` and a file `sub` one too, with an ERROR line a file where one start takes both.
- One of the two deleted or renamed, the other is in no new version until the next start, which tells it as gone and copies it.
- `mv readme old` and a new `README` in one batch: `old` holds the new file's contents, with no line, until it changes again.
- With two such names a start makes a version once, with three twice, and at every start where a folder stands beside a file or a link of its name: Keep N Versions pays for each with a real one. B ends that, so the two go out in one release.

**Tests** (container; `tests/folding.py` stands in for such a vault: with and without RENAME_EXCHANGE, each way a rename onto its own name can go, accents). Each state reads each version twice, by the filesystem and by `iter_version_entries()`, and compares the older ones with what they read as the newest:
- the table's renames and `mkdir sub`; a second file; a second folder made, changed and removed; `mv readme old` with a new `README`. Each leaves a version wrong today;
- **a test for each of the three conditions:** a link of the monitored tree whose text names another version's folder; one that names an entry of other letters; and, on a vault that tells the cases apart, `README` a link of the tree's own with the text of `readme`'s forward link. Each stays the entry it is, in every version;
- a kill at each step of `mv Photos photos`, then a start: every version right, no failed attempt.

**Docs after A** (replaced by B's). A sentence of README line 78 and an entry of its own, with the way out as run: rename one, `touch -h` both and all in them, remake a renamed link, and restart once a backup has run. One lesson: what a look by path finds can be another name's entry; before it is removed or recorded, ask what the folder lists.

### B. The second name is left out, with its line (Q179), as built

On A, a door missed here costs the second name or the newest version, never an older one. It goes by the path that exists: `VaultNames.refused()`, which every place that writes, removes or estimates asks already. Its new first step, `second_name()`, is asked only where the vault folds. **This is the second form.** The first asked the monitored folder as it is now, while a batch tells of what it was; its reviews found states where the two differ (a name gone before its batch, a place left again and taken anew), and a check of the design turned the question to the version itself.
1. **Whether it folds:** `VaultManifest.folds`, one lstat at the open: the vault database is found under its name in upper case (right on Samba, ext4 and f2fs, no on plain ext4; run in the VM). Asked of a file, not of a folder: the kernel's SMB client gives an entry another number under each spelling (run on a real share, kernel 7.0), and a folder that is numbered anew can turn its serverino off (read). The looks of 2 do meet a folder so where one is left out beside another, on a share too: there the letters tell.
2. **Which of two names is held is asked of the version being written, at the place about to be written.** A name with a row is held under its own name. One with no row is written only where nothing stands at its place: what stands there is another name's entry, and stays (`VaultManifest.held_as()`, by `listed_name()`: the name that the folder lists for the entry a look finds, told by its inode number, of names of one number by their letters, and by those alone on a share, where no number fits; of two that a server tells apart, `straße` and `strasse`, the one that is the same in lower case; where neither number nor letters tell, `UNTOLD_NAME`, never the name asked, which would read as its own). The folder is looked at before the name, so nothing is looked at through a link, and the walk ends at the first part that another name holds, which tells a name left out. So the filesystem's own rule says which names are one, an accent's two spellings too, and of new names the one put there first is held, a folder before a file or a link whose copy is not yet in place. Nothing of it is remembered. Whether a vault takes two names for one is one look, which raises where it fails.
   **The look is forced past what the kernel keeps** (`there_now()`, a statx with AT_STATX_FORCE_SYNC). On a real share a name that was looked at under other letters than its entry has stays "there" for 1.01 s after that entry went, its actimeo: lstat finds it, mkdir answers that it exists, and what is made below it fails; a listing is right, but mends nothing (run in the VM, 2026-12-24). So `mv Photos photos` failed every attempt that came as quick. The forced look answers right and mends the client's answer, and it is the last one before the write there. No other look is forced: every other one goes by the name that a row has. `tests/folding.py` has such a client in its share.
3. **Asked at the door, and again as a copy is put in place** (`finish_copies()`), for one that nothing stood at the place of as it was queued (`PendingCopy.new`): two new names of a batch are both queued before either stands there. The one that comes second goes, whatever became of its copy, and its row. The placing goes by the same look. In a first version the copies queued are put in place before a name is judged, a folder is made as a real one (`make_real_folder()`, so never through a link put there), its times and mode are given only where the way to it is still real folders, and a name that its folder lists twice (a folder that changes while it is listed can) is taken once.
4. **A name the batch removes that has no row is refused** (`held`), so a change, a delete or a move of the one left out touches nothing. `exchange_in()` asks of a name the version holds, so it says so.
5. **What a name that is gone frees, and what it stood for, the comparison of the touched places finds** (`with_names_alike()`), a batch of scans' and one with no entry left too. For each touched name that the monitored folder does not list (one with its row that a look finds is passed over with no listing): where another name's entry stands at its place in the version, that entry, by itself (a monitored folder that takes the two for one too can have named it so, which then has neither a row nor a line of its own); where nothing does, the names beside it that are equal but for case or how an accent is written (`letters()`) and have no row, with all under them. So neither folder is compared for a name that comes and goes beside a held one.
6. **A folder's times and mode go by its row,** asked in one place, `WrittenFolders.settle()`, else `sub`'s land on `Sub`. Attributes of a folder with no row copy it whole.
7. **One line a backup for each name left out,** said once the version is written (`say_second()`), as the other name can go, or come, later than the look that refused this one, and only where the monitored folder lists the name, else it is gone or a second spelling of one entry there: `NOT BACKED UP: <path>: the vault's filesystem takes two names for one: sub beside Sub; the vault keeps what it holds of it, and this version adds nothing of it; renamed, or on a vault whose filesystem tells the two apart, it is backed up at its next change or the next full comparison`. `<path>` is the name's own.
8. **[added] A vault that an older release wrote** (`hold_to_folder()`): a row whose name is not listed goes where another row's, listed, is the same by `letters()`, with all below it, and does not count as gone. Else the second name has a row and never gets its line. **The row that stays loses its record:** the entry can hold the other one's bytes under a record of its own, which no comparison would see; so it is read, and the next backup puts it right. **After a cut between two renames** the tree can list `CC` where the row says `cc`: there the name listed takes the row's place, without a row of its own. In a version that the rows describe it does not, as a filesystem can list a name otherwise than it was written: a share that keeps every name in lower case would have such an entry copied at each start.
   **A rename in case alone is a rename in the version** (found by the check of the design, built anew after the task's reviews). Where what stands at a move's new place is the entry itself (`held_as()` of the new place answers with the old one, within one folder), the name rule's second name is not asked of it (`refused(itself=True)`; every other rule is), and the version renames the entry by way of a name in staging (`TreeWriter.respell()`), as the kernel's rename onto an entry's own name does nothing on ext4 and f2fs. The second rename goes over nothing: where something stands at the new name once the entry is aside, or it is still in staging afterwards, the attempt fails. **Within one folder alone:** a move from the held folder into the one left out (`mv Sub/d SUB/d`) finds the entry at its new place too, by the other folder's name, and is the delete of the one and a copy left out. **Nor where two names change places:** the batch then holds the move back too, and each is replayed as a delete and a copy. Nothing is copied or compared, and the change list has the move from the move itself, as on an ordinary vault. One made while the daemon was down is a delete and a new copy.
9. **`history` and `restore` go by the name that each version holds** [as built in a second form, after the reviews]. Only where the vault folds, which the commands' one read of the vault asks by one lstat of its database's name in upper case, and where that finds none by one of the staging folder's, as a vault can have lost its database (`VaultReading.listed`).
   - **The name, once a version** (`name_held()`): each part as the first forward link followed that names it has it, and the rest what the folders list where the walk ends (`as_listed()`): a name listed as typed, else the entry that a look at it finds, told by the inode number that the listing gives, among the names of that number (hard links), or of all where none has it (a client of a share), by lower case first and then by `letters()` (`name_in()`, which the daemon's `listed_name()` asks too). So a name that no letters tell (U+FE0F) is followed. What is listed is kept while its version is the one landed in, and let go as the walk lands in another. `path_history()` walks each version by the name that it holds, the older one by the newer's first: a link there tells its own with no listing, and one entry is never asked for under two names, as a share's client numbers it anew under each, so that a version that did not change a file read as `changed`.
   - **The change list of a version is read by it,** or, where the version holds none, by the name that the one below holds. Rows below a folder count under either of the two, the name this version holds and the one the version below holds, each in any case (`path_changes()`, `older`): a batch that renames a folder in case, or in how an accent is written, names what lies below it by both, and by a third spelling where it renames twice; the job's own path is read as it stands. A move of the path to itself written another way (`letters()`), where the version holds nothing by that name, reads as a delete: the folder's rename took it there before it went. The version is asked, as a server can hold the two apart (`Strasse` beside `Straße`). So `history photos` and the picker of `restore` say and offer what they do for `Photos`, through every rename in case.
   - **The walk** (`walk_folder()`, `listed`): a link of the form of our own that is none for the name asked can be another name's; the walk goes on under the one that is listed. It is asked below a folder too: a vault of 0.56.4 can hold `Sub` that leads to a version which lists `sub`, a link again (run with the real one), so `forward_of_another_name()` could not go with nothing in its place.
   - **The note** (`say_held_as()`), one line on stderr: `V5 holds Makefile there, not makefile: the vault's filesystem takes both names for one`. `restore` says it of the version picked, after its line on another path (`say_made_under()`), neither in the other's place; `history` of the newest version that lists the path under another name than the one typed, as it is met. A listing that fails is no error of the command: what the name typed finds is shown and restored by it, with no line. Typed in other letters, a history can then show `changed` for versions that did not change the path, as it does for an entry that cannot be read. But where the entry found is a link of the vault's for another name, that one is unreadable then, and no link is restored for it. Nothing is refused: whoever types `photos` for `Photos` wants the folder. None with `--accept`.
   - **Size:** 33 lines in place of the 28 of the first form, 27 before what the review found. **Cost** (run): a history over versions that lead to one entry lists the folders above it once; a restore of 300 files under another spelling makes 4 listings, under the right one 3; an ordinary vault pays two lstats a command and nothing else.

**Size:** 89 code lines net for 1 to 8, the rename that copies nothing and the list's rows among them; the first form had 74, the draft 46. Point 9 has its own.

**Run** in the container, in the three ways of `tests/folding.py`: each pair of a file, a folder and a link, three names, hard links, Only Sync Attributes on and off, skip lists, Keep N 2, accents, a server that tells `straße` from `strasse`, a monitored folder that folds too, batches of scans, the real 0.56.4's vault, the monitored folder ahead of the batch by up to three batches, ten batches cut at every step: the newest version reads as the monitored folder but for the names left out, each with its line, no older version changes, and the change list names each entry as its version lists it. The random runs, with the folder ahead and with cuts, are in the report of the task. A test for each condition, which fails without it. **Run in the VM,** 2026-12-24, with the stand-in off, on the code before the forced look: right on real ext4 and f2fs with casefold; on a Samba share the forced look was what was missing, and the form with it has not run there yet.
**Cost:** one lstat an open, and nothing more on a vault that tells the cases apart, but for a first version's one query a name and one lstat a folder. Where it folds: 2 lstats in the vault more for a new file in a new folder, 3 in one that is there, 4 on a share, 1 for a delete, none for a change, each a round trip on a share (reasoned; the forced look costs no call more, as it takes the place of one that was there); a query or two a new name; a listing of a monitored folder where a touched name in it has no row or is not found; and of the version's folder only where another name's entry is met.

**What stays, for the entry** (no older version loses in any, by A): two names that a character that shows nothing tells apart (U+FE0F and the others that Unicode lists as ignorable), on ext4 and f2fs with casefold: the one left out is found again at its next change or the next start; and a pool whose disk with the database tells the cases apart while another does not: as after A. Both of two new names are copied once and counted by the estimate, and so is a new name whose holder the batch deletes or moves away, which the replay writes. A server that lists a name otherwise than it was written lets the second one over the held one, and a vault that takes accents for one and tells cases apart is asked nothing (deferred).

**Docs after B.** README line 78's sentence: "On a share that does not tell upper case from lower, of two names that differ in case alone one is left out, with its NOT BACKED UP line (line 64)"; line 64: such a name among those left out, with what frees it; a row beside 104 for the line; 131 and 132 (132 and 133 with that row): the note. The entry of A went into "A name the vault's filesystem can't hold is left out", as a point with "What stays".

## D1. Each comparison of the whole tree reads the newest version's folders

**What the operator sees:** the deferred entry of that name, at each Full Comparison Interval (off by default): with nothing changed 0.56.3 lists no folder of the vault, 0.56.4 all of them (run), 7 to 8.5 s for 100,000 from a cold disk (run in the VM).
**Cause:** `delta_generate_backup_entries()` (:17002) asks `hold_to_folder()` (:15731) each time.

**Change,** 7 lines, all in `VaultManifest`: the number (`st_dev`) of the database's own filesystem, taken once, at the open; `held`, that number once a look was made over that filesystem, None at the open and after a look whose folder was on another, that could not read a folder, or that could not tell a name asked for by itself. `rollback()` needs nothing: after a look it ends the attempt. Off a pool `hold_to_folder()` looks no further where `held` is the folder's number now, so after the vault's disk was replaced every comparison looks until the database is opened anew, as in 0.56.4. A roll-forward (:11193), an attempt's first batch, always looks.

| What took entries out of the newest version | Told by 0.56.4 | After the change |
|---|---|---|
| A cut backup, its folder then gone | at the attempt's first comparison | the same: each attempt opens the database anew |
| The vault's disk, off a pool, went and came back, or another is in its place, while the daemon runs | at the next comparison | the same: that is another filesystem than the database's, with another number, and each comparison looks until the database is opened anew |
| A disk of the vault's pool went, came or was mounted again | at once: the job drops the database and begins again (:7646) | the same |
| The same on a kernel before 6.8, where it does not show | at the next comparison | the same: on a pool each comparison looks |
| A hand or a program inside the vault, off a pool | at the next comparison | at the next start, or after a failed attempt (Q175) |

**The second row** is the user's own layout. A flag alone could miss it (read): the job waits while the disk is away and goes on once its signature is back, the database still open on the old one, and only a write to it that fails would end the attempt. The number does not: while that file is open its filesystem lives, so no other has its number (reasoned; VM, 3). The number that counts is the database's, not the last look's: nothing keeps a second filesystem alive, so its number can come back with a third.

**What it saves:** the listing of every folder of the newest version, for one lstat. **What not:** a comparison that finds nothing still records its time (`record_matched()`), one commit, so the disk is not left alone; and a start looks as today.
**Run** on the change: each point of the test; of four test files one id turns.

**Test** (container, tests/test_r_scan.py, by `walks_counted()`): two comparisons on one open database walk the version once off a pool, twice on the stand-in pool; again after an unreadable folder, after one name that answers EIO, and at each comparison with the folder's `st_dev` stood in as another. Fails today at the first. `test_files_gone_from_inside_the_newest_version_are_told_and_copied_again[off_a_pool-at_the_next_comparison_of_the_same_attempt]` turns: nothing is said there, the next start says it.
**Docs:** README line 91: the look comes "before the first comparison of the whole tree after each start and each failed attempt, again where another filesystem is mounted in the vault's place, and on a mergerfs pool before each one"; a file put in by hand is taken out "by the first comparison after the next start". The entry becomes Q175's: the versions made until that start lack the file.

## D5. On a CIFS vault, files moved out of the newest version stay missing with no line

**Cause.** With `mfsymlinks` the client lists its links as files and corrects itself only at a stat (read, Linux 7.0, fs/smb/client/readdir.c). `version_entries()` (:18503) goes by the listing, so a forward link into a folder that is gone passes for the file.
**Change,** 3 lines, in `version_entries()` itself: it first lists the folder the version lies in, the job's own, and asks whether `current_version`, which every commit makes, is listed as the link it is. Where it is not, each entry listed as a file is asked by `DirEntry.stat(follow_symlinks=False)` too. No mount option or type is read.
**Its second caller** gets the same answer: `read_job_vault()` (:10313) goes by these links to tell which of two folders of one number stays. On such a share it sees none today, so its step can have a person move out the folder that the version before leads into (read).
**Cost:** one listing of the job's folder a look; on such a share a stat for each file, once a start thanks to D1.
**Test** (container, `os.scandir` stood in so that entries give links as files): a cut backup's folder removed: 0.56.4 counts 3 entries of 5 and the next version lacks two files, the change counts 5 and lacks none (run). And two folders of one number: the one led into stays. **Docs:** the entry goes.

## D2. The monitor thread wakes every 3 seconds for a look due once a minute (Q176)

**Change:** in `fs_signature_monitor.run()` (:7344) one `poller.poll()` for the time left to the next recheck, in place of the loop. A mount change and `wake()` end it at once, as now; at a stop nothing waits for this thread.
**Test** (container, tests/test_fs_monitor.py): with nothing changed, one return of `poll()` a recheck; a mount change and an `invalidate()` heard at once. Fails today at the first.
The main thread's wait of 3 s stays: it hears a stop given to another thread, and a pipe in its place, with this change, saved 0.1 hours of one core a year (run). So do the waits of the jobs' threads: 37 lines for some 1.2 hours a year.

## D4. A cut backup finished without the part of its folder on a disk that is out: not built (Q177)

A refusal would stop the job for a disk nobody can name, and need a way out for one gone for good. The entry becomes a known limitation and gains a sentence: "Once the disk is listed again its part still holds the old copy of a file that was copied again. The pool shows the copy of the disk listed first (mergerfs's default search policy), so where that disk comes first, a file that changed meanwhile reads as it was at the cut backup, in that version and those after it, with no line, until it changes again." (Such a pair was run in the VM for "A disk already out of a pool's list when the daemon first looks is not seen", this state not: VM, 5.)

## D6. A failed look at the journal starts it anew: not built (Q178)

The fix is tsvz's own, in 5.21 (run: 3.39 loses the rows, 5.24 keeps them), and every new install brings it. The entry becomes a known limitation of an install that keeps an older tsvz, its way out `pip install -U tsvz`. docs/deps.md's line on the look says from which release on it holds.

## The gates

Beside the gates as they are, the whole suite runs once on the newest release of each dependency, and the record names each. On 2026-12-24: tsvz 5.25, multiCMD 1.83, tee-logger 6.54 (six test files pass, run in the VM).

## Order, with the restore's spec

1. **D3 A** first; R1, and R2 then R3, beside it. No function is shared, but R3 gives `rename_exchange()` an argument, which `tests/folding.py` stands in for.
2. **D1, D5 and D2** by one builder, beside or after A (`hold_to_folder()`, `version_entries()`, the monitor). D2 only with Q176 (a).
3. **D3 B** last, with Q179 (a): it adds to `hold_to_folder()` and the database's open after D1, to `history_command()` and `restore_command()` after R1, and to `do_backup()`, where R1's item 4 changes one line.

No design check is left. **A security review reads** D3's A, `forwards()` first, then B, and R2 and R3: they decide what is moved, removed or replaced, and under which name.

## For the test VM (as root), on the built code

1. **D3 after A, and again after B.** A Samba share (`nobrl,mfsymlinks,nounix`), ext4 and f2fs with casefold (the job's folder made by hand, empty, `chattr +F`), plain ext4; the daemon running, a version after each step of the table, then a start.
   - Every version reads as its tree was, by hand and restored whole by `restore`, which finds a misread link. An older one that does not: back to A's design.
   - The daemon killed during `mv Photos photos` of 2,000 files, then started: no `cannot make the tree`.
   - On the share after `mkdir sub` beside `Sub`: whether `serverino` is still in /proc/mounts, and what `dmesg` says. B looks at the folder by its second name, on which the client can turn it off (read): the states are right then too, by the letters.
   - After B: `tests/test_names_in_case.py` on the share with the stand-in off, on the code with the forced look; its states with the daemon running and down, two batches within a second of each other among them, and the note of both commands.
2. **D5** on that share: a backup killed after its hand-over, its folder removed: the WARNING counts the files, the next version has them. The start's look at 10,000 files is timed: if it takes longer than the comparison after it, back to the design.
3. **D1, the vault's disk replaced** under a running job (f2fs alone, an interval of a minute): pulled (`/sys/block/<disk>/device/delete`) and found again; `umount -l`, then in its place a copy of its image with a file of the newest version removed, then such a `cp -a` copy. The loss is told within two minutes, the next version is whole, at most one attempt fails. Not told: the look is asked after each wait for the vault's disk too.
4. **D1, cold:** 100,000 folders on f2fs, the caches dropped before a comparison at the interval: 0.56.4 reads for some 7 s, the change the database alone.
5. **D4's sentence:** a real pool of two disks, a backup cut with a part of its folder on the first, that disk out at the daemon's first look, a file of it changed, the backup finished, the disk listed again first, then last: the old contents, then the new. Only the entry's words hang on it.

## Calls to confirm

- D3 A goes in without a question.
- D3 B: which name is held is told from the version being written, by its filesystem's own rule; an older release's vault is put right at the first start **[added]**.
- D1: on a pool the look stays at each comparison, for kernels before 6.8; off one the filesystem's number, not a flag, says that it was made.
- D6: the floor of tsvz stays at 3.39. Beside it, for the user's own tsvz: its import takes 7.4 MiB of memory in 5.24 and 1.7 in 3.39 (run), which every new install of the daemon pays for good.
