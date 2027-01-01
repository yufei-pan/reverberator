# Reference

What reverberator does, by subject. The [README](../README.md) is for the first hour; [limitations.md](limitations.md) says of each limit why it is there. A link `[more]` in the text leads to its entry there. Everything here is true of release 0.56.13.

To look something up in a terminal: `grep -n '^##' docs/reference.md` lists the headings, and a line of the log is found by its first words.

| You want to know | Look at |
|---|---|
| what is in a vault, what a backup and a start do | [How it works](#how-it-works) |
| what a cell means; the skip list; the size limit | [The rule file](#the-rule-file) |
| why something is not in a version, or came late | [What a version does not hold, or holds late](#what-a-version-does-not-hold-or-holds-late) |
| what happens when a disk is out, unmounted, pulled out or replaced | [Disks](#disks) |
| what a mergerfs pool needs, and what its disks can do | [mergerfs pools](#mergerfs-pools) |
| NTFS, Windows shares, sshfs, btrfs, ZFS | [The vault's filesystem](#the-vaults-filesystem) |
| what a line in the log says, and what to do | [When something goes wrong](#when-something-goes-wrong) |
| `status`, `history`, `restore` | [The commands](#the-commands) |
| how to copy a version out by hand, who can read a vault | [The vault by hand](#the-vault-by-hand) |
| what to do before an update | [Updating, and going back to an older release](#updating-and-going-back-to-an-older-release) |

Words used here: a **job** is one line of the rule file; the **monitored folder** is what it backs up; the **vault** of a job is its folder below the Vault Path; a **version** is one backup in it; the **daemon** is the program that runs all the time; to **commit** a version is to finish it; a **pool** is a mergerfs pool, and its **disks** are what mergerfs calls branches.

## How it works

### Versions and forward links

- The newest version is a plain tree: folders, files and your own symlinks, as the monitored folder was at that backup.
- An older version holds only what the next backup changed: files that were replaced, removed or moved away, and folders whose entries or metadata changed. Everything else is one link to the same path in the next version (`../V<n+1>--<time>/<path>`), called a forward link here. So a version costs what changed after it, and a link for each entry beside a change.
- Before a backup changes anything, it moves the old state into the version before (by a hard link where it can). So each version shows what it held at every moment, also after a crash (on a mergerfs pool, or where the filesystem cannot exchange two names, once the next start has run).
- Each version has a change list beside it. See "The files in a vault".
- A symlink of yours that looks like a forward link (from an old version copied with `cp -a`, say) is kept with `./` before its text. It leads to the same place, and a restore gives it back as it was. Only a link whose text is exactly its own path in the next version counts as the vault's ([an older one][own-form-link], [a vault inside the monitored folder][vault-inside]).

### When a backup is made

- After a change, the job waits until nothing has changed for the Minium snapshot interval (cell 5, a minute in the sample). Where it never gets quiet, the backup comes when the Maximum snapshot interval (cell 6, a day by default) has passed since the first change.
- One backup takes all changes noted until then, which makes one version. Changes that leave everything as the vault has it make none.
- A file that the skip list leaves out holds no backup back.
- A file that was deleted, or that another file was moved over, while a program still writes into it holds the job's other changes back, up to the Maximum snapshot interval. Let the program open its file anew, or leave that name out by the skip list ([more][writes-on]).
- A folder is watched from the moment it is made, so a `cp -r` or `tar x` is not missed. A folder that cannot be read or watched is looked at again at each backup; what is written in it meanwhile waits until then, or for the next full comparison. So it is with folders past the kernel's limit on watches, where reverberator may not raise it ([more][unwatched]).
- Waiting changes are kept compressed in memory. When memory runs short they are dropped and one full comparison takes their place. The same follows when the kernel's event queue overflows.
- A disk that hangs while the watches of a renamed folder are set holds the job's backup, and `status` does not say so ([more][hangs]).

### What a start and a full comparison look at

A **full comparison** (limitations.md: whole comparison) compares the whole monitored folder with the vault. One is made at each start, after a failed backup, when events were lost, and as often as cell 13 says. It finds what no event told: new, changed and deleted entries, modes, owners, extended attributes, and the times of folders.

- Every entry is looked at once (size, time, mode, owner). The vault database holds these, and the inode number and change time (`Change:` in `stat FILE`) of each entry as it was backed up.
- A file whose inode number and change time are the recorded ones is not opened.
- Of any other file the last 64 KiB are compared with the record. Where the change time is another, the first 64 KiB and the extended attributes are compared with the copy in the vault too.
- A file that differs in size, time or one of these ends is copied. Where only mode, owner or attributes differ, those alone are written.
- What gives every file a new change time has the next comparison open them all: a `cp -al` of the tree, a relabel, a backup program that puts access times back.
- A change less than a minute old is not recorded as settled, so that file is opened once more by the next comparison.
- A comparison keeps a temporary file in `/var/tmp`, about 100 bytes for each entry.
- What it cannot find is under "Changes that are missed".

A file that is edited while a full comparison runs is copied twice: into this version and into the next ([more][twice]).

### Moves, renames and swaps

A file or folder that was moved is moved in the vault too, with no copy. After each backup every place that it touched is compared with the monitored folder, so the version is right in each case below; the table says what is copied again.

| What happened between two backups | What it costs |
|---|---|
| A move, then changes at the new place (`mv d e; echo new > e/new`) | The folder is moved, the change is copied. |
| A new or saved file, or a new folder, that is then moved | One copy, at its last place. |
| Something moved into a folder made just before (`mkdir new; mv big new/`) | Unchanged files are hard-linked from the version before, after a read of both; the rest is copied ([when][moved-in]). The log says `Reused <n> files, <size>, from <version> by hard links in place of copies`. |
| A move made while the daemon was stopped | As above: unchanged files are hard-linked where the name stayed, or where nothing else was deleted. Else a copy. |
| Two names swapped (`mv a t; mv b a; mv t b`, or `mv --exchange`) | Both are copied again, folders whole ([more][swaps]). |
| A folder moved into the one that took its name (`mv site site.old; mv site.new site; mv site.old site/old`) | A copy, with a warning ([more][old-place]). |
| A move that another change of the same backup outran (`mv a/f g; mv a A; mv g h`) | A copy, with a warning ([more][outran]). |
| Something moved back out of a folder that has left the monitored one | A copy, as of all that comes from outside ([more][out-and-back]). |
| A folder renamed again before the daemon had read its first rename | A copy, maybe one version late ([more][ahead]). |
| Any move, on a vault on a share that shows other owners or modes than the files have | A copy, each time. |

The lines read `Not renaming <source> to <target>: <why>; copying it instead`, or `…; it has left that place since, so only its source goes from the version`, or, of a file swapped with a folder, `…; doing delete & copy instead`. `Not tracking <path>: source no longer exists` means that it was gone before it could be copied. None of them asks anything of you.

A folder renamed while a backup that holds a change inside it runs can leave that one version without the changed file or the folder. The next version is right.

A read of both files takes time where a copy would be a clone of a few milliseconds (vault and monitored folder on one XFS or btrfs): about 2 s for a file of 1 GiB.

### Changes of mode, owner, times and attributes

With Only Sync Attributes (cell 8, on by default):

- A change of mode, owner or extended attributes is written onto the copy that the vault has. No content is copied, and the versions share the copy: so a restored file has the newest mode, owner, times and attributes that its copy was given, not always those of the version you picked.
- A change of the file's time (`touch`, `rsync -t`) copies the file once, in that version.
- An attribute that was removed (`setfattr -x`, `setfacl -b`) is removed from the copy too.
- A tree that was made anew and then given another owner is copied whole once, unless a start or a full comparison came between the two. See "After a move to another disk".
- After a power cut right after such a change the vault can keep the old mode or owner until the file changes again ([more][vouched]). On f2fs, ext4 and XFS this should not happen any more.

With it off, a file whose attributes changed is copied whole.

What the vault cannot take of attributes and access lists is under "Extended attributes and access lists".

### Power cuts, kills and failed backups

- Every commit first writes the vault's disks out (`syncfs`), so a version that the database calls committed is on the disk. A sync that fails commits nothing; the next attempt copies again what this one changed.
- A copy is made in the staging folder and moved into the version when it is whole. No version holds a part of a file.
- A backup that was cut is finished by the next start or the next attempt. **Never remove its folder by hand:** it can hold the only copy of files that older versions show. Until it is finished, `history` and `restore` warn and exit 1 (see "When the vault may be incomplete").
- A power cut within a minute or two after a backup can keep that version from being listed until the daemon runs again; the monitored folder need not be there for that. Nothing is lost ([more][power-cut]).
- Where the vault's filesystem has no hard links, the copy that a backup makes to keep an older version's file is that file's only copy. A write error on it can leave that older version's file wrong ([more][no-hard-link]).

### The files in a vault

A job's vault is the folder `<Vault Path>/<job name>`. Leave everything in it in place.

| Name | What it is |
|---|---|
| `V<n>--<time>/` | A version. The time in the name is when its backup began. The folder itself is root's, mode 0755, so nobody else can change its top level. |
| `V<n>--<time>--<size>-<inodes>.modified_contents.nsv` | The version's change list: one line for each entry that the backup changed, its fields split by a NUL byte. The first line names the path that the job went by (`path under "/srv/data"`, the name as JSON, with a `<` as `\u003c`), and where a link led from it, that too. The size and inode count in the name are what the version takes. |
| `current_version` | A link to the newest version. |
| `.reverberator_manifest.sqlite` | The vault database: what the newest version holds. It spares a read of the vault at each start. |
| `.reverberator_manifest.sqlite-journal` | The database's journal, 0 bytes between backups. It is not left from a crash. |
| `.reverberator_staging/` | Where a backup makes its copies. What a crash left there goes at the next start. |
| `.reverberator-change-list-w-<random>/` | Where a change list is written before it gets its place. |
| `.reverberator_inner_mounts` | The disks inside the monitored folder that the backups remember, in case the database is lost. One line of JSON: `{"v": 1, "inner_mounts": ["usb/"]}`, each ending in `/`, and with `"places"` for disks mounted below a disk of a pool. |
| `journal.tsv` | The backups' actions, from a release before 0.56.12 that ran with `--journal`. Nothing reads it or writes it: you may delete it. |

Each version folder also carries the extended attribute `trusted.reverberator.root`: owner, mode, times and attributes of the monitored folder itself, as one line of JSON. Only root can read it. A restore of a whole job gives them back to the top folder.

- One attribute holds about 4 KiB on ext4 and f2fs. A monitored folder with more than about 2.9 KiB of attributes of its own is recorded without them, and the log says so once ([more][top-attributes]).
- On a filesystem without such attributes (a share, say) the log says `Cannot keep the metadata of <folder> on <version>`. A restore of the whole job then gives the top folder the version folder's owner and times, and mode 0700.
- Where the database is lost and `.reverberator_inner_mounts` is not there either, a backup stops with `FAILED: <file> is not there and the vault database lost the inner mount points it held`. Mount the job's inner disks, then write `{"v": 1, "inner_mounts": []}` into that file. A file that cannot be read stops it the same way. So does a disk error when the version folder's record is read; `setfattr -x trusted.reverberator.root <version folder>` then lets the backup go on without it.

## The rule file

### Lines of the rule file

- The standard place is `/etc/reverberator/reverb_rule.tsv`. The file has one line for each job, its cells split by **tabs**. The first line is the header: its words do not matter, but it has to be there.
- It is read at the daemon's start. Restart the daemon after an edit; until then `status` says that the file was changed.
- A line whose first cell is `#_defaults_#` gives the value of each cell that is blank in a job's line. It stands above the jobs, not on the first line. An edit of it reaches, at the next start, every job whose cell is blank.
- A line that begins with `#` is a comment.
- `reverberator --drop-sample-rule RULE_PATH` writes a sample, and makes its folder. It overwrites nothing: exit 1 where something is at that path.
- A job name on more than one line: the last one counts, and each start warns (`Warning: Job name <name> is on lines <lines> of <rule file>: line <n> is used and the others are ignored.`). Where the last has only blank cells after the name, the job does not run.
- A cell that cannot be read logs an error with the form that it wants, and the job runs with the default. Not so cell 10, which then limits nothing, and cell 8, where any word but a yes (`True`, `yes`, `on`, `1` and the like) means off, with no line.
- `history` and `restore` need no more than a first line and a job's first three cells.

These stop a job, or a line, until you mend the file and restart. The other jobs run.

| The log says | Why |
|---|---|
| `reverberator job line-<n> STOPPED: line <n> of <rule file> makes no job: <why>` | Blanks where tabs belong; no Job Name; a blank Path Monitoring or Vault Path with none in a `#_defaults_#` line above; or a job or the `#_defaults_#` line on the first line of the file, which is read as the header. |
| `… STOPPED: <n> rows clean up to the job name <name>` | Two names become one, as `A b` and `a-b` do. |
| `reverberator job row-<n> STOPPED: its name … has no letters, digits, '-' or '_' left after cleanup` | Rename the job. `<n>` counts the lines that make a job. |
| `… STOPPED: backed up with skip patterns, but <why>: set its Skip List File to none to back up everything` | The skip list is empty, or the cell is. See "Skip List File". |
| `… STOPPED: cannot load skip list file <file>: Invalid skip pattern: <error>` | Mend that line of the skip list. (A list that is not there, or cannot be read, only fails the attempt, which is made again.) |

### The cells

| | Name | What it says | Blank means |
|---|---|---|---|
| 1 | Job Name | The job, and its folder in the vault. It is written back in small letters, with other characters than `a-z 0-9 _ -` taken out and blanks turned into `-`. | the line makes no job |
| 2 | Path Monitoring | The folder to back up, as an absolute path without `..` in it. | the line makes no job |
| 3 | Vault Path | Where to: the job's versions go into `<Vault Path>/<job name>`. | the line makes no job |
| 4 | Monitoring File System Signature | The disk that cell 2 is on. See "File system signatures". | `auto` |
| 5 | Minium snapshot interval | Back up once nothing has changed for so long. | 0 (`auto`: 60 s) |
| 6 | Maximum snapshot interval | Or, where it never gets quiet, so long after the first change. | 1 day |
| 7 | Keep 1 Complete Backup | Has no effect: the first version is always a complete copy. `False` gives one line at the start. | `True` |
| 8 | Only Sync Attributes | See "Changes of mode, owner, times and attributes". | `True` |
| 9 | Keep N versions | How many versions to keep; 0 is no limit. | 0 |
| 10 | Backup Size Limit | How much the job's vault may take; 0 is no limit. | `5%` |
| 11 | Vault File System Signature | The disk that cell 3 is on. | `auto` |
| 12 | Skip List File | What to leave out. | nothing is left out |
| 13 | Full Comparison Interval | Compare the whole folder with the vault so often. | never |
| 14, 15 | Chain Length, Copy threads | Have no effect. | |

- Cells 13 to 15 may be missing. A blank cell is one that the `#_defaults_#` line did not fill either. **The sample's line fills in** `/var/reverbs/` as Vault Path, 60 and 86400 in cells 5 and 6, and `5%,i5%` in cell 10: with it a blank cell 3 backs up onto the system's disk.
- `auto` means the default. `none` is 0 in cells 5, 9 and 10, and the default in cells 6 and 8. In cell 13 `0`, `none`, `off` and `auto` all mean never.
- Cells 5, 6 and 13 take a number of seconds, or a duration: `90`, `45s`, `30m`, `12h`, `1d`, `2w`, `1h30m`, `2 hours`. The case does not matter, but a bare `M` is refused (minute or month?).

### What the daemon writes into the rule file

Only what it finds out:

- the Job Name as it cleaned it;
- a relative Path Monitoring as an absolute path;
- each File System Signature that is `auto` or blank;
- the Vault Path, with its signature, where the `#_defaults_#` line gave it: the job's versions lie there, so a later edit of that line does not part the job from them.

Every other cell stays as you wrote it. A line that you save an edit of while a start fills it in stays as you saved it, and the next start goes by it.

### Links in a job's path

- A Path Monitoring that goes through a link of your own (`/photos`, a link to `/disk1/photos`) stays as written, and each start follows the link as it is then. Turn it to another folder on the same disk, and the next start backs up that folder, copying what the vault does not hold. Turn it to another disk, and the job waits until you set cell 4 to `auto` and restart.
- A link that takes the place of a folder on the path is followed too, whoever made it, within a minute or two while the daemon runs ([more][replaced-by-link]). Where another user can turn it, each start says where it leads now: `Warning: Rule <name> has Path Monitoring <path>, where <why>: the job goes by what it leads to, now <folder>`. Look at that folder. `history` and `restore` then find the job by the path in its line or by `--job NAME`, and a restore in place is refused.
- A path that leads into the job's own vault, or to a folder that holds it, makes the job wait: see `leads to <folder>, which is, holds or lies in the job's own folder in the vault` under "What a FAILED line can say". Never put the vault itself in the monitored folder's place, by a mount or by one disk of a pool ([more][vault-in-place]).
- Write a path without `..`. Behind a link, `history` and `restore` find no job by such a path.

### File system signatures

Cells 4 and 11 name the disk that a folder is on, so that the job waits while another one, or none, is there.

- `auto`, or blank: the start writes the disk's UUID into the cell, or its label where it has none. It does so only when the folder and its disk are there. Else the cell stays `auto`, with a warning, until a later start; the job then goes by the disk that it finds its monitored folder on at its first attempt. A `-`, which releases up to 0.56.11 wrote for a nested btrfs subvolume, reads as `auto`.
- `N/A`, `na` or `none`: any disk will do.
- A share or a ZFS dataset gives the name that its mount shows. A mergerfs pool gives its `fsname=`, or `mergerfs` where it has none; that word fits every pool ([more][unnamed-pools]).
- Another disk than the one named keeps the job waiting: `… filesystem not ready: not there yet, or another disk than the row's … names`. After a move to another disk set the cell to `auto` and restart.
- Never write a kernel's device name (`/dev/sdb1`): another disk can have it after a restart. Each start warns of one; write `auto` instead ([more][device-path]). A name under `/dev/disk/`, or LVM's `/dev/<group>/<volume>`, is one that no mount shows: the job waits. A name under `/dev/mapper/` is fine.

### Full Comparison Interval

Some changes raise no event (see "Changes that are seen late"). With `1h` in cell 13, say, the job compares its whole folder with the vault every hour, counted from the end of the last full comparison. It does not wait for the folder to be quiet; a backup that runs or a wait for a disk puts it off. The log says `The full comparison interval (<N> s) has passed since the last one: comparing the whole tree`.

Give this cell to a job that backs up a network share, or a folder that other machines write to. Each start warns of a share in a job without it (not of one that is a disk of a mergerfs pool).

### Keep N versions

- It counts versions, not days. A folder in use makes one at each quiet minute, so `5` can be five minutes of work. For about one version a day write `86400` in cell 5.
- `1` keeps two: the last one is never removed before the next is made.
- The oldest version goes for good right after the backup that makes one too many, so while a backup runs the vault holds one more. A backup that fails or changes nothing removes none (but on a full disk: "A full disk"), and while `history` or a restore reads the vault no version is removed.
- A start that finds more versions than the cell says warns before the next backup removes them (`The vault holds <n> versions (limit <limit>): …`): to keep them, raise the number and restart at once.
- Who writes in the folder makes versions, and pushes the old ones out. Give people who do not trust each other a job each.
- Two jobs whose vaults lie in each other's folder wake each other for good. Leave one of the two out with a skip list; each start warns until then, with the pattern for each.
- **Never delete a version by hand.** The older ones read their unchanged files through it.

### Backup Size Limit

Forms: `200G`, `1.5T`, `5%`, `i500000` (inodes), `i5%`, or several with a comma: `500G,i5%`. Of two sizes, or two `i` limits, the smaller counts; a size and an `i` limit both hold. `0` is none. `G` is 1000³ bytes, `GiB` 1024³.

- Write a decimal point, no thousands separator, and a unit or `%`. A count with no unit goes last (`5%,i500`). Of a cell that cannot be read (`1,500GB`) **no limit applies**, and each start warns.
- A percentage is of the disk that holds the job's own folder in the vault. Of a filesystem that does not say how full it is (some FUSE ones) it limits nothing: write a size. Where `df` says `Function not implemented` of it, the log has an ERROR line (`Error getting filesystem info for …`) at each start and after each backup, whatever the limit; the backup is made all the same.
- On ZFS write a size, no percentage: the size of a dataset shrinks as the pool fills, and the limit with it, down to removing versions.
- Write no `i%` on XFS or ZFS where other data can nearly fill the disk, for the same reason. On btrfs `i%` limits nothing.
- The limit is looked at after each backup, by what each version really takes. The oldest versions go first, for good. While a backup runs the vault holds one version more, and can be over its limit by it. A backup that fails or changes nothing removes none. (Once a job has found its disk full it is otherwise: "A full disk".) A start that finds the vault over a limit says so before the next backup removes them (`The vault holds <size> (limit <limit>): the next backup counts it again …`): to keep them, raise the limit and restart at once.
- The two newest versions stay. A folder that has outgrown its limit keeps these two alone, and each backup says `No older version is left within the Backup Size Limit: …`. Raise the limit, or leave folders out ([more][one-version]).

The count is not exact ([more][small-blocks]):

- The forward links that a backup makes are in no size: about 4 KiB each on f2fs, so one file changed in a folder of 5,000 entries takes 20 MB that `status` does not show. An `i` limit counts them.
- A file counts by its length, a small one too, though it takes a whole block. One of 1 MiB or more counts by the room its copy takes where that is less (a disk image with holes), in the newest version only once a backup that is over the size limit has looked at it. Until then `status` can show more than the disk holds, and a start can warn of a limit that is not passed.
- A file with several names (hard links) counts once for each name in the folder.
- Each version's size is kept rounded to 2 decimals ([more][rounded]).

### Skip List File

The cell names a file; a relative path starts at the rule file's folder. The file reads like a `.gitignore` at the top of the monitored folder.

| Line | Leaves out |
|---|---|
| `.cache/` | every folder of that name, with all in it |
| `*.tmp` | everything whose name ends so |
| `/Downloads/` | the one folder at the top |
| `logs/**` | all in `logs`, but not `logs` itself, so a later `!logs/*.txt` can keep some |
| `*`, `!*/`, `!*.jpg` (three lines) | everything but the pictures, at any depth; every folder stays, empty ones too |

- Of the lines that fit an entry the last decides. Nothing in a folder that is left out is backed up, whatever a `!` line says: `cache/` and then `!/www/` still leaves out `/www/cache`; add `!/www/cache/`. `/*` and then `!/www/**` leaves out `/www` itself; add `!/www/`.
- A folder that a line like `logs/` leaves out is not watched. With `logs/**` it is.
- `?` and a set such as `[a-z]` stand for one byte, so no `?` fits `é`. In a set write the characters themselves or a range: one with a backslash, a slash or a class such as `[:digit:]` is read otherwise than by git ([more][skip-set]).
- Blanks at the end of a line do not count. A tab there does, and so do blanks at its start.
- What a new line leaves out is not in the next version; the older ones keep it. A warning names the first entry that goes: `The skip list leaves out <path> and <n> more, which the newest version holds`.
- A line that names a place (`/site2/cache/`) is asked again when a folder is moved (`mv site site2`): what it leaves out at the new place goes from the new version, and what it left out at the old place alone is copied. `history` says `deleted` of the first and `created` of the second, where the folder moved once in the backup.
- To back up everything again write `none` in the cell. A job that had patterns and finds none stops instead, so that a lost list does not fill the vault.
- The list is read at each start, and again at the attempt after a failed one.

## What a version does not hold, or holds late

### Entries that the vault cannot hold

They are left out, a folder with all under it, and the rest of the backup goes on. The line is

    reverberator job <name> NOT BACKED UP: <path>: <why>; <what stays of it>

A version that holds the entry already keeps its last copy. Rename the entry, or put it into the skip list (what the vault holds of it then leaves the new versions, and its last copy goes with the old ones). Of each cause a backup logs 20 lines; the others are in the log file alone, and one line counts them as the backup ends (`2,980 more entries, 2,900 of them in <folder>`).

| `<why>` | What it is about |
|---|---|
| `its path below the monitored folder is longer than 3,526 bytes` | See "Long paths". |
| `a name in its path is longer than the limit of <n> the vault's filesystem reports` | A name takes at most 255 bytes on ext4, XFS, f2fs, btrfs and tmpfs. NTFS counts characters in place of bytes, so it takes Chinese or Japanese names of up to 765 bytes. On a mergerfs pool the smallest limit of its disks counts ([more][names]). |
| `the vault's filesystem refused a name in its path (File name too long)` | The same, where the vault refused a name within the limit that it reports. |
| `the vault's filesystem cannot store a name in its path (<error>)` | On NTFS a name whose bytes are not UTF-8. On NTFS mounted with `windows_names`, and in part on a Windows share, a name with `" * : < > ? \|` or a backslash or a control character in it, one that ends in a blank or a dot, and the device names `CON`, `PRN`, `AUX`, `NUL`, `COM1` to `COM9`, `LPT1` to `LPT9`, with an extension too, in any case ([more][names]). |
| `a name in its path holds a backslash, which the vault's filesystem (ntfs3) reads back as a slash in the vault's links` | See "NTFS". |
| `the vault's filesystem takes two names for one: <this name> beside <that name>` | See "Names that differ in case or accents". |
| `a symlink whose text or path is longer than the vault's filesystem takes` | On XFS a text of 1,024 bytes and more ([more][links]). |
| `a symlink whose text the vault's filesystem cannot store (its bytes are not UTF-8)` | On NTFS. |
| `a symlink whose text the vault's filesystem reads back otherwise (a backslash as a slash)` | On ntfs3. |
| `a file longer than the vault's filesystem takes` | 16 TiB on ext4 and 3.94 TiB on f2fs, with blocks of 4 KiB. Often a file with holes, which takes far less room than its length ([more][long-file]). |
| `a FIFO, which the vault's filesystem refuses (<error>)`, or `a socket`, `a device node` | On a share or sshfs ([more][fifo]). |
| `the vault's filesystem (ntfs3) may be read under a kernel before Linux 7.1, …` | A device node. See "NTFS". |
| `the version keeps what it holds at this name, which a disk of the pool holds or cannot tell of` | See "A failing disk of a monitored pool". |
| `an inner disk's folder, paused while <why>` | See "A disk inside the monitored folder". |

`<what stays of it>` says whether it is `left out of this version`, or that `the vault keeps what it holds of it, and this version adds nothing of it`. After a change that lets the vault take it, it is backed up at its next change or at the next full comparison.

### Files that cannot be read

    reverberator job <name> UNREADABLE: <path>: <error>; <what stays of it>

A read that fails never counts as a deletion, and a copy that fails never gets into a version.

| `<what stays of it>` | |
|---|---|
| `keeping its last backed-up copy` | A file that changed since its last backup. |
| `left out of this version` | A new file, or one that has no copy in the version before. |
| `holding the last copy of <old path>, which had its size and time` | The file was moved in a way that has to copy it anew. Its last copy was found by size, time and owner, and stands at the new name ([more][unread-moved]). |
| `the vault keeps what it holds of it, and adds only what this backup could read of it` | A folder that could not be listed, or a path that could not be looked at. A new folder is made in the version, with what was read of it before the error. |
| `keeping the copy a cut backup made of it, which may be damaged` | The backup before was cut, and the vault database was lost with it. |

- Where that place in the vault cannot be looked at either, the ending says so, with the error.
- A file that can be looked at but not read is tried again when it changes, at the next start or at a full comparison. So `touch` it, or restart, once it reads again ([more][unread]). One whose path does not answer at all, as on a disk that is gone, is looked at before each backup.
- A symlink whose text cannot be read keeps its last copy in the same way. It is looked at again before each backup, with no line until it can be read.
- A file with a bad sector between its first and last 64 KiB can make a version at each full comparison ([more][middle]). Put a good copy in its place, from a version before. Do not leave it out by the skip list: its last good copy then leaves the new versions, and goes with the old ones.
- With `Input/output error` look at the disk. For the disks of a mergerfs pool see "A failing disk of a monitored pool".

### Long paths

An entry whose path below the monitored folder is longer than 3,526 bytes is left out, with its line, wherever the vault lies ([more][long-path]). Linux takes a path of at most 4,095 bytes, and the rest is room for the vault's own path and the version's folder.

- A folder that is moved to a longer place is renamed. What is too long in it there leaves the new version; the older ones keep it.
- What a release up to 0.56.11 stored with a longer path stays while it is unchanged. Changed, it keeps its last copy, with the line; deleted or moved, it goes as any other entry.
- Where the path in the vault (`<Vault Path>/<job name>/V<n>--<time>/<path>`) of such an old entry is past 4,095 bytes, as after the vault was moved to a longer path, deleting or moving it leaves it in the new versions, and a change in a folder above it can fail every backup, with `File name too long` in the line. Move the vault to a shorter path, or name it through a shorter link (off a pool), and restart. Take off as many bytes as the line's path has over 4,095, and one more; on a pool also what the longest disk's path has over the pool's. Where only a disk's own path is too long, mounting that disk at a shorter one is enough. Where the next attempt names another path, take off more ([more][old-long-path]).
- `history` says of such an entry `cannot be read in the vault: its path in the vault is past the limit of 4,095 bytes, where no look reaches: …`, and a `restore` of it fails; each exits 1.
- The vault database needs a job folder whose real path is at most 474 bytes. See `the job vault's path is too long for SQLite` under "What a FAILED line can say".

### Extended attributes and access lists

- What the vault does not take of them is left out, of the version and so of a restore; the entry's other ones are kept. A warning says it: `Copied <entry> without its extended attributes <names>, which the vault does not take (<error>)`, for 20 entries of each kind of attribute, and for one where the vault takes none at all. Then nothing more is said until the next start.
- Where only such an attribute changed, no version is made (`Left out of the versions: the extended attributes <names> of <entry>, …`).
- Where a file's attributes are written alone, with no copy of its content, one that is refused for another reason (not permitted, or not valid there) is left out with no line ([more][attribute-sync]).
- `Copied <file> to <copy> without all of its metadata: <error>`, `Failed to copy the owner of <file> onto <copy>: <error>`: an owner, a mode, a time or an access list could not be given. It is tried once more by the next comparison, and then left. Where the vault can keep no owner or mode, each full comparison finds it again ([more][folder-attributes]).
- A copy has no access list that its source lacks, also where the vault's folder gives each new entry one.
- What the vault's filesystem gives a copy by itself (a security label, an NFSv4 access list, the compression property of a btrfs folder) makes no version.

### Changes that are seen late

These come into a version at the next start, or at the next full comparison (cell 13).

| Change | |
|---|---|
| In a network share, by another machine | Nothing on this one tells of it. On a Windows or Samba share even changes of this machine can be missed, where the mount does not use the server's file numbers (`noserverino`). Give the job cell 13 ([more][outside]). |
| On a disk of a mergerfs pool, past the pool | As above. |
| Through a memory map (`mmap`), as some apps write their data | Or when the file is next written the normal way ([more][mmap]). |
| To a file with several names (hard links), through one of them | The name that was used is backed up at once, the others late. A start of a job with such files and no cell 13 counts them in one warning ([more][many-names]). |
| In a folder that a bind mount shows a second time inside the monitored folder | One of the two names is backed up at once, the other late. Leave the mount point out by the skip list ([more][bind]). |
| To a file that is mounted over a file (`mount --bind a b`) | As above. |

- After a mount inside the monitored folder came and went while the folder was read, a folder in it can be without a watch until the next start.
- On a share that lists a name which it cannot look up, a backup takes that name as deleted, with no line; older versions keep it ([more][lookup]).
- On an NFS mount a file that a program holds open can stay in the new versions after it was removed; and on FAT, exFAT or a Windows share, an entry removed by another spelling than its folder lists (`rm README` for `readme`) ([more][removed-stays]).

### Changes that are missed

These are not found until the file changes again:

- what the kernel's own time of a file does not show: a rewrite at the same size with its time put back on FAT, sshfs or exFAT; some writes through a memory map; a file in a read-only image that was rebuilt with the same times ([more][own-time], with the command that makes the next start open every file once);
- a rewrite at the same size, its time put back, between the first and last 64 KiB of a file, made while the daemon was down or waited for a disk, or right before a stop, a kill or a failed backup, or as the kernel's event queue ran over or a disk of the vault's pool went or came ([more][rewrite]);
- a sector that went bad under an unchanged file.

### Versions that change nothing

Under Keep N versions each version pushes an old one out, so it matters where a job makes them for nothing. (A `chmod` or `chown` alone makes one too, whose contents are those of the version before: [more][attributes-alone].)

- each full comparison, where the vault keeps no owners or modes: ntfs-3g without `-o permissions`, a Windows or Samba share;
- each full comparison, where the vault keeps coarser times than 100 ns: ext2, or ext4 with inodes of 128 bytes;
- a file with a bad sector in its middle;
- an attribute that the vault keeps otherwise than it was given, once at a start ([more][attribute-start]);
- on a mergerfs pool, a symlink that the vault refuses ([more][empty-version]);
- a folder that was moved out and back, or a monitored folder whose own record cannot be written ([more][top-record]).

### Databases and other files in use

Files are copied one after the other. A database that is written meanwhile (SQLite with its `-wal`, a PostgreSQL data folder) can come out of a version without its newest changes, or damaged. Back up a dump of it, and leave the live files out by the skip list ([more][database]).

## Disks

### When a job waits for a disk

A job waits while a disk that it needs is not there, so that a bare folder never gets a backup, and what lies on a missing disk never counts as deleted. While it waits it writes nothing and removes no version; the daemon goes on noting changes. The other jobs run.

- `status` shows the job as waiting, with the reason, at once. The log has it after 15 minutes, then once an hour: `reverberator job <name> FAILED: waiting <N> min for <path>: <reason>`. When a wait that was logged ends, one line says that the job goes on.
- The disk is looked for every 3 seconds. Nothing is to be restarted when it comes back: the job then reads the vault again and compares the whole folder. Only a share that systemd mounts on demand can need two `systemctl` commands first ([more][on-demand]).

A disk counts as not there when

| | The reason reads |
|---|---|
| `/etc/fstab` names a mount point at the path or above it, and nothing is mounted there | `/mnt/backup is not mounted (/etc/fstab names it)` |
| the row's File System Signature names another disk | `… filesystem not ready: not there yet, or another disk than the row's … names …` |
| a disk of a mergerfs pool is out | see "The disks of a pool" |
| the filesystem has failed (an f2fs whose checkpoint reports an error, an XFS that shut down) | `disk /mnt/disk2 has failed: its f2fs checkpoint reports an error`; of an XFS, `disk /mnt/disk2 cannot be read: <error>` |
| the device is gone while the disk is still mounted (a USB stick pulled out) | `disk /mnt/disk2 cannot be read: its device 8:7 is gone`; not told of btrfs and ZFS, which name no device |
| something else than a folder is at the path | `<path> is not a folder` |

A disk that is dying but still answers is not told ([more][dying]). On an f2fs of a kernel that shows no checkpoint status, one line says so and the disk is taken for whole ([more][f2fs-status]).

### Name the disks in /etc/fstab

- Every line of `/etc/fstab` counts, those with `noauto`, `nofail` or `bind` too. It is read again at each look, so an edit needs no restart. A file that cannot be read is a reason to wait too.
- The rule reaches the Vault Path, the job's own folder in the vault, the monitored folder, and each disk's part of them on a mergerfs pool.
- The Vault Path is made by the job's start, never under a mount point that is not mounted.
- **A disk mounted some other way** (by hand, by a systemd mount unit, by autofs) is known by its File System Signature alone ([more][no-fstab]). Until that cell is filled in, a start while the disk is out goes by the disk below: it makes the Vault Path there, and a backup can go there; and it takes the bare folder for the monitored one, which reads as emptied: a version with everything deleted. With `N/A` in the cell that comes whenever the disk is unmounted. So name the disk in `/etc/fstab`, or do the first start with the disk mounted. Stop reverberator before you unmount such a disk, and start it once it is mounted again.
- An `auto` that was filled from the bare folder names the wrong disk: the job then waits with the right one. Set the cell to `auto` and restart.
- A disk mounted by hand below an fstab mount point that is not mounted does not count as there. Put the disk into `/etc/fstab`, or mount that point first ([more][by-hand]).

### Unmounting a disk

- `umount` says that the vault's disk is busy while the job runs, as the vault database is open. Stop reverberator first. While a job waits it holds no file open there.
- While a backup copies, it holds up to 10,000 files of the monitored disk open (at most a sixteenth of what the process may open, and at most 16 GiB of copies), so `umount` of that disk says busy too. The room of a file removed meanwhile is free after it. On NFS, `rm -r` of such a folder says `Directory not empty` until then.
- A failed disk that holds a job's own folder alone, while the job is idle, stays busy until its next backup: change a file in the monitored folder, or stop reverberator ([more][idle-failed]).

### A disk inside the monitored folder

A disk mounted inside the monitored folder is backed up with it, while it is mounted. On a mergerfs pool this holds too for a disk that is mounted below one of the pool's disks (`/mnt/disk1/data/sub`), also at the monitored folder's own place there, or above it, and below a disk of a pool that is mounted inside the monitored folder.

**When it is unmounted, its folder is paused:** nothing under it counts as deleted, and its last backed-up contents stay in the new versions. The log says `Inner mounts not mounted, keeping their last backed-up contents: …`. When it is mounted again, that folder alone is compared with the vault. So is a stick that was pulled out while it was mounted, until its disk is there again.

- A pulled disk is told by its device being gone. A FAT disk whose device stays (a card reader, an encrypted stick) is told by a small read of the device at each backup, which wakes a sleeping disk ([where that does not tell][pulled-fat]). Of btrfs, ZFS and network mounts it is not told.
- While the disk is out, files that somebody writes into its bare folder are in no version. Each backup says so: `NOT BACKED UP: <folder>: an inner disk's folder, paused while <folder> is not mounted (/etc/fstab names it), holds entries that are not backed up while it stays paused: mount its disk again …`. It reads `<folder> cannot be looked at (its device <major:minor> is gone), may hold entries` for a pulled disk, and `<place> is empty, shows entries through the pool` for a disk mounted by hand at a folder of the pool.
- A disk that `/etc/fstab` does not name ends its pause when its folder holds files of its own. (Not a disk of a pool, or a pulled one.)
- A rename of the mount point or of a folder above it is followed, with [exceptions][rare-mounts]. Mount disks in the order of their paths ([why][hidden-disk]).

**To retire such a disk for good,** so that its files leave the new versions, then restart reverberator:

| The disk was mounted at | |
|---|---|
| a folder of a plain disk | Unmount it, if the dead mount is still there. Take its line out of `/etc/fstab` and put a file into the folder; or remove the folder. |
| a folder below one disk of a mergerfs pool | Unmount it if the dead mount is still there. Move that folder aside on the pool's disk itself, not through the pool (`mv /mnt/disk1/data/sub /mnt/disk1/aside`), and restart. If it holds files, move it back and restart once more. Or remove the folder through the pool. |
| a folder of the pool itself | Remove the folder through the pool, or give it files on the disk that the line names. An empty folder of that name on another disk keeps it paused. |
| an inner mergerfs pool | Unmount it, take its line out of `/etc/fstab` if it has one (the job waits for it until then), and remove its mount point. |

**A disk that is mounted below a disk of a mergerfs pool,** while it is out:

- What other disks of the pool show in that folder is backed up. What is missing there stays in the new versions, with a line: `UNREADABLE: <path>: the disk of <mount point> is out: mount it again, or retire it: …`. A file of another disk that was removed there meanwhile can stay too.
- A change of mode, owner or access list of the mount point's folder reaches no new version, even one that closes it. So put what is to be closed into a folder of its own in it: of a folder below, a change that only takes rights away is taken. The rest comes once the disk is back: look at the modes and access lists of these folders before you let others into the vault or a restored tree ([more][rare-mounts]).
- One that was out at the job's first start, or at the first start after an update from 0.56.10 or older, is not known, and what the vault holds of it can read as deleted: mount it before that start.
- One that is mounted again with the same mount number can have folders without a watch until the next start ([more][old-mount-id]).

**A mount that another user made** without `allow_other` (sshfs, gocryptfs, rclone) cannot be read by root either: nothing on it is backed up, with a warning and an `UNREADABLE` line, and what the vault holds of the folder stays. Unmounted, the folder is backed up again.

### After a move to another disk

You moved the monitored folder to another disk, or a pool's files among its disks:

1. Stop reverberator before the move. Mount the new disk at the old path, or turn your link to it.
2. Write `auto` into cell 4 (or cell 11 for the vault), where the disk is another one.
3. Start reverberator, and let that start finish before you change owners: a tree that is new and has another owner is copied whole again.

The files that stayed the same, their times too (`cp -a`, `rsync -a`), are not copied again: they are opened once and compared. Before you move the vault to a smaller disk, write its limit as a size, as a percentage falls with the disk.

**The vault itself:** stop reverberator, copy the job's whole folder, hidden files too, by `cp -a <old>/<job name> <new>/`, write `<new>` into cell 3 and `auto` into cell 11, and start reverberator. No version and no copy is made for the move.

### SnapRAID

Stop reverberator before `snapraid fix` rebuilds a disk, and start it again when the fix is done ([why][snapraid]). Restart it too after a disk of a monitored pool came back with other files on it.

## mergerfs pools

The monitored folder and the vault can both lie on a mergerfs pool. The daemon looks at each disk of it, so that a missing disk never reads as deleted files, and a version is never split between two disks.

### What to set on a pool

| Set | Why, and what the job says without it |
|---|---|
| Each disk in `/etc/fstab`, and named in the pool by its path, not by a wildcard that matches only mounted disks (`/mnt/disk*/media`). | A disk that a wildcard left out as the pool was mounted is not waited for. |
| Where the vault's pool has a create policy that keeps paths (`epmfs`, any `ep…` or `msp…`, or one that reverberator does not know): `ignorepponrename=true`. Or a policy that keeps none (`pfrd`, mergerfs's default since 2.41.0). | `ignorepponrename is not true on pool <pool>, whose create policy <policy> keeps paths: waiting for it (…)`. Without it the pool refuses the links and renames that a version is made of. |
| `category.action=epall`, mergerfs's default, for the vault's pool, after any `func.` option in the mount options. | `the action policies of pool <pool> are <list>, of which one may act on a folder's part on one disk only (…): waiting for it (…)`. With another one a rename moves one disk's part of a folder and leaves the rest. |
| No `link-exdev` or `rename-exdev` option. | With a policy that keeps paths, mergerfs 2.42.0 can stop working at such a link: every program then gets `Transport endpoint is not connected` until the pool is mounted again. |
| For a pool whose disks are folders: a marker in each. | See "A pool over folders". |

- Both settings can be changed while the pool is mounted (`setfattr -n user.mergerfs.ignorepponrename -v true <pool>/.mergerfs`, `setfattr -n user.mergerfs.category.action -v epall <pool>/.mergerfs`), and the job goes on within seconds. Write them into the mount options too, as they are lost at the next mount.
- The job waits as well where a mergerfs is too old to answer these questions (`pool <pool> answers neither category.create nor ignorepponrename`): only a newer mergerfs helps, or, where it answers the policy alone, a policy that keeps no path. 2.42.0 answers all.
- A setting that is changed while a backup runs fails that backup, and the next attempt waits for it ([more][keep-paths]). `rename-exdev` leaves an extra name of the file in `.mergerfs_rename_exdev` at the top of a disk: remove it by hand.
- To mount a pool again while reverberator runs, unmount it lazily (`fusermount3 -uz <pool>`), as a plain `umount` says that it is busy; or stop reverberator first.

### The disks of a pool

Every disk of the pool that the vault or the monitored folder is on has to be there, and so has every disk of a pool that is mounted inside the monitored folder (not one that the skip list leaves out). While one is out, the job waits as under "When a job waits for a disk".

| The reason reads | What to do |
|---|---|
| `disk /mnt/disk1 of pool /mnt/pool is not mounted` | Mount it. If it is gone for good, take it out of the disks that the pool is mounted with (its line in `/etc/fstab`) and mount the pool again (what follows: "A disk out of the pool's list"). |
| `disk … of pool … has failed: …`, `… cannot be read: …` | Look at the disk; the same way out. |
| `disk /mnt/disk1 left pool /mnt/pool: waiting for it to be listed again (…)` | See "A disk out of the pool's list". |
| `disk … of pool … is read-only and holds part of <folder>: waiting for it to be writable (…)` | See "A read-only disk of the vault's pool". |
| `the disks of pool <pool> cannot be listed: <error>` | For a bind mount of a pool's folder: name the folder by its own path in the pool, in the rule, or leave the mount out by the skip list; restart after either. Else a mount of another user can hide the pool, or stand in for one: unmount it, or leave its folder out ([more][hidden-pool]). |

- The daemon looks about once a second while it copies, and before and after each step that counts. A disk that goes meanwhile fails the attempt, and nothing is committed; the next attempt goes on.
- A disk that joins a monitored pool, or comes back to it, has the whole folder compared with the vault within a minute and the job's Minium snapshot interval.
- After a disk of the vault's pool left, joined or was mounted again, the job reads the vault again and compares the whole folder.
- Of two pools that are out at once, one is named after the other ([more][two-pools]).
- A pool that a user other than root or the daemon's mounted is not asked disk by disk: what it leaves out counts as gone ([more][other-users-pool]).
- What a disk of the pool does not list at the moment that something is new comes with the next comparison ([more][new-not-listed]).
- A folder in a version on a pool can lose its setgid bit, as mergerfs drops it where it makes the folder on another disk ([more][setgid]): `chmod g+s` sets it again after a restore.

### A pool over folders

A pool can be made of folders of mounted disks (`/mnt/disk1/media:/mnt/disk2/media`). A folder does not tell whether its disk is there, so the job waits (`disks /mnt/disk1/media, /mnt/disk2/media of pool /mnt/pool are not mounted`) until each carries mergerfs's own marker:

```sh
touch /mnt/disk1/media/.mergerfs.branch
# or
setfattr -n user.mergerfs.branch -v 1 /mnt/disk1/media
```

- Set it while the disk is mounted, on each folder. The job then goes on by itself. As a file it is backed up where the pool's root is in the monitored folder; as an attribute it is not. After the pool's root was emptied for a restore of the whole job in place, set it again.
- **Keep the marker out of the bare folder below:** made there, or written there through the pool while the disk is out, it makes the bare folder count as the disk. Close each bare mount point before you mount its disk: `chmod 0000`, and `chattr +i` where the filesystem has it.
- A folder of the root filesystem never counts as a disk, marked or not ([more][marker]).
- Bind mounts of the folders do as well, and need no marker. Make each one after its disk is mounted: one made over the bare folder counts as the disk.
- Name the disks of such a pool in `/etc/fstab` too. Otherwise a restore onto the pool cannot tell a folder whose disk is out from one that is in use, and files put there are hidden when the disk comes back.

### A read-only disk of the vault's pool

mergerfs writes on its writable disks alone and answers "done". So a job waits while a disk that holds a part of its folder in the vault is read-only, by its mount or by its mode in the pool (`RO`). Make it writable: `mount -o remount,rw <disk>`, or its mode back to `RW` in `user.mergerfs.branches` (mergerfs itself sets a disk to `RO` where a write failed). An NTFS disk that Windows left hibernated is mounted read-only: end the hibernation.

- Else take the disk out of the pool and mount the pool again.
- A read-only disk that holds nothing of the job does not matter, nor does one of the monitored pool.

### A disk out of the pool's list

A disk can be taken out of a mounted pool: `setfattr -n user.mergerfs.branches -v '-<disk>' <pool>/.mergerfs`, with the disk as the pool lists it (`[`, `*` and `?` in its name written `[[]`, `[*]` and `[?]`, a backslash as four). It is still mounted, but the pool shows nothing of it. The jobs on that pool then wait: `disk /mnt/disk1 left pool /mnt/pool: waiting for it to be listed again (mount the pool again if it was taken out for good)`.

- **To let a disk go for good,** take it out of the disks that the pool is mounted with too (its line in `/etc/fstab`), and mount the pool again. A line says that reverberator no longer waits for it. On the monitored pool its files then count as deleted: copy them off first, or `restore` them from a version before. On the vault's pool the next backup copies again what the newest version had there; the older ones lack it. For a pool that is not in `/etc/fstab` stop reverberator first and start it after the mount. A reboot lets every disk go too; so does removing `pool-disks.json` from the state folder while reverberator is stopped.
- A restart does not let a disk go, from Linux 6.8 on. On an older kernel it does ([more][kernel-68]).
- A disk that is still mounted but hangs holds the job's backup until it answers.

**A disk that is out of the list already when the daemon first looks after a boot, or when the pool is mounted again, is not known,** so nothing waits for it and nothing warns ([more][first-look]). List every disk before the first start after a boot. Where it did happen:

- On the monitored pool the versions made meanwhile lack that disk's files (`history` shows them deleted), and Keep N versions or the size limit can remove the versions that hold them.
- On the vault's pool `history` and `restore` show what the other disks hold: a file whose copies are on the missing disk was "never backed up", and a folder from the newest version is restored without it, exit 0. The next backup copies again what the newest version lacks, with a warning (`<n> entries of <version>, <the first> the first, are gone from <job vault>, or on a disk out of the pool's list`). A cut backup whose folder is on that disk is made anew under its number; the versions before read short wherever they led into it, and once the disk is back the line on two folders of one number stops the job.
- Where the vault database, the newest change list or a version folder is on it, the job refuses the vault, removes nothing, and says what to do: first list every disk. See "A vault that the daemon refuses". Follow the line, not the dates of the folders.

### A failing disk of a monitored pool

mergerfs lists a folder that one of its disks cannot read by the other disks alone, with no error. So before the daemon takes something for deleted, moved or replaced, it asks each disk for that place.

- What a disk cannot tell of stays in the new versions, with an `UNREADABLE` line that names the disk's own path and its error. **Look at that disk; it may be dying.**
- A folder that was renamed meanwhile is copied anew under its new name, and stays at the old one too, until the disk can tell. Then the whole folder is compared once.
- A folder that such a disk cannot tell of keeps its mode, owner and access list in the new versions, but for a change that only takes rights away. The rest comes with the comparison once the disk can tell.
- A folder made at the name of such a file, or a file at the name of such a folder, is left out (`NOT BACKED UP: <path>: the version keeps what it holds at this name, …`) and backed up once every disk can tell; or now, under another name.
- New files that the pool did not list are not copied, and no line says so: restart reverberator once the disk is right.
- `Not watching every folder in <folder>: <the disk's error>; looked at again at each backup`: changes there may raise no event until the disk lists it again.
- Where reverberator is not run as root, a disk may refuse it a folder; that counts as a disk that cannot tell.
- What can be lost all the same is in [the limits][failing]. A file that is removed by itself, in a backup that touches no folder, goes from the next version even where a disk cannot tell.

### A failing disk of the vault's pool

Before a backup changes or removes anything in the vault, it lists the folder on each disk of the pool. Where a disk cannot tell what it holds, the attempt fails, names the disk's path and is made again: `FAILED: cannot look at <path> in the version: <the disk's error, or the pool did not show <path on the disk>>, and the next attempt goes on, …`.

It ends when the disk reads that folder again, or when the disk is taken out of the pool for good and the pool mounted again. The next backup then copies again what the newest version had there; the older ones lack it ([more][vault-disk-unread]).

### A pool in a pool

mergerfs's documentation advises against it. Best list the disks themselves in the outer pool.

- A disk of the inner pool that `/etc/fstab` names is waited for. One that it does not name is not, and what it holds counts as gone ([more][pool-branch]).
- Give the inner pool's own path as the disk, not a bind mount of a folder of it.
- A restore does not ask the disks of the inner pool ([more][inner-pool-restore]).

### Names that one disk of the pool cannot store

A backup can put a name on any disk. Off a pool the vault is asked whether it takes a name; on a pool the pool's own limit and the types of its disks decide ([more][pool-names]):

- A name longer than the pool's limit (its disks' smallest) is left out.
- A name that a version holds, and that is left out now, is kept as it is: its changes are not backed up, its removal is. Renamed to a name that is left out too, it is in the newest version under neither ([more][held-moved]).
- With an NTFS disk in the pool, a name whose bytes are not UTF-8 is left out, on every disk. With an ntfs3 disk so is a name with a backslash.
- A name that Windows reserves is not asked about. On an NTFS disk mounted with `windows_names` its write fails the attempt, and every one after it: `FAILED: cannot write <entry> anew: <error>; the vault's filesystem (a disk of its pool, on a pool) cannot store that name …`. So does a name that a version holds from before such a disk joined ([more][held-name]), and a name on a disk that takes shorter ones than it reports ([more][name-limit]).

Ways out, for a name that no version holds: rename or remove it in the monitored folder, or list that disk as `NC` in the pool (`<disk>=NC`: nothing new is made there, what it holds goes on). For a name that a version holds: put a disk that stores the name first in the pool's list, with `category.create=ff`, for one backup after you removed or renamed the entry in the monitored folder; then put the order and the policy back. Or mount the disk without `windows_names` for that one backup.

## The vault's filesystem

### Which filesystems fit

| Filesystem | |
|---|---|
| ext4, XFS, f2fs | Good: tested with the power cut at every step of a backup. |
| btrfs | Good so far: 25 power cuts right after backups that changed modes or names, and 5 after a first version, lost nothing. Cuts at every step of a backup were not tried. `i%` limits nothing there. |
| ZFS | Hardly tried. Give the limit as a size, not in `%`. |
| mergerfs | Good with the settings under "What to set on a pool". |
| NTFS | See "NTFS". |
| a Windows or Samba share, sshfs, NFS | See "Shares". |
| ext2, ext4 with inodes of 128 bytes | Keep times in whole seconds, so each full comparison copies files again and makes a version of nothing. |
| FAT, exFAT | No: they have no links. |

### NTFS

**With ntfs-3g, mount with `-o permissions`.** Without it every entry shows the mount's owner and mode, a `chown` or `chmod` says that it worked and keeps nothing, and each full comparison makes a version of the differences. Versions and restores then have the mount's mode and owner, with no line ([more][ntfs3g-modes]).

What NTFS does not hold:

| | |
|---|---|
| Names that are not UTF-8 | Left out. |
| Names that Windows reserves | Left out where the disk is mounted with `windows_names`; kept without it. |
| Device nodes, on ntfs3 | Left out: before Linux 7.1 ntfs3 reads their number back as `0:0`. Nodes that a version holds already, and those of a monitored ntfs3 folder, read `0:0` after the next mount ([more][device-nodes]). |
| Names and link texts with a backslash, on ntfs3 | Left out, as ntfs3 reads a backslash in a link back as a slash. ntfs-3g keeps them. |
| Times finer than 100 ns | A copy's time is cut to 100 ns, and compared so. A change inside one such unit that keeps size and ends is not found ([more][time-unit]). |
| Times before 1970, on ntfs-3g | A file with such a time that is no whole second is copied again at each full comparison. |

- An ntfs-3g mount straight on an image file is not known as NTFS (its type is `fuse`): each full comparison there makes a version with every file.
- A name with a backslash that a version on ntfs3 holds already is kept as it is, and its changes are left out. Rename it in the monitored folder to have it backed up. Older versions read it as a path with a slash ([more][backslash]). A symlink with a backslash in its text, backed up by an old release, goes from the next version that compares it.
- A name that Windows reserves, held from before the disk was mounted with `windows_names`, fails every attempt that writes it (`FAILED: cannot write <entry> anew: …`). Mount the disk without the option, rename or remove the name in the monitored folder, let one backup run, and mount it with the option again.

### Shares

**Windows or Samba share (CIFS):** mount it with `nobrl,mfsymlinks`, and `posix` where the server has it (Samba: `smb3 unix extensions = yes`).

- Without `nobrl` the vault database answers `database is locked`. Without `mfsymlinks` no link can be made (`Operation not supported`).
- A share keeps no owners, and without `posix` no modes. So each full comparison makes a version with a line for each entry of another owner ([more][cifs-owners]). With `posix` each copy of such an entry logs `Copied <file> to <copy> without all of its metadata: cp: failed to preserve ownership …`, and group and others have no rights on that copy. A restore gives the share's owner, and without `posix` its modes.
- It keeps no record of the monitored folder itself (`Cannot keep the metadata of <folder> on <version>`): a restore of the whole job gives the top folder mode 0700.
- Without `posix` it takes no name with a backslash, as some of systemd's unit files have. Such a name is left out.
- A Samba server lists a few names that Windows reserves (`aux.c`, `CON`) under short ones of its own. They open by their own names. `mangled names = no` for the share in `smb.conf`, set before the first backup, ends that ([more][samba-short]).
- Times are kept to 100 ns, as on NTFS.
- Small files take longer on a share that answers after some milliseconds, be it the vault or the monitored folder: a first version of 2,000 small files onto one 5 ms away took about 3 minutes ([more][distant]).

**sshfs:** mount it with `-o no_contain_symlinks` where your sshfs knows that option. A newer sshfs refuses links with `..` in them otherwise, and older versions are made of those: the job stops with `cannot look at …: Operation not permitted` once the vault has a second version. Nothing is lost, and with the option it goes on.

**NFS:** a vault there was tried little. Mount it with `vers=4.1`: with 4.2 some kernels give each copy the time at which it was copied, and a restore then gives your files that time ([more][nfs-times]). Let the export not squash root (`no_root_squash`), or no owner is kept. Where it does all the same, see "Who can read a vault".

**Mounted on demand** (`x-systemd.automount`), a share of either kind: while its server is off systemd can give the mount up for good, and the job then waits on after the server is back ([more][on-demand]).

### Names that differ in case or accents

Some vaults take `Makefile` and `makefile` for one name: a share that does not tell upper from lower case, or an ext4 or f2fs folder with `casefold` (which takes two ways to write an accent for one too).

- Of two such names in one folder one is backed up: the one that the newest version holds, else the first that the backup reaches. The other is left out with a line, `NOT BACKED UP: <path>: the vault's filesystem takes two names for one: <this name> beside <that name>`, a folder with all under it. Rename one of the two, and the next backup has both ([more][names], [two rare states][case-edge]).
- `history` and `restore` take either name there, and say whose entry they show: `V5 holds Makefile there, not makefile: the vault's filesystem takes both names for one`.
- A rename that changes the case alone (`mv readme README`) copies nothing, where the daemon runs (on a share that shows other owners or modes than the files have it is copied whole).
- Where the monitored folder itself takes two such names for one (a Windows share, FAT, exFAT), an entry is in the version by the name that its folder lists.
- To learn whether a vault takes two ways to write an accent for one, the daemon makes an empty file `.reverberator_café` in the job's staging folder and removes it at once. On ZFS with normalization such names count as one; `history` and `restore` do not say so there ([more][accents]).

### Kernels

- From Linux 6.8 on a disk that is quickly swapped or mounted again is told, and a disk out of a pool's list is waited for across a restart. On an older kernel neither is, and a restore misses a disk that was unmounted lazily and mounted again while it runs ([more][kernel-68]).
- A disk that is dying is told only once its filesystem fails or gives an error.

## When something goes wrong

### Where to look

- `reverberator status` shows each job, with the reason where it waits or fails.
- The journal (`journalctl -u reverberator`) holds the lines that tell of a backup, a warning or a failure; the log file (`/var/log/reverberator_log/reverberator_latest.log.xz`) holds these and all others. `--log_dir` puts its folder elsewhere, `--no_log` writes no file, `--log_delete_years` keeps the files for so many years (2). A line of more than 16,384 bytes is cut, and says how much is left out.
- Names in the log and in the commands' output are escaped: a control character shows as `\x0a`, a byte that is not UTF-8 as `\xff` (such a name is backed up like any other). In an ordinary log line a line break in a name goes on in the next line, four blanks in. So no file name can start a log line of its own.
- What a backup did stands in the log file, one line for each entry (`Processing <path> …`). A folder that was made, removed or renamed whole has one line, its own: what was in it is in the version's change list, and `history --files` shows it (but not where the folder came or went by one rename).

### Lines that raise an alert

Each begins with `reverberator job <name>` and stands in the log in exactly this form.

| Line | Meaning |
|---|---|
| `FAILED: <reason>; retrying in <N>s` | An attempt failed; the next one comes by itself. See "What a FAILED line can say". |
| `FAILED: waiting <N> min for <path>: <reason>` | A disk, or a setting of a pool, is waited for. See "When a job waits for a disk". |
| `STOPPED: <reason>` | The job runs no more until its line in the rule file, or its skip list, is right and the daemon restarted. |
| `UNREADABLE: <path>: <error>; <what stays of it>` | See "Files that cannot be read". |
| `NOT BACKED UP: <path>: <why>; <what stays of it>` | See "Entries that the vault cannot hold". |
| `NOT BACKED UP: what changes in <n> folders of <path> and all under them, the first <folder>: the limit fs.inotify.max_user_watches of this host is met, …` | The kernel gives no more watches, and reverberator may not raise the limit itself: it is not root's, or runs in a container. What changes in these folders waits, mostly for the next start or full comparison ([more][unwatched]). Raise the limit by the command that the line `The limit fs.inotify.max_user_watches of this host is met and cannot be raised from here …` gives; the next backup then watches them. It comes once for each walk, and once at a backup for the folders made since. |
| `VAULT WRITE ERROR: disk <disk> failed a sync (<error>): nothing is committed past it, and the next attempt copies again what this one changed` | A disk of the vault failed a write. Look at the disk. It comes again at each attempt that meets it. |
| `VAULT WRITE ERROR: disk <disk> failed a sync of the folder <folder> (<error>)`, or `the mount of <disk> cannot be read (<error>), so its folder was not synced` | On a mergerfs pool: as above, beside another problem of the pool that the next line names. |
| `FAILED: cannot check the <kind> lock <path>: <error>; backup postponed` (or `pruning postponed`) | A lock file in the state folder cannot be opened. No backup is made (the changes stay noted), or no old version removed. It comes after 15 minutes, then once an hour. |
| `reverberator EXITING with error: <reason>` | The daemon ends. |

`reverberator job <name> RECOVERED after <N> failed attempts` raises none: the job works again.

`firewatcher/reverberator.regex` has patterns for these lines, for the log watcher firewatcher: copy it to `/etc/firewatcher/patterns.d/`, again after an update, and restart firewatcher. The patterns match only where a journal line's message begins, so no file name can raise an alert.

### Retries

- A failed job is tried again after 60 s, then after twice as long each time, up to once an hour. After an attempt that ran for an hour before it failed, it begins with 60 s again. `status` shows when the next try is.
- After the first backup that found no room the next try comes as after any other failure, as it can let old versions go first. After each later one, until a restart, it waits 24 times as long as its copying took, a day at most, so that a backup too large for its disk does not write to it without pause. (So it does after the first where there is only one version.)
- To have it tried at once, restart the daemon: `systemctl restart reverberator`.
- The next attempt compares the whole folder, and copies again what the failed one had changed; what had only moved it links. What it needs from a cut backup it finds in the vault.

### What a FAILED line can say

| Reason | What to do |
|---|---|
| `No space left on device`, `Disk quota exceeded`, `database or disk is full`; `copying <file> into the vault failed: <error>` (the copy could not be written; the error says why) | See "A full disk"; of another error, look at the vault's disk. |
| `<path> … filesystem not ready …`, `<mount point> is not mounted …`, a disk of a pool | See "When a job waits for a disk" and "The disks of a pool". |
| `the monitored filesystem changed under <folder>` | The monitored folder was unmounted, or something mounted over it, while a backup ran. Mount it again now. Where `/etc/fstab` does not name the disk and cell 4 says `N/A`, the next attempt, a minute later, takes the bare folder for it and makes a version with everything deleted (the older ones keep it): see "Name the disks in /etc/fstab". |
| `<path> leads to <folder>, which is, holds or lies in the job's own folder in the vault` | A backup would go into itself: a link stands where a lost folder was, or the row's folder holds its vault, also where the skip list leaves it out ([more][own-folder-link]). Remove the link alone (`rm <link>`), and restore the folder: `reverberator restore --job <name> --in-place <folder>`. Or put the row right and restart. |
| `another process holds the vault database …`, `… has a version that this reverberator did not make …: another one backs up into it` | Two daemons back up into one vault. Stop one: two at once are not safe. |
| `database is locked` | On a share: mount it with `nobrl`. |
| `cannot write <entry> anew: …`, `a disk of the pool refused the name of <entry> …` | See "Names that one disk of the pool cannot store"; off a pool, "NTFS". |
| `… File name too long …` | See "Long paths". |
| `the vault refuses a rename across its disks: [Errno 18] Invalid cross-device link …`, `a disk of the pool left part of <folder> behind …` | A setting of the vault's pool was changed, or a disk went read-only, during the backup. The next attempt waits for it. See "What to set on a pool". |
| `<path> cannot be watched: fs.inotify.max_user_watches of this host is met (as root on the host: sysctl -w …)`, or `… (fs.inotify.max_user_instances is met, …)` | The monitored folder itself got no watch. Run the command of the line, or raise `fs.inotify.max_user_instances` the same way; the next attempt goes on. |
| `the disk that holds <path> cannot be told` | Cell 4 names no disk yet, and the monitored folder cannot be entered now: an automounter's share that does not come, say. Look at that share or disk; the next attempt asks again. (Or the kernel's mount table could not be read.) |
| `cannot look at <path> in the version: …`, `cannot list the vault <folder>: <error>` | The vault's disk cannot read that path. On a pool see "A failing disk of the vault's pool"; `Permission denied`: "A daemon that is not root's". |
| `removing <path> from the version failed: <error>` | The entry cannot be removed from the new version (an immutable file, say). The job makes no version until it can be. |
| `the job vault's path is too long for SQLite: …` | The real path of the job's folder in the vault may have 474 bytes. The line says how many to take off. A link does not help: move the vault, or rename a folder above it, put the new path into cell 3 and restart. `history` and `restore` still show the versions ([more][sqlite-path]). |
| `the vault database <path> was damaged (…) and is started over …` | Nothing to do: the next attempt reads the vault again. |
| `cannot ask the filesystem of <vault> whether it takes a name of <n> bytes: <error>` | A test file in the staging folder could not be made: look at the vault's disk. |
| `cannot write the record of <folder>'s own metadata on <version folder> …`, `cannot read the record of …`, `cannot read <folder>'s own metadata: …` | The record of the monitored folder itself (see "The files in a vault"). The next attempt goes on with it. |
| `<link> forwards to <entry>, which is not there …` | If a disk is missing, list or mount it. If the entry was removed by hand, remove that link and the backups go on. |
| `cannot make the tree <folder> ready for its roll-forward: …` | The next attempt goes on; never remove that folder. With `[Errno 2] No such file or directory: '<link>'` a link lost its text (an f2fs fault, left by an old release): remove that link alone, as the line says ([more][no-text]). With `File name too long` each attempt after it fails the same way: see "Long paths". |
| a refusal of the vault | See "A vault that the daemon refuses". |

### A full disk

- A backup that finds no room fails, and gives back what it had copied. The next try, a minute later, first lets the oldest versions go where the vault would pass a limit with what it is about to copy, down to the newest one, and so does each backup after it, until the daemon is started again. Where no limit is passed nothing is removed. **What goes is gone for good,** also where the backup then fails again, as with a file that this disk has no room for: take it out before that try, or stop reverberator. For a backup larger than the vault's whole disk nothing goes: it fails until the file is out. Where it would fit all the same, as the vault compresses or shares blocks with the folder: leave it out by the skip list and lower a limit, and let it in again once a backup has removed the versions.
- Where that is not enough, make room: free other room, leave folders out, or lower a limit, which removes versions; then restart. After the restart the first try can fail once more; the one after it goes by the lowered limit. **Never delete a version by hand.**
- A backup that is about to move something and to copy more than is free lets old versions go first in the same way. Files that were renamed over one another (`dump` to `dump.1`) as the disk filled up can need room for all of them whole: free that room and restart, rather than lower a limit, which removes versions for good and can still fail ([more][rotation]).
- Where the disk is full just as a backup ends, and no limit lets an old version go, the job stands until some 30 KiB, and up to about 6% of the vault database's size, are free (some 6 MiB for 800,000 entries), and 100 to 200 bytes for each file that the backup added (up to 200 MB for a million). No version is lost, and it goes on by itself ([more][full-disk]).
- Keep the limits of all jobs on a disk well below its size, together.

### A vault that the daemon refuses

Where the vault's folders do not fit together, the daemon backs nothing up and **removes nothing**. The `FAILED:` line names what is wrong and each step, with full paths; `history` and `restore` repeat it. Then the next attempt goes on, or names what is next.

- **Go by the line,** not by the dates of the folders. Do its steps in its order.
- On a mergerfs pool its first step is to list every disk of the pool. Mostly that is all.
- Nothing is deleted: "move out of the job vault" means to a place outside `<Vault Path>/<job name>` where you keep it.
- An empty change list keeps a version whose list was lost. `history` then shows of it only what its folders tell.
- After a repair by hand the commands go on repeating the refusal until the daemon has looked again: at its next attempt, an hour at most, or at a restart ([more][refusal]).

| The line says | What it is, and the way out |
|---|---|
| `versions are missing in <vault> between the committed versions <a> and <b>` | A version was deleted, or its disk is out. Put it back. If it is gone, move the versions below the gap out: they read their unchanged files through it. |
| `two version folders in <vault> are numbered <n>`, or `two or more …` | On a pool: a disk that was out came back, and that version was made twice. Move the folders that the line names out, all at once. The one that stays is the one that the version before leads to. |
| `<list> … names no folder there, and is not below the oldest committed version` | Put the version's folder back if it was moved; if it is gone for good, move the list out. |
| `the version folder <name> … has <n> change lists` | Leave the one with the version's rows, and move the others out. |
| `<name> … is named after <version>, … but is not read as one` or `cannot be read as its change list` | A list under a changed name (`…nsv~`): give it its name back. A note of yours: move it out. |
| `<name> … has a version folder's name but is a link` | Put the folder itself back, or move the link out. |
| `<version> in <vault> has no change list, and neither the vault database nor current_version says it is a backup cut off` | The line gives the step for what it found: make an empty list, where the log has `Created new backup at <folder>` or `Placing the change list of <version>`; or else move the folder out (the versions before then read short wherever they led into it). Off a pool, for a backup that you know was cut: `ln -sfn <the version before> <vault>/current_version`, and the next attempt finishes it; where V0 stands alone, move it out, and the next backup makes it again. |
| `a backup by reverberator 0.56.0 or older was cut in <vault>: …` | This release cannot finish that backup; 0.56.11 can. Run it once: stop the service, `git checkout v0.56.11` in the program's folder, and run `.venv/bin/python reverberator.py <rule file>` there, with every disk of a pool listed, until the job backs up. (Where it refuses the vault too, do the step of its line.) Then stop it, `git checkout main` and start the service. |
| `<versions> in <vault> have no change list, and only one can be a backup cut off`; of one folder `<version> in <vault> has no change list, and its number is not that of a backup cut off` | Make the empty lists and move out the folders that the line names. |
| `the manifest of <vault> records <version> as committed, but its change list is not at its name` | Its change list is gone: put it back if it was moved, or else make the empty file that the line names. |
| `the manifest of <vault> records <version> as committed, but its folder does not show` | Put the folder back if it was moved. If it is gone for good, move out what the line names, the vault database last. The versions that led into it read short. |
| `no change list: <vault> holds version folders but no change list, and its vault database is not there` | List or mount every disk. Else move the private folders and the version folders out, and restart: the job begins anew. |
| `no vault database on a pool: …` | Every disk listed: make an empty file at the database's path. |
| `no version folder on a pool: …` | Every disk listed, and the versions really gone: move the database aside, and make an empty file in its place. |
| `change lists with no version folder on a pool: …` | Every disk listed: move the change lists out, and restart. |
| `the vault <path> is not there, though this daemon found versions in it`, or `shows no committed version, though …` | Mount its disk. If the versions were removed on purpose, restart. |
| `<vault>/current_version is no link …` | Something else has that name: move it away. |
| `not on design R: …`, `conversion from 0.54 not ended: …` | A vault of release 0.54. See "Updating from an older release". |

These states need a person mostly after a disk of a pool was out when the daemon first looked, or a version was removed by hand ([on a pool][lost-manifest], [a disk that was out][first-look], [part of a folder out][cut-part-out]).

### Other lines in the log

| Line | Meaning |
|---|---|
| `<n> entries of <version>, <the first> the first, are gone from <vault>` | Files were taken out of the newest version by hand, or lay on a disk that is out. The next backup copies them again; that version and older ones lack them ([more][taken-out]). |
| `<path> cannot be read (<error>), so whether <version> still holds its files cannot be told` | Make that folder of the vault readable, and restart. |
| `Placing the change list of <version> from <folder>: …` | A cut backup is finished. Where it adds `private folders hold <n> whole lists of it`, that version may mix two backups. |
| `No change list of <version> waits at the name that its rows give: <list> takes that name, …` | The same. `history` can leave out some of what changed in that version; its files are right. |
| `The vault holds <n> versions (limit <limit>): removing the oldest version`, or a size; `With this backup the vault would hold …` | A limit is kept: after a backup; before one once the disk was full, or that moves something and needs more than is free. |
| `The backup is made, but keeping the limits after it failed, and the next backup tries again: <error>` | Look at the vault's disk. The new version is whole. |
| `Removing <vault>/current_version: it names <version>, and <vault> holds no version` | The vault was emptied, and begins anew. |
| `Keeping <entry>: it is not read, as <version> has its own change list` | A copy or a note beside the versions. It stops nothing. |
| `Removing unfinished <what>: <path>` | What a cut backup left. Nothing to do. |
| `<vault> can be entered by other users of this machine: …`, `another user can change <folder>, on the way to <vault>` | See "Who can read a vault". |
| `On a network share: …`, `Files with more than one name (hard links) in …` | See "Changes that are seen late". |
| `Reused <n> files, …`, `Not renaming …`, `Not tracking …` | See "Moves, renames and swaps". |
| `Leaving <path>: a folder, another row's entry, is in its place in the version` | Nothing to do. |
| `Raised fs.inotify.<name> to <n>, as it was met` | One of the kernel's inotify limits was met, and root's daemon doubled it, until the machine restarts. Nothing to do. |
| `The limit fs.inotify.<name> of this host is met and cannot be raised from here (<error>): …` | Run the command of the line as root on the host. To keep it over a restart of the machine, write the line `fs.inotify.<name>=<n>` into `/etc/sysctl.d/60-inotify.conf`. |
| `<n> stopped commands still running, no longer waiting for them: …` | A `cp` hangs on a disk that does not answer: look at the disk of the file that the line names. |
| `Error scanning <folder>: [Errno 2] …` | A folder was deleted and made again while it was read. Nothing is lost; it is watched again at the next backup ([more][made-again]). |
| `Copying <path>, moved from <path>: a watch of the move is not settled` | Nothing to do. |

### Exit codes of the daemon

| Code | |
|---|---|
| 0 | Stopped by a signal (SIGTERM, SIGINT). |
| 1 | An error; or a daemon already runs with the same rule file. |
| 2 | No rule file given, and none at the standard place. |
| 3 | Every job is `STOPPED`, or the rule file is missing or holds no job. |

`reverberator.service` has `RestartPreventExitStatus=3`, as a restart would only stop again. Keep that line in a unit file of your own.

### A daemon that is not root's

Run reverberator as root, as its unit does. Another user can read less, can give no owner, cannot raise the kernel's limits on watches, and gets stuck on folders that shut out their owner ([more][not-root]): a monitored folder of mode 0644, 000 or 555 is kept so in the version, and the daemon cannot go into its own copy. The job then fails each time with `Permission denied`, also after the folder is opened again.

Way out: open the monitored folder (`chmod 755 d`). Then run one attempt as root; or, as that user, open the copy that the line names: `chmod u+rwx <version folder>/d` (that older version then holds this mode, not the real one; not for a folder of mode 555: that takes the attempt as root).

## The commands

`reverberator status`, `history` and `restore` read the rule file and the vaults. They never write into a vault, its database or the rule file. Each has a `--help`.

- Run them as the user that the daemon runs as, usually root. Others get one line and exit 1 (`The daemon's status records cannot be read: …; it is closed to this user and open to root`): the daemon's records and the vaults are closed to them.
- They take the rule file that the daemon recorded, also when it no longer runs. `--rule PATH` names another. On a machine that has the vault alone, a file with any first line and a line with a job's first three cells is enough.
- `/run/reverberator` is the state folder, with a status file for each job and the locks. To use another one, set `REVERB_STATE_DIR` for the daemon and the commands alike (`--state_dir` for a command): a folder that only the daemon's user can write in.

### The daemon's own options

`reverberator [options] [RULE_PATH]`. Without a path it takes `/etc/reverberator/reverb_rule.tsv`. `--help` lists the options; these matter most:

| Option | |
|---|---|
| `--threads N` | How many `cp` commands **each job** runs at once: `N`; `-N` is N for each core (`-2` by default); 0 is no limit. Four jobs with `--threads 6` make up to 24. A job whose disk is slow holds up no other job. One `cp` gets up to 64 files or 16 MiB. |
| `--log_dir`, `--no_log`, `--log_delete_years` | See "Where to look". |
| `--journal` | Does nothing any more, but for a line in the log that says so. |
| `--drop-sample-rule RULE_PATH` | Writes a sample rule file and ends. |

A second daemon on the same rule file ends with exit 1. One that was told to stop counts as running until it has ended: a script that restarts it waits for that.

The unit sets `MALLOC_ARENA_MAX=2`, which keeps the idle daemon near 35 MB.

### status

`reverberator status [--rule PATH] [--state_dir DIR] [--json]` shows a block for each job: its state with the reason, its last backup, the versions kept with their limit, and the size with its limit.

- The states are `starting`, `running`, `waiting`, `retrying`, `stopped`, and `unknown` for a job that has not run yet. `last known:` stands before the state when the daemon does not run, as after a kill.
- While a first backup is made it says since when. Cut short, that one begins again from nothing.
- `the rule file was changed since the daemon read it`: the limits and jobs shown are those of the file as it is now; they count after a restart.
- It looks at no monitored folder, so a disk or a server that does not answer holds nothing up.
- `vault not mounted` also stands there while the Vault Path is empty; `vault not readable`, with the error, where the disk gives one or this user may not read it.

### status --json

One JSON object on one line, made from the same data as the text, with the same exit code. Times are seconds since 1970; names are escaped as in the text; the jobs come in the order of the rule file.

```
{"daemon": {"alive", "pid", "version", "started_at", "rule_path", "rule_changed"},
 "jobs": [{"job", "state", "phrase", "last_known", "detail", "failures", "retry_at", "since", "last_backup", "last_version",
           "oldest_backup", "oldest_version", "first_backup_since", "versions", "keep",
           "vault": {"path", "mounted", "error", "size", "size_limit", "inodes", "inode_limit"}}]}
```

| Field | |
|---|---|
| `alive` | Whether the daemon runs. `pid`, `version` (a text) and `started_at` are those of its last run, null where there is no record. |
| `rule_changed` | Whether the rule file was changed since the daemon read it; null where that is not known. |
| `state`, `detail`, `phrase` | The state, its reason, and both as the text shows them. |
| `last_known` | True where the state is only the last known one. |
| `failures`, `retry_at`, `since` | Failed attempts in a row; when the next one is; since when the state holds. |
| `last_backup`, `last_version`, `oldest_backup`, `oldest_version` | Time (when the backup ended) and number of the newest and the oldest version; null with no version. |
| `first_backup_since` | When the first backup was begun, while it is being made. |
| `versions`, `keep` | How many versions there are, and the limit; 0 is none. |
| `mounted` | False where the Vault Path is missing or empty. |
| `size`, `inodes` and their limits | 0 is no limit; null where the vault is not mounted or has no job folder. |
| `error` | Why the vault could not be read; `mounted` and `versions` are then null. |

A job with no usable name has `vault` null.

### history

`reverberator history [--job NAME] [--files] PATH` shows when a file or folder changed in the versions that the vault still keeps, newest first. The path need not exist any more.

- The path is one below a job's monitored folder. `--job NAME` asks one job, and the path is then taken from its folder. Where a path lies in the folders of two jobs, the closest one answers, and the other is named.
- A line of a file has the version, the time, what happened (`created`, `modified`, `attributes changed`, `moved from …`, `moved to …`, `deleted`) and the size. A line of a folder counts what changed below it; `--files` lists the paths.
- The time is when that backup ended. `(begun <time>)` follows where it began more than a minute before.
- The oldest version is shown as `oldest kept copy`, not as a change.
- `cannot be read in the vault: <error>` stands in the line of a version whose copy cannot be read, and the exit code is 1. So it is with `Warning: what V<n> holds of <path> cannot be read: <error>`, where a disk of the vault's pool cannot tell. `held; what the version before it holds cannot be read` is the version right after it.
- `what changed, if anything, cannot be told`: that version's change list is empty, cannot be read, or names the files under another path. A restore from that version works.
- `<path> was never backed up` comes only while V0 is still kept. Else it says that no kept version holds the path, with the oldest one's time, and the skip pattern that fits.
- A path that goes through a link inside the monitored folder is in no version, which holds the link: it names where the link leads.
- `The vault <path> is not there (is its disk mounted?)`: exit 1.
- Of a vault that was copied without its times (`cp -r`) the oldest version can show the time of the copy ([more][copied-vault]).
- When one backup held a folder's move and a file's move through a name that it overwrote, `history` can name a place that the file only passed through ([more][passed-through]). A `touch` of the monitored folder itself just before a backup can be kept with no line ([more][top-touch]).

### After a job's path was changed

A version that was made before cell 2 was edited is read by the path of then, and its line in `history` ends with that name: `(as /srv/sub)`. After a change from `/srv` to `/srv/data`, what was `/srv/data/sub` then is asked for as `--job NAME data/sub`; after the reverse, as `--job NAME sub`. A version made before 0.56.5 names no path and is read by today's: `history` can list another folder's changes, and **a restore can give another folder's files**, not always with a line ([more][other-path]).

### restore: which version

`reverberator restore [--job NAME] [--version N | --at TIME] [--in-place] [--threads N] [--yes] [--accept] PATH [DEST]` copies a file, a folder, or a job's whole folder out of one version.

- `--version 7` (or `V7`) takes that one.
- `--at TIME` takes the newest version whose backup had ended by then. Forms: `YYYY-MM-DD HH:MM[:SS]` in local time (`HH:MM` is the end of that minute), `YYYY-MM-DD` alone is **the start of that day**, or the time in a version folder's name, which means that version. It says so where a newer version from before that time does not hold the path.
- With neither it lists the versions where the path differs, and asks; where only one differs, it takes that one with no question. Without a terminal that is an error.
- What a restore gives back has its mode, owner, times and extended attributes; your symlinks come back as symlinks. See "Changes of mode, owner, times and attributes" for which ones.
- `--threads N` is how many copies run at once (4).
- A failure is printed as it happens; the rest is restored; the end repeats the first 20 and the exit code is 1. Questions, warnings and failures go to stderr.
- Of a version made under another path of the job it says whose files it gives, and the command for those that you typed.

### restore: where to

- **Into a folder:** `restore /a/b/proj /tmp/out` makes `/tmp/out/proj`. `/tmp/out` has to be there and `/tmp/out/proj` not.
- **In place:** `--in-place` first moves what is there to `<name>.before-restore-<time>` beside it. Nothing is overwritten. The job backs that up too, but for what its skip list leaves out; `*.before-restore-*` in the list leaves it out whole ([one exception][long-aside]).
- A destination in a vault is refused. So is a restore in place of a folder that holds a vault.
- **No other user may be able to change a folder on the way,** from `/` down, as they could lead the copies elsewhere. A sticky folder, as `/tmp`, is fine, but not on a pool. So a restore in place is refused below a folder that another user owns or can write in (a home folder, a web server's data). Restore into a folder of root's that this user can enter, and let the user copy it home: `runuser -u <user> -- cp -a <folder> <place>`.
- A link on the way is followed only where no other user can change it. Else give the folder by its real path.
- A default access list on the folder that you restore into is taken on by what is restored. Where you do not want that, note it (`getfacl`) and run `setfacl -k <folder>` first ([more][default-acl]).
- Names in a command that is printed can be pasted into bash, whatever characters they hold.

### restore: a whole job

`reverberator restore <the job's path> <folder>` makes a folder with everything. `--in-place` brings it back to where it was:

1. Stop reverberator. Mount the new disk.
2. Make the monitored folder, empty and yours (root's). An empty `lost+found` may stay. On a pool it has to be empty on each disk.
3. Run `reverberator restore --in-place <the job's path>`. It shows which filesystem that is, how much is free and how much the version takes, and asks `Continue? [y/N]` (`--yes` answers it; needed where there is no terminal). **Look at the mount point that it shows:** with the disk not mounted, that is the disk below. It refuses where less is free than the version takes, and so a folder on a filesystem that does not say how full it is (some FUSE ones): restore into a folder there.
4. Write `auto` into cell 4 where it names the old disk, and start reverberator.

- With the daemon running, the job backs the restore up as one large change.
- If the daemon ran on the empty disk, it made a version with everything deleted: pick one from before it.
- The top folder gets the owner, mode and times that the version keeps for it. Where it keeps none (a share), or for a user other than root, it gets the version folder's owner and times and mode 0700, with a warning: set them yourself.

### A restore that was stopped or failed

A folder restore puts a marker file, `.reverberator-restore`, at the top of its output. Until it is done, the output is private (0700) and its folders are root's.

- **Run the same command again,** and it goes on: what is there and right stays, the rest is copied, over changes made by hand too. It takes the version of the marker, if you name none. (With `--at` that took an older version run it without `--at`.)
- **`--accept`** ends it as it is: nothing more is copied, each folder gets its owner, mode and times, and the marker goes.
- After Ctrl-C it first writes out to the disk what it has restored, which can take a while.
- After a kill or a power cut, or a disk's error, the next run copies everything again, and `--accept` is refused until one run has finished ([more][killed-restore]).
- A stop while the folders get their owners: finish it with `--accept`, as it says.
- A failure that no run can mend is named, and the restore ends with exit 1: an entry that the target's filesystem cannot hold (a link, a FIFO or a device node on FAT or a share; a name or a link text too long for it; on ntfs3 a link text with a backslash), a name that something else took meanwhile, or the second of two names that differ in case alone on FAT, exFAT or a Windows share ([more][restore-case]). Restore that entry alone into another folder.
- A folder of the vault that cannot be listed is a `FAILED` line. What lies below it keeps the owner that the restore gave it: restore that folder again into another one.
- Only one run at a time: a second one is refused, but not from another machine into a folder on NFS ([more][nfs-restores]).
- A folder of yours named `.reverberator-restore` at the top of what is restored is not restored: restore it alone.
- A file (not a folder) whose restore was killed leaves a hidden `.<32 hex digits>.reverberator-partial` beside the target: remove it by hand ([more][partial]).
- A run that was killed in the first or last moment is not picked up: the next one says that the target exists. Remove what it left, or restore into another folder.

### A restore that is refused

A refusal changes nothing (but one that comes once a folder was moved aside: it says where that is now) and says what to do. The exit code is 1 mostly where a disk or a pool is not as it has to be, and 2 where the command cannot be done as it was given: another folder or version is wanted, the root is not empty or too small, or another restore is in the way. Do what the line says and run the same command again; or restore into a folder elsewhere, which is asked little of this.

| The line | What it is about |
|---|---|
| `Not restoring to <target>: <mount point> is not mounted (/etc/fstab names it)` | The files would be hidden once it is mounted. Mount it; or take its line out of `/etc/fstab`, if that disk is gone for good. |
| `Not restoring to <target>: mergerfs pool <pool> lists <disks>, where no disk is mounted` | As above. If a disk has died, paste the `setfattr` command of the line: it takes the disk out of the pool until the pool is mounted again. If the disk comes back, what it holds of the target shows beside the restored files: move that away first. A folder of the root filesystem that the pool lists on purpose, and an unmounted disk listed `RO` or `NC`, are refused too: take them out so for the time of the restore. |
| `Not restoring to <target>: the disks of mergerfs pool <pool> cannot be listed` | Run it again when the pool answers. A bind mount of a pool's folder lists none: give the folder's own path in the pool. |
| `Not restoring into <folder>: another user can change <folder>`, or `<folder> is under a mount of uid <uid>'s` | Pick another folder, or close that one: `chown`, or `chmod go-w`. On a pool this counts for each disk. On a disk that keeps no modes (exFAT, NTFS open to all) mount it with another `umask`. An sshfs with `allow_other` needs `default_permissions` too, and CIFS no `noperm`. |
| `… the link <link> is another user's, or lies in a folder another user can change` | Give the folder by its real path, which the line names, once you have looked that it is the one you mean. So too for `<path> goes through more than 40 links, or a loop`. |
| `<target> is on mergerfs pool <pool>, where moving it aside could leave part of it behind` | In place only. Put the pool right as the line says, or restore into a folder. |
| `Not restoring in place: <mount point> is mounted inside <target>` | Restore into a folder; or unmount it, where `/etc/fstab` does not name it. |
| `<part>, what <target> is on a disk of its pool, holds something …: not restoring over it` | On one disk of the pool there are files at the target's place. Move them away there, but for `.reverberator-restore`. |
| `<part>, what <target> is on a disk of its pool, <what is wrong>: not restoring into it` | Another user's folder, or a link, at the target's place on one disk. Move it away there. |
| `<part>, part of the unfinished restore at <target>, is on a disk that takes no change now` | Make the disk writable. If it is gone for good, paste the `setfattr` command of the line; where it gives none, restore into another folder. |
| `Not restoring into <target>: other users can write to <place>, and its disk takes no other mode now` | Let the disk be written and run `chmod go-w` there, or mount it with another `umask`; then move away what the folder holds. |
| `Not restoring the whole job into <root>: … has <free> free, less than the <size> that V<n> takes` | Is the right disk mounted there? |
| `<root> is not empty: …`, `<root> belongs to uid <uid>: …` | A whole job goes in place only into an empty folder of yours. |
| `<target>: another run of this restore, or another program, holds a lock on it` | `lslocks` names the program. |
| `<target> holds the unfinished restore of job <job>, path <path>, version <version>` | Finish that one with its own command, or move the folder away. |
| `Not restoring: this restore was asked about <target>, and <other target> would be written now` | A link on the way was changed. Look at it, and run the command again. |

A container's root is root here too, unless its user numbers are mapped. Stop a container before you restore into its volume, give no destination that lies in a volume, and give a job the folder that holds the volumes, not one inside a volume.

### Warnings of a restore

They change no exit code.

| `Warning: …` or `WARNING <path>: …` | |
|---|---|
| `<place> is on a disk the pool lists no more: once it is listed again, it shows beside what is restored, or in place of it` | Move it away on that disk before you list it again. |
| `<folder>, which mergerfs pool <pool> lists, is not there` | A pool over folders with a disk out. Leave that disk out until the restore is over; then move away on it what it holds of the target, before it is back in the pool. |
| `whether a disk of mergerfs pool <pool> still holds a copy of <target> cannot be told`, `<disk> … does not answer` | Look at the target's place on that disk once it answers; detach a dead one with `umount -l`. |
| `/etc/fstab cannot be read` | Look yourself whether the target's disk is mounted. |
| `V<n> goes within the next two backups, and what a restore in place changes is backed up` | Beside a running daemon each piece that you restore in place makes a version, so with a small Keep N versions the version you restore from can go. Stop reverberator until you have it all. A size limit can take it too, with no such line. |
| `restored without all of its metadata: <error>` | An owner, a mode, a time or an access list could not be set. |
| `could not sync <place>: <error>` | What was restored there may not be on the disk yet ([more][not-synced]). |
| `<path> … gets the version folder's own owner and times, and is closed to other users (mode 0700)` | See "restore: a whole job". |

- An extended attribute that the target refuses is left out with no line. Where the target takes no access lists, the group and others get no more than the list gave them.
- A file of mode 0444, restored onto a pool with a Windows share among its disks, comes out hidden and writable ([more][read-only-share]).

### What stops a running restore

A restore looks at its folder, and at each disk of its pool, before each 1,000 copies and as it ends. It fails rather than say done of files that may be out of view. **So mount and unmount nothing at or below a target, or at its pool's disks, while a restore runs**; what comes and goes between two looks is not seen ([a disk][disk-joins], [a mount][mount-over]). The end says which command to run once the disk is right.

| The line | What to do |
|---|---|
| `the filesystem holding <folder> changed while the restore ran`, `<folder> could not be looked at while the restore ran` | Mount it again, then run the same restore again. |
| `the disk <disk> was unmounted, or another mounted at it …`, `the disk <disk> left the pool while the restore ran`, `… joined the pool while the restore ran` | Have the pool as it is to be, and run it again. |
| `the disks of pool <pool> could not be listed while the restore ran` | Run it again when the pool answers. |
| `the disk <disk> has turned read-only since the restore began`, `the disk <disk> reported a write error` | Put the disk right, mount the pool again (mergerfs keeps such a disk as `RO`), and run it again; or take the disk out of the pool. Where the line ends `the files restored are on disk, but their folders' owners, modes and times … may not be`, no new run is needed: look at those folders. |
| `cannot write its marker and make it durable`, `the disk <disk> could not be opened to write the restore out to it` | The same. |
| `No space left on device`, `Disk quota exceeded` | Stops nothing: each entry with no room is a `FAILED` line. Make room and run it again. |
| `gone from where the restore made it, with what was restored in it`, `something else is in its place` | Restore that folder again into another one. |
| `.reverberator-restore was not found in <target> as the restore was to remove it` | If the target was unmounted: mount it and run it with `--accept`. If the marker was removed: move the target aside and restore again. |
| `<target> appeared while restoring; left untouched` | Run it again to move that aside too. |

For a single file: move what was restored away and restore it again. `Nothing was restored` says that there is nothing to move.

### restore beside a running daemon

- While a restore copies, the job makes no backup; its changes wait, `status` says `a restore of <job> is copying`, and the log `Waiting for a restore of <job> to finish before backing up`. A restore waits for a backup that runs or waits (`Waiting for reverberator to finish a backup of <job>`).
- While `history` runs or a restore is open, also at its question or in a pager, no old version is removed. The vault can pass its limits so long.
- The locks are files in the state folder (`job-<name>.backup.lock`, `.restore.lock`, `.writing.lock`, `.history.lock`), and go when the program ends.

### When the vault may be incomplete

`history` and `restore` run while a part of the vault is out of sight, and warn on stderr: `Warning: <why>: <vault> may be incomplete`. They exit 1 then, whatever they show (a `restore` that finds no version of the path to give: 2).

| `<why>` | |
|---|---|
| a disk of the vault's pool is missing, has failed, cannot be read, is out of the pool's list, or is read-only and holds part of the job's folder | See "The disks of a pool". |
| `the pool did not show <path on the disk>`, `a disk of its pool cannot list it` | See "A failing disk of the vault's pool". |
| `a backup was cut while it handed over V<n>`, `a backup of V<n> was cut once its change list was whole`, `a prune of V<n> was cut after its rename`, `the vault database names V<n>, whose change list is not in place` | The daemon finishes it at its next start or attempt. Until then that version, and older ones that lead into it, can read short. |
| `the daemon's last refusal of the vault, at <time>: …` | See "A vault that the daemon refuses". |

- A folder restore then keeps its marker: run the same command again once that is right. A single file is there in full. After a run with `--accept`, or once that version was removed for a limit, there is nothing to go on with: restore into another folder.
- Give that second run the version's number (`--version N`), as `--at` can pick another one by then.
- A path whose copies are all on a missing disk reads as never backed up.
- `--at` can pick an older version while a disk cannot list a folder: name the version ([more][at-while-out]).
- A disk that was out before the daemon first looked is not warned of ([more][first-look]).
- The commands judge no vault themselves: of one that was changed by hand since the daemon last looked they say nothing ([more][refusal]).

### Exit codes of the commands

| Code | `status`, `history`, `restore` |
|---|---|
| 0 | Everything asked for was shown or restored. `history` of a path that no version holds is 0 too. |
| 1 | Something failed, or the vault may be incomplete. A restore refused for a disk or a pool, mostly. |
| 2 | Wrong use: a path in no job, no version chosen without a terminal, a time in a wrong form, a destination that is refused, no rule file, `--accept` with no unfinished restore; a `restore` of a path that no kept version holds, or that the version or time asked for does not. |

## The vault by hand

### Looking at versions and copying them out

- `ls`, `cat` and `cp` of a file work in every version. `find` and `du` need `-L` to go into an unchanged folder.
- `cp -a` and `rsync -a` copy a forward link as a link, which leads nowhere elsewhere. `cp -aL` follows it, and your own symlinks too.
- One command copies a whole version as it was, your own links kept as links:

  ```sh
  rsync -a --copy-unsafe-links <vault>/<job>/V7--<time>/ <folder>/
  ```

  Write both slashes at the end. A link of yours that leads out of the version comes as what it points to; a dead one is left out, with exit 23.
- While a backup runs, `current_version` can hold links too. That command copies it right.
- More than 40 versions back Linux follows no more links (`too many levels of symbolic links`; about 20 while Docker changes mounts). `restore` and `history` do ([more][forty]).
- Copy out what you want to work on. What is written in the vault, or through a link into it, changes the backup, in each version that takes the file from there.
- A vault that lies in the monitored folder comes out of a version with `./` before its links ([more][vault-inside-copy]).

### Emptying a vault to begin again

Stop reverberator, remove or move away everything in the job's folder, dot files too, and start it: the next backup is V0. With the versions alone removed while the daemon runs, it refuses the vault until a restart. On a pool with a vault database left, it refuses until you follow its line.

### Who can read a vault

- The folder of a new job's vault, and a new log folder (`/var/log/reverberator_log`), are made for root alone (0700). One that is there keeps its mode.
- Who can get into a vault can read the name and size of each file in it, from the change lists ([more][lists-readable]). The log names files too.
- Each start warns of a vault that others can get into, with the command that closes it (`chmod 700 <vault>/<job>`), and of a folder on the way that another user can change: move the vault below folders that are root's ([more][vault-open]). Then end the other users' sessions once: a program that is in the folder stays in.
- Where `chmod` changes nothing (ntfs-3g without `-o permissions`, a Windows share, an NFS export that squashes root), mount the disk with options that keep others out (`umask`, `dmask`, `dir_mode`, no other user's `uid=`), or below a folder that only root can enter.
- To let others browse: `chmod 755` on the job's folder in the vault, or on the log folder for a log reader that is not root.
- The vault database is root's alone (0600), where the filesystem keeps modes. Names of deleted files can stay in it after the versions that held them are pruned.

### The clock

Versions are named by the clock, and `--at` goes by it, so the daemon should start once the clock is set. The unit starts after `time-sync.target`, which waits only where the time daemon's own wait unit is enabled (`systemd-time-wait-sync.service`, `chrony-wait.service`). With chrony and none enabled, remove the `#` before `ExecStartPre` and `TimeoutStartSec` in the unit; the start then waits up to 5 minutes.

## Updating, and going back to an older release

To update: `git pull` in the program's folder, `.venv/bin/pip install .`, `systemctl restart reverberator`. Copy `firewatcher/reverberator.regex` again where you use it.

### Updating from an older release

Every row counts that names the release you come from, or a newer one.

| From | Before or after the update |
|---|---|
| 0.56.11 or older | This release needs a newer tee-logger, 6.55 or later: run `.venv/bin/pip install .` before the restart. With 6.46 or older the daemon can stand still at midnight. |
| 0.56.11 or older | Old versions go after a backup now, no longer before it, so the vault's disk needs room for one version more than the limits say. Where it has none, one backup fails, and the next try lets old versions go first ("A full disk"). |
| 0.56.11 or older | A file or folder whose path below the monitored folder is longer than 3,526 bytes is backed up no more. What the vault holds of it stays as it is, also when it changes; it goes when you delete or move it: see "Long paths". |
| 0.56.11 or older | Files brought from XFS to another filesystem by `rsync -X`, as root, can carry an old access list along as an attribute (`trusted.SGI_ACL_FILE`, of folders also `trusted.SGI_ACL_DEFAULT`). Their copies made by an older release can have that old list, or give it to what you restore onto XFS. `touch` such a file once; of a folder take the attribute off, as root: `setfattr -x <attribute> <folder>`. |
| 0.56.10 or older | A disk that is mounted below a disk of a mergerfs pool (`/mnt/disk1/data/sub`): have it mounted before the first start. One that is out then is not known, and what the vault holds of it can read as deleted, with no line ([more][rare-mounts]). |
| 0.56.8 or older | The first start opens every file once. It can make one version of what older releases missed (attributes, a changed beginning of a file). With Only Sync Attributes off, set it to `True` for that start, or have room for the whole folder once more. |
| 0.56.8 or older | Have a few KB free on the vault's disk: the vault database gets new columns, and with no space at all the job stands until there are some ([more][full-disk]). |
| 0.56.6 or older | **A skip list** reads as git reads it now. Look at a list with a `!` line, with `/**`, or with a tab or blanks at a line's end or start. `logs/**` keeps the folder `logs`; a `!` line keeps nothing in a folder that another line leaves out. A warning names the first entry that goes. |
| 0.56.6 or older | A file that the skip list leaves out no longer holds a backup back. A job with Keep N versions that made one version a day for that reason makes many: write `86400` into cell 5 first. |
| 0.56.6 or older | A size limit in `%` is of the disk that holds the job's own folder. Where that is another, smaller disk than the Vault Path's, write a size first: versions that have gone do not come back. |
| 0.56.6 or older | A row that such a release filled in holds a value in each cell: clear a cell to have it follow the `#_defaults_#` line. It holds the resolved path too: write your link's path in its place to have the link followed. |
| 0.56.6 or older | A signature that is a device path (`/dev/sdb1`), or the list of a pool's disks (`1:2`): set the cell to `auto`. |
| 0.56.6 or older | Another user's mount (sshfs without `allow_other`) that was remembered as an inner disk stays paused while its folder is empty: put a file into the folder, or remove it. |
| 0.56.6 or older | A vault inside the monitored folder has its links copied once more ([more][vault-inside]). |
| 0.56.6 or older | On a pool of f2fs disks, a link that lost its text can stop a job: see "What a FAILED line can say". |
| 0.56.4 or older | A version made then does not name the job's path. See "After a job's path was changed". |
| 0.56.3 or older | The vault's folder and the log folder keep their mode, 0755 mostly. See "Who can read a vault". |
| 0.56.2 or older | A file with holes counts by its length in the versions made then, so the size limit can remove some early ([more][old-sizes]). An unfinished restore begun then does not know its pool's disks ([more][disk-names]). |
| 0.56 or older | On an ntfs3 vault a version can hold names with a backslash: see "NTFS". |
| 0.56 or older | Where a power cut or a kill ended its last backup, this release can refuse the vault: it removes nothing, and says to run 0.56.11 once. See "A vault that the daemon refuses". |
| 0.54 | This release does not read such a vault, nor one whose conversion has not ended. Run reverberator 0.55.9, with every disk of the pool listed, until the job backs up; then this one ([more][conversion]). To run it: stop the service, `git checkout v0.55.9` in the program's folder, and run `.venv/bin/python reverberator.py <rule file>` there (without a `.venv`, the `python3` that ran it before; `pip install .` of 0.55.9 leaves the program out). Once the jobs have backed up, stop it, `git checkout main` and start the service. A vault of one version reads as it is. A copy that was lost before the conversion stays a broken link in its version ([more][broken-link]). |

A version that a release before 0.56.6 (a monitored pool) or 0.56.7 (a vault on a pool) made while a disk could not read a folder can lack what that disk held there. It stays so.

### Going back to an older release

`git checkout v0.56.12` in the program's folder (or another release's tag), `.venv/bin/pip install .`, `systemctl restart reverberator`. Before the next update: `git checkout main`, then `git pull`.

- `pip install .` of 0.56.6 and older leaves the program out: have the unit start `/opt/reverberator/.venv/bin/python /opt/reverberator/reverberator.py` in place of the installed command, and type `status`, `history` and `restore` so too.
- 0.56.6 and older read a duration in cells 5 and 6 (`1h`) as the default, `none` in cell 10 as `5%`, and only `N/A` as "any disk". Write seconds, `0` and `N/A`.
- They know no pool as `mergerfs`: set a cell that holds that word to `auto`.
- 0.56.11 and older cannot name the disk of a nested btrfs subvolume, nor a FUSE filesystem that does not say how full it is: set the cell of such a disk to `auto` before you go back, or the job waits. A vault on such a FUSE filesystem they cannot use at all: each backup fails (`Errno 38`). 0.56.12 can use it, but there a backup of something that was renamed can fail, and its next tries too: restart reverberator, and it is made.

[nfs-times]: limitations.md#a-vault-on-nfs-42-can-lose-the-time-of-each-file
[own-form-link]: limitations.md#a-symlink-like-the-vaults-own-that-a-version-before-0567-holds
[vault-inside]: limitations.md#a-vault-that-lies-in-the-monitored-folder-is-kept-with--before-its-forward-links
[writes-on]: limitations.md#a-program-that-writes-on-into-a-file-whose-name-is-gone-holds-its-jobs-backups-back
[unwatched]: limitations.md#a-folder-that-cannot-be-watched-waits-for-a-later-backup
[hangs]: limitations.md#a-disk-that-hangs-while-a-renamed-folder-gets-its-watches
[twice]: limitations.md#a-file-edited-during-a-full-comparison-is-copied-twice
[moved-in]: limitations.md#a-folder-or-file-moved-into-a-new-folder-is-copied-where-it-cannot-be-linked
[swaps]: limitations.md#some-moves-are-copied-instead-of-renamed
[old-place]: limitations.md#some-moves-are-copied-instead-of-renamed
[outran]: limitations.md#some-moves-are-copied-instead-of-renamed
[out-and-back]: limitations.md#some-moves-are-copied-instead-of-renamed
[ahead]: limitations.md#some-moves-are-copied-instead-of-renamed
[vouched]: limitations.md#a-vouched-chmod-keeps-a-checked-copy-checked
[power-cut]: limitations.md#a-power-cut-right-after-a-backup-hides-its-version-until-the-next-start
[no-hard-link]: limitations.md#on-a-vault-without-hard-links-a-cut-backup-can-cost-an-older-version-a-file
[top-attributes]: limitations.md#a-top-folder-with-more-than-about-29-kib-of-extended-attributes-keeps-them-out-of-its-record
[replaced-by-link]: limitations.md#a-job-whose-monitored-folder-is-replaced-by-a-link-backs-up-what-the-link-leads-to
[vault-in-place]: limitations.md#the-vault-in-the-place-of-the-folder-it-backs-up-or-in-it-by-a-link
[unnamed-pools]: limitations.md#two-mergerfs-pools-without-a-name-are-not-told-apart
[device-path]: limitations.md#a-device-path-as-a-file-system-signature
[one-version]: limitations.md#a-vault-down-to-its-two-newest-versions-can-pass-its-size-limit
[small-blocks]: limitations.md#a-vault-takes-more-of-the-disk-than-its-size-limit-counts
[rotation]: limitations.md#a-backup-that-found-no-room-as-files-were-renamed-over-one-another-can-need-room-for-all-of-them
[attributes-alone]: limitations.md#a-change-of-attributes-alone-makes-a-version-which-takes-a-place-under-keep-n-versions
[rounded]: limitations.md#size-records-rounded-to-2-decimals
[skip-set]: limitations.md#a-set-in-a-skip-list-file-with-a-backslash-a-slash-or-a-class-in-it-is-not-read-as-git-reads-it
[names]: limitations.md#a-name-the-vaults-filesystem-cant-hold-is-left-out
[links]: limitations.md#a-symlink-the-vault-cant-hold-is-left-out
[long-file]: limitations.md#a-file-longer-than-the-vaults-filesystem-takes-is-left-out
[fifo]: limitations.md#a-fifo-a-socket-or-a-device-node-that-the-vaults-filesystem-refuses-is-left-out
[unread-moved]: limitations.md#a-file-that-cannot-be-read-or-a-folder-that-cannot-be-listed-and-was-moved
[unread]: limitations.md#a-changed-file-whose-copy-cannot-be-read-waits-for-its-next-change
[middle]: limitations.md#a-batch-whose-only-changes-are-left-out-can-still-commit-a-version
[long-path]: limitations.md#a-path-the-vault-cant-hold-is-left-out
[old-long-path]: limitations.md#entries-of-older-releases-past-linuxs-limit-on-paths
[attribute-sync]: limitations.md#an-extended-attribute-that-an-attribute-sync-of-a-file-cannot-give-is-left-out-without-a-line
[folder-attributes]: limitations.md#where-the-vault-refuses-an-owner-a-mode-or-an-attribute-each-whole-comparison-can-make-a-version
[outside]: limitations.md#changes-made-outside-the-watched-folder
[mmap]: limitations.md#files-written-through-mmap
[many-names]: limitations.md#a-file-with-more-than-one-name-changed-through-one-of-them
[bind]: limitations.md#a-folder-shown-at-two-places-by-a-bind-mount-is-watched-under-one-name
[lookup]: limitations.md#a-name-its-parent-lists-but-the-kernel-cannot-look-up-drops-out-of-a-batchs-comparison
[removed-stays]: limitations.md#something-removed-can-stay-in-the-new-versions-on-nfs-while-a-program-has-it-open-and-by-another-spelling-than-its-folder-lists
[own-time]: limitations.md#a-change-that-the-kernels-own-time-of-a-file-does-not-show
[rewrite]: limitations.md#a-rewrite-that-keeps-size-and-time-can-be-missed-by-a-whole-comparison
[attribute-start]: limitations.md#an-extended-attribute-that-the-vault-cannot-hold-as-it-is-can-make-a-version-that-changes-nothing-at-a-start
[empty-version]: limitations.md#a-batch-whose-only-changes-are-left-out-can-still-commit-a-version
[top-record]: limitations.md#a-top-folders-record-that-cannot-be-written-twice-in-a-row-makes-a-version-that-changes-nothing
[database]: limitations.md#a-live-databases-files-are-copied-one-at-a-time
[dying]: limitations.md#a-disk-that-is-dying-but-not-yet-failed
[f2fs-status]: limitations.md#kernels-without-f2fss-checkpoint-status
[no-fstab]: limitations.md#vault-disks-mounted-outside-fstab
[by-hand]: limitations.md#a-disk-mounted-by-hand-under-an-unmounted-fstab-mount-point-waits
[idle-failed]: limitations.md#an-idle-job-does-not-wait-for-a-failed-disk-that-holds-its-own-folder-in-the-vault-alone
[pulled-fat]: limitations.md#a-pulled-fat-disk-whose-device-reverberator-may-not-read-or-an-image-file-on-a-pulled-disk-can-read-as-emptied
[rare-mounts]: limitations.md#a-disk-that-is-out-while-its-folder-is-renamed-and-rare-mounts
[hidden-disk]: limitations.md#a-disk-hidden-under-a-disk-that-was-mounted-later
[old-mount-id]: limitations.md#a-disk-on-a-pools-disk-inside-the-monitored-folder-mounted-again-with-its-old-mount-id-can-have-folders-with-no-watch
[snapraid]: limitations.md#a-snapraid-fix-while-reverberator-runs
[keep-paths]: limitations.md#a-vaults-pool-set-to-keep-paths-during-a-backup-can-fail-the-attempt-or-break-the-pool
[hidden-pool]: limitations.md#a-job-can-wait-for-a-pool-that-another-users-mount-hides-or-stands-in-for
[two-pools]: limitations.md#two-pools-out-at-once-are-reported-one-after-the-other
[other-users-pool]: limitations.md#a-mergerfs-pool-that-another-user-mounted-is-not-asked-disk-by-disk
[new-not-listed]: limitations.md#what-one-disk-of-a-mergerfs-pool-does-not-list-at-the-moment-something-is-new-waits-for-the-next-comparison
[setgid]: limitations.md#on-a-mergerfs-pool-a-folder-cloned-to-another-disk-can-lose-setgid
[marker]: limitations.md#a-pools-folder-counts-as-a-disk-only-with-mergerfss-branch-marker
[kernel-68]: limitations.md#kernels-before-68-and-the-pool-check
[first-look]: limitations.md#a-disk-already-out-of-a-pools-list-when-the-daemon-first-looks-is-not-seen
[failing]: limitations.md#what-a-failing-disk-of-a-monitored-pool-can-still-take-out-of-the-new-versions
[vault-disk-unread]: limitations.md#a-disk-of-the-vaults-pool-that-cannot-read-a-folder-stops-the-jobs-backups
[pool-branch]: limitations.md#a-disk-of-a-mergerfs-pool-that-is-a-branch-of-another-pool-is-waited-for-only-where-etcfstab-names-it
[inner-pool-restore]: limitations.md#what-a-restore-onto-a-mergerfs-pool-does-not-ask
[pool-names]: limitations.md#on-a-mergerfs-pool-a-name-is-judged-by-the-pools-limit-and-its-disks-filesystem-types
[held-moved]: limitations.md#a-held-name-moved-to-a-name-the-rules-refuse-is-in-the-newest-version-under-neither-name
[held-name]: limitations.md#on-a-mergerfs-pool-a-name-a-version-holds-that-the-rules-now-refuse-is-kept-as-it-is-except-its-delete-and-its-move-to-a-name-the-rules-accept
[name-limit]: limitations.md#on-a-mergerfs-pool-a-name-is-judged-by-the-pools-limit-and-its-disks-filesystem-types
[ntfs3g-modes]: limitations.md#on-ntfs-3g-mounted-without-permissions-a-mode-or-an-owner-is-not-kept
[device-nodes]: limitations.md#on-an-ntfs3-vault-a-device-node-is-left-out-and-a-node-a-version-already-holds-or-a-monitored-ntfs3-tree-holds-reads-00-after-a-mount
[time-unit]: limitations.md#on-a-vault-on-ntfs-or-a-cifs-share-a-change-inside-one-100-ns-unit-is-not-found
[backslash]: limitations.md#on-an-ntfs3-vault-or-a-pool-with-an-ntfs3-disk-at-its-place-a-name-holding-a-backslash-that-a-version-already-holds-keeps-its-last-copy-and-the-versions-before-read-it-slashed
[cifs-owners]: limitations.md#a-vault-on-a-cifs-share-keeps-no-owners
[samba-short]: limitations.md#a-samba-share-lists-a-few-names-that-windows-reserves-under-short-ones
[distant]: limitations.md#a-first-version-on-a-distant-samba-vault-takes-longer-than-up-to-0567
[on-demand]: limitations.md#a-share-that-systemd-mounts-on-demand-while-its-server-is-off
[case-edge]: limitations.md#two-names-that-differ-in-case-alone-on-a-vault-that-takes-them-for-one
[accents]: limitations.md#two-names-that-differ-in-case-alone-on-a-vault-that-takes-them-for-one
[own-folder-link]: limitations.md#the-vault-in-the-place-of-the-folder-it-backs-up-or-in-it-by-a-link
[sqlite-path]: limitations.md#a-job-vault-path-past-474-bytes-stops-every-backup-at-the-vault-database
[no-text]: limitations.md#f2fs-can-keep-a-symlink-with-no-text
[full-disk]: limitations.md#a-full-vault-disk-can-stop-its-jobs-until-a-person-frees-a-little
[refusal]: limitations.md#history-and-restore-say-nothing-of-a-refusal-the-daemon-has-not-made-yet
[lost-manifest]: limitations.md#a-manifest-lost-after-a-cut-on-a-pool
[cut-part-out]: limitations.md#a-disk-already-out-of-a-pools-list-when-the-daemon-first-looks-is-not-seen
[taken-out]: limitations.md#files-taken-out-of-the-newest-version-by-hand-while-the-daemon-runs-are-told-at-its-next-start
[made-again]: limitations.md#a-folder-deleted-and-made-again-beside-a-run-of-failed-opens-is-taken-as-there
[not-root]: limitations.md#a-daemon-not-run-as-root-cannot-search-its-own-vault-copy-of-a-folder-of-mode-0644-or-000
[copied-vault]: limitations.md#a-vault-copied-without-its-times-shows-its-oldest-kept-version-by-the-time-of-the-copy
[passed-through]: limitations.md#history-can-name-a-place-a-file-only-passed-through
[top-touch]: limitations.md#a-touch-of-the-top-folder-just-before-a-backup-reads-it-is-kept-but-not-named
[other-path]: limitations.md#a-version-made-before-0565-while-its-job-went-by-another-path-is-read-by-the-path-of-today
[long-aside]: limitations.md#a-folder-with-a-very-long-name-moved-aside-by-a-restore-in-place-and-a-skip-list-line-that-spells-its-name
[default-acl]: limitations.md#a-default-acl-on-the-folder-restored-into-stays-on-what-is-restored-below-it
[killed-restore]: limitations.md#a-killed-restore-copies-everything-again
[restore-case]: limitations.md#two-names-that-differ-in-case-alone-restored-onto-a-filesystem-that-does-not-tell-them-apart
[nfs-restores]: limitations.md#two-restores-into-one-folder-on-nfs-are-not-kept-apart
[partial]: limitations.md#a-file-restore-killed-or-cut-by-a-power-cut-during-its-copy-leaves-its-partial-copy
[not-synced]: limitations.md#a-restore-that-cannot-open-its-folders-place-on-a-pools-disk-says-done-with-a-warning
[read-only-share]: limitations.md#a-read-only-file-restored-onto-a-mergerfs-pool-with-a-windows-share-among-its-disks-comes-out-hidden-and-writable
[disk-joins]: limitations.md#a-disk-mounted-unmounted-added-to-a-pool-or-taken-out-while-a-restore-runs-is-not-always-seen
[mount-over]: limitations.md#a-disk-mounted-unmounted-added-to-a-pool-or-taken-out-while-a-restore-runs-is-not-always-seen
[at-while-out]: limitations.md#history-and-restore---at-while-a-disk-of-the-vaults-pool-cannot-list-a-folder
[forty]: limitations.md#versions-more-than-40-back-cannot-be-browsed-by-hand
[vault-inside-copy]: limitations.md#a-vault-that-lies-in-the-monitored-folder-is-kept-with--before-its-forward-links
[lists-readable]: limitations.md#world-readable-change-lists
[vault-open]: limitations.md#world-readable-change-lists
[old-sizes]: limitations.md#versions-made-by-0562-or-older-keep-the-sizes-they-were-named-with
[disk-names]: limitations.md#a-restore-knows-the-disks-of-a-pool-by-their-names-alone-and-one-that-0562-began-names-none
[conversion]: limitations.md#the-conversion-from-054-judges-links-by-their-text
[broken-link]: limitations.md#a-copy-lost-before-the-upgrade-restores-as-a-broken-link
