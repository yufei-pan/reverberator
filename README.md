# reverberator

reverberator is a backup daemon for Linux. It watches folders and, once one has been quiet for a minute, copies what changed into a vault on another disk, as a new version. Every version is a folder of plain files and links: `ls`, `cp` or a file manager opens it, with no program of ours.

The vault of a job after three backups:

```
/mnt/backup/vaults/documents/
├── V0--2026-12-27_09-00-12_-0800/        the oldest version
│   ├── notes.txt                         as it was then: V1 changed it
│   ├── photos -> ../V1--…/photos         the same in V1: a link
│   └── work -> ../V1--…/work
├── V1--2026-12-27_09-04-31_-0800/
│   ├── notes.txt
│   ├── photos -> ../V2--…/photos
│   └── work/
│       ├── plan.txt                      deleted since: V2 has it no more
│       └── todo.txt -> ../../V2--…/work/todo.txt
├── V2--2026-12-27_09-10-05_-0800/        the newest version holds everything itself
│   ├── letter.txt
│   ├── notes.txt
│   ├── photos/
│   └── work/
└── current_version -> V2--…
```

Beside each version lies the list of what it changed (`V1--….modified_contents.nsv`), and in the vault a database, `.reverberator_manifest.sqlite`, that spares the daemon a read of the vault at each start. The versions can be read without either.

What it is not:

- No encryption: put the vault on an encrypted disk.
- No deduplication by blocks: a file that changed is stored whole again. One that did not costs a link at most.
- No network protocol: mount the place you want to back up to.
- No snapshot: files are copied one after the other. Of a database in use, back up a dump.

## What it needs

- Linux with GNU coreutils, and Python 3.11 or later. pip fetches six small packages.
- root, to read everything and to keep owners and attributes.
- A folder on a disk of this machine. Of a share (NFS, SMB, sshfs) the daemon hears only what this machine changes: what another one writes there waits for the next start, unless the rule has a 13th cell, the [Full Comparison Interval](docs/reference.md#full-comparison-interval) (`1h`, say: compare everything every hour). Without it each start warns of the share.
- The vault's disk mounted, and best named in `/etc/fstab`: the job then waits while it is not there. A disk mounted some other way is known by its UUID, which the daemon writes into the rule at its first start if the vault's folder is there by then (the first `mkdir` below). Until then a backup can go into the bare folder.

| The vault on | |
|---|---|
| ext4, XFS, f2fs | Good: tested with the power cut at every step of a backup. |
| btrfs | Good so far: power cuts right after backups that changed modes or names lost nothing. Other moments were not tried. |
| ZFS | Hardly tried. Give the size limit as a size, not in %. |
| a mergerfs pool | Good, with [some settings](docs/reference.md#what-to-set-on-a-pool). |
| NTFS | Some names are left out. Mount ntfs-3g with `-o permissions` ([more](docs/reference.md#ntfs)). |
| a Windows or Samba share | Mount it with `nobrl,mfsymlinks`, and `posix` where the server has it. It keeps no owners ([more](docs/reference.md#shares)). |
| sshfs | Mount it with `-o no_contain_symlinks`, where your sshfs knows that option: it refuses links with `..` in them otherwise, and the older versions in a vault are made of those. |
| FAT, exFAT | No: they have no links. |

## Install

As root, here and below (`sudo -i` first). Debian and Ubuntu need the packages `git` and `python3-venv` first, Fedora `git` and `python3`.

```sh
git clone https://github.com/yufei-pan/reverberator /opt/reverberator
cd /opt/reverberator
python3 -m venv .venv
.venv/bin/pip install .
ln -s /opt/reverberator/.venv/bin/reverberator /usr/local/bin/
cp reverberator.service /etc/systemd/system/
```

The unit starts the program in the venv with the rule file `/etc/reverberator/reverb_rule.tsv`; the daemon takes that one wherever none is given. To update: `git pull`, `.venv/bin/pip install .`, `systemctl restart reverberator` ([what to look at first](docs/reference.md#updating-from-an-older-release)).

## One rule

The rule file has one line for each job, its cells split by **tabs**. With the backup disk mounted, this makes the vault's folder, writes a sample, adds a job and its skip list, and checks the file. Put your own folder and disk into lines 1 and 5:

```sh
mkdir -p /mnt/backup/vaults
mkdir -p /etc/reverberator
cd /etc/reverberator
reverberator --drop-sample-rule reverb_rule.tsv
printf 'documents\t/srv/documents\t/mnt/backup/vaults\tauto\t60\t86400\tTrue\tTrue\t0\t200G\tauto\tdocuments.skip\n' >> reverb_rule.tsv
printf '%s\n' '.cache/' '*.tmp' '/Downloads/' > documents.skip
reverberator status --rule reverb_rule.tsv
```

`status` shows each job it could read: one that is missing there mostly has blanks where tabs belong. Before the first start a job is `unknown` and its vault `not mounted`, as nothing is in it yet.

| Cell | Here | |
|---|---|---|
| 1 Job Name | `documents` | Also its folder in the vault: small letters, digits, `-`, `_`. |
| 2 Path Monitoring | `/srv/documents` | What to back up. |
| 3 Vault Path | `/mnt/backup/vaults` | Where to: the versions go into `/mnt/backup/vaults/documents`. Blank, it is the `/var/reverbs/` of the sample's `#_defaults_#` line, on the system's disk. |
| 5 Minium snapshot interval | `60` | Back up once nothing has changed for so long: seconds, or `30m`, `1h`. |
| 6 Maximum snapshot interval | `86400` | Or, where it is never quiet, so long after the first change: with a log that is always written, once a day. Leave such a file out (cell 12). |
| 9 Keep N versions | `0` | How many to keep; 0 is no limit. |
| 10 Backup Size Limit | `200G` | The oldest versions go when the job's vault outgrows it. **Write one, well below the disk's size:** blank means 5% of the disk. |
| 12 Skip List File | `documents.skip` | What to leave out, in a file beside the rule file; blank leaves out nothing. |

Leave the other cells as they are here ([all of them](docs/reference.md#the-cells)). In place of `auto` the daemon writes the disk's UUID, and the job then waits when another disk is there.

A skip list reads like a `.gitignore` at the top of the folder. Here `.cache/` leaves out every folder of that name, `*.tmp` everything with that ending, and `/Downloads/` the one folder at the top. To back up everything again, write `none` in the cell: a job whose list is suddenly empty stops instead.

Start it. It reads the rule file and the skip lists at its start, so restart it after an edit.

```sh
systemctl daemon-reload
systemctl enable --now reverberator
```

The first backup begins at once and copies everything. Until it is done `reverberator status` says since when it runs, and stopped before that it begins again from nothing. Each later one copies what changed.

## Look and restore

As root, since a vault is made for root alone:

```sh
reverberator status
reverberator history /srv/documents/notes.txt
```

```
job documents, vault /mnt/backup/vaults/documents
V2  2026-12-27 09:10  modified  14 B
V1  2026-12-27 09:04  modified  8 B
V0  2026-12-27 09:00  oldest kept copy  4 B
```

`history` takes a folder too (`--files` lists what changed in it), and a path that is gone. Each command has a `--help`. To get something back:

```sh
reverberator restore --version 0 /srv/documents/notes.txt /root
reverberator restore --at '2026-12-27 09:05' /srv/documents/work /root
reverberator restore --in-place --version 1 /srv/documents/notes.txt
```

- The first makes `/root/notes.txt`, in a folder that only root can enter. It overwrites nothing, and the folder you name has to be there.
- `--at` takes the newest version from that time or before. With neither option it lists the versions and asks.
- `--in-place` puts it back where it was, and first moves what is there to `notes.txt.before-restore-<time>`. It is refused where a folder on the way is another user's, or others can write in it, as in a home folder, or in a `/srv/documents` that is not root's. Then make a folder of root's that this user can enter (`install -d -m 750 -g me /srv/back`), restore into it, and let the user copy it home (`runuser -u me -- cp -a /srv/back/notes.txt /home/me/`).
- A restore of a folder that was stopped goes on when you run it again. With `--accept` it ends there instead: nothing more is copied, and the folders get their owners.
- **Everything, after a disk died:** `reverberator restore /srv/documents /mnt/new` makes `/mnt/new/documents`. Back in its place: `systemctl stop reverberator`, mount the new disk, `reverberator restore --in-place /srv/documents` (into an empty folder of root's; it asks first), write `auto` over the old disk's UUID in cell 4, `systemctl start reverberator` ([step by step](docs/reference.md#restore-a-whole-job)). After you move a folder to another disk, or a pool's files among its disks, restart reverberator and let that start finish before you give them another owner: else each is copied again.

**With no program at all:**

```sh
cd /mnt/backup/vaults/documents
ls current_version/
cp -a current_version/work /root/newest-work
cp -aL V0--*/photos /root/oldest-photos
```

A link in an older version means: the next backup did not change this, look in the next version. `ls`, `cat` and `cp` of a file follow it. `cp -a` and `cp -r` copy the link itself, which leads nowhere from another place, so there it is `cp -aL` (your own links become files too; [an `rsync` command](docs/reference.md#looking-at-versions-and-copying-them-out) keeps them). While a backup runs the newest version can hold such links too: where your copy has one, copy again with `cp -aL`. More than 40 versions back the links are too many for Linux, not for `restore`. Work on a copy: an edit in the vault changes the backup.

On a machine that has the vault alone, a rule file with any first line and the job's first three cells is enough for `history` and `restore`, given with `--rule FILE`.

## How many versions, how much room

- **Keep N versions counts versions, not days.** A folder in use can make one every minute or two: then 30 versions are an hour of work. For about one a day write `86400` in cell 5.
- An old version takes the room of what the next backup changed or removed.
- The size limit is looked at after each backup, by what the versions really take. The oldest go first, for good. The two newest stay, so a folder larger than its limit keeps two versions; the log says so. While a backup runs the vault holds one version more, so leave that room.
- **Never delete a version by hand.** The older ones read what did not change through the newer: with one of those gone they lack it, and the backups stop, at the daemon's next start at the latest. Lower cell 9 or 10 and restart: the next backup removes the oldest.
- Set the limits of all jobs on a disk well below its size together.
- Who writes in a folder pushes out its old versions. People who do not trust each other get a job each.

## When something is wrong

`reverberator status` says how each job is. The log has the rest:

```sh
journalctl -u reverberator | grep -E 'reverberator (job|EXITING)'
xzcat /var/log/reverberator_log/reverberator_latest.log.xz | tail
```

A job that failed tries again by itself, first after a minute, later once an hour. The other jobs go on.

| The line says | What to do |
|---|---|
| `No space left on device`, `database or disk is full` | The vault's disk is full. A minute later the next try removes the oldest versions, for good, where a limit lets them go, **also for a file that finds no room even then: take such a file out at once**. For a backup larger than the whole disk none goes; it fails until that file is out. If it fails again, free other room, leave folders out, or lower a size limit, which removes versions (**never delete a version by hand**), then `systemctl restart reverberator` (the first try after it can fail once more): by itself the next try can be a day away ([more](docs/reference.md#a-full-disk)). |
| `/mnt/backup is not mounted (/etc/fstab names it)` | Mount it. The job waits and writes nothing until then. |
| `UNREADABLE: <path>` | It could not be read; its last copy stays. With `Input/output error` look at the disk. Once it reads again, `touch` the file or restart reverberator. |
| `NOT BACKED UP: <path>` | The line says why, and the rest is backed up. Mostly the vault's filesystem cannot hold it (too long a name or link, say): rename it, or put it in the skip list (its last copy then goes with the old versions). Where the line says `what changes in <n> folders`, raise the kernel's limit, by the command that `journalctl -u reverberator \| grep 'The limit fs.inotify'` shows. |
| `another one backs up into it`, `another process holds the vault database`, `a daemon already runs` | Two reverberators on one vault: stop one. |
| `database is locked`, on a share | Mount the share with `nobrl`. |
| `STOPPED: <reason>` | Put the rule file or the skip list right, then restart. |

Every other line is in the reference: [the lines that raise an alert](docs/reference.md#lines-that-raise-an-alert), [the reasons of a failed job](docs/reference.md#what-a-failed-line-can-say), [a vault that the daemon refuses](docs/reference.md#a-vault-that-the-daemon-refuses).

## Pools, inner disks and limits

- **mergerfs pools:** what you back up and the vault can both lie on one. The job looks at each disk of it and waits while one is missing, so that its files do not count as deleted. Name each disk in `/etc/fstab`, and see [what to set on a pool](docs/reference.md#what-to-set-on-a-pool).
- **A disk mounted inside a monitored folder** is backed up with it, and its files stay in the new versions [while it is out](docs/reference.md#a-disk-inside-the-monitored-folder).
- **Some changes tell nobody:** what another machine writes on a share, what a program writes through a memory map, another name of a hard-linked file. They come with the next start, or as often as cell 13 says ([which](docs/reference.md#changes-that-are-seen-late)).
- **What the vault's filesystem cannot hold is left out,** with a `NOT BACKED UP` line: names too long or not allowed there, some links, device nodes on a share ([the list](docs/reference.md#entries-that-the-vault-cannot-hold)).
- **A database in use** can come out of a version damaged: back up a dump ([more](docs/reference.md#databases-and-other-files-in-use)).
- **Who can read the vault** can read the name and size of every file in it. A new job's folder is made for root alone ([more](docs/reference.md#who-can-read-a-vault)).

## More

[docs/reference.md](docs/reference.md) has everything, by subject:

| | |
|---|---|
| [How it works](docs/reference.md#how-it-works) | versions, what a backup and a start do, moves, power cuts, the files in a vault |
| [The rule file](docs/reference.md#the-rule-file) | each cell, what the daemon writes into it, size limits, skip lists |
| [What a version does not hold, or holds late](docs/reference.md#what-a-version-does-not-hold-or-holds-late) | entries left out, files that cannot be read, changes seen late |
| [Disks](docs/reference.md#disks), [mergerfs pools](docs/reference.md#mergerfs-pools), [the vault's filesystem](docs/reference.md#the-vaults-filesystem) | what a job waits for, moving to another disk, NTFS, shares |
| [When something goes wrong](docs/reference.md#when-something-goes-wrong) | each line that raises an alert, what to do, exit codes |
| [The commands](docs/reference.md#the-commands) | `status` and its `--json`, `history`, `restore` |
| [The vault by hand](docs/reference.md#the-vault-by-hand) | copying a version out, who can read a vault |
| [Updating](docs/reference.md#updating-and-going-back-to-an-older-release) | what to look at before an update |

[docs/limitations.md](docs/limitations.md): what it does not do, and why. [docs/lessons.md](docs/lessons.md): for who changes the code, what past changes taught.

Licence: [GPL-3.0-or-later](LICENSE).
