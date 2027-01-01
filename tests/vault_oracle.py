'''
The independent oracle of the crash runs: what a vault's kept versions hold, read with plain os calls and rules of its
own. Its reading imports nothing from reverberator, so a wrong rule there cannot hide here, but for two definitions it takes where it
reads them: the row oracle, rows_match_vault(), uses the daemon's name rules, and xattrs_of() and root_record_view() keep an extended
attribute only where its name starts with one of the kernel's namespaces (rv.XATTR_NAMESPACES, round 0.56.2, spec §7: one definition, as
a name without one is a driver's own, ntfs3's $LXUID, $LXGID, $LXMOD and $LXDEV, which the daemon neither compares, records nor removes),
read as the code under test defines it (namespaced()): 0.56.1's code, which a VM test of this round runs first, has none and compares,
records and removes every name (what it copies is unfiltered at the head too), so every name is kept there, and such a test fails at the
behaviour it names, not at a name 0.56.1 lacks.

A version is read through the daemon link of design R, by its exact text and nothing looser: the forward link
('../'*(depth) + next version's folder name + '/' + its own path). Any other link is a user's link and is read as a link
(users_text(): one of the form of the daemon's links is held with ./ before it),
one of 0.54's backward form among them: round 0.56 reads design R alone, and refuses a vault 0.54 linked back (the daemon's layout check,
with no staging folder: with staging there, a command reads it as R).

rows_match_vault(), the row oracle, reads the rows' names and tail hashes with the daemon's own functions, and files_counted_by_length()
their names, as those are in its formats; nothing else here calls one, and the one other thing taken from the daemon is
rv.XATTR_NAMESPACES, which xattrs_of() and root_record_view() read through namespaced() (above).
'''
import base64
import errno
import hashlib
import json
import os
import re
import stat
from collections import Counter, namedtuple
# a name of its own, as a test that fails the daemon's opens of the manifest patches the module's
from sqlite3 import connect as sqlite_connect

# what a version holds at a path, or the monitored tree. kind: 'f', 'd', 'l', 'special', 'root', or 'dangling' for a daemon
# link that leads nowhere. data: a file's sha256, a link's text (or the error reading it, link_text()), a dangling link's text, a
# special file's (type, device number). xattrs: sorted (name, value)
EntryView = namedtuple('EntryView', ['kind', 'data', 'mode', 'uid', 'gid', 'mtime_ns', 'xattrs'])

ROOT_RECORD = 'trusted.reverberator.root'
ROOT_RECORD_PREFIX = 'trusted.reverberator.'
LIST_SUFFIX = '.modified_contents.nsv'
VERSION_FOLDER = re.compile(r'V([0-9]+)--[^/.]+')
VERSION_LIST = re.compile(r'(V[0-9]+--.+?)--[^/]*_ino' + re.escape(LIST_SUFFIX))
PARTIAL_SUFFIX = '.reverberator-partial'
STAGING = '.reverberator_staging'
# what a job vault holds besides its versions, their lists and staging, whatever a batch was doing when it was cut
KEPT_NAMES = {'current_version', '.reverberator_manifest.sqlite', '.reverberator_manifest.sqlite-journal',
	'.reverberator_manifest.sqlite-wal', '.reverberator_manifest.sqlite-shm',
	'.reverberator_pending_transactions.nsv', 'journal.tsv', '.reverberator_inner_mounts'}
# The filesystem types of an NTFS disk, as the mount table gives them and the daemon reads them (NAMES_AS_UTF16 in reverberator.py): ntfs3, and
# fuseblk, which is how ntfs-3g's mount shows and which counts whatever it holds. What each driver does to an entry it holds, as the VM gate's runs
# found it (Task 24, step 8, both drivers, mergerfs 2.42.0): both keep a time to 100 ns; ntfs-3g, with no `permissions`
# option, keeps no mode and no owner, and shows every entry with the mount's own (taken from the disk's root, exact as the mount's umask gives
# files and folders alike: no test sets fmask or dmask apart). An entry that one of these disks holds is judged as that
# (ntfs_judged()); an entry any other disk holds is judged whole, as before. ntfs3 lists extended attributes of its own ($LXUID, $LXGID, $LXMOD
# and $LXDEV: its records of an entry's owner, group, mode and device number, V-LX), which no view holds where the code under test filters
# names: xattrs_of() reads none without a kernel namespace (namespaced(); on 0.56.1's code every name is read), on any disk
NTFS_TYPES = ('ntfs3', 'fuseblk')
# an NTFS disk that holds entries: its path (the mount of a vault on it, or a pool's branch), its filesystem type, and, for ntfs-3g, the (mode, uid,
# gid) it shows for every entry, as its own root does
NtfsDisk = namedtuple('NtfsDisk', ['path', 'fstype', 'shown'])
# which disk holds a path of the vault: of(path) its NtfsDisk, None where a disk that is not NTFS holds it; off_ntfs(path) the lstat of the part of it
# a disk that is not NTFS holds, None when none does
NtfsHolder = namedtuple('NtfsHolder', ['of', 'off_ntfs'])


def forward_text(rel: str, next_name: str) -> str:
	'''
	The text of the forward link at rel in the version before the one whose folder is next_name.

	Examples:
		>>> forward_text('a', 'V2--x'), forward_text('a/b/c', 'V2--x')
		('../V2--x/a', '../../../V2--x/a/b/c')
	'''
	return '../' * (rel.count('/') + 1) + next_name + '/' + rel


def version_number(name: str):
	'''
	The number of the version folder called name; None when name is not one: no version folder's name holds a dot, as a change list's
	does, and a file's a user put beside them can.

	Examples:
		>>> [version_number(name) for name in ('V3--2021-01-03_00-00-00_-0800', 'V2--x', 'V3--2021-01-03_00-00-00_-0800--1_B-1_ino' + LIST_SUFFIX)]
		[3, 2, None]
		>>> version_number('V3--notes.txt')
	'''
	match = VERSION_FOLDER.fullmatch(name)
	return None if match is None else int(match[1])


def linked_place(folder_name: str, rel: str, text: str):
	'''
	(version folder name, path in it) the link at rel in folder_name leads to, when its text is exactly a forward link's; else None,
	a user's link (0.54's backward form among them).

	Examples:
		>>> linked_place('V2--x', 'a/b', '../../V3--y/a/b'), linked_place('V2--x', 'a/b', '../../V1--y/moved/from')
		(('V3--y', 'a/b'), None)
		>>> [linked_place('V2--x', 'a/b', text) for text in ('../V3--y/a/b', '../../../V3--y/a/b', '../../V3--y/a/c',
		...     '../../V4--y/a/b', '../../V0--y/a/b', '../../V1--y/a/../b', '../../V1--y/', '../../V1--y', '/v/V3--y/a/b', 'a/x')]
		[None, None, None, None, None, None, None, None, None, None]
	'''
	head = '../' * (rel.count('/') + 1)
	if not text.startswith(head):
		return None
	name, _, named = text[len(head):].partition('/')
	number = version_number(name)
	if number is None or not named:
		return None
	if number == version_number(folder_name) + 1 and named == rel:
		return name, named
	return None


def kept_in_staging(text: str, folder_name: str) -> bool:
	'''
	Whether a link in staging with text is one the scan keeps while the version folder folder_name is a cut batch's tree: the forward
	link a record cut between its two renames, or between its exchange and its unlink, left there, which names its rel in folder_name
	(forward_text() of a rel with no empty, . or .. part). The scan after that tree's commit removes it.

	Examples:
		>>> [kept_in_staging(text, 'V3--y') for text in ('../V3--y/a', '../../V3--y/a/b', '../V3--y/a/b', '../../V2--y/a/b', '../../V3--y/a/../b', '../V3--y', '/v/V3--y/a')]
		[True, True, False, False, False, False, False]
	'''
	# DOTALL: a rel may hold a newline
	match = re.fullmatch(r'(?:\.\./)+' + re.escape(folder_name) + r'/(.+)', text, re.DOTALL)
	return match is not None and forward_text(match[1], folder_name) == text and not any(part in ('', '.', '..') for part in match[1].split('/'))


def kept_staging_link(path: str, folder_name: str) -> bool:
	'''
	Whether path, in staging, is a link the scan keeps while the version folder folder_name is a cut batch's tree: one that
	kept_in_staging() accepts by its text, or one whose text cannot be read: the daemon keeps one that a failed look hides from it (empty_staging(): any
	readlink error but EINVAL), and removes one with no text (an f2fs link whose text missed the checkpoint answers ENOENT) at its next scan, which a
	check can come before. The check cannot tell which of the states it reads, so it passes such a link over, as it does one
	whose text is the forward form.
	'''
	if not os.path.islink(path):
		return False
	try:
		text = os.readlink(path)
	except OSError:
		return True
	return kept_in_staging(text, folder_name)


def link_text(path: str):
	'''
	The text of the link at path, or the OSError its readlink raised, as for an f2fs link whose text missed the checkpoint (ENOENT): no
	text equals the error, so a view or a row holding it is reported, never passed, and no such link is taken for a daemon link.
	'''
	try:
		return os.readlink(path)
	except OSError as e:
		return e


def users_text(text: str) -> str:
	'''
	The text of the monitored link that a version holds with text: one of the form of the daemon's links, of whatever version and place, is held with ./ before it.

	Examples:
		>>> [users_text(text) for text in ('./../V3--2021-01-03_00-00-00_-0800/a', '././../../V3--2021-01-03_00-00-00_-0800/a/b')]
		['../V3--2021-01-03_00-00-00_-0800/a', './../../V3--2021-01-03_00-00-00_-0800/a/b']
		>>> [users_text(text) for text in ('./a', './../a', './../V3--2021-01-03_00-00-00_-0800', '../V3--2021-01-03_00-00-00_-0800/a')]
		['./a', './../a', './../V3--2021-01-03_00-00-00_-0800', '../V3--2021-01-03_00-00-00_-0800/a']
	'''
	return text[2:] if re.match(r'(\./)+(\.\./)+V[0-9]+--[0-9]{4}-[0-9]{2}-[0-9]{2}_[0-9]{2}-[0-9]{2}-[0-9]{2}_[+-][0-9]{4}/', text) else text


def landing(job_vault: str, folder_name: str, rel: str):
	'''
	(version folder name, path in it) that holds rel of folder_name once every daemon link on the way is followed, one
	path part at a time; the entry there may be a user's link. None when it leads nowhere.
	'''
	seen = set()
	while True:
		if (folder_name, rel) in seen:
			return None
		seen.add((folder_name, rel))
		parts = rel.split('/')
		for count in range(1, len(parts) + 1):
			here = '/'.join(parts[:count])
			path = os.path.join(job_vault, folder_name, here)
			try:
				mode = os.lstat(path).st_mode
			except (FileNotFoundError, NotADirectoryError):
				return None
			if stat.S_ISLNK(mode):
				text = link_text(path)
				# a link whose text cannot be read is no daemon link (only its text makes one): read as a user's, which entry_view() reports
				place = linked_place(folder_name, here, text) if isinstance(text, str) else None
				if place is None:
					if count == len(parts):
						return folder_name, rel
					# nothing of a version is read through a user's link
					return None
				folder_name, rel = place[0], '/'.join((place[1], *parts[count:]))
				break
			if count < len(parts) and not stat.S_ISDIR(mode):
				return None
		else:
			return folder_name, rel


def namespaced(name: str) -> bool:
	'''
	Whether the daemon under test keeps an extended attribute of this name: one starting with one of the kernel's namespaces
	(rv.XATTR_NAMESPACES, the daemon's one definition, round 0.56.2); every name where the code under test has no such definition, as
	0.56.1's (e4b2801), which this round's VM tests run first, compares, records and removes every name.
	'''
	import reverberator as rv
	namespaces = getattr(rv, 'XATTR_NAMESPACES', None)
	return namespaces is None or name.startswith(namespaces)


def xattrs_of(path: str, skip_prefix: str = None) -> tuple:
	'''
	The extended attributes of path itself, never followed, sorted: those whose name starts with one of the kernel's namespaces
	(namespaced(): rv.XATTR_NAMESPACES, the daemon's one definition) and not with skip_prefix. A name without a namespace is a driver's own (ntfs3's
	$LXUID, $LXGID, $LXMOD and $LXDEV, its records of an entry's owner, group, mode and device number), which a copy writes, as it writes every
	name its source lists, and which the daemon never compares, records or removes, so a version is judged by none. A filesystem without
	them (ENOTSUP, which a mergerfs pool with xattr=nosys gives too, as the kernel's FUSE answers it for mergerfs's ENOSYS; or ENOSYS) has
	none, as reverberator's xattr_names() reads it; any other error of the list is raised, so a list that cannot be read never reads as none.
	'''
	try:
		names = os.listxattr(path, follow_symlinks=False)
	except OSError as e:
		if e.errno not in (errno.ENOTSUP, errno.ENOSYS):
			raise
		return ()
	return tuple(sorted((name, os.getxattr(path, name, follow_symlinks=False)) for name in names
		if namespaced(name) and (skip_prefix is None or not name.startswith(skip_prefix))))


def sha256_of(path: str) -> str:
	digest = hashlib.sha256()
	with open(path, 'rb') as f:
		for chunk in iter(lambda: f.read(1 << 20), b''):
			digest.update(chunk)
	return digest.hexdigest()


def entry_view(path: str) -> EntryView:
	st = os.lstat(path)
	mode = stat.S_IMODE(st.st_mode)
	if stat.S_ISDIR(st.st_mode):
		kind, data = 'd', None
	elif stat.S_ISLNK(st.st_mode):
		# a link's mode means nothing; one whose text cannot be read holds the error (link_text())
		kind, data, mode = 'l', link_text(path), None
	elif stat.S_ISREG(st.st_mode):
		kind, data = 'f', sha256_of(path)
	else:
		kind, data = 'special', (stat.S_IFMT(st.st_mode), st.st_rdev)
	return EntryView(kind, data, mode, st.st_uid, st.st_gid, st.st_mtime_ns, xattrs_of(path))


def carries_branch_marker(folder: str) -> bool:
	'''
	Whether folder (a real path) carries mergerfs's branch marker, read on the folder itself, never through the pool: an entry named
	.mergerfs.branch in it, of any kind (one lstat), or else the attribute user.mergerfs.branch on it, whatever its value (not followed). An
	error of the reads, ENOENT, ENOTDIR, ENODATA and ENOTSUP among them, reads as no marker. The daemon words any other as a disk it cannot
	read (branch_mount(), pool_state()), and both pass that disk over, so the places a version's record is read from agree, but for the
	differences mounted_branches() names (record_places(), the daemon's version_root_record()).

	Examples:
		>>> carries_branch_marker('/not/a/folder')
		False
	'''
	try:
		os.lstat(os.path.join(folder, '.mergerfs.branch'))
		return True
	except FileNotFoundError:
		pass
	except OSError:
		return False
	try:
		os.getxattr(folder, 'user.mergerfs.branch', follow_symlinks=False)
		return True
	except OSError:
		return False


def mounted_branches(branches: list, table: list) -> list:
	'''
	The branches, in their order, that are on a mounted disk, as the daemon reads a pool's list (round 0.56.2, spec section 9): one whose real
	path is a mount point of table (mounts()' form), or a folder that carries mergerfs's branch marker (carries_branch_marker()) and is on
	another device than the root filesystem (os.stat() of it against that of /: a folder of the root filesystem, or below a bind of one,
	has the root's st_dev, so it is no disk, marked or not, as the daemon's major:minor rule reads it). A branch that is neither is a bare
	folder of the disk above, where a batch's hidden writes can sit, and the daemon's restore does not read it (version_root_record()).
	The daemon judges alike wherever every mounted branch has a statx mount id (kernel 6.8 or newer): it takes a disk of the pool's list for
	mounted where statx gives its real path a unique mount id and the mount root flag (pool_state()'s ids, branch_mount(), statx_mount()),
	which a path has where the mount table lists a mount that is not hidden under a later one; before 6.8 it reads mountinfo's ids at that
	path. This judges by the mount points of its table and by st_dev, with no ids. The two may still differ where the daemon passes over a
	mounted disk of its own accord (one whose statx fails, or an f2fs disk whose checkpoint reports an error: reasoned, not run), and where
	st_dev, which this reads, is not mountinfo's major:minor, which the daemon reads: a marked folder in a btrfs subvolume of the root
	filesystem that is not mounted on its own has the subvolume's st_dev, where mountinfo gives the root's (reasoned alike, not run); and
	where a branch's mount point is covered by a later mount (a second filesystem mounted over a parent of it after it): the table still
	lists it, so this counts it mounted, and a folder of the covering filesystem with no marker is then read as that disk's, where the
	daemon's statx gives the covering mount's id without the mount root flag and reads the folder by its marker alone (reasoned, not run; the
	rule predates round 0.56.2, and ntfs_holder() has the same difference).

	Examples:
		>>> mounted_branches(['/', '/not/a/mount', '/proc'], [('/', 'ext4'), ('/proc', 'proc')])
		['/', '/proc']
	'''
	points = {point for point, _ in table}
	root_device = os.stat('/').st_dev
	found = []
	for branch in branches:
		real = os.path.realpath(branch)
		if real in points:
			found.append(branch)
			continue
		try:
			off_the_root_filesystem = os.stat(real).st_dev != root_device
		except OSError:
			continue
		if off_the_root_filesystem and carries_branch_marker(real):
			found.append(branch)
	return found


def record_places(version_path: str) -> list:
	'''
	Where a whole-job restore reads the version's record of the monitored root, in its order: off a mergerfs pool the version folder
	itself; on one, its place on each mounted disk of the pool's list (user.mergerfs.srcmounts, read as ntfs_holder() reads it;
	mounted_branches(): the restore reads those alone), the first disk first, as the pool can show a part of the folder that holds no
	record where another disk's part holds it. The version folder itself where the mount table or the pool's list cannot be read.

	Examples:
		>>> import tempfile
		>>> record_places(tempfile.gettempdir()) == [tempfile.gettempdir()]
		True
	'''
	try:
		with open('/proc/self/mountinfo', errors='surrogateescape') as f:
			table = mounts(f.read())
		point, fstype = mount_of(os.path.realpath(version_path), table)
		if fstype != 'fuse.mergerfs':
			return [version_path]
		branches = [branch for branch in os.fsdecode(os.getxattr(os.path.join(point, '.mergerfs'), 'user.mergerfs.srcmounts')).split(':') if branch]
	except OSError:
		return [version_path]
	return [os.path.join(branch, os.path.relpath(os.path.realpath(version_path), point)) for branch in mounted_branches(branches, table)]


def root_record_view(version_path: str) -> EntryView:
	'''
	What the version's record of the monitored root says, in the form snapshot_tree() gives the root: read by its name where a whole-job
	restore reads it (record_places()), the first that decodes, its extended attributes those of the kernel's namespaces (namespaced():
	a record 0.56.1 wrote of a root on ntfs3 holds ntfs3's own names, which the daemon reads it without); with none, the first error, as a
	view no expected one equals.
	'''
	failure = None
	for place in record_places(version_path):
		try:
			record = json.loads(os.getxattr(place, ROOT_RECORD, follow_symlinks=False))
			xattrs = tuple(sorted((name, base64.b64decode(value)) for name, value in record['xattrs'].items() if namespaced(name)))
			return EntryView('root', None, record['mode'], record['uid'], record['gid'], record['mtime_ns'], xattrs)
		except (OSError, ValueError, KeyError, TypeError) as e:
			failure = failure or e
	return EntryView('root', f'no record: {failure or "no mounted disk of the pool"}', None, None, None, None, ())


def read_view(job_vault: str, folder_name: str, inodes: dict = None, ntfs: dict = None) -> dict:
	'''
	{rel: EntryView} of the version in folder_name, read through its daemon links; '' is its root record. With inodes, a dict
	to fill: {rel: (device, inode)} of each entry that is not a folder, as the links lead to it. With ntfs, a dict to fill:
	{rel: NtfsDisk} of each entry, the root record apart, that an NTFS disk holds (ntfs_holder(): the disk whose part the pool shows), for
	ntfs_judged(); it stays empty where no disk of the vault is NTFS, and a caller that gives none reads every entry as it is.
	'''
	view = {'': root_record_view(os.path.join(job_vault, folder_name))}
	top = os.path.join(job_vault, folder_name)
	holder = ntfs_holder(job_vault) if ntfs is not None else None
	pending = [(name, folder_name, name) for name in os.listdir(top)]
	# a list, as a tree may be deeper than the interpreter's stack
	while pending:
		rel, version, at = pending.pop()
		place = landing(job_vault, version, at)
		if place is None:
			text = os.readlink(os.path.join(job_vault, version, at)) if os.path.islink(os.path.join(job_vault, version, at)) else None
			view[rel] = EntryView('dangling', text, None, None, None, None, ())
			continue
		path = os.path.join(job_vault, *place)
		view[rel] = entry_view(path)
		if view[rel].kind == 'l' and isinstance(view[rel].data, str):
			view[rel] = view[rel]._replace(data=users_text(view[rel].data))
		disk = None if holder is None else holder.of(path)
		if disk is not None:
			ntfs[rel] = disk
		if view[rel].kind == 'd':
			pending.extend((f'{rel}/{name}', place[0], f'{place[1]}/{name}') for name in os.listdir(path))
		elif inodes is not None:
			st = os.lstat(path)
			inodes[rel] = (st.st_dev, st.st_ino)
	return view


def snapshot_tree(path: str) -> dict:
	'''{rel: EntryView} of the tree at path, its links read as links; '' is its root, as a version's record gives it.'''
	st = os.lstat(path)
	view = {'': EntryView('root', None, stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, st.st_mtime_ns, xattrs_of(path, ROOT_RECORD_PREFIX))}
	pending = list(os.listdir(path))
	while pending:
		rel = pending.pop()
		view[rel] = entry_view(os.path.join(path, rel))
		if view[rel].kind == 'd':
			pending.extend(f'{rel}/{name}' for name in os.listdir(os.path.join(path, rel)))
	return view


def compared(view: EntryView, folder_times: bool, loose: bool) -> EntryView:
	'''
	view with what the check is told not to compare taken out; loose: a file, link or special file of a shared inode, whose metadata is not compared,
	but for a file's mtime: an attribute change is synced onto a shared copy only while the mtime is the recorded one, a file whose mtime moved is
	copied, and an old copy given the new mtime would read as unchanged from then on.
	'''
	if view is None:
		return None
	if view.kind == 'd' and not folder_times:
		return view._replace(mtime_ns=None)
	if view.kind in ('f', 'l', 'special') and loose:
		return view._replace(mode=None, uid=None, gid=None, mtime_ns=view.mtime_ns if view.kind == 'f' else None, xattrs=None)
	return view


def mounts(table: str) -> list:
	'''
	[(mount point, filesystem type)] of a mountinfo table (/proc/self/mountinfo), in its order.

	Examples:
		>>> mounts('36 1 8:1 / / rw - ext4 /dev/sda1 rw\\n37 36 7:0 / /mnt/a\\\\040b rw,noatime shared:1 - ntfs3 /dev/loop0 rw\\n')
		[('/', 'ext4'), ('/mnt/a b', 'ntfs3')]
	'''
	found = []
	for line in table.splitlines():
		before, _, after = line.partition(' - ')
		fields = before.split(' ')
		if len(fields) >= 5 and after:
			found.append((re.sub(r'\\([0-7]{3})', lambda match: chr(int(match[1], 8)), fields[4]), after.split(' ', 1)[0]))
	return found


def mount_of(path: str, table: list) -> tuple:
	'''
	(mount point, filesystem type) of the mount that holds path, a real path: the longest mount point above it, the later of two alike (a mount
	over another); (None, None) with none.

	Examples:
		>>> table = [('/', 'ext4'), ('/mnt/a', 'ntfs3'), ('/mnt/a/b', 'ext4'), ('/mnt/ab', 'xfs')]
		>>> [mount_of(path, table) for path in ('/mnt/a', '/mnt/a/x', '/mnt/a/b/c', '/mnt/abc', '/etc')]
		[('/mnt/a', 'ntfs3'), ('/mnt/a', 'ntfs3'), ('/mnt/a/b', 'ext4'), ('/', 'ext4'), ('/', 'ext4')]
	'''
	best = (None, None)
	for point, fstype in table:
		if (path == point or path.startswith(point.rstrip('/') + '/')) and (best[0] is None or len(point) >= len(best[0])):
			best = (point, fstype)
	return best


def on_mergerfs(job_vault: str) -> bool:
	'''
	Whether job_vault is on a mergerfs pool, by the type the mount table (/proc/self/mountinfo) gives the mount that holds it; False when the
	table cannot be read. A test's fake pool is in a table of its own, which this does not read.
	'''
	try:
		with open('/proc/self/mountinfo', errors='surrogateescape') as f:
			return mount_of(os.path.realpath(job_vault), mounts(f.read()))[1] == 'fuse.mergerfs'
	except OSError:
		return False


def ntfs_holder(job_vault: str):
	'''
	The NtfsHolder of job_vault when a disk that holds its entries is NTFS (NTFS_TYPES, by the type the mount table gives the disk's mount): the
	mount the vault is on, or, on a mergerfs pool, a branch of it. The disk that holds an entry is the first of the pool's list that has the path,
	the one the pool shows an entry of (mergerfs's search policy, ff). None when no disk of the vault is NTFS, which is every vault but those of the
	tests that mount one, and when the mount table or the pool's list cannot be read: nothing is then judged as NTFS stores it, and a difference
	reads as one. A branch's type is the deepest row of the table at its path, so a branch covered by a later mount (see mounted_branches())
	takes the covered disk's type, where the pool writes into the covering filesystem: a topology no test makes (reasoned, not run).

	Examples:
		>>> import tempfile
		>>> ntfs_holder(tempfile.gettempdir()) is None
		True
	'''
	try:
		with open('/proc/self/mountinfo', errors='surrogateescape') as f:
			table = mounts(f.read())
		vault = os.path.realpath(job_vault)
		point, fstype = mount_of(vault, table)
		if fstype in NTFS_TYPES:
			pool, branches = None, [point]
		elif fstype == 'fuse.mergerfs':
			pool = point
			branches = [branch for branch in os.fsdecode(os.getxattr(os.path.join(point, '.mergerfs'), 'user.mergerfs.srcmounts')).split(':') if branch]
		else:
			return None
		disks = []
		for branch in branches:
			kind = mount_of(os.path.realpath(branch), table)[1]
			if kind not in NTFS_TYPES:
				disks.append(None)
				continue
			shown = None
			if kind == 'fuseblk':
				root = os.lstat(branch)
				shown = (stat.S_IMODE(root.st_mode), root.st_uid, root.st_gid)
			disks.append(NtfsDisk(branch, kind, shown))
	except OSError:
		return None
	if not any(disks):
		return None
	def part(branch, path):
		return os.path.join(branch, os.path.relpath(os.path.join(vault, os.path.relpath(path, job_vault)), pool))
	def of(path):
		if pool is None:
			return disks[0]
		for branch, disk in zip(branches, disks):
			if os.path.lexists(part(branch, path)):
				return disk
		return None
	def off_ntfs(path):
		if pool is not None:
			for branch, disk in zip(branches, disks):
				if disk is None and os.path.lexists(part(branch, path)):
					return os.lstat(part(branch, path))
		return None
	return NtfsHolder(of, off_ntfs)


def ntfs_judged(view: EntryView, disk: NtfsDisk, held: bool) -> EntryView:
	'''
	view for a compare of an entry that the NTFS disk holds, as that disk stores it. Its time is cut to 100 ns, which is all the disk keeps. Then,
	of a view of what the entry should be (not held), the mode and owner an ntfs-3g disk shows for every entry (its root's, disk.shown; a link's
	mode stays None). A kind, a content hash, a link's text and every attribute are compared as they are: ntfs3's own attributes are in no view
	where the code under test filters names (xattrs_of() reads none without a kernel namespace: namespaced()), and the mode and owner it
	stores in them are lstat's, compared as stored.
	The root record and a link that leads nowhere are not an NTFS disk's to store, and stay as they are.

	Examples:
		>>> held = EntryView('f', 'hash', 0o644, 0, 0, 1797234143062640600, (('user.tag', b'x'),))
		>>> should = EntryView('f', 'hash', 0o644, 0, 0, 1797234143062640611, (('user.tag', b'x'),))
		>>> ntfs3 = NtfsDisk('/mnt/n', 'ntfs3', None)
		>>> ntfs_judged(held, ntfs3, True) == ntfs_judged(should, ntfs3, False)
		True
		>>> ntfs_judged(held._replace(xattrs=()), ntfs3, True) == ntfs_judged(should, ntfs3, False)
		False
		>>> ntfs_judged(held, ntfs3, True) == ntfs_judged(should._replace(mode=0o600), ntfs3, False)
		False
		>>> ntfs_judged(held, ntfs3, True) == ntfs_judged(should._replace(data='other'), ntfs3, False)
		False
		>>> fuse = NtfsDisk('/mnt/n', 'fuseblk', (0o777, 0, 0))
		>>> shown = EntryView('f', 'hash', 0o777, 0, 0, 1797234143062640600, ())
		>>> ntfs_judged(shown, fuse, True) == ntfs_judged(should._replace(xattrs=(), mode=0o640, uid=7, gid=8), fuse, False)
		True
		>>> ntfs_judged(shown._replace(mode=0o755), fuse, True) == ntfs_judged(should._replace(xattrs=()), fuse, False)
		False
		>>> ntfs_judged(None, fuse, False), ntfs_judged(EntryView('l', 'x', None, 0, 0, 5, ()), fuse, False).mode
		(None, None)
	'''
	if view is None or view.kind in ('root', 'dangling'):
		return view
	changes = {}
	if view.mtime_ns is not None:
		changes['mtime_ns'] = view.mtime_ns // 100 * 100
	if not held and disk.fstype == 'fuseblk' and disk.shown is not None:
		changes.update(mode=None if view.mode is None else disk.shown[0], uid=disk.shown[1], gid=disk.shown[2])
	return view._replace(**changes)


def unfinished_tree_of(names: list):
	'''
	The number of the tree of a cut batch among names (the entries of a job vault), or None: the version folder that has no change list, one
	number after a version folder that has one. The scan keeps it for the next attempt's roll-forward (read_job_vault_r(): the one orphan at
	the number after the newest version that is no skeleton), and a stopped attempt that failed after its hand-over's tree rename leaves it, with
	current_version still at the version before.

	Examples:
		>>> names = ['V0--x', 'V0--x--1.00_KiB-1.00_ino.modified_contents.nsv', 'V1--y', 'current_version']
		>>> unfinished_tree_of(names), unfinished_tree_of(names[:2]), unfinished_tree_of(names + ['V1--y--2.00_KiB-2.00_ino.modified_contents.nsv'])
		(1, None, None)
		>>> unfinished_tree_of(['V0--x', 'V1--y', 'V1--y--2.00_KiB-2.00_ino.modified_contents.nsv'])
	'''
	folders = {version_number(name): name for name in names if version_number(name) is not None}
	listed = {match[1] for match in map(VERSION_LIST.fullmatch, names) if match is not None}
	if folders and folders[max(folders)] not in listed and max(folders) - 1 in folders and folders[max(folders) - 1] in listed:
		return max(folders)
	return None


def daemon_links(job_vault: str, folder_name: str) -> list:
	'''[(rel, text)] of the links in the folder of a version whose text is a daemon link's (linked_place()).'''
	found = []
	top = os.path.join(job_vault, folder_name)
	for folder, names, files in os.walk(top):
		for name in names + files:
			path = os.path.join(folder, name)
			if os.path.islink(path):
				rel = os.path.relpath(path, top)
				text = link_text(path)
				# one with no text to read is no daemon link: read_view() reports it
				if isinstance(text, str) and linked_place(folder_name, rel, text) is not None:
					found.append((rel, text))
	return found


def process_umask() -> int:
	'''
	This process's umask, read without setting it (Umask in /proc/self/status), as a daemon's threads can be making folders meanwhile.

	Examples:
		>>> old = os.umask(0o027)
		>>> process_umask() == 0o027 and os.umask(old) == 0o027
		True
	'''
	with open('/proc/self/status', encoding='utf-8') as f:
		return int(re.search(r'^Umask:\s*([0-7]+)$', f.read(), re.MULTILINE)[1], 8)


def check_vault(job_vault: str, expected: dict, allowed_new: set, folder_times: bool = True, free_file_meta: bool = False,
		unfinished_tree: bool = False) -> list:
	'''
	What is wrong with job_vault, as lines; empty means exact.

	An entry that an NTFS disk holds (a vault on an NTFS mount, or a pool that has one in its list: ntfs_holder()) is compared as that disk
	stores it (ntfs_judged(): a time to 100 ns, ntfs-3g's fixed mode and owner; ntfs3's own attributes are in no view where the code under test filters names, namespaced()), and the version folder's mode and owner
	against what the disk shows or, where the job vault's part the pool shows is such a disk's, against its part on a disk of another kind;
	an entry on any other disk is compared whole. unfinished_tree: a version folder with no list, one number after the newest listed
	version, is the cut batch's tree that a stopped attempt left for the next attempt's roll-forward (unfinished_tree_of()): not counted as a
	version, with no list and no expected view of its own, current_version naming the newest listed version; the versions are read through
	their links as before, the newest listed one into the tree.

	expected: {version number: its view (snapshot_tree() form)}, every version the vault may keep. A number in allowed_new
	may be missing, as a batch cut before its commit leaves it; any other must be there, and no other may. folder_times
	False leaves folder mtimes out; free_file_meta leaves out everything of a file but its contents and mtime, and of a user's link but
	its text (a special file's device number stays), as an Only Sync Attributes change reaches every version sharing it (spec
	section 2.4): in the versions before the newest, and only for an inode that more than one version reads. A file no other
	version shares, and every file of the newest version, are compared whole. A cut batch's tree, a version folder with no list,
	is no version read here, and it shares with the newest listed version, which is then loose as an older one. Limit: an inode
	read by one version only passes for never shared, but a batch that changes a file's attributes in place and then swaps
	it for a fresh copy, or drops it, leaves a version with the changed attributes on an inode no other version reads; that exact vault is
	reported, and the check is not widened for it. A version's own folder must have the mode mkdir gives (process_umask()) and the job vault's owner (the
	daemon makes both, the job vault's for its owner alone, and a version's root is recorded in its attribute instead). The newest version is the real
	tree and holds no daemon link: a user's own link whose text has that form is held with ./ before it (users_text()). Staging holds nothing but links a cut left there naming the
	newest version folder (kept_in_staging()), and a link whose text cannot be read (kept_staging_link(): the daemon keeps one that a failed look
	hides from it, and removes one with no text at its next scan). That is accepted whatever the state: the folder is a cut tree until its commit,
	which the scan keeps the link for, and the newest version after it, where the scan after the commit removes the link, which this check cannot
	say it did.
	A version's link whose text cannot be read is read as a user's link holding the error (link_text()), which no expected view
	equals: a line names its path. A change list with no version folder is wrong, but on a mergerfs pool (on_mergerfs(), the real mount
	table, so not a test's fake pool) one numbered below the oldest version folder, which the daemon keeps there.

	Examples:
		>>> import tempfile
		>>> with tempfile.TemporaryDirectory() as vault:
		...     os.mkdir(os.path.join(vault, STAGING))
		...     for name in ('V0--x', 'V1--y'):
		...         os.mkdir(os.path.join(vault, name))
		...     open(os.path.join(vault, 'V0--x--1.00_KiB-1.00_ino.modified_contents.nsv'), 'w').close()
		...     os.symlink('V0--x', os.path.join(vault, 'current_version'))
		...     views = {0: read_view(vault, 'V0--x')}
		...     check_vault(vault, views, set()), check_vault(vault, views, set(), unfinished_tree=True)
		(['V1: 0 lists, not one', 'versions not expected: [1]', 'current_version names V0--x, the newest is V1--y'], [])
	'''
	problems = []
	folders, lists = {}, {}
	staged = []
	for name in sorted(os.listdir(job_vault)):
		path = os.path.join(job_vault, name)
		listed = VERSION_LIST.fullmatch(name)
		number = version_number(name)
		if listed is not None:
			lists.setdefault(listed[1], []).append(name)
		elif number is not None:
			if os.path.islink(path) or not os.path.isdir(path):
				problems.append(f'{name}: a version folder that is not a real folder')
			elif number in folders:
				problems.append(f'{name}: a second folder of version {number}')
			else:
				folders[number] = name
		elif name == STAGING:
			staged = os.listdir(path) if os.path.isdir(path) and not os.path.islink(path) else ['(not a folder)']
		elif name not in KEPT_NAMES:
			problems.append(f'left over in the job vault: {name}')
	if folders:
		staging = os.path.join(job_vault, STAGING)
		staged = [name for name in staged if not kept_staging_link(os.path.join(staging, name), folders[max(folders)])]
	if staged:
		problems.append(f'left in staging: {sorted(staged)}')
	for folder_name, names in lists.items():
		if version_number(folder_name) not in folders or folders[version_number(folder_name)] != folder_name:
			# on a mergerfs pool the daemon keeps a list below the oldest version whose folder is not there, as a disk out of the pool's list
			# can hide the folder, so what a cut prune leaves there stays for good (Q79 (a), the user's answer, 2026-12-14)
			below = folders and version_number(folder_name) is not None and version_number(folder_name) < min(folders)
			if below and on_mergerfs(job_vault):
				continue
			problems.append(f'a list with no version folder: {names}')
	tree = unfinished_tree_of(os.listdir(job_vault)) if unfinished_tree else None
	for number, name in folders.items():
		count = len(lists.get(name, ()))
		if count != 1 and number != tree:
			problems.append(f'V{number}: {count} lists, not one')
	kept = sorted(number for number in folders if number != tree)
	required = set(expected) - set(allowed_new)
	if required - set(kept):
		problems.append(f'versions missing: {sorted(required - set(kept))}')
	if set(kept) - set(expected):
		problems.append(f'versions not expected: {sorted(set(kept) - set(expected))}')
	if kept and kept != list(range(kept[0], kept[-1] + 1)):
		problems.append(f'versions not in a row: {kept}')
	if kept:
		try:
			current = os.readlink(os.path.join(job_vault, 'current_version'))
		except OSError as e:
			problems.append(f'current_version: {e}')
		else:
			if current != folders[kept[-1]]:
				problems.append(f'current_version names {current}, the newest is {folders[kept[-1]]}')
	for folder, names, files in os.walk(job_vault):
		for name in names + files:
			# a partial file, or a copy of a backup left in staging, under its number
			if name.endswith(PARTIAL_SUFFIX) or name.isdigit() and os.path.basename(os.path.dirname(folder)) == STAGING or (name.startswith('.reverberator-change-list-') and folder != job_vault):
				problems.append(f'left over: {os.path.join(folder, name)!r}')
	holder = ntfs_holder(job_vault)
	vault_st, umask = os.lstat(job_vault), process_umask()
	if holder is not None and holder.of(job_vault) is not None:
		# the job vault's part the pool shows is an NTFS disk's, whose mode and owner say nothing of the daemon's (ntfs-3g shows its own for every
		# entry, and a part mergerfs made there copies them where the disk can keep them): the daemon's are on a disk of another kind, if one holds
		# the folder
		vault_st = holder.off_ntfs(job_vault) or vault_st
	for number in sorted(folders):
		st = os.lstat(os.path.join(job_vault, folders[number]))
		disk = None if holder is None else holder.of(os.path.join(job_vault, folders[number]))
		if disk is not None and disk.fstype == 'fuseblk' and disk.shown is not None:
			want = disk.shown
		else:
			# the special bits (setgid) come from the folder it is made in
			want = (stat.S_IMODE(vault_st.st_mode) & ~0o777 | 0o777 & ~umask, vault_st.st_uid, vault_st.st_gid)
		if (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid) != want:
			problems.append(f'V{number}: the version folder has mode {stat.S_IMODE(st.st_mode):o}, owner {st.st_uid}:{st.st_gid}, not the daemon\'s own ({want[0]:o}, {want[1]}:{want[2]})')
	listed_versions = [number for number in kept if lists.get(folders[number])]
	# a folder after the newest listed one has no list: the tree of a cut batch, which the newest listed version links to (with unfinished_tree,
	# left out of kept: a stopped attempt's)
	cut_tree = tree is not None or (bool(listed_versions) and kept[-1] != listed_versions[-1])
	if kept and not cut_tree:
		problems += [f'V{kept[-1]}:{rel!r}: a daemon link in the newest version of a design R vault' for rel, _ in daemon_links(job_vault, folders[kept[-1]])]
	views, inodes, on_ntfs = {}, {}, {}
	for number in kept:
		if number in expected:
			inodes[number], on_ntfs[number] = {}, {}
			views[number] = read_view(job_vault, folders[number], inodes[number], on_ntfs[number])
	readers = Counter(place for number in inodes for place in set(inodes[number].values()))
	for number, view in views.items():
		want = expected[number]
		newest = tree is None and number == kept[-1]
		for rel in sorted(set(view) | set(want)):
			loose = free_file_meta and not newest and (readers[inodes[number].get(rel)] > 1 or (cut_tree and number == listed_versions[-1]))
			held, wanted = view.get(rel), want.get(rel)
			disk = on_ntfs[number].get(rel)
			if disk is not None:
				held, wanted = ntfs_judged(held, disk, True), ntfs_judged(wanted, disk, False)
			held = compared(held, folder_times, loose)
			wanted = compared(wanted, folder_times, loose)
			if held != wanted:
				problems.append(f'V{number}:{rel!r}: the vault holds {held}, expected {wanted}')
	return problems


# a file of this many bytes or more counts what its copy takes, a shorter one its length (the daemon's ROOM_FROM, written here on its own)
LARGE_FILE = 1 << 20


def files_counted_by_length(job_vault: str) -> tuple:
	'''
	(folder name, rels) of the version the vault database names and its files of LARGE_FILE or more whose row there has no room yet, so its
	list was named by their lengths; (None, an empty set) with no database, or one that names no version. A table with no such column
	has room for no row. The rows' names are read with the daemon's own rule, as in rows_match_vault().
	'''
	path = os.path.join(job_vault, '.reverberator_manifest.sqlite')
	if not os.path.exists(path):
		return None, set()
	conn = sqlite_connect(f'file:{path}?immutable=1', uri=True)
	try:
		tables = {name for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
		version = conn.execute("SELECT value FROM meta WHERE key = 'version'").fetchone() if {'meta', 'entries'} <= tables else None
		if version is None:
			return None, set()
		unlooked = ' AND room IS NULL' if any(column[1] == 'room' for column in conn.execute('PRAGMA table_info(entries)')) else ''
		rows = conn.execute(f"SELECT path FROM entries WHERE kind = 'f' AND size >= ?{unlooked}", (LARGE_FILE,)).fetchall()
	finally:
		conn.close()
	import reverberator as rv
	return version[0], {rv.stored_name(stored) for (stored,) in rows}


def sizes_by_newest_holder(job_vault: str, names: list = None, lengths: bool = None) -> dict:
	'''
	{version number: (size, inodes)} as spec section 6 and round 0.56.3's D9 define them: every inode counted once, in the newest version
	that holds it. A file counts its length and one inode, a real folder 4 KiB and one inode, a link no bytes and one inode. A file of
	LARGE_FILE or more counts what it takes on the disk where that is less than its length, but for one in the version the vault database
	names whose row has no room yet (files_counted_by_length(), read once such a file is met). With lengths, each file by its length, as
	0.56.2 named its lists; with lengths False, each by what it takes.
	A version's root folder is no row of it and is not counted. Of the version folders named in names; by default, every one in job_vault.
	'''
	by_length = None
	def by_its_room(folder_name, path):
		nonlocal by_length
		if by_length is None:
			by_length = files_counted_by_length(job_vault)
		return folder_name != by_length[0] or os.path.relpath(path, os.path.join(job_vault, folder_name)) not in by_length[1]
	folders = {version_number(name): name for name in (os.listdir(job_vault) if names is None else names) if version_number(name) is not None}
	seen = set()
	sizes = {}
	for number in sorted(folders, reverse=True):
		size = inodes = 0
		pending = [os.path.join(job_vault, folders[number])]
		while pending:
			with os.scandir(pending.pop()) as entries:
				for entry in entries:
					st = entry.stat(follow_symlinks=False)
					if stat.S_ISDIR(st.st_mode):
						size += 4096
						inodes += 1
						pending.append(entry.path)
					elif stat.S_ISLNK(st.st_mode):
						inodes += 1
					elif (st.st_dev, st.st_ino) not in seen:
						seen.add((st.st_dev, st.st_ino))
						counted = st.st_size
						if counted >= LARGE_FILE and not lengths and (lengths is False or by_its_room(folders[number], entry.path)):
							counted = min(st.st_blocks * 512, counted)
						size += counted
						inodes += 1
		sizes[number] = (size, inodes)
	return sizes


def paths_sharing_an_inode(job_vault: str, folder_name: str) -> list:
	'''
	Each group of two or more rels of the version in folder_name that are one inode, read through its daemon links (read_view()), as a
	sorted list of sorted tuples; [] when none. A move never leaves two paths of a version on one inode, so neither may a link of the
	no-copy move: a change synced onto one would reach the other. Raises ValueError naming each rel read_view() finds dangling (a
	daemon link it cannot read to its end: one that leads nowhere, or crosses a user's link) or reads as a link whose text cannot be
	read (link_text(): it may be a daemon link, which landing() reads as a user's, on the link's own inode): what it would reach is
	unread, and a look that failed is never "no sharing".
	'''
	inodes = {}
	unread = sorted(rel for rel, entry in read_view(job_vault, folder_name, inodes).items()
		if entry.kind == 'dangling' or entry.kind == 'l' and isinstance(entry.data, OSError))
	if unread:
		raise ValueError(f'{folder_name} holds daemon links that lead nowhere, or links whose text cannot be read, so what they would reach is unread: {unread}')
	groups = {}
	for rel, inode in inodes.items():
		groups.setdefault(inode, []).append(rel)
	return sorted(tuple(sorted(rels)) for rels in groups.values() if len(rels) > 1)


def newest_between(job_vault: str) -> tuple:
	'''
	((bytes, inodes), (bytes, inodes)) of the newest version, its files of LARGE_FILE or more counted by what they take, and by their lengths: what its list names lies between, as the list is named before a look at the size
	limit stores what they take in the database.
	'''
	return tuple(max(sizes_by_newest_holder(job_vault, lengths=lengths).items())[1] for lengths in (False, True))


def wrong_lists(job_vault: str) -> list:
	'''The versions whose change list does not name what sizes_by_newest_holder() counts, the newest one's what newest_between() allows, as lines.'''
	import reverberator as rv
	sizes, names, lines = sizes_by_newest_holder(job_vault), os.listdir(job_vault), []
	for name in names:
		number = version_number(name)
		if number is None:
			continue
		wanted = os.path.basename(rv.change_list_path(os.path.join(job_vault, name), *sizes[number]))
		lists = sorted(listed for listed in names if listed.startswith(name + '--'))
		if wanted in lists:
			continue
		if number == max(sizes) and lists:
			(low, inodes), (high, _) = newest_between(job_vault)
			size, listed = rv.parse_change_list_name(lists[0])[3:]
			# a name is rounded to two decimals
			if low * 0.99 <= size <= high * 1.01 and abs(listed - inodes) <= 0.01 * inodes:
				continue
		lines.append(f'{name}: its list should be {wanted}, the lists are {lists}')
	return lines


def rows_match_vault(job_vault: str) -> list:
	'''
	The rows of the manifest's version whose record does not describe the entry at their path in it, one line each: of the
	rows that hold a record and are checked (unchecked = 0), the entry's kind, mode, uid and gid; a file's size, mtime and
	tail hash; a link's text. A folder's mtime is left out, as its row's is the monitored one by the next comparison, and so is the
	mode of a folder, file or 'o' row (kind in ('d', 'f', 'o')) holding the mark of a metadata copy that failed (-1, the daemon's
	META_RETRY_MODE), which no entry has: its kind, owner and group are checked, and a file's size, mtime and tail hash. A row of 0.54's
	referenced backups (kind 'r') is left out. A line too for each row that counts a room (round 0.56.3), checked or not, which is not what
	its copy takes, or that no row should hold: of a file shorter than LARGE_FILE, of an entry that is no file or is not there, of a row with
	no record; a table with no such column has none. And one where the manifest names no version and the vault holds one with a change list: its rows
	are told of nothing. [] when every such row matches, or when there is no manifest.

	The rows' names and their tail hash are in the daemon's own formats, so those two are read with its own functions
	(stored_name(), hash_file()): what is checked is which entry each record describes, not how a hash is made.
	'''
	import reverberator as rv
	path = os.path.join(job_vault, '.reverberator_manifest.sqlite')
	if not os.path.exists(path):
		return []
	conn = sqlite_connect(f'file:{path}?immutable=1', uri=True)
	try:
		version = conn.execute("SELECT value FROM meta WHERE key = 'version'").fetchone()
		room_column = 'room' if any(column[1] == 'room' for column in conn.execute('PRAGMA table_info(entries)')) else 'NULL'
		rows = conn.execute('SELECT path, kind, size, mtime_ns, mode, uid, gid, hash, link FROM entries '
			"WHERE kind IS NOT NULL AND kind != 'r' AND unchecked = 0").fetchall()
		roomed = conn.execute(f'SELECT path, kind, {room_column} FROM entries WHERE {room_column} IS NOT NULL').fetchall()
	finally:
		conn.close()
	if version is None:
		listed = sorted(name for name in os.listdir(job_vault) if VERSION_LIST.fullmatch(name))
		return [f'the database names no version, and the vault holds {listed}'] if listed else []
	top = os.path.join(job_vault, version[0])
	lines = []
	for stored, kind, room in roomed:
		rel = rv.stored_name(stored)
		if kind is None:
			lines.append(f'{rel!r}: its row holds no record and counts a room')
			continue
		try:
			st = os.lstat(os.path.join(top, rel.rstrip('/')))
		except OSError as e:
			lines.append(f'{rel!r}: its row counts a room, and the version holds nothing there ({e.strerror})')
			continue
		takes = min(st.st_blocks * 512, st.st_size) if stat.S_ISREG(st.st_mode) and st.st_size >= LARGE_FILE else None
		if room != takes:
			lines.append(f'{rel!r}: its row counts a room of {room} bytes, and the entry there should count {takes}')
	for stored, kind, size, mtime_ns, mode, uid, gid, file_hash, link in rows:
		rel = rv.stored_name(stored)
		entry = os.path.join(top, rel.rstrip('/'))
		try:
			st = os.lstat(entry)
		except OSError as e:
			lines.append(f'{rel!r}: its row records a {kind}, and the version holds nothing there ({e.strerror})')
			continue
		found = 'd' if stat.S_ISDIR(st.st_mode) else 'l' if stat.S_ISLNK(st.st_mode) else 'f' if stat.S_ISREG(st.st_mode) else 'o'
		wanted = (kind, mode, uid, gid)
		held = (found, st.st_mode, st.st_uid, st.st_gid)
		if kind in ('d', 'f', 'o') and mode == -1:
			# -1 is the daemon's mark of a folder, file or 'o' row whose metadata copy failed (META_RETRY_MODE), written as a literal
			# here: the oracle reads nothing of the daemon's but names and the hash. the next comparison that meets the entry copies its
			# metadata again, and records its mode then
			wanted, held = (kind, uid, gid), (found, st.st_uid, st.st_gid)
		if found == 'f':
			wanted += (size, mtime_ns, file_hash)
			held += (st.st_size, st.st_mtime_ns, rv.hash_file(entry, st.st_size) if kind == 'f' and (st.st_size, st.st_mtime_ns) == (size, mtime_ns) else None)
		elif found == 'l':
			wanted += (link,)
			held += (link_text(entry),)
		if wanted != held:
			lines.append(f'{rel!r}: its row records {wanted}, the version holds {held}')
	return lines


def attributes_alone(was, now) -> bool:
	'''
	Whether two readings of a path, as unlisted_changes() compares them, differ in what an attrib row tells and no more: the entry is there in
	both, of one kind and with the same contents. A file's time may differ, as a touch is listed as an attrib. A root with no record ('no record')
	tells none of these.
	'''
	if was is None or now is None:
		return False
	if isinstance(was, str) or isinstance(now, str):
		return True
	return (was.kind, was.data) == (now.kind, now.data)


def unlisted_changes(job_vault: str, monitor_path: str, views: dict = None) -> list:
	'''
	The paths a committed version reads otherwise than the version before it, where that one is kept too, that no row of its change list names, one
	line each; [] when each has its row. history and the counts of a folder go by the rows alone, so what no row names is told nowhere.
	A path reads otherwise when its kind, contents, mode, owner, group or extended attributes differ, or a file's mtime: a folder's mtime moves with
	what changes in it, and a link's times are no change. A row names its path and, a move's, its source, each with all below it, as one row
	stands for a folder made, moved or gone; an attrib row names its path alone, and only a change of its attributes (attributes_alone()), and a
	recopy row tells no change. The root record is the
	monitored root's own ('.' in a line). monitor_path is the job's, which the rows' paths lie below. views, {version number: its view}, says what each
	version was made of, where the caller knows it (check_vault()'s expected), and is compared in place of what the version reads now: under Only Sync
	Attributes an attribute change shows in the versions before it too, and its row alone tells it (path_history()).

	The lists are read with the daemon's own reader (iter_change_list()), as their names and fields are in its format.
	'''
	import reverberator as rv
	def told(view):
		if view is None:
			return None
		if view.kind == 'root' and view.mode is None:
			# no record (root_record_view()), as in every version of a run that is not root's: its text names the version folder
			return 'no record'
		return view._replace(mtime_ns=view.mtime_ns if view.kind == 'f' else None)
	names = os.listdir(job_vault)
	lists = {match[1]: match[0] for match in map(VERSION_LIST.fullmatch, names) if match is not None}
	folders = {version_number(name): name for name in names if name in lists}
	lines = []
	before = None
	for number in sorted(folders):
		now = (views or {}).get(number) or read_view(job_vault, folders[number])
		if number - 1 in folders:
			alone, trees = set(), set()
			for row in rv.iter_change_list(os.path.join(job_vault, lists[folders[number]])):
				if row.event != 'recopy':
					(alone if row.event == 'attrib' else trees).update(os.path.relpath(path, monitor_path) for path in (row.path, row.source_path) if path is not None)
			for rel in sorted(set(before) | set(now)):
				if told(before.get(rel)) == told(now.get(rel)):
					continue
				parts = rel.split('/')
				named = (rel or '.') in alone and attributes_alone(told(before.get(rel)), told(now.get(rel)))
				if not named and not any('/'.join(parts[:count]) in trees for count in range(1, len(parts) + 1)):
					lines.append(f'V{number}:{rel or "."!r}: no row of its change list names it: V{number - 1} holds {before.get(rel)}, V{number} {now.get(rel)}')
		before = now
	return lines
