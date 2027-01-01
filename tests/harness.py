import contextlib
import errno
import fcntl
import json
import os
import shlex
import shutil
import signal
import sqlite3
import stat
import struct
import subprocess
import sys
import threading
import time
from collections import namedtuple, OrderedDict
from datetime import datetime

import TSVZ
import reverberator as rv
from tests.vault_oracle import VERSION_LIST, landing, read_view, sizes_by_newest_holder, version_number

JobPaths = namedtuple('JobPaths', ['root', 'monitor', 'vault', 'job_name', 'job_vault', 'rule_path'])


def create_job(root: str, job_name: str = 'job') -> JobPaths:
	monitor = os.path.join(root, 'monitor')
	vault = os.path.join(root, 'vault')
	os.makedirs(monitor, exist_ok=True)
	os.makedirs(vault, exist_ok=True)
	return JobPaths(root, monitor, vault, job_name, os.path.join(vault, job_name), os.path.join(root, 'rule.tsv'))


def fstab_escape(mount_point: str) -> str:
	'''A mount point as fstab (and mountinfo) write it: backslash, space, tab and newline octal-escaped.'''
	return ''.join({'\\': '\\134', ' ': '\\040', '\t': '\\011', '\n': '\\012'}.get(c, c) for c in mount_point)


def write_fstab(*mount_points: str) -> str:
	'''Write rv.FSTAB_PATH naming mount_points, one line each; the path.'''
	with open(rv.FSTAB_PATH, 'w', encoding='utf-8') as f:
		f.write(''.join(f'/dev/fake{i} {fstab_escape(mount_point)} xfs defaults 0 0\n' for i, mount_point in enumerate(mount_points)))
	return rv.FSTAB_PATH


@contextlib.contextmanager
def shm_held(alone:bool = False):
	'''
	/dev/shm, a tmpfs, held by one test that fills it, alone, or shared by those that keep a folder there, so that none of them finds it full: tests run side by side.
	Where there is none, nothing is held, and the caller's own use of it skips.
	'''
	try:
		fd = os.open('/dev/shm', os.O_RDONLY | os.O_DIRECTORY)
	except FileNotFoundError:
		fd = None
	try:
		if fd is not None:
			fcntl.flock(fd, fcntl.LOCK_EX if alone else fcntl.LOCK_SH)
		yield
	finally:
		if fd is not None:
			os.close(fd)


def write_tree(root: str, tree: dict) -> None:
	os.makedirs(root, exist_ok=True)
	for rel, content in tree.items():
		rel_norm = rel.rstrip('/')
		dest = os.path.join(root, rel_norm)
		if content is None or rel.endswith('/'):
			os.makedirs(dest, exist_ok=True)
			continue
		parent = os.path.dirname(dest)
		if parent:
			os.makedirs(parent, exist_ok=True)
		with open(dest, 'w', encoding='utf-8') as f:
			f.write(content)


def access_list(owner, user, group, mask, other):
	'''The value of system.posix_acl_access for these rights, user's those of uid 1234.'''
	entries = ((1, owner, 2 ** 32 - 1), (2, user, 1234), (4, group, 2 ** 32 - 1), (16, mask, 2 ** 32 - 1), (32, other, 2 ** 32 - 1))
	return struct.pack('<I', 2) + b''.join(struct.pack('<HHI', *entry) for entry in entries)


def probe_link(folder: str, length: int):
	'''The lstat of a symlink of length bytes of text made in folder and removed again, or None where the filesystem refuses a text so long.'''
	path = os.path.join(folder, f'.link-probe-{os.getpid()}-{threading.get_ident()}')
	try:
		os.symlink('a' * length, path)
	except OSError as e:
		if e.errno == errno.ENAMETOOLONG:
			return None
		raise
	try:
		return os.lstat(path)
	finally:
		os.unlink(path)


def link_text_limit(*folders: str) -> int:
	'''
	The longest symlink text, in bytes, that each of folders takes, as its filesystem answers: the kernel's 4095 on ext4 and f2fs, 1023 on XFS.
	A test of a long link builds its link at the size this gives, not at a size one filesystem happens to take.
	'''
	limits = []
	for folder in folders:
		low, high = 1, 4095
		while low < high:
			middle = (low + high + 1) // 2
			if probe_link(folder, middle) is None:
				high = middle - 1
			else:
				low = middle
		limits.append(low)
	return min(limits)


@contextlib.contextmanager
def stack_for_half_the_folders(depth):
	'''
	A limit on the stack that gives the code under it half as many frames as the tree or the link has folders (depth): a walk or a check that
	went down a folder at a time, a frame for each, would fail on it, whatever depth its filesystem lets a link be.
	'''
	limit = sys.getrecursionlimit()
	frames, frame = 0, sys._getframe()
	while frame is not None:
		frames, frame = frames + 1, frame.f_back
	sys.setrecursionlimit(frames + depth // 2)
	try:
		yield
	finally:
		sys.setrecursionlimit(limit)


def deep_tree(root: str, depth: int, leaf: str = 'f') -> str:
	'''
	depth one-letter folders, d in d, under root, and an empty file leaf at the bottom; the bottom folder's path. Made a level at a time
	with os.mkdir() and os.chdir(), as os.makedirs() itself recurses a level at a time; the working folder is the old one again after.
	'''
	os.makedirs(root, exist_ok=True)
	cwd = os.getcwd()
	os.chdir(root)
	try:
		for _ in range(depth):
			os.mkdir('d')
			os.chdir('d')
		open(leaf, 'w').close()
	finally:
		os.chdir(cwd)
	return root.rstrip('/') + '/d' * depth


def long_rel(room: int) -> str:
	'''A relative path of exactly room bytes, in parts of 200.'''
	parts = []
	while room > 201:
		parts.append('d' * 200)
		room -= 201
	parts.append('f' * room)
	return '/'.join(parts)


def put_long(root: str, rel: str, text: str) -> None:
	'''A file at a path too long to name at once, made a folder at a time.'''
	fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
	parts = rel.split('/')
	for part in parts[:-1]:
		try:
			os.mkdir(part, dir_fd=fd)
		except FileExistsError:
			pass
		below = os.open(part, os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
		os.close(fd)
		fd = below
	try:
		file_fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT, 0o644, dir_fd=fd)
		try:
			os.write(file_fd, text.encode())
		finally:
			os.close(file_fd)
	finally:
		# the last folder's descriptor too (it was never closed: final review, t2-minors)
		os.close(fd)


def opened_path(name, dir_fd: int = None) -> str:
	'''The path that os.open(name, ..., dir_fd=dir_fd) opens: name in the folder of that handle, by the link in /proc to an entry that is open, or name as it is.'''
	name = os.fsdecode(name)
	if dir_fd is not None:
		return os.path.join(os.readlink(f'/proc/self/fd/{dir_fd}'), name)
	return os.path.abspath(os.readlink(name) if name.startswith('/proc/self/fd/') else name)


def on_folder_open(monkeypatch, path: str, action, *, by_path: bool = True) -> None:
	'''
	Run action() before each open of the folder at path for a listing, then the real call: action may change the tree (a removal, a
	link or a file swapped in), or raise what that open is to answer. An open for a listing is os.open() with O_DIRECTORY and without
	O_PATH in its flags (a walk opens each folder so, by its name in the one before or by the link in /proc to it, and lists the handle)
	or os.scandir() given a path, not a handle (a listing by path,
	as folder_gone() takes one, and as the walks did before round 0.55.6, so a test of the walk's open fails there for its own
	reason). With by_path False only the first fires: the walk's own open, not a listing of the path that is not the walk's. The name
	is compared as os.path.abspath(name).rstrip('/'), path likewise, or as a handle gives it (opened_path()), whose folders are no links.
	'''
	target = os.path.abspath(path).rstrip('/')
	targets = target, os.path.join(os.path.realpath(os.path.dirname(target)), os.path.basename(target))
	real_open, real_scandir = os.open, os.scandir
	def opening(name, flags, *args, **kwargs):
		if flags & os.O_DIRECTORY and not flags & os.O_PATH and opened_path(name, kwargs.get('dir_fd')) in targets:
			action()
		return real_open(name, flags, *args, **kwargs)
	def scandir(name='.'):
		if by_path and not isinstance(name, int) and os.path.abspath(os.fsdecode(name)).rstrip('/') == target:
			action()
		return real_scandir(name)
	monkeypatch.setattr(os, 'open', opening)
	monkeypatch.setattr(os, 'scandir', scandir)


def listed_folder(name) -> str:
	'''The folder an os.scandir(name) call lists, given by its path or by a handle of it: the real path, as /proc/self/fd names a handle's.'''
	return os.readlink(f'/proc/self/fd/{name}') if isinstance(name, int) else os.path.realpath(name)


def one_by_one(module):
	'''
	What module.copies_command(), the cp of many files, is in a test: the program's own, also where the test stands in for copy_command(), one file's, and that stand-in gives a file the program's own command (it
	only counts the calls, or lets one file fail). The files whose command is another are copied by that one, each by itself, in the order given. It is given the file's path in the monitored tree and its copy's,
	and its command reads the opened file, so its lines name that, as cp's do. It fails with 1 where one of them fails.
	'''
	one, many = module.copy_command, module.copies_command
	def command(folder, files):
		if module.copy_command is one:
			return many(folder, files)
		given = [(opened, f'{folder}/{opened.fd}', module.copy_command(opened.name, f'{folder}/{opened.fd}')) for opened in files]
		own = [opened for opened, copy, words in given if words == one(opened.name, copy)]
		if len(own) == len(files):
			return many(folder, files)
		script, run = ['bad=0'], []
		def take():
			# the program's cp of the files that are its own, up to the one that is not
			if run:
				script.append(shlex.join(many(folder, run)) + ' || bad=1')
				run.clear()
		for opened, copy, words in given:
			if opened in own:
				run.append(opened)
				continue
			take()
			words = [word.replace(opened.name, os.fspath(opened)) for word in words]
			at = words.index('cp') + 1 if 'cp' in words else len(words)
			if words[at:at + 1] and words[at].startswith('-'):
				# cp with its options, not a script's name: after an -a, which would undo it
				words.insert(words.index('-a') + 1 if '-a' in words else at, '-L')
			script.append(shlex.join(words) + ' || bad=1')
		take()
		return ['sh', '-c', '; '.join([*script, 'exit $bad'])]
	return command


class FakeTask:
	'''A command that has ended.'''
	def __init__(self, returncode, stderr=()):
		self.returncode = returncode
		self.stderr = list(stderr)


def ended_copies(job, copies, returncode: int = 0, stderr=()) -> list:
	'''
	What the pending copies of one cp of many files are once it has ended with returncode and said stderr. copies: (source, destination, what its copy holds, None for none at all) of each file; the sources are opened, and
	the copies made in a new folder of the job's staging. In stderr {src} and {temp} stand for the two paths of the first one as cp is given them.
	'''
	writer = rv.TreeWriter(os.path.join(job.job_vault, 'V1--x'))
	group, pending = writer.gathering(), []
	for source, dest, held in copies:
		opened = rv.Opened(source, job.monitor)
		temp = os.path.join(group.folder, str(opened.fd))
		if held is not None:
			with open(temp, 'w') as f:
				f.write(held)
		group.files.append(opened)
		pending.append(rv.PendingCopy(None, source, temp, dest, new=True, opened=opened, group=group))
	group.task = FakeTask(returncode, [line.format(src=os.fspath(pending[0].opened), temp=pending[0].temp_path) for line in stderr])
	return pending


def is_a_copy(path) -> bool:
	'''Whether path is where a backup makes a copy: under a number, in a folder of staging for one cp.'''
	folder, name = os.path.split(os.fspath(path))
	return name.isdigit() and os.path.basename(os.path.dirname(folder)) == rv.STAGING_NAME


def children_running(command: str, parent: int = None) -> list:
	'''The process ids of the running children of parent, this process by default, that are command.'''
	found = []
	for entry in os.listdir('/proc'):
		if not entry.isdigit():
			continue
		try:
			with open(f'/proc/{entry}/stat') as stat:
				ppid = int(stat.read().rsplit(')', 1)[1].split()[1])
			with open(f'/proc/{entry}/cmdline', 'rb') as cmdline:
				name = os.fsdecode(cmdline.read().split(b'\0')[0])
		except (OSError, ValueError, IndexError):
			continue
		if ppid == (parent or os.getpid()) and os.path.basename(name) == command:
			found.append(int(entry))
	return found


@contextlib.contextmanager
def held_by_a_lease(*paths):
	'''An open of each of paths waits for the end of the block, or for the kernel's patience (fs.lease-break-time, 45 s): this process holds a write lease on it, as Samba does for a client of its own.'''
	before, held = signal.signal(signal.SIGIO, signal.SIG_IGN), []
	try:
		for path in paths:
			held.append(os.open(path, os.O_RDWR))
			fcntl.fcntl(held[-1], fcntl.F_SETLEASE, fcntl.F_WRLCK)
		yield held
	finally:
		for fd in held:
			os.close(fd)
		signal.signal(signal.SIGIO, before)


def copy_now(writer, source: str, rel: str):
	"""A copy of source to rel of the writer's tree, made and put in place now, as the replay queues and ends it: its cp's exit code (0 for a link, which needs none), or False when nothing is copied."""
	mcae, pending = rv.multiCMD.AsyncExecutor(semaphore=threading.Semaphore(4), quiet=True), []
	if writer.vault_names is None:
		writer.vault_names = rv.VaultNames(writer.job_vault, False, job_name='job', monitor_path=os.path.dirname(source))
	if writer.copy(source, rel, mcae, pending) is False:
		return False
	writer.wait(mcae, lambda: None)
	copy, = pending
	if copy.failed[0] is None and copy.group.ended(copy)[0] is None:
		writer.place(copy.temp_path, rel)
	task = copy.group.task
	rv.discard_copies(pending)
	return 0 if task is None else task.returncode


def copy_alone(source: str, dest: str):
	"""copy_now() into a folder that stands for a version, dest's."""
	return copy_now(rv.TreeWriter(os.path.dirname(dest)), source, os.path.basename(dest))


def seed_monitor(job: JobPaths, tree: dict) -> None:
	write_tree(job.monitor, tree)


def tracked_manifest(job_vault: str, version_dir: str, files=(), folders=()) -> 'rv.VaultManifest':
	'''A committed manifest tracking files and folders as version_dir's unverified entries.'''
	manifest = rv.VaultManifest(job_vault)
	manifest.begin()
	manifest.reset(version_dir)
	for rel in [*folders, *files]:
		manifest.add(rel)
	manifest.commit(version_dir)
	return manifest


def row_counts(manifest) -> tuple:
	'''(files, folders) that the rows of manifest hold.'''
	return sum(1 for _ in manifest.iter_files()), sum(1 for _ in manifest.iter_folders())


def rows_without_a_record(job: JobPaths, rels=None) -> None:
	'''The file rows of rels (every file row when None) left with no record, as in a database that was listed anew: a comparison reads their copies back.'''
	manifest = rv.VaultManifest(job.job_vault)
	try:
		where = "substr(path, -1) != '/'" if rels is None else 'path = ?'
		manifest.conn.executemany(f'UPDATE entries SET {manifest.UNVERIFIED} WHERE {where}', [()] if rels is None else [(rv.storable_name(rel),) for rel in rels])
		manifest.conn.commit()
	finally:
		manifest.close()


def as_0_56_2_left_it(job: JobPaths) -> None:
	'''
	The vault as 0.56.2 leaves it after a commit, no batch at work and its database closed: no column room in the database, which that
	release does not make, and the newest version's list at the name its files' lengths give.
	'''
	conn = sqlite3.connect(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME), isolation_level=None)
	try:
		if any(column[1] == 'room' for column in conn.execute('PRAGMA table_info(entries)')):
			conn.execute('ALTER TABLE entries DROP COLUMN room')
	finally:
		conn.close()
	newest = committed_versions(job)[-1]
	os.rename(change_list_of(newest), list_named_by_lengths(job, newest))


def list_named_by_lengths(job: JobPaths, version_dir: str) -> str:
	'''The path 0.56.2 gives the change list of the version in version_dir, each file counted by its length.'''
	number = version_number(os.path.basename(version_dir))
	return rv.change_list_path(version_dir, *sizes_by_newest_holder(job.job_vault, lengths=True)[number])


def rule_row(job: JobPaths, min_snapshot: str = '1', max_snapshot: str = '86400',
		mon_fs_signature: str = 'N/A', vault_fs_signature: str = 'N/A',
		keep_one_complete_backup: str = 'True', only_sync_attributes: str = 'True',
		keep_n_versions: str = '0', backup_size_limit: str = '0', skip_list_file: str = '') -> list:
	return [
		job.job_name, job.monitor, job.vault, mon_fs_signature, min_snapshot, max_snapshot,
		keep_one_complete_backup, only_sync_attributes, keep_n_versions, backup_size_limit,
		vault_fs_signature, skip_list_file,
	]


def write_rule(job: JobPaths, min_snapshot: str = '1', max_snapshot: str = '86400',
		mon_fs_signature: str = 'N/A', vault_fs_signature: str = 'N/A',
		keep_one_complete_backup: str = 'True', only_sync_attributes: str = 'True',
		keep_n_versions: str = '0', backup_size_limit: str = '0', skip_list_file: str = '',
		extra_rows=()) -> str:
	row = rule_row(job, min_snapshot, max_snapshot, mon_fs_signature, vault_fs_signature,
		keep_one_complete_backup, only_sync_attributes, keep_n_versions, backup_size_limit, skip_list_file)
	os.makedirs(os.path.dirname(job.rule_path) or '.', exist_ok=True)
	with open(job.rule_path, 'w', encoding='utf-8') as f:
		f.write('\t'.join(rv.REVERB_RULE_TSV_HEADER) + '\n')
		f.write('\t'.join(row) + '\n')
		for extra in extra_rows:
			f.write(('\t'.join(extra) if not isinstance(extra, str) else extra) + '\n')
	return job.rule_path


def get_path_size(*paths: str) -> int:
	'''The bytes du gives paths, each inode counted once, as the vault's size records measure it.'''
	out = subprocess.run(['du', '--block-size=1', '-csP', *paths], capture_output=True, text=True).stdout
	last = out.rstrip('\n').rpartition('\n')[2].partition('\t')[0]
	return int(last) if last.isdigit() else 0


def path_inodes(*paths: str) -> int:
	'''The inodes du counts in paths, each counted once: a test tool, as the daemon runs no du.'''
	out = subprocess.run(['du', '--inodes', '-csP', *paths], capture_output=True, text=True).stdout
	last = out.rstrip('\n').rpartition('\n')[2].partition('\t')[0]
	return int(last) if last.isdigit() else 0


def counted(*paths: str) -> tuple:
	'''(bytes, inodes) that rv.batch_wants() counts for copies of the entries at paths: 4 KiB for a folder; for a file what a version counts for it (rv.vault_room()), rounded up to the filesystem's block; for anything else its blocks.'''
	size = 0
	for path in paths:
		st = os.lstat(path)
		block = os.statvfs(os.path.dirname(path)).f_frsize
		if stat.S_ISDIR(st.st_mode):
			size += 4096
		elif stat.S_ISREG(st.st_mode):
			size += -(-rv.vault_room(st) // block) * block
		else:
			size += st.st_blocks * 512
	return size, len(paths)


def met_a_full_disk(job: JobPaths) -> 'rv.JobControl':
	'''The job's control as an attempt that found no room leaves it, for do_backup()'s job.'''
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	control.no_room = True
	return control


def backups_of(control: 'rv.JobControl', monkeypatch) -> None:
	'''Every backup from now on is made with control, the job's, as the backuper makes it.'''
	back_up = rv.do_backup
	monkeypatch.setattr(rv, 'do_backup', lambda *args, **kwargs: back_up(*args, **{'job': control, **kwargs}))


def wants_of_the_batches(job: JobPaths, monkeypatch) -> list:
	'''The (bytes, inodes) of each rv.batch_wants() from now on, every backup being made as of a job that has met a full disk.'''
	seen, wants = [], rv.batch_wants
	monkeypatch.setattr(rv, 'batch_wants', lambda *args, **kwargs: seen.append(wants(*args, **kwargs)) or seen[-1])
	backups_of(met_a_full_disk(job), monkeypatch)
	return seen


def wanted(job: JobPaths, entries: dict, only_sync_attributes: bool = True, skip_list=None) -> tuple:
	'''rv.batch_wants() of entries, asked of the newest version as do_backup() asks it.'''
	tree = [job.job_vault, *committed_versions(job)][-1]
	return rv.batch_wants(entries, only_sync_attributes, job.monitor, rv.VaultNames(job.job_vault, False), rv.released_names(entries, job.monitor), tree, 1, None if skip_list is None else skip_list.skips, os.statvfs(job.job_vault).f_frsize)


def header_counter(job_vault: str) -> int:
	'''The change counter of the job vault's manifest (bytes 24 to 27 of its header, big-endian), which every transaction that writes the database moves.'''
	with open(os.path.join(job_vault, rv.MANIFEST_FILE_NAME), 'rb') as f:
		header = f.read(28)
	return int.from_bytes(header[24:28], 'big')


def content_file_path(version_dir: str) -> str:
	return rv.change_list_path(version_dir, get_path_size(version_dir), path_inodes(version_dir))


def write_change_list(path: str, monitor: str, rows) -> str:
	'''
	A change list at path, its header naming monitor as the path the job went by: each row (rel, event, source rel or None), a folder's rels ending
	with /, made absolute under monitor.
	'''
	lines = [rv.entry_row(os.path.join(monitor, rel), rv.BackupEntryValues(
		datetime.now().isoformat(), event, None if source is None else os.path.join(monitor, source))) for rel, event, source in rows]
	TSVZ.appendLinesTabularFile(path, lines, header=[f'path under {json.dumps(monitor)}'] + rv.BACKUP_ENTRY_VALUES_HEADER, createIfNotExist=True,
		verifyHeader=True, strict=False, teeLogger=rv.tl, verbose=False)
	return path


# the rest of a change list's first line, after the cell that names the path the job went by
CHANGE_LIST_COLUMNS = b'\0iso_time\0event\0source_path\n'


def relist(change_list: str, change) -> None:
	'''The change list at change_list with change(its first line, the rest) in the place of what it holds, all bytes.'''
	with open(change_list, 'rb') as f:
		first, rest = f.readline(), f.read()
	with open(change_list, 'wb') as f:
		f.write(change(first, rest))


def as_an_older_release_wrote(*kept) -> None:
	'''The change list of each version (list_versions()) with the header that releases before 0.56.5 gave it, which names no path.'''
	for version in kept:
		relist(version.change_list, lambda first, rest: b'path' + CHANGE_LIST_COLUMNS + rest)


def dated_by_their_folders(*kept) -> None:
	'''The change list of each version (list_versions()) with the time in its folder's name, by which releases before 0.56.7 date it: a backup can end in the minute after.'''
	for version in kept:
		os.utime(version.change_list, (version.begun, version.begun))


def write_committed_version(job: JobPaths, version: int, tree: dict,
		timestamp: str = '2021-01-01_00-00-00_-0800', current: bool = True, rows=None, monitor: str = None) -> str:
	'''
	A committed version of tree. Its change list holds the header only, or with rows the rows as write_change_list()
	writes them, under monitor (the job's monitored path by default).
	'''
	os.makedirs(job.job_vault, exist_ok=True)
	version_dir = os.path.join(job.job_vault, f'V{version}--{timestamp}')
	write_tree(version_dir, tree)
	content = content_file_path(version_dir)
	if rows is not None:
		write_change_list(content, job.monitor if monitor is None else monitor, rows)
	else:
		with open(content, 'w', encoding='utf-8') as f:
			f.write(f'path under {json.dumps(job.monitor)}\0iso_time\0event\0source_path\n')
	if current:
		link = os.path.join(job.job_vault, 'current_version')
		if os.path.lexists(link):
			os.remove(link)
		os.symlink(os.path.basename(version_dir), link, target_is_directory=True)
	return version_dir


def write_incomplete_version(job: JobPaths, version: int, tree: dict,
		timestamp: str = '2021-01-02_00-00-00_-0800') -> str:
	os.makedirs(job.job_vault, exist_ok=True)
	version_dir = os.path.join(job.job_vault, f'V{version}--{timestamp}')
	write_tree(version_dir, tree)
	return version_dir


def write_scan_leftover(job: JobPaths) -> str:
	'''What only a scan of a design R vault takes away, a file left in its staging folder: its path, gone once the job's scan ran.'''
	path = os.path.join(job.job_vault, rv.STAGING_NAME, 'leftover')
	os.makedirs(os.path.dirname(path), exist_ok=True)
	open(path, 'w').close()
	return path


def write_pending(job: JobPaths, events: list) -> str:
	'''The file of queued changes that a stop of 0.55.4 or older left in the job vault, which no release since 0.55.6 reads, writes or removes.'''
	os.makedirs(job.job_vault, exist_ok=True)
	path = os.path.join(job.job_vault, '.reverberator_pending_transactions.nsv')
	if os.path.exists(path):
		os.remove(path)
	rows = [[
		event.monotonic_time,
		event.is_dir,
		event.event,
		event.path,
		event.moved_from if event.moved_from is not None else '',
	] for event in events]
	TSVZ.appendLinesTabularFile(
		path, rows, header=rv.CHANGED_EVENT_HEADER,
		createIfNotExist=True, verifyHeader=True, strict=False, teeLogger=rv.tl, verbose=False,
	)
	return path


def a_mode_other_than(path: str) -> int:
	'''A mode for the folder or file at path, that the owner can use and that differs from its own now: what the umask made it varies, so a fixed one may be it.'''
	current = os.lstat(path).st_mode & 0o7777
	return next(mode for mode in (0o750, 0o700) if mode != current)


def committed_versions(job: JobPaths) -> list:
	'''The committed versions' folders, the oldest first: those with a change list, whatever its name counts, as a list on design R names no du of its folder.'''
	if not os.path.isdir(job.job_vault):
		return []
	names = os.listdir(job.job_vault)
	listed = {match[1] for match in map(VERSION_LIST.fullmatch, names) if match is not None}
	# by version number, as V10 sorts before V9 as text
	return [os.path.join(job.job_vault, name) for name in sorted(listed & set(names), key=lambda name: (rv.vault_version_number(name) or 0, name))
		if os.path.isdir(os.path.join(job.job_vault, name))]


def change_list_of(version_dir: str) -> str:
	'''The path of the change list of the version in version_dir, whatever its name counts.'''
	job_vault, name = os.path.split(version_dir)
	lists = [other for other in os.listdir(job_vault) if (match := VERSION_LIST.fullmatch(other)) is not None and match[1] == name]
	assert len(lists) == 1, lists
	return os.path.join(job_vault, lists[0])


def file_read_at(job_vault: str, folder_name: str, rel: str):
	'''(device, inode) of what the version in folder_name reads at rel, by the oracle's own walk; None when it reads nothing there.'''
	place = landing(job_vault, folder_name, rel)
	if place is None:
		return None
	st = os.lstat(os.path.join(job_vault, *place))
	return st.st_dev, st.st_ino


def folder_before(version: str) -> str:
	'''The name of the folder of the version before version.'''
	job_vault, name = os.path.split(version)
	return max((other for other in os.listdir(job_vault) if version_number(other) is not None and version_number(other) < version_number(name)), key=version_number)


def reads_the_file_before(version: str, rel: str, was: str = None) -> bool:
	'''
	Whether rel of version is the very file the version before it reads at was (rel by default), as a file a batch moved or left
	alone is: no copy of it was made. What 0.54 showed by a chain link, design R shows by the inode a forward or a hard link reaches.
	'''
	job_vault, name = os.path.split(version)
	held = file_read_at(job_vault, name, rel)
	return held is not None and held == file_read_at(job_vault, folder_before(version), rel if was is None else was)


def carried_from_before(version: str, rel: str) -> bool:
	'''Whether rel of version is a file the version before it reads anywhere: reads_the_file_before() with no path to name.'''
	job_vault, name = os.path.split(version)
	inodes = {}
	read_view(job_vault, folder_before(version), inodes)
	return file_read_at(job_vault, name, rel) in inodes.values()


def daemon():
	'''The module that writes the vaults of the running test: rv, which a test patches to reach its batches.'''
	return rv


def run_backup(job: JobPaths, entries=None, **kwargs) -> list:
	'''
	One committed backup as the backuper runs it: empty entries delta generate against the latest version.
	kwargs override do_backup's keywords, such as keep_n_versions.
	'''
	options = dict(only_sync_attributes=True, keep_n_versions=0, backup_size_limit='0')
	options.update(kwargs)
	_, manifest, committed = rv.do_backup(
		OrderedDict() if entries is None else entries, job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, **options,
	)
	manifest.close()
	assert committed is True
	return committed_versions(job)


def compare_folders(job: JobPaths, entries: dict, folders: list, info=None, manifest=None, mount_table=None, **kwargs) -> tuple:
	'''
	What a comparison of folders (paths) finds, taken into entries as the backuper has it done, on its scan (info) and its database, or on ones made here: (the scan, the database, whether the
	whole tree is to be compared). The database is the caller's to close, None where one was not given and there is nothing to compare with.
	'''
	info = info or rv.get_vault_info(job.job_vault)
	opened = manifest is None and info.vault_info_dict and info.tree is None
	manifest = rv.VaultManifest(job.job_vault) if opened else manifest
	try:
		return info, manifest, rv.compare_scanned_folders(entries, folders, job.job_name, job.monitor, job.vault, info, manifest, mount_table or rv.current_mount_table(), **{'job': running_job(job.job_name), **kwargs})
	except BaseException:
		if opened:
			manifest.close()
		raise


def commit_with_a_subfolder_unlisted(job: JobPaths, monkeypatch, folder: str, subfolder: str) -> list:
	'''
	One committed batch that creates folder (a path ending with /) while the copy walk's open of subfolder (below it) fails with EIO,
	as a disk with a bad sector does: the version then holds subfolder, with a row, and the folders in it are in no version and have
	no rows, whatever the monitored tree holds there (what a later batch meets). The open answers again afterwards.
	'''
	failing = os.path.abspath(os.path.join(job.monitor, subfolder)).rstrip('/')
	broken = [True]
	def fail():
		if broken[0]:
			raise OSError(errno.EIO, os.strerror(errno.EIO), failing)
	on_folder_open(monkeypatch, failing, fail)
	try:
		return run_backup(job, OrderedDict([event_entry(job, folder, 'create')]))
	finally:
		broken[0] = False


def vault_unit(job_vault: str) -> 'rv.VaultUnit':
	'''
	A unit of vault work on job_vault, as a step of the daemon opens it before its first write (rv.VaultUnit), for a test that runs
	a step's code on its own with the real sync helper: every vault sync goes through a unit's handles, and one with none open is a bug.
	'''
	return rv.VaultUnit(job_vault, rv.PoolGuard([job_vault]))


def latest_version(job: JobPaths) -> 'rv.VaultEntry':
	info = rv.get_vault_info(job.job_vault)
	return info.vault_info_dict[next(reversed(info.vault_info_dict))]


def event_entry(job: JobPaths, rel: str, event: str, source_rel: str = None) -> tuple:
	'''A backup entry for rel (a folder when it ends with /) as the backuper queues it, moved from source_rel for a move.'''
	source = None if source_rel is None else os.path.join(job.monitor, source_rel)
	return os.path.join(job.monitor, rel), rv.BackupEntryValues(datetime.now().isoformat(), event, source)


def wait_until(predicate, timeout: float = 10.0, interval: float = 0.05, message: str = 'condition not met') -> None:
	deadline = time.monotonic() + timeout
	while time.monotonic() < deadline:
		if predicate():
			return
		time.sleep(interval)
	raise AssertionError(message)


def wait_for_committed_count(job: JobPaths, count: int, timeout: float = 10.0) -> list:
	wait_until(
		lambda: len(committed_versions(job)) >= count,
		timeout=timeout,
		message=f'expected >= {count} committed versions, got {committed_versions(job)} in {job.job_vault}',
	)
	return committed_versions(job)


def signatures_of(monkeypatch, path:str, answer) -> list:
	'''rv.get_fs_signatures() of path is answer(), and each call for it is in the list returned; of any other path [], as the monitor that the tests share can hold one that a test before left there.'''
	asked = []
	def signatures(p):
		if p != path:
			return []
		asked.append(os.path.realpath(p))
		return answer()
	monkeypatch.setattr(rv, 'get_fs_signatures', signatures)
	return asked


class SeenControl(rv.JobControl):
	'''A JobControl that a test can wait on: committed is set as the attempt commits a backup, or finds nothing to back up, until the test clears it or the next attempt starts.'''
	def __init__(self, *args, **kwargs):
		super().__init__(*args, **kwargs)
		self.committed = threading.Event()

	def start_attempt(self, *args):
		self.committed.clear()
		super().start_attempt(*args)

	def mark_committed(self):
		super().mark_committed()
		self.committed.set()


def running_job(name: str = 'job', **kwargs) -> rv.JobControl:
	'''The JobControl of a job named so whose attempt runs, as run_job() has it when it starts the attempt's threads.'''
	control = rv.JobControl(name, **kwargs)
	control.start_attempt()
	return control


def flag_up() -> threading.Event:
	'''A set flag: of a filesystem that is there.'''
	flag = threading.Event()
	flag.set()
	return flag


def jobs_take(monkeypatch, permits):
	'''Every JobControl made from now on has permits as the set that its copies, removals and compares take.'''
	class Taking(rv.JobControl):
		def __init__(self, *args, **kwargs):
			super().__init__(*args, **kwargs)
			self.copy_permits = permits
	monkeypatch.setattr(rv, 'JobControl', Taking)


class FakePool:
	'''
	mergerfs pools in a fake mount table file: a fuse.mergerfs line per pool and an xfs or f2fs line per branch, mount
	ids counted up from 100. read() stands in for rv.read_pool_branches, statx_mount() for rv.statx_mount, whose
	unique mount ids count up from 1000 on every mount, and option_reader() for os.getxattr's reads of a pool's options and of its
	branch list's modes (user.mergerfs.branches, set_mode()). An f2fs branch's source is a /dev/mapper-like link to a dm-<n>
	device in tmp_path/dev, with its cp_status in f2fs_sysfs, found by its major:minor in sys_dev_block, which has the root filesystem's too and any
	add_mount() is given, until unplug(). Every change rewrites the file and wakes the monitor.
	os.statvfs is stood in for from the start, through monkeypatch (statvfs_reader()): a branch, or a disk mounted below one
	(add_mount()), that set_read_only() made read-only answers ST_RDONLY in f_flag, for itself and for every path on it.
	A pool's branches can be folders of disks instead (round 0.56.2, spec section 9): add(..., fstype=None) writes the pool's line alone, over
	folders of disks add_mount() mounted, and mark() gives a folder mergerfs's branch marker (the file, made for real, or the attribute, which
	option_reader() answers). statx_mount() answers a path that is no mount root with the unique id of the mount holding it, as statx does.
	'''
	ROOT_LINE = '22 1 8:1 / / rw - ext4 /dev/sda1 rw\n'
	# the root filesystem's major:minor in ROOT_LINE, which add_mount() gives a bind of a root-filesystem folder, and its unique mount id
	ROOT_DEVICE = '8:1'
	ROOT_UNIQUE_ID = 1
	# ckpt_flags as the live f2fs disks show them: CP_CRC_RECOVERY_FLAG (0x40) | CP_COMPACT_SUM_FLAG (0x4)
	F2FS_WHOLE = 0x44
	# what a pool's control file answers until set_option() changes it: mergerfs 2.42.0's defaults (both exdev options passthrough, the create
	# policy pfrd, ignorepponrename false, every action policy epall). The job vault's wait reads category.create, ignorepponrename where the
	# create policy may keep paths, and category.action (round 0.56.1); the exdev options are answered for the tests that set a symlink mode,
	# whose pins show the wait never reads them. A restore of a folder reads the policy of single action functions (func.<name>, round 0.56.3)
	# version is what the control file gives of itself, asked where a disk refuses the user that asks (lists_as_its_server(), round 0.56.8)
	OPTION_DEFAULTS = {'link-exdev': 'passthrough', 'rename-exdev': 'passthrough', 'category.create': 'pfrd', 'ignorepponrename': 'false',
		'category.action': 'epall', 'version': '2.42.0'}
	OPTION_PREFIX = 'user.mergerfs.'
	# func.<name> for each function of mergerfs's action category
	ACTION_FUNCTIONS = tuple(f'func.{name}' for name in ('chmod', 'chown', 'link', 'removexattr', 'rename', 'rmdir', 'setxattr', 'truncate', 'unlink', 'utimens'))

	def __init__(self, tmp_path, monkeypatch, monitor):
		self.tmp_path = str(tmp_path)
		self.monkeypatch = monkeypatch
		self.monitor = monitor
		self.mountinfo_path = os.path.join(self.tmp_path, 'fake_mountinfo')
		self.f2fs_sysfs = os.path.join(self.tmp_path, 'sys_fs_f2fs')
		self.sys_dev_block = os.path.join(self.tmp_path, 'sys_dev_block')
		self.next_id = 100
		self.next_unique_id = 1000
		# (real mount point, line, mountinfo id, unique id), in kernel order
		self.lines = []
		# real mount point -> (fstype, source, mountinfo id) of its last mount
		self.mounted_as = {}
		# real mount point of a pool -> its branch list as mergerfs gives it
		self.pools = {}
		self.unreadable_pools = {}
		# real path -> errno its statx raises (fail_disk())
		self.failing = {}
		self.reads = 0
		# real mount point of a pool -> {option: value} set_option() gave it, over OPTION_DEFAULTS
		self.options = {}
		# (real mount point of a pool, option) for each option its control file answered (option_reader())
		self.option_reads = []
		# real mount point of a pool -> {real branch: mode} set_mode() gave, over RW for every branch its list holds
		self.modes = {}
		# the real mount points of the pools whose control file answers ENODATA for user.mergerfs.branches, as a mergerfs that does not give
		# it does; the modes set_mode() gave are kept, as such a mergerfs may hold them (a mount option) and tell nothing of them
		self.no_modes = set()
		# how many reads of user.mergerfs.branches option_reader() answered (they are not in option_reads)
		self.mode_reads = 0
		# the real paths of the filesystems (a branch, or a disk mounted below one) set_read_only() made read-only, and the real path
		# os.statvfs was asked of for each call on or below a branch of a pool of this table
		self.read_only = set()
		self.statvfs_reads = []
		# real mount point -> the major:minor add_mount() was given for it, or f2fs_source() chose for an f2fs disk (0:<its first mountinfo
		# id>), which its line keeps at every mount() of it, as the kernel keeps a disk's major:minor across a remount, and which outlives
		# drop(): a path keeps its first device across drop(), whatever is mounted there after (but for a device add_mount() is given); a path with none gets 0:<its mountinfo id>
		# at each mount (major_minor() reads what the table shows now)
		self.devices = {}
		# real path of a folder -> the value of the attribute user.mergerfs.branch mark() gave it, which option_reader() answers
		self.marker_attributes = {}
		monkeypatch.setattr(os, 'statvfs', self.statvfs_reader(os.statvfs))
		self.add_block_device(self.ROOT_DEVICE, 'sda1')
		self.write()

	def write(self):
		# whole or not at all, as the kernel's table reads: a job reading it half written would see the monitored filesystem change
		with open(self.mountinfo_path + '.new', 'w', encoding='utf-8') as f:
			f.write(self.ROOT_LINE + ''.join(line for _, line, _, _ in self.lines))
		os.replace(self.mountinfo_path + '.new', self.mountinfo_path)
		self.monitor.wake()

	def named(self, branch:str) -> str:
		'''A bare name is a folder in tmp_path/disks.'''
		return os.path.join(self.tmp_path, 'disks', branch) if '/' not in branch else branch

	def branch_path(self, branch:str) -> str:
		return os.path.realpath(self.named(branch))

	def line(self, mount_point:str, fstype:str, source:str, mount_id:int = None) -> tuple:
		'''A mount's line: its major:minor the one add_mount() was given for mount_point, or an f2fs disk's (f2fs_source()), kept in self.devices, else 0:<its mountinfo id>.'''
		if mount_id is None:
			mount_id = self.next_id
			self.next_id += 1
		self.next_unique_id += 1
		self.mounted_as[mount_point] = (fstype, source, mount_id)
		device = self.devices.get(mount_point, f'0:{mount_id}')
		return mount_point, f'{mount_id} 22 {device} / {fstab_escape(mount_point)} rw - {fstype} {source} rw\n', mount_id, self.next_unique_id

	def f2fs_source(self, branch:str) -> str:
		'''
		A /dev/mapper-like link to a dm-<n> device for a new f2fs branch, whose cp_status says it is whole. The sysfs block link is keyed by the
		major:minor the table shows for the branch, which add_mount() was given (self.devices) or is 0:<its mountinfo id>, and is kept in self.devices
		so a mount() of the disk shows it again, as the kernel keeps a disk's major:minor across a remount.
		'''
		device = f'dm-{self.next_id}'
		real = os.path.realpath(branch)
		major_minor = self.devices.setdefault(real, f'0:{self.next_id}')
		os.makedirs(os.path.join(self.tmp_path, 'dev', 'mapper'), exist_ok=True)
		source = os.path.join(self.tmp_path, 'dev', 'mapper', os.path.basename(branch))
		os.symlink(os.path.join('..', device), source)
		os.makedirs(os.path.join(self.f2fs_sysfs, device, 'stat'))
		self.set_f2fs_flags(source, self.F2FS_WHOLE)
		self.add_block_device(major_minor, device)
		return source

	def add_block_device(self, major_minor:str, device:str):
		'''/sys/dev/block/<major:minor> leading to a device folder named device, as sysfs has it.'''
		os.makedirs(self.sys_dev_block, exist_ok=True)
		os.makedirs(os.path.join(self.tmp_path, 'sys_devices', device), exist_ok=True)
		link = os.path.join(self.sys_dev_block, major_minor)
		if os.path.lexists(link):
			# another mount of the same device: a bind of a root-filesystem folder shown as an f2fs one
			os.unlink(link)
		os.symlink(os.path.join('..', 'sys_devices', device), link)

	def unplug(self, mount_point:str) -> str:
		'''The kernel removes the device of the disk at mount_point, which stays mounted: its /sys/dev/block link goes. Its major:minor.'''
		major_minor = self.major_minor(mount_point)
		os.remove(os.path.join(self.sys_dev_block, major_minor))
		return major_minor

	def f2fs_status(self, branch:str) -> str:
		'''The cp_status file of an f2fs branch.'''
		source = self.mounted_as[self.branch_path(branch)][1]
		return os.path.join(self.f2fs_sysfs, os.path.basename(os.path.realpath(source)), 'stat', 'cp_status')

	def set_f2fs_flags(self, source:str, flags:int):
		with open(os.path.join(self.f2fs_sysfs, os.path.basename(os.path.realpath(source)), 'stat', 'cp_status'), 'w') as f:
			f.write(f'{flags:x}\n')

	def add(self, mount_point:str, branches:list, fstype:'str | list | None' = 'xfs') -> list:
		'''
		A pool at mount_point over branches (paths, or bare names made in tmp_path/disks) of fstype xfs or f2fs, or of any type the
		mount table names (ntfs3, fuseblk), or of a list of types, one for each branch; the branches' real paths. fstype None: the pool's
		line alone, its branches folders (made when missing) of the disks add_mount() mounted, or of none, each held by the mount above it.
		'''
		os.makedirs(mount_point, exist_ok=True)
		pool = os.path.realpath(mount_point)
		listed = [self.named(b) for b in branches]
		for branch in listed:
			os.makedirs(branch, exist_ok=True)
		real = [os.path.realpath(b) for b in listed]
		if fstype is None:
			self.pools[pool] = listed
			self.lines.append(self.line(pool, 'fuse.mergerfs', 'pool'))
			self.write()
			return real
		types = [fstype] * len(real) if isinstance(fstype, str) else list(fstype)
		# one type for each branch: a length check, as zip(strict=True) needs Python 3.10 and pyproject says 3.9
		if len(types) != len(real):
			raise ValueError(f'{len(types)} filesystem types for {len(real)} branches')
		self.pools[pool] = listed
		self.lines.append(self.line(pool, 'fuse.mergerfs', 'pool'))
		self.lines.extend(self.line(b, kind, self.f2fs_source(b) if kind == 'f2fs' else '/dev/fake') for b, kind in zip(real, types))
		self.write()
		return real

	def add_mount(self, mount_point:str, fstype:str = 'xfs', device:str = None) -> str:
		'''
		A plain mount (source /dev/fake, or an f2fs one's as add() makes it) at mount_point, made when missing; its real path. device: its
		major:minor in the table, kept at every mount() of it (ROOT_DEVICE for a bind of a root-filesystem folder). By default an f2fs disk's
		is 0:<its first mountinfo id>, kept alike (f2fs_source()), and any other disk's, at a path with none kept, 0:<its mountinfo id> at each
		mount. A path with a device kept (an f2fs disk's, kept by f2fs_source(), or one add_mount() was given) keeps it across drop() and
		mount(), whatever is mounted there after (but for a device add_mount() is given then).
		'''
		os.makedirs(mount_point, exist_ok=True)
		real = os.path.realpath(mount_point)
		if device is not None:
			self.devices[real] = device
			if fstype != 'f2fs' and not os.path.lexists(os.path.join(self.sys_dev_block, device)):
				self.add_block_device(device, f'disk-{device}')
		self.lines.append(self.line(real, fstype, self.f2fs_source(real) if fstype == 'f2fs' else '/dev/fake'))
		self.write()
		return real

	def mark(self, folder:str, kind:str) -> str:
		'''
		folder (a path, or a bare name made in tmp_path/disks) given mergerfs's branch marker on itself, never through a pool (round 0.56.2,
		spec section 9): kind 'file', the entry .mergerfs.branch made in it for real; 'attribute_with_a_value' or 'attribute_empty', the attribute
		user.mergerfs.branch with the value b'1' or none, kept in marker_attributes, which option_reader() answers. Its real path.
		'''
		real = self.branch_path(folder)
		if kind == 'file':
			open(os.path.join(real, '.mergerfs.branch'), 'x').close()
		elif kind in ('attribute_with_a_value', 'attribute_empty'):
			self.marker_attributes[real] = b'1' if kind == 'attribute_with_a_value' else b''
		else:
			raise ValueError(f'no marker of kind {kind!r}')
		return real

	def unique_id(self, path:str) -> int:
		'''
		The unique mount id statx_mount() gives path now (without its errors): of the topmost mount at path, or, for a path that is no mount point
		(a folder), of the mount holding it, the root filesystem's (ROOT_UNIQUE_ID) where none does ('/' included).
		'''
		real = os.path.realpath(path)
		on_top = [unique_id for point, _, _, unique_id in self.lines if point == real]
		if on_top:
			return on_top[-1]
		above = [(len(point), index) for index, (point, _, _, _) in enumerate(self.lines) if real.startswith(point.rstrip('/') + '/')]
		return self.lines[max(above)[1]][3] if above else self.ROOT_UNIQUE_ID

	def mountinfo_id(self, mount_point:str) -> bytes:
		'''The mountinfo id of the topmost mount at mount_point now, as the parsed table holds it (bytes).'''
		real = os.path.realpath(mount_point)
		return str([mount_id for point, _, mount_id, _ in self.lines if point == real][-1]).encode()

	def major_minor(self, mount_point:str) -> str:
		'''The major:minor the line of the topmost mount at mount_point shows now, which the sysfs block link of an f2fs disk is keyed by.'''
		real = os.path.realpath(mount_point)
		return [line.split()[2] for point, line, _, _ in self.lines if point == real][-1]

	def join(self, pool_mount:str, mount_point:str, name:str) -> str:
		'''A new disk mounted at mount_point joins the pool at pool_mount as a branch, its folder name; the branch's real path.'''
		branch = os.path.join(self.add_mount(mount_point), name)
		os.makedirs(branch, exist_ok=True)
		self.pools[os.path.realpath(pool_mount)].append(branch)
		self.write()
		return branch

	def leave(self, pool_mount:str, branch:str):
		'''
		The branch is taken out of the pool at pool_mount's list, as through mergerfs's control file (user.mergerfs.branches):
		its disk stays mounted, and the mount table does not change.
		'''
		real = self.branch_path(branch)
		listed = self.pools[os.path.realpath(pool_mount)]
		listed[:] = [b for b in listed if os.path.realpath(b) != real]

	def come_back(self, pool_mount:str, branch:str):
		'''The branch is listed again by the pool at pool_mount, last, as mergerfs's control file appends it.'''
		self.pools[os.path.realpath(pool_mount)].append(self.named(branch))

	def drop(self, branch:str):
		'''
		The branch's (or a pool's) line goes; its folder stays, as a disk's mount point does, and so do the files in it, which a real unmounted
		disk's mount point would not show: a branch still listed by its pool and dropped keeps what it held, so an rm on it removes data in the
		fake, where a real pool's rm on that path finds nothing. A test that wants the branch to hold nothing empties it first.
		'''
		real = self.branch_path(branch)
		self.lines = [line for line in self.lines if line[0] != real]
		self.write()

	def mount(self, branch:str, same_id:bool = False):
		'''
		The branch (or a pool) is mounted again: a new unique mount id, and a new mountinfo id unless same_id, as the
		kernel reuses them. Its line, if it still has one, goes and the new one comes last, as an unmount and a mount show
		in the kernel's table.
		'''
		real = self.branch_path(branch)
		fstype, source, mount_id = self.mounted_as[real]
		self.lines = [line for line in self.lines if line[0] != real]
		self.lines.append(self.line(real, fstype, source, mount_id if same_id else None))
		self.write()

	def fail_disk(self, branch:str, err:int = errno.EIO):
		'''
		The branch's filesystem shuts down and stays mounted, as a dying disk's does: an f2fs one sets CP_ERROR_FLAG
		in its checkpoint and still answers statx, any other one (or a pool) fails statx with err, as XFS does.
		'''
		real = self.branch_path(branch)
		fstype, source, _ = self.mounted_as[real]
		if fstype == 'f2fs':
			self.set_f2fs_flags(source, self.F2FS_WHOLE | 0x8)
		else:
			self.failing[real] = err
		self.write()

	def recover(self, branch:str):
		'''The failure fail_disk() gave the branch ends.'''
		real = self.branch_path(branch)
		fstype, source, _ = self.mounted_as[real]
		if fstype == 'f2fs':
			self.set_f2fs_flags(source, self.F2FS_WHOLE)
		self.failing.pop(real, None)
		self.write()

	def unreadable(self, mount_point:str, err:int = errno.ENOTSUP):
		self.unreadable_pools[os.path.realpath(mount_point)] = err
		self.write()

	def set_option(self, pool_mount:str, name:str, value):
		'''
		The option name (what follows user.mergerfs.) of the pool at pool_mount, as its control file answers it from now on: value a
		str, or an int, the errno its read raises (ENODATA: a mergerfs that does not know the name). Not 'branches': that is the pool's
		list with its modes, answered by set_mode() (ValueError here, as option_reader() would never reach the option). A func.<name> of
		ACTION_FUNCTIONS sets that function apart from its category; category.action sets every function, as mergerfs does (one whose read
		raises an errno goes on raising it: what a mergerfs does not know no policy changes).
		'''
		if name == 'branches':
			raise ValueError("user.mergerfs.branches is the pool's list with its modes: set_mode() sets them")
		options = self.options.setdefault(os.path.realpath(pool_mount), {})
		if name == 'category.action':
			for function in self.ACTION_FUNCTIONS:
				if isinstance(options.get(function), str):
					del options[function]
		options[name] = value

	def option_answer(self, pool:str, name:str) -> 'str | int | None':
		'''
		What the control file of the pool at the real path pool answers for the option name: its value, the errno its read raises, or None for a
		name the stand-in does not know. func.<name> of ACTION_FUNCTIONS: what set_option() set apart for it, else the last policy of
		category.action's value, or that value's errno. category.action: its own list, then each policy a function was set apart to, each once.
		'''
		options = {**self.OPTION_DEFAULTS, **self.options.get(pool, {})}
		category = options['category.action']
		if name in self.ACTION_FUNCTIONS:
			return options.get(name, category if isinstance(category, int) else category.split(',')[-1])
		if name == 'category.action' and isinstance(category, str):
			apart = [options[function] for function in self.ACTION_FUNCTIONS if isinstance(options.get(function), str)]
			return ','.join(dict.fromkeys(category.split(',') + apart))
		return options.get(name)

	def set_mode(self, pool_mount:str, branch:str, mode:'str | None'):
		'''
		The mode of branch in the pool at pool_mount's list, as its control file answers user.mergerfs.branches from now on (RW, RO or NC;
		every branch is RW until set). mode None: that read answers ENODATA, as a mergerfs that does not give it, for every branch (branch
		is not read then; the modes set before are kept, and answered again once a mode is set), until a mode is set again.
		'''
		pool = os.path.realpath(pool_mount)
		if mode is None:
			self.no_modes.add(pool)
		else:
			self.no_modes.discard(pool)
			self.modes[pool] = {**self.modes.get(pool, {}), self.branch_path(branch): mode}

	def set_read_only(self, branch:str, read_only:bool = True):
		'''
		The filesystem mounted at branch (a branch of a pool of this table, or a disk mounted below one, add_mount()) read-only, as a mount
		-o ro or an error remount leaves it (os.statvfs's ST_RDONLY, for it and for every path on it that no deeper mount holds), or writable
		again. The stand-in takes the deepest of the marked paths and mount points above a path. A branch that is a folder of a mounted disk
		(join(), or a bare name, made a folder in tmp_path/disks) marks that folder's subtree alone, where a real read-only remount of its disk
		would make the whole disk answer so, its siblings too: to model such a disk, mark its mount point (add_mount()).
		'''
		if read_only:
			self.read_only.add(self.branch_path(branch))
		else:
			self.read_only.discard(self.branch_path(branch))

	def statvfs_reader(self, real_statvfs):
		'''
		A stand-in for os.statvfs: the answer of real_statvfs, the function current when it was made, with ST_RDONLY added to f_flag for a
		path on a filesystem set_read_only() made read-only: the deepest of the marked paths and the table's mount points that is the path
		or above it decides, so a disk mounted below a read-only branch (add_mount()) is writable, and one marked below a writable branch is
		read-only. A call on a branch of a pool of this table, or on a path below one (by its real path), is recorded in statvfs_reads.
		'''
		def statvfs(path):
			found = real_statvfs(path)
			if not isinstance(path, (str, bytes, os.PathLike)):
				return found
			real = os.path.realpath(os.fsdecode(path))
			if any(real == branch or real.startswith(branch + '/') for branches in self.pools.values()
					for branch in map(os.path.realpath, branches)):
				self.statvfs_reads.append(real)
			if not self.is_read_only(real):
				return found
			return os.statvfs_result(tuple(found[:8]) + (found.f_flag | os.ST_RDONLY,) + tuple(found[9:]), {'f_fsid': found.f_fsid})
		return statvfs

	def is_read_only(self, real:str) -> bool:
		'''Whether the path real (a real path) is on a filesystem set_read_only() made read-only (statvfs_reader()).'''
		deepest = ''
		for point in [point for point, _, _, _ in self.lines] + list(self.read_only):
			if (real == point or real.startswith(point.rstrip('/') + '/')) and len(point) >= len(deepest):
				deepest = point
		return deepest in self.read_only

	def option_reader(self, real_getxattr):
		'''
		A stand-in for os.getxattr: a read of user.mergerfs.<option>, an option option_answer() knows, on the control file of a pool of this
		table answers its value (UTF-8 bytes, as mergerfs gives it) or raises its errno, and is
		recorded in option_reads; one of user.mergerfs.branches answers each branch of the pool's list as listed, with its mode
		(set_mode(); RW by default), colon-joined as mergerfs 2.42.0 gives it, or ENODATA, counted in mode_reads and not recorded in
		option_reads; one of user.mergerfs.branch on a folder mark() gave that attribute answers its value; every other call goes to real_getxattr,
		the function current when it was made.
		'''
		def getxattr(path, attribute, *args, **kwargs):
			if isinstance(path, (str, bytes, os.PathLike)) and isinstance(attribute, (str, bytes)):
				spelled, name = os.fsdecode(path), os.fsdecode(attribute)
				if name == 'user.mergerfs.branch' and os.path.realpath(spelled) in self.marker_attributes:
					return self.marker_attributes[os.path.realpath(spelled)]
				if os.path.basename(spelled) == rv.MERGERFS_CONTROL_FILE and name.startswith(self.OPTION_PREFIX):
					pool = os.path.realpath(os.path.dirname(spelled))
					option = name[len(self.OPTION_PREFIX):]
					if pool in self.pools and option == 'branches':
						self.mode_reads += 1
						if pool in self.no_modes:
							raise OSError(errno.ENODATA, os.strerror(errno.ENODATA), spelled)
						modes = self.modes.get(pool, {})
						return ':'.join(f'{branch}={modes.get(os.path.realpath(branch), "RW")}' for branch in self.pools[pool]).encode()
					value = self.option_answer(pool, option) if pool in self.pools else None
					if value is not None:
						self.option_reads.append((pool, option))
						if isinstance(value, int):
							raise OSError(value, os.strerror(value), spelled)
						return value.encode()
			return real_getxattr(path, attribute, *args, **kwargs)
		return getxattr

	def through_pool(self, path:str) -> 'str | None':
		'''
		path, below a branch of a pool of this table, at the same place below the pool's mount point, when no branch of that pool holds anything
		at that place (the pool shows a place while any branch holds a part of it); None for a path on no branch, or one a branch still holds.
		'''
		for pool, branches in self.pools.items():
			for branch in branches:
				for spelled in {branch.rstrip('/'), os.path.realpath(branch)}:
					if path.startswith(spelled + '/'):
						rel = path[len(spelled) + 1:]
						if any(os.path.lexists(os.path.join(other, rel)) for other in branches):
							return None
						return os.path.join(pool, rel)
		return None

	def removal_carrier(self, real_run):
		'''
		A stand-in for multiCMD.run_command: an rm -rf of a path below a branch of a pool of this table (remove_staged()'s, on each disk) runs, then
		the same rm of the path at the same place below the pool's mount point once no branch of the pool holds anything there (through_pool()),
		as a fake pool's branches hold nothing of what the pool shows, which a real pool shows until its last part is gone: an rm that fails on
		one disk leaves the pool's view of the place as it was, and the disk's rms that succeed carry it only when the last part goes; the branch's
		own rm is what it returns. The carried rms run one at a time, as the disks' rms run side by side and the check and the rm over one tree
		would trip on each other. Every other call goes to real_run, the function current when it was made.
		'''
		lock = threading.Lock()
		def run(command, *args, **kwargs):
			task = real_run(command, *args, **kwargs)
			if list(command[:2]) == ['rm', '-rf']:
				with lock:
					carried = [place for place in map(self.through_pool, command[2:]) if place is not None]
					if carried:
						real_run(['rm', '-rf'] + carried, *args, **kwargs)
			return task
		return run

	def statx_mount(self, path:str) -> tuple:
		'''
		(unique mount id, whether path is a mount root) as rv.statx_mount gives them, and its errors. A path that is no mount root has the id
		of the mount holding it, as statx gives it: the topmost mount at the longest mount point of the table above it, the root
		filesystem's (ROOT_UNIQUE_ID) where none is.
		'''
		real = os.path.realpath(path)
		code = self.failing.get(real)
		if code is None and not os.path.lexists(real):
			code = errno.ENOENT
		if code is not None:
			raise OSError(code, os.strerror(code), path)
		if real == '/':
			return self.ROOT_UNIQUE_ID, True
		return self.unique_id(real), any(point == real for point, _, _, _ in self.lines)

	def read(self, mount_point:str) -> list:
		self.reads += 1
		pool = os.path.realpath(mount_point)
		err = self.unreadable_pools.get(pool, None if pool in self.pools else errno.ENODATA)
		if err is not None:
			raise OSError(err, os.strerror(err), os.path.join(mount_point, '.mergerfs'))
		return list(self.pools[pool])


class ThroughThePool(AssertionError):
	'''A rename through the fake pool's view, which recording_renames() refuses to pass on.'''


def recording_renames(monkeypatch, pool, disks, through=False, noted=None, only=None) -> tuple:
	"""
	os.rename recorded from now on, wrapping the function current here: (the renames on disks, those through the fake pool mounted at
	pool), each as (source, dest) under its folder's real path. FakePool has no union: what is written through the pool lands in the
	folder at pool alone, the pool's view. So a rename on a disk runs and is carried to the view, as a pool shows a place while any disk
	holds a part of it: the destination's place is made in the view, an empty folder, when it is missing there; and once no disk holds
	the source's place, the view's is renamed onto the destination's where that is an empty folder, its times kept, or else removed. A
	rename through the pool runs when through is true; otherwise it would move the view alone and no disk's part, so it is recorded, not
	passed on, and raises ThroughThePool. With through 'disks' it is carried as mergerfs makes a rename that keeps no path (each disk
	holding a part of the source renames it, carried()). With through 'one disk' it is split as mergerfs makes one under a rename policy
	that picks one disk (split()); only, a function of (source, dest) as recorded, says which renames through the pool are split (None:
	all), each other one carried as with 'disks'. Any other rename runs, unrecorded. noted, a file, also gets each record appended
	as a JSON line (renames_noted() reads them back): a run in a forked child, a crash run's retry, fills lists its test cannot see.
	"""
	real, on_disks, through_pool = os.rename, [], []
	pool = os.path.realpath(pool)
	def place(path):
		path = os.fsdecode(path)
		return os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path))
	def rel_on_a_disk(path):
		return next((os.path.relpath(path, disk) for disk in disks if path.startswith(disk + '/')), None)
	def carried(at, to):
		'''
		The rename through the pool of at onto to, as mergerfs makes one that keeps no path (its rename on every disk holding the source,
		the destination's folder made on a disk that lacks it): each disk's part of at is renamed to the destination's place on that disk,
		and the view's entry at at, what was written through the pool, onto to; with neither, ENOENT. The moves on the disks are the pool's,
		not recorded. The view's destination is made only where the view held the source: a part that only a disk holds (made on it by hand)
		is no entry of the view, which FakePool, with no union, does not show, so the destination shows in the view only for what was written through it.
		'''
		gone, made = os.path.relpath(at, pool), os.path.relpath(to, pool)
		parts = [disk for disk in disks if os.path.lexists(os.path.join(disk, gone))]
		if not parts and not os.path.lexists(at):
			raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), at)
		for disk in parts:
			os.makedirs(os.path.dirname(os.path.join(disk, made)), exist_ok=True)
			real(os.path.join(disk, gone), os.path.join(disk, made))
		if os.path.lexists(at):
			os.makedirs(os.path.dirname(to), exist_ok=True)
			real(at, to)
	def split(at, to):
		'''
		The rename through the pool of the folder at onto to as mergerfs makes one under a rename policy that picks one disk (pool-P1, on
		2.42.0: epmfs and the like; or a disk that turned read-only): the first of disks holding a part of at (the harness's own model, not a measurement: docs/deps.md's VM (1) saw a folder held on two disks, renamed into a folder only one disk
		holds, move only the part on that destination's disk, and the first disk holding a part is not always that one)
		renames it to the destination's place on that disk, every other disk keeps its part under the old name, and it answers done. The
		view's entry at at, what was written through the pool, goes onto to as carried() takes it; then, as a pool shows a place while any
		disk holds a part of it, the view holds at again, a copy of each part kept (copytree(), links as links): FakePool has no union, so
		that copy is what a listing of at through the pool finds of them, and it goes with the last of them (the carry of a rename on a
		disk, rename() below: the destination holds the view's entries by then, so the copy is removed). With no disk holding a part it
		is carried(). The folder's record (ROOT_META_XATTR, a version folder's) stays with the part kept: mergerfs's setxattr, under its
		default action policy epall, goes to every disk holding the path, so each part holds the record the pool wrote (when it was there
		to take it), and a getxattr at the old name through the pool, which the first disk holding the path answers, still reads it. The
		copy takes the record the view's entry held, since a part a test made by hand holds none (tree_on_the_disks() makes it without).
		'''
		gone, made = os.path.relpath(at, pool), os.path.relpath(to, pool)
		parts = [disk for disk in disks if os.path.lexists(os.path.join(disk, gone))]
		if not parts:
			return carried(at, to)
		os.makedirs(os.path.dirname(os.path.join(parts[0], made)), exist_ok=True)
		real(os.path.join(parts[0], gone), os.path.join(parts[0], made))
		record = None
		if os.path.lexists(at):
			try:
				record = os.getxattr(at, rv.ROOT_META_XATTR, follow_symlinks=False)
			except OSError as e:
				# no record: a folder that is no version's, or no attributes where this runs (not root: Linux answers ENODATA for trusted.*)
				if e.errno not in (errno.ENODATA, errno.ENOTSUP):
					raise
			os.makedirs(os.path.dirname(to), exist_ok=True)
			real(at, to)
		for disk in parts[1:]:
			shutil.copytree(os.path.join(disk, gone), at, symlinks=True, dirs_exist_ok=True)
		if record is not None and parts[1:]:
			os.setxattr(at, rv.ROOT_META_XATTR, record, follow_symlinks=False)
	def record(kind, records, at, to):
		records.append((at, to))
		if noted is not None:
			# one JSON line a record: a name may hold a newline or bytes that are no UTF-8 (the crash batches'), which json escapes
			with open(noted, 'a', encoding='ascii') as f:
				f.write(json.dumps([kind, at, to]) + '\n')
	def rename(source, dest, *args, **kwargs):
		at, to = place(source), place(dest)
		if any(path == pool or path.startswith(pool + '/') for path in (at, to)):
			record('pool', through_pool, at, to)
			if through == 'one disk' and (only is None or only(at, to)):
				return split(at, to)
			if through in ('disks', 'one disk'):
				return carried(at, to)
			if not through:
				raise ThroughThePool(f'a rename through the pool: {at} -> {to}')
			return real(source, dest, *args, **kwargs)
		gone, made = rel_on_a_disk(at), rel_on_a_disk(to)
		real(source, dest, *args, **kwargs)
		if gone is None and made is None:
			return
		record('disk', on_disks, at, to)
		if made is not None and not os.path.lexists(os.path.join(pool, made)):
			os.mkdir(os.path.join(pool, made))
		if gone is not None and os.path.lexists(os.path.join(pool, gone)) and not any(os.path.lexists(os.path.join(disk, gone)) for disk in disks):
			view, onto = os.path.join(pool, gone), None if made is None else os.path.join(pool, made)
			if onto is not None and os.path.isdir(onto) and not os.path.islink(onto) and not os.listdir(onto):
				st = os.lstat(view)
				real(view, onto)
				os.utime(onto, ns=(st.st_atime_ns, st.st_mtime_ns), follow_symlinks=False)
			elif os.path.isdir(view) and not os.path.islink(view):
				shutil.rmtree(view)
			else:
				os.unlink(view)
	monkeypatch.setattr(os, 'rename', rename)
	return on_disks, through_pool


def renames_noted(noted) -> tuple:
	'''(the renames on the disks, those through the pool) that recording_renames(noted=noted) wrote to the file noted, in order; empty lists where it wrote nothing.'''
	on_disks, through_pool = [], []
	if os.path.exists(noted):
		with open(noted, encoding='ascii') as f:
			for line in f:
				kind, at, to = json.loads(line)
				(on_disks if kind == 'disk' else through_pool).append((at, to))
	return on_disks, through_pool


def skeleton_on_the_disks(skeleton, pool, held) -> None:
	'''
	The skeleton the fake pool's view holds at skeleton (in staging, where a cut hand-over left it) put on the disks' own staging, as a
	real pool keeps each part on the disk it was made on: held is {disk: the top-level names whose links that disk's part holds}, each
	link with the view's text, and each part with the view's times.
	'''
	rel, st = os.path.relpath(skeleton, pool), os.lstat(skeleton)
	for disk, names in held.items():
		os.makedirs(os.path.join(disk, rel))
		for name in names:
			os.symlink(os.readlink(os.path.join(skeleton, name)), os.path.join(disk, rel, name))
		os.utime(os.path.join(disk, rel), ns=(st.st_atime_ns, st.st_mtime_ns), follow_symlinks=False)


def scripted_watch(monkeypatch, monitor:str, reads:list, flag=None, queue=None, watches:dict = None, timeouts:list = None, **watch_kwargs) -> tuple:
	'''
	Run rv.watchFolder on monitor, in this thread, with an inotify that returns each item of reads in turn and then stops.
	An item is a list of (mask, name, cookie) on the root watch (wd 1), or of (mask, name, cookie, wd) on another folder's
	watch (each folder the watcher adds gets the next wd from 2), or a callable taking the queue and returning such a
	list. After the last item the fake clears rv.GREEN_LIGHT (conftest sets it again) and returns [].
	With watches (a dict), the watcher's own walk runs on the folders on disk, and the fake hands out watches as the kernel
	does, one per folder, kept in watches as (st_dev, st_ino) -> wd from 1 (the root): watching a folder that is gone
	raises ENOENT, and a folder watched again, at any name, gets its watch back.
	Returns (queue, flag). timeouts, a list when given, gets the milliseconds each read
	was given at most.
	The watcher asks the size of the inotify's queue before it follows a new mount table where a mount is followed (rv.queued_events()): the fake's holds nothing, a pipe nobody writes to, so a table is followed at once.
	'''
	queue = rv.ChangeEventQueue(monitor) if queue is None else queue
	flag = threading.Event() if flag is None else flag
	Event = namedtuple('Event', ['wd', 'mask', 'cookie', 'name'])
	pending = list(reads)
	nothing_queued, write_end = os.pipe()
	class FakeINotify:
		def __enter__(self):
			return self
		def __exit__(self, *args):
			return False
		def fileno(self):
			return nothing_queued
		def read(self, timeout=None):
			if timeouts is not None:
				timeouts.append(timeout)
			if not pending:
				rv.GREEN_LIGHT.clear()
				return []
			item = pending.pop(0)
			item = item(queue) if callable(item) else item
			return [Event(event[3] if len(event) > 3 else 1, event[0], event[2], event[1]) for event in item]
		def add_watch(self, path, mask):
			if watches is None:
				return 1
			st = os.stat(path)
			key = (st.st_dev, st.st_ino)
			if key not in watches:
				watches[key] = next_kernel_wd[0]
				next_kernel_wd[0] += 1
			return watches[key]
		def rm_watch(self, wd):
			if watches is not None:
				for key in [key for key, held in watches.items() if held == wd]:
					del watches[key]
	next_wd = [2]
	next_kernel_wd = [1]
	def initialize(inotify_obj, monitor_path, wdDic, watch_flags, newDirWds=None, **kwargs):
		# wd 1 is the root only: any other folder gets a watch of its own, which a scripted event names in its 4th field
		wd = 1 if monitor_path == monitor else next_wd[0]
		if wd != 1:
			next_wd[0] += 1
			if newDirWds is not None:
				newDirWds.add(wd)
		wdDic[wd] = monitor_path
		return wd
	monkeypatch.setattr(rv.inotify_simple, 'INotify', FakeINotify)
	if watches is None:
		monkeypatch.setattr(rv, 'initializeFolderWatchers', initialize)
	try:
		rv.watchFolder(monitor, queue, threading.Lock(), flag, **{'job': running_job(), **watch_kwargs})
	finally:
		os.close(nothing_queued)
		os.close(write_end)
	return queue, flag


def reverberator_script() -> str:
	'''What a test runs as reverberator.py in a process of its own: its entry point, never syncing the filesystem under the basetemp (daemon_without_syncfs.py).'''
	return os.path.abspath(os.path.join(os.path.dirname(__file__), 'daemon_without_syncfs.py'))


def watch_map_errors(inotify_obj, wd_dic: dict, monitor: str, skip_list=None, add_watch=None) -> tuple:
	'''
	A watcher's watch map checked both ways against the tree, once the watcher has read every event: (stale, missing).
	stale: each watch held that is not the one add_watch gives for its path, or whose path goes through a symlink below the
	root (add_watch follows one there, and the watcher's walk never does), as (wd, rel, what add_watch gave, 'gone', or
	'through a link'). missing: each folder of the tree the job watches (not skipped, not a symlink, on the root's
	filesystem: no inner mount) with no watch held, as its rel. add_watch is the real INotify.add_watch, when a test
	patched it; a watch the check adds goes again.
	'''
	flags = rv.inotify_simple.flags
	# the watcher's own mask, so a held watch keeps its mask; ONLYDIR and DONT_FOLLOW only steer the lookup
	mask = flags.MODIFY | flags.ATTRIB | flags.MOVED_FROM | flags.MOVED_TO | flags.CREATE | flags.DELETE | flags.DELETE_SELF | flags.MOVE_SELF | flags.UNMOUNT | flags.Q_OVERFLOW
	add = add_watch or rv.inotify_simple.INotify.add_watch
	root = monitor.rstrip('/') or '/'
	root_real = os.path.realpath(root)
	held = {wd: path.rstrip('/') or '/' for wd, path in list(wd_dic.items())}
	stale, missing, added = [], [], []
	def watch_of(path):
		try:
			got = add(inotify_obj, path, mask | flags.ONLYDIR | flags.DONT_FOLLOW)
		except OSError:
			return 'gone'
		if got not in held and got not in added:
			added.append(got)
		return got
	def through_link(path):
		return os.path.realpath(path) != (root_real if path == root else root_real.rstrip('/') + path[len(root.rstrip('/')):])
	for wd, path in held.items():
		got = watch_of(path)
		if got != wd:
			stale.append((wd, os.path.relpath(path, root), got))
		elif through_link(path):
			stale.append((wd, os.path.relpath(path, root), 'through a link'))
	root_dev = os.lstat(root).st_dev
	for base, dirs, _ in os.walk(root):
		for name in list(dirs):
			path = os.path.join(base, name)
			rel = os.path.relpath(path, root)
			st = os.lstat(path)
			if (skip_list is not None and skip_list.skips(rel + '/')) or os.path.islink(path) or st.st_dev != root_dev:
				dirs.remove(name)
				continue
			if watch_of(path) not in held:
				missing.append(rel)
	for wd in added:
		try:
			inotify_obj.rm_watch(wd)
		except OSError:
			pass
	return stale, missing
