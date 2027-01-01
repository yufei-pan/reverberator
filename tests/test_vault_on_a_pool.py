'''
A vault on a mergerfs pool never acts on its own short listing. mergerfs lists a folder that one of its disks cannot read by the other disks alone, with no error, and answers a look
at what that disk holds as at nothing; and it can leave a name out of every listing while a look by the name finds it, with every disk well. A batch that makes a folder of the version
before real, keeps one that is deleted by hard links, or hands the newest version over goes by such a listing, and so does the scan that takes up a cut one.

The stand-in: Mirrored, over the Disks of test_pool_short_listing.py. There the disks hold what a test put on them; here they follow the vault, as each folder of one is made from what the
pool's view holds at the moment it is listed, so a rename through the pool is one on the disks too.
'''
import contextlib
import errno
import os
import re
import shlex
import shutil
import stat
import sys
from collections import OrderedDict

import pytest

import reverberator as rv
from tests import version_view_ground_truth as view_truth
from tests.harness import committed_versions, event_entry, run_backup, seed_monitor, write_rule
from tests.test_crash_harness import lose_the_manifest
from tests.test_pool_cut import V1, V2, flushes, on_disk, skeleton_part, split_vault  # noqa: F401
from tests.test_pool_short_listing import A, B, FOLDER, Disks
from tests.test_r_scan import root_records
from tests.test_vault_units import textless_at
from tests.vault_oracle import check_vault, rows_match_vault, snapshot_tree, unlisted_changes, version_number

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


class Cut(BaseException):
	'''A kill at this point of a batch: nothing after it runs.'''


class Mirrored(Disks):
	'''
	The vault on a pool of v1 and v2, on both of which each folder lies: v1 holds everything, v2 all but the names in alone. What the daemon alone sees (asking()), never the test or its oracle:
	- fail(): v1 cannot read a folder of the view, by its inode, so wherever it is renamed to: its listing there is an error, the pool lists it without the names in alone, and no look finds one;
	- short_once(): the next listing of a folder that a function of the daemon makes, or a call below it, lacks the names in alone, and every look finds them;
	- never_lists(): no listing of the pool gives these names, and every look finds them;
	- ghosts: {a folder's path below the pool: names} that v1 holds there beside what the view has, which no listing of the pool gives and no look finds;
	- misses(): the next look at a path that a function of the daemon makes, or a call below it, finds nothing, with every disk well.
	A look at a path on a disk, below the job's folder there, is answered from the view as the listings are.
	An rm of the tree is run as rm runs through a pool: by the pool's listing, so that a folder with a name it does not see stays, with rm's error.
	'''
	def __init__(self, fake_pool, job, monkeypatch, *alone):
		self.real = {name: getattr(os, name) for name in ('scandir', 'listdir', 'lstat', 'stat', 'readlink', 'fstat')}
		self.mirroring, self.missed = False, None
		super().__init__(fake_pool, job.vault, monkeypatch, 'v1', 'v2')
		self.alone, self.bad, self.once, self.unlisted, self.asked, self.ghosts = set(alone), set(), None, set(), [], {}
		on_the_disks = os.scandir
		def scandir(path='.'):
			if not isinstance(path, int) and self.asking():
				disk = self.disk_of(path)
				if disk is not None:
					folder = os.path.abspath(os.fsdecode(path))
					self.asked.append((disk, os.path.relpath(folder, self.disks[disk])))
					self.mirror(disk, os.path.relpath(folder, self.disks[disk]))
					if disk == 'v1' and self.number(self.viewed(disk, folder)) in self.bad:
						raise OSError(errno.EIO, os.strerror(errno.EIO), folder)
					return on_the_disks(path)
			hidden = self.left_out(path)
			if not hidden:
				return on_the_disks(path)
			with on_the_disks(path) as entries:
				return _Listing([entry for entry in entries if entry.name not in hidden])
		def listdir(path='.'):
			hidden = self.left_out(path)
			return [name for name in self.real['listdir'](path) if name not in hidden]
		monkeypatch.setattr(os, 'scandir', scandir)
		monkeypatch.setattr(os, 'listdir', listdir)
		for name in ('lstat', 'stat', 'readlink'):
			monkeypatch.setattr(os, name, self.look(getattr(os, name)))
		monkeypatch.setattr(os.path, 'lexists', self.lexists)
		self.queue = rv.multiCMD.AsyncExecutor.run_command
		monkeypatch.setattr(rv.multiCMD.AsyncExecutor, 'run_command', lambda executor, command, *args, **kwargs: self.queue(executor, self.rm(command), *args, **kwargs))
		run_command = rv.multiCMD.run_command
		monkeypatch.setattr(rv.multiCMD, 'run_command', lambda command, *args, **kwargs: run_command(self.rm(command), *args, **kwargs))

	def asking(self, name=None):
		'''Whether the call now made is the daemon's, below its function name where one is given.'''
		frame, daemons = sys._getframe(1), False
		while frame is not None:
			file = frame.f_code.co_filename
			if file == rv.__file__:
				daemons = True
				if name is None or frame.f_code.co_name == name:
					return True
			elif os.path.dirname(file) == os.path.dirname(__file__) and file != __file__ and not daemons:
				return False
			frame = frame.f_back
		return False

	def number(self, path):
		try:
			return (self.real['fstat'](path) if isinstance(path, int) else self.real['lstat'](path)).st_ino
		except OSError:
			return None

	def place(self, path):
		return self.real['readlink'](f'/proc/self/fd/{path}') if isinstance(path, int) else os.path.abspath(os.fsdecode(path))

	def disk_of(self, path):
		place = self.place(path)
		return next((name for name, disk in self.disks.items() if place == disk or place.startswith(disk + '/')), None)

	def viewed(self, disk, place):
		return os.path.normpath(os.path.join(self.top, os.path.relpath(place, self.disks[disk])))

	def left_out(self, path):
		'''The names that a listing of path, a folder of the pool's view, lacks now.'''
		if not self.asking() or not self.place(path).startswith(self.top + '/'):
			return set()
		hidden = set(self.unlisted)
		if self.number(path) in self.bad:
			hidden |= self.alone
		if self.once is not None and self.once[0](path) and self.asking(self.once[1]):
			self.once = None
			hidden |= self.alone
		return hidden

	def look(self, real):
		def looking(path, *args, **kwargs):
			if not isinstance(path, int) and self.bad and kwargs.get('dir_fd') is None and self.asking():
				folder, name = os.path.split(os.path.abspath(os.fsdecode(path)))
				# what is below a name that is not seen is not either
				while len(folder) >= len(self.top):
					if name in self.alone and self.number(folder) in self.bad:
						raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), path)
					folder, name = os.path.split(folder)
			if isinstance(path, int) or kwargs.get('dir_fd') is not None or self.mirroring or not self.asking():
				return real(path, *args, **kwargs)
			if self.missed is not None and os.path.abspath(os.fsdecode(path)) == self.missed[0] and self.asking(self.missed[1]):
				self.missed = None
				raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), path)
			disk = self.disk_of(path)
			if disk is None or os.path.relpath(self.place(path), self.disks[disk]).count('/') < 1:
				return real(path, *args, **kwargs)
			# a disk holds what the view shows, as it is now, and its ghosts
			view = self.viewed(disk, self.place(path))
			rel, name = os.path.split(os.path.relpath(view, self.top))
			if disk == 'v1' and name in self.ghosts.get(rel, ()):
				return self.real['lstat'](self.top)
			if disk == 'v2' and self.alone.intersection(os.path.join(rel, name).split('/')):
				raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), path)
			if disk == 'v1' and self.number(os.path.dirname(view)) in self.bad:
				raise OSError(errno.EIO, os.strerror(errno.EIO), path)
			return real(view, *args, **kwargs)
		return looking

	def lexists(self, path):
		try:
			os.lstat(path)
		except (OSError, ValueError):
			return False
		return True

	def mirror(self, disk, rel):
		'''The folder at rel of the disk made as the view has it now, by the names that this disk holds, and its ghosts.'''
		self.mirroring = True
		self.as_viewed(disk, rel)
		self.mirroring = False
		for name in self.ghosts.get(rel, ()) if disk == 'v1' else ():
			os.makedirs(os.path.join(self.disks[disk], rel), exist_ok=True)
			open(os.path.join(self.disks[disk], rel, name), 'a').close()

	def as_viewed(self, disk, rel):
		shown, place = os.path.normpath(os.path.join(self.top, rel)), os.path.normpath(os.path.join(self.disks[disk], rel))
		if place != self.disks[disk]:
			if os.path.isdir(place) and not os.path.islink(place):
				shutil.rmtree(place)
			parts = os.path.relpath(place, self.disks[disk]).split('/')
			if not (os.path.isdir(shown) and not os.path.islink(shown)) or disk == 'v2' and self.alone.intersection(parts):
				return
			os.makedirs(place)
		for name in self.real['listdir'](shown):
			if disk == 'v2' and name in self.alone:
				continue
			entry, copy = os.path.join(shown, name), os.path.join(place, name)
			mode = self.real['lstat'](entry).st_mode
			if stat.S_ISDIR(mode):
				os.makedirs(copy, exist_ok=True)
			elif os.path.lexists(copy):
				continue
			elif stat.S_ISLNK(mode):
				os.symlink(self.real['readlink'](entry), copy)
			else:
				open(copy, 'x').close()

	def rm(self, command):
		if list(command[:2]) != ['rm', '-rf'] or not (self.bad or self.unlisted or self.once) or not command[2].startswith(self.top + '/'):
			return command
		errors = []
		def remove(path):
			if os.path.islink(path) or not os.path.isdir(path):
				os.unlink(path)
				return
			for name in [name for name in self.real['listdir'](path) if name not in self.left_out(path)]:
				remove(os.path.join(path, name))
			try:
				os.rmdir(path)
			except OSError as e:
				errors.append(f'rm: cannot remove {path!r}: {e.strerror}')
		remove(command[2])
		return ['sh', '-c', 'echo "$1" >&2; exit 1', 'sh', '\n'.join(errors)] if errors else ['true']

	def fails(self, folder):
		self.bad = {self.number(folder)}

	def is_well(self):
		self.bad, self.once, self.unlisted = set(), None, set()

	def short_once(self, folder, by):
		'''folder: its path below the version's folder. The next listing of it that the daemon's function by makes comes short.'''
		self.once = (lambda path: os.path.normpath(f'x/{folder}').split('/')[1:] == self.below_a_version(path)), by

	def below_a_version(self, path):
		parts = self.place(path)[len(self.top) + 1:].split('/')[1:]
		return parts[1:] if parts and version_number(parts[0]) is not None else None

	def never_lists(self, *names):
		self.unlisted = set(names)

	def misses(self, path, by):
		self.missed = path, by


class _Listing(contextlib.nullcontext):
	'''An os.scandir() of these entries.'''
	def __iter__(self):
		return iter(self.enter_result)

	def close(self):
		pass


# what a batch does with a folder that it lists: (the folder's path in the version, the names v1 alone holds there, the one of them that no listing gives, the function that lists it)
STATES = {
	'made_real': (FOLDER, A, 'a2', 'unfold'),
	'deleted': (FOLDER, A, 'a2', 'hard_link_tree'),
	'deleted_once_made_real': (FOLDER, A, 'a2', 'record'),
	'handed_over': ('', ['photos'], 'photos', 'hand_over'),
}


def changes(job, state):
	'''What the user does, and the batch of it.'''
	def path(rel):
		return os.path.join(job.monitor, rel)
	if state == 'made_real':
		seed_monitor(job, {f'{FOLDER}/b1': 'b1, changed'})
		events = [(f'{FOLDER}/b1', 'modify')]
	elif state == 'deleted':
		shutil.rmtree(path(FOLDER))
		events = [(f'{FOLDER}/', 'delete')]
	elif state == 'deleted_once_made_real':
		os.rename(path(f'{FOLDER}/b1'), path('other/b1'))
		shutil.rmtree(path(FOLDER))
		events = [('other/b1', 'move', f'{FOLDER}/b1'), (f'{FOLDER}/', 'delete')]
	else:
		seed_monitor(job, {'other/x': 'x, changed'})
		events = [('other/x', 'modify')]
	return OrderedDict(event_entry(job, *event) for event in events)


class Vault:
	'''V0 and V1 of the job, on Mirrored; made_of: what each version was made of.'''
	def __init__(self, job, fake_pool, monkeypatch, state):
		self.job, self.state, self.monkeypatch = job, state, monkeypatch
		self.folder, alone, self.unlisted, self.by = STATES[state]
		self.pool = Mirrored(fake_pool, job, monkeypatch, *alone)
		write_rule(job)
		seed_monitor(job, {**{f'{FOLDER}/{name}': f'the only copy of {name}' for name in A}, **{f'{FOLDER}/{name}': name for name in B}, 'other/x': 'x'})
		run_backup(job)
		self.made_of = {0: snapshot_tree(job.monitor)}
		seed_monitor(job, {'other/y': 'y'})
		run_backup(job)
		self.made_of[1] = snapshot_tree(job.monitor)

	def newest(self, rel=''):
		return os.path.join(committed_versions(self.job)[-1], rel).rstrip('/')

	def back_up(self, entries=None, **kwargs):
		run_backup(self.job, entries, **kwargs)
		self.made_of[version_number(os.path.basename(self.newest()))] = snapshot_tree(self.job.monitor)

	def is_right(self, numbers=(0, 1, 2)):
		'''The versions kept are these, each as it was made, with its rows and its change list.'''
		self.pool.is_well()
		made_of = {number: self.made_of[number] for number in numbers}
		assert '\n'.join(check_vault(self.job.job_vault, made_of, set(), folder_times=False)) == ''
		assert rows_match_vault(self.job.job_vault) == [] and unlisted_changes(self.job.job_vault, self.job.monitor) == []


@pytest.fixture(params=STATES)
def vault(job, root_records, fake_pool, monkeypatch, request):
	return Vault(job, fake_pool, monkeypatch, request.param)


@pytest.mark.parametrize('batch', ['of_the_events', 'of_a_whole_comparison'])
def test_a_listing_of_the_vault_that_came_short_once_loses_nothing(vault, batch):
	# FAILS: V1 lacks a1 to a3, or photos, for good and with no word; of the deleted folder no copy of them is left. One read of v1 failed as the daemon listed the folder, and v1 answers again
	entries = changes(vault.job, vault.state)
	vault.pool.short_once(vault.folder, vault.by)
	vault.back_up(entries if batch == 'of_the_events' else None)
	assert vault.pool.once is None
	vault.is_right()


@pytest.mark.parametrize('batch', ['of_the_events', 'of_a_whole_comparison'])
def test_a_name_the_pool_never_lists_stays_in_every_version(vault, batch):
	# FAILS: V1 lacks a2, or photos; of the deleted folder no copy of it is left, and the batch then fails at each attempt, as rm cannot empty the folder. Every disk is well, so nothing waits
	vault.pool.never_lists(vault.unlisted)
	entries = changes(vault.job, vault.state)
	vault.back_up(entries if batch == 'of_the_events' else None)
	vault.is_right()


def test_a_disk_of_the_vault_that_stays_bad_fails_each_attempt_and_loses_nothing(vault):
	# FAILS: V2 is committed, with V1 short of a1 to a3, or of photos; of the deleted folder each attempt fails too, but by rm alone. v1 cannot read the folder at the batch of the
	# events, nor at the attempts after it, which compare the whole tree: each names the folder and the disk
	entries = changes(vault.job, vault.state)
	vault.pool.fails(vault.newest(vault.folder))
	for attempt in (entries, None, None):
		with pytest.raises(rv.JobFailure) as failed:
			run_backup(vault.job, attempt)
		on_the_disk = vault.pool.at('v1', vault.job.job_name)
		assert re.search(rf"^cannot look at {vault.job.job_vault}/(V\d--[^/]*/?{vault.folder}) in the version: \[Errno 5\] Input/output error: '{on_the_disk}/\1',", failed.value.reason), failed.value.reason
		assert [version_number(os.path.basename(path)) for path in committed_versions(vault.job)] == [0, 1]
	vault.pool.is_well()
	vault.back_up()
	vault.is_right()


def test_a_folder_that_a_disk_cannot_list_holds_no_batch_that_leaves_it_alone(job, root_records, fake_pool, monkeypatch):
	# pin: v1 cannot read other, and the batch changes a file of photos/2019: V2 is made, V1 leads into other as before, and V0 goes to make room for it
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	vault.pool.fails(vault.newest('other'))
	vault.back_up(changes(job, 'made_real'), keep_n_versions=2)
	vault.is_right((1, 2))


@pytest.mark.parametrize('by', ['a_file', 'a_folder_moved_there', 'a_copy_put_in_place', 'nothing'])
def test_a_folder_with_a_name_the_pool_never_lists_is_replaced(job, root_records, fake_pool, monkeypatch, by):
	# FAILS: V1 lacks a2, and the batch fails at each attempt, as a folder cannot be emptied by its listing
	vault = Vault(job, fake_pool, monkeypatch, 'deleted')
	vault.pool.never_lists(vault.unlisted)
	if by in ('a_copy_put_in_place', 'nothing'):
		tree, new = vault.newest(), os.path.join(job.job_vault, 'new')
		writer = rv.TreeWriter(tree, tell=rv.PoolGuard([job.job_vault], vault=job.job_vault).vault_tell)
		if by == 'nothing':
			writer.remove_now(FOLDER)
		else:
			open(new, 'x').close()
			writer.place(new, FOLDER)
		assert os.path.isfile(os.path.join(tree, FOLDER)) == (by != 'nothing') == os.path.lexists(os.path.join(tree, FOLDER))
		return
	shutil.rmtree(os.path.join(job.monitor, FOLDER))
	if by == 'a_file':
		seed_monitor(job, {FOLDER: 'a file now'})
		vault.back_up()
	else:
		os.rename(os.path.join(job.monitor, 'other'), os.path.join(job.monitor, FOLDER))
		vault.back_up(OrderedDict([event_entry(job, f'{FOLDER}/', 'move', 'other/')]))
	vault.is_right()


def test_each_disk_lists_once_each_folder_that_a_batch_takes(vault):
	# pin: the cost. The job vault's staging folder, its own folder and its staging folder twice again at a scan, all '' here, V1's as it is handed over, and each folder of the tree as it is made real or kept: photos/2019 twice where the batch first makes it real, then deletes it. Then the
	# job vault's folder again, where the commit looks for V1's change list, and last its staging folder, asked after a commit that leaves three versions whether a prune of the oldest was cut
	vault.pool.asked.clear()
	vault.back_up(changes(vault.job, vault.state))
	asked = {disk: ['/'.join(folder.split('/')[2:]) for name, folder in vault.pool.asked if name == disk] for disk in ('v1', 'v2')}
	assert asked['v1'] == asked['v2'] == {'made_real': ['', '', '', '', '', 'photos', FOLDER, '', ''], 'deleted': ['', '', '', '', '', 'photos', FOLDER, '', ''],
		'deleted_once_made_real': ['', '', '', '', '', 'other', 'photos', FOLDER, FOLDER, '', ''], 'handed_over': ['', '', '', '', '', 'other', '', '']}[vault.state]


@pytest.mark.parametrize('at', ['as_the_disks_are_asked', 1, 3, 4, 5])
def test_a_cut_in_a_batch_whose_listing_came_short_loses_nothing(vault, monkeypatch, at):
	# FAILS: V1, or V0 through it, lacks the name. The batch is cut as the disks are asked for the folder, or at one of its flushes (before the hand-over's renames, after them, the records', the end's), and the pool leaves
	# the name out of each listing before the cut and after it; the next attempt finishes the backup. The flush between the two renames is left out: the scan then renames on each disk, which here holds no more than names
	entries = changes(vault.job, vault.state)
	vault.pool.never_lists(vault.unlisted)
	flushes, flush, disks_tell = [], rv.flush_or_fail, rv.disks_tell
	def flushed(*args, **kwargs):
		flushes.append(args)
		if len(flushes) == at:
			raise Cut()
		return flush(*args, **kwargs)
	def asked(folder, *args, **kwargs):
		if at == 'as_the_disks_are_asked' and vault.pool.asking(vault.by) and vault.pool.below_a_version(folder) == [part for part in vault.folder.split('/') if part]:
			raise Cut()
		return disks_tell(folder, *args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'flush_or_fail', flushed)
		patched.setattr(rv, 'disks_tell', asked)
		with pytest.raises(Cut):
			run_backup(vault.job, entries)
	vault.back_up()
	vault.is_right()


# ---- the scan that takes up a cut backup goes by such listings too

class CutVault(Vault):
	'''V0 and V1, and V2's tree of a batch that was cut as its change list was to be written: b1 and a1 changed in it.'''
	def __init__(self, job, fake_pool, monkeypatch):
		super().__init__(job, fake_pool, monkeypatch, 'made_real')
		self.was = os.lstat(os.path.join(job.monitor, FOLDER, 'a1'))
		seed_monitor(job, {f'{FOLDER}/a1': 'another copy of a1', f'{FOLDER}/b1': 'b1, changed'})
		with monkeypatch.context() as patched:
			patched.setattr(rv, 'prepare_change_list', cut_here)
			with pytest.raises(Cut):
				run_backup(job, OrderedDict(event_entry(job, f'{FOLDER}/{name}', 'modify') for name in ('a1', 'b1')))


def cut_here(*args, **kwargs):
	raise Cut()


@pytest.fixture
def cut(job, root_records, fake_pool, monkeypatch):
	return CutVault(job, fake_pool, monkeypatch)


@pytest.mark.parametrize('how', ['short_once', 'never_listed', 'stays_bad'])
def test_a_tree_whose_top_folder_does_not_list_is_no_leftover(cut, how):
	# FAILS: the scan takes the tree of the cut backup, all of whose top folder is on v1, for one that holds nothing and removes it, with the last copy of all that V0 and V1 hold. Where the
	# disk stays bad, rm fails on the folder it was not shown empty, and the attempt with it, by that alone
	tree = next(path for name in os.listdir(cut.job.job_vault) if version_number(name) == 2 and os.path.isdir(path := os.path.join(cut.job.job_vault, name)))
	cut.pool.alone = {'photos', 'other'}
	if how == 'short_once':
		cut.pool.short_once('', 'is_skeleton')
	elif how == 'never_listed':
		cut.pool.never_lists('photos', 'other')
	else:
		cut.pool.fails(tree)
		with pytest.raises(rv.JobFailure, match=r"\[Errno 5\] Input/output error: '.*/v1/job/V2"):
			run_backup(cut.job)
		cut.pool.is_well()
	cut.back_up()
	cut.is_right()


@pytest.mark.parametrize('how', ['short_once', 'never_listed'])
def test_what_a_cut_backup_recorded_is_put_back_whole(cut, how):
	# FAILS: V2 holds the cut backup's copy of a1, which the user has put back since as it was: the listing of V1's folder lacked a1, so it was not put back in the tree, and the rows say nothing differs
	path = os.path.join(cut.job.monitor, FOLDER, 'a1')
	seed_monitor(cut.job, {f'{FOLDER}/a1': 'the only copy of a1'})
	os.utime(path, ns=(cut.was.st_atime_ns, cut.was.st_mtime_ns))
	if how == 'short_once':
		cut.pool.short_once(FOLDER, 'give_back_folder_times')
	else:
		cut.pool.never_lists('a1')
	cut.back_up()
	cut.is_right()


@pytest.mark.parametrize('made', ['fresh', 'other/x'], ids=['a_new_folder', 'a_folder_where_a_file_was'])
def test_a_folder_a_cut_backup_made_with_a_name_the_pool_never_lists_goes(job, root_records, fake_pool, monkeypatch, made):
	# FAILS: the scan cannot empty the folder that the cut backup made, by its listing, and each attempt fails with it
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	entries = [event_entry(job, f'{made}/', 'create')]
	if made == 'other/x':
		os.unlink(os.path.join(job.monitor, made))
		entries.insert(0, event_entry(job, made, 'delete'))
	seed_monitor(job, {f'{made}/seen': 'seen', f'{made}/unseen': 'unseen'})
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'prepare_change_list', cut_here)
		with pytest.raises(Cut):
			run_backup(job, OrderedDict(entries))
	shutil.rmtree(os.path.join(job.monitor, made))
	seed_monitor(job, {'other/x': 'x again'})
	vault.pool.never_lists('unseen')
	vault.back_up()
	vault.is_right()


def test_a_disk_that_fails_as_a_cut_backup_is_put_back_takes_nothing_from_the_tree(cut, monkeypatch):
	# FAILS: a2, which the user deleted since, goes from the tree, the last copy of it that V0 and V1 lead to: v1 fails to read V1's folder from the moment its folders have their times back, so the pool neither
	# lists its link there nor finds it, and what the tree holds beside is taken for the cut backup's own
	os.unlink(os.path.join(cut.job.monitor, FOLDER, 'a2'))
	real = rv.give_back_folder_times
	def then(*args, **kwargs):
		recorded = real(*args, **kwargs)
		cut.pool.fails(cut.newest(FOLDER))
		return recorded
	monkeypatch.setattr(rv, 'give_back_folder_times', then)
	with pytest.raises(rv.JobFailure, match=r"\[Errno 5\] Input/output error: '.*/v1/job/V1"):
		run_backup(cut.job)
	monkeypatch.setattr(rv, 'give_back_folder_times', real)
	cut.pool.is_well()
	cut.back_up()
	cut.is_right()


@pytest.mark.parametrize('how', ['short_once', 'stays_bad'])
def test_a_cut_backup_whose_tree_the_vaults_folder_does_not_list_is_no_absence(cut, how):
	# FAILS: a second folder of V2 is made beside the first, and every later start fails on the two. A listing that comes short is made whole by the name's own look;
	# a disk that cannot list the folder fails the attempt
	names = [name for name in os.listdir(cut.job.job_vault) if version_number(name) == 2]
	cut.pool.alone = set(names)
	if how == 'short_once':
		short_at(cut, cut.job.job_vault, 'read_job_vault')
	else:
		cut.pool.fails(cut.job.job_vault)
		with pytest.raises(rv.JobFailure, match=rf"^cannot list the vault {cut.job.job_vault}: \[Errno 5\] Input/output error: '.*/v1/job'$"):
			run_backup(cut.job)
		assert [name for name in os.listdir(cut.job.job_vault) if version_number(name) == 2] == names
		cut.pool.is_well()
	cut.back_up()
	cut.is_right()

# ---- every other listing of a vault that decides something

def cut_once_the_list_is_whole(job, monkeypatch, entries):
	'''A batch of entries cut once its change list is whole, in its private folder.'''
	real = rv.prepare_change_list
	def then_cut(*args, **kwargs):
		real(*args, **kwargs)
		raise Cut()
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'prepare_change_list', then_cut)
		with pytest.raises(Cut):
			run_backup(job, entries)


def cut_between_the_renames(job, monkeypatch, entries, place):
	'''A batch of entries cut between the two renames that bring a folder of the version before real, at place: its link is in staging.'''
	real = os.rename
	def rename(src, dst, *args, **kwargs):
		if os.path.abspath(os.fsdecode(dst)) == place and os.fsdecode(src).startswith(rv.staging_path(job.job_vault)):
			raise Cut()
		return real(src, dst, *args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(os, 'rename', rename)
		with pytest.raises(Cut):
			run_backup(job, entries)
	# the version before lacks the folder until a start gives its link back
	view_truth.WRONG.clear()


def short_at(vault, folder, by):
	'''The next listing that the daemon's function by makes of folder comes short.'''
	vault.pool.once = (lambda path: vault.pool.place(path) == folder), by


@pytest.mark.parametrize('kept', [2, 0], ids=['two_versions_kept', 'every_version_kept'])
def test_a_cut_backup_rolls_forward_past_a_folder_it_leaves_alone(cut, kept):
	# FAILS: what the version before alone holds is counted over the whole tree, and each attempt stops at other, which nobody touched
	tree = next(path for name in os.listdir(cut.job.job_vault) if version_number(name) == 2 and os.path.isdir(path := os.path.join(cut.job.job_vault, name)))
	cut.pool.alone = set()
	cut.pool.fails(os.path.join(tree, 'other'))
	cut.back_up(keep_n_versions=kept)
	cut.is_right((1, 2) if kept else (0, 1, 2))


def test_a_removed_folder_is_counted_with_what_the_pool_does_not_list(job, root_records, fake_pool, monkeypatch):
	# FAILS: a size too small, by what no listing gives; a disk that cannot list stops no count
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	writer = rv.TreeWriter(vault.newest(), tell=rv.PoolGuard([job.job_vault], vault=job.job_vault).vault_tell)
	whole = writer.folder_usage('photos')
	vault.pool.never_lists('a2')
	assert writer.folder_usage('photos') == whole
	vault.pool.fails(vault.newest(FOLDER))
	writer.folder_usage('photos')


def test_the_sizes_of_the_lists_a_start_places_count_what_the_pool_does_not_list(job, root_records, fake_pool, monkeypatch):
	# FAILS: a list's name says less than its version holds, and the size limit goes by the name
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	cut_once_the_list_is_whole(job, monkeypatch, changes(job, 'made_real'))
	vault.pool.never_lists('b1')
	rv.get_vault_info(job.job_vault)
	vault.pool.is_well()
	assert view_truth.wrong_lists(job.job_vault) == []


def test_one_failed_read_of_the_mount_table_stops_the_attempt_and_says_so(job, root_records, fake_pool, monkeypatch):
	# FAILS: 'NoneType' object is not iterable at the scan, as the question to the disks has no table where the pools' states then read one of their own
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	real, failed = rv.read_mount_table, []
	def read():
		if not failed and sys._getframe(1).f_code.co_name == '__init__' and sys._getframe(2).f_code.co_name == 'read_job_vault_r':
			failed.append(1)
			raise OSError(errno.EMFILE, os.strerror(errno.EMFILE))
		return real()
	entries = changes(job, 'made_real')
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'read_mount_table', read)
		with pytest.raises(rv.JobFailure, match='the mount table cannot be read: Too many open files'):
			run_backup(job, entries)
	assert failed
	vault.back_up()
	vault.is_right()


def test_what_a_cut_backup_made_and_no_listing_gives_goes(job, root_records, fake_pool, monkeypatch):
	# FAILS: what the cut backup made stays in the tree with no row, and in every version after it
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	seed_monitor(job, {f'{FOLDER}/new': 'made and gone'})
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'prepare_change_list', cut_here)
		with pytest.raises(Cut):
			run_backup(job, OrderedDict([event_entry(job, f'{FOLDER}/new', 'create')]))
	os.unlink(os.path.join(job.monitor, FOLDER, 'new'))
	vault.pool.never_lists('new')
	vault.back_up()
	vault.is_right()


@pytest.mark.parametrize('lacking', ['the_private_folder_once', 'the_private_folder_always', 'the_list_in_it_once', 'the_list_in_it_while_a_disk_is_bad'])
def test_a_whole_list_that_a_listing_lacks_still_keeps_its_backup(job, root_records, fake_pool, monkeypatch, lacking):
	# FAILS: the tree is rolled forward as one cut before its list was whole, and what only the cut backup held is in no version: b1's second text
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	seed_monitor(job, {f'{FOLDER}/b1': 'b1, second'})
	vault.made_of[2] = snapshot_tree(job.monitor)
	cut_once_the_list_is_whole(job, monkeypatch, OrderedDict([event_entry(job, f'{FOLDER}/b1', 'modify')]))
	private, = (os.path.join(job.job_vault, name) for name in os.listdir(job.job_vault) if name.startswith(rv.WHOLE_LIST_FOLDER_PREFIX))
	seed_monitor(job, {f'{FOLDER}/b1': 'b1, third'})
	if lacking == 'the_private_folder_once':
		vault.pool.alone = {os.path.basename(private)}
		short_at(vault, job.job_vault, 'read_job_vault')
	elif lacking == 'the_private_folder_always':
		vault.pool.never_lists(os.path.basename(private))
	else:
		vault.pool.alone = set(os.listdir(private))
		if lacking == 'the_list_in_it_once':
			short_at(vault, private, 'private_change_lists')
		else:
			vault.pool.fails(private)
			with pytest.raises(rv.JobFailure, match=r"Input/output error: '.*/v1/job/\.reverberator-change-list-w-"):
				run_backup(job)
			vault.pool.is_well()
	vault.back_up()
	vault.is_right((0, 1, 2, 3))


@pytest.mark.parametrize('what', ['the_newest_folder', 'its_change_list'])
@pytest.mark.parametrize('how', ['short_once', 'never_listed'])
def test_a_version_or_a_list_that_the_jobs_folder_does_not_show_is_looked_up(job, root_records, fake_pool, monkeypatch, how, what):
	# FAILS: the attempt stops at the job's folder, and for a name that no listing gives every attempt, with every disk well
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	name = os.path.basename(vault.newest())
	if what == 'its_change_list':
		name, = (entry for entry in os.listdir(job.job_vault) if entry.startswith(name + '--'))
	vault.pool.alone = {name}
	if how == 'short_once':
		short_at(vault, job.job_vault, 'read_job_vault')
	else:
		vault.pool.never_lists(name)
	vault.back_up(changes(job, 'made_real'))
	vault.is_right()


def test_the_folder_that_stays_of_two_of_a_number_is_the_one_the_version_before_leads_into(job, root_records, fake_pool, monkeypatch):
	# FAILS: the walk of V0 misses its links, and the refusal names the folder that V0 leads into as the one to move out
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	name = os.path.basename(vault.newest())
	stray = 'V1--2000-01-01_00-00-00_+0000'
	os.mkdir(os.path.join(job.job_vault, stray))
	listed, = (entry for entry in os.listdir(job.job_vault) if entry.startswith(name + '--'))
	shutil.copy(os.path.join(job.job_vault, listed), os.path.join(job.job_vault, stray + listed[len(name):]))
	vault.pool.never_lists('photos', 'x')
	with pytest.raises(rv.VaultScanError) as refused:
		rv.read_job_vault(job.job_vault, True, rv.PoolGuard([job.job_vault], vault=job.job_vault).vault_tell)
	assert f'move {stray}, ' in refused.value.reason, refused.value.reason


def test_the_list_of_a_commit_cut_before_its_placement_is_found_by_a_walk_of_the_whole_folder(job, root_records, fake_pool, monkeypatch):
	# FAILS: with no rows for the version the folder is walked for its list's name; a name that no listing gives names another, and the start refuses
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'swap_current_version', cut_here)
		with pytest.raises(Cut):
			run_backup(job, changes(job, 'made_real'))
	vault.pool.never_lists('a2')
	with monkeypatch.context() as patched:
		patched.setattr(rv.VaultManifest, 'describes', lambda manifest, version_path: False)
		# the name by lengths, which the rows give, would find the list whatever the walk counted
		patched.setattr(rv, 'tree_totals', lambda *args, **kwargs: (0, 0))
		rv.get_vault_info(job.job_vault)
	assert [version_number(os.path.basename(path)) for path in committed_versions(job)] == [0, 1, 2]


@pytest.mark.parametrize('how', ['short_once', 'never_listed'])
def test_a_cut_prune_that_staging_does_not_show_is_finished(job, root_records, fake_pool, monkeypatch, how):
	# FAILS: the oldest version, part of which the cut prune moved, is kept short
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	staged = 'a' * 32 + '-' + os.path.basename(committed_versions(job)[0])
	os.makedirs(os.path.join(rv.staging_path(job.job_vault), staged))
	vault.pool.alone = {staged}
	if how == 'short_once':
		short_at(vault, rv.staging_path(job.job_vault), 'cut_prune_named')
	else:
		vault.pool.never_lists(staged)
	vault.back_up()
	assert [version_number(os.path.basename(path)) for path in committed_versions(job)] == [1]


def test_the_folder_times_given_back_before_a_skeleton_goes_reach_what_no_listing_gives(job, root_records, fake_pool, monkeypatch):
	# FAILS: a folder of the newest version keeps the time the cut backup left it, and the skeleton, which would have it given again, is gone
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	folder = vault.newest(FOLDER)
	was = os.lstat(folder).st_mtime_ns
	shutil.rmtree(os.path.join(job.monitor, 'photos'))
	shutil.rmtree(os.path.join(job.monitor, 'other'))
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'prepare_change_list', cut_here)
		with pytest.raises(Cut):
			run_backup(job, OrderedDict([event_entry(job, 'photos/', 'delete'), event_entry(job, 'other/', 'delete')]))
	os.utime(folder, ns=(was, was - 10 ** 9))
	vault.pool.never_lists('2019')
	assert rv.get_vault_info(job.job_vault).tree is None
	vault.pool.is_well()
	assert os.lstat(folder).st_mtime_ns == was


@pytest.mark.parametrize('lacking', ['the_version_befores_folder', 'the_trees_folder'])
def test_a_link_that_a_cut_exchange_moved_is_given_back_by_its_row(job, root_records, fake_pool, monkeypatch, lacking):
	# FAILS: the version before lacks photos/2019 for good. Its link is not in staging, as after a power cut, so the rows alone say where it stood
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	previous = vault.newest()
	cut_between_the_renames(job, monkeypatch, changes(job, 'made_real'), os.path.join(previous, FOLDER))
	staging = rv.staging_path(job.job_vault)
	for name in os.listdir(staging):
		if os.path.islink(os.path.join(staging, name)):
			os.unlink(os.path.join(staging, name))
	tree = next(path for name in os.listdir(job.job_vault) if version_number(name) == 2 and os.path.isdir(path := os.path.join(job.job_vault, name)))
	if lacking == 'the_version_befores_folder':
		vault.pool.alone = {'photos'}
		short_at(vault, previous, 'put_back_forward_links')
	else:
		vault.pool.alone = {'2019'}
		short_at(vault, os.path.join(tree, 'photos'), 'put_back_forward_links')
	vault.back_up()
	view_truth.WRONG.clear()
	vault.is_right()


@pytest.mark.parametrize('how', ['short_once', 'never_listed'])
def test_a_link_that_staging_does_not_list_is_given_back(job, root_records, fake_pool, monkeypatch, how):
	# FAILS: with the database lost in the same cut, the version before lacks the whole folder, for good and with no line
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	cut_between_the_renames(job, monkeypatch, changes(job, 'made_real'), os.path.join(vault.newest(), 'photos'))
	lose_the_manifest(job)
	open(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME), 'x').close()
	staging = rv.staging_path(job.job_vault)
	link, = (name for name in os.listdir(staging) if os.path.islink(os.path.join(staging, name)))
	vault.pool.alone = {link}
	if how == 'short_once':
		short_at(vault, staging, 'put_back_staged_links')
	else:
		vault.pool.never_lists(link)
	vault.back_up()
	view_truth.WRONG.clear()
	vault.is_right()


def test_a_cut_first_backup_with_a_name_no_listing_gives_goes(job, root_records, fake_pool, monkeypatch):
	# FAILS: rm cannot empty the folder by its listing, and every start fails on it
	pool = Mirrored(fake_pool, job, monkeypatch)
	write_rule(job)
	seed_monitor(job, {f'{FOLDER}/seen': 'seen', f'{FOLDER}/unseen': 'unseen'})
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'prepare_change_list', cut_here)
		with pytest.raises(Cut):
			run_backup(job)
	pool.never_lists('unseen')
	run_backup(job)
	pool.is_well()
	assert check_vault(job.job_vault, {0: snapshot_tree(job.monitor)}, set(), folder_times=False) == []


def test_a_committed_version_whose_list_the_jobs_folder_does_not_show_is_no_hand_over_to_finish(job, root_records, fake_pool, monkeypatch):
	# FAILS: with a skeleton left in staging and the newest version's list left out of one listing, the version before is renamed to the newest one's name on each disk
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	older, newer = committed_versions(job)
	os.makedirs(os.path.join(rv.staging_path(job.job_vault), rv.SKELETON_PREFIX + os.path.basename(older)))
	listed, = (entry for entry in os.listdir(job.job_vault) if entry.startswith(os.path.basename(newer) + '--'))
	vault.pool.alone = {listed}
	short_at(vault, job.job_vault, 'handed_over_to')
	real, renamed = os.rename, []
	def rename(src, dst, *args, **kwargs):
		if vault.pool.disk_of(src) is None:
			return real(src, dst, *args, **kwargs)
		# the stand-in's disks follow the view, so a rename on one is only noted
		renamed.append(os.path.basename(dst))
	monkeypatch.setattr(os, 'rename', rename)
	run_backup(job)
	assert os.path.basename(newer) not in renamed


def test_a_skeleton_that_staging_does_not_list_is_still_finished(job, root_records, fake_pool, monkeypatch):
	# FAILS: the rename of a hand-over's skeleton is not finished
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	newest = os.path.basename(vault.newest())
	os.makedirs(os.path.join(rv.staging_path(job.job_vault), rv.SKELETON_PREFIX + newest))
	vault.pool.never_lists(rv.SKELETON_PREFIX + newest)
	seen = []
	monkeypatch.setattr(rv, 'finish_skeleton_rename', lambda job_vault, name, guard: seen.append(name) or False)
	rv.repair_pool_vault(job.job_vault, rv.PoolGuard([job.job_vault], vault=job.job_vault))
	assert seen == [newest]


def test_a_name_that_a_disk_holds_and_no_look_finds_stops_the_attempt(job, root_records, fake_pool, monkeypatch):
	# pin: the name's own look is its way in, and one that finds nothing is no name left out
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	vault.pool.ghosts = {os.path.relpath(vault.newest(), vault.pool.top): ['ghost']}
	with pytest.raises(rv.JobFailure, match=r'the pool did not show .*/v1/job/V1--[^/]*/ghost'):
		run_backup(job, changes(job, 'made_real'))
	assert [version_number(os.path.basename(path)) for path in committed_versions(job)] == [0, 1]
	vault.pool.ghosts = {}
	vault.back_up()
	vault.is_right()

# ---- a look by name that answers "nothing there" where a disk holds the name

def tree_of(job):
	return next(path for name in os.listdir(job.job_vault) if version_number(name) == 2 and os.path.isdir(path := os.path.join(job.job_vault, name)))


def lose_the_rows(job):
	lose_the_manifest(job)
	open(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME), 'x').close()


def refused_then_whole(vault, numbers=(0, 1, 2)):
	'''The look that missed stopped the attempt, naming the disk that holds the name; the next one goes on and every version reads as it was made.'''
	with pytest.raises(rv.JobFailure, match=r'the pool did not show .*/v1/job/V'):
		run_backup(vault.job)
	view_truth.WRONG.clear()
	assert vault.pool.missed is None
	vault.back_up()
	view_truth.WRONG.clear()
	vault.is_right(numbers)


@pytest.mark.parametrize('rows', ['kept', 'lost'])
def test_one_missed_look_at_a_folder_that_a_cut_backup_recorded_takes_nothing_from_the_tree(cut, rows):
	# FAILS: the tree's whole folder is removed and made again with what was recorded in it: every other entry of it, the only copy that V0 and V1 lead to, is gone
	if rows == 'lost':
		lose_the_rows(cut.job)
	cut.pool.misses(os.path.join(tree_of(cut.job), 'photos'), 'put_back_recorded')
	refused_then_whole(cut)


def test_one_missed_look_at_the_entry_of_a_link_in_staging_leaves_no_folder_out(job, root_records, fake_pool, monkeypatch):
	# FAILS: the version before is left without photos, for good and with no word
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	cut_between_the_renames(job, monkeypatch, changes(job, 'made_real'), os.path.join(vault.newest(), 'photos'))
	lose_the_rows(job)
	vault.pool.misses(os.path.join(tree_of(job), 'photos'), 'put_back_staged_links')
	refused_then_whole(vault)


def test_a_disk_that_fails_a_folder_of_the_version_before_once_it_was_made_real_loses_no_old_file(job, root_records, fake_pool, monkeypatch):
	# FAILS: the look for the link to what is about to change answers "nothing there", nothing is recorded, and V0 and V1 read b1's new text, the old one gone
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	place = vault.newest(FOLDER)
	real = rv.TreeWriter.unfold
	def then(writer, rel):
		real(writer, rel)
		if rel == FOLDER:
			vault.pool.fails(place)
	vault.pool.alone = set(A) | set(B)
	with monkeypatch.context() as patched:
		patched.setattr(rv.TreeWriter, 'unfold', then)
		with pytest.raises(rv.JobFailure, match=r'/v1/job/V1'):
			run_backup(job, changes(job, 'made_real'))
	view_truth.WRONG.clear()
	vault.pool.is_well()
	vault.back_up()
	view_truth.WRONG.clear()
	assert [open(os.path.join(version, FOLDER, 'b1')).read() for version in committed_versions(job)] == ['b1', 'b1', 'b1, changed']
	vault.is_right()


def test_a_skeleton_that_no_listing_of_staging_gives_holds_no_backup(job, root_records, fake_pool, monkeypatch):
	# FAILS: the skeleton stays, as staging is emptied by the pool's listing, and every attempt fails with "something is there already", naming a folder that is not there
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	with monkeypatch.context() as patched:
		patched.setattr(rv.TreeWriter, 'flush', cut_here)
		with pytest.raises(Cut):
			run_backup(job, changes(job, 'made_real'))
	left, = os.listdir(rv.staging_path(job.job_vault))
	vault.pool.never_lists(left)
	vault.back_up()
	view_truth.WRONG.clear()
	vault.is_right()


def test_a_disk_that_cannot_read_a_folder_as_the_rows_are_held_keeps_its_rows(job, root_records, fake_pool, monkeypatch):
	# FAILS: the rows of a folder that a disk hides go, so what the user deleted stays in the newest version with no row, and no delete is recorded
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	os.unlink(os.path.join(job.monitor, FOLDER, 'a1'))
	real = rv.VaultManifest.hold_to_folder
	def held(manifest, folder):
		vault.pool.fails(vault.newest(FOLDER))
		try:
			return real(manifest, folder)
		finally:
			vault.pool.is_well()
	monkeypatch.setattr(rv.VaultManifest, 'hold_to_folder', held)
	vault.back_up()
	view_truth.WRONG.clear()
	vault.is_right()


def test_rows_listed_anew_have_what_the_pool_does_not_list(job, root_records, fake_pool, monkeypatch):
	# FAILS: with the database lost, a1 has no row where one listing lacks it, so its delete is not recorded and it stays in the newest version
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	os.unlink(os.path.join(job.monitor, FOLDER, 'a1'))
	lose_the_rows(job)
	short_at(vault, vault.newest(FOLDER), 'rebuild')
	vault.back_up()
	view_truth.WRONG.clear()
	assert vault.pool.once is None
	vault.is_right()


def test_what_a_cut_backup_made_is_copied_again_where_a_listing_lacks_it(job, root_records, fake_pool, monkeypatch):
	# FAILS: over a lost database a file that the cut backup made, which the listing that finds what it made lacks, is taken for copied as it is: a bad copy of it stays. The copy
	# is wrong before its last bytes, which alone a comparison reads
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	seed_monitor(job, {f'{FOLDER}/new': 'made' * (rv.HASH_SIZE // 2)})
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'prepare_change_list', cut_here)
		with pytest.raises(Cut):
			run_backup(job, OrderedDict([event_entry(job, f'{FOLDER}/new', 'create')]))
	lose_the_rows(job)
	copy = os.path.join(tree_of(job), FOLDER, 'new')
	st = os.lstat(copy)
	with open(copy, 'r+') as written:
		written.write('bad!')
	os.utime(copy, ns=(st.st_atime_ns, st.st_mtime_ns))
	vault.pool.alone = {'new'}
	short_at(vault, os.path.dirname(copy), 'new_in_tree')
	vault.back_up()
	view_truth.WRONG.clear()
	assert vault.pool.once is None
	vault.is_right()


def test_a_cut_backup_where_a_folder_took_a_links_place_is_finished_without_a_look_through_the_link(job, root_records, fake_pool, monkeypatch):
	# FAILS: a start looked for d/x in the version before through its link d, which leads to itself, and no start got past it
	pool = Mirrored(fake_pool, job, monkeypatch)
	write_rule(job)
	link = os.path.join(job.monitor, 'd')
	os.symlink('d', link)
	seed_monitor(job, {'k': 'k'})
	run_backup(job)
	os.unlink(link)
	seed_monitor(job, {'d/x': 'x'})
	def cut(*args, **kwargs):
		raise Cut()
	with monkeypatch.context() as patched:
		# every record made, no change list yet
		patched.setattr(rv, 'prepare_change_list', cut)
		with pytest.raises(Cut):
			run_backup(job)
	run_backup(job)
	view_truth.WRONG.clear()
	pool.is_well()
	before, newest = committed_versions(job)[-2:]
	assert os.readlink(os.path.join(before, 'd')) == 'd'
	with open(os.path.join(newest, 'd', 'x'), encoding='utf-8') as f:
		assert f.read() == 'x'


# ---- what a start says of a folder of the vault that a disk cannot read

@pytest.mark.parametrize('disk', ['answers_again', 'has_left'])
@pytest.mark.parametrize('folder', ['staging', 'private'])
def test_a_folder_of_the_vault_that_a_disk_cannot_list_is_the_vaults_refusal_or_the_pools_wait(job, root_records, fake_pool, monkeypatch, folder, disk):
	# FAILS: a plain error of the look, which a start does not keep for history and restore, which is no wait naming a disk that left, and which speaks of a version
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	seed_monitor(job, {f'{FOLDER}/b1': 'b1, second'})
	cut_once_the_list_is_whole(job, monkeypatch, OrderedDict([event_entry(job, f'{FOLDER}/b1', 'modify')]))
	private, = (os.path.join(job.job_vault, name) for name in os.listdir(job.job_vault) if name.startswith(rv.WHOLE_LIST_FOLDER_PREFIX))
	path = rv.staging_path(job.job_vault) if folder == 'staging' else private
	vault.pool.fails(path)
	if disk == 'has_left':
		real = rv.VersionLookError.__init__
		def then_left(error, *args):
			real(error, *args)
			monkeypatch.setattr(rv.PoolGuard, 'problem', lambda guard: 'disk v1 of the pool cannot be read: Input/output error')
		monkeypatch.setattr(rv.VersionLookError, '__init__', then_left)
	with pytest.raises(rv.PoolNotReady if disk == 'has_left' else rv.VaultScanError) as failed:
		rv.get_vault_info(job.job_vault)
	view_truth.WRONG.clear()
	if disk == 'answers_again':
		assert failed.value.reason.startswith(f'cannot look at {path} in the vault: [Errno 5] Input/output error: '), failed.value.reason


def test_a_refusal_of_two_folders_of_a_number_names_no_class_of_the_program(tmp_path):
	# FAILS: the operator's line reads "cannot read the vault ...: VersionLookError: cannot look at ..."
	job_vault = str(tmp_path / 'job')
	first = os.path.join(job_vault, 'V0--2021-01-01_00-00-00_-0800')
	os.makedirs(first)
	open(f'{first}--0.0B_1', 'x').close()
	for day in (2, 3):
		os.makedirs(os.path.join(job_vault, f'V1--2021-01-0{day}_00-00-00_-0800'))
	def tell(folder):
		if folder == first:
			yield None, OSError(errno.EIO, 'Input/output error', '/disk/V0')
	with pytest.raises(rv.JobFailure) as refused:
		rv.read_job_vault(job_vault, True, tell)
	assert refused.value.reason.startswith(f'cannot look at {first} in the version: [Errno 5] '), refused.value.reason


@pytest.mark.skipif(os.geteuid() == 0, reason='no folder is closed to root')
def test_rms_own_line_stays_where_what_it_left_does_not_go_either(tmp_path):
	# FAILS: the cause said is Python's error from the second try, not rm's line
	path = tmp_path / 'V2--2021-01-01_00-00-00_-0800'
	os.makedirs(path / 'kept')
	open(path / 'kept' / 'f', 'x').close()
	os.chmod(path / 'kept', 0o555)
	try:
		why = rv.remove_orphan(str(tmp_path), str(path), lambda folder: ())
	finally:
		os.chmod(path / 'kept', 0o755)
	assert why.startswith('rm: '), why


def test_what_an_rm_leaves_on_a_pool_is_removed_through_the_folders_own_handles(tmp_path, monkeypatch):
	# FAILS: what rm left went by its path once a walk had listed all of it, not by the handle of the folder it is in. rmtree finds the folder not empty, as on a pool
	version, outside = str(tmp_path / 'V2--2021-01-01_00-00-00_-0800'), str(tmp_path / 'outside')
	for folder in (os.path.join(version, 'kept'), outside):
		os.makedirs(folder)
		for name in ('one', 'two'):
			open(os.path.join(folder, name), 'x').close()
	def not_empty(path, *args, **kwargs):
		raise OSError(errno.ENOTEMPTY, os.strerror(errno.ENOTEMPTY), path)
	monkeypatch.setattr(shutil, 'rmtree', not_empty)
	def tell(folder):
		# the question to the disks comes once a folder is listed: from here on a link stands where the folder stood
		if folder.rstrip('/').endswith('kept') and not os.path.islink(folder):
			os.rename(folder, str(tmp_path / 'aside'))
			os.symlink(outside, folder)
		return ()
	with contextlib.suppress(OSError):
		rv.remove_entry(version, tell)
	assert sorted(os.listdir(outside)) == ['one', 'two']
	assert os.listdir(str(tmp_path / 'aside')) == []


@pytest.mark.parametrize('turns', ['before_it_is_opened', 'before_the_folder_in_it_is'])
def test_what_an_rm_left_is_removed_through_the_folders_own_handles_never_through_a_link(tmp_path, monkeypatch, turns):
	# pin: a folder that turns into a link once its parent is listed leads the removal nowhere, whether it stands to be opened itself or a folder in it does
	version, outside = str(tmp_path / 'V2--2021-01-01_00-00-00_-0800'), str(tmp_path / 'outside')
	for folder in (os.path.join(version, 'kept', 'sub'), os.path.join(outside, 'sub')):
		os.makedirs(folder)
		for name in ('one', 'two'):
			open(os.path.join(folder, name), 'x').close()
	def not_empty(path, *args, **kwargs):
		raise OSError(errno.ENOTEMPTY, os.strerror(errno.ENOTEMPTY), path)
	monkeypatch.setattr(shutil, 'rmtree', not_empty)
	kept, asked = os.path.join(version, 'kept'), version if turns == 'before_it_is_opened' else os.path.join(version, 'kept')
	def tell(folder):
		# the question to the disks comes once a folder is listed
		if folder.rstrip('/') == asked and not os.path.islink(kept):
			os.rename(kept, str(tmp_path / 'aside'))
			os.symlink(outside, kept)
		return ()
	with contextlib.suppress(OSError):
		rv.remove_entry(version, tell)
	assert sorted(os.listdir(os.path.join(outside, 'sub'))) == ['one', 'two']


def test_a_name_that_is_gone_meanwhile_ends_no_removal(tmp_path, monkeypatch):
	# FAILS: the first name found gone ended the whole removal without a word, and left the folder
	version = str(tmp_path / 'V2--2021-01-01_00-00-00_-0800')
	os.makedirs(os.path.join(version, 'kept'))
	for rel in ('one', 'gone', 'kept/two'):
		open(os.path.join(version, rel), 'x').close()
	def not_empty(path, *args, **kwargs):
		raise OSError(errno.ENOTEMPTY, os.strerror(errno.ENOTEMPTY), path)
	monkeypatch.setattr(shutil, 'rmtree', not_empty)
	def tell(folder):
		# gone once it is listed, before its turn
		with contextlib.suppress(FileNotFoundError):
			os.unlink(os.path.join(version, 'gone'))
		return ()
	rv.remove_entry(version, tell)
	assert not os.path.lexists(version)


def test_what_only_a_pools_disks_tell_goes_with_what_is_in_it(tmp_path, monkeypatch):
	# pin: a folder that only the disks name, and a file in it that only they name too, are removed
	version = str(tmp_path / 'V2--2021-01-01_00-00-00_-0800')
	os.makedirs(os.path.join(version, 'hidden', 'deeper'))
	open(os.path.join(version, 'hidden', 'unseen'), 'x').close()
	scandir, rmtree = os.scandir, shutil.rmtree
	def short(where='.'):
		with scandir(where) as entries:
			return _Listing([entry for entry in entries if entry.name not in ('hidden', 'unseen')])
	def not_empty(path, *args, **kwargs):
		raise OSError(errno.ENOTEMPTY, os.strerror(errno.ENOTEMPTY), path)
	monkeypatch.setattr(os, 'scandir', short)
	monkeypatch.setattr(shutil, 'rmtree', not_empty)
	rv.remove_entry(version, lambda folder: [(name, OSError('left out')) for name in ('hidden/', 'unseen') if os.path.lexists(os.path.join(folder, name.rstrip('/')))])
	assert not os.path.lexists(version)


# ---- what a disk hides where a start decides what to remove, to rename in or to count

def whole_list_waiting(vault):
	'''V2 cut once its change list is whole in its private folder: (V2's folder, the private folder).'''
	cut_once_the_list_is_whole(vault.job, vault.monkeypatch, changes(vault.job, 'made_real'))
	private, = (os.path.join(vault.job.job_vault, name) for name in os.listdir(vault.job.job_vault) if name.startswith(rv.WHOLE_LIST_FOLDER_PREFIX))
	return tree_of(vault.job), private


@pytest.mark.parametrize('what', ['a_disk_that_cannot_list', 'a_name_no_look_finds'])
@pytest.mark.parametrize('whose', ['the_tree', 'the_version_before'])
def test_a_start_places_a_whole_list_past_a_folder_that_cannot_be_told(job, root_records, fake_pool, monkeypatch, what, whose):
	# FAILS: the two walks that name the lists count alone: an error of a disk, or a name it holds and no look finds, stops them
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	tree, _ = whole_list_waiting(vault)
	folder = os.path.join(tree, 'other') if whose == 'the_tree' else vault.newest(FOLDER)
	vault.pool.alone = set()
	if what == 'a_disk_that_cannot_list':
		vault.pool.fails(folder)
	else:
		vault.pool.ghosts = {os.path.relpath(folder, vault.pool.top): ['ghost']}
	assert sorted(rv.get_vault_info(job.job_vault).vault_info_dict) == [0, 1, 2]
	view_truth.WRONG.clear()


def test_a_stale_skeleton_is_not_renamed_in_where_the_newest_list_is_left_out(job, root_records, fake_pool, monkeypatch):
	# FAILS: V0 is gone, a skeleton of it is left in staging, and V1's list is left out of the listing that says whether V1 is committed: the skeleton is renamed in under V0's name
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	older, newer = committed_versions(job)
	for name in os.listdir(job.job_vault):
		if name.startswith(os.path.basename(older)):
			path = os.path.join(job.job_vault, name)
			shutil.rmtree(path) if os.path.isdir(path) else os.unlink(path)
	os.makedirs(os.path.join(rv.staging_path(job.job_vault), rv.SKELETON_PREFIX + os.path.basename(older)))
	listed, = (entry for entry in os.listdir(job.job_vault) if entry.startswith(os.path.basename(newer) + '--'))
	vault.pool.alone = {listed}
	short_at(vault, job.job_vault, 'handed_over_to')
	real, renamed = os.rename, []
	def rename(src, dst, *args, **kwargs):
		if vault.pool.disk_of(src) is not None:
			renamed.append(os.path.basename(dst))
		return real(src, dst, *args, **kwargs)
	monkeypatch.setattr(os, 'rename', rename)
	rv.repair_pool_vault(job.job_vault, rv.PoolGuard([job.job_vault], vault=job.job_vault))
	view_truth.WRONG.clear()
	assert vault.pool.once is None and renamed == []


def test_a_pruned_versions_list_that_no_listing_gives_is_left_and_stops_nothing(job, root_records, fake_pool, monkeypatch):
	# pin: clearing away goes by the pool's listing, with no question to the disks: what is left is a list whose folder went, which a pool keeps and no step reads
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	older = os.path.basename(committed_versions(job)[0])
	listed, = (entry for entry in os.listdir(job.job_vault) if entry.startswith(older + '--'))
	vault.pool.never_lists(listed)
	run_backup(job, changes(job, 'made_real'), keep_n_versions=2)
	vault.pool.is_well()
	assert [name for name in os.listdir(job.job_vault) if name.startswith(older)] == [listed]
	seed_monitor(job, {'other/z': 'z'})
	vault.pool.never_lists(listed)
	again = run_backup(job, keep_n_versions=2)
	view_truth.WRONG.clear()
	assert [version_number(os.path.basename(path)) for path in again] == [2, 3]


# ---- a link with no text that the pool shows, and the looks of a start that goes on a name of the job's folder

@pytest.mark.parametrize('step', ['forwards', 'remove_mixed_names'])
def test_a_link_with_no_text_that_the_pool_shows_fails_no_attempt(job, root_records, fake_pool, monkeypatch, step):
	# FAILS: a link that a power cut left with no text (readlink says "nothing there", lstat says link; textless_at() stands for it) is asked of the disks, which hold it, and every attempt fails over a link that the pool shows
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	previous, tree = committed_versions(job)
	link = os.path.join(previous, 'photos')
	assert os.path.islink(link)
	guard = rv.PoolGuard([job.job_vault], vault=job.job_vault)
	answered = textless_at(monkeypatch, link)
	if step == 'forwards':
		assert rv.TreeWriter(tree, previous, job.job_vault, tell=guard.vault_tell).forwards('photos') is None
	else:
		rv.remove_mixed_names(previous, tree, guard)
	assert answered


def test_a_cut_hand_over_whose_name_no_look_finds_is_finished_whole(root_records, split_vault, flushes, monkeypatch):  # noqa: F811
	# FAILS: the version's name is taken for free while the tree under it is renamed on one disk alone: the skeleton goes in beside it, and the version reads without what the other disk held in a folder that both have
	job_vault, newest, a, b = split_vault
	# the tree renamed on a and not on b; the pool lists V1 (b's folder of it), and V2 (a's) with no list; the skeleton's one link is a's
	os.mkdir(os.path.join(job_vault, V2))
	os.makedirs(os.path.join(job_vault, rv.STAGING_NAME, rv.SKELETON_PREFIX + V1))
	on_disk(a, f'{V2}/there/y')
	# one folder of the tree spread over both disks, as mergerfs keeps them
	on_disk(b, f'{V1}/there/x')
	skeleton_part(a, 'there')
	real = os.lstat
	def not_found(path, *args, **kwargs):
		if not isinstance(path, int) and os.fspath(path) == os.path.join(job_vault, V1):
			raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), path)
		return real(path, *args, **kwargs)
	manifest = rv.VaultManifest(job_vault)
	try:
		with monkeypatch.context() as patched:
			patched.setattr(os, 'lstat', not_found)
			with pytest.raises(rv.VersionLookError, match=r'the pool did not show .*/b/V1'):
				rv.repair_pool_vault(job_vault, rv.PoolGuard([job_vault], vault=job_vault))
		assert os.path.isfile(os.path.join(b, V1, 'there/x')) and not os.path.lexists(os.path.join(a, V1))
		# the next attempt, every disk well; the skeleton in the view goes as the pool shows it once a disk has its own part no longer
		rv.repair_pool_vault(job_vault, rv.PoolGuard([job_vault], vault=job_vault))
	finally:
		manifest.close()
	assert os.path.isfile(os.path.join(a, V2, 'there/y')) and os.path.isfile(os.path.join(b, V2, 'there/x'))
	assert os.readlink(os.path.join(a, V1, 'there')) == rv.forward_text('there', V2)


@pytest.mark.parametrize('disk', ['answers_again', 'has_left'])
def test_a_missed_look_at_the_name_of_a_cut_hand_over_is_the_vaults_refusal_or_the_pools_wait(job, root_records, fake_pool, monkeypatch, disk):
	# FAILS: the look for the version's name by the pool alone: the start takes the name for free and goes on, where it cannot tell
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	os.makedirs(os.path.join(rv.staging_path(job.job_vault), rv.SKELETON_PREFIX + os.path.basename(vault.newest())))
	vault.pool.misses(vault.newest(), 'repair_pool_vault')
	if disk == 'has_left':
		real = rv.VersionLookError.__init__
		def then_left(error, *args):
			real(error, *args)
			monkeypatch.setattr(rv.PoolGuard, 'problem', lambda guard: 'disk v1 of the pool cannot be read: Input/output error')
		monkeypatch.setattr(rv.VersionLookError, '__init__', then_left)
	with pytest.raises(rv.PoolNotReady if disk == 'has_left' else rv.VaultScanError) as failed:
		rv.get_vault_info(job.job_vault)
	view_truth.WRONG.clear()
	assert vault.pool.missed is None
	if disk == 'answers_again':
		assert re.search(r'^cannot look at .*/V1--[^/]* in the version: the pool did not show .*/v1/job/V1--', failed.value.reason), failed.value.reason


def a_link_left_in_staging(vault, job, monkeypatch):
	'''A batch cut between the two renames that bring photos of V1 real, with the database lost: (V1's folder, staging, the link there, which alone says where photos stood).'''
	previous = vault.newest()
	cut_between_the_renames(job, monkeypatch, changes(job, 'made_real'), os.path.join(previous, 'photos'))
	lose_the_rows(job)
	staging = rv.staging_path(job.job_vault)
	link, = (os.path.join(staging, name) for name in os.listdir(staging) if os.path.islink(os.path.join(staging, name)))
	return previous, staging, link


@pytest.mark.parametrize('hidden', ['the_link_in_staging', 'the_staging_folder'])
def test_a_link_in_staging_that_no_look_finds_fails_the_attempt(job, root_records, fake_pool, monkeypatch, hidden):
	# FAILS: V0 and V1 lack photos for good and with no word: the listed link is taken for one with no text, or staging for none
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	_, staging, link = a_link_left_in_staging(vault, job, monkeypatch)
	gone = link if hidden == 'the_link_in_staging' else staging
	def not_found(real):
		def call(path='.', *args, **kwargs):
			if not isinstance(path, int) and os.fspath(path) == gone and vault.pool.asking('put_back_staged_links'):
				raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), path)
			return real(path, *args, **kwargs)
		return call
	with monkeypatch.context() as patched:
		for name in ('lstat', 'readlink', 'scandir'):
			patched.setattr(os, name, not_found(getattr(os, name)))
		with pytest.raises(rv.JobFailure, match=r'the pool did not show .*/v1/job/\.reverberator_staging'):
			run_backup(job)
	view_truth.WRONG.clear()
	vault.back_up()
	view_truth.WRONG.clear()
	vault.is_right()


def test_a_link_in_staging_with_no_text_is_passed_over(job, root_records, fake_pool, monkeypatch):
	# pin: a power cut left the link with no text: it names nothing, its lstat finds it, so no disk is asked and no attempt fails over it
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	previous, _, link = a_link_left_in_staging(vault, job, monkeypatch)
	guard = rv.PoolGuard([job.job_vault], vault=job.job_vault)
	answered = textless_at(monkeypatch, link)
	assert rv.put_back_staged_links(previous, tree_of(job), job.job_vault, guard) is False
	assert answered
	view_truth.WRONG.clear()


# ---- the job's own folder, where one disk of the pool holds it alone

def test_a_job_folder_that_the_pool_does_not_find_and_a_disk_holds_is_no_new_vault(job, root_records, fake_pool, monkeypatch):
	# FAILS: the vault's folder does not read on the one disk that holds the job's: the start finds no version, and the next backup begins a second V0 on another disk
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	rv.VAULTS_WITH_VERSIONS.clear()
	vault.pool.alone = {job.job_name}
	vault.pool.fails(job.vault)
	with pytest.raises(rv.JobFailure, match='cannot look at .* in the vault: '):
		rv.get_vault_info(job.job_vault)
	view_truth.WRONG.clear()


@pytest.mark.parametrize('place', ['in_the_vaults_folder', 'in_a_vault_folder_not_there_yet'])
def test_a_job_folder_that_no_disk_of_a_pool_holds_is_a_new_vault(job, root_records, fake_pool, monkeypatch, place):
	# pin: every disk says it holds no such folder, so the pool's word stands
	Mirrored(fake_pool, job, monkeypatch)
	job_vault = job.job_vault if place == 'in_the_vaults_folder' else os.path.join(job.vault, 'not-yet', job.job_name)
	real, asked = rv.disks_tell, []
	monkeypatch.setattr(rv, 'disks_tell', lambda folder, *args, **kwargs: asked.append((folder, kwargs.get('name'))) or real(folder, *args, **kwargs))
	info = rv.get_vault_info(job_vault)
	assert dict(info.vault_info_dict) == {} and info.tree is None and not os.path.lexists(job_vault)
	assert (os.path.dirname(job_vault), job.job_name) in asked, asked


def test_off_a_pool_a_job_folder_that_cannot_be_looked_at_is_refused_by_the_listings_own_line(job, root_records, monkeypatch):
	# pin: off a pool there are no disks to ask, and the refusal is the vault's, with the words it had
	write_rule(job)
	seed_monitor(job, {'f': 'f'})
	run_backup(job)
	real = os.lstat
	def fails(path, *args, **kwargs):
		if not isinstance(path, int) and os.fspath(path) == job.job_vault:
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real(path, *args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(os, 'lstat', fails)
		with pytest.raises(rv.VaultScanError, match=r'^cannot look at the vault .*: \[Errno 5\]'):
			rv.get_vault_info(job.job_vault)


# ---- the doors' points that another test holds no more than by chance

def test_a_vault_that_is_on_no_pool_any_more_asks_no_disk(job, root_records, fake_pool, monkeypatch):
	# FAILS: the question of the pool that was mounted there stays, and a name that one of its disks still holds fails every attempt
	Vault(job, fake_pool, monkeypatch, 'made_real')
	rv.PoolGuard([job.job_vault], vault=job.job_vault)
	assert os.path.normpath(job.job_vault) in rv.VAULT_TELLS
	monkeypatch.setattr(rv, 'pool_state', lambda *args, **kwargs: None)
	rv.PoolGuard([job.job_vault], vault=job.job_vault)
	assert os.path.normpath(job.job_vault) not in rv.VAULT_TELLS


def test_one_missed_look_at_a_folder_to_be_given_its_times_fails_the_attempt(job, root_records, fake_pool, monkeypatch):
	# FAILS: the folder is taken for none, and keeps the time of the backup's own writes in the version
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	entries = changes(job, 'made_real')
	real, seen = rv.WrittenFolders.settle, []
	def settle(folders, version_path, *args, **kwargs):
		if not seen:
			seen.append(version_path)
			vault.pool.misses(os.path.join(version_path, 'photos'), 'is_real')
		return real(folders, version_path, *args, **kwargs)
	monkeypatch.setattr(rv.WrittenFolders, 'settle', settle)
	with pytest.raises(rv.JobFailure, match='the pool did not show'):
		run_backup(job, entries)
	view_truth.WRONG.clear()
	assert vault.pool.missed is None
	vault.back_up()
	view_truth.WRONG.clear()
	vault.is_right()


def test_one_missed_look_as_a_link_in_staging_is_given_back(job, root_records, fake_pool, monkeypatch):
	# FAILS: with the rows lost, the folder above the link's place reads as none, the link is passed over, and V0 and V1 lack photos/2019 for good
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	cut_between_the_renames(job, monkeypatch, changes(job, 'made_real'), os.path.join(vault.newest(), FOLDER))
	lose_the_rows(job)
	vault.pool.misses(os.path.join(committed_versions(job)[-1], 'photos'), 'real_folders_to')
	refused_then_whole(vault)


def test_staging_that_a_disk_begins_to_fail_as_it_is_emptied_is_said_and_stops_nothing(job, root_records, fake_pool, monkeypatch):
	# FAILS: the start is refused for a folder that is only to be cleared
	vault = Vault(job, fake_pool, monkeypatch, 'made_real')
	staging, real, lines = rv.staging_path(job.job_vault), rv.empty_staging, []
	open(os.path.join(staging, 'left'), 'x').close()
	def empty(*args, **kwargs):
		vault.pool.fails(staging)
		try:
			return real(*args, **kwargs)
		finally:
			vault.pool.is_well()
	monkeypatch.setattr(rv, 'empty_staging', empty)
	log = rv.backuperTeeLogToTl
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', lambda path, message, *args, **kwargs: lines.append(message) or log(path, message, *args, **kwargs))
	assert sorted(rv.get_vault_info(job.job_vault).vault_info_dict) == [0, 1]
	view_truth.WRONG.clear()
	assert any(line.startswith(f'Cannot empty {staging} for now: cannot look at ') for line in lines)


def test_a_start_stopped_at_a_link_with_no_text_says_the_command_that_removes_it(cut, monkeypatch):
	# FAILS before: a link of the version before that a power cut left with no text, as a release before 0.56.7 could leave one, stopped each start with no word of what to do. Removing it is enough
	link = os.path.join(cut.newest(), 'other')
	text = os.readlink(link)
	with monkeypatch.context() as patched, pytest.raises(rv.VaultScanError) as refused:
		textless_at(patched, link)
		rv.get_vault_info(cut.job.job_vault)
	view_truth.WRONG.clear()
	assert refused.value.reason.endswith(f'that older versions show. Remove that link alone, which has no text, so that nothing reads through it: rm {shlex.quote(link)}'), refused.value.reason
	os.remove(link)
	assert rv.get_vault_info(cut.job.job_vault).tree is not None and os.readlink(link) == text
	view_truth.WRONG.clear()


@pytest.mark.parametrize('what', ['no_text', 'missing', 'has_its_text'])
def test_only_a_link_with_no_text_gets_the_command_that_removes_it(tmp_path, monkeypatch, what):
	# pin. The name has a space: the command as printed must remove that link and no other file
	link = str(tmp_path / 'report 2')
	if what != 'missing':
		os.symlink('x', link)
	if what == 'no_text':
		textless_at(monkeypatch, link)
	said = rv.textless_link_way_out(FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), link))
	assert said == (f". Remove that link alone, which has no text, so that nothing reads through it: rm '{link}'" if what == 'no_text' else '')
