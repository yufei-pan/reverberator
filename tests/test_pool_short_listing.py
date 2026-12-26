'''
What one disk of a mergerfs pool cannot list is not gone. mergerfs lists a folder that one of its disks cannot list by the other disks
alone, with no error, and answers a look at what that disk holds as at nothing (2.42.0, run on a real pool: a disk with a block that does
not read, and one whose every read fails while it stays mounted, with each func.readdir). So a comparison asks each disk before a name the
pool does not show counts as deleted, and a restore before what the pool shows of a version counts as all of it.

On the stand-in pool (fake_pool), whose view this file keeps: FakePool has no union, so Disks puts each file on a disk and shows it through
the pool by a hard link, and takes from the view what a disk that cannot list a folder leaves out.
'''
import errno
import os
import re
import shutil
import time
from collections import OrderedDict

import pytest

import reverberator as rv
from tests.harness import change_list_of, committed_versions, event_entry, run_backup, seed_monitor, write_tree
from tests.test_io_errors import _Batches, _counting_looks, _read

pytestmark = pytest.mark.unit

A = [f'a{n}' for n in range(1, 4)]	# on disk 1
B = [f'b{n}' for n in range(1, 4)]	# on disk 2
FOLDER = 'photos/2019'


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


class _EndsAsItIsRead:
	'''A listing that opens and fails at its first entry, as ext4's does where the folder's block does not read.'''
	def __init__(self, error):
		self.error = error

	def __enter__(self):
		return self

	def __exit__(self, *_):
		pass

	def __iter__(self):
		return self

	def __next__(self):
		raise self.error


class Disks:
	'''
	A mergerfs pool of fake_pool's at folder over disks of these names, whose view this keeps. listed: each folder of a disk a listing was asked of,
	in order. fail() has a disk's listings of a folder fail, and hides from the pool's view what that disk alone holds there; back() ends both.
	Every folder has one mtime throughout, on the disks and in the view, so none is a change of its own.
	'''
	def __init__(self, fake_pool, folder, monkeypatch, *names):
		self.disks = dict(zip(names, fake_pool.add(folder, list(names))))
		self.top = os.path.realpath(folder)
		self.failing, self.listed = {}, []
		real_scandir = os.scandir
		def scandir(path='.'):
			if not isinstance(path, int):
				place = os.path.abspath(os.fsdecode(path))
				if any(place == disk or place.startswith(disk + '/') for disk in self.disks.values()):
					self.listed.append(place)
				for failing, (code, whole, opens) in self.failing.items():
					if place == failing or (whole and place.startswith(failing + '/')):
						error = OSError(code, os.strerror(code), place)
						if opens:
							return _EndsAsItIsRead(error)
						raise error
			return real_scandir(path)
		monkeypatch.setattr(os, 'scandir', scandir)

	def at(self, disk, rel=''):
		return os.path.join(self.disks[disk], rel) if rel else self.disks[disk]

	def still(self):
		for top in (self.top, *self.disks.values()):
			for folder, _, _ in os.walk(top):
				os.utime(folder, (1_000_000_000, 1_000_000_000))

	def show(self, disk, rel=''):
		'''What the disk holds at rel, in the pool's view.'''
		for folder, _, names in os.walk(self.at(disk, rel)):
			shown = os.path.join(self.top, os.path.relpath(folder, self.at(disk)))
			os.makedirs(shown, exist_ok=True)
			for name in names:
				if not os.path.lexists(os.path.join(shown, name)):
					os.link(os.path.join(folder, name), os.path.join(shown, name), follow_symlinks=False)
		self.still()

	def put(self, disk, tree):
		write_tree(self.at(disk), tree)
		self.show(disk)

	def spread(self, disk, rel, names):
		'''names of the folder rel of the view, a version's in the vault as the daemon wrote it, on the disk too.'''
		os.makedirs(self.at(disk, rel), exist_ok=True)
		for name in names:
			os.link(os.path.join(self.top, rel, name), os.path.join(self.at(disk, rel), name), follow_symlinks=False)

	def take(self, disk, rel):
		'''A deletion through the pool of what the disk alone holds at rel.'''
		for path in (self.at(disk, rel), os.path.join(self.top, rel)):
			(shutil.rmtree if os.path.isdir(path) and not os.path.islink(path) else os.unlink)(path)
		self.still()

	def hide(self, disk, rel=''):
		'''The pool's view of the folder rel without what the disk alone holds there.'''
		for name in os.listdir(self.at(disk, rel)):
			others = [os.path.join(self.at(other, rel), name) for other in self.disks if other != disk]
			shown = os.path.join(self.top, rel, name)
			if any(map(os.path.lexists, others)):
				if os.path.isdir(shown):
					self.hide(disk, os.path.join(rel, name))
			elif os.path.isdir(shown) and not os.path.islink(shown):
				shutil.rmtree(shown)
			elif os.path.lexists(shown):
				os.unlink(shown)
		self.still()

	def fail(self, disk, rel='', code=errno.EIO, whole=False, opens=False):
		self.failing[self.at(disk, rel)] = code, whole, opens
		self.hide(disk, rel)

	def back(self, disk, rel=''):
		del self.failing[self.at(disk, rel)]
		self.show(disk)


@pytest.fixture
def disks(job, fake_pool, monkeypatch):
	'''The monitored folder on a pool of d1 and d2: photos/2019 on both, only_here on d1 alone, other on d2 alone.'''
	pool = Disks(fake_pool, job.monitor, monkeypatch, 'd1', 'd2')
	pool.put('d1', {**{f'{FOLDER}/{name}': f'the only copy of {name}' for name in A}, 'only_here/z': 'the only copy of z'})
	pool.put('d2', {**{f'{FOLDER}/{name}': name for name in B}, 'other/keep': 'kept'})
	return pool


def rows(version, *kinds):
	'''The (event, path below the monitored folder) rows of the version's change list.'''
	return [(row.event, re.split('/(?:monitor|link)/', row.path)[-1]) for row in rv.iter_change_list(change_list_of(version)) if not kinds or row.event in kinds]


def said(capsys, kind='UNREADABLE'):
	'''The lines of that kind printed since the last call, each from its kind on.'''
	out = capsys.readouterr()
	return [line[line.index(kind + ': '):] for line in (out.out + out.err).splitlines() if kind + ': ' in line]


def cannot_list(shown, place, code=errno.EIO):
	return f'UNREADABLE: {shown}: [Errno {code}] {os.strerror(code)}: {place!r}; {rv.UNREADABLE_END}'


def not_shown(shown, place):
	return f'UNREADABLE: {shown}: the pool did not show {place}; {rv.UNREADABLE_END}'


@pytest.mark.parametrize('code, opens', [(errno.EIO, False), (errno.EIO, True), (errno.EACCES, False)], ids=['its_open_fails', 'its_read_fails', 'it_refuses'])
def test_what_a_disk_cannot_list_stays_in_every_version(job, disks, capsys, code, opens):
	# FAILS: V1's list has a delete of each of a1 to a3, with no line, and with two versions kept V2 has their last copies pruned. A start's
	# comparison (a batch with no events) meets photos/2019 without what d1 holds, a second one too
	run_backup(job, keep_n_versions=2)
	disks.fail('d1', FOLDER, code, opens=opens)
	capsys.readouterr()
	for text in ('kept, changed', 'kept, changed again'):
		disks.put('d2', {'other/new_' + text[-5:]: text})
		run_backup(job, keep_n_versions=2)
		newest = committed_versions(job)[-1]
		assert rows(newest, 'delete') == []
		assert said(capsys) == [cannot_list(os.path.join(job.monitor, FOLDER), disks.at('d1', FOLDER), code)]
	assert [os.path.basename(version).split('--')[0] for version in committed_versions(job)] == ['V1', 'V2']
	assert [_read(newest, f'{FOLDER}/{name}') for name in A + B] == [f'the only copy of {name}' for name in A] + B


def test_a_disk_whose_every_read_fails_loses_nothing(job, disks, capsys):
	# FAILS: only_here and what is in it, and a1 to a3, are deleted in V1. The disk stays mounted, and its root answers a look; the folder the
	# topmost missing name was in is the monitored folder itself for the one, photos/2019 for the others
	run_backup(job, keep_n_versions=2)
	disks.fail('d1', whole=True)
	disks.put('d2', {'other/new': 'new'})
	capsys.readouterr()
	run_backup(job, keep_n_versions=2)
	assert rows(committed_versions(job)[-1], 'delete') == []
	assert said(capsys) == [cannot_list(job.monitor, disks.at('d1')), cannot_list(os.path.join(job.monitor, FOLDER), disks.at('d1', FOLDER))]
	disks.put('d2', {'other/newer': 'newer'})
	run_backup(job, keep_n_versions=2)
	newest = committed_versions(job)[-1]
	assert _read(newest, 'only_here/z') == 'the only copy of z' and [_read(newest, f'{FOLDER}/{name}') for name in A] == [f'the only copy of {name}' for name in A]


def test_a_listing_that_came_short_once_loses_nothing(job, disks, capsys):
	# FAILS: a1 to a3 are deleted in V1. The disk hung and failed one read as the walk passed, and answers again by the time it is asked: the
	# name is there. The batch says so and keeps the rows, and the next batch, whatever it is of, compares that folder again, whole: what
	# changed in it meanwhile, with no event (a2), is found
	backup = _Batches(job)
	try:
		disks.hide('d1', FOLDER)
		capsys.readouterr()
		before = len(committed_versions(job))
		backup.batch((True, 'scan', 'photos'))
		assert len(committed_versions(job)) == before
		[line] = said(capsys)
		assert line in [not_shown(os.path.join(job.monitor, FOLDER), disks.at('d1', f'{FOLDER}/{name}')) for name in A]
		os.unlink(disks.at('d1', f'{FOLDER}/a2'))
		disks.put('d1', {f'{FOLDER}/a2': 'a2, changed'})
		disks.put('d2', {'other/keep2': 'x'})
		backup.batch((False, 'create', 'other/keep2'))
	finally:
		backup.stop()
	assert said(capsys) == []
	newest = committed_versions(job)[-1]
	assert sorted(rows(newest)) == [('create', 'other/keep2'), ('modify', f'{FOLDER}/a2')]
	assert [_read(newest, f'{FOLDER}/{name}') for name in A] == ['the only copy of a1', 'a2, changed', 'the only copy of a3']


@pytest.mark.parametrize('of', ['a_folder', 'the_monitored_folder', 'the_monitored_folder_through_a_link'])
def test_a_folder_a_disk_cannot_list_is_compared_once_it_can(job, disks, monkeypatch, capsys, tmp_path, of):
	# FAILS: a1 to a3 (or only_here) are deleted by the start's comparison. Here they stay, and each batch after it asks that disk again, with
	# no line and no comparison of the folder while it cannot tell: two more batches make none. Once the disk lists the folder the
	# next batch finds it as it was: nothing copied again, nothing deleted. A name deleted while it could not tell is deleted then; one
	# deleted later, by its event
	rel, gone, stays = (FOLDER, f'{FOLDER}/a1', f'{FOLDER}/a2') if of == 'a_folder' else ('', 'only_here/', f'{FOLDER}/a2')
	monitor = job.monitor
	if of == 'the_monitored_folder_through_a_link':
		monitor = str(tmp_path / 'link')
		os.symlink(job.monitor, monitor)
	run_backup(job)
	disks.fail('d1', rel, whole=not rel)
	compared = []
	delta = rv.delta_generate_backup_entries
	def noted(*args, **kwargs):
		compared.append(kwargs.get('scope_rel', ''))
		return delta(*args, **kwargs)
	monkeypatch.setattr(rv, 'delta_generate_backup_entries', noted)
	looks = _counting_looks(monkeypatch)
	capsys.readouterr()
	backup = _Batches(job, monitor)
	def another(text):
		disks.put('d2', {'other/keep_' + text: text})
		backup.batch((False, 'create', 'other/keep_' + text))
		return committed_versions(job)[-1]
	try:
		assert said(capsys) == [cannot_list(os.path.join(monitor, folder).rstrip('/'), disks.at('d1', folder)) for folder in dict.fromkeys((rel, FOLDER))] and compared == ['']
		for text in ('one', 'two'):
			assert rows(another(text)) == [('create', 'other/keep_' + text)]
		assert said(capsys) == [] and compared == [''] and len(looks) == 2
		disks.back('d1', rel)
		assert rows(another('three')) == [('create', 'other/keep_three')]
		assert said(capsys) == [] and compared == ['', '' if not rel else f'{FOLDER}/']
		another('four')
		assert len(looks) == 3 and len(compared) == 2
		# gone while the disk cannot tell, with no event
		disks.take('d1', gone.rstrip('/'))
		disks.fail('d1', rel, whole=not rel)
		backup.batch((False, 'full_scan', None))
		assert os.path.lexists(os.path.join(committed_versions(job)[-1], gone))
		disks.back('d1', rel)
		assert ('delete', gone) in rows(another('five'))
		disks.take('d1', stays)
		backup.batch((False, 'delete', stays))
		assert rows(committed_versions(job)[-1]) == [('delete', stays)]
	finally:
		backup.stop()


def test_what_is_deleted_through_the_pool_is_deleted(job, disks):
	# pin, and what it costs: with nothing gone no disk is asked. 1,000 files gone from a folder that stays, and a folder gone with 1,000 in it,
	# are recorded as deleted, for one listing a disk of the folder each was in
	disks.put('d1', {f'many/{n}': 'x' for n in range(1000)} | {f'whole/{n}': 'x' for n in range(1000)})
	disks.put('d2', {'many/stays': 'x'})
	run_backup(job)
	disks.listed.clear()
	run_backup(job)
	assert disks.listed == []
	for n in range(1000):
		os.unlink(disks.at('d1', f'many/{n}'))
		os.unlink(os.path.join(job.monitor, f'many/{n}'))
	disks.take('d1', 'whole')
	disks.listed.clear()
	run_backup(job)
	assert sorted(disks.listed) == sorted(disks.at(disk, rel) for disk in ('d1', 'd2') for rel in ('', 'many'))
	newest = committed_versions(job)[-1]
	assert os.listdir(os.path.join(newest, 'many')) == ['stays'] and not os.path.lexists(os.path.join(newest, 'whole'))
	assert len(rows(newest, 'delete')) in (1001, 2001)


def test_off_a_pool_nothing_is_asked(job, fake_pool, monkeypatch):
	# pin: the vault is on a pool, the monitored folder on none
	vault = Disks(fake_pool, job.vault, monkeypatch, 'v1', 'v2')
	seed_monitor(job, {'f': 'f', 'g': 'g'})
	run_backup(job)
	os.unlink(os.path.join(job.monitor, 'f'))
	asked = []
	disks_tell = rv.disks_tell
	def noted(folder, *args):
		asked.append(folder)
		return disks_tell(folder, *args)
	monkeypatch.setattr(rv, 'disks_tell', noted)
	vault.listed.clear()
	run_backup(job)
	assert rows(committed_versions(job)[-1], 'delete') == [('delete', 'f')]
	assert not [folder for folder in asked if folder.startswith(job.monitor)] and vault.listed == []


@pytest.mark.parametrize('where', ['in_a_plain_folder', 'below_a_disk_of_the_pool'])
def test_a_pool_inside_the_monitored_folder_is_asked_too(job, fake_pool, monkeypatch, capsys, where):
	# FAILS: inner/f, on a disk of the inner pool that cannot list its folder, is deleted. The batch's guard holds that pool (backuper()):
	# mounted in a plain folder, or below a disk of the pool the monitored folder is on, which shows it
	if where == 'below_a_disk_of_the_pool':
		outer = Disks(fake_pool, job.monitor, monkeypatch, 'd1', 'd2')
		outer.put('d2', {'top': 'top'})
		mounted = outer.at('d1', 'inner')
	else:
		seed_monitor(job, {'top': 'top'})
		mounted = os.path.join(job.monitor, 'inner')
	inner = Disks(fake_pool, mounted, monkeypatch, 'i1', 'i2')
	inner.put('i1', {'x/f': 'the only copy'})
	inner.put('i2', {'x/g': 'g'})
	if where == 'below_a_disk_of_the_pool':
		outer.show('d1')
	backup = _Batches(job)
	try:
		inner.fail('i1', 'x')
		if where == 'below_a_disk_of_the_pool':
			os.unlink(os.path.join(job.monitor, 'inner/x/f'))
			outer.still()
		capsys.readouterr()
		backup.batch((False, 'full_scan', None))
	finally:
		backup.stop()
	assert said(capsys) == [cannot_list(os.path.join(job.monitor, 'inner/x'), inner.at('i1', 'x'))]
	assert _read(committed_versions(job)[-1], 'inner/x/f') == 'the only copy'


def test_another_filesystem_over_the_pool_answers_for_itself(job, disks, fake_pool):
	# pin: a disk mounted at a folder of the pool shows what it holds; what the pool's own disks have under it is none of the tree's
	disks.put('d1', {'usb/f': 'hidden by the mount'})
	fake_pool.add_mount(os.path.join(job.monitor, 'usb'))
	run_backup(job)
	os.unlink(os.path.join(job.monitor, 'usb', 'f'))
	run_backup(job)
	assert rows(committed_versions(job)[-1], 'delete') == [('delete', 'usb/f')]


def test_what_the_skip_list_leaves_out_goes(job, disks):
	# pin: a row the job's skip list leaves out from now on is deleted, though a disk holds it
	run_backup(job)
	run_backup(job, skip_list=rv.SkipList(job.monitor, ['only_here/']))
	newest = committed_versions(job)[-1]
	assert ('delete', 'only_here/') in rows(newest) and not os.path.lexists(os.path.join(newest, 'only_here'))


def test_a_name_written_another_way_is_another_name(job, disks):
	# pin: Z.txt renamed z.txt while the daemon was down, on a disk that takes the two for one: the listing holds z.txt alone
	disks.put('d1', {'only_here/Z.txt': 'x'})
	run_backup(job)
	for top in (job.monitor, disks.at('d1')):
		os.rename(os.path.join(top, 'only_here/Z.txt'), os.path.join(top, 'only_here/z.txt'))
	disks.still()
	run_backup(job)
	newest = committed_versions(job)[-1]
	assert sorted(rows(newest)) == [('create', 'only_here/z.txt'), ('delete', 'only_here/Z.txt')]


@pytest.mark.parametrize('told', [True, False], ids=['every_disk_lists', 'a_disk_cannot_tell'])
def test_a_folder_that_is_a_file_now(job, disks, told):
	# FAILS where a disk cannot tell: only_here/ and z are deleted. A file is where the folder was: with every disk listing its place that is
	# what the version gets; while one cannot, the folder stays, and the file is not taken in beside it
	run_backup(job)
	if told:
		disks.take('d1', 'only_here')
	else:
		disks.fail('d1')
	disks.put('d2', {'only_here': 'a file now'})
	run_backup(job)
	newest = committed_versions(job)[-1]
	if told:
		assert _read(newest, 'only_here') == 'a file now' and ('delete', 'only_here/') in rows(newest)
		return
	assert len(committed_versions(job)) == 1 and _read(newest, 'only_here/z') == 'the only copy of z'
	disks.failing.clear()
	disks.take('d1', 'photos')
	shutil.rmtree(disks.at('d1', 'only_here'))
	run_backup(job)
	assert _read(committed_versions(job)[-1], 'only_here') == 'a file now'


def test_the_check_after_a_batch_asks_the_disks(job, disks, capsys):
	# FAILS: the check of what a batch touched finds a1 gone, as the pool shows it, and deletes it from the version
	run_backup(job)
	entries = OrderedDict([event_entry(job, f'{FOLDER}/a1', 'attrib'), event_entry(job, 'other/keep', 'attrib')])
	disks.fail('d1', FOLDER)
	os.chmod(disks.at('d2', 'other/keep'), 0o600)
	capsys.readouterr()
	run_backup(job, entries, touched=rv.TouchedScopes([], [f'{FOLDER}/a1', 'other/keep'], time.time_ns()))
	newest = committed_versions(job)[-1]
	assert rows(newest, 'delete') == [] and _read(newest, f'{FOLDER}/a1') == 'the only copy of a1'
	assert cannot_list(os.path.join(job.monitor, FOLDER), disks.at('d1', FOLDER)) in said(capsys)


def test_the_comparison_that_finishes_a_cut_backup_asks_the_disks(job, disks, monkeypatch, capsys):
	# FAILS: a1 to a3 are deleted by the start that finishes the backup cut before
	run_backup(job)
	disks.put('d2', {'other/new': 'new'})
	def cut(*args, **kwargs):
		raise rv.JobFailure('cut here')
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'prepare_change_list', cut)
		with pytest.raises(rv.JobFailure, match='cut here'):
			run_backup(job)
	disks.fail('d1', FOLDER)
	capsys.readouterr()
	run_backup(job)
	newest = committed_versions(job)[-1]
	assert os.path.basename(newest).startswith('V1--') and rows(newest, 'delete') == [] and _read(newest, 'other/new') == 'new'
	assert _read(newest, f'{FOLDER}/a1') == 'the only copy of a1'
	assert said(capsys) == [cannot_list(os.path.join(job.monitor, FOLDER), disks.at('d1', FOLDER))]


def test_where_the_disks_cannot_be_told_nothing_is_recorded(job, disks, fake_pool):
	# pin: a pool whose disks cannot be listed as the batch begins fails it before a delete is believed
	run_backup(job)
	disks.hide('d1', FOLDER)
	fake_pool.unreadable(job.monitor)
	with pytest.raises(rv.PoolNotReady, match='cannot be listed'):
		run_backup(job)
	assert len(committed_versions(job)) == 1
