'''
What one disk of a mergerfs pool cannot list is not gone. mergerfs lists a folder that one of its disks cannot list by the other disks
alone, with no error, and answers a look at what that disk holds as at nothing (2.42.0, run on a real pool: a disk with a block that does
not read, and one whose every read fails while it stays mounted, with each func.readdir). So a comparison asks each disk before a name the
pool does not show counts as deleted, and a restore before what the pool shows of a version counts as all of it.

On the stand-in pool (fake_pool), whose view this file keeps: FakePool has no union, so Disks puts each file on a disk and shows it through
the pool by a hard link, and takes from the view what a disk that cannot list a folder leaves out.
'''
import contextlib
import errno
import os
import re
import shutil
import tracemalloc
from collections import OrderedDict

import pytest

import reverberator as rv
from tests.harness import change_list_of, committed_versions, event_entry, run_backup, seed_monitor, write_rule, write_tree
from tests.test_crash_harness import lose_the_manifest
from tests.test_io_errors import _Batches, _counting_looks, _read
from tests.test_r_scan import link_on_a_disk
from tests.test_restore_pool import command

pytestmark = pytest.mark.unit

A = [f'a{n}' for n in range(1, 4)]	# on disk 1
B = [f'b{n}' for n in range(1, 4)]	# on disk 2
FOLDER = 'photos/2019'
NAME = os.fsdecode(b'bj\xf6rk')	# a name that is not UTF-8, which a disk of NTFS cannot store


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
	in order. fail() has a disk's listings of a folder fail, and its looks at what is in it, and hides from the pool's view what that disk alone holds there; back() ends all.
	Every folder has one mtime throughout, on the disks and in the view, so none is a change of its own. cannot_store() has a disk answer for a name its filesystem cannot store.
	'''
	def __init__(self, fake_pool, folder, monkeypatch, *names):
		self.disks = dict(zip(names, fake_pool.add(folder, list(names))))
		self.top = os.path.realpath(folder)
		self.failing, self.listed, self.unstored = {}, [], {}
		real_scandir = os.scandir
		def scandir(path='.'):
			if not isinstance(path, int):
				place = os.path.abspath(os.fsdecode(path))
				if any(place == disk or place.startswith(disk + '/') for disk in self.disks.values()):
					self.listed.append(place)
				self.refuse_unstored(place)
				for failing, (code, whole, opens) in self.failing.items():
					if place == failing or (whole and place.startswith(failing + '/')):
						error = OSError(code, os.strerror(code), place)
						if opens:
							return _EndsAsItIsRead(error)
						raise error
			return real_scandir(path)
		monkeypatch.setattr(os, 'scandir', scandir)
		real_lstat = os.lstat
		def lstat(path, *args, **kwargs):
			if not isinstance(path, int):
				place = os.path.abspath(os.fsdecode(path))
				self.refuse_unstored(place)
				for failing, (code, whole, _) in self.failing.items():
					if os.path.dirname(place) == failing or (whole and place.startswith(failing + '/')):
						raise OSError(code, os.strerror(code), place)
			return real_lstat(path, *args, **kwargs)
		monkeypatch.setattr(os, 'lstat', lstat)

	def cannot_store(self, disk, name, code=errno.EINVAL):
		'''Each listing and look at a path of the disk that holds name answers code, as ntfs3 does for a name that is not UTF-8. The view stays as it is.'''
		self.unstored[self.disks[disk], name] = code

	def refuse_unstored(self, place):
		for (disk, name), code in self.unstored.items():
			if place.startswith(disk + '/') and name in place[len(disk) + 1:].split('/'):
				raise OSError(code, os.strerror(code), place)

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


def test_what_a_disk_refuses_the_user_that_serves_the_pool_stays(job, disks, fake_pool, capsys):
	# FAILS where such a refusal tells nothing, as it does for a user's own command on another's pool: a1 to a3 are deleted. A real pool's mount names who serves it, root for a daemon run as root;
	# here both are the user that runs the tests
	fake_pool.lines = [(point, line.replace(' pool rw', f' pool rw,user_id={os.geteuid()},group_id=0,allow_other'), *ids) for point, line, *ids in fake_pool.lines]
	fake_pool.write()
	run_backup(job)
	disks.fail('d1', FOLDER, errno.EACCES)
	disks.put('d2', {'other/new': 'new'})
	capsys.readouterr()
	run_backup(job)
	assert rows(committed_versions(job)[-1], 'delete') == []
	assert said(capsys) == [cannot_list(os.path.join(job.monitor, FOLDER), disks.at('d1', FOLDER), errno.EACCES)]


def served_by_root(fake_pool, version):
	'''Each pool is mounted by root, which the user that runs the tests is not, with a mergerfs of this version (or whose control file answers this errno for it).'''
	fake_pool.lines = [(point, line.replace(' pool rw', ' pool rw,user_id=0,group_id=0,allow_other'), *ids) for point, line, *ids in fake_pool.lines]
	fake_pool.write()
	for pool in fake_pool.pools:
		fake_pool.set_option(pool, 'version', version)


OLDER = ['2.41.1', 'v2.40.2-3-gabcdef', 'unknown', errno.ENODATA, errno.EIO]


@pytest.mark.skipif(os.geteuid() == 0, reason='a pool of root is the daemon\'s own')
@pytest.mark.parametrize('version', OLDER)
def test_what_a_disk_refuses_a_daemon_that_is_not_root_stays(job, disks, fake_pool, capsys, version):
	# FAILS on 0.56.7: V1 records a1 to a3 as deleted, with no line. Up to 2.41.1 mergerfs asks its disks as the one that asks the pool, so what d1 refuses the daemon is left out of the pool's listing. A version that cannot be told
	# counts as such a one
	served_by_root(fake_pool, version)
	run_backup(job)
	disks.fail('d1', FOLDER, errno.EACCES)
	disks.put('d2', {'other/new': 'new'})
	capsys.readouterr()
	run_backup(job)
	assert rows(committed_versions(job)[-1], 'delete') == []
	assert said(capsys) == [cannot_list(os.path.join(job.monitor, FOLDER), disks.at('d1', FOLDER), errno.EACCES)]


@pytest.mark.skipif(os.geteuid() == 0, reason='a pool of root is the daemon\'s own')
@pytest.mark.parametrize('version', ['2.42.0', 'v2.42.1-dirty', '2.100', '3.0.0'])
def test_a_deletion_beside_a_disk_that_refuses_the_daemon_is_recorded_on_a_pool_that_lists_as_root(job, disks, fake_pool, capsys, version):
	# pin: from 2.42.0 the pool lists for everyone what d1 refuses the daemon, so a1, which it does not show, is gone, and the pool's version is asked for no healthy disk
	served_by_root(fake_pool, version)
	run_backup(job)
	assert 'version' not in [option for _, option in fake_pool.option_reads]
	disks.take('d1', f'{FOLDER}/a1')
	disks.failing[disks.at('d1', FOLDER)] = errno.EACCES, False, False
	capsys.readouterr()
	run_backup(job)
	assert rows(committed_versions(job)[-1], 'delete') == [('delete', f'{FOLDER}/a1')] and said(capsys) == []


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


def short_once(monkeypatch, hidden):
	'''The walk that comes next does not meet hidden (rels, a folder's ending with /, with all below it), as where one read of a disk failed while the pool listed its folder; every look finds them.'''
	real, first = rv.iter_tree_entries, [True]
	def walk(*args, **kwargs):
		drop = hidden if first else ()
		first.clear()
		for entry in real(*args, **kwargs):
			if not any(entry[1] == rel or rel.endswith('/') and entry[1].startswith(rel) for rel in drop):
				yield entry
	monkeypatch.setattr(rv, 'iter_tree_entries', walk)


@pytest.mark.parametrize('rel', [FOLDER, ''], ids=['a_folder', 'the_monitored_folder'])
def test_a_listing_that_came_short_once_loses_nothing(job, disks, monkeypatch, capsys, rel):
	# FAILS: a1 to a3 are deleted in V1. The disk hung and failed one read as the walk passed: it holds the name, and the pool still does not show it
	# when asked. The batch says so and keeps the rows, and the next batch, whatever it is of, compares that folder again, whole: what changed in it
	# meanwhile, with no event (a2), is found
	backup = _Batches(job)
	try:
		disks.hide('d1', rel)
		capsys.readouterr()
		before = len(committed_versions(job))
		backup.batch((True, 'scan', 'photos') if rel else (False, 'full_scan', None))
		assert len(committed_versions(job)) == before
		*top, line = said(capsys)
		assert line in [not_shown(os.path.join(job.monitor, FOLDER), disks.at('d1', f'{FOLDER}/{name}')) for name in A]
		assert top == ([] if rel else [not_shown(job.monitor, disks.at('d1', 'only_here'))])
		for path in (disks.at('d1', f'{FOLDER}/a2'), os.path.join(job.monitor, FOLDER, 'a2')):
			if os.path.lexists(path):
				os.unlink(path)
		disks.put('d1', {f'{FOLDER}/a2': 'a2, changed'})
		disks.put('d2', {'other/keep2': 'x'})
		backup.batch((False, 'create', 'other/keep2'))
	finally:
		backup.stop()
	assert said(capsys) == []
	newest = committed_versions(job)[-1]
	assert sorted(rows(newest)) == [('create', 'other/keep2'), ('modify', f'{FOLDER}/a2')]
	assert [_read(newest, f'{FOLDER}/{name}') for name in A] == ['the only copy of a1', 'a2, changed', 'the only copy of a3'] and _read(newest, 'only_here/z') == 'the only copy of z'


@pytest.mark.parametrize('rel', [FOLDER, ''], ids=['a_folder', 'the_monitored_folder'])
def test_what_the_pool_shows_when_asked_is_compared_at_once(job, disks, monkeypatch, capsys, rel):
	# FAILS: a line, and what changed with no event is in no version until the batch after. One read of d1 failed as the walk passed, and it answers again
	# by the time the disks are asked: the pool shows each name, so each is compared by it in that batch, with no line, and nothing is left for the next
	backup = _Batches(job)
	try:
		hidden = {f'{FOLDER}/{name}' for name in A} | (set() if rel else {'only_here/'})
		disks.put('d1', {f'{FOLDER}/a2': 'a2, changed'} | ({} if rel else {'only_here/z': 'z, changed'}))
		short_once(monkeypatch, hidden)
		capsys.readouterr()
		backup.batch((True, 'scan', 'photos') if rel else (False, 'full_scan', None))
		changed = [('modify', f'{FOLDER}/a2')] + ([] if rel else [('modify', 'only_here/z')])
		assert said(capsys) == [] and sorted(rows(committed_versions(job)[-1])) == sorted(changed)
		compared = []
		delta = rv.delta_generate_backup_entries
		def noted(*args, **kwargs):
			compared.append(kwargs.get('scope_rel', ''))
			return delta(*args, **kwargs)
		monkeypatch.setattr(rv, 'delta_generate_backup_entries', noted)
		disks.put('d2', {'other/keep2': 'x'})
		backup.batch((False, 'create', 'other/keep2'))
	finally:
		backup.stop()
	assert compared == [] and said(capsys) == [] and rows(committed_versions(job)[-1]) == [('create', 'other/keep2')]


def test_a_name_the_pool_shows_is_compared_while_another_disk_cannot_list_its_folder(job, disks, monkeypatch, capsys):
	# FAILS: b1, changed while the daemon was down, is in no version. d1, asked first, cannot list photos/2019, so what it held stays; one read of d2
	# failed as the walk passed, and the pool shows b1 when asked: it is compared by its name all the same
	run_backup(job)
	disks.put('d2', {f'{FOLDER}/b1': 'b1, changed'})
	disks.fail('d1', FOLDER)
	short_once(monkeypatch, {f'{FOLDER}/b1'})
	capsys.readouterr()
	run_backup(job)
	newest = committed_versions(job)[-1]
	assert rows(newest) == [('modify', f'{FOLDER}/b1')] and _read(newest, f'{FOLDER}/b1') == 'b1, changed' and _read(newest, f'{FOLDER}/a1') == 'the only copy of a1'
	assert said(capsys) == [cannot_list(os.path.join(job.monitor, FOLDER), disks.at('d1', FOLDER))]


@pytest.mark.parametrize('made', [False, True], ids=['nothing_made', 'a_file_made_in_it'])
def test_a_folder_the_walk_did_not_meet_is_compared_whatever_is_made_in_it(job, disks, monkeypatch, capsys, made):
	# FAILS: z, changed while the daemon was down, is in no version of the start's comparison, and with a file made in only_here before the disks are
	# asked no line comes and nothing looks again. The walk did not meet only_here, and the pool shows it when asked: it is compared then
	run_backup(job)
	disks.put('d1', {'only_here/z': 'z, changed while down'})
	short_once(monkeypatch, {'only_here/'})
	held = rv.held_by_a_disk
	def then(*args, **kwargs):
		if made and not os.path.lexists(disks.at('d1', 'only_here/new')):
			disks.put('d1', {'only_here/new': 'new'})
		return held(*args, **kwargs)
	monkeypatch.setattr(rv, 'held_by_a_disk', then)
	capsys.readouterr()
	run_backup(job)
	newest = committed_versions(job)[-1]
	assert said(capsys) == [] and _read(newest, 'only_here/z') == 'z, changed while down'
	assert sorted(rows(newest)) == ([('create', 'only_here/new')] if made else []) + [('modify', 'only_here/z')]


def never_listed(monkeypatch, path):
	'''No walk that starts above path (absolute) gives it or what is in it, as a pool can leave a name out of every listing; every look finds them.'''
	real = rv.iter_tree_entries
	def walk(top, *args, **kwargs):
		inside = (top.rstrip('/') + '/').startswith(path + '/')
		for entry in real(top, *args, **kwargs):
			if inside or not (entry[0].rstrip('/') + '/').startswith(path + '/'):
				yield entry
	monkeypatch.setattr(rv, 'iter_tree_entries', walk)


@pytest.mark.parametrize('hidden, changed', [('V', 'V'), ('Q3', 'Q3/report'), ('photos/V', 'photos/V'), ('photos/Q3', 'photos/Q3/report')],
		ids=['a_file_at_the_top', 'a_folder_at_the_top', 'a_file_in_a_folder', 'a_folder_in_a_folder'])
def test_what_the_pool_never_lists_is_compared_by_its_name(job, disks, monkeypatch, capsys, hidden, changed):
	# FAILS: a line at each start, and a change made while the daemon was down is in no version of it; at the top of the monitored folder every batch after
	# is a comparison of the whole tree that does not meet the name, so no later change of it is in any version
	disks.put('d1', {changed: 'as at first'})
	run_backup(job)
	never_listed(monkeypatch, os.path.join(job.monitor, hidden))
	disks.put('d1', {changed: 'changed while down'})
	capsys.readouterr()
	backup = _Batches(job)
	try:
		assert said(capsys) == [] and _read(committed_versions(job)[-1], changed) == 'changed while down'
		compared = []
		delta = rv.delta_generate_backup_entries
		def noted(*args, **kwargs):
			compared.append(kwargs.get('scope_rel', ''))
			return delta(*args, **kwargs)
		monkeypatch.setattr(rv, 'delta_generate_backup_entries', noted)
		for text in ('changed once', 'changed twice'):
			disks.put('d1', {changed: text})
			backup.batch((False, 'modify', changed))
			assert _read(committed_versions(job)[-1], changed) == text
	finally:
		backup.stop()
	assert compared == [] and said(capsys) == []


def differences(job, scopes=None, **asked):
	'''{path below the monitored folder: event} that compare_scopes() alone finds in it against the newest version, the disks asked; nothing is recorded.'''
	manifest, entries = rv.VaultManifest(job.job_vault), OrderedDict()
	manifest.begin()
	try:
		rv.compare_scopes(entries, manifest, committed_versions(job)[-1], job.monitor, scopes or rv.TouchedScopes([''], []), pool_guard=rv.PoolGuard([job.monitor]), **asked)
	finally:
		manifest.rollback()
		manifest.close()
	return {os.path.relpath(path, job.monitor): values.event for path, values in entries.items()}


def test_the_comparison_by_name_asks_the_disks_too(job, disks, monkeypatch, capsys):
	# pin: inside a folder that the pool never lists, a file and a folder that it never lists either: the comparison of the outer one by name does not meet them, and asks the disks about them
	disks.put('d1', {'only_here/z': 'z', 'only_here/gone': 'gone', 'only_here/deep/w': 'w'})
	run_backup(job)
	for rel in ('only_here', 'only_here/z', 'only_here/deep'):
		never_listed(monkeypatch, os.path.join(job.monitor, rel))
	disks.put('d1', {'only_here/z': 'z, changed', 'only_here/deep/w': 'w, changed'})
	disks.take('d1', 'only_here/gone')
	capsys.readouterr()
	run_backup(job)
	assert said(capsys) == [] and sorted(rows(committed_versions(job)[-1])) == [('delete', 'only_here/gone'), ('modify', 'only_here/deep/w'), ('modify', 'only_here/z')]


def test_a_folder_a_disk_cannot_list_inside_one_compared_by_name_is_compared_once_it_can(job, disks, monkeypatch, capsys):
	# pin: the walk passes only_here by once, and d1 cannot list only_here/deep: the comparison by name keeps what deep holds, says so, and the batch after deep can be listed again compares it
	disks.put('d1', {'only_here/deep/f': 'f', 'only_here/deep/g': 'g'})
	backup = _Batches(job)
	try:
		disks.fail('d1', 'only_here/deep')
		short_once(monkeypatch, {'only_here/'})
		capsys.readouterr()
		backup.batch((False, 'full_scan', None))
		assert said(capsys) == [cannot_list(os.path.join(job.monitor, 'only_here/deep'), disks.at('d1', 'only_here/deep'))]
		assert _read(committed_versions(job)[-1], 'only_here/deep/f') == 'f'
		disks.back('d1', 'only_here/deep')
		disks.put('d1', {'only_here/deep/f': 'f, changed'})
		disks.put('d2', {'other/more': 'more'})
		backup.batch((False, 'create', 'other/more'))
		newest = committed_versions(job)[-1]
		assert _read(newest, 'only_here/deep/f') == 'f, changed' and _read(newest, 'only_here/deep/g') == 'g'
	finally:
		backup.stop()


def test_the_comparison_by_name_leaves_out_what_the_skip_list_does(job, disks, monkeypatch):
	# pin
	skips = rv.SkipList(job.monitor, ['cache/'])
	run_backup(job, skip_list=skips)
	never_listed(monkeypatch, os.path.join(job.monitor, 'only_here'))
	disks.put('d1', {'only_here/z': 'z, changed', 'only_here/cache/c': 'c'})
	run_backup(job, skip_list=skips)
	assert rows(committed_versions(job)[-1]) == [('modify', 'only_here/z')]


def test_the_comparison_by_name_keeps_what_an_unmounted_disk_inside_it_held(job, disks, monkeypatch):
	# pin: usb is a mount that is out, its bare folder all there is
	disks.put('d1', {'only_here/usb/u': 'u'})
	run_backup(job)
	disks.take('d1', 'only_here/usb/u')
	never_listed(monkeypatch, os.path.join(job.monitor, 'only_here'))
	assert differences(job, paused={'only_here/usb/'}) == {}


def test_the_comparison_by_name_reads_no_trusted_row_back(job, disks, monkeypatch):
	# pin: a row that the backup under way has just copied from the tree
	run_backup(job)
	never_listed(monkeypatch, os.path.join(job.monitor, 'only_here'))
	disks.put('d1', {'only_here/z': 'z, changed'})
	assert differences(job) == {'only_here/z': 'modify'}
	assert differences(job, trusted={'only_here/z'}) == {}


def test_the_comparison_by_name_compares_folder_times_when_asked(job, disks, monkeypatch):
	# pin
	run_backup(job)
	never_listed(monkeypatch, os.path.join(job.monitor, 'only_here'))
	os.utime(os.path.join(job.monitor, 'only_here'), (2_000_000_000, 2_000_000_000))
	assert differences(job, folder_times=True) == {'only_here': 'attrib'}


def test_the_comparison_by_name_reads_the_attributes_of_what_changed(job, disks, monkeypatch):
	# pin: the extended attributes of what changed since it was backed up
	run_backup(job)
	never_listed(monkeypatch, os.path.join(job.monitor, 'only_here'))
	os.setxattr(os.path.join(job.monitor, 'only_here/z'), 'user.note', b'new')
	assert differences(job) == {'only_here/z': 'attrib'}


@pytest.mark.parametrize('failing, hidden', [('d2', 'd1'), ('d1', 'd2')], ids=['a_name_met_first', 'the_error_met_first'])
def test_a_disks_own_error_is_said_before_a_name_the_pool_did_not_show(job, disks, capsys, failing, hidden):
	# FAILS: a1 to a3 and b1 to b3 are deleted. One line a folder: what the failing disk answers says more than what the other holds, whichever
	# disk is asked first
	run_backup(job)
	disks.hide(hidden, FOLDER)
	disks.fail(failing, FOLDER)
	capsys.readouterr()
	run_backup(job)
	assert len(committed_versions(job)) == 1 and said(capsys) == [cannot_list(os.path.join(job.monitor, FOLDER), disks.at(failing, FOLDER))]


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
		assert said(capsys) == [] and compared == [''] and not looks
		disks.back('d1', rel)
		assert rows(another('three')) == [('create', 'other/keep_three')]
		assert said(capsys) == [] and compared == ['', '']
		another('four')
		assert not looks and len(compared) == 2
		# gone while the disk cannot tell, with no event
		disks.take('d1', gone.rstrip('/'))
		disks.fail('d1', rel, whole=not rel)
		backup.batch((False, 'full_scan', None))
		assert os.path.lexists(os.path.join(committed_versions(job)[-1], gone))
		disks.back('d1', rel)
		another('five')
		# in a backup of its own, after the one that found the disk well
		assert not os.path.lexists(os.path.join(committed_versions(job)[-1], gone))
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
	Disks(fake_pool, job.vault, monkeypatch, 'v1', 'v2')
	seed_monitor(job, {'f': 'f', 'g': 'g'})
	run_backup(job)
	os.unlink(os.path.join(job.monitor, 'f'))
	asked = []
	disks_tell = rv.disks_tell
	def noted(folder, **kwargs):
		asked.append(folder)
		return disks_tell(folder, **kwargs)
	monkeypatch.setattr(rv, 'disks_tell', noted)
	run_backup(job)
	assert rows(committed_versions(job)[-1], 'delete') == [('delete', 'f')]
	# the vault's own disks are asked, for what the batch took from the newest version (tests/test_vault_on_a_pool.py)
	assert not [folder for folder in asked if not folder.startswith(job.job_vault)]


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


def test_the_disks_of_a_pool_that_is_a_disk_of_the_pool_are_asked_too(job, fake_pool, monkeypatch, capsys):
	# FAILS on 0.56.7: a1 to a3, on a disk of the inner pool that cannot list their folder, are deleted in V1, with no line. What is deleted while every disk answers is deleted
	outer = Disks(fake_pool, job.monitor, monkeypatch, 'd1', 'inner')
	inner = Disks(fake_pool, outer.at('inner'), monkeypatch, 'i1', 'i2')
	inner.put('i1', {f'{FOLDER}/{name}': f'the only copy of {name}' for name in A})
	inner.put('i2', {f'{FOLDER}/{name}': name for name in B})
	outer.put('d1', {'other/keep': 'kept'})
	outer.show('inner')
	run_backup(job)
	inner.fail('i1', FOLDER)
	for name in A:
		os.unlink(os.path.join(job.monitor, FOLDER, name))
	outer.put('d1', {'other/new': 'new'})
	capsys.readouterr()
	run_backup(job)
	newest = committed_versions(job)[-1]
	assert rows(newest, 'delete') == [] and said(capsys) == [cannot_list(os.path.join(job.monitor, FOLDER), inner.at('i1', FOLDER))]
	assert [_read(newest, f'{FOLDER}/{name}') for name in A] == [f'the only copy of {name}' for name in A]
	inner.back('i1', FOLDER)
	outer.show('inner')
	inner.take('i1', f'{FOLDER}/a1')
	os.unlink(os.path.join(job.monitor, FOLDER, 'a1'))
	outer.still()
	run_backup(job)
	assert rows(committed_versions(job)[-1], 'delete') == [('delete', f'{FOLDER}/a1')] and said(capsys) == []


@pytest.mark.parametrize('beside', ['a disk each', 'each other'])
def test_a_guard_asks_the_disks_below_each_of_its_pools(job, fake_pool, tmp_path, beside):
	# FAILS on 0.56.7: neither names what the inner pool's disk holds. The monitored folder and the vault are on two pools over the same inner pool, and each asks its disks; pools that lie on each other end
	inner = os.path.realpath(tmp_path / 'inner')
	disk, _ = fake_pool.add(inner, ['i1', 'i2'])
	monitor, vault = (os.path.realpath(path) for path in (job.monitor, job.job_vault))
	for folder, other in ((monitor, vault), (vault, monitor)):
		fake_pool.add(folder, [inner, os.path.join(other, 'below') if beside == 'each other' else fake_pool.add_mount(str(tmp_path / 'mnt' / os.path.basename(folder)))], fstype=None)
	write_tree(disk, {'x/f': 'f'})
	guard = rv.PoolGuard([vault, monitor], vault=vault)
	assert [[name for name, _ in tell(os.path.join(folder, 'x'))] for tell, folder in ((guard.tell, monitor), (guard.vault_tell, vault))] == [['f'], ['f']]


@pytest.mark.parametrize('below', ['a folder of a pool', 'a pool over a pool'])
def test_the_disks_below_a_branch_are_asked_however_it_lies(job, fake_pool, tmp_path, below):
	# pin: a branch that is a folder of the inner pool, as most are, and a pool two levels down
	inner = os.path.realpath(tmp_path / 'inner')
	disk, _ = fake_pool.add(inner, ['i1', 'i2'])
	if below == 'a folder of a pool':
		branch, place = os.path.join(inner, 'media'), 'media'
	else:
		branch, place = os.path.realpath(tmp_path / 'middle'), ''
		fake_pool.add(branch, [inner, fake_pool.add_mount(str(tmp_path / 'mnt' / 'm1'))], fstype=None)
	monitor = os.path.realpath(job.monitor)
	fake_pool.add(monitor, [branch, fake_pool.add_mount(str(tmp_path / 'mnt' / 'o1'))], fstype=None)
	write_tree(disk, {os.path.join(place, 'x', 'f'): 'f'})
	assert [name for name, _ in rv.PoolGuard([monitor]).tell(os.path.join(monitor, 'x'))] == ['f']


def _lists_read(monkeypatch):
	'''The pools whose disk list is read from here on. No more than 4: a walk down the branches that does not end fails the test.'''
	asked, read = [], rv.read_pool_branches
	def noted(pool):
		asked.append(pool)
		assert len(asked) <= 4, asked
		return read(pool)
	monkeypatch.setattr(rv, 'read_pool_branches', noted)
	return asked


def test_a_pool_below_that_lists_a_folder_of_its_own_is_read_once(job, fake_pool, tmp_path, monkeypatch):
	# pin: it ends
	inner, monitor = os.path.realpath(tmp_path / 'inner'), os.path.realpath(job.monitor)
	fake_pool.add(inner, [os.path.join(inner, 'below'), fake_pool.add_mount(str(tmp_path / 'mnt' / 'i1'))], fstype=None)
	fake_pool.add(monitor, [inner, fake_pool.add_mount(str(tmp_path / 'mnt' / 'o1'))], fstype=None)
	asked = _lists_read(monkeypatch)
	# once for the disks that fstab names, and once for the question to its disks
	assert rv.PoolGuard([monitor]).tell is not None and asked == [monitor, inner, inner]


def test_no_disk_list_of_a_pool_below_that_another_user_serves_is_read(job, fake_pool, tmp_path, monkeypatch):
	# FAILS where that user's list is read: only a pool of root's or the daemon's own user is asked for its disks, below another pool too
	inner, monitor = os.path.realpath(tmp_path / 'inner'), os.path.realpath(job.monitor)
	fake_pool.add(inner, ['i1', 'i2'])
	fake_pool.lines = [(point, line.replace(' pool rw', ' pool rw,user_id=1234,group_id=1234,allow_other') if point == inner else line, *ids) for point, line, *ids in fake_pool.lines]
	fake_pool.add(monitor, [inner, fake_pool.add_mount(str(tmp_path / 'mnt' / 'o1'))], fstype=None)
	asked = _lists_read(monkeypatch)
	assert rv.PoolGuard([monitor]).tell is not None and asked == [monitor]


def test_a_question_to_the_disks_reads_no_disk_list_of_a_pool_mounted_below_one_of_them(job, fake_pool, monkeypatch):
	# FAILS where what is mounted below a disk is asked as a vault's disk is: such a pool can be another user's, and the disk lists of root's and of the daemon's own user alone are read
	monitor = os.path.realpath(job.monitor)
	disk, _ = fake_pool.add(monitor, ['d1', 'd2'])
	fake_pool.add(os.path.join(disk, 'sub'), ['i1', 'i2'])
	write_tree(disk, {'sub/f': 'f'})
	guard = rv.PoolGuard([monitor])
	asked = _lists_read(monkeypatch)
	assert [name for name, _ in guard.tell(os.path.join(monitor, 'sub'))] == ['f'] and asked == []


@pytest.mark.parametrize('inner_over', ['folders of mounted disks', 'folders of the root disk', 'a disk that is not mounted'])
def test_a_pool_that_is_a_disk_of_the_pool_holds_nothing(job, fake_pool, tmp_path, inner_over):
	# FAILS where its state is held as the outer pool's own is: PoolNotReady at every attempt, for good, of a job that was backed up until then. A pool over folders with no marker, and one with a disk out, are asked for what
	# they do not show, and nothing waits for them
	inner = str(tmp_path / 'inner')
	if inner_over == 'a disk that is not mounted':
		fake_pool.drop(fake_pool.add(inner, ['i1', 'i2'])[0])
	else:
		tops = [str(tmp_path / 'mnt' / name) for name in ('e1', 'e2')]
		if inner_over == 'folders of mounted disks':
			for top in tops:
				fake_pool.add_mount(top)
		fake_pool.add(inner, [f'{top}/media' for top in tops], fstype=None)
	fake_pool.add(job.monitor, [fake_pool.add_mount(str(tmp_path / 'mnt' / 'd1')), inner], fstype=None)
	seed_monitor(job, {'a': 'a'})
	run_backup(job)
	seed_monitor(job, {'a': 'changed'})
	run_backup(job)
	assert _read(committed_versions(job)[-1], 'a') == 'changed'
	assert rv.PoolGuard([job.job_vault, job.monitor], vault=job.job_vault).problem() is None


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
	shutil.rmtree(disks.at('d1', 'only_here'))
	disks.show('d1', 'photos')
	run_backup(job)
	newest = committed_versions(job)[-1]
	assert _read(newest, 'only_here') == 'a file now' and _read(newest, f'{FOLDER}/a1') == 'the only copy of a1'


def test_a_file_that_is_a_folder_now(job, disks):
	# pin: the disk holds a folder of that name, which is not the file
	run_backup(job)
	disks.take('d2', 'other/keep')
	disks.put('d2', {'other/keep/in': 'in'})
	run_backup(job)
	assert sorted(rows(committed_versions(job)[-1])) == [('create', 'other/keep/'), ('create', 'other/keep/in'), ('delete', 'other/keep')]


@pytest.mark.parametrize('rel', ['.X0-lock', 'only_here/app.db-wal'], ids=['in_the_monitored_folder', 'in_a_folder'])
def test_a_name_that_came_back_while_the_comparison_ran_is_compared_at_once(job, disks, monkeypatch, capsys, rel):
	# FAILS: the batch records nothing of an app's lock file that was not there as the walk passed and was made anew before the disks were asked, though
	# the pool shows it then. (The version before holds it, so its create is listed as a modify.)
	disks.put('d1', {rel: 'old'})
	backup = _Batches(job)
	try:
		disks.take('d1', rel)
		held = rv.held_by_a_disk
		def back(*args, **kwargs):
			monkeypatch.setattr(rv, 'held_by_a_disk', held)
			disks.put('d1', {rel: 'new'})
			return held(*args, **kwargs)
		monkeypatch.setattr(rv, 'held_by_a_disk', back)
		capsys.readouterr()
		backup.batch((False, 'full_scan', None))
		assert said(capsys) == [] and rows(committed_versions(job)[-1]) == [('modify', rel)] and rv.held_by_a_disk is held
		compared = []
		delta = rv.delta_generate_backup_entries
		def noted(*args, **kwargs):
			compared.append(kwargs.get('scope_rel', ''))
			return delta(*args, **kwargs)
		monkeypatch.setattr(rv, 'delta_generate_backup_entries', noted)
		backup.batch((False, 'create', rel))
	finally:
		backup.stop()
	newest = committed_versions(job)[-1]
	assert compared == [] and said(capsys) == [] and rows(newest) == [('modify', rel)] and _read(newest, rel) == 'new'


@pytest.mark.parametrize('now', ['a_folder', 'a_file'])
def test_a_name_the_pool_shows_in_the_other_kind_was_replaced(job, disks, capsys, now):
	# FAILS: the old entry of that name, left on another disk, keeps the row, with an UNREADABLE line at every batch, and what stands there now is in no
	# version: a file that another disk still holds where the pool shows a folder (made while that disk was out), or the other way round
	if now == 'a_folder':
		disks.put('d2', {'other/thing': 'an old file'})
		run_backup(job)
		os.unlink(os.path.join(job.monitor, 'other/thing'))	# the pool shows d1's folder now; d2 still holds the file
		disks.put('d1', {'other/thing/in': 'in the new folder'})
		old, new = 'other/thing', ['other/thing/', 'other/thing/in']
	else:
		run_backup(job)
		shutil.rmtree(os.path.join(job.monitor, 'only_here'))	# the pool shows d2's file now; d1 still holds the folder
		disks.put('d2', {'only_here': 'a file now'})
		old, new = 'only_here/', ['only_here']
	capsys.readouterr()
	run_backup(job)
	newest = committed_versions(job)[-1]
	assert said(capsys) == [] and ('delete', old) in rows(newest) and sorted(rows(newest, 'create')) == [('create', rel) for rel in new]
	run_backup(job)
	assert said(capsys) == [] and len(committed_versions(job)) == 2


def test_a_link_to_a_folder_that_a_disk_holds_is_no_folder(job, disks, capsys):
	# pin: the row of a link is a file's, whatever it leads to, and the disk's listing names it so
	for top in (disks.at('d1'), job.monitor):
		os.symlink('../photos', os.path.join(top, 'only_here', 'link'))
	disks.still()
	run_backup(job)
	disks.hide('d1', 'only_here')
	capsys.readouterr()
	run_backup(job)
	assert len(committed_versions(job)) == 1 and len(said(capsys)) == 1
	assert os.path.islink(os.path.join(committed_versions(job)[-1], 'only_here', 'link'))


def test_a_disk_with_a_file_where_another_has_the_folder_tells_nothing(job, disks, capsys):
	# pin: d2 has a file at both, where the pool shows d1's folder; what is deleted in that folder is deleted
	disks.put('d1', {'both/a': 'a', 'both/b': 'b'})
	disks.put('d2', {'both': 'a file on d2'})
	run_backup(job)
	disks.take('d1', 'both/a')
	capsys.readouterr()
	run_backup(job)
	assert said(capsys) == [] and rows(committed_versions(job)[-1]) == [('delete', 'both/a')]


def test_a_folder_that_differs_between_the_disks_gets_attribute_rows_alone(job, disks, capsys):
	# pin: the times and the mode a pool shows of a folder come from another disk while one cannot list it, so a version of attribute rows
	# comes, with nothing deleted
	for place, mode in ((disks.at('d1', FOLDER), 0o750), (disks.at('d2', FOLDER), 0o700), (os.path.join(job.monitor, FOLDER), 0o750)):
		os.chmod(place, mode)
	run_backup(job)
	disks.fail('d1', FOLDER)
	os.chmod(os.path.join(job.monitor, FOLDER), 0o700)	# what the pool then shows: d2's
	capsys.readouterr()
	run_backup(job)
	newest = committed_versions(job)[-1]
	assert rows(newest) == [('attrib', f'{FOLDER}/')] and said(capsys) == [cannot_list(os.path.join(job.monitor, FOLDER), disks.at('d1', FOLDER))]
	assert [_read(newest, f'{FOLDER}/{name}') for name in A] == [f'the only copy of {name}' for name in A]


def test_the_check_after_a_batch_asks_the_disks(job, disks, capsys):
	# FAILS: the check of what a batch touched finds a1 gone, as the pool shows it, and deletes it from the version
	run_backup(job)
	entries = OrderedDict([event_entry(job, f'{FOLDER}/a1', 'attrib'), event_entry(job, 'other/keep', 'attrib')])
	disks.fail('d1', FOLDER)
	os.chmod(disks.at('d2', 'other/keep'), 0o600)
	capsys.readouterr()
	run_backup(job, entries, touched=rv.TouchedScopes([], [f'{FOLDER}/a1', 'other/keep']))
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


def test_the_folders_above_a_deleted_name_are_not_held_at_once():
	# FAILS: a string for every folder above each deleted name, at once: a million characters at a depth of 1,000
	deep = 'd/' * 1000
	deleted = [deep] + [f'{deep}f{n}' for n in range(10)]
	tracemalloc.start()
	try:
		rv.held_by_a_disk(deleted, '/nowhere', lambda folder: iter(()))
		peak = tracemalloc.get_traced_memory()[1]
	finally:
		tracemalloc.stop()
	assert peak < 100_000


def test_after_a_cut_that_lost_the_database_only_what_is_there_is_named_created(job, disks, fake_pool, monkeypatch, capsys):
	# FAILS: new_on_d1, which the pool does not show, gets a "Not tracking" line, and x, a file when the cut backup took it and a folder since, is named
	# as created, its folder under a file's row, with a warning at each start after. The vault is on a pool too, as the database is lost
	vault_disk = fake_pool.add(job.vault, ['va', 'vb'])[0]
	run_backup(job)
	disks.put('d1', {f'{FOLDER}/new_on_d1': 'n1'})
	disks.put('d2', {f'{FOLDER}/x': 'a file as the cut backup took it'})
	def cut(*args, **kwargs):
		raise rv.JobFailure('cut here')
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'prepare_change_list', cut)
		with pytest.raises(rv.JobFailure, match='cut here'):
			run_backup(job)
	lose_the_manifest(job)
	open(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME), 'x').close()
	rv.VAULTS_WITH_VERSIONS.clear()
	link_on_a_disk(job, vault_disk)
	disks.take('d2', f'{FOLDER}/x')
	disks.put('d2', {f'{FOLDER}/x/inside': 'in the folder'})
	disks.fail('d1', FOLDER)
	capsys.readouterr()
	run_backup(job)
	out = capsys.readouterr()
	assert 'Not tracking' not in out.out + out.err, out
	newest = committed_versions(job)[-1]
	assert rows(newest) == [] and _read(newest, f'{FOLDER}/x') == 'a file as the cut backup took it', rows(newest)
	disks.back('d1', FOLDER)
	run_backup(job)
	out = capsys.readouterr()
	assert 'WARNING' not in out.out + out.err, out
	newest = committed_versions(job)[-1]
	assert sorted(rows(newest)) == [('create', f'{FOLDER}/x/'), ('create', f'{FOLDER}/x/inside'), ('delete', f'{FOLDER}/x')]


# ---- a vault on such a pool: a restore asks each disk for each folder of the version it lists, and history and restore before they say that a path was never backed up

@pytest.fixture
def vault(job, fake_pool, monkeypatch):
	'''
	The vault on a pool of v1 and v2: V0 of photos/2019 with a1 to a3, V1 with b1 to b3 too. V1's photos/2019 lies on both disks, a1 to a3 on v1 alone; V0's is a
	folder of links into it. A command has no record of the pools' disks, which is the daemon's.
	'''
	monkeypatch.setattr(rv, 'POOL_BRANCHES', None)
	pool = Disks(fake_pool, job.vault, monkeypatch, 'v1', 'v2')
	write_rule(job)
	seed_monitor(job, {f'{FOLDER}/{name}': f'the only copy of {name}' for name in A})
	run_backup(job)
	seed_monitor(job, {f'{FOLDER}/{name}': name for name in B})
	run_backup(job)
	pool.versions = [os.path.relpath(version, job.vault) for version in committed_versions(job)]
	pool.rel = os.path.join(pool.versions[1], FOLDER)
	pool.spread('v1', pool.rel, A)
	pool.spread('v2', pool.rel, B)
	pool.still()
	return pool


def restore(job, tmp_path, capsys, rel, *argv):
	'''(exit code, what came back below the destination, the lines printed on stdout and stderr) of a restore of rel into out/.'''
	out = tmp_path / 'out'
	out.mkdir(exist_ok=True)
	code, stdout, stderr = command(tmp_path, capsys, 'restore', os.path.join(job.monitor, rel), str(out), *(argv or ('--version', '1')))
	return code, sorted(os.path.relpath(os.path.join(folder, name), out) for folder, _, names in os.walk(out) for name in names), (stdout + stderr).splitlines()


@pytest.mark.parametrize('how', ['a_disk_cannot_list_it', 'the_pool_showed_it_short_once'])
def test_a_restore_of_a_folder_that_a_disk_cannot_list_fails_it(job, vault, tmp_path, capsys, how):
	# FAILS: "Restored 4 entries", exit 0, with b1 to b3 alone and no FAILED line. The rest is restored, the marker stays, and the same restore
	# run again once the disk answers brings a1 to a3
	place = vault.at('v1', vault.rel)
	if how == 'a_disk_cannot_list_it':
		vault.fail('v1', vault.rel)
		whys = [f'[Errno 5] Input/output error: {place!r}']
	else:
		vault.hide('v1', vault.rel)
		whys = [f'the pool did not show {place}/{name}' for name in A]
	code, back, lines = restore(job, tmp_path, capsys, FOLDER)
	assert code == 1 and back == ['2019/' + rv.RESTORE_MARKER_NAME] + [f'2019/{name}' for name in B]
	assert {line for line in lines if line.startswith('FAILED')} <= {f'FAILED {FOLDER}: unreadable in the vault: {why}' for why in whys} and any(line.startswith('FAILED') for line in lines)
	vault.failing.clear()
	vault.show('v1')
	code, back, lines = restore(job, tmp_path, capsys, FOLDER)
	assert (code, back) == (0, [f'2019/{name}' for name in A + B]), lines
	assert _read(tmp_path / 'out', '2019/a1') == 'the only copy of a1'


def test_a_restore_asks_the_disks_of_a_pool_that_is_a_disk_of_the_vaults_pool(job, vault, fake_pool, monkeypatch, tmp_path, capsys):
	# FAILS on 0.56.7: exit 0 with b1 to b3 alone and no word. v1 is a pool of its own, whose disk i1 holds a1 to a3 and cannot list their folder
	inner = Disks(fake_pool, vault.at('v1'), monkeypatch, 'i1', 'i2')
	inner.spread('i1', vault.rel, A)
	inner.fail('i1', vault.rel)
	for name in A:
		os.unlink(os.path.join(vault.top, vault.rel, name))
	code, back, lines = restore(job, tmp_path, capsys, FOLDER)
	assert code == 1 and back == ['2019/' + rv.RESTORE_MARKER_NAME] + [f'2019/{name}' for name in B]
	assert {line for line in lines if line.startswith('FAILED')} == {f"FAILED {FOLDER}: unreadable in the vault: [Errno 5] Input/output error: {inner.at('i1', vault.rel)!r}"}


def test_a_restore_from_a_whole_pool_asks_each_disk_once_a_folder(job, vault, tmp_path, capsys):
	# pin, and what it costs: one listing a disk of each folder of the version restored, and of the vault's own folder; exit 0
	vault.listed.clear()
	assert restore(job, tmp_path, capsys, 'photos')[:2] == (0, [f'photos/2019/{name}' for name in A + B])
	at = [vault.at(disk, rel) for disk in ('v1', 'v2') for rel in (job.job_name, f'{vault.versions[1]}/photos', vault.rel)]
	assert sorted(vault.listed) == sorted(at)


@pytest.mark.parametrize('version', ['0', '1'])
def test_a_file_on_a_disk_that_cannot_tell_was_not_never_backed_up(job, vault, tmp_path, capsys, version):
	# FAILS: history prints "a1 was never backed up" and exits 0, and the restore prints it and exits 2. V0 holds a link to V1's copy
	vault.fail('v1', vault.rel)
	why = f'[Errno 5] Input/output error: {vault.at("v1", vault.rel + "/a1")!r}'
	path = os.path.join(job.monitor, FOLDER, 'a1')
	code, stdout, stderr = command(tmp_path, capsys, 'history', path)
	# one entry for both: V1 is no change of it
	assert code == 1 and 'never backed up' not in stdout + stderr and [line.split('  ')[::2] for line in stdout.splitlines()[1:]] == [['V0', f'cannot be read in the vault: {why}']]
	assert stderr == f'Warning: what V1 holds of {path} cannot be read: {why} (and 1 more)\n'
	code, back, lines = restore(job, tmp_path, capsys, f'{FOLDER}/a1', '--version', version)
	assert (code, back) == (1, []) and f'FAILED {FOLDER}/a1: unreadable in the vault: {why}' in lines
	# no disk that is asked has it: each that is asked for the name finds nothing there, and past b1, a file, no disk is asked
	for rel, exits in (('photos/a1', (0, 2)), (f'{FOLDER}/b1/x', (0, 2))):
		path = os.path.join(job.monitor, rel)
		code, stdout, stderr = command(tmp_path, capsys, 'history', path)
		assert (code, stdout.splitlines()[-1]) == (exits[0], f'{path} was never backed up')
		assert restore(job, tmp_path, capsys, rel)[::2] == (exits[1], [f'{path} was never backed up'])


def test_one_name_is_asked_by_a_look_at_it_on_each_disk(job, vault, tmp_path, capsys):
	# FAILS: each disk lists the whole folder for one name, a listing for each version and disk, which grows with the folder
	vault.listed.clear()
	path = os.path.join(job.monitor, FOLDER, 'never')
	assert command(tmp_path, capsys, 'history', path)[:2] == (0, f'job {job.job_name}, vault {job.job_vault}\n{path} was never backed up\n')
	assert not [place for place in vault.listed if place.endswith(FOLDER)]


def test_a_folder_of_a_version_that_one_disk_alone_holds_and_the_pool_did_not_show_was_backed_up(job, vault, tmp_path, capsys):
	# FAILS: history says "was never backed up" and exits 0, and so says the restore, exit 2
	seed_monitor(job, {'sub/s1': 's1'})
	run_backup(job, OrderedDict([event_entry(job, 'sub/', 'create')]))
	newest = os.path.relpath(committed_versions(job)[-1], job.vault)
	vault.spread('v1', os.path.join(newest, 'sub'), ['s1'])
	vault.hide('v1', newest)
	path = os.path.join(job.monitor, 'sub')
	why = f'the pool did not show {vault.at("v1", os.path.join(newest, "sub"))}'
	code, stdout, stderr = command(tmp_path, capsys, 'history', path)
	assert code == 1 and 'never backed up' not in stdout and why in stderr, (stdout, stderr)
	code, back, lines = restore(job, tmp_path, capsys, 'sub', '--version', '2')
	assert (code, back) == (1, []) and any(why in line for line in lines), lines


def test_an_older_copy_is_not_restored_in_place_of_one_a_disk_cannot_show(job, vault, tmp_path, capsys):
	# FAILS: exit 0 with V1's b1, as V2, the version asked for by the time, reads as one without it. V2's folder, with its b1, is on v1
	seed_monitor(job, {f'{FOLDER}/b1': 'b1, changed'})
	run_backup(job, OrderedDict([event_entry(job, f'{FOLDER}/b1', 'modify')]))
	newest = os.path.relpath(committed_versions(job)[-1], job.vault)
	vault.spread('v1', os.path.join(newest, FOLDER), ['b1'])
	assert _read(os.path.join(job.vault, vault.rel), 'b1') == 'b1'
	vault.fail('v1', os.path.join(newest, FOLDER))
	code, back, lines = restore(job, tmp_path, capsys, f'{FOLDER}/b1', '--at', '2100-01-01')
	assert (code, back) == (1, []) and any(line.startswith(f'FAILED {FOLDER}/b1: unreadable in the vault: ') for line in lines), lines


def test_a_disk_that_cannot_list_the_vaults_folder_is_said(job, vault, tmp_path, capsys):
	# FAILS: no word, exit 0: a version whose folder or change list that disk holds is not among those shown
	vault.failing[vault.at('v1', job.job_name)] = errno.EIO, False, False
	os.makedirs(vault.at('v1', job.job_name), exist_ok=True)
	warning = f'Warning: a disk of its pool cannot list it: [Errno 5] Input/output error: {vault.at("v1", job.job_name)!r}: {job.job_vault} may be incomplete'
	code, _, stderr = command(tmp_path, capsys, 'history', os.path.join(job.monitor, FOLDER, 'a1'))
	assert (code, stderr) == (1, warning + '\n')
	code, back, lines = restore(job, tmp_path, capsys, FOLDER)
	assert code == 1 and warning in lines and '2019/a1' in back


def unlisted(monkeypatch, folder, name):
	'''folder's listings without name, as where one read of a disk failed while the pool listed it: every look finds it.'''
	real = os.scandir
	def scandir(path='.'):
		if isinstance(path, int) or os.fsdecode(path) != folder:
			return real(path)
		with real(path) as entries:
			return contextlib.nullcontext([entry for entry in entries if entry.name != name])
	monkeypatch.setattr(os, 'scandir', scandir)


@pytest.mark.parametrize('hidden', ['its_change_list', 'its_folder'])
def test_a_version_the_vaults_folder_was_listed_without_is_said(job, vault, tmp_path, capsys, monkeypatch, hidden):
	# FAILS: history leaves V2 out, or says it deleted b1, and --at restores V1's b1 in its place, each with exit 0 and no word
	seed_monitor(job, {f'{FOLDER}/b1': 'b1, changed'})
	run_backup(job, OrderedDict([event_entry(job, f'{FOLDER}/b1', 'modify')]))
	newest = committed_versions(job)[-1]
	folder, change_list = os.path.basename(newest), os.path.basename(change_list_of(newest))
	os.makedirs(vault.at('v1', os.path.join(job.job_name, folder)))
	vault.spread('v1', job.job_name, [change_list])
	name = change_list if hidden == 'its_change_list' else folder
	unlisted(monkeypatch, job.job_vault, name)
	why = f'the pool did not show {vault.at("v1", os.path.join(job.job_name, name))}'
	code, stdout, stderr = command(tmp_path, capsys, 'history', os.path.join(job.monitor, FOLDER, 'b1'))
	assert 'deleted' not in stdout, (stdout, stderr)
	if hidden == 'its_change_list':
		assert code == 1 and why in stderr
	else:
		# its change list names the folder, and a look at that name finds it: nothing is left out
		assert (code, stderr) == (0, '') and '\nV2  ' in stdout
	code, _, lines = restore(job, tmp_path, capsys, f'{FOLDER}/b1', '--at', '2100-01-01')
	assert code == 1 and any(why in line for line in lines), lines


def test_history_waits_for_a_batch_that_writes_before_it_believes_a_disk(job, vault, monkeypatch):
	# pin: a look in the moment a batch has an entry out of its place, with the disks asked once it is back, would say that the pool did not
	# show it. The walk is made again once the batch ended
	shown = os.path.join(job.vault, vault.rel, 'a1')
	os.unlink(shown)
	running = [True]
	def writes(*args, **kwargs):
		if running:
			running.clear()
			return True
		vault.show('v1')
		return False
	monkeypatch.setattr(rv, 'backup_is_running', writes)
	assert rv.read_walked(job.job_vault, rv.list_versions(job.job_vault)[1].name, f'{FOLDER}/a1', rv.vault_reading(job.job_vault, job.job_name)).kind == 'file'


def test_history_off_a_pool_does_not_wait_for_a_batch_at_what_it_cannot_read(job, monkeypatch):
	# FAILS: a batch that writes is waited for, and the next if one runs by then, before an entry that cannot be read is said so: a pool's alone can
	# be one in the moment a batch has it out of its place
	seed_monitor(job, {'d/f': 'f'})
	run_backup(job)
	place = os.path.join(committed_versions(job)[0], 'd', 'f')
	real = os.lstat
	def lstat(path, *args, **kwargs):
		if not isinstance(path, int) and os.fspath(path) == place:
			raise OSError(errno.EIO, os.strerror(errno.EIO), place)
		return real(path, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', lstat)
	waits = []
	monkeypatch.setattr(rv, 'backup_is_running', lambda *args, **kwargs: not waits)
	monkeypatch.setattr(rv, 'wait_for_backup', lambda *args, **kwargs: waits.append(1))
	assert rv.read_walked(job.job_vault, os.path.basename(committed_versions(job)[0]), 'd/f', rv.vault_reading(job.job_vault, job.job_name)).kind == 'unreadable' and waits == []


# ---- a disk of the pool whose filesystem cannot store a name: what holds that name is not on it, unless the folder above lists it

@pytest.mark.parametrize('code', [errno.EINVAL, errno.EILSEQ, errno.ENAMETOOLONG])
@pytest.mark.parametrize('below', ['', 'sub/', 'sub/deep/'], ids=['at_it', 'one_folder_below', 'two_below'])
def test_a_deletion_below_a_name_a_disk_cannot_store_is_recorded(job, disks, capsys, below, code):
	# FAILS: a line names d2, which is well, at each comparison, and the delete of f1 is in no version
	folder = f'{NAME}/{below}'
	disks.put('d1', {folder + 'f1': 'f1', folder + 'f2': 'f2'})
	run_backup(job)
	disks.cannot_store('d2', NAME, code)
	disks.take('d1', folder + 'f1')
	capsys.readouterr()
	run_backup(job)
	assert said(capsys) == [] and rows(committed_versions(job)[-1]) == [('delete', folder + 'f1')]


@pytest.mark.parametrize('below', ['', 'sub/'], ids=['at_it', 'one_folder_below'])
def test_a_folder_a_disk_lists_and_cannot_read_so_is_kept(job, disks, capsys, below):
	# pin: d2 lists damaged/ and answers EINVAL for it and for what is in it, as ntfs3 does for a damaged record: what the pool does not show there is kept, with its line
	folder = f'damaged/{below}'
	disks.put('d1', {folder + 'f1': 'f1'})
	disks.put('d2', {folder + 'g1': 'g1'})
	run_backup(job)
	disks.cannot_store('d2', 'damaged')
	disks.hide('d2', folder.rstrip('/'))
	capsys.readouterr()
	run_backup(job)
	assert said(capsys) == [cannot_list(os.path.join(job.monitor, folder.rstrip('/')), disks.at('d2', folder.rstrip('/')), errno.EINVAL)]
	assert len(committed_versions(job)) == 1


def test_a_name_a_disk_of_the_vaults_pool_cannot_store_was_never_backed_up(job, vault, tmp_path, capsys):
	# FAILS: history and restore say that what the version holds cannot be read, exit 1, for a name that no disk holds
	vault.cannot_store('v2', NAME)
	path = os.path.join(job.monitor, FOLDER, NAME)
	code, stdout, stderr = command(tmp_path, capsys, 'history', path)
	assert (code, stdout.splitlines()[-1], stderr) == (0, f'{rv.shown(path)} was never backed up', '')
	assert restore(job, tmp_path, capsys, f'{FOLDER}/{NAME}')[::2] == (2, [f'{rv.shown(path)} was never backed up'])


def test_a_restore_of_a_folder_whose_name_a_disk_of_the_vaults_pool_cannot_store_ends_well(job, vault, tmp_path, capsys):
	# FAILS: exit 1 with a FAILED line, each time, though everything came back
	seed_monitor(job, {f'{NAME}/x': 'x'})
	run_backup(job, OrderedDict([event_entry(job, f'{NAME}/', 'create')]))
	vault.spread('v1', os.path.join(os.path.relpath(committed_versions(job)[-1], job.vault), NAME), ['x'])
	vault.cannot_store('v2', NAME)
	code, back, lines = restore(job, tmp_path, capsys, NAME, '--version', '2')
	assert (code, back) == (0, [f'{NAME}/x']), lines


@pytest.mark.skipif(os.geteuid() == 0, reason='no folder is closed to root')
@pytest.mark.parametrize('closed', ['the_jobs_folder_on_one_disk', 'the_jobs_folder_on_both', 'a_versions_folder_on_both'])
def test_a_disk_closed_to_the_user_of_a_command_says_nothing_of_the_pool(job, vault, fake_pool, tmp_path, capsys, closed):
	# FAILS: history gives a path that was never backed up a row in each version, and a restore that brought everything back fails, exit 1. Root serves the pool, so
	# it lists its disks as root (from mergerfs 2.42.0), and the user the disks' own folders are closed to sees all of it
	served_by_root(fake_pool, '2.42.0')
	places = [vault.at(disk, vault.rel if closed.startswith('a_version') else job.job_name) for disk in ('v1', 'v2')[:1 if closed.endswith('one_disk') else 2]]
	for place in places:
		os.chmod(place, 0)
	try:
		assert rv.vault_pool_warning(job.job_vault) is None
		code, out, err = command(tmp_path, capsys, 'history', os.path.join(job.monitor, FOLDER, 'never'))
		assert code == 0 and out.endswith('never was never backed up\n') and err == '', (out, err)
		code, back, lines = restore(job, tmp_path, capsys, FOLDER)
		assert code == 0 and back == [f'2019/{name}' for name in A + B], lines
	finally:
		for place in places:
			os.chmod(place, 0o755)


@pytest.mark.skipif(os.geteuid() == 0, reason='no folder is closed to root')
def test_what_a_disk_refuses_the_user_of_a_restore_on_an_older_pool_is_said(job, vault, fake_pool, tmp_path, capsys):
	# FAILS on 0.56.7: exit 0 with b1 to b3 alone and no word. Up to 2.41.1 the pool shows such a user its listing without what v1 refuses them
	served_by_root(fake_pool, '2.41.1')
	vault.fail('v1', vault.rel, errno.EACCES)
	code, back, lines = restore(job, tmp_path, capsys, FOLDER)
	assert code == 1 and back == ['2019/' + rv.RESTORE_MARKER_NAME] + [f'2019/{name}' for name in B]
	assert {line for line in lines if line.startswith('FAILED')} == {f"FAILED {FOLDER}: unreadable in the vault: [Errno 13] Permission denied: {vault.at('v1', vault.rel)!r}"}


@pytest.mark.skipif(os.geteuid() == 0, reason='no folder is closed to root')
def test_a_disk_that_fails_beside_one_closed_to_the_user_of_a_command_is_said(job, vault, fake_pool):
	# FAILS where the closed disk ends the question: no warning, though the other may hold a version that the pool did not show
	served_by_root(fake_pool, '2.42.0')
	vault.fail('v2', job.job_name)
	os.chmod(vault.at('v1', job.job_name), 0)
	try:
		assert vault.at('v2', job.job_name) in rv.vault_pool_warning(job.job_vault)
	finally:
		os.chmod(vault.at('v1', job.job_name), 0o755)


@pytest.mark.parametrize('served', ['by_this_user', 'by_nobody_the_table_names'])
def test_a_disk_that_refuses_the_user_who_serves_the_pool_is_said(job, vault, fake_pool, served):
	# pin: that disk refuses the pool too, which then lists the job's folder by the others alone, with no error
	if served == 'by_this_user':
		fake_pool.lines = [(point, line.replace(' pool rw', f' pool rw,user_id={os.geteuid()},group_id=0'), *ids) for point, line, *ids in fake_pool.lines]
		fake_pool.write()
	vault.fail('v1', job.job_name, errno.EACCES)
	place = vault.at('v1', job.job_name)
	assert rv.vault_pool_warning(job.job_vault) == f"a disk of its pool cannot list it: [Errno {errno.EACCES}] {os.strerror(errno.EACCES)}: '{place}'"


def test_an_accepted_restore_says_that_what_could_not_be_read_alone_keeps_what_it_was_given(job, vault, tmp_path, capsys):
	# FAILS: "the folders under it keep what the restore gave them", though those that the pool lists were handed over; 0.56.6 says it in a warning, exit 0
	assert restore(job, tmp_path, capsys, 'photos')[0] == 0
	target = str(tmp_path / 'out' / 'photos')
	os.chmod(target, 0o700)
	[version] = [version for version in rv.list_versions(job.job_vault) if version.number == 1]
	rv.write_restore_marker(target, job.job_name, 'photos', version, made=True, new=True)
	vault.fail('v1', os.path.join(vault.versions[1], 'photos'))
	code, _, lines = restore(job, tmp_path, capsys, 'photos', '--version', '1', '--accept')
	said = [line for line in lines if 'unreadable in the vault: ' in line]
	assert code == 1 and said and all(line.startswith('FAILED ') and line.endswith('; what could not be read there keeps what the restore gave it') for line in said), lines

