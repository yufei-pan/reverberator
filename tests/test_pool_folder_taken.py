'''
A folder of a mergerfs pool that goes, or whose name something else takes, while one disk of the pool fails and reverberator runs. The pool shows nothing of what that disk alone holds there, with no error, and carries the step
out on the other disks (2.42.0, run on a real pool whose second disk answers every read with an I/O error): so the events name what the pool showed, and never what the failing disk holds, which stays in the new versions. Where the
look at such a place fails on a disk the batch's events are not followed: the places it touched are compared, and each missing name is asked of the disks. So what is renamed is copied, and what was removed or renamed stays at
its old name too, until the disk is back.

On the stand-in pool of tests/test_pool_short_listing.py: each step goes to the disks that answer, and the pool's view is built anew from them, of each name the first disk's.
'''
import errno
import os
import random
import shutil
import time

import pytest

import reverberator as rv
from tests.folding import MODES, by_case, Folding
from tests.harness import committed_versions, run_backup, write_tree
from tests.test_io_errors import _Batches
from tests.test_long_paths import name_limited_vault  # noqa: F401 (a fixture)
from tests.test_pool_pause import _told
from tests.test_pool_short_listing import Disks, rows

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


def tree_of(top) -> dict:
	'''{path: contents} of the files below top, a link's what it leads to.'''
	held = {}
	for folder, folders, names in os.walk(top):
		for name in names + [name for name in folders if os.path.islink(os.path.join(folder, name))]:
			path = os.path.join(folder, name)
			if os.path.islink(path):
				held[os.path.relpath(path, top)] = '-> ' + os.readlink(path)
			else:
				with open(path) as f:
					held[os.path.relpath(path, top)] = f.read()
	return held


class Pool(Disks):
	'''The pool of d1 and d2. Each step is taken through it, and gives the events that a watcher of the pool gets, as _Batches.batch() takes them.'''
	bad = None	# the rel of an entry of d2 that does not read ( d2_entry_fails() )

	def answering(self) -> list:
		return [disk for disk in self.disks.values() if disk not in self.failing]

	def takes(self, disk, *rels) -> bool:
		'''Whether a step at rels goes to disk: none goes to d2 at or under its entry that does not read.'''
		return disk != self.at('d2') or self.bad is None or not any((rel + '/').startswith(self.bad + '/') for rel in rels)

	def view(self):
		for name in os.listdir(self.top):
			path = os.path.join(self.top, name)
			(shutil.rmtree if os.path.isdir(path) and not os.path.islink(path) else os.unlink)(path)
		for disk in self.answering():
			for folder, folders, names in os.walk(disk):
				shown = os.path.join(self.top, os.path.relpath(folder, disk))
				folders[:] = [name for name in folders if self.takes(disk, os.path.relpath(os.path.join(folder, name), disk))]
				for name in folders[:]:
					path = os.path.join(shown, name)
					if os.path.islink(os.path.join(folder, name)):
						names.append(name)
					elif os.path.lexists(path) and (os.path.islink(path) or not os.path.isdir(path)):
						folders.remove(name)	# another disk's file is shown in its place
					else:
						os.makedirs(path, exist_ok=True)
				for name in names:
					if not os.path.lexists(os.path.join(shown, name)):
						os.link(os.path.join(folder, name), os.path.join(shown, name), follow_symlinks=False)
		self.still()

	def d2_fails(self):
		self.failing[self.at('d2')] = errno.EIO, True, False
		self.view()

	def d2_entry_fails(self, rel, monkeypatch):
		'''As a bad inode: d2 lists the folder that rel is in, and cannot look at rel itself, so the pool shows nothing of what d2 holds there.'''
		self.bad = rel
		self.failing[self.at('d2', rel)] = errno.EIO, True, False
		real_lstat = os.lstat
		def lstat(path, *args, **kwargs):
			if self.bad is not None and path == self.at('d2', self.bad):
				raise OSError(errno.EIO, os.strerror(errno.EIO), path)
			return real_lstat(path, *args, **kwargs)
		monkeypatch.setattr(os, 'lstat', lstat)
		self.view()

	def d2_is_back(self):
		self.failing.clear()
		self.bad = None
		self.view()

	def write(self, tree, disk='d1') -> list:
		events = [(True, 'create', folder) for folder in sorted({folder.rstrip('/') for rel in tree for folder in rv.scope_folders(rel)[1:-1]}) if not os.path.isdir(os.path.join(self.top, folder))]
		events += [(False, 'modify' if os.path.isfile(os.path.join(self.top, rel)) else 'create', rel) for rel in tree]
		write_tree(self.at(disk), tree)
		self.view()
		return events

	def link(self, rel, text) -> list:
		os.symlink(text, self.at('d1', rel))
		self.view()
		return [(False, 'create', rel)]

	def out(self, rel) -> list:
		'''mv of rel to a folder that is not monitored.'''
		is_dir = os.path.isdir(os.path.join(self.top, rel))
		for disk in self.answering():
			path = os.path.join(disk, rel)
			if self.takes(disk, rel) and os.path.lexists(path):
				(shutil.rmtree if os.path.isdir(path) else os.unlink)(path)
		self.view()
		return [(is_dir, 'delete', rel)]

	def rm(self, rel) -> list:
		'''rm -r'''
		events = []
		for folder, _, names in os.walk(os.path.join(self.top, rel), topdown=False):
			at = os.path.relpath(folder, self.top)
			events += [(False, 'delete', os.path.join(at, name)) for name in names] + [(True, 'delete', at)]
		return events[:-1] + self.out(rel)

	def mv(self, old, new) -> list:
		is_dir = os.path.isdir(os.path.join(self.top, old))
		for disk in self.answering():
			if self.takes(disk, old, new) and os.path.lexists(os.path.join(disk, old)):
				os.makedirs(os.path.dirname(os.path.join(disk, new)), exist_ok=True)
				os.rename(os.path.join(disk, old), os.path.join(disk, new))
		self.view()
		return [(is_dir, 'move', new, old)]


@pytest.fixture
def pool(job, fake_pool, monkeypatch):
	pool = Pool(fake_pool, job.monitor, monkeypatch, 'd1', 'd2')
	write_tree(pool.at('d1'), {'photos/a.jpg': 'a', 'photos/b/c.jpg': 'c', 'new/n.txt': 'n', 'new/er/m.txt': 'm', 'deep/er/a.txt': 'a', 'deep/z': 'z', 'f.txt': 'f', 'k': 'k',
		'site/i': 'site', 'site.old/i': 'old site', 'site.new/i': 'new site', 'other/o': 'o'})
	write_tree(pool.at('d2'), {'photos/HIDDEN.jpg': 'hidden photo', 'photos/b/HB': 'hidden b', 'deep/er/HIDDEN': 'hidden deep', 'lone/HIDDEN': 'hidden lone', 'far/er/HIDDEN': 'hidden far', 'site/HS': 'hidden site',
		'site.old/HO': 'hidden old site', 'h': 'hidden file'})
	pool.view()
	return pool


def held(job) -> dict:
	return tree_of(committed_versions(job)[-1])


def lines(said, kind) -> list:
	'''The lines of that kind said since the last call for it, each from its path on.'''
	found = [line.split(kind + ': ', 1)[1] for line in said if kind + ': ' in line]
	said[:] = [line for line in said if kind + ': ' not in line]
	return found


def linked_folder_from_elsewhere(pool) -> list:
	'''A folder far/ moved in from outside the monitored folder, whose er is a link that leads to a folder.'''
	os.makedirs(pool.at('d1', 'far'))
	os.symlink(pool.at('d1', 'other'), pool.at('d1', 'far/er'))
	pool.view()
	return [(True, 'create', 'far')]


# what is done while d2 fails: {name: (each batch, a function of the pool that gives its events; where files of d2 are after it, each a file that the events could take along; what the pool shows that the version leaves out)}. Each
# file of d2 stays somewhere in the new versions, whether it is named here or not
HIDDEN = {'photos/HIDDEN.jpg': 'hidden photo', 'photos/b/HB': 'hidden b'}
DEEP = {'deep/er/HIDDEN': 'hidden deep'}
LONE = {'lone/HIDDEN': 'hidden lone'}
FAR = {'far/er/HIDDEN': 'hidden far'}
STATES = {
	'rm': ([lambda p: p.rm('photos')], HIDDEN, []),
	'rm_and_another_moved_there': ([lambda p: p.rm('photos') + p.mv('new', 'photos')], HIDDEN, []),
	'rm_and_another_moved_there_in_the_next_batch': ([lambda p: p.rm('photos'), lambda p: p.mv('new', 'photos')], HIDDEN, []),
	'rm_and_a_new_one': ([lambda p: p.rm('photos') + p.write({'photos/new.jpg': 'new'})], HIDDEN, []),
	'rm_and_a_file_there': ([lambda p: p.rm('photos') + p.write({'photos': 'a file'})], HIDDEN, ['photos']),
	'rm_of_the_folder_above': ([lambda p: p.rm('deep')], DEEP, []),
	'moved_out': ([lambda p: p.out('photos')], HIDDEN, []),
	'moved_then_removed': ([lambda p: p.mv('photos', 'photos.old') + p.rm('photos.old')], HIDDEN, []),
	'another_moved_there': ([lambda p: p.mv('new', 'lone')], LONE, []),
	'another_moved_there_and_its_folder_on': ([lambda p: p.rm('deep') + p.mv('new', 'deep') + p.mv('deep/er', 'x')], DEEP, []),
	'renamed_into_the_one_that_takes_its_name': ([lambda p: p.mv('photos', 'photos.old') + p.mv('new', 'photos') + p.mv('photos.old', 'photos/old')], HIDDEN, []),
	'a_file_made_there': ([lambda p: p.write({'lone': 'a file'})], LONE, ['lone']),
	'a_link_made_there': ([lambda p: p.link('lone', 'elsewhere')], LONE, ['lone']),
	'a_file_moved_there': ([lambda p: p.mv('f.txt', 'lone')], LONE, ['lone']),
	'a_folder_made_above_with_a_file_there': ([lambda p: p.write({'far/er': 'a file', 'far/g': 'g'})], FAR, ['far/er']),
	'a_folder_from_elsewhere_moved_above_with_a_file_there': ([lambda p: p.write({'far/er': 'a file', 'far/g': 'g'})[:1]], FAR, ['far/er']),
	'a_folder_from_elsewhere_moved_above_with_a_link_to_a_folder_there': ([linked_folder_from_elsewhere], FAR, ['far/er']),
	# a move whose own source or target another step of the batch takes
	'a_rotation': ([lambda p: p.rm('site.old') + p.mv('site', 'site.old') + p.mv('site.new', 'site')], {'site/HS': 'hidden site', 'site.old/HO': 'hidden old site'}, []),
	'moved_onto_another_and_a_third_moved_there': ([lambda p: p.mv('photos', 'lone') + p.mv('new', 'photos')], {**HIDDEN, **LONE}, []),
	'moved_onto_another_and_a_file_there': ([lambda p: p.mv('photos', 'lone') + p.write({'photos': 'a file'})], {**HIDDEN, **LONE}, ['photos']),
	'moved_onto_another_and_the_folder_above_removed': ([lambda p: p.mv('deep/er', 'lone') + p.rm('deep')], {**DEEP, **LONE}, []),
	'another_moved_there_and_a_third_to_its_old_name': ([lambda p: p.mv('new', 'lone') + p.mv('other', 'new')], LONE, []),
	# removed, or something else put there, and then the folder above renamed; and the other way round
	'removed_and_the_folder_above_renamed': ([lambda p: p.rm('deep/er') + p.mv('deep', 'x')], DEEP, []),
	'moved_out_and_the_folder_above_renamed': ([lambda p: p.out('deep/er') + p.mv('deep', 'x')], DEEP, []),
	'a_file_there_and_the_folder_above_renamed': ([lambda p: p.rm('deep/er') + p.write({'deep/er': 'a file'}) + p.mv('deep', 'x')], DEEP, []),
	'the_folder_above_renamed_and_a_file_there': ([lambda p: p.mv('deep', 'x') + p.rm('x/er') + p.write({'x/er': 'a file'})], DEEP, []),
	'the_folder_above_renamed_and_another_moved_there': ([lambda p: p.mv('deep', 'x') + p.out('x/er') + p.mv('new', 'x/er')], DEEP, []),
	# of a folder and a file of one name the one that the version holds stays, whichever it is
	'a_folder_made_where_a_file_was': ([lambda p: p.write({'h/in': 'in', 'h/s/deeper': 'deeper'})], {'h': 'hidden file'}, ['h']),
	'a_folder_moved_where_a_file_was': ([lambda p: p.mv('new', 'h')], {'h': 'hidden file'}, ['h']),
	# pins: a rename alone kept it at the new name, where d2 has it too; it stays at the old one now, as d2 cannot tell that it took part
	'renamed': ([lambda p: p.mv('photos', 'photos.old')], HIDDEN, []),
	'renamed_and_another_moved_there': ([lambda p: p.mv('photos', 'photos.old') + p.mv('new', 'photos')], HIDDEN, []),
}


@pytest.mark.parametrize('state', STATES)
def test_what_a_failing_disk_holds_stays_when_its_folder_goes(job, pool, monkeypatch, state):
	# FAILS: a file of d2 is in no new version from the batch on, with no line, and neither a comparison of the whole tree nor a start brings it back while d2 fails (of a folder made where a file was, a start's version kept the
	# file, and had no line for the folder it leaves out)
	steps, stays, left = STATES[state]
	said = _told(monkeypatch)
	batches = _Batches(job)
	def look(when):
		newest, shown = held(job), {rel: text for rel, text in tree_of(pool.top).items() if not any((rel + '/').startswith(name + '/') for name in left)}
		assert tree_of(pool.at('d2')).items() <= newest.items(), when
		assert stays.items() <= newest.items() and {rel: newest.get(rel) for rel in shown} == shown, when
		assert [line.split(': ')[0] for line in lines(said, 'NOT BACKED UP')] == [os.path.join(job.monitor, rel) for rel in left], when
		assert any(pool.at('d2') in line for line in lines(said, 'UNREADABLE')), when
	try:
		pool.d2_fails()
		for step in steps:
			said.clear()
			batches.batch(*step(pool))
		look('the batch')
		batches.batch((False, 'full_scan', None))
		look('a comparison')
		batches.stop()
		said.clear()
		batches = _Batches(job)
		look('a start')
		pool.d2_is_back()
		batches.batch(*pool.write({'k': 'k2'}))
		batches.batch(*pool.write({'k': 'k3'}))
		assert held(job) == tree_of(pool.top)
	finally:
		batches.stop()


def one_batch(job, events, held_moves=(), **options):
	'''One backup of a batch of these events, as the backuper makes it of what the watcher queued, with these move-outs held as it was taken; a cut one can be followed by another, with no events.'''
	queue = rv.ChangeEventQueue(job.monitor)
	for is_dir, event, rel, *source in events:
		queue.append(rv.ChangeEvent(time.monotonic(), is_dir, event, os.path.join(job.monitor, rel), os.path.join(job.monitor, source[0]) if source else None))
	queue.pending_move_outs.update(os.path.join(job.monitor, rel) for rel in held_moves)
	return run_backup(job, rv.change_events_to_backup_entries(queue, job.monitor), touched=rv.touched_scopes(queue, job.monitor), **options)


WELL = {
	'rm': (lambda p: p.rm('photos'), ['photos']),
	'rm_of_the_folder_above': (lambda p: p.rm('deep'), ['deep']),
	'rm_and_another_moved_there': (lambda p: p.rm('photos') + p.mv('new', 'photos'), ['new', 'photos']),
	'rm_and_a_file_there': (lambda p: p.rm('photos') + p.write({'photos': 'a file'}), ['photos']),
	'renamed': (lambda p: p.mv('photos', 'photos.old'), ['photos']),
	'moved_out': (lambda p: p.out('photos'), ['photos']),
	'moved_out_and_made_again': (lambda p: p.out('photos') + p.write({'photos/z': 'z'}), ['photos']),
	'a_folder_made_where_a_file_was': (lambda p: p.rm('h') + p.write({'h/in': 'in'}), ['h']),
	'changes': (lambda p: p.write({'photos/a.jpg': 'a2', 'k': 'k2'}), []),
	'new_folders': (lambda p: p.write({'fresh/a': 'a', 'photos/fresh/b': 'b'}), []),
	'a_mode': (lambda p: [(True, 'attrib', 'photos')], []),
	'files_go': (lambda p: p.rm('photos/a.jpg') + p.mv('f.txt', 'photos/f.txt'), []),
}


def question(pool, monkeypatch) -> list:
	'''
	The places that a batch asks the disks for from now on, before it is replayed, each once a disk, at its end True where a disk could not tell, and 'compared' where the batch's entries were given up after the question, to be
	compared in place of replayed. That no entry changes with the question is held here.
	'''
	asked, given, real, real_fit = [], [], rv.a_disk_cannot_tell, rv.fit_to_rows
	def noted(entries, manifest, monitor_path, tell, untold=()):
		def told(folder, name):
			asked.append(os.path.relpath(os.path.join(folder, name), pool.top))
			return tell(folder, name=name)
		before = list(entries.items())
		answer = real(entries, manifest, monitor_path, told, untold)
		assert list(entries.items()) == before
		if answer:
			asked.append(True)
		given[:] = [(entries, len(entries))]
		return answer
	def fitted(entries, manifest, monitor_path, *touched):
		# the next step of the batch after the question, which gets the entries that are replayed
		if given and given.pop() != (entries, len(entries)):
			asked.append('compared')
		return real_fit(entries, manifest, monitor_path, *touched)
	monkeypatch.setattr(rv, 'a_disk_cannot_tell', noted)
	monkeypatch.setattr(rv, 'fit_to_rows', fitted)
	return asked


@pytest.mark.parametrize('what', WELL)
def test_a_pool_that_is_well_is_asked_for_each_folder_that_goes_and_its_events_are_followed(job, pool, monkeypatch, what):
	# pin, and what the question costs: a look a disk for each folder that goes, the outermost alone, and nothing for a change, a file, or what is new
	run_backup(job)
	step, places = WELL[what]
	events = step(pool)
	asked = question(pool, monkeypatch)
	one_batch(job, events)
	assert sorted(asked) == places and held(job) == tree_of(pool.top)


def test_a_folder_moved_onto_one_that_went_stays_a_rename(job, pool):
	# pin, on a pool that is well: the folder that was there was moved out, and the new one has names that it had
	write_tree(pool.at('d1'), {'same/a.jpg': 'another a', 'same/b/c.jpg': 'another c'})
	pool.view()
	run_backup(job)
	one_batch(job, pool.out('photos') + pool.mv('same', 'photos'))
	assert held(job) == tree_of(pool.top) and rows(committed_versions(job)[-1]) == [('move', 'photos/')]


def test_a_folder_off_a_pool_has_no_such_look(job, monkeypatch):
	# pin
	write_tree(job.monitor, {'photos/a': 'a', 'new/n': 'n'})
	run_backup(job)
	monkeypatch.setattr(rv, 'a_disk_cannot_tell', None)
	shutil.rmtree(os.path.join(job.monitor, 'photos'))
	one_batch(job, [(False, 'delete', 'photos/a'), (True, 'delete', 'photos')])
	assert held(job) == {'new/n': 'n'}


@pytest.mark.parametrize('state', ['rm', 'rm_and_another_moved_there', 'another_moved_there', 'a_file_made_there'])
def test_a_batch_that_is_cut_and_finished_keeps_it(job, pool, monkeypatch, state):
	# FAILS where a file is made there: d2's goes; the others are pins, as the next attempt puts back what the cut one took out of the tree and compares all of it
	(step,), stays, left = STATES[state]
	run_backup(job)
	pool.d2_fails()
	events = step(pool) + pool.write({'k': 'k2'})
	def cut(*args, **kwargs):
		raise rv.JobFailure('cut here')
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'prepare_change_list', cut)
		with pytest.raises(rv.JobFailure, match='cut here'):
			one_batch(job, events)
	said = _told(monkeypatch)
	run_backup(job)
	newest = held(job)
	assert len(committed_versions(job)) == 2 and newest['k'] == 'k2' and stays.items() <= newest.items()
	assert [line.split(': ')[0] for line in lines(said, 'NOT BACKED UP')] == [os.path.join(job.monitor, rel) for rel in left]
	pool.d2_is_back()
	run_backup(job)
	assert held(job) == tree_of(pool.top)


def test_a_batch_worked_off_in_parts_keeps_it(job, pool, monkeypatch):
	# FAILS as the states do; the replay waits for its copies and removals two at a time
	write_tree(pool.at('d1'), {**{f'photos/{n}/{n}': 'x' for n in range(9)}, **{f'new/{n}.txt': 'x' for n in range(6)}})
	pool.view()
	run_backup(job)
	monkeypatch.setattr(rv, 'MANIFEST_BATCH_SIZE', 2)
	waited, real = [], rv.TreeWriter.part_is_full
	monkeypatch.setattr(rv.TreeWriter, 'part_is_full', lambda writer, waiting: waited.append(real(writer, waiting)) or waited[-1])
	pool.d2_fails()
	one_batch(job, pool.rm('photos') + pool.mv('new', 'photos'))
	assert True in waited
	newest = held(job)
	# what d1 held of the old photos/ stays too, as d2 cannot say that it holds none of it
	assert HIDDEN.items() <= newest.items() and newest['photos/n.txt'] == 'n' and newest['photos/er/m.txt'] == 'm' and newest['photos/3/3'] == 'x'


def test_a_folder_whose_move_out_is_held_stays_in_both_batches(job, pool):
	# FAILS at the second batch: the watcher held the move while its other half could come, and gives the folder's delete once none did
	run_backup(job)
	pool.d2_fails()
	gone = pool.out('photos')
	one_batch(job, pool.write({'k': 'k2'}), held_moves=['photos'])
	assert held(job)['photos/HIDDEN.jpg'] == 'hidden photo' and held(job)['k'] == 'k2'
	one_batch(job, gone + pool.write({'k': 'k3'}))
	assert held(job)['photos/HIDDEN.jpg'] == 'hidden photo' and held(job)['k'] == 'k3'


def test_a_folder_renamed_to_a_name_that_the_vault_refuses_keeps_it(job, pool, name_limited_vault, monkeypatch):
	# FAILS: a move that the version cannot make is a delete of its source and a copy of what the pool shows (here left out, by name). A vault that takes the new name for one it holds refuses it in the same way
	run_backup(job)
	pool.d2_fails()
	said = _told(monkeypatch)
	one_batch(job, pool.mv('photos', 'p' * 120))
	assert held(job)['photos/HIDDEN.jpg'] == 'hidden photo'
	assert len(lines(said, 'NOT BACKED UP')) == 1
	pool.d2_is_back()
	run_backup(job)
	assert held(job) == {rel: text for rel, text in tree_of(pool.top).items() if not rel.startswith('ppp')}


@pytest.mark.parametrize('failing', [True, False], ids=['a_disk_fails', 'every_disk_is_well'])
def test_a_paused_mount_keeps_what_it_held(job, pool, fake_pool, monkeypatch, failing):
	# FAILS where a disk fails, by deep/er. photos/usb is a mount that is out, whose bare folder stays; the watcher saw its file go before that. The pool's disk that fails can answer for photos/, so only the pause keeps the file
	write_tree(pool.at('d1'), {'photos/usb/u': 'on the stick'})
	pool.view()
	stick = fake_pool.add_mount(os.path.join(job.monitor, 'photos/usb'))
	run_backup(job)
	fake_pool.drop(stick)
	os.unlink(pool.at('d1', 'photos/usb/u'))
	said, real_log = [], rv.backuperTeeLogToTl
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', lambda path, message, **kwargs: (said.append(message), real_log(path, message, **kwargs))[1])
	if failing:
		pool.d2_entry_fails('deep', monkeypatch)
	else:
		pool.view()
	one_batch(job, [(False, 'delete', 'photos/usb/u')] + pool.rm('deep'))
	newest = held(job)
	assert newest['photos/usb/u'] == 'on the stick' and ('deep/er/HIDDEN' in newest) == failing and any('Inner mounts not mounted' in line for line in said)


def test_a_file_left_out_for_a_kept_folder_goes_and_moves_on(job, pool):
	# FAILS: the first batch takes d2's file out. The file that was left out has no part in what is done with it later
	run_backup(job)
	pool.d2_fails()
	for _ in range(2):
		one_batch(job, pool.write({'lone': 'a file'}))
		assert held(job)['lone/HIDDEN'] == 'hidden lone' and len(committed_versions(job)) == 1
		one_batch(job, pool.rm('lone'))
		assert held(job)['lone/HIDDEN'] == 'hidden lone' and len(committed_versions(job)) == 1
	one_batch(job, pool.write({'lone': 'a file'}))
	one_batch(job, pool.mv('lone', 'elsewhere'))
	assert held(job)['lone/HIDDEN'] == 'hidden lone' and rows(committed_versions(job)[-1]) == [('create', 'elsewhere')]


class _Remembered:
	'''A listing answered from memory: these entries.'''
	def __init__(self, entries):
		self.entries = iter(entries)

	def __enter__(self):
		return self

	def __exit__(self, *_):
		pass

	def __iter__(self):
		return self

	def __next__(self):
		return next(self.entries)


@pytest.mark.parametrize('state', ['rm', 'renamed', 'rm_and_another_moved_there', 'a_rotation', 'a_file_made_there', 'a_link_made_there', 'a_folder_made_where_a_file_was'])
def test_a_disk_whose_top_folder_is_still_in_memory_loses_nothing(job, pool, monkeypatch, state):
	# FAILS: d2 has failed whole, but the kernel still has the names in its top folder, so it lists them and says that there is none of another name. A look at one of them fails, and nothing below them is answered
	(step,), _, left = STATES[state]
	run_backup(job)
	hidden = tree_of(pool.at('d2'))
	d2, real_listing, real_lstat = pool.at('d2'), os.scandir, os.lstat
	entries = list(real_listing(d2))
	names = {entry.name for entry in entries}
	def absent(path):
		if not isinstance(path, int) and os.fsdecode(path).startswith(d2 + '/') and os.fsdecode(path)[len(d2) + 1:].split('/')[0] not in names:
			raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), path)
	def listing(path='.'):
		absent(path)
		return _Remembered(entries) if path == d2 else real_listing(path)
	def lstat(path, *args, **kwargs):
		absent(path)
		return real_lstat(path, *args, **kwargs)
	monkeypatch.setattr(os, 'scandir', listing)
	monkeypatch.setattr(os, 'lstat', lstat)
	pool.failing[d2] = errno.EIO, True, False
	pool.view()
	said = _told(monkeypatch)
	one_batch(job, step(pool))
	assert set(hidden.values()) <= set(held(job).values())
	assert [line.split(': ')[0] for line in lines(said, 'NOT BACKED UP')] == [os.path.join(job.monitor, rel) for rel in left]
	run_backup(job)
	assert set(hidden.values()) <= set(held(job).values())
	monkeypatch.setattr(os, 'scandir', real_listing)
	monkeypatch.setattr(os, 'lstat', real_lstat)
	pool.d2_is_back()
	run_backup(job)
	run_backup(job)
	assert held(job) == tree_of(pool.top)


@pytest.mark.parametrize('state', ['rm', 'another_moved_there', 'a_file_there'])
def test_one_folder_whose_own_entry_does_not_read_stays(job, pool, monkeypatch, tmp_path, state):
	# FAILS: d2 answers of all but deep/er, whose own entry it cannot read, so the pool shows nothing of what it holds there, and takes d1's away
	step = {'rm': lambda p: p.rm('deep/er'), 'another_moved_there': lambda p: p.rm('deep/er') + p.mv('new', 'deep/er'), 'a_file_there': lambda p: p.rm('deep/er') + p.write({'deep/er': 'a file'})}[state]
	run_backup(job)
	bad, aside = pool.at('d2', 'deep/er'), str(tmp_path / 'aside')
	os.rename(bad, aside)
	pool.view()
	events = step(pool)
	os.rename(aside, bad)
	pool.failing[bad] = errno.EIO, True, False
	real_lstat = os.lstat
	def lstat(path, *args, **kwargs):
		if path == bad:
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real_lstat(path, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', lstat)
	one_batch(job, events)
	assert DEEP.items() <= held(job).items()
	run_backup(job)
	assert DEEP.items() <= held(job).items()


def test_of_two_folders_that_go_the_one_that_the_disk_cannot_answer_for_stays(job, pool, monkeypatch):
	# FAILS: every place is asked, and one of the two is not the first one asked. Both in one test, as the two are asked in a set's order, which is another in each run
	pool.write({'far/er/own': 'own'})
	run_backup(job)
	for bad, stays in (('deep/er', DEEP), ('far/er', FAR)):
		pool.d2_entry_fails(bad, monkeypatch)
		one_batch(job, pool.rm('deep/er') + pool.rm('far/er'))
		assert stays.items() <= held(job).items()
		# both folders as before, for the other one
		pool.d2_is_back()
		pool.write({'deep/er/a.txt': 'a', 'far/er/own': 'own'})
		pool.write({'far/er/HIDDEN': 'hidden far'}, 'd2')
		run_backup(job)


@pytest.mark.parametrize('event', ['modify', 'attrib'])
def test_a_file_that_changed_just_before_its_disk_failed_stays(job, pool, event):
	# FAILS: the batch names the file, by what was done to it while d2 was well
	run_backup(job)
	if event == 'modify':
		with open(pool.at('d2', 'photos/HIDDEN.jpg'), 'w') as f:
			f.write('written just before')
	else:
		os.chmod(pool.at('d2', 'photos/HIDDEN.jpg'), 0o600)
	pool.d2_fails()
	one_batch(job, [(False, event, 'photos/HIDDEN.jpg')] + pool.rm('photos') + pool.mv('new', 'photos'))
	assert HIDDEN.items() <= held(job).items() and held(job)['photos/n.txt'] == 'n'


def test_what_a_scanned_folder_gave_the_batch_is_backed_up_too(job, pool):
	# FAILS by photos/, which goes. The comparison of s/ is in the batch by its entries alone, as no event names what is in it
	batches = _Batches(job)
	try:
		pool.d2_fails()
		events = pool.rm('photos')
		pool.write({'s/new': 'found by the scan', 's/t/deeper': 'and this'})
		batches.batch(*events, (True, 'scan', 's'), *pool.write({'k': 'k2'}))
		newest = held(job)
		assert HIDDEN.items() <= newest.items() and (newest['s/new'], newest['s/t/deeper'], newest['k']) == ('found by the scan', 'and this', 'k2')
	finally:
		batches.stop()


def test_an_older_attribute_change_that_a_scanned_folder_gave_the_batch_is_backed_up_too(job, pool, monkeypatch):
	# FAILS: the comparison of what the events touched read the attributes of what changed since the batch began, and the scan's comparison had read them from further back
	batches = _Batches(job)
	try:
		pool.d2_fails()
		os.setxattr(pool.at('d1', 'photos/a.jpg'), 'user.x', b'set before')
		events = pool.rm('deep')
		# the change is older than the batch's first event, by more than a ctime's grain
		time.sleep(0.1)
		batches.batch(*events, (True, 'scan', 'photos'))
		assert os.getxattr(os.path.join(committed_versions(job)[-1], 'photos/a.jpg'), 'user.x') == b'set before'
	finally:
		batches.stop()


def test_a_name_that_the_failing_disk_lists_and_cannot_look_at_has_that_disk_s_error(job, pool, monkeypatch):
	# FAILS where the line keeps the comparison's reason, that the pool did not show the name: it shows something there, another disk's
	run_backup(job)
	pool.d2_entry_fails('lone', monkeypatch)
	said = _told(monkeypatch)
	one_batch(job, pool.write({'lone': 'a file'}))
	unreadable = lines(said, 'UNREADABLE')
	assert unreadable and all('Input/output error' in line and 'did not show' not in line for line in unreadable)


def test_a_batch_of_scans_alone_is_not_asked(job, pool, monkeypatch):
	# FAILS where a batch with no touched places is asked: its entries are what the comparison found, which asked the disks itself, and a disk can fail between the two
	batches = _Batches(job)
	real = rv.compare_scanned_folders
	def then_fails(*args, **kwargs):
		result = real(*args, **kwargs)
		pool.d2_fails()
		return result
	try:
		pool.rm('photos/b')
		monkeypatch.setattr(rv, 'compare_scanned_folders', then_fails)
		batches.batch((True, 'scan', 'photos'))
		assert not any(rel.startswith('photos/b/') for rel in held(job))
	finally:
		batches.stop()


def test_a_folder_that_a_scan_found_gone_goes_from_the_version_too(job, pool, monkeypatch):
	# FAILS where the folder that the scan's comparison found gone is compared as a file of that name: the version keeps it, empty
	os.makedirs(pool.at('d1', 's/gone'))
	pool.write({'s/stays': 'stays'})
	batches = _Batches(job)
	try:
		pool.d2_entry_fails('deep/er', monkeypatch)
		shutil.rmtree(pool.at('d1', 's/gone'))
		pool.view()
		batches.batch(*pool.rm('deep/er'), (True, 'scan', 's'))
		assert not os.path.isdir(os.path.join(committed_versions(job)[-1], 's/gone')) and DEEP.items() <= held(job).items()
	finally:
		batches.stop()


@pytest.mark.parametrize('how', ['made', 'moved_there', 'found_by_a_start'])
def test_a_folder_made_in_the_place_of_one_that_a_failing_disk_holds_does_not_open_it(job, pool, how):
	# FAILS where the version's folder, which holds what the failing disk has in it, takes the wider mode of the new one
	for at in (pool.at('d2', 'lone'), os.path.join(pool.top, 'lone')):
		os.chmod(at, 0o700)
	batches = _Batches(job)
	mode = lambda: os.stat(os.path.join(committed_versions(job)[-1], 'lone')).st_mode & 0o777
	try:
		assert mode() == 0o700
		pool.d2_fails()
		if how == 'found_by_a_start':
			batches.stop()
		events = pool.mv('new', 'lone') if how == 'moved_there' else pool.write({'lone/new': 'new'})
		for at in (pool.at('d1', 'lone'), os.path.join(pool.top, 'lone')):
			os.chmod(at, 0o755)
		if how == 'found_by_a_start':
			run_backup(job)
		else:
			batches.batch(*events)
	finally:
		batches.stop()
	assert mode() == 0o700 and held(job)['lone/HIDDEN'] == 'hidden lone'


@pytest.mark.parametrize('where', ['in_a_plain_folder', 'below_a_disk_of_the_pool'])
def test_a_disk_of_a_pool_inside_the_monitored_folder_is_asked_too(job, fake_pool, monkeypatch, where):
	# FAILS: x/HIDDEN goes, which a disk of the inner pool alone holds
	if where == 'below_a_disk_of_the_pool':
		outer = Disks(fake_pool, job.monitor, monkeypatch, 'd1', 'd2')
		outer.put('d2', {'top': 'top'})
		mounted = outer.at('d1', 'inner')
	else:
		write_tree(job.monitor, {'top': 'top'})
		mounted = os.path.join(job.monitor, 'inner')
	inner = Disks(fake_pool, mounted, monkeypatch, 'i1', 'i2')
	inner.put('i1', {'x/HIDDEN': 'the only copy'})
	inner.put('i2', {'x/g': 'g'})
	shown = [inner.top]
	if where == 'below_a_disk_of_the_pool':
		outer.show('d1')
		shown.append(os.path.join(job.monitor, 'inner'))
	batches = _Batches(job)
	try:
		inner.failing[inner.at('i1')] = errno.EIO, True, False
		for top in (inner.at('i2'), *shown):
			shutil.rmtree(os.path.join(top, 'x'))
		batches.batch((False, 'delete', 'inner/x/g'), (True, 'delete', 'inner/x'))
		assert held(job)['inner/x/HIDDEN'] == 'the only copy'
		# the monitored folder's own disks are well, so no comparison of the whole tree follows: what no event names is not in the next version, as after any batch
		write_tree(job.monitor, {'unseen': 'u', 'top': 'top2'})
		batches.batch((False, 'modify', 'top'))
		newest = held(job)
		assert newest['top'] == 'top2' and 'unseen' not in newest
	finally:
		batches.stop()


@pytest.mark.parametrize('new', ['Photos', 'photos.old'])
@pytest.mark.parametrize('mode', MODES)
def test_a_vault_that_takes_two_names_for_one_keeps_it(job, pool, monkeypatch, mode, new):
	# FAILS where the new name is one that the vault takes for the old: d2's files go. What is at that name has its line and is left out while the vault takes the two for one, also once d2 is back, as the pool then shows both
	Folding(monkeypatch, os.path.realpath(job.vault), mode, by_case)
	run_backup(job)
	pool.d2_fails()
	said = _told(monkeypatch)
	one_batch(job, pool.mv('photos', new) + pool.mv('new', 'photos') + pool.rm('photos/er'))
	newest = held(job)
	assert set(HIDDEN.values()) <= set(newest.values()) and newest['photos/n.txt'] == 'n'
	assert (f'{new}/a.jpg' in newest) == (new != 'Photos') and bool(lines(said, 'NOT BACKED UP')) == (new == 'Photos')
	pool.d2_is_back()
	run_backup(job)
	run_backup(job)
	assert {rel for rel in held(job) if not rel.startswith('Photos/')} == {rel for rel in tree_of(pool.top) if not rel.startswith('Photos/')}
	assert not any(rel.startswith('Photos/') for rel in held(job)) and any(rel.startswith('Photos/') for rel in tree_of(pool.top)) == (new == 'Photos')


# what is moved while every disk is well, and the entry of d2 that fails after it, None for all of d2
MOVED = {
	'moved_into_another_folder': (lambda p: p.mv('deep/er', 'other/er'), None),
	'and_one_made_at_its_old_name': (lambda p: p.mv('deep/er', 'other/er') + p.write({'deep/er/new': 'new'}), None),
	'out_of_a_folder_that_d2_alone_has': (lambda p: p.mv('far/er', 'other/er'), None),
	'into_a_folder_that_d2_alone_has': (lambda p: p.mv('deep/er', 'lone/er'), None),
	'moved_twice': (lambda p: p.mv('deep/er', 'other/er') + p.mv('other/er', 'photos/er'), None),
	'a_file_beside_a_folder_that_goes': (lambda p: p.mv('photos/HIDDEN.jpg', 'other/kept.jpg') + p.rm('deep/er'), None),
	'both_names_in_a_folder_that_alone_fails': (lambda p: p.mv('top/a/er', 'top/b/er'), 'top'),
}


@pytest.mark.parametrize('state', MOVED)
def test_a_move_with_every_disk_well_then_a_disk_that_fails_and_is_back(job, pool, monkeypatch, state):
	# FAILS: d2 fails after the move, before its batch is backed up, and answers again later with no remount. The folder that could not be listed is then looked at again, where the old name is found gone, and nothing looks at the new
	# name, so d2's file is recorded as deleted with every disk well
	write_tree(pool.at('d1'), {'top/a/er/a': 'a', 'top/b/b': 'b'})
	write_tree(pool.at('d2'), {'top/a/er/HIDDEN': 'hidden below', 'site.new/HN': 'hidden new site'})
	pool.view()
	step, bad = MOVED[state]
	batches = _Batches(job)
	try:
		events = step(pool)
		if bad is None:
			pool.d2_fails()
		else:
			pool.d2_entry_fails(bad, monkeypatch)
		batches.batch(*events)
		batches.batch(*pool.write({'k': 'k1'}))
		pool.d2_is_back()
		for n in range(2):
			batches.batch(*pool.write({'k': f'k{n}'}))
			assert held(job) == tree_of(pool.top), n
	finally:
		batches.stop()


# what is done first to the one folder of d2 that does not read, before the folder above it is renamed
BAD_FOLDER = {'removed': lambda p: p.rm('deep/er'), 'renamed': lambda p: p.mv('deep/er', 'deep/er2'), 'another_moved_to_its_name': lambda p: p.rm('deep/er') + p.mv('new', 'deep/er')}


@pytest.mark.parametrize('first', BAD_FOLDER)
def test_the_folder_above_one_that_does_not_read_can_be_renamed_at_the_next_backup(job, pool, monkeypatch, first):
	# FAILS: d2 lists the monitored folder all the same, so the whole tree was compared at the next backup, whose events, the rename among them, were not followed: what d2 alone holds there was in no new version from then on, under
	# neither name, with no line
	said = _told(monkeypatch)
	batches = _Batches(job)
	try:
		pool.d2_entry_fails('deep/er', monkeypatch)
		batches.batch(*BAD_FOLDER[first](pool))
		# d2 renames deep/, whose own entry reads, and the folder that does not read with it
		pool.bad = None
		events = pool.mv('deep', 'x')
		pool.failing.clear()
		pool.d2_entry_fails('x/er', monkeypatch)
		said.clear()
		batches.batch(*events)
		assert held(job).get('x/er/HIDDEN') == 'hidden deep' and any(pool.at('d2') in line for line in lines(said, 'UNREADABLE'))
		batches.batch((False, 'full_scan', None))
		assert held(job).get('x/er/HIDDEN') == 'hidden deep'
	finally:
		batches.stop()


@pytest.mark.parametrize('to', ['x', 'named/deep'], ids=['renamed', 'moved_into_a_folder_that_the_batch_before_renamed'])
@pytest.mark.parametrize('first', ['removed', 'renamed_to_the_top', 'another_moved_there'])
def test_a_folder_that_a_disk_cannot_look_at_goes_along_with_the_one_above_in_the_next_batch(job, pool, monkeypatch, first, to):
	# FAILS where the batch after one that met such a folder is a comparison of the whole tree, or of the folder that the move goes into: that follows no move, and the pool shows nothing of what d2 holds at the new name, so d2's
	# file went, with no line
	batches = _Batches(job)
	try:
		pool.d2_entry_fails('deep/er', monkeypatch)
		batches.batch(*{'removed': lambda: pool.rm('deep/er'), 'renamed_to_the_top': lambda: pool.mv('deep/er', 'q'), 'another_moved_there': lambda: pool.rm('deep/er') + pool.mv('new', 'deep/er')}[first](), *pool.mv('other', 'named'))
		assert held(job)['deep/er/HIDDEN'] == 'hidden deep'
		# deep/ itself reads on d2, which moves it with the folder that does not
		pool.bad = None
		events = pool.mv('deep', to)
		pool.bad = to + '/er'
		pool.failing.clear()
		pool.failing[pool.at('d2', pool.bad)] = errno.EIO, True, False
		pool.view()
		batches.batch(*events)
		batches.batch((False, 'full_scan', None))
		assert held(job)[to + '/er/HIDDEN'] == 'hidden deep'
	finally:
		batches.stop()


def test_what_was_moved_before_its_disk_failed_is_found_also_when_the_folder_above_is_renamed_as_it_reads_again(job, pool):
	# pin: the disk could not tell of deep/er, moved just before it failed. It is back, and deep/ renamed, before one backup: the whole tree is still compared, by the batch after, which asks the disks at the new name
	batches = _Batches(job)
	try:
		events = pool.mv('deep/er', 'moved')
		pool.d2_fails()
		batches.batch(*events)
		assert held(job)['deep/er/HIDDEN'] == 'hidden deep' and 'moved/HIDDEN' not in held(job)
		pool.d2_is_back()
		batches.batch(*pool.mv('deep', 'x'))
		batches.batch(*pool.write({'k': 'k1'}))
		assert held(job) == tree_of(pool.top)
	finally:
		batches.stop()


@pytest.mark.parametrize('when', ['as its backup runs', 'before the disks are asked'])
def test_a_rename_that_waits_is_followed_before_the_whole_tree_is_compared(job, pool, monkeypatch, when):
	# FAILS where the comparison that a disk brings, once it can tell again, takes what is queued: a rename made meanwhile is then no move, and what a failing disk holds in that folder is in no new version, also once the disk is back
	bad, todo = {'site', 'deep/er'}, []
	class Disks2(rv.Reported):
		def __init__(self):
			super().__init__()
			if todo and when != 'as its backup runs':
				todo.pop()()
	real_lstat, real_backup = os.lstat, rv.do_backup
	def lstat(path, *args, **kwargs):
		if any(path == pool.at('d2', rel) for rel in bad):
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return real_lstat(path, *args, **kwargs)
	def shows():
		pool.failing.clear()
		pool.failing.update({pool.at('d2', rel): (errno.EIO, True, False) for rel in bad})
		pool.view()
	def backed_up(*args, **kwargs):
		answer = real_backup(*args, **kwargs)
		if todo and when == 'as its backup runs':
			todo.pop()()
		return answer
	monkeypatch.setattr(os, 'lstat', lstat)
	monkeypatch.setattr(rv, 'do_backup', backed_up)
	monkeypatch.setattr(rv, 'Reported', Disks2)
	batches = _Batches(job)
	def renamed():
		bad.discard('deep/er')
		shows()
		events = pool.mv('deep', 'x')
		bad.add('x/er')
		shows()
		with batches.lock:
			for is_dir, event, rel, *source in events:
				batches.queue.append(rv.ChangeEvent(time.monotonic(), is_dir, event, os.path.join(job.monitor, rel), os.path.join(job.monitor, source[0]) if source else None))
		batches.flag.set()
	try:
		shows()
		batches.batch((True, 'scan', 'deep'), (True, 'scan', 'site'))
		bad.discard('site')
		shows()
		todo.append(renamed)
		batches.batch(*pool.write({'k': 'k1'}))
		batches.batch(*pool.write({'k': 'k2'}))
		assert not todo and held(job)['x/er/HIDDEN'] == 'hidden deep'
		bad.clear()
		shows()
		for text in ('k3', 'k4'):
			batches.batch(*pool.write({'k': text}))
		assert held(job) == tree_of(pool.top)
	finally:
		batches.stop()


def test_the_comparison_that_waited_for_a_rename_comes_after_it(job, pool, monkeypatch):
	# pin: d2 can tell of deep/er again, moved to moved/ just before it failed, and photos/ is renamed while that backup runs. The rename is followed first, in a backup that no place asks for a comparison, and then the whole tree is compared
	batches, real, todo = _Batches(job), rv.do_backup, []
	def backed_up(*args, **kwargs):
		answer = real(*args, **kwargs)
		if todo:
			events = todo.pop()()
			with batches.lock:
				for is_dir, event, rel, *source in events:
					batches.queue.append(rv.ChangeEvent(time.monotonic(), is_dir, event, os.path.join(job.monitor, rel), os.path.join(job.monitor, source[0]) if source else None))
			batches.flag.set()
		return answer
	monkeypatch.setattr(rv, 'do_backup', backed_up)
	try:
		events = pool.mv('deep/er', 'moved')
		pool.d2_fails()
		batches.batch(*events)
		assert 'moved/HIDDEN' not in held(job)
		pool.d2_is_back()
		todo.append(lambda: pool.mv('photos', 'pics'))
		batches.batch(*pool.write({'k': 'k1'}))
		batches.batch(*pool.write({'k': 'k2'}))
		assert not todo and held(job) == tree_of(pool.top)
	finally:
		batches.stop()


def test_a_folder_that_the_failing_disk_keeps_at_its_old_name_brings_no_comparison_until_it_reads(job, pool, monkeypatch):
	# pin: d2 cannot look at deep/er, so the pool renames it on d1 alone. The place stays at its old name, where d2 has it: at the new one d2 has nothing and would seem to tell, and the whole tree would be compared while it still fails
	whole, real = [], rv.delta_generate_backup_entries
	def noted(*args, **kwargs):
		# a comparison of the whole tree, not of the places that a batch touched
		if kwargs.get('scope_rel', '') == '':
			whole.append(1)
		return real(*args, **kwargs)
	batches = _Batches(job)
	try:
		pool.d2_entry_fails('deep/er', monkeypatch)
		batches.batch((True, 'scan', 'deep'))
		monkeypatch.setattr(rv, 'delta_generate_backup_entries', noted)
		batches.batch(*pool.mv('deep/er', 'deep/er2'))
		batches.batch(*pool.write({'k': 'k1'}))
		assert whole == [] and held(job)['deep/er/HIDDEN'] == 'hidden deep'
		pool.d2_is_back()
		batches.batch(*pool.write({'k': 'k2'}))
		assert whole == [1] and held(job) == tree_of(pool.top)
	finally:
		batches.stop()


@pytest.mark.parametrize('old, new', [('deep/er', 'other/er'), ('far/er', 'other/er'), ('deep/er', 'lone/er')], ids=['shown_by_the_well_disk', 'that_d2_alone_holds', 'into_a_folder_that_d2_alone_has'])
def test_a_folder_above_the_new_name_is_compared_while_the_disk_still_fails(job, pool, old, new):
	# FAILS where a new name leaves the looks as the folder above it is compared, with no disk asked for it: nothing that the version holds is missing there, so nothing brings it back, and d2's file is in no new version once d2 is back.
	# [into_a_folder_that_d2_alone_has] pin: what the version holds in lone/ beside it is missing there, so lone/ is compared once d2 is back
	batches = _Batches(job)
	try:
		events = pool.mv(old, new)
		pool.d2_fails()
		batches.batch(*events)
		batches.batch(*pool.write({'k': 'k1'}), (True, 'scan', new.split('/')[0]))
		pool.d2_is_back()
		for n in range(2):
			batches.batch(*pool.write({'k': f'k{n}'}))
		assert held(job) == tree_of(pool.top)
	finally:
		batches.stop()


def test_a_monitored_path_written_with_dots_is_asked_too(job, pool):
	# FAILS: a path whose folder is not there as the rules are read is kept as written. The entries' paths are normal ones, so a part cut off at the length of the path as written leaves no rel that the version has, and no disk is asked
	batches = _Batches(job, monitor=os.path.join(job.monitor, '..', os.path.basename(job.monitor)))
	try:
		pool.d2_fails()
		batches.batch(*pool.rm('photos'))
		assert HIDDEN.items() <= held(job).items()
	finally:
		batches.stop()


@pytest.mark.parametrize('what', ['a_file_made', 'a_link_made', 'a_file_moved'])
def test_an_empty_folder_that_the_failing_disk_alone_holds_stays_when_its_name_is_taken(job, pool, monkeypatch, what):
	# FAILS: the version has no row under such a folder, only its own, so no disk was asked for it, and the file or the link took its place with no line
	os.mkdir(pool.at('d2', 'empty'))
	pool.view()
	run_backup(job)
	said = _told(monkeypatch)
	pool.d2_fails()
	one_batch(job, {'a_file_made': lambda: pool.write({'empty': 'a file'}), 'a_link_made': lambda: pool.link('empty', 'y'), 'a_file_moved': lambda: pool.mv('f.txt', 'empty')}[what]())
	assert os.path.isdir(os.path.join(committed_versions(job)[-1], 'empty'))
	assert [line.split(': ')[0] for line in lines(said, 'NOT BACKED UP')] == [os.path.join(job.monitor, 'empty')]


def test_with_every_disk_well_another_folder_that_takes_the_name_brings_its_own_contents(job, pool):
	# pin: photos/big and new/big are of one size, one time and one end, so a comparison would take the one for the other. Each step was done on every disk, so the events are followed
	big = {'photos/big': 'old' + 'the same end' * 30_000, 'new/big': 'new' + 'the same end' * 30_000}
	write_tree(pool.at('d1'), big)
	for rel in big:
		os.utime(pool.at('d1', rel), (1_100_000_000, 1_100_000_000))
	pool.view()
	run_backup(job)
	one_batch(job, pool.mv('photos', 'photos.old') + pool.mv('new', 'photos') + pool.rm('photos.old'))
	assert held(job)['photos/big'] == big['new/big'] and held(job) == tree_of(pool.top)


class Work:
	'''Random steps on the folders and files of pool, as a person, a deploy or a program that saves a file takes them: folders that go, move and change places above all. What is written has contents of its own.'''
	def __init__(self, pool, seed):
		self.pool, self.rng, self.count = pool, random.Random(seed), 0

	def text(self) -> str:
		self.count += 1
		return f'text {self.count} ' + 'x' * (self.count % 7)

	def seen(self) -> tuple:
		'''The folders that the pool shows, and the files that d1 has.'''
		folders, files = [], []
		for at, inside, names in os.walk(self.pool.top):
			rels = {name: os.path.normpath(os.path.relpath(os.path.join(at, name), self.pool.top)) for name in inside + names}
			folders += [rels[name] for name in inside if not os.path.islink(os.path.join(at, name))]
			files += [rels[name] for name in names if os.path.isfile(self.pool.at('d1', rels[name])) and not os.path.islink(os.path.join(at, name))]
		return sorted(folders), sorted(files)

	def free(self, but='') -> str:
		'''A name that nothing has, at the top or in a folder that is not but or in it.'''
		self.count += 1
		folder = self.rng.choice(['', ''] + [folder + '/' for folder in self.seen()[0] if not but or not (folder + '/').startswith(but + '/')])
		names = [name for name in 'abcd' if not os.path.lexists(os.path.join(self.pool.top, folder + name))]
		return folder + (self.rng.choice(names) if names else f'e{self.count}')

	def step(self) -> list:
		pool, rng = self.pool, self.rng
		folders, files = self.seen()
		what = rng.choice(['new', 'save'] if not folders or not files else ['new', 'save', 'rm', 'rm', 'out', 'mv', 'mv', 'mv', 'deploy', 'rotate', 'swap', 'into', 'file', 'link', 'folder', 'again'])
		if what == 'new' or not files:
			name = self.free()
			return pool.write({f'{name}/{rng.choice("fgh")}': self.text(), f'{name}/{rng.choice("abc")}/f': self.text()})
		one, other = rng.choice(folders or ['']), rng.choice(folders or [''])
		apart = not (one + '/').startswith(other + '/') and not (other + '/').startswith(one + '/')
		if what == 'save':
			file = rng.choice(files)
			return pool.write({file + '.tmp': self.text()}) + pool.mv(file + '.tmp', file)
		if what in ('rm', 'out'):
			return pool.rm(one) if what == 'rm' else pool.out(one)
		if what == 'mv':
			return pool.mv(one, self.free(one))
		if what == 'deploy' and apart:
			return pool.rm(one) + pool.mv(other, one)
		if what == 'rotate' and apart and other != one + '.old':
			old = one + '.old'
			return (pool.rm(old) if os.path.isdir(os.path.join(pool.top, old)) and not (other + '/').startswith(old + '/') else []) + (pool.mv(one, old) + pool.mv(other, one) if not os.path.lexists(os.path.join(pool.top, old)) else [])
		if what == 'swap' and apart:
			return pool.mv(one, '.swap') + pool.mv(other, one) + pool.mv('.swap', other)
		if what == 'into' and apart and not os.path.lexists(os.path.join(pool.top, other, 'old')):
			return pool.mv(one, '.old') + pool.mv(other, one) + pool.mv('.old', one + '/old')
		if what in ('file', 'link'):
			return pool.rm(one) + (pool.write({one: self.text()}) if what == 'file' else pool.link(one, self.text()))
		if what == 'folder':
			file = rng.choice(files)
			return pool.rm(file) + pool.write({file + '/f': self.text()})
		if what == 'again':
			return pool.rm(one) + pool.write({one + '/f': self.text()})
		return []

	def steps(self, most) -> list:
		return [event for _ in range(self.rng.randint(1, most)) for event in self.step()]


def random_tree(pool, seed) -> 'Work':
	'''Some folders on both disks, each file with contents of its own, d2's under names that nothing on d1 has.'''
	work = Work(pool, seed)
	for top in (pool.top, *pool.disks.values()):
		for name in os.listdir(top):
			path = os.path.join(top, name)
			(shutil.rmtree if os.path.isdir(path) and not os.path.islink(path) else os.unlink)(path)
	for _ in range(5):
		name = work.free()
		pool.write({f'{name}/f': work.text(), f'{name}/g': work.text()})
		work.count += 1
		if work.rng.random() < .8:
			pool.write({f'{name}/H{work.count}': work.text()}, disk='d2')
	return work


@pytest.mark.parametrize('seed', range(8))
def test_random_batches_with_a_disk_that_fails_lose_nothing_of_it(job, pool, monkeypatch, seed):
	# FAILS with each of these seeds: a file of d2 is in no version from one of the batches on
	work = random_tree(pool, seed)
	run_backup(job)
	hidden = set(tree_of(pool.at('d2')).values())
	pool.d2_fails()
	for _ in range(4):
		one_batch(job, work.steps(6))
		assert hidden <= set(held(job).values())
	run_backup(job)
	assert hidden <= set(held(job).values())
	pool.d2_is_back()
	run_backup(job)
	run_backup(job)
	assert held(job) == tree_of(pool.top)


@pytest.mark.parametrize('seed', [1, 2, 3, 4, 5, 6, 7, 9])
def test_random_batches_in_the_middle_of_which_a_disk_fails_lose_nothing_of_it(job, pool, monkeypatch, seed):
	# FAILS with each of these seeds. What d2 holds as it fails, wherever the steps before took it, stays
	work = random_tree(pool, seed)
	run_backup(job)
	one_batch(job, work.steps(4))
	before = work.steps(3)
	hidden = set(tree_of(pool.at('d2')).values()) & set(held(job).values())
	pool.d2_fails()
	one_batch(job, before + work.steps(6))
	assert hidden <= set(held(job).values())
	for _ in range(2):
		one_batch(job, work.steps(6))
		assert hidden <= set(held(job).values())
	pool.d2_is_back()
	run_backup(job)
	run_backup(job)
	assert held(job) == tree_of(pool.top)


@pytest.mark.parametrize('seed', range(8))
def test_random_batches_with_one_entry_that_does_not_read_and_scans_lose_nothing_of_it(job, pool, monkeypatch, seed):
	# FAILS with each of these seeds: d2 cannot look at one of its top folders, and lists the rest. Some batches hold a folder that was scanned too
	work = random_tree(pool, seed)
	batches = _Batches(job)
	try:
		bad = work.rng.choice(sorted(os.listdir(pool.at('d2'))))
		hidden = {f'{bad}/{rel}': text for rel, text in tree_of(pool.at('d2', bad)).items()}
		pool.d2_entry_fails(bad, monkeypatch)
		for _ in range(5):
			events = work.steps(6)
			folders = work.seen()[0]
			if folders and work.rng.random() < .5:
				events.append((True, 'scan', work.rng.choice(folders)))
			if events:
				batches.batch(*events)
				assert hidden.items() <= held(job).items()
		batches.batch((False, 'full_scan', None))
		assert hidden.items() <= held(job).items()
		pool.d2_is_back()
		batches.batch(*pool.write({'last': 'last'}))
		assert held(job) == tree_of(pool.top)
		batches.batch((False, 'full_scan', None))
		assert held(job) == tree_of(pool.top)
	finally:
		batches.stop()


@pytest.mark.parametrize('seed', range(8))
def test_random_batches_on_a_pool_that_is_well_are_followed_as_they_came(job, pool, monkeypatch, seed):
	# pin: the entries that are replayed are the ones that came (question()), so each version is the one that a vault of a folder on no pool gets
	work = random_tree(pool, seed)
	run_backup(job)
	asked = question(pool, monkeypatch)
	for _ in range(6):
		one_batch(job, work.steps(6))
		assert held(job) == tree_of(pool.top)
	assert asked and True not in asked and 'compared' not in asked
