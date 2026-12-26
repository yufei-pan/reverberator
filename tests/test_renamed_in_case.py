'''
A rename in case alone on a vault that takes the two names for one is a rename in the version, by way of staging (TreeWriter.respell()), and only within one folder.
'''
import errno
import os
import subprocess
from collections import Counter

import pytest

import reverberator as rv
from tests import version_view_ground_truth as view_truth
from tests.crash_child import CHILD_ANSWER_SECONDS, in_child
from tests.folding import MODES, Folding, by_case, by_case_and_accents
from tests.test_names_in_case import Vault, WITHIN, one_of

pytestmark = pytest.mark.unit


@pytest.fixture(params=MODES)
def mode(request):
	return request.param


BIG = lambda text: text + 'x' * 60000


class Work:
	'''What a batch copies and reads whole while the block runs.'''

	def __init__(self, vault):
		self.vault, self.did = vault, Counter()

	def __enter__(self):
		self.patched = self.vault.monkeypatch.context()
		patch = self.patched.__enter__()
		copy, same = rv.TreeWriter.copy, rv.same_file
		def copied(writer, source, rel, *args):
			self.did['copy ' + rel] += 1
			return copy(writer, source, rel, *args)
		def read(*args, **kwargs):
			self.did['read whole'] += 1
			return same(*args, **kwargs)
		patch.setattr(rv.TreeWriter, 'copy', copied)
		patch.setattr(rv, 'same_file', read)
		return self.did

	def __exit__(self, *error):
		return self.patched.__exit__(*error)


@pytest.mark.parametrize('sync', [False, True])
def test_many_renames_of_one_last_name_copy_and_read_nothing(job, monkeypatch, mode, sync):
	# FAILS where renames to one last name share a key: of a/IMG.JPG -> a/img.jpg and b/IMG.JPG -> b/img.jpg one was linked and the other copied, and so with folders
	tree = {**{f'{top}/IMG.JPG': BIG(top) for top in 'abcdef'}, **{f'{top}/Raw/{n}': BIG(top + n) for top in 'abc' for n in '12'}, 'k': 'k'}
	vault = Vault(job, monkeypatch, mode, tree, backup_size_limit='3MiB', only_sync_attributes=sync)
	vault.write({'k': '2'})
	vault.backup(('modify', 'k'))
	held, made, events = set(vault.inodes()), vault.versions(), []
	for top in 'abcdef':
		vault.move(f'{top}/IMG.JPG', f'{top}/img.jpg')
		events.append(('move', f'{top}/img.jpg', f'{top}/IMG.JPG'))
	for top in 'abc':
		vault.move(f'{top}/Raw', f'{top}/raw')
		events.append(('move', f'{top}/raw/', f'{top}/Raw/'))
	with Work(vault) as did:
		vault.backup(*events)
	assert did == {}, did
	assert set(vault.inodes()) == held and vault.versions()[:-1] == made
	assert sorted(vault.rows()) == sorted(events)


@pytest.mark.parametrize('beside', [False, True])
def test_no_row_tells_of_a_name_left_out(job, monkeypatch, mode, beside):
	# FAILS where a name left out, renamed in case, is taken for renamed: of a name left out, renamed in case, the delete below it was told, of an entry that no version held
	vault = Vault(job, monkeypatch, mode, {'Photos/a': 'a', 'k': 'k'})
	vault.write({'PHOTOS/x': 'x', 'PHOTOS/d/y': 'y'})
	vault.backup(('create', 'PHOTOS/'), out={'PHOTOS': 'Photos'}, told=['PHOTOS'])
	made = vault.versions()
	vault.move('PHOTOS', 'photos')
	vault.remove('photos/x')
	if beside:
		vault.write({'k': '2'})
	vault.backup(('move', 'photos/', 'PHOTOS/'), ('delete', 'photos/x'), *([('modify', 'k')] if beside else []), out={'photos': 'Photos'}, told=['photos'])
	assert (vault.versions() == made) is not beside
	assert not beside or vault.rows() == [('modify', 'k', None)]


def test_an_ordinary_vault_is_told_no_rename_it_did_not_make(job, monkeypatch):
	# FAILS where a rename that no version saw is told on a vault that tells the cases apart: readme came and went over README, which went too, and no version held it
	vault = Vault(job, monkeypatch, 'casefold', {'README': 'R', 'k': 'k'}, one_name=lambda name: name)
	vault.remove('README')
	vault.backup(('move', 'README', 'readme'))
	assert vault.rows() == [('delete', 'README', None)]


def both(job, monkeypatch, mode, tree, change) -> list:
	'''[(the rows of the change list, what was copied or read whole, the files whose inodes the version before has too)] of the batch that change(vault) makes: on a vault that folds, and on one that tells the cases apart.'''
	done = []
	for one_name in (by_case, lambda name: name):
		with monkeypatch.context() as patched:
			vault = Vault(job, patched, mode, tree, one_name=one_name)
			held, events = set(vault.inodes()), change(vault)
			with Work(vault) as did:
				vault.backup(*events)
			done.append((vault.rows(), dict(did), sorted(rel for number, rel in vault.inodes().items() if number in held)))
		for top in (job.monitor, job.vault):
			for name in os.listdir(top):
				subprocess.run(['rm', '-rf', os.path.join(top, name)], check=True)
		rv.VAULTS_WITH_VERSIONS.clear()
	return done


@pytest.mark.parametrize('when', ['before_the_rename', 'after_it'])
@pytest.mark.parametrize('change', WITHIN)
def test_the_change_list_has_the_rows_of_an_ordinary_vault(job, monkeypatch, mode, change, when):
	# the whole of the three mends: the rows, the copies and the inodes kept are, one by one, those of a vault that tells the cases apart
	def happens(vault, top):
		events = [(event, *(rel.replace('@', top) for rel in rels)) for event, *rels in WITHIN[change]]
		for event, rel, *source in events:
			if event == 'move':
				vault.move(source[0].rstrip('/'), rel.rstrip('/'))
			elif event == 'delete':
				vault.remove(rel) if not rel.endswith('/') else os.rmdir(os.path.join(job.monitor, rel))
			else:
				vault.write({rel: 'new ' + rel[len(top):]})
		return events
	def renamed(vault):
		events = happens(vault, 'Photos') if when == 'before_the_rename' else []
		vault.move('Photos', 'photos')
		return [*events, ('move', 'photos/', 'Photos/'), *(happens(vault, 'photos') if when == 'after_it' else [])]
	folding, ordinary = both(job, monkeypatch, mode, {'Photos/a': 'a', 'Photos/x': 'x', 'Photos/s/b': 'b', 'f': 'f', 'g/h': 'h', 'k': 'k'}, renamed)
	assert folding == ordinary


def test_renames_there_and_on_in_one_batch(job, monkeypatch, mode):
	# a chain, the outer one first, a move out of the folder, and one into it
	def on(vault):
		vault.move('Photos', 'photos')
		vault.move('photos/S', 'photos/s')
		vault.move('photos/a', 'out')
		vault.move('f', 'photos/n')
		vault.move('photos', 'PHOTOS')
		return ('move', 'photos/', 'Photos/'), ('move', 'photos/s/', 'photos/S/'), ('move', 'out', 'photos/a'), ('move', 'photos/n', 'f'), ('move', 'PHOTOS/', 'photos/')
	folding, ordinary = both(job, monkeypatch, mode, {'Photos/S/b': 'b', 'Photos/a': 'a', 'Photos/z': 'z', 'f': 'f', 'k': 'k'}, on)
	assert folding == ordinary


def test_which_of_two_names_is_held_stays_as_the_folder_above_is_renamed(job, monkeypatch, mode):
	# FAILS where a folder renamed in case is put there anew: Sub/a was held, and SUB/A/ took its place
	vault = Vault(job, monkeypatch, mode, {'Sub/a': 'a file', 'Sub/Makefile': 'M', 'k': 'k'})
	vault.write({'Sub/A/k': 'in a folder', 'Sub/makefile': 'mm'})
	out = {'Sub/A': 'Sub/a', 'Sub/makefile': 'Sub/Makefile'}
	vault.backup(('create', 'Sub/A/'), ('create', 'Sub/makefile'), out=out, told=out)
	vault.move('Sub', 'SUB')
	vault.backup(('move', 'SUB/', 'Sub/'), out={'SUB/A': 'SUB/a', 'SUB/makefile': 'SUB/Makefile'}, told=['SUB/A', 'SUB/makefile'])
	vault.backup()


def test_a_monitored_folder_ahead_of_its_batch_is_held_at_once(job, monkeypatch, mode):
	# the rename is made in the version, and its verification finds the third name in place of the second: the old names' delete, and the third ones copied once. FAILS where the move is not
	# taken for a rename in case: the list then tells a delete of the first
	vault = Vault(job, monkeypatch, mode, {'Photos/a': 'a', 'Photos/s/b': 'b', 'readme': 'r', 'k': 'k'})
	vault.move('Photos', 'PHOTOS')
	vault.move('readme', 'ReadMe')
	copied = {'copy ReadMe': 1, 'copy PHOTOS/a': 1, 'copy PHOTOS/s/b': 1}
	def batch(*events) -> list:
		# the rows, what was copied or read whole, and which files the version before has too, by their inodes
		held = vault.inodes()
		with Work(vault) as did:
			vault.backup(*events)
		return [sorted(vault.rows()), dict(did), sorted(vault.inodes()[inode] for inode in held.keys() & vault.inodes().keys())]
	there = [('move', 'photos/', 'Photos/'), ('move', 'README', 'readme')]
	third = [('create', rel, None) for rel in ('PHOTOS/', 'PHOTOS/a', 'PHOTOS/s/', 'PHOTOS/s/b', 'ReadMe')]
	gone = [('delete', rel, None) for rel in ('README', 'photos/', 'photos/a', 'photos/s/', 'photos/s/b')]
	assert batch(*there) == [sorted([*there, *third, *gone]), copied, ['k']]
	held = vault.newest()
	# the second batch moves from names that no version holds, so it copies what is there again, as an ordinary vault does for such a move
	on = [('move', 'PHOTOS/', 'photos/'), ('move', 'ReadMe', 'README')]
	assert batch(*on) == [sorted(on), copied, ['k']]
	assert vault.newest() == held


def test_every_kind_of_entry(job, monkeypatch, mode):
	vault = Vault(job, monkeypatch, mode, {'link': ('somewhere',), 'to': ('../V1--x/to',), 'empty/': None, 'zero': '', 'k': 'k', 'dir/link': ('link',), 'dir/in/': None})
	names = {'link': 'LINK', 'to': 'TO', 'empty': 'Empty', 'zero': 'ZERO', 'dir': 'DIR'}
	for source, target in names.items():
		vault.move(source, target)
	with Work(vault) as did:
		vault.backup(*(('move', target + '/' * (source in ('empty', 'dir')), source + '/' * (source in ('empty', 'dir'))) for source, target in names.items()))
	assert did == {}
	vault.backup()
	assert len(vault.versions()) == 2


def test_an_ordinary_vault_pays_nothing(job, monkeypatch):
	vault = Vault(job, monkeypatch, 'casefold', {'Photos/a': 'a', 'k': 'k'}, one_name=lambda name: name)
	asked = Counter()
	for owner, name in ((rv.VaultManifest, 'held_as'), (rv, 'listed_name'), (rv, 'letters')):
		real = getattr(owner, name)
		monkeypatch.setattr(owner, name, lambda *args, real=real, name=name, **kwargs: asked.update([name]) or real(*args, **kwargs))
	renames, rename = [], os.rename
	monkeypatch.setattr(os, 'rename', lambda source, target, *args, **kwargs: renames.append((source, target)) or rename(source, target, *args, **kwargs))
	vault.move('Photos', 'photos')
	renames.clear()
	vault.backup(('move', 'photos/', 'Photos/'))
	assert asked == {}
	newest = os.path.join(job.job_vault, vault.versions()[-1])
	assert [(source, target) for source, target in renames if source.startswith(newest)] == [(newest + '/Photos', newest + '/photos')]


def test_what_a_rename_in_case_lists(job, monkeypatch, mode):
	# 5 listings of the entry's folder each were measured before, 800 of them in one folder 4,020. Here the question itself, and what the rule asks for the old name: the comparison's scopes, the sweep, and on a share the first records, which ask the new name twice
	vault = Vault(job, monkeypatch, mode, {**{f'd/File{n}': str(n) for n in range(40)}, 'k': 'k'})
	events = []
	for n in range(40):
		vault.move(f'd/File{n}', f'd/file{n}')
		events.append(('move', f'd/file{n}', f'd/File{n}'))
	listed, scandir, listdir = Counter(), os.scandir, os.listdir
	with monkeypatch.context() as patched:
		patched.setattr(os, 'scandir', lambda path='.': listed.update([str(path)]) or scandir(path))
		patched.setattr(os, 'listdir', lambda path='.': listed.update([str(path)]) or listdir(path))
		assert vault.attempt(*events) is True
	newest = os.path.join(job.job_vault, vault.versions()[-1])
	print(mode, {path[len(job.root):]: count for path, count in listed.items() if count > 1})
	assert listed[newest + '/d'] <= 40 * (5 if mode == 'share' else 3) + 8, listed
	vault.judged(None, ())


def nested(vault):
	vault.move('Photos/s', 'Photos/S')
	vault.remove('Photos/x')
	vault.move('Photos', 'photos')
	vault.write({'photos/new': 'new', 'photos/a': 'changed'})
	vault.move('f', 'photos/f')
	vault.move('link', 'LINK')
	vault.move('readme', 'README')
	return ('move', 'Photos/S/', 'Photos/s/'), ('delete', 'Photos/x'), ('move', 'photos/', 'Photos/'), ('create', 'photos/new'), ('modify', 'photos/a'), ('move', 'photos/f', 'f'), ('move', 'LINK', 'link'), ('move', 'README', 'readme')


def beside_a_third(vault):
	vault.write({'PHOTOS/z': 'z'})
	vault.backup(('create', 'PHOTOS/'), out={'PHOTOS': 'Photos'}, told=['PHOTOS'])
	vault.move('Photos', 'photos')
	vault.out = one_of(('PHOTOS', 'photos'))
	return ('move', 'photos/', 'Photos/'),


@pytest.mark.parametrize('database', ['kept', 'lost'])
@pytest.mark.parametrize('change', [nested, beside_a_third])
def test_a_cut_at_any_step(job, tmp_path, monkeypatch, mode, change, database):
	# as tests/test_names_in_case.py cuts one: every step of the batch, the one between the two renames too, whose entry is in staging then
	vault = Vault(job, monkeypatch, mode, {'Photos/a': 'a', 'Photos/x': 'x', 'Photos/s/b': 'b', 'f': 'f', 'readme': 'r', 'link': ('nowhere',), 'k': 'k'}, one_name=by_case_and_accents)
	vault.write({'k': '2'})
	vault.backup(('modify', 'k'))
	events = change(vault)
	out = vault.out
	vault.folder_times = database == 'kept'
	first = {version: vault.read(version) for version in vault.versions()}
	kept = str(tmp_path / 'kept')
	subprocess.run(['cp', '-a', job.vault, kept], check=True)
	cut = lambda point: in_child(job, point, lambda: vault.attempt(*events), kind='kill_run', deadline=CHILD_ANSWER_SECONDS)
	uncut, wrong, between = cut(None), [], 0
	assert uncut.committed is True, uncut.error
	for point in range(1, uncut.steps + 1):
		subprocess.run(['rm', '-rf', job.vault], check=True)
		subprocess.run(['cp', '-a', kept, job.vault], check=True)
		assert cut(point).killed
		staging = rv.staging_path(job.job_vault)
		tree = os.path.join(job.job_vault, vault.versions()[-1])
		names = {name.casefold() for name in os.listdir(tree)}
		between += not {'photos', 'readme', 'link'} <= names and bool(os.listdir(staging))
		if database == 'lost':
			for file in (rv.MANIFEST_FILE_NAME, rv.MANIFEST_FILE_NAME + '-journal'):
				if os.path.lexists(os.path.join(job.job_vault, file)):
					os.remove(os.path.join(job.job_vault, file))
		vault.first, vault.out, vault.cut = dict(first), {}, True
		vault.folding.later()
		try:
			vault.backup(out=out)
			made = vault.versions()
			vault.backup()
			assert vault.versions() == made, 'a version more at the next start'
			assert not os.listdir(staging), 'staging holds something'
		except (AssertionError, OSError, rv.JobFailure) as e:
			wrong.append((point, f'{type(e).__name__}: {e}'))
	# as in tests/test_names_in_case.py: tests/version_view_ground_truth.py holds the versions against what they were at the cut, and look() against what they were before the batch
	view_truth.WRONG[:] = [line for line in view_truth.WRONG if ': its list should be ' in line]
	assert wrong == [], f'{len(wrong)} of {uncut.steps} cuts wrong, the first: {wrong[0]}'
	assert between, 'no cut met the entry in staging'


@pytest.mark.parametrize('fails', ['into_staging', 'out_of_staging'])
@pytest.mark.parametrize('code', [errno.EIO, errno.EXDEV])
def test_a_rename_that_fails_leaves_a_version_that_is_right(job, monkeypatch, mode, fails, code):
	vault = Vault(job, monkeypatch, mode, {'Photos/a': 'a', 'Photos/s/b': 'b', 'k': 'k'})
	vault.move('Photos', 'photos')
	rename, refused = os.rename, []
	def failing(source, target, *args, **kwargs):
		# the move's own two renames alone, out of the tree and back into it: a record of the version before renames a folder of the same name
		at = (source, target) if fails == 'into_staging' else (target, source)
		newest = os.path.join(job.job_vault, vault.versions()[-1])
		if not refused and os.path.dirname(at[0]) == newest and os.path.basename(at[0]) == ('Photos' if fails == 'into_staging' else 'photos') and rv.STAGING_NAME in at[1]:
			refused.append(at)
			raise OSError(code, os.strerror(code), source, None, target)
		return rename(source, target, *args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(os, 'rename', failing)
		vault.backup(('move', 'photos/', 'Photos/'))
	assert refused
	assert vault.rows() == [('move', 'photos/', 'Photos/')]
	vault.backup()


@pytest.mark.parametrize('step', [0, 1])
def test_a_part_left_behind_on_a_pool_fails_the_attempt(monkeypatch, tmp_path, step):
	# at either rename: a disk that did not rename its part while the pool answers done
	job_vault = tmp_path / 'vault' / 'job'
	previous, tree = job_vault / 'V1--old', job_vault / 'V2--new'
	previous.mkdir(parents=True)
	(tree / 'Photos').mkdir(parents=True)
	(tree / 'Photos' / 'a').write_text('a')
	previous.joinpath('Photos').symlink_to(rv.forward_text('Photos', 'V2--new'))
	Folding(monkeypatch, str(tmp_path / 'vault'), 'casefold')
	writer = rv.TreeWriter(str(tree), previous=str(previous), job_vault=str(job_vault), pooled=True)
	monkeypatch.setattr(rv, 'flush_vault_disks', lambda *args: [])
	steps, rename = [], os.rename
	def splitting(source, target, *args, **kwargs):
		rename(source, target, *args, **kwargs)
		if source == f'{tree}/Photos' or target == f'{tree}/photos':
			steps.append((source, target))
			if len(steps) == step + 1:
				os.mkdir(source)
	monkeypatch.setattr(os, 'rename', splitting)
	with pytest.raises(rv.JobFailure, match='.*/V2--new/Photos was not moved to .*/V2--new/photos: a disk of the pool kept part of it'):
		writer.respell('Photos', 'photos')
	# a part left at the first rename stands where the second would go, which is not made then
	assert len(steps) == step + 1 and (previous / 'Photos' / 'a').read_text() == 'a' and not (previous / 'Photos').is_symlink()


def test_an_accent_written_longer_past_a_limit_is_not_renamed(job, monkeypatch):
	# the other rules are asked of the new name still: longer in bytes, it is past the limit, so what is there goes and the new one is left out, with that rule's line
	vault = Vault(job, monkeypatch, 'casefold', {'caf\u00e9': 'c', 'k': 'k'}, one_name=by_case_and_accents)
	real = rv.VaultNames.refused
	asked = []
	def refusing(names, rel, held=None, itself=False):
		asked.append((rel, itself))
		return real(names, rel, held, itself) or (None if len(os.fsencode(rel)) <= 5 else 'too long')
	monkeypatch.setattr(rv.VaultNames, 'refused', refusing)
	vault.move('caf\u00e9', 'cafe\u0301')
	vault.two = True
	vault.backup(('move', 'cafe\u0301', 'caf\u00e9'))
	assert ('cafe\u0301', True) in asked and vault.newest() == {'k': 'k'}


def test_a_share_that_gives_an_entry_one_number_renames_it(job, monkeypatch):
	# FAILS without the forced look between the two renames: the client still finds the entry under the spelling it was just asked for, by the entry's own number, and vfs_rename() does nothing where both
	# are one inode, and says done. (The share measured gives each spelling a number of its own; this one is stood in for)
	monkeypatch.setattr(Folding, 'numbered', lambda folding, path, st: st)
	vault = Vault(job, monkeypatch, 'share', {'Photos/a': 'a', 'readme': 'r', 'k': 'k'})
	rename, nothing = os.rename, []
	def of_one_inode(source, target, *args, **kwargs):
		kept = vault.folding.outlived(os.fspath(target))
		if kept is not None and kept.st_ino == os.lstat(source).st_ino:
			nothing.append(target)
			return None
		return rename(source, target, *args, **kwargs)
	monkeypatch.setattr(os, 'rename', of_one_inode)
	vault.move('Photos', 'photos')
	vault.move('readme', 'README')
	with Work(vault) as did:
		vault.backup(('move', 'photos/', 'Photos/'), ('move', 'README', 'readme'))
	assert nothing == [] and did == {}, (nothing, did)
	assert not os.listdir(rv.staging_path(job.job_vault))


@pytest.mark.parametrize('kind', ['a_folder', 'a_file'])
def test_a_move_into_the_folder_left_out_is_no_rename_in_case(job, monkeypatch, mode, kind):
	# FAILS where what a look finds at the new place is taken for the entry itself: the folder left out is found as the held one, so d was renamed onto its own place, its rows turned into the ones of
	# the folder left out, and the sweep took it out of the version with no line
	moved, there = ('Sub/d', 'SUB/d')
	held = 'Sub/d/x' if kind == 'a_folder' else 'Sub/d'
	end = '/' if kind == 'a_folder' else ''
	vault = Vault(job, monkeypatch, mode, {held: 'd', 'Sub/k': 'k', 'k': 'k'})
	vault.write({'SUB/z': 'z'})
	out = {'SUB': 'Sub'}
	vault.backup(('create', 'SUB/'), out=out, told=out)
	made = vault.versions()
	vault.move(moved, there)
	vault.backup(('move', there + end, moved + end), out=out, told=out)
	assert vault.versions()[:-1] == made and moved not in vault.texts()
	assert all(event == 'delete' and rel.startswith(moved) for event, rel, source in vault.rows()), vault.rows()
	made = vault.versions()
	vault.backup()
	assert vault.versions() == made
	# and back, from the folder that no version holds; the line of that folder, still left out, is no part of what is asked here
	vault.move(there, moved)
	assert vault.attempt(('move', moved + end, there + end)) is True
	vault.look()
	vault.out = out
	vault.right()
	assert vault.newest()[held] == 'd'
	made = vault.versions()
	vault.backup()
	assert vault.versions() == made


@pytest.mark.parametrize('what', ['an_empty_folder', 'a_file', 'nothing_done'])
def test_a_rename_by_way_of_staging_goes_over_nothing(job, monkeypatch, mode, what):
	# FAILS where the second rename goes over what stands at the new name by then, which the kernel itself does with an empty folder for a folder and a file for a file, or where one that is answered done and
	# not made leaves the entry in staging with its rows moved: the attempt fails, and the next one puts the version right
	name, end = ('Photos', '') if what == 'a_file' else ('Photos/a', '/')
	vault = Vault(job, monkeypatch, mode, {name: 'a', 'k': 'k'})
	vault.move('Photos', 'photos')
	rename, done = os.rename, []
	def between(source, target, *args, **kwargs):
		newest = os.path.join(job.job_vault, vault.versions()[-1])
		if rv.STAGING_NAME in source and not done and what == 'nothing_done' and target == os.path.join(newest, 'photos'):
			done.append(target)
			return None
		rename(source, target, *args, **kwargs)
		if rv.STAGING_NAME in target and not done and what != 'nothing_done' and source == os.path.join(newest, 'Photos'):
			if what == 'a_file':
				with open(os.path.join(newest, 'photos'), 'w') as f:
					f.write('not the entry')
			else:
				# past the stand-in: a share's client still answers that the name exists
				vault.folding.real['mkdir'](os.path.join(newest, 'photos'))
			done.append(source)
	with monkeypatch.context() as patched:
		patched.setattr(os, 'rename', between)
		with pytest.raises(rv.JobFailure, match='Photos was not moved to .*/photos: something stands there, or the rename was not made'):
			vault.attempt(('move', 'photos' + end, 'Photos' + end))
	assert done
	stands = os.path.join(job.job_vault, vault.versions()[-1], 'photos')
	if what == 'an_empty_folder':
		assert os.listdir(stands) == []
		# the next attempt takes the folder there for the monitored one's and puts into it what it lacks, with no row for the rename: the version is right, its list is not asked
		assert vault.attempt() is True
		vault.look()
		vault.right()
	else:
		assert what == 'nothing_done' or open(stands).read() == 'not the entry'
		vault.backup(out={})
	assert vault.newest() == {name.lower(): 'a', 'k': 'k'}


def test_a_rename_in_case_looks_at_the_new_name_twice(job, monkeypatch, mode):
	# FAILS where the forced look is made alone, or after the plain one: on a real share the second rename then came back with nothing done, and with a plain look after it, it was made (run on one). An ordinary
	# rename asks neither
	vault = Vault(job, monkeypatch, mode, {'Photos/a': 'a', 'Notes': 'n', 'k': 'k'})
	for old, new in (('Photos', 'photos'), ('Notes', 'notes'), ('k', 'kk')):
		vault.move(old, new)
	seen = []
	def noted(what, call, at):
		# what a call asks inside itself (the stand-in's do) is not its caller's
		def noting(*args, **kwargs):
			before = len(seen)
			try:
				return call(*args, **kwargs)
			finally:
				seen[before:] = [(what, args[at])]
		return noting
	with monkeypatch.context() as patched:
		for where, name, what, at in ((os, 'lstat', 'plain', 0), (rv, 'there_now', 'forced', 0), (os, 'rename', 'rename', 1)):
			patched.setattr(where, name, noted(what, getattr(where, name), at))
		vault.backup(('move', 'photos/', 'Photos/'), ('move', 'notes', 'Notes'), ('move', 'kk', 'k'))
	newest = os.path.join(job.job_vault, vault.versions()[-1])
	# right before the rename out of staging
	twice = [target for n, (what, target) in enumerate(seen) if what == 'rename' and seen[max(n - 2, 0):n] == [('forced', target), ('plain', target)]]
	assert sorted(os.path.relpath(path, newest) for path in twice) == ['notes', 'photos']


def test_a_source_named_as_held_as_tells_of_no_name_is_not_renamed_in_case(job, monkeypatch):
	# FAILS where that answer is taken for the source's own name: on a share that finds a folder by a short name too, a file of that very name moved to the short one was taken for a rename in case, and
	# failed the attempt
	by_short_names = lambda name: {'privat~1': 'private documents'}.get(name.casefold(), name.casefold())
	vault = Vault(job, monkeypatch, 'share', {'d/Private Documents/a': 'p', f'd/{rv.UNTOLD_NAME}': 'u', 'k': 'k'}, one_name=by_short_names)
	vault.move(f'd/{rv.UNTOLD_NAME}', 'd/PRIVAT~1')
	# the short name is left out, and its line cannot tell whose it is
	out = {'d/PRIVAT~1': f'd/{rv.UNTOLD_NAME}'}
	vault.backup(('move', 'd/PRIVAT~1', f'd/{rv.UNTOLD_NAME}'), out=out, told=out)
	assert vault.newest() == {'d/Private Documents/a': 'p', 'k': 'k'}


@pytest.mark.parametrize('kind', ['files', 'folders'])
def test_three_names_that_change_places_in_one_batch(job, monkeypatch, mode, kind):
	# Sub is held, sub and SUB beside it are left out: each takes the next one's name, by way of a fourth. The newest version is right under whichever it holds then, and each older one stays as it was
	inside, end = ('/x', '/') if kind == 'folders' else ('', '')
	vault = Vault(job, monkeypatch, mode, {f'd/Sub{inside}': 'first', 'k': 'k'})
	vault.write({f'd/sub{inside}': 'second', f'd/SUB{inside}': 'third'})
	out = {'d/sub': 'd/Sub', 'd/SUB': 'd/Sub'}
	vault.backup(('create', 'd/sub' + end), ('create', 'd/SUB' + end), out=out, told=out)
	for source, target in (('d/Sub', 'd/t'), ('d/sub', 'd/Sub'), ('d/SUB', 'd/sub'), ('d/t', 'd/SUB')):
		vault.move(source, target)
	vault.two = True
	vault.backup(*(('move', target + end, source + end) for target, source in (('d/t', 'd/Sub'), ('d/Sub', 'd/sub'), ('d/sub', 'd/SUB'), ('d/SUB', 'd/t'))))
	vault.two = False
	# the batch's own version is right already, and a start gives each name left out its line
	vault.out = one_of(('d/Sub', 'd/sub', 'd/SUB'))(vault)
	vault.right()
	vault.backup(out=one_of(('d/Sub', 'd/sub', 'd/SUB')))


@pytest.mark.parametrize('event', ['with_its_event', 'before_its_event'])
def test_a_file_renamed_in_case_and_written_again_before_its_batch(job, monkeypatch, mode, event):
	vault = Vault(job, monkeypatch, mode, {'readme': 'old', 'k': 'k'})
	before = vault.versions()[-1]
	vault.move('readme', 'README')
	vault.write({'README': 'written again'})
	vault.backup(('move', 'README', 'readme'), *([('modify', 'README')] if event == 'with_its_event' else []))
	assert vault.newest() == {'README': 'written again', 'k': 'k'}
	# the version before keeps the old text, under the name it had
	assert vault.read(before)['readme'][1] == 'old'
	made = vault.versions()
	vault.backup()
	assert vault.versions() == made


def test_a_folder_moved_over_its_own_twin_left_out_and_back(job, monkeypatch, mode):
	# the twin is empty, as a rename goes over no other folder: the folder takes its name, and then its own again
	vault = Vault(job, monkeypatch, mode, {'Sub/a': 'a', 'k': 'k'})
	os.mkdir(os.path.join(job.monitor, 'sub'))
	out = {'sub': 'Sub'}
	vault.backup(('create', 'sub/'), out=out, told=out)
	for source, target in (('Sub', 'sub'), ('sub', 'Sub')):
		held = set(vault.inodes())
		vault.move(source, target)
		with Work(vault) as did:
			vault.backup(('move', target + '/', source + '/'), out={})
		assert did == {} and set(vault.inodes()) == held, did
		assert vault.newest() == {f'{target}/a': 'a', 'k': 'k'} and vault.rows() == [('move', target + '/', source + '/')]
	made = vault.versions()
	vault.backup()
	assert vault.versions() == made


def test_an_entry_with_a_hard_link_is_renamed_in_case(job, monkeypatch, mode):
	vault = Vault(job, monkeypatch, mode, {'Name': 'n', 'd/x': 'x', 'k': 'k'})
	for name, other in (('Name', 'other'), ('d/x', 'y')):
		os.link(os.path.join(job.monitor, name), os.path.join(job.monitor, other))
	vault.backup(('create', 'other'), ('create', 'y'))
	held = set(vault.inodes())
	vault.move('Name', 'name')
	vault.move('d', 'D')
	with Work(vault) as did:
		vault.backup(('move', 'name', 'Name'), ('move', 'D/', 'd/'))
	assert did == {} and set(vault.inodes()) == held, did
	assert vault.newest() == {'name': 'n', 'other': 'n', 'D/x': 'x', 'y': 'x', 'k': 'k'}
	assert sorted(vault.rows()) == [('move', 'D/', 'd/'), ('move', 'name', 'Name')]


def test_a_rename_in_case_in_a_batch_on_a_pool(job, fake_pool, monkeypatch, mode):
	vault = Vault(job, monkeypatch, mode, {'Photos/a': 'a', 'readme': 'r', 'k': 'k'})
	for branch in fake_pool.add(job.vault, ['a', 'b']):
		os.makedirs(os.path.join(branch, job.job_name), exist_ok=True)
	pooled, respell = [], rv.TreeWriter.respell
	monkeypatch.setattr(rv.TreeWriter, 'respell', lambda writer, *args: pooled.append(writer.pooled) or respell(writer, *args))
	held = set(vault.inodes())
	vault.move('Photos', 'photos')
	vault.move('readme', 'README')
	with Work(vault) as did:
		vault.backup(('move', 'photos/', 'Photos/'), ('move', 'README', 'readme'))
	assert pooled == [True, True] and did == {} and set(vault.inodes()) == held, (pooled, did)
	assert sorted(vault.rows()) == [('move', 'README', 'readme'), ('move', 'photos/', 'Photos/')]
	assert not os.listdir(rv.staging_path(job.job_vault))
