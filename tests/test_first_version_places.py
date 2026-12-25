'''
The walks that write a folder into a version put each name where it belongs, also where the folder lists a name twice, as one that changes while it is listed can: the first version takes such a name once,
and a later version's walk passes over what is left of a folder whose place a copy took. The vault either tells the cases apart or takes two names for one (tests/folding.py).
'''
import os
import shutil
import stat
import time
import traceback
import unicodedata
from collections import OrderedDict
from types import SimpleNamespace

import pytest

import reverberator as rv
from tests.crash_batches import attempt_events
from tests.crash_child import run_do_backup
from tests.folding import MODES, Folding

pytestmark = pytest.mark.unit


@pytest.fixture(params=[None, *MODES], ids=['ordinary', *MODES])
def mode(request):
	return request.param


class Listing:
	'''A listing of a handle in the order of first; after the names that it holds, each of again in turn, once in the test: its change is made and its name is listed once more, as a folder or not.'''

	def __init__(self, listing, first: list, again: list):
		self.listing, self.again = listing, again
		self.entries = iter(sorted(listing, key=lambda entry: (first.index(entry.name) if entry.name in first else len(first), entry.name)))

	def __iter__(self):
		return self

	def __next__(self):
		entry = next(self.entries, None)
		if entry is not None:
			return entry
		if not self.again:
			raise StopIteration
		name, change, folder = self.again.pop(0)
		change()
		return SimpleNamespace(name=name, is_dir=lambda follow_symlinks=True: folder)

	def __enter__(self):
		return self

	def __exit__(self, *error):
		self.close()

	def close(self):
		self.listing.close()


def put(path: str, text: str = 'x') -> None:
	os.makedirs(os.path.dirname(path), exist_ok=True)
	with open(path, 'w') as f:
		f.write(text)


def holds(top: str) -> dict:
	'''{rel: its text, a link's (text,), None for a folder} of everything below top, no link followed.'''
	found = {}
	for here, folders, files in os.walk(top):
		for name in folders + files:
			path = os.path.join(here, name)
			found[os.path.relpath(path, top)] = (os.readlink(path),) if os.path.islink(path) else None if os.path.isdir(path) else open(path).read()
	return found


def elsewhere(job) -> str:
	'''A folder outside the monitored one and the vault, which no backup writes into: a folder of mode 0755 and a file.'''
	outside = os.path.join(job.root, 'outside')
	put(os.path.join(outside, 'there', 'file'), 'theirs')
	os.chmod(os.path.join(outside, 'there'), 0o755)
	return outside


def seen(outside: str) -> tuple:
	return holds(outside), stat.S_IMODE(os.stat(os.path.join(outside, 'there')).st_mode)


def newest(job) -> str:
	return os.path.join(job.job_vault, max(filter(rv.is_version_folder_name, os.listdir(job.job_vault)), key=rv.vault_version_number))


def copies_waited_for(monkeypatch) -> None:
	'''Each copy has read its source before the walk goes on.'''
	copy = rv.cp_af_copy_path
	def copied(source_path, dest_path, mcae=..., pending=None, *args, **kwargs):
		task = copy(source_path, dest_path, mcae, pending, *args, **kwargs)
		while mcae.runningThreads:
			mcae.wait(timeout=1)
		return task
	monkeypatch.setattr(rv, 'cp_af_copy_path', copied)


def first_version(job, monkeypatch, mode: str, order: list, again=(), size: int = 1000, wait: bool = False) -> list:
	'''The first backup of job, the monitored folder listed in the order given and then again: the lines of the names left out. With wait, each copy has read its source before the walk goes on.'''
	if mode is not None:
		Folding(monkeypatch, os.path.realpath(job.vault), mode)
	scandir, again = os.scandir, list(again)
	def listing(path='.'):
		if isinstance(path, int) and os.readlink(f'/proc/self/fd/{path}') == os.path.realpath(job.monitor):
			return Listing(scandir(path), order, again)
		return Listing(scandir(path), order, ()) if isinstance(path, int) else scandir(path)
	monkeypatch.setattr(os, 'scandir', listing)
	monkeypatch.setattr(rv, 'MANIFEST_BATCH_SIZE', size)
	if wait:
		copies_waited_for(monkeypatch)
	said, log = [], rv.job_log
	monkeypatch.setattr(rv, 'job_log', lambda name, text: said.append(text.partition('; the vault keeps')[0]) or log(name, text))
	assert run_do_backup(job, OrderedDict(), {}, matched_since=time.time_ns()) is True
	return said


def later_right(job, out: str = '') -> None:
	'''The next start puts the newest version right, but for the name left out.'''
	assert run_do_backup(job, OrderedDict(), {}, matched_since=time.time_ns()) is True
	assert run_do_backup(job, OrderedDict(), {}, matched_since=time.time_ns()) is True
	held = {rel: value for rel, value in holds(job.monitor).items() if not out or not (rel + '/').startswith(out + '/')}
	assert holds(newest(job)) == held


PAIRS = {
	'link_then_folder': ('Sub', 'sub'),
	'file_then_file': ('Sub', 'sub'),
	'file_then_folder': ('Sub', 'sub'),
	'loop_then_folder': ('Sub', 'sub'),
	'folder_then_link': ('sub', 'Sub'),
}


@pytest.mark.parametrize('at', ['just_there', 'one_later'])
@pytest.mark.parametrize('kind', PAIRS)
def test_two_names_on_either_side_of_the_copies_put_in_place(job, monkeypatch, mode, kind, at):
	# FAILS where the name is judged before the copies queued ahead of it are in place (the bound is met right after the first of the two here): a folder or a file was written through the link, the second file over
	# the first, or the folder could not be made and no first version at all. Under a folding vault one of the two is left out with its line
	outside = elsewhere(job)
	mon = job.monitor
	put(f'{mon}/a1', '1')
	put(f'{mon}/a2', '2')
	first, second = PAIRS[kind]
	if kind in ('link_then_folder', 'folder_then_link'):
		os.symlink(outside, f'{mon}/Sub')
		for rel in ('sub/there/more', 'sub/f', 'sub/new/g'):
			put(f'{mon}/{rel}', 'mine')
		os.chmod(f'{mon}/sub/there', 0o777)
	elif kind == 'file_then_file':
		put(f'{mon}/Sub', 'the first')
		put(f'{mon}/sub', 'the second')
	elif kind == 'file_then_folder':
		put(f'{mon}/Sub', 'the first')
		put(f'{mon}/sub/in', 'mine')
	else:
		os.symlink('Sub', f'{mon}/Sub')
		put(f'{mon}/sub/in', 'mine')
	before = seen(outside)
	# the bound is 3: the first of the pair is the third copy queued, or the second with one more before the second name
	order = ['a1', 'a2', first, second] if at == 'just_there' else ['a1', first, 'a2', second]
	said = first_version(job, monkeypatch, mode, order, size=3)
	assert seen(outside) == before
	out = '' if mode is None else second
	assert said == ([] if mode is None else [f'NOT BACKED UP: {mon}/{second}: the vault\'s filesystem takes two names for one: {second} beside {first}'])
	assert holds(newest(job)) == {rel: value for rel, value in holds(mon).items() if not out or not (rel + '/').startswith(out + '/')}
	later_right(job, out)
	assert seen(outside) == before


def to_folder(path: str):
	def change():
		os.remove(path) if not os.path.isdir(path) or os.path.islink(path) else shutil.rmtree(path)
		for rel in ('x0', 'x1', 'x2', 'x3', 'there/more'):
			put(f'{path}/{rel}', 'mine ' + rel)
		os.chmod(f'{path}/there', 0o777)
	return change


def to_link(path: str, outside: str):
	def change():
		shutil.rmtree(path)
		os.symlink(outside, path)
	return change


def to_file(path: str):
	def change():
		shutil.rmtree(path) if os.path.isdir(path) and not os.path.islink(path) else os.remove(path)
		put(path, 'a file now')
	return change


@pytest.mark.parametrize('size', [1, 3, 1000], ids=['placed_at_once', 'a_bound_inside_the_folder', 'queued_to_the_end'])
@pytest.mark.parametrize('kind', ['link_then_folder', 'folder_link_folder', 'file_then_folder', 'folder_then_link', 'folder_then_file'])
def test_a_name_listed_twice_is_taken_once(job, monkeypatch, mode, kind, size):
	# FAILS where the second listing is written as well: a folder's mode and files written through a link to a folder outside, or no first version (File exists). On a vault that tells the cases apart too
	outside = elsewhere(job)
	mon = job.monitor
	name = f'{mon}/a'
	put(f'{mon}/b0', 'b')
	if kind == 'link_then_folder':
		os.symlink(outside, name)
		again, held = [('a', to_folder(name), True)], (outside,)
	elif kind == 'file_then_folder':
		put(name, 'the file')
		again, held = [('a', to_folder(name), True)], 'the file'
	else:
		for rel in ('x0', 'x1', 'x2', 'x3', 'there/more'):
			put(f'{name}/{rel}', 'mine ' + rel)
		os.chmod(f'{name}/there', 0o777)
		again = {'folder_link_folder': [('a', to_link(name, outside), False), ('a', to_folder(name), True)], 'folder_then_link': [('a', to_link(name, outside), False)],
			'folder_then_file': [('a', to_file(name), False)]}[kind]
		held = None
	before = seen(outside)
	first_version(job, monkeypatch, mode, ['a', 'b0'], again, size=size, wait=True)
	assert seen(outside) == before
	tree = holds(newest(job))
	assert tree['a'] == held and tree['b0'] == 'b'
	if held is None:
		assert {rel for rel in tree if rel.startswith('a/')} == {'a/x0', 'a/x1', 'a/x2', 'a/x3', 'a/there', 'a/there/more'}
	else:
		assert not [rel for rel in tree if rel.startswith('a/')]
	later_right(job)
	assert seen(outside) == before


def test_a_link_at_a_folders_place_is_given_no_mode(job, monkeypatch):
	# FAILS where what gives a folder of the first version its mode follows a link that stands at its place
	outside = elsewhere(job)
	mon = job.monitor
	put(f'{mon}/a/there/more', 'mine')
	os.chmod(f'{mon}/a/there', 0o777)
	before = seen(outside)
	finished = rv.finish_copies
	def then_replaced(pending, manifest, version_path, *args, **kwargs):
		copied = finished(pending, manifest, version_path, *args, **kwargs)
		path = os.path.join(version_path, 'a', 'there')
		shutil.rmtree(path)
		os.symlink(os.path.join(outside, 'there'), path)
		return copied
	monkeypatch.setattr(rv, 'finish_copies', then_replaced)
	assert run_do_backup(job, OrderedDict(), {}, matched_since=time.time_ns()) is True
	assert seen(outside) == before


def test_a_folder_that_cannot_be_made_fails_the_first_version(job, monkeypatch):
	put(f'{job.monitor}/a/b', 'b')
	mkdir = os.mkdir
	def full(path, *args, **kwargs):
		if path.endswith('/a') and rv.is_version_folder_name(os.path.basename(os.path.dirname(path))):
			raise OSError(28, 'No space left on device', path)
		return mkdir(path, *args, **kwargs)
	monkeypatch.setattr(os, 'mkdir', full)
	with pytest.raises(rv.JobFailure, match='making the folder .*/a in the version failed') as failed:
		run_do_backup(job, OrderedDict(), {}, matched_since=time.time_ns())
	assert failed.value.__cause__.errno == 28


@pytest.mark.parametrize('size', [1, 2], ids=['the_bound_before_it', 'the_bound_inside_it'])
def test_a_folder_is_never_made_through_a_link_that_stands_at_its_place(job, monkeypatch, size):
	# FAILS where the folder is made by a call that follows a link, and, the bound inside it, where the copy of the link queued before is put over the folder the walk is in: on a vault that takes two ways to
	# write an accent for one and tells the cases apart, nothing asks of the second name
	outside = elsewhere(job)
	put(os.path.join(outside, 'same'), 'theirs')
	mon = job.monitor
	link, folder = 'caf\u00e9', 'cafe\u0301'
	os.symlink(outside, f'{mon}/{link}')
	for rel in ('there/more', 'f', 'same/in'):
		put(f'{mon}/{folder}/{rel}', 'mine')
	os.chmod(f'{mon}/{folder}/there', 0o777)
	before = seen(outside)
	Folding(monkeypatch, os.path.realpath(job.vault), 'casefold', lambda name: unicodedata.normalize('NFD', name))
	scandir = os.scandir
	monkeypatch.setattr(os, 'scandir', lambda path='.': Listing(scandir(path), [link, folder], ()) if isinstance(path, int) else scandir(path))
	copies_waited_for(monkeypatch)
	monkeypatch.setattr(rv, 'MANIFEST_BATCH_SIZE', size)
	assert run_do_backup(job, OrderedDict(), {}, matched_since=time.time_ns()) is True
	assert seen(outside) == before
	if size == 2:
		# the link's copy goes, and its row with it (before the bound the link's row stays beside the folder's)
		assert not [rel for rel in holds(newest(job)) if rv.PARTIAL_COPY_NAME.fullmatch(os.path.basename(rel))]
		manifest = rv.VaultManifest(job.job_vault)
		try:
			assert link not in {*manifest.iter_folders(), *manifest.iter_files()}
		finally:
			manifest.close()


# (how the name is listed, the bound that falls inside the folder listed last)
TWICE_LATER = {'link_then_folder': 3, 'folder_link_folder': 9}


@pytest.mark.parametrize('kind', TWICE_LATER)
def test_a_name_listed_twice_by_a_later_versions_walk(job, monkeypatch, kind):
	# FAILS where the walk goes on below a folder whose place a copy took
	outside = elsewhere(job)
	put(os.path.join(outside, 'same'), 'theirs')
	mon = job.monitor
	put(f'{mon}/k', 'k')
	assert run_do_backup(job, OrderedDict(), {}, matched_since=time.time_ns()) is True
	name = f'{mon}/d/a'
	put(f'{mon}/d/b0', 'b')
	def folder():
		if os.path.islink(name):
			os.remove(name)
		for rel in ('there/more', 'same/in', 'x0', 'x1', 'x2', 'x3'):
			put(f'{name}/{rel}', 'mine ' + rel)
	def link():
		shutil.rmtree(name)
		os.symlink(outside, name)
	if kind == 'link_then_folder':
		os.symlink(outside, name)
		again = [('a', folder, True)]
	else:
		folder()
		again = [('a', link, False), ('a', folder, True)]
	before = seen(outside)
	scandir = os.scandir
	def listing(path='.'):
		if not isinstance(path, int):
			return scandir(path)
		# the walk that writes alone meets the name again: the estimate lists the folder as it is
		writing = os.readlink(f'/proc/self/fd/{path}') == os.path.realpath(f'{mon}/d') and 'copy_path' in [frame.name for frame in traceback.extract_stack()]
		return Listing(scandir(path), ['a', 'b0'], again if writing else ())
	copies_waited_for(monkeypatch)
	with monkeypatch.context() as patched:
		patched.setattr(os, 'scandir', listing)
		patched.setattr(rv, 'MANIFEST_BATCH_SIZE', TWICE_LATER[kind])
		assert attempt_events(job, [(True, 'create', 'd', None)]) is True
	assert not again and seen(outside) == before
	later_right(job)
	assert seen(outside) == before
