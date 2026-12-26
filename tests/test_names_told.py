'''
What listed_name() answers for a name whose holder it cannot tell, what it looks at before it looks at a name, and the look that tells whether a vault takes two names for one.
'''
import errno
import os
from collections import Counter

import pytest

import reverberator as rv
from tests.folding import MODES, Folding
from tests.test_inner_mounts import _real_table
from tests.test_names_in_case import Vault

pytestmark = pytest.mark.unit


@pytest.fixture(params=MODES)
def mode(request):
	return request.param


def by_short_names(name: str) -> str:
	'''A server that keeps a short name for each long one, by which it finds the entry too.'''
	return {'privat~1': 'private documents', 'report~1.txt': 'reports of the year.txt'}.get(name.casefold(), name.casefold())


# what a Samba server lists a name under that Windows keeps for a device, and finds it by (run on one)
SHORT = {'aux.c': 'AHY9U3~9.C', 'con': 'CSHOFG~F'}


def test_a_name_that_the_server_lists_under_a_short_one_stays_at_each_start(job, monkeypatch):
	# FAILS on a share mounted noserverino (stood in for: a client that gives an entry another number by each name): each start took the short name for an entry that nobody tracks and deleted it, so every other
	# start's version lacked aux.c, and all below CON
	spelled = Folding.spelled
	def listed(folding, path):
		found = spelled(folding, path)
		return '/'.join(SHORT.get(part.lower(), part) for part in found.split('/')) if isinstance(found, str) and found.startswith(job.job_vault) else found
	monkeypatch.setattr(Folding, 'spelled', listed)
	# (Vault.right() asks for the names of the monitored folder)
	monkeypatch.setattr(Vault, 'right', lambda vault: None)
	vault = Vault(job, monkeypatch, 'share', {'src/aux.c': 'aux', 'src/CON/x': 'x', 'src/CON/d/y': 'y', 'src/plain.c': 'p'},
		one_name=lambda name: {short.lower(): long for long, short in SHORT.items()}.get(name.lower(), name.lower()))
	held = {'src/AHY9U3~9.C': 'aux', 'src/CSHOFG~F/x': 'x', 'src/CSHOFG~F/d/y': 'y', 'src/plain.c': 'p'}
	for _ in range(3):
		vault.backup()
		assert vault.newest() == held and len(vault.versions()) == 1


@pytest.mark.parametrize('fstype,listed_as,said', [('cifs', SHORT['con'], 1), ('smb3', SHORT['con'], 1), ('cifs', 'CON', 0), ('ntfs3', SHORT['con'], 0)], ids=['cifs', 'smb3', 'mangled_names_off', 'no_share'])
def test_a_share_that_lists_a_device_name_under_a_short_one_says_once_a_backup_what_older_versions_lose(job, monkeypatch, fstype, listed_as, said):
	# FAILS: no line said that older versions do not keep what such a file held. The vault is typed as the share; the folder that holds the probe's file lists it as such a server does (run on one)
	table = _real_table() + [(os.path.realpath(job.vault), (b'99', b'0:99', b'/', b'//server/share', fstype.encode()))]
	monkeypatch.setattr(rv, 'read_mount_table', lambda: list(table))
	listdir = os.listdir
	monkeypatch.setattr(os, 'listdir', lambda path='.': [listed_as if name == 'CON' else name for name in listdir(path)] if isinstance(path, int) else listdir(path))
	vault = Vault(job, monkeypatch, 'serverino', {'src/aux.c': 'aux', 'src/CON/x': 'x', 'k': 'k'})
	named = lambda: [line for line in vault.lines[vault.since:] if 'do not keep what such a file held' in line]
	vault.since = 0
	assert len(named()) == said and all(os.path.join(job.monitor, 'src') in line for line in named())
	# a batch of such a name says it again, once; one with none says nothing; each backs the files up as they are
	for rels, lines in ((('src/aux.c', 'src/CON/x'), said), (('k',), 0)):
		vault.since = len(vault.lines)
		vault.write({rel: 'newer' for rel in rels})
		vault.backup(*(('modify', rel) for rel in rels))
		assert len(named()) == lines
	assert vault.newest() == {'src/aux.c': 'newer', 'src/CON/x': 'newer', 'k': 'newer'}


@pytest.mark.parametrize('kind', ['a_folder', 'a_file'])
def test_a_name_that_is_found_and_not_told_leaves_the_held_one(job, monkeypatch, mode, kind):
	# FAILS where an entry found that neither its number nor its letters tell counts as the name's own: every version read the second one's text, and once it went the held folder was gone from all of them
	held = 'Private Documents/a' if kind == 'a_folder' else 'Reports of the Year.txt'
	second = 'PRIVAT~1' if kind == 'a_folder' else 'REPORT~1.TXT'
	vault = Vault(job, monkeypatch, mode, {held: 'theirs', 'k': 'k'}, one_name=by_short_names)
	vault.write({'k': '2'})
	vault.backup(('modify', 'k'))
	vault.write({second + '/a' if kind == 'a_folder' else second: 'not theirs'})
	# the line names the held one by its number where the vault gives it that; a share's client numbers it anew under each name, and nothing tells which one it is
	vault.said.clear()
	assert vault.attempt(*([('create', second + '/'), ('create', second + '/a')] if kind == 'a_folder' else [('create', second)])) is True
	vault.look()
	holder = rv.UNTOLD_NAME if mode == 'share' else held.partition('/')[0]
	assert vault.said == [f'NOT BACKED UP: {os.path.join(job.monitor, second)}: {rv.NAME_TAKEN}{second} beside {holder}; {rv.NAME_TAKEN_END}']
	assert vault.newest()[held] == 'theirs' and not [rel for rel in vault.newest() if rel.startswith(second)]
	if kind == 'a_folder':
		vault.remove(second + '/')
		assert vault.attempt(('delete', second + '/a'), ('delete', second + '/')) is True
	else:
		vault.remove(second)
		assert vault.attempt(('delete', second)) is True
	vault.look()
	# one comparison first: as root a version keeps the monitored folder's own times in its record, and the second name came and went since the last version, so this comparison may make one for them
	assert vault.attempt() is True
	vault.look()
	made = vault.versions()
	assert vault.attempt() is True
	vault.look()
	assert vault.versions() == made and vault.newest() == {held: 'theirs', 'k': '2'}


def test_a_link_in_the_version_is_never_looked_through(job, monkeypatch, tmp_path):
	# FAILS where the name is looked at before its folder is: the forced look went to where a link of the monitored folder's leads, which can be a share whose server is away
	version, elsewhere = tmp_path / 'vault' / 'V1--new', tmp_path / 'elsewhere'
	for folder in (version, elsewhere):
		folder.mkdir(parents=True)
	(elsewhere / 'x').write_text('x')
	(version / 'd').symlink_to(elsewhere)
	Folding(monkeypatch, str(tmp_path / 'vault'), 'share')
	looked, there_now = [], rv.there_now
	monkeypatch.setattr(rv, 'there_now', lambda path, *args, **kwargs: looked.append(path) or there_now(path, *args, **kwargs))
	assert rv.listed_name(str(version / 'd'), 'x') is None and rv.listed_name(str(version / 'gone'), 'x') is None
	assert looked == []


def test_a_look_that_fails_is_no_answer_that_the_vault_tells_the_two_apart(job, monkeypatch):
	# FAILS where the look answers False for a failure: the vault then counted as one that tells the cases apart for as long as the database stayed open
	os.makedirs(job.job_vault, exist_ok=True)
	Folding(monkeypatch, os.path.realpath(job.vault), 'casefold')
	rv.VaultManifest(job.job_vault).close()
	lstat = os.lstat
	def failing(path, *args, **kwargs):
		if os.path.basename(path) == rv.MANIFEST_FILE_NAME.upper():
			raise OSError(errno.EIO, os.strerror(errno.EIO), path)
		return lstat(path, *args, **kwargs)
	monkeypatch.setattr(os, 'lstat', failing)
	with pytest.raises(rv.JobFailure, match='cannot open the vault database'):
		rv.VaultManifest(job.job_vault)


def test_a_listing_that_fails_part_way_is_a_look_that_failed(tmp_path, monkeypatch):
	# FAILS where the reading of the folder is outside look_in_version(): an OSError in place of the line of a look that failed
	folder = tmp_path / 'd'
	folder.mkdir()
	(folder / 'x').write_text('x')
	scandir = os.scandir
	class Failing:
		def __init__(self, path):
			self.entries = scandir(path)
		def __enter__(self):
			return self
		def __exit__(self, *error):
			self.entries.close()
		def __iter__(self):
			yield next(self.entries)
			raise OSError(errno.EIO, os.strerror(errno.EIO), folder)
	with monkeypatch.context() as patched:
		patched.setattr(os, 'scandir', Failing)
		with pytest.raises(rv.VersionLookError) as failed:
			rv.listed_name(str(folder), 'x')
	assert failed.value.error.errno == errno.EIO


def test_a_name_in_other_letters_is_told_by_the_listing_where_a_client_says_that_nothing_is_there(tmp_path, monkeypatch):
	# FAILS where a look at the name comes before its lower case is asked for: FileNotFoundError. The share's client saw that nothing was at either name before the entries came, and holds the listings
	version, older = tmp_path / 'vault' / 'V1--new', tmp_path / 'vault' / 'V0--old'
	for folder in (version, older, version / 'Photos'):
		folder.mkdir(parents=True)
	(version / 'link').symlink_to('Photos')
	Folding(monkeypatch, str(tmp_path / 'vault'), 'share')
	other = [str(version / 'readme'), str(version / 'Photos' / 'A')]
	assert not any(map(os.path.lexists, other))
	for path in (version / 'README', version / 'Photos' / 'a'):
		os.close(os.open(path, os.O_CREAT | os.O_WRONLY))
	assert (os.listdir(version / 'Photos'), sorted(os.listdir(version))) == (['a'], ['Photos', 'README', 'link'])
	assert not any(map(os.path.lexists, other)) and not any(map(rv.there_now, other))
	kept, looked, there_now = {}, [], rv.there_now
	monkeypatch.setattr(rv, 'there_now', lambda path, *args: looked.append(os.path.relpath(path, version)) or there_now(path, *args))
	asked = {'readme': 'README', 'photos/A': 'Photos/a', 'README': 'README', 'gone': 'gone', 'PHOTOS/gone/a': 'Photos/gone/a', 'README/a': 'README/a', 'LINK/a': 'link/a'}
	assert {rel: rv.as_listed(str(version), rel, kept) for rel in asked} == asked
	# a look only for a name that no lower case tells, and never through a link, which can lead to a share whose server is away
	assert looked == ['gone', 'Photos/gone']
	# what is kept is one version's
	assert str(version / 'Photos') in kept
	assert rv.as_listed(str(older), 'x', kept) == 'x' and list(kept) == [str(older)]


class Listed:
	'''The folders that os.listdir() and os.scandir() list while the block runs, each counted.'''

	def __init__(self, monkeypatch):
		self.monkeypatch, self.counts = monkeypatch, Counter()

	def __enter__(self):
		self.patched = self.monkeypatch.context()
		patch = self.patched.__enter__()
		listdir, scandir = os.listdir, os.scandir
		patch.setattr(os, 'listdir', lambda path='.': self.counts.update([str(path)]) or listdir(path))
		patch.setattr(os, 'scandir', lambda path='.': self.counts.update([str(path)]) or scandir(path))
		return self.counts

	def __exit__(self, *error):
		return self.patched.__exit__(*error)


def test_a_change_in_a_large_folder_lists_no_folder_whole(job, monkeypatch, mode):
	# FAILS where each touched name lists its monitored folder, so a change of one file beside many cost all of them
	vault = Vault(job, monkeypatch, mode, {**{f'd/{n:04d}': str(n) for n in range(1000)}, 'k': 'k'})
	vault.write({'d/0500': 'changed'})
	with Listed(monkeypatch) as listed:
		assert vault.attempt(('modify', 'd/0500')) is True
	assert not [path for path in listed if path == os.path.join(job.monitor, 'd')], listed
	vault.look()
	assert vault.newest()['d/0500'] == 'changed'


def test_names_below_a_folder_left_out_list_the_held_one_no_time_each(job, monkeypatch, mode):
	# FAILS where each name below a folder left out is walked to its end: the held folder was listed once for each of them
	count = 1000
	vault = Vault(job, monkeypatch, mode, {**{f'Photos/{n:04d}': 'held' for n in range(count)}, 'k': 'k'})
	vault.write({f'PHOTOS/{n:04d}': 'left out' for n in range(count)})
	out = {'PHOTOS': 'Photos'}
	vault.backup(('create', 'PHOTOS/'), out=out, told=out)
	made = vault.versions()
	vault.write({f'PHOTOS/{n:04d}': 'left out, changed' for n in range(count)})
	with Listed(monkeypatch) as listed:
		assert vault.attempt(*(('modify', f'PHOTOS/{n:04d}') for n in range(count))) is True
	# a few a batch, never one a name
	held = sum(times for path, times in listed.items() if os.path.basename(path) == 'Photos' and path.startswith(job.job_vault))
	assert held <= 10, held
	vault.look()
	assert vault.versions() == made
