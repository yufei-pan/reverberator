'''
What listed_name() answers for a name whose holder it cannot tell, what it looks at before it looks at a name, and the look that tells whether a vault takes two names for one.
'''
import errno
import os

import pytest

import reverberator as rv
from tests.folding import MODES, Folding
from tests.test_names_in_case import Vault

pytestmark = pytest.mark.unit


@pytest.fixture(params=MODES)
def mode(request):
	return request.param


def by_short_names(name: str) -> str:
	'''A server that keeps a short name for each long one, by which it finds the entry too.'''
	return {'privat~1': 'private documents', 'report~1.txt': 'reports of the year.txt'}.get(name.casefold(), name.casefold())


@pytest.mark.parametrize('kind', ['a_folder', 'a_file'])
def test_a_name_that_is_found_and_not_told_leaves_the_held_one(job, monkeypatch, mode, kind):
	# FAILS where an entry found that neither its number nor its letters tell counts as the name's own: every version read the second one's text, and once it went the held folder was gone from all of them
	held = 'Private Documents/a' if kind == 'a_folder' else 'Reports of the Year.txt'
	second = 'PRIVAT~1' if kind == 'a_folder' else 'REPORT~1.TXT'
	vault = Vault(job, monkeypatch, mode, {held: 'theirs', 'k': 'k'}, one_name=by_short_names)
	vault.write({'k': '2'})
	vault.backup(('modify', 'k'))
	vault.write({second + '/a' if kind == 'a_folder' else second: 'not theirs'})
	# the line names the held one by the only thing told of it
	vault.said.clear()
	assert vault.attempt(*([('create', second + '/'), ('create', second + '/a')] if kind == 'a_folder' else [('create', second)])) is True
	vault.look()
	assert vault.said == [f'NOT BACKED UP: {os.path.join(job.monitor, second)}: {rv.NAME_TAKEN}{second} beside {rv.UNTOLD_NAME}; {rv.NAME_TAKEN_END}']
	assert vault.newest()[held] == 'theirs' and not [rel for rel in vault.newest() if rel.startswith(second)]
	if kind == 'a_folder':
		vault.remove(second + '/')
		assert vault.attempt(('delete', second + '/a'), ('delete', second + '/')) is True
	else:
		vault.remove(second)
		assert vault.attempt(('delete', second)) is True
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
