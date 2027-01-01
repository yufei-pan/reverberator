'''
What a batch wants on a full disk where a new name takes the place of one that goes in the same batch, on a vault that takes the two for one: what is counted is what the replay copies.
'''
import os

import pytest

import reverberator as rv
from tests.folding import MODES
from tests.harness import backups_of
from tests.test_names_in_case import Vault

pytestmark = pytest.mark.unit

KB = 1024


@pytest.fixture(params=MODES)
def mode(request):
	return request.param


def full_disk(job, monkeypatch) -> None:
	'''A disk with room for a new copy only once the oldest version is gone: cp answers as on a full one where the vault's files would pass its size.'''
	script = os.path.join(job.root, 'cp_full.sh')
	with open(script, 'w') as f:
		f.write('''#!/bin/sh
size=$1; vault=$2; shift 2
for word; do before=$last; last=$word; done
if [ $(( $(du -sb "$vault" | cut -f1) + $(stat -L -c %s "$before") )) -gt "$size" ]; then echo "cp: error writing '$last': No space left on device" >&2; exit 1; fi
exec "$@"
''')
	command = rv.copy_command
	monkeypatch.setattr(rv, 'copy_command', lambda source, dest: ['sh', script, str(2200 * KB), job.job_vault, *command(source, dest)])


def made_room(vault: Vault, job, monkeypatch, before: list, second: str, *events, met: bool = False) -> None:
	'''The batch of events, a start's with none, meets the full disk and lets no version go; the next attempt, a start's comparison, counts the 800 KiB of second, so the oldest version of before goes and the copy is whole.'''
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	backups_of(control, monkeypatch)
	if met:
		# by this batch as it comes, of a job that has met a full disk before
		control.no_room = True
	else:
		with pytest.raises(rv.JobFailure, match='No space left on device'):
			vault.attempt(*events)
		assert control.no_room and control.least_delay == 0 and vault.versions()[:2] == before
		vault.folding.later()
		events = ()
	assert vault.attempt(*events) is True
	vault.look()
	assert vault.versions()[0] != before[0], 'no version was pruned'
	# the copy whole, of which the tests' reader reads the first 64 KiB
	assert vault.newest()[second] == 'c' * (1 << 16)
	assert os.path.getsize(os.path.join(job.job_vault, vault.versions()[-1], second)) == 800 * KB


@pytest.mark.parametrize('how', ['a_batch', 'a_start', 'renamed_and_changed'])
@pytest.mark.parametrize('kind', ['a_folder', 'a_file'])
def test_room_is_made_for_a_new_name_whose_holder_goes(job, monkeypatch, mode, kind, how):
	# FAILS where the new name counts nothing, as the old one still stands in the version when that is asked: no version was pruned, the copy found no room, and every later attempt put the old one back and
	# failed the same way, for good
	held, second = ('Build/big', 'build/big') if kind == 'a_folder' else ('Big.iso', 'big.iso')
	top, new = held.partition('/')[0], second.partition('/')[0]
	end = '/' if kind == 'a_folder' else ''
	vault = Vault(job, monkeypatch, mode, {held: 'a' * 800 * KB, 'k': 'k'}, backup_size_limit='2000KiB')
	vault.two = True
	vault.write({held: 'b' * 800 * KB})
	vault.backup(('modify', held))
	before = vault.versions()
	assert len(before) == 2
	full_disk(job, monkeypatch)
	if how == 'renamed_and_changed':
		vault.move(top, new)
		vault.write({second: 'c' * 800 * KB})
		events = [('move', new + end, top + end), ('modify', second)]
	else:
		vault.remove(top + end)
		vault.write({second: 'c' * 800 * KB})
		events = [('delete', held), ('delete', 'Build/'), ('create', 'build/'), ('create', second)] if kind == 'a_folder' else [('delete', held), ('create', second)]
	made_room(vault, job, monkeypatch, before, second, *(() if how == 'a_start' else events))


def test_room_is_made_for_a_new_name_below_a_folder_that_goes(job, monkeypatch, mode):
	# FAILS where only the holder is asked whether it goes, and not the folders above it: proj is moved away with its Sub, and the new proj/sub/big counted nothing
	vault = Vault(job, monkeypatch, mode, {'proj/Sub/big': 'a' * 800 * KB, 'k': 'k'}, backup_size_limit='2000KiB')
	vault.two = True
	vault.write({'proj/Sub/big': 'b' * 800 * KB})
	vault.backup(('modify', 'proj/Sub/big'))
	before = vault.versions()
	assert len(before) == 2
	full_disk(job, monkeypatch)
	vault.move('proj', 'proj.bak')
	vault.write({'proj/sub/big': 'c' * 800 * KB})
	made_room(vault, job, monkeypatch, before, 'proj/sub/big', ('move', 'proj.bak/', 'proj/'), ('create', 'proj/'), ('create', 'proj/sub/'), ('create', 'proj/sub/big'), met=True)


def test_an_old_copy_that_the_version_lists_in_other_letters_is_copied_and_not_linked(job, monkeypatch, mode):
	# FAILS where the copy step links such a file (share mounted with the server's numbers, and a casefold vault written by two renames): the books know each file by the name that its version lists, so
	# each link counted as one of a file of its own, the change list of the version before was named below nothing, and no later attempt could read it. So the file is copied whole
	vault = Vault(job, monkeypatch, mode, {**{f'top/Photos/img{n}': f'{n}' * 5000 for n in range(8)}, 'k': 'k'})
	for n in range(8):
		vault.move(f'top/Photos/img{n}', f'top/Photos/IMG{n}')
	os.mkdir(os.path.join(job.monitor, 'n'))
	vault.move('top', 'n/top')
	copied, copy = [], rv.TreeWriter.copy
	monkeypatch.setattr(rv.TreeWriter, 'copy', lambda writer, source, rel, *args: copied.append(rel) or copy(writer, source, rel, *args))
	vault.backup()
	whole = sorted(copied)
	# a later attempt reads the change lists
	vault.write({'k': '2'})
	vault.backup(('modify', 'k'))
	assert whole == [f'n/top/Photos/IMG{n}' for n in range(8)]
