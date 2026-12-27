'''
How a restore ends: with what it could do, a line for what it could not, and never "done" over a short result (round 0.56.7).
'''
import errno
import os

import pytest

import reverberator as rv
from tests.test_restore import destination, restore, tree
from tests.test_restore_in_place import twenty_files

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


def marker_of(target):
	return rv.read_restore_marker(target)


# ---- a target that fills up

def filling_up(monkeypatch, after, what=errno.ENOSPC, at='the_copy', only=None):
	'''
	The target's disk takes the restore's first copies, after of them, then none (only: just that many are refused). As the disk of the finding, it still has a block for a marker
	while a batch of five was tried past that point, and none once ten were. Returns the sources tried.
	'''
	monkeypatch.setattr(rv, 'RESTORE_COPY_BATCH', 5)
	copy_command, place_new_entry, write_restore_marker = rv.copy_command, rv.place_new_entry, rv.write_restore_marker
	tried, refused = [], []

	def full():
		return len(tried) > after and (only is None or len(refused) < only)

	def copying(source, dest):
		tried.append(source)
		if at == 'the_copy' and full():
			refused.append(dest)
			return ['sh', '-c', 'printf p > "$1"; echo "cp: error writing \'$1\': $2" >&2; exit 1', 'sh', dest, os.strerror(what)]
		return copy_command(source, dest)

	def placing(temp, dest, *args):
		if at == 'its_place' and full():
			refused.append(dest)
			raise OSError(what, os.strerror(what), temp, None, dest)
		return place_new_entry(temp, dest, *args)

	def marking(*args, **kwargs):
		if len(refused) >= 10:
			raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
		return write_restore_marker(*args, **kwargs)
	monkeypatch.setattr(rv, 'copy_command', copying)
	monkeypatch.setattr(rv, 'place_new_entry', placing)
	monkeypatch.setattr(rv, 'write_restore_marker', marking)
	return tried


@pytest.mark.parametrize('what,at', [(errno.ENOSPC, 'the_copy'), (errno.EDQUOT, 'the_copy'), (errno.ENOSPC, 'its_place')], ids=['no_space', 'the_quota', 'no_space_for_the_name'])
def test_a_restore_stops_where_its_disk_is_full_and_goes_on_once_there_is_room(what, at, job, tmp_path, capsys, monkeypatch):
	# FAILS: all twenty are tried, the last block goes, the marker cannot say what is on disk, so all of it is copied again and --accept is refused
	wanted = twenty_files(job)
	out = destination(tmp_path)
	target = os.path.join(out, 'proj')
	with monkeypatch.context() as patched:
		tried = filling_up(patched, 7, what, at)
		code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	line = f'FAILED proj: {target} has no room left: the restore stopped there, and what was still to come was not tried. Make room before you run it again'
	assert (code, len(tried)) == (1, 10) and err.splitlines()[-1] == line and line in stdout.splitlines(), (len(tried), stdout, err)
	assert stdout.splitlines()[-1].startswith('The restore stopped before it finished: run the same restore again to go on. ')
	assert not {'unsynced', 'recopy'} & set(marker_of(target)), marker_of(target)
	before = {name: os.lstat(os.path.join(target, name)).st_ino for name in os.listdir(target) if name != rv.RESTORE_MARKER_NAME}
	assert len(before) >= 5
	code, stdout, err = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, err) == (0, '') and tree(target) == wanted, stdout
	assert f'keeping {len(before)} already there' in stdout and all(os.lstat(os.path.join(target, name)).st_ino == number for name, number in before.items())


def test_one_file_too_big_for_the_disk_does_not_stop_the_rest(job, tmp_path, capsys, monkeypatch):
	# pin: the disk had room for all but one, so the rest is there, and --accept is still offered
	wanted = twenty_files(job)
	out = destination(tmp_path)
	tried = filling_up(monkeypatch, 7, only=1)
	code, stdout, _ = restore(tmp_path, capsys, f'{job.monitor}/proj', out, '--version', '0')
	assert (code, len(tried)) == (1, 20) and len(tree(os.path.join(out, 'proj'))) == len(wanted), stdout
	assert '1 failed: run the same restore again to retry them, or again with --accept to keep the result as it is. ' in stdout
