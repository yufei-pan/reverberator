'''An attribute that stays apart though the vault keeps such names: no room for it, a form of the vault's own, one that a pool hides. A comparison makes a version for the entry each time its change time has moved, and is then at rest; nothing is kept of what the vault answered, so what it can hold later is given.'''
import errno, os
from collections import OrderedDict
import pytest
import reverberator as rv
from tests.harness import committed_versions, event_entry, latest_version, run_backup
from tests.test_moves_then_changes import user_xattrs_or_skip
from tests.test_refused import moved, put
pytestmark = pytest.mark.unit
ERRORS = {'no room': errno.ENOSPC, 'hidden by the pool': errno.ENODATA}


@pytest.fixture(params=[True, False], ids=['synced', 'copied'])
def sync(request):
	return request.param


@pytest.fixture(params=['no room', 'hidden by the pool', 'a form of its own'])
def vault(request, job, monkeypatch):
	'''The vault as each of these has it, of the attribute user.big, while vault['ill']; its other attributes are kept as they are given.'''
	user_xattrs_or_skip(job.monitor)
	setxattr, getxattr, listxattr = os.setxattr, os.getxattr, os.listxattr
	top, state = os.path.realpath(job.vault), {'kind': request.param, 'ill': True}
	def there(path, name='user.big'):
		return state['ill'] and name == 'user.big' and os.path.realpath(f'/proc/self/fd/{path}' if isinstance(path, int) else os.fspath(path)).startswith(top)
	def refusing(path, name, value, flags=0, **more):
		if request.param in ERRORS and there(path, name):
			raise OSError(ERRORS[request.param], 'x')
		return setxattr(path, name, value, flags, **more)
	def listing(path, **more):
		return sorted(name for name in listxattr(path, **more) if request.param not in ERRORS or not there(path, name))
	def reading(path, name, **more):
		value = getxattr(path, name, **more)
		return value.upper() if request.param not in ERRORS and there(path, name) else value
	for name, call in (('setxattr', refusing), ('listxattr', listing), ('getxattr', reading)):
		monkeypatch.setattr(os, name, call)
	return state


def made(job, sync, times=3):
	'''How many versions each of so many comparisons makes.'''
	counts = [len(committed_versions(job))]
	for _ in range(times):
		run_backup(job, only_sync_attributes=sync)
		counts.append(len(committed_versions(job)))
	return [after - before for before, after in zip(counts, counts[1:])]


def held(job, rel, name):
	copy = os.path.join(latest_version(job).path, rel)
	return os.getxattr(copy, name) if name in os.listxattr(copy) else None


@pytest.mark.parametrize('rel', ['a', 'd'])
def test_it_makes_a_version_after_its_change_time_moved_and_is_then_at_rest(job, vault, sync, rel):
	put(job, 'a'), put(job, 'd/b')
	os.setxattr(os.path.join(job.monitor, rel), 'user.big', b'v')
	made(job, sync)
	for _ in range(2):
		moved(job, rel)
		# a set that failed is tried once more, but a copy that cp made
		assert made(job, sync) == [1, int(vault['kind'] == 'no room' and (sync or rel == 'd')), 0]


@pytest.mark.parametrize('beside', ['user.a', 'user.z'])
@pytest.mark.parametrize('rel', ['a', 'd'])
def test_what_changes_beside_it_is_in_the_next_version(job, vault, sync, rel, beside):
	# there and back: the same two values again and again, with an event and without. [user.z] FAILS where a sync ends at the first attribute that is refused: what is listed after it is not given
	put(job, 'a'), put(job, 'd/b')
	path = os.path.join(job.monitor, rel)
	os.setxattr(path, 'user.big', b'v')
	made(job, sync)
	for n, value in enumerate((b'1', b'0', b'1', b'0', None, b'1', None)):
		os.removexattr(path, beside) if value is None else os.setxattr(path, beside, value)
		if n % 3 == 1:
			run_backup(job, OrderedDict([event_entry(job, rel + '/' * (rel == 'd'), 'attrib')]), touched=rv.touched_scopes([rv.ChangeEvent(1.0, rel == 'd', 'attrib', path + '/' * (rel == 'd'), None)], job.monitor), only_sync_attributes=sync)
		else:
			run_backup(job, only_sync_attributes=sync)
		assert held(job, rel, beside) == value
		moved(job, rel), made(job, sync)
		assert held(job, rel, beside) == value


@pytest.mark.parametrize('rel', ['a', 'd'])
@pytest.mark.parametrize('live', [True, False], ids=['live', 'down'])
def test_what_the_vault_can_hold_later_is_given(job, vault, sync, rel, live):
	# FAILS where the vault's answer is kept for the two values: taken away and set again once there is room, or once the pool shows it, the same value would be in no version
	put(job, 'a'), put(job, 'd/b')
	path = os.path.join(job.monitor, rel)
	def back():
		if live:
			run_backup(job, OrderedDict([event_entry(job, rel + '/' * (rel == 'd'), 'attrib')]), touched=rv.touched_scopes([rv.ChangeEvent(1.0, rel == 'd', 'attrib', path + '/' * (rel == 'd'), None)], job.monitor), only_sync_attributes=sync)
		else:
			run_backup(job, only_sync_attributes=sync)
	run_backup(job, only_sync_attributes=sync)
	os.setxattr(path, 'user.big', b'v')
	made(job, sync)
	vault['ill'] = False
	os.removexattr(path, 'user.big'), back()
	assert held(job, rel, 'user.big') is None
	os.setxattr(path, 'user.big', b'v'), back()
	assert held(job, rel, 'user.big') == b'v'
	assert made(job, sync) == [0, 0, 0]
