import os
import select
import subprocess
import threading
import time
import pytest
import reverberator as rv
from tests.conftest import stop_fs_signature_monitor
from tests.harness import write_rule, seed_monitor, wait_for_committed_count, wait_until

ROOT_LINE = '22 1 8:1 / / rw - ext4 /dev/sda1 rw\n'


@pytest.fixture(autouse=True)
def _no_sysfs(tmp_path, monkeypatch):
	# the disks these tables name are none of this machine's, whose /sys/dev/block would say that they are gone
	monkeypatch.setattr(rv, 'SYS_DEV_BLOCK_PATH', str(tmp_path / 'no_sysfs'))


def write_mountinfo(path, *extra_lines):
	with open(path, 'w', encoding='utf-8') as f:
		f.write(ROOT_LINE + ''.join(extra_lines))


@pytest.fixture
def counted_signatures(monkeypatch):
	calls = []
	result = {'value': ['sig']}

	def fake(path):
		calls.append(path)
		return result['value']
	monkeypatch.setattr(rv, 'get_fs_signatures', fake)
	return calls, result


@pytest.fixture
def manual_monitor(tmp_path, monkeypatch):
	# no background thread: the test drives check_changed() itself
	mountinfo = str(tmp_path / 'mountinfo')
	write_mountinfo(mountinfo)
	monitor = rv.fs_signature_monitor(mountinfo_path=mountinfo)
	monkeypatch.setattr(monitor, 'start', lambda: None)
	return monitor, mountinfo


@pytest.mark.unit
def test_shared_pair_is_checked_once_with_independent_flags(manual_monitor, counted_signatures, tmp_path):
	monitor, _ = manual_monitor
	calls, _ = counted_signatures
	first = monitor.register(str(tmp_path), 'sig')
	second = monitor.register(str(tmp_path), 'sig')
	monitor.check_changed()
	assert len(calls) == 1
	assert first.is_set() and second.is_set()
	# a caller clearing its own flag (watcher self destruct) does not touch the other one
	first.clear()
	monitor.check_changed()
	assert len(calls) == 1
	assert not first.is_set() and second.is_set()
	# a late registrant for a known pair gets the last result without a new check
	assert monitor.register(str(tmp_path), 'sig').is_set()
	assert len(calls) == 1


@pytest.mark.unit
def test_only_containing_mount_changes_trigger_recheck(manual_monitor, counted_signatures, tmp_path):
	monitor, mountinfo = manual_monitor
	calls, result = counted_signatures
	path = os.path.realpath(str(tmp_path))
	flag = monitor.register(path, 'sig')
	monitor.check_changed()
	assert flag.is_set() and len(calls) == 1
	write_mountinfo(mountinfo, '40 22 8:17 / /unrelated rw - xfs /dev/sdb1 rw\n')
	monitor.check_changed()
	assert len(calls) == 1
	# a new mount over the path: re-checked, and the signature no longer matches
	result['value'] = ['other']
	write_mountinfo(mountinfo, f'41 22 8:33 / {path} rw - xfs /dev/sdc1 rw\n')
	monitor.check_changed()
	assert len(calls) == 2
	assert not flag.is_set()


@pytest.mark.unit
def test_a_mount_table_that_cannot_be_read_changes_no_flag(manual_monitor, counted_signatures, tmp_path):
	# FAILS on a draft of round 0.56.12 off a pool: the disk could not be told, so a job whose disk was there paused, and compared its whole tree after
	monitor, mountinfo = manual_monitor
	calls, result = counted_signatures
	good, bad = monitor.register(str(tmp_path), 'sig'), monitor.register(str(tmp_path), 'another')
	monitor.check_changed()
	assert good.is_set() and not bad.is_set() and len(calls) == 2
	result['value'] = []
	monitor.mountinfo_path = str(tmp_path / 'no_mountinfo')
	monitor.check_changed(recheck_failed=True)
	assert good.is_set() and not bad.is_set() and len(calls) == 2
	# and the next pass that can read it looks again
	result['value'] = ['another']
	monitor.mountinfo_path = mountinfo
	monitor.check_changed(recheck_failed=True)
	assert good.is_set() and bad.is_set() and len(calls) == 3


@pytest.mark.unit
def test_unsigned_pair_sets_flag_without_running_commands(monkeypatch, poll_fast, tmp_path):
	def fail(path):
		raise AssertionError('unsigned pairs must not run lsblk')
	monkeypatch.setattr(rv, 'get_fs_signatures', fail)
	monitor = rv.fs_signature_monitor()
	flag = monitor.register(str(tmp_path), 'N/A')
	wait_until(flag.is_set, timeout=2, message='unsigned flag never set')
	monitor.unregister(str(tmp_path), 'N/A', flag)
	assert not monitor.flags


@pytest.mark.privileged
@pytest.mark.skipif(os.geteuid() != 0 and os.environ.get('REVERB_PRIVILEGED') != '1', reason='requires root or REVERB_PRIVILEGED=1')
def test_real_mount_and_umount_toggle_flag(poll_fast, tmp_path):
	target = tmp_path / 'mnt'
	target.mkdir()
	# the mount table gives the tmpfs source name and lsblk cannot resolve it, so it is the signature
	signature = f'reverb_probe_{os.getpid()}'
	monitor = rv.fs_signature_monitor()
	flag = monitor.register(str(target), signature)
	assert monitor.thread is not None
	wait_until(lambda: monitor.states.get((str(target), signature)) is False, timeout=5, message='initial check did not run')
	assert not flag.is_set()
	subprocess.check_call(['mount', '-t', 'tmpfs', signature, str(target)])
	try:
		wait_until(flag.is_set, timeout=5, message='mount not noticed')
	finally:
		subprocess.check_call(['umount', str(target)])
	wait_until(lambda: not flag.is_set(), timeout=5, message='umount not noticed')


@pytest.mark.process
def test_daemon_keeps_no_child_processes(job, run_reverberator):
	seed_monitor(job, {'a.txt': 'hello'})
	write_rule(job)
	proc = run_reverberator(job.rule_path)
	wait_for_committed_count(job, 1, timeout=10)

	def children():
		found = []
		for tid in os.listdir(f'/proc/{proc.pid}/task'):
			with open(f'/proc/{proc.pid}/task/{tid}/children', encoding='utf-8') as f:
				found.extend(f.read().split())
		return found
	assert children() == []


@pytest.mark.unit
def test_the_monitor_returns_from_its_wait_once_a_recheck_and_at_once_for_a_mount_change_and_an_invalidate(tmp_path, monkeypatch, counted_signatures):
	# FAILS on 0.56.4: an idle monitor's poll() returns every POLL_WAIT_SECONDS, 3 s as the daemon runs, for a look due once in FS_RECHECK_SECONDS, 60. With nothing changed poll() returns once a recheck, here 0.4 s
	# after the one before, not every 0.05 s. Then, with the next recheck an hour off, a change of the mount table (a pipe stands in for it in the poll, reached) and an invalidate() are each heard at once
	calls, _ = counted_signatures
	monkeypatch.setattr(rv, 'POLL_WAIT_SECONDS', 0.05)
	monkeypatch.setattr(rv, 'FS_RECHECK_SECONDS', 0.4)
	mountinfo, returns = str(tmp_path / 'mountinfo'), []
	write_mountinfo(mountinfo)
	changed_r, changed_w = os.pipe()
	class Poll:
		def __init__(self):
			self.poller = real_poll()
		def register(self, fd, mask):
			# the mount table's own descriptor is the one polled for POLLPRI
			self.poller.register(*((changed_r, select.POLLIN) if mask == select.POLLPRI else (fd, mask)))
		def poll(self, timeout=None):
			ready = self.poller.poll(timeout)
			if (changed_r, select.POLLIN) in ready:
				os.read(changed_r, 1)
			returns.append((time.monotonic(), [fd for fd, _ in ready]))
			return ready
	real_poll = select.poll
	monkeypatch.setattr(select, 'poll', Poll)
	monitor = rv.fs_signature_monitor(mountinfo_path=mountinfo)
	try:
		flag = monitor.register(str(tmp_path), 'sig')
		def rechecks():
			return [at for at, ready in returns if not ready]
		wait_until(lambda: len(rechecks()) >= 4, timeout=10, message='no recheck')
		gaps = [later - earlier for earlier, later in zip(rechecks(), rechecks()[1:])]
		assert min(gaps) >= 0.4, gaps
		monkeypatch.setattr(rv, 'FS_RECHECK_SECONDS', 3600)
		# the wait under way ends once more
		time.sleep(1)
		assert flag.is_set() and len(calls) == 1
		write_mountinfo(mountinfo, f'41 22 8:33 / {os.path.realpath(tmp_path)} rw - xfs /dev/sdc1 rw\n')
		os.write(changed_w, b'x')
		wait_until(lambda: len(calls) == 2, timeout=5, message='the mount change was not heard')
		assert [changed_r] in [ready for _, ready in returns]
		monitor.invalidate(str(tmp_path), 'sig')
		wait_until(lambda: len(calls) == 3 and flag.is_set(), timeout=5, message='the invalidate was not heard')
	finally:
		stop_fs_signature_monitor(monitor)
		os.close(changed_r)
		os.close(changed_w)


@pytest.mark.unit
def test_a_pass_that_outlasts_the_time_to_the_recheck_is_followed_by_it(tmp_path, monkeypatch, counted_signatures):
	# FAILS where the wait is the time left to the recheck with no floor of 0: a pass that outlasts it hands poll() a negative time, which waits for ever, and a pair that failed is not asked again until a mount
	# changes. The pass a wake() starts before the recheck is due takes twice FS_RECHECK_SECONDS (a stand-in around check_changed(), as an lsblk that spins a disk up can): the recheck comes by itself
	monkeypatch.setattr(rv, 'FS_RECHECK_SECONDS', 0.5)
	mountinfo = str(tmp_path / 'mountinfo')
	write_mountinfo(mountinfo)
	# [(whether the pass took long, whether it asked the failed pairs again)]
	passes, slow = [], []
	real = rv.fs_signature_monitor.check_changed
	def check_changed(monitor, recheck_failed=False):
		long = bool(slow) and not recheck_failed
		if long:
			slow.clear()
			time.sleep(1)
		real(monitor, recheck_failed)
		passes.append((long, recheck_failed))
	monkeypatch.setattr(rv.fs_signature_monitor, 'check_changed', check_changed)
	monitor = rv.fs_signature_monitor(mountinfo_path=mountinfo)
	try:
		monitor.register(str(tmp_path), 'sig')
		# the second recheck: what register() woke is done with
		wait_until(lambda: sum(again for _, again in passes) >= 2, timeout=5, message='no recheck')
		slow.append(True)
		# once, as a byte left in the pipe would end the next wait by itself: just after a recheck, so the pass it starts is before the next one
		monitor.wake()
		wait_until(lambda: (True, False) in passes, timeout=5, message='no pass before a recheck')
		at = passes.index((True, False))
		wait_until(lambda: len(passes) > at + 1, timeout=5, message='the monitor waits for ever')
		assert passes[at + 1] == (False, True), passes
	finally:
		stop_fs_signature_monitor(monitor)


@pytest.mark.unit
@pytest.mark.parametrize('at', ['pool_state', 'check_fs_signature'])
def test_an_error_at_one_jobs_path_ends_no_look_at_the_others(manual_monitor, counted_signatures, tmp_path, monkeypatch, at):
	# fails on 0.56.6 (the pass ends at the first path, so the second job's disk is never found to be there, and it waits for good): the look at one job's path meets an error that nobody
	# expected, at each pass. It is said once, and its job's wait says it; the others get their look, and so does it once the error is over. A look that raises later leaves its flag set:
	# one that cleared it would pause a job whose disk is there
	monitor, mountinfo = manual_monitor
	bad, good = str(tmp_path / 'bad'), str(tmp_path / 'good')
	os.mkdir(bad)
	real, failing = getattr(rv, at), [True]
	def look(path, *args, **kwargs):
		if failing and path == bad:
			raise ValueError('embedded null byte')
		return real(path, *args, **kwargs)
	monkeypatch.setattr(rv, at, look)
	flags = [monitor.register(path, 'sig') for path in (bad, good)]
	def passes():
		for _ in range(3):
			try:
				monitor.check_changed()
			except ValueError:
				pass
	lines = []
	monkeypatch.setattr(rv, 'watcherTeeLogToTl', lambda path, message, **kwargs: lines.append((path, message)))
	def said() -> list:
		new = [message.partition(f'{path}: ')[2] for path, message in lines if 'cannot be looked at' in message]
		lines.clear()
		return new
	error = 'its disk cannot be looked at: ValueError: embedded null byte'
	passes()
	assert [flag.is_set() for flag in flags] == [False, True] and said() == [error]
	# the wait looks at the path too, so it is asked once the error is over, before the monitor's next pass
	failing.clear()
	control = rv.JobControl('j')
	control.start_attempt()
	waiting = threading.Thread(target=rv.wait_for_path, args=(control, flags[0], bad, rv.MONITORED_NOT_READY), daemon=True)
	waiting.start()
	try:
		wait_until(lambda: [why for _, _, why, _ in control._waits] == [error], message='the wait does not say the error')
	finally:
		control.fail('test done')
		waiting.join(timeout=10)
	monitor.check_changed()
	assert [flag.is_set() for flag in flags] == [True, True] and flags[0].look_error is None
	if at == 'pool_state':
		# it raises and then works with nothing mounted meanwhile, so the signature is not asked again: the error still goes from the flag
		failing.append(True)
		passes()
		assert flags[0].look_error == error and said() == [error]
		failing.clear()
		passes()
		assert flags[0].look_error is None
	# a mount at the path, so it is looked at again, and the look raises
	failing.append(True)
	write_mountinfo(mountinfo, f'30 22 0:30 / {bad} rw - tmpfs t rw\n')
	passes()
	assert flags[0].is_set() and flags[0].look_error == error and said() == [error]


@pytest.mark.unit
def test_a_mount_table_of_escaped_names_is_read_as_fast_as_another():
	# fails on 0.56.6 (some 70 times the seconds): 300 mount points of 975 spaces, each of which the kernel writes in four bytes, against 300 of as many letters; the machine's whole table is read at each look
	def seconds(name):
		table = b''.join(b'%d 22 0:40 / /srv/%d%s rw - tmpfs t rw\n' % (number, number, name) for number in range(100, 400))
		took = []
		for _ in range(5):
			began = time.perf_counter()
			parsed = rv.parse_mount_table(table)
			took.append(time.perf_counter() - began)
		return min(took), parsed
	(spaces, parsed), (letters, _) = seconds(b'\\040' * 975), seconds(b'abcd' * 975)
	assert parsed[0][0] == '/srv/100' + ' ' * 975 and spaces < 30 * letters, (spaces, letters)
	# the backslash is read last: what the kernel wrote for a name that holds an escape's own letters
	assert rv.parse_mount_table(b'40 22 0:40 / /srv/a\\134040b\\011\\012 rw - tmpfs t rw\n')[0][0] == '/srv/a\\040b\t\n'
