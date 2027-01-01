'''
The kernel's limits on inotify: what the watcher does where one is met. They are files of the test's own (conftest.py's inotify_limits()), and the kernel that holds to them is a stand-in: no test writes the host's.
'''
import errno
import os
import threading
import time

import pytest

import reverberator as rv
from tests.harness import seed_monitor, wait_until

FLAGS = rv.inotify_simple.flags


class Kernel:
	'''The watches that a user's programs hold, and its refusal of one more: by the limit file's number, asked at each.'''
	def __init__(self, limits, others=0):
		self.limits, self.watches, self.others, self.asked, self.lock = limits, {}, others, [], threading.Lock()

	def met(self):
		with self.lock:
			return len(self.watches) + self.others >= self.limits.now('max_user_watches')

	def add_watch(self, instance, path):
		with self.lock:
			self.asked.append(path.rstrip('/'))
			key = (instance, path.rstrip('/'))
			if key not in self.watches:
				if len(self.watches) + self.others >= self.limits.now('max_user_watches'):
					raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), path)
				self.watches[key] = len(self.watches) + 1
			return self.watches[key]


class Instance:
	def __init__(self, kernel, refused=lambda: None):
		self.kernel, self.refused = kernel, refused

	def add_watch(self, path, mask):
		try:
			return self.kernel.add_watch(self, path)
		except OSError:
			self.refused()
			raise


@pytest.fixture
def said(monkeypatch):
	'''The lines of the log, each as (the logger's method, its text).'''
	lines = []
	class Logger:
		noLog = True
		def __getattr__(self, name):
			return lambda text, *args, **kwargs: lines.append((name, text))
	monkeypatch.setattr(rv, 'tl', Logger())
	return lines


def read_only(monkeypatch, asked=None):
	'''The limits can be read and not written, as in a container.'''
	def guarded(path, mode='r', *args, **kwargs):
		if str(path).startswith(rv.INOTIFY_LIMITS_PATH) and mode != 'r':
			if asked is not None:
				asked.append(path)
			raise OSError(errno.EROFS, os.strerror(errno.EROFS), path)
		return open(path, mode, *args, **kwargs)
	monkeypatch.setattr(rv, 'open', guarded, raising=False)


@pytest.mark.unit
def test_no_test_and_no_daemon_of_one_goes_by_the_hosts_limits(process_env, tmp_path):
	assert rv.INOTIFY_LIMITS_PATH == process_env['REVERB_TEST_INOTIFY_LIMITS'] == str(tmp_path / 'inotify_limits')


@pytest.mark.unit
def test_four_jobs_that_meet_a_limit_at_once_double_it_once(tmp_path, monkeypatch, inotify_limits, said):
	# FAILS on 0.56.11: the daemon counted its own watches alone, so with another program's beside them the folders stayed without one for good
	inotify_limits(max_user_watches=64)
	kernel, met = Kernel(inotify_limits, others=60), threading.Barrier(4)
	monkeypatch.setattr(rv, 'inotify_limit_met', kernel.met)
	jobs = []
	for number in range(4):
		root = tmp_path / f'm{number}'
		for name in range(9):
			(root / str(name)).mkdir(parents=True)
		# each is refused at the old limit before any of them goes on
		first = iter([met])
		jobs.append((str(root), Instance(kernel, lambda first=first: next(first, None) and met.wait(20)), {}, set()))
	threads = [threading.Thread(target=rv.initializeFolderWatchers, args=(instance, root, watched, FLAGS.CREATE), kwargs=dict(unwatched=unwatched, job_name='j')) for root, instance, watched, unwatched in jobs]
	for thread in threads:
		thread.start()
	for thread in threads:
		thread.join(30)
	assert inotify_limits.now('max_user_watches') == 128
	assert [(len(watched), unwatched) for _, _, watched, unwatched in jobs] == [(10, set())] * 4
	assert [text for _, text in said if 'max_user_watches' in text] == ['Raised fs.inotify.max_user_watches to 128, as it was met']


@pytest.mark.unit
def test_a_limit_met_again_right_after_it_was_raised_is_left_for_the_next_walk(tmp_path, monkeypatch, inotify_limits, said):
	for name in range(20):
		(tmp_path / 'm' / str(name)).mkdir(parents=True)
	inotify_limits(max_user_watches=8)
	kernel, watched, unwatched = Kernel(inotify_limits, others=70), {}, set()
	monkeypatch.setattr(rv, 'inotify_limit_met', kernel.met)
	root, instance = str(tmp_path / 'm'), Instance(kernel)
	for limit in (16, 32, 64):
		assert rv.initializeFolderWatchers(instance, root, watched, FLAGS.CREATE, unwatched=unwatched, job_name='j', quiet=frozenset(unwatched)) == -1
		assert inotify_limits.now('max_user_watches') == limit and unwatched == {root}
	assert rv.initializeFolderWatchers(instance, root, watched, FLAGS.CREATE, unwatched=unwatched, job_name='j', quiet=frozenset(unwatched)) != -1
	assert inotify_limits.now('max_user_watches') == 128 and not unwatched and len(watched) == 21
	assert len([text for _, text in said if 'NOT BACKED UP' in text]) == 1


@pytest.mark.unit
def test_a_hundred_thousand_folders_over_a_limit_that_cannot_be_raised(tmp_path, monkeypatch, inotify_limits, said):
	# FAILS on 0.56.11: an ERROR line for each folder
	inotify_limits(max_user_watches=5)
	root, count, written = str(tmp_path), 100_000, []
	read_only(monkeypatch, written)
	monkeypatch.setattr(rv, 'iter_tree_entries', lambda *args, **kwargs: ((f'{root}/d{n}/', f'd{n}/', True) for n in range(count)))
	kernel, watched, unwatched = Kernel(inotify_limits), {}, set()
	monkeypatch.setattr(rv, 'inotify_limit_met', kernel.met)
	assert rv.initializeFolderWatchers(Instance(kernel), root, watched, FLAGS.CREATE, unwatched=unwatched, job_name='j') != -1
	assert len(watched) == 5 and len(unwatched) == count - 4 and len(written) == 1
	# each is asked for once
	assert len(kernel.asked) == count + 1
	command, folders = [text for name, text in said if name == 'teeerror']
	assert command.startswith('The limit fs.inotify.max_user_watches of this host is met and cannot be raised from here ([Errno 30]') and command.endswith('as root on the host, sysctl -w fs.inotify.max_user_watches=10')
	assert folders.startswith(f'reverberator job j NOT BACKED UP: what changes in 99,996 folders of {root} and all under them, the first {root}/d4: ') and 'Each backup tries them again' in folders
	assert not [text for _, text in said if 'Failed to add watch' in text]
	# a job beside it, or its next walk of what is new, says how many again, and not the command
	rv.initializeFolderWatchers(Instance(kernel), root, {}, FLAGS.CREATE, unwatched=set(), job_name='k')
	assert [text.split(':')[0] for name, text in said if name == 'teeerror'][2:] == ['reverberator job k NOT BACKED UP']


def failed_watch(job, monkeypatch, refusals):
	'''watchFolder() where the first of its inotify instances fail with the errors of refusals: (its result, the job's failure).'''
	real, control = rv.inotify_simple.INotify, rv.JobControl(job.job_name)
	def instance():
		if refusals:
			code = refusals.pop(0)
			raise OSError(code, os.strerror(code))
		control.running.clear()
		return real()
	monkeypatch.setattr(rv.inotify_simple, 'INotify', instance)
	control.start_attempt()
	return rv.watchFolder(job.monitor, rv.ChangeEventQueue(job.monitor), threading.Lock(), threading.Event(), job=control), control.failure


@pytest.mark.inotify
@pytest.mark.parametrize('limit', ['raised', 'raised_by_another', 'not_raised'])
def test_no_more_inotify_instances(job, monkeypatch, inotify_limits, said, limit):
	# FAILS on 0.56.11: the attempt failed with the kernel's words alone
	inotify_limits(max_user_instances=128)
	if limit == 'not_raised':
		read_only(monkeypatch)
	result, failure = failed_watch(job, monkeypatch, [errno.EMFILE] * {'raised': 2, 'raised_by_another': 1, 'not_raised': 2}[limit])
	assert inotify_limits.now('max_user_instances') == (256 if limit == 'raised' else 128)
	if limit != 'not_raised':
		assert result == rv.WATCH_RESULT_OK and failure is None
	else:
		assert result == rv.WATCH_RESULT_INIT_FAILED
		assert failure.reason == f'{job.monitor} cannot be watched: [Errno 24] Too many open files (fs.inotify.max_user_instances is met, or this process has as many files open as it may)'


@pytest.mark.inotify
def test_an_overflow_raises_the_queues_limit_and_the_tree_is_watched_afresh(job, poll_fast, monkeypatch, inotify_limits):
	inotify_limits(max_queued_events=16)
	seed_monitor(job, {'d/a.txt': 'a'})
	made, real_read = [], rv.inotify_simple.INotify.read
	def read(inotify, *args, **kwargs):
		if inotify not in made:
			made.append(inotify)
			if len(made) == 1:
				return [rv.inotify_simple.Event(-1, FLAGS.Q_OVERFLOW, 0, '')]
		return real_read(inotify, *args, **kwargs)
	monkeypatch.setattr(rv.inotify_simple.INotify, 'read', read)
	# raised under the lock that keeps a second job from writing a lower number over it
	locked, real_raise = [], rv.raise_inotify_limit
	monkeypatch.setattr(rv, 'raise_inotify_limit', lambda name: locked.append(rv.INOTIFY_LIMIT_LOCK.locked()) or real_raise(name))
	queue, lock, ready, control = rv.ChangeEventQueue(job.monitor), threading.Lock(), threading.Event(), rv.JobControl(job.job_name)
	ready.set()
	control.start_attempt()
	thread = threading.Thread(target=rv.watcher, args=(ready, job.monitor, queue, lock, threading.Event(), 0, 60), kwargs=dict(job=control), daemon=True)
	thread.start()
	try:
		wait_until(lambda: len(made) == 2, message='the tree was not watched again')
		assert inotify_limits.now('max_queued_events') == 32 and locked == [True]
		with lock:
			assert queue.full_scan_requested
	finally:
		control.fail('over')
		thread.join(10)
	assert not thread.is_alive()


@pytest.mark.inotify
@pytest.mark.parametrize('refusal, writable, number', [(errno.ENOSPC, False, '16'), (errno.ENOSPC, True, '<twice what it is>'), (errno.EACCES, False, None)],
	ids=['at_the_limit', 'refused_though_the_limit_was_raised', 'refused_for_another_reason'])
def test_the_monitored_folders_own_watch_refused_fails_the_attempt_with_the_command_and_no_line_on_folders(job, monkeypatch, inotify_limits, said, refusal, writable, number):
	inotify_limits(max_user_watches=8)
	if not writable:
		read_only(monkeypatch)
	def add_watch(inotify, path, mask):
		raise OSError(refusal, os.strerror(refusal), path)
	monkeypatch.setattr(rv.inotify_simple.INotify, 'add_watch', add_watch)
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	assert rv.watchFolder(job.monitor, rv.ChangeEventQueue(job.monitor), threading.Lock(), threading.Event(), job=control) == rv.WATCH_RESULT_INIT_FAILED
	if number is None:
		# the watcher's own line says it, and the attempt fails as it does for any watcher that ended
		assert control.failure is None
	else:
		assert control.failure.reason == f'{job.monitor} cannot be watched: fs.inotify.max_user_watches of this host is met (as root on the host: sysctl -w fs.inotify.max_user_watches={number})'
	assert not [text for _, text in said if 'NOT BACKED UP' in text]


@pytest.mark.inotify
def test_new_folders_without_a_watch_are_said_in_one_line_at_the_next_take(job, poll_fast, monkeypatch, inotify_limits):
	# 300 folders made one after the other and read in several reads, one made in a folder that is new since the last take, one renamed and a tree moved in from outside: each meets the limit in a walk of its
	# own, and one line at the take says them all, each once: those that the take's retry could not watch either, none that went, was renamed or got its watch since
	seed_monitor(job, {'a.txt': 'a'})
	inotify_limits(max_user_watches=1)
	read_only(monkeypatch)
	said, asked, real_add, lifted = [], [], rv.inotify_simple.INotify.add_watch, threading.Event()
	monkeypatch.setattr(rv, 'inotify_limit_met', lambda: True)
	monkeypatch.setattr(rv, 'job_log', lambda job_name, text: said.append(text))
	def add_watch(inotify, path, mask):
		asked.append(path.rstrip('/'))
		name = os.path.basename(path.rstrip('/'))
		if name.startswith('x') or name == 'a-once' and not lifted.is_set():
			raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), path)
		return real_add(inotify, path, mask)
	monkeypatch.setattr(rv.inotify_simple.INotify, 'add_watch', add_watch)
	outside = os.path.join(job.root, 'outside')
	os.makedirs(os.path.join(outside, 'sub'))
	queue, lock, control = rv.ChangeEventQueue(job.monitor), threading.Lock(), rv.JobControl(job.job_name)
	control.start_attempt()
	watching = threading.Event()
	thread = threading.Thread(target=rv.watchFolder, args=(job.monitor, queue, lock, threading.Event()), kwargs=dict(job=control, watching=watching), daemon=True)
	thread.start()
	def at(*rel):
		return os.path.join(job.monitor, *rel)
	def queued(rel, event='create'):
		def seen():
			with lock:
				return any(e.event == event and e.path.rstrip('/') == at(rel) for e in queue)
		wait_until(seen, message=f'{rel} was not read')
	try:
		# the start's walk is over: the folders made now are met by their events alone
		assert watching.wait(30)
		for part in range(3):
			for number in range(100):
				os.mkdir(at(f'x{part}-{number}'))
			queued(f'x{part}-99')
		os.mkdir(at('n'))
		queued('n')
		os.mkdir(at('n', 'x-in-new'))
		wait_until(lambda: at('n', 'x-in-new') in asked, message='the folder in the new one was not walked')
		os.rename(at('x0-0'), at('x-renamed'))
		queued('x-renamed', 'move')
		os.rename(outside, at('x-tree'))
		queued('x-tree')
		# one that went before the take is none that is not backed up
		os.mkdir(at('x-gone'))
		queued('x-gone')
		os.rmdir(at('x-gone'))
		queued('x-gone', 'delete')
		# one made again under its name is one folder
		os.mkdir(at('x-again'))
		queued('x-again')
		os.rmdir(at('x-again'))
		queued('x-again', 'delete')
		os.mkdir(at('x-again'))
		wait_until(lambda: asked.count(at('x-again')) == 2, message='the folder made again was not walked')
		# one that had no watch when it was met gets one at the take, by its retry, as its limit is met no more
		os.mkdir(at('a-once'))
		queued('a-once')
		lifted.set()
		assert said == []
		with lock:
			queue.take()
		wait_until(lambda: said, message='no line')
		# one refused since and gone again: no line at its take, and said once: the takes that follow say nothing of them
		os.mkdir(at('x-late'))
		queued('x-late')
		os.rmdir(at('x-late'))
		queued('x-late', 'delete')
		for _ in range(2):
			with lock:
				queue.take()
			time.sleep(0.3)
	finally:
		control.fail('over')
		thread.join(10)
	assert len(said) == 1 and said[0].startswith(f'NOT BACKED UP: what changes in 303 folders of {job.monitor} and all under them, the first {at("n", "x-in-new")}: '), said


@pytest.mark.unit
def test_a_tests_undo_keeps_the_suites_isolation(monkeypatch, tmp_path):
	# a test's monkeypatch.undo() must not drop conftest's state folder or the limits' (it once sent a test's prune
	# lock into the live daemon's /run/reverberator)
	monkeypatch.setenv('REVERB_TEST_UNDONE', '1')
	monkeypatch.undo()
	assert os.environ['REVERB_STATE_DIR'] == str(tmp_path / 'state')
	assert rv.INOTIFY_LIMITS_PATH == str(tmp_path / 'inotify_limits')


@pytest.mark.unit
def test_a_folder_whose_filesystem_answers_no_space_raises_no_limit_and_holds_up_no_other_job(tmp_path, monkeypatch, inotify_limits, said):
	# the limit is far from met. FAILS where a filesystem's own ENOSPC for a look at a folder is taken for the kernel's word on its limit, or where such a look is made while the lock of all jobs is held
	(tmp_path / 'm' / 'share').mkdir(parents=True)
	inotify_limits(max_user_watches=64)
	locked, watched, unwatched, failure = [], {}, set(), []
	kernel = Kernel(inotify_limits)
	class Share(Instance):
		def add_watch(self, path, mask):
			locked.append(rv.INOTIFY_LIMIT_LOCK.locked())
			if path.endswith('/share'):
				raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), path)
			return super().add_watch(path, mask)
	monkeypatch.setattr(rv, 'inotify_limit_met', kernel.met)
	assert rv.initializeFolderWatchers(Share(kernel), str(tmp_path / 'm'), watched, FLAGS.CREATE, unwatched=unwatched, failure=failure, job_name='j') != -1
	assert inotify_limits.now('max_user_watches') == 64 and unwatched == {str(tmp_path / 'm' / 'share')} and failure == [errno.EIO] and not any(locked)
	assert not [text for _, text in said if 'NOT BACKED UP' in text]
