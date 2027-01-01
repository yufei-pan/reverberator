'''
When the watcher signals a backup: once the tree has been quiet for the Minimum snapshot interval, or, while it never is, once a change has waited for the
Maximum one. The clock is the test's, so an interval of a day passes in no time: each read is a script's (scripted_watch()), with the seconds it takes.
'''
import random
import threading
import time

import pytest

import reverberator as rv
from tests.harness import running_job, run_backup, scripted_watch, seed_monitor, wait_until
from tests.test_verify_replay import start_backuper, stop_backuper

pytestmark = pytest.mark.unit

DAY = 86400
flags = rv.inotify_simple.flags


class ScriptedClock:
	'''The time module, with a monotonic clock that only the test moves.'''
	def __init__(self):
		self.now = 1000.0
	def monotonic(self):
		return self.now
	def __getattr__(self, name):
		return getattr(time, name)


class Watched:
	'''
	The watcher on job's monitor through a script of reads, each (the seconds it takes, its events), the events a list of (mask, name, cookie) or a callable that
	is given this and returns one. signals: the seconds from the start at which the watcher set the flag. timeouts: the milliseconds each read was given at most.
	'''
	def __init__(self, job, monkeypatch, reads, min_delay=60, max_delay=DAY, **kwargs):
		self.clock = ScriptedClock()
		monkeypatch.setattr(rv, 'time', self.clock)
		watched, start, self.signals, self.timeouts = self, self.clock.now, [], []
		class Flag(threading.Event):
			def set(self):
				watched.signals.append(round(watched.clock.now - start))
				super().set()
		self.flag, self.queue = Flag(), rv.ChangeEventQueue(job.monitor)
		def scripted(seconds, events):
			def read(queue):
				self.clock.now += seconds
				return events(self) if callable(events) else events
			return read
		scripted_watch(monkeypatch, job.monitor, [scripted(*read) for read in reads], flag=self.flag, queue=self.queue, timeouts=self.timeouts,
			min_snapshot_delay_seconds=min_delay, max_shapshot_delay_seconds=max_delay, **kwargs)

	def take(self):
		'''As the backuper takes its batch.'''
		self.queue.take()
		self.flag.clear()


# (Minimum, Maximum snapshot interval) of the random runs below
PAIRS = [(0, 5), (2.5, 40), (3, 3), (60, 60), (60, 600), (100, 30)]
# what happens to the file f at a time of one of those runs: the events the kernel tells
EVENTS = {
	'write': lambda name, cookie: [(flags.MODIFY, name, 0)],
	'skipped': lambda name, cookie: [(flags.MODIFY, 'a.log', 0)],
	'rename': lambda name, cookie: [(flags.MOVED_FROM, name, cookie), (flags.MOVED_TO, name + 'b', cookie)],
	'move out': lambda name, cookie: [(flags.MOVED_FROM, name, cookie)],
	'move to a skipped name': lambda name, cookie: [(flags.MOVED_FROM, name, cookie), (flags.MOVED_TO, 'z.log', cookie)],
}


@pytest.mark.parametrize('seed', range(60))
def test_every_change_is_backed_up_once_and_none_waits_past_the_maximum_delay(job, monkeypatch, seed):
	# a random run of changes, renames, moves out and skipped files, each signal taken at once. A move out that no pair came for is queued long after it came, with its own
	# time, and the maximum delay counts from that
	rnd, (low, high) = random.Random(seed), PAIRS[seed % len(PAIRS)]
	unit, at, schedule = max(low, 1), 0.0, []
	for cookie in range(1, rnd.randint(2, 41)):
		at += rnd.choice([0, 0.01, 0.3 * unit, 0.5 * unit, 0.9 * unit, 1.5 * unit, 5 * unit, 1.1 * high])
		schedule.append((at, rnd.choice(['write', 'write', *EVENTS]), cookie))
	clock, timeouts, takes = ScriptedClock(), [], []
	monkeypatch.setattr(rv, 'time', clock)
	start, waiting = clock.now, list(schedule)
	queue, flag = rv.ChangeEventQueue(job.monitor), threading.Event()
	def read(_):
		if flag.is_set():
			takes.append((clock.now - start, [(event.monotonic_time - start, event.event) for event in queue.take()]))
			flag.clear()
		until = clock.now - start + timeouts[-1] / 1000
		events = []
		if waiting and waiting[0][0] <= until:
			clock.now = max(clock.now, start + waiting[0][0])
			while waiting and start + waiting[0][0] <= clock.now:
				_, what, cookie = waiting.pop(0)
				events += EVENTS[what](f'f{cookie}', cookie)
		else:
			clock.now = start + until
			# a move out still held is its delete by then, and in a batch soon after
			if not waiting and not queue and until > at + max(low, rv.MOVE_PAIR_TIMEOUT_SECONDS) + 10:
				rv.GREEN_LIGHT.clear()
		return events
	scripted_watch(monkeypatch, job.monitor, [read] * 40000, flag=flag, queue=queue, timeouts=timeouts, min_snapshot_delay_seconds=low, max_shapshot_delay_seconds=high,
		skip_list=rv.SkipList(job.monitor, ['*.log']))
	changes = [each for each, what, _ in schedule if what != 'skipped']
	assert not queue and sorted(round(each, 3) for _, batch in takes for each, _ in batch) == [round(each, 3) for each in changes]
	for taken, batch in takes:
		first = min(each for each, _ in batch)
		# a move out waits for its pair, or for the quiet, before it is a delete that can be signalled
		longest = max(high, low, rv.MOVE_PAIR_TIMEOUT_SECONDS) if any(kind == 'delete' for _, kind in batch) else high
		assert taken - first <= longest + 2 * rv.POLL_WAIT_SECONDS, ('late', taken, first, schedule)
		# taken while the tree was not quiet only for the maximum
		assert taken - max(each for each in changes if each <= taken + 0.001) > low or taken - first > high, ('early', taken, first, schedule)


def test_a_change_after_a_long_quiet_time_waits_until_the_tree_is_quiet(job, monkeypatch):
	# nothing for two days, then a copy of three files, a second between them: the version is made whole, a quiet minute after the last
	reads = [(2 * DAY, [])] + [(1, [(flags.CREATE, name, 0)]) for name in 'abc'] + [(59, []), (3, [])]
	watched = Watched(job, monkeypatch, reads)
	assert watched.signals == [2 * DAY + 3 + 59 + 3]
	assert [event.path for event in watched.queue] == [f'{job.monitor}/{name}' for name in 'abc']


def test_a_signal_that_a_running_backup_has_not_met_goes_once_the_tree_is_busy_again(job, monkeypatch):
	# a backup is copying, so nothing takes: a document is saved and the tree is quiet (signalled), then a folder is being copied in. The next version waits until
	# that is done too, and holds it whole
	doc, more = [(flags.MODIFY, 'doc', 0)], [(flags.CREATE, 'f', 0)]
	watched = Watched(job, monkeypatch, [(1, doc), (61, [])] + [(40, more)] * 5 + [(61, [])])
	assert watched.signals == [62, 62 + 5 * 40 + 61]


def test_a_signal_given_anew_under_a_long_backup_is_said_once_until_it_takes(job, monkeypatch):
	# a file written now and then beside a backup that is copying: each quiet time after it gives the signal anew, and the log has the line once. After the take it is said again
	lines = []
	monkeypatch.setattr(rv, 'watcherTeeLogToTl', lambda path, message, **kwargs: lines.append(message))
	write = [(flags.MODIFY, 'log', 0)]
	def take_and_write(watched):
		watched.take()
		return write
	watched = Watched(job, monkeypatch, [(1, write), (61, [])] * 3 + [(40, take_and_write), (61, []), (1, write), (61, [])])
	assert watched.signals == [62, 124, 186, 287, 349]
	assert sum('signaling backuper' in line for line in lines) == 2


def test_the_maximum_delay_counts_from_the_first_change_that_waits(job, monkeypatch):
	# a tree that is never quiet, a change each 40 s: the first came at 40, and the first after the take at 720
	write = [(flags.MODIFY, 'log', 0)]
	def take_and_write(watched):
		watched.take()
		return write
	watched = Watched(job, monkeypatch, [(40, write)] * 17 + [(40, take_and_write)] + [(40, write)] * 17, max_delay=600)
	assert watched.signals == [40 + 640, 720 + 640]


def test_the_maximum_delay_is_asked_at_a_read_that_brings_nothing_too(job, monkeypatch):
	# changes from the first second on, the last of them right before the maximum: the backup is due at the maximum, not a quiet minute after that change
	write = [(flags.MODIFY, 'log', 0)]
	watched = Watched(job, monkeypatch, [(1, write)] + [(40, write)] * 14 + [(30, write)] + [(3, [])] * 25, max_delay=600)
	assert watched.signals == [603]


SKIPPED = {
	'written': [(flags.MODIFY, 'a.log', 0)],
	'made and removed': [(flags.CREATE, 'b.log', 0), (flags.MODIFY, 'b.log', 0), (flags.ATTRIB, 'b.log', 0), (flags.DELETE, 'b.log', 0)],
	'saved by a rename': [(flags.CREATE, 'new.log', 0), (flags.MOVED_FROM, 'new.log', 5), (flags.MOVED_TO, 'a.log', 5)],
	'a folder': [(flags.CREATE | flags.ISDIR, 'build', 0), (flags.DELETE | flags.ISDIR, 'build', 0)],
}


@pytest.mark.parametrize('events', SKIPPED.values(), ids=SKIPPED)
def test_what_the_skip_list_leaves_out_holds_no_backup_back(job, monkeypatch, events):
	# something skipped changes each second; a document is saved at 10: its backup is due a minute later, as if nothing else had happened
	watched = Watched(job, monkeypatch, [(1, events)] * 9 + [(1, [(flags.MODIFY, 'doc', 0)])] + [(1, events)] * 70, skip_list=rv.SkipList(job.monitor, ['*.log', 'build/']))
	assert watched.signals == [10 + 61]
	assert [event.path for event in watched.queue] == [f'{job.monitor}/doc']


def test_a_read_that_brings_another_change_too_starts_the_quiet_time_anew(job, monkeypatch):
	log, doc = [(flags.MODIFY, 'a.log', 0)], [(flags.MODIFY, 'doc', 0)]
	watched = Watched(job, monkeypatch, [(1, doc)] + [(1, log)] * 49 + [(1, log + doc + log)] + [(1, log)] * 70, skip_list=rv.SkipList(job.monitor, ['*.log']))
	assert watched.signals == [51 + 61]


def test_a_move_out_is_a_delete_once_only_skipped_files_change(job, monkeypatch):
	# its pair would have come right behind it: the read after it took all that the kernel held
	watched = Watched(job, monkeypatch, [(1, [(flags.MOVED_FROM, 'old', 7)])] + [(1, [(flags.MODIFY, 'a.log', 0)])] * 70, skip_list=rv.SkipList(job.monitor, ['*.log']))
	assert watched.signals == [1 + 61]
	assert [(event.event, event.path) for event in watched.queue] == [('delete', f'{job.monitor}/old')]


def test_a_move_to_a_skipped_name_is_the_change_it_is(job, monkeypatch):
	# the move-out read before it is held until this read: a delete, whose quiet time begins here
	log = [(flags.MODIFY, 'a.log', 0)]
	watched = Watched(job, monkeypatch, [(1, [(flags.MOVED_FROM, 'doc', 7)]), (1, [(flags.MOVED_TO, 'doc.log', 7)])] + [(1, log)] * 70, skip_list=rv.SkipList(job.monitor, ['*.log']))
	assert watched.signals == [2 + 61]
	assert [(event.event, event.path) for event in watched.queue] == [('delete', f'{job.monitor}/doc')]


def test_a_full_scan_waits_since_the_first_event_it_covers():
	event = lambda at, kind: rv.ChangeEvent(at, False, kind, '/m/x', None)
	queue = rv.ChangeEventQueue('/m')
	assert queue.waiting_since is None
	for each in (event(5.0, 'modify'), event(6.0, 'modify'), event(7.0, 'full_scan'), event(8.0, 'modify')):
		queue.append(each)
		assert queue.waiting_since == 5.0
	queue.take()
	assert queue.waiting_since is None
	queue.append(event(9.0, 'full_scan'))
	assert queue.waiting_since == 9.0


def test_the_maximum_delay_counts_anew_at_a_start_and_once_a_lost_root_is_back(job, monkeypatch):
	# what an attempt that failed left waiting, or a folder whose disk went, is older than any maximum soon: the folder watched now is compared whole, once it is quiet
	queue, lock, ready = rv.ChangeEventQueue(job.monitor), threading.Lock(), threading.Event()
	ready.set()
	queue.append(rv.ChangeEvent(1.0, False, 'modify', f'{job.monitor}/x', None))
	seen = []
	def watch(**kwargs):
		seen.append(queue.waiting_since)
		queue.append(rv.ChangeEvent(10.0 * len(seen), True, 'self_destruct' if len(seen) == 1 else 'full_scan', job.monitor, None))
		if len(seen) < 4:
			return [rv.WATCH_RESULT_SELF_DESTRUCT, rv.WATCH_RESULT_OVERFLOW, rv.WATCH_RESULT_ROOT_REPLACED][len(seen) - 1]
		rv.GREEN_LIGHT.clear()
	monkeypatch.setattr(rv, 'watchFolder', watch)
	rv.watcher(ready, job.monitor, queue, lock, threading.Event(), 60, DAY, job=running_job())
	# at the start, and after the disk that went: none; after the overflow, whose full scan covers what waited before it: that; after the folder that was replaced: none
	assert seen == [None, None, 20.0, None]


def test_a_watcher_with_nothing_to_wait_for_looks_no_more_often_for_a_short_interval(job, monkeypatch):
	# a Minimum snapshot interval of 0, or none: the reads with a short timeout are those while an event or a move-out waits, not those of an idle job, nor
	# those while its backup, signalled, still copies
	def take(watched):
		watched.take()
		return []
	poll, short = rv.POLL_WAIT_SECONDS * 1000, 0.01
	reads = [(1, []), (1, [(flags.MODIFY, 'doc', 0)]), (1, []), (1, []), (1, take), (1, [(flags.MOVED_FROM, 'doc', 7)]), (1, []), (1, [])]
	watched = Watched(job, monkeypatch, reads, min_delay=0)
	assert watched.signals == [3, 7]
	# idle twice, then the event waits until the read at 3, the backup copies until it takes at 5, and is idle; the move-out waits until the read at 7
	assert watched.timeouts == [poll, poll, short, poll, poll, poll, short, poll, poll]


def test_a_signal_from_before_a_start_takes_nothing_that_changes_during_its_comparison(job, poll_fast, monkeypatch):
	# the watcher signalled for what waited before the start's take, as during a failed attempt; a file is being written as the start compares the tree
	seed_monitor(job, {'a': 'a'})
	run_backup(job)
	event = lambda name: rv.ChangeEvent(time.monotonic(), False, 'modify', f'{job.monitor}/{name}', None)
	queue, flags_seen = rv.ChangeEventQueue(job.monitor), []
	real_scan, real_backup = rv.get_vault_info, rv.do_backup
	def scan(*args, **kwargs):
		with lock:
			queue.append(event('a'))
		flag.set()
		return real_scan(*args, **kwargs)
	def back_up(*args, **kwargs):
		with lock:
			queue.append(event('half'))
		done = real_backup(*args, **kwargs)
		flags_seen.append(flag.is_set())
		return done
	monkeypatch.setattr(rv, 'do_backup', back_up)
	ready = threading.Event()
	monkeypatch.setattr(rv, 'get_vault_info', lambda *args, **kwargs: (ready.wait(10), scan(*args, **kwargs))[1])
	thread, lock, flag = start_backuper(job, queue)
	ready.set()
	try:
		wait_until(lambda: flags_seen, message='the start compared nothing')
		time.sleep(0.5)
		assert flags_seen == [False] and [each.path for each in queue] == [f'{job.monitor}/half']
	finally:
		stop_backuper(thread)
