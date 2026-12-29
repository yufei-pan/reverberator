import datetime
import random
import time
import pytest
import reverberator as rv

pytestmark = pytest.mark.unit


def _ev(t, event, path, is_dir=False, moved_from=None):
	return rv.ChangeEvent(float(t), is_dir, event, path, moved_from)


def test_queue_keeps_order_across_packed_blocks(monkeypatch):
	monkeypatch.setattr(rv, 'QUEUE_BLOCK_EVENTS', 3)
	events = [_ev(t, 'create', f'/m/f{t}') for t in range(10)]
	queue = rv.ChangeEventQueue('/m')
	for event in events:
		queue.append(event)
	assert len(queue) == 10 and list(queue) == events and list(reversed(queue)) == events[::-1]
	taken = queue.take()
	assert (len(queue), list(taken)) == (0, events)
	queue.append(_ev(20, 'modify', '/m/late'))
	assert list(queue) == [_ev(20, 'modify', '/m/late')]


def test_queue_compacts_as_it_grows(monkeypatch):
	monkeypatch.setattr(rv, 'QUEUE_BLOCK_EVENTS', 64)
	monkeypatch.setattr(rv, 'QUEUE_COMPACT_EVENTS', 100)
	queue = rv.ChangeEventQueue('/m')
	for t in range(1000):
		queue.append(_ev(t, 'modify', f'/m/log{t % 2}'))
	# each compaction leaves the last modify of each log, and the next waits for the queue to double
	assert len(queue) < 200
	queue.compact()
	assert [(e.monotonic_time, e.path) for e in queue] == [(998.0, '/m/log0'), (999.0, '/m/log1')]


def _converted(events):
	# entries made from the same event record the same time: compare that event's time, not when it was converted
	base = datetime.datetime.now() - datetime.timedelta(seconds=time.monotonic())
	return [(path, values.event, values.source_path, round((datetime.datetime.fromisoformat(values.iso_time) - base).total_seconds()))
			for path, values in rv.change_events_to_backup_entries(events).items()]


def test_compaction_never_changes_the_backup(monkeypatch):
	monkeypatch.setattr(rv, 'QUEUE_BLOCK_EVENTS', 5)
	rng = random.Random(3)
	paths = ['/m/a', '/m/b', '/m/c', '/m/d', '/m/e']
	compacted = 0
	for _ in range(3000):
		events = []
		for t in range(rng.randint(2, 30)):
			kind = rng.choice(['modify', 'modify', 'modify', 'attrib', 'attrib', 'create', 'delete', 'move', 'move'])
			path = rng.choice(paths)
			moved_from = rng.choice([p for p in paths if p != path]) if kind == 'move' and rng.random() < 0.85 else None
			events.append(_ev(1000 + t, kind, path, rng.random() < 0.15, moved_from))
		queue = rv.ChangeEventQueue('/m')
		for event in events:
			queue.append(event)
		queue.compact()
		compacted += len(events) - len(queue)
		assert _converted(queue) == _converted(events), events
	assert compacted > 1000


def _memory(monkeypatch, available, total, stall):
	monkeypatch.setattr(rv, 'read_memory_state', lambda: (available, total, stall))


@pytest.mark.parametrize('available,stall', [
	(8 << 30, 40.0),    # tasks stalled on memory 40% of the last minute
	(100 << 20, 0.0),   # under 5% of 16 GiB available
	(21 * 900 * 4 - 1, 0.0),     # the batch made of it would take more than a quarter of what is available
])
def test_long_queue_becomes_one_full_scan_when_memory_is_short(monkeypatch, available, stall):
	monkeypatch.setattr(rv, 'QUEUE_KEEP_EVENTS', 20)
	monkeypatch.setattr(rv, 'MEMORY_CHECK_SECONDS', 0)
	_memory(monkeypatch, available, 16 << 30, stall)
	queue = rv.ChangeEventQueue('/m')
	for t in range(21):
		queue.append(_ev(t, 'create', f'/m/f{t}'))
	assert [(e.event, e.path) for e in queue] == [('full_scan', '/m')]


def test_queue_keeps_its_events_while_memory_lasts_or_below_the_floor(monkeypatch):
	monkeypatch.setattr(rv, 'QUEUE_KEEP_EVENTS', 20)
	monkeypatch.setattr(rv, 'MEMORY_CHECK_SECONDS', 0)
	_memory(monkeypatch, 8 << 30, 16 << 30, 0.0)
	queue = rv.ChangeEventQueue('/m')
	for t in range(100):
		queue.append(_ev(t, 'create', f'/m/f{t}'))
	assert len(queue) == 100
	# short of memory, but a queue this small costs too little to give up its events for
	_memory(monkeypatch, 8 << 30, 16 << 30, 90.0)
	small = rv.ChangeEventQueue('/m')
	for t in range(20):
		small.append(_ev(t, 'create', f'/m/f{t}'))
	assert len(small) == 20 and not small.full_scan_requested


def test_the_same_files_written_over_and_over_stay_a_queue(monkeypatch):
	# their batch holds each file once: what compacting drops is not held against the memory there is
	monkeypatch.setattr(rv, 'QUEUE_KEEP_EVENTS', 20)
	monkeypatch.setattr(rv, 'MEMORY_CHECK_SECONDS', 0)
	# room for the batch of 30 events
	_memory(monkeypatch, 30 * 900 * 4, 30 * 900 * 4, 0.0)
	queue = rv.ChangeEventQueue('/m')
	for t in range(500):
		queue.append(_ev(t, 'modify', f'/m/f{t % 10}'))
	assert not queue.full_scan_requested and len(queue) <= 30


def _written_then_given_times(files):
	# cp -p and rsync: a file is made, written, and then given its times
	for n in range(files):
		yield from (_ev(n, event, f'/m/f{n}') for event in ('create', 'modify', 'attrib'))


def _a_journal_around_each_write(writes):
	for n in range(writes):
		yield from (_ev(n, 'create', '/m/db-journal'), _ev(n, 'modify', '/m/db'), _ev(n, 'delete', '/m/db-journal'))


def _renames_beside_a_log(renames):
	# a rename has two paths and counts as one event
	for n in range(renames):
		yield from (_ev(n, 'move', f'/m/new{n}', moved_from=f'/m/old{n}'), _ev(n, 'modify', '/m/log'))


@pytest.mark.parametrize('events', [list(_written_then_given_times(29)), list(_a_journal_around_each_write(100)), list(_renames_beside_a_log(20))],
	ids=['written, then given times', 'a journal around each write', 'renames beside a log'])
def test_the_memory_asked_for_is_by_the_paths_a_batch_holds(monkeypatch, events):
	# the batch holds each path once, however many events it had; never more than the events themselves count for
	monkeypatch.setattr(rv, 'QUEUE_KEEP_EVENTS', 20)
	monkeypatch.setattr(rv, 'MEMORY_CHECK_SECONDS', 0)
	# room for the batch of 30 paths
	_memory(monkeypatch, 30 * 900 * 4, 30 * 900 * 4, 0.0)
	queue = rv.ChangeEventQueue('/m')
	for event in events:
		queue.append(event)
	assert not queue.full_scan_requested
	# more paths than there is room for are a full scan
	for n in range(31):
		queue.append(_ev(10 ** 6 + n, 'create', f'/m/more{n}'))
	assert queue.full_scan_requested


@pytest.mark.parametrize('room, kept', [(120 * 50 * 4, 59), (300 * 50 * 4, 100)], ids=['less than its events take', 'enough for them'])
def test_the_memory_asked_for_is_by_the_events_of_one_path_too(monkeypatch, room, kept):
	# FAILS on 0.56.7, which asks for the two paths of the batch alone: a journal that a database makes and removes around each write was kept however often it came and however little memory there was, and its batch took some 50 bytes
	# for each time that nobody had asked for. 100 writes are 201 events, as of the writes to db the last alone is kept;
	# with room for 120 the queue is given up at the 60th delete
	monkeypatch.setattr(rv, 'QUEUE_KEEP_EVENTS', 20)
	monkeypatch.setattr(rv, 'MEMORY_CHECK_SECONDS', 0)
	_memory(monkeypatch, room, room, 0.0)
	queue, writes = rv.ChangeEventQueue('/m'), 0
	for n, event in enumerate(_a_journal_around_each_write(100)):
		queue.append(event)
		if queue.full_scan_requested:
			break
		writes += n % 3 == 2
	assert (writes, queue.full_scan_requested) == (kept, kept < 100)


def test_read_memory_state_takes_the_tightest_limit_and_worst_stall(tmp_path):
	proc = tmp_path / 'proc'
	(proc / 'pressure').mkdir(parents=True)
	(proc / 'self').mkdir()
	(proc / 'meminfo').write_text('MemTotal:       16777216 kB\nMemFree:  1 kB\nMemAvailable:    8388608 kB\n')
	(proc / 'pressure' / 'memory').write_text('some avg10=1.00 avg60=2.50 avg300=0.00 total=1\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=1\n')
	(proc / 'self' / 'cgroup').write_text('0::/system.slice/job.service\n')
	cgroup = tmp_path / 'cgroup'
	service = cgroup / 'system.slice' / 'job.service'
	service.mkdir(parents=True)
	(service / 'memory.max').write_text('max\n')
	(service / 'memory.pressure').write_text('some avg10=0.00 avg60=12.00 avg300=0.00 total=1\n')
	# the slice's limit applies to the service inside it
	(cgroup / 'system.slice' / 'memory.max').write_text(f'{4 << 30}\n')
	(cgroup / 'system.slice' / 'memory.current').write_text(f'{3 << 30}\n')
	assert rv.read_memory_state(str(proc), str(cgroup)) == (1 << 30, 4 << 30, 12.0)
	# what the copies left in the page cache is given back before anything runs short: 2 of the 3 GiB in use
	(cgroup / 'system.slice' / 'memory.stat').write_text(f'anon {1 << 29}\nfile {(2 << 30) + (1 << 29)}\ninactive_anon 0\ninactive_file {2 << 30}\nactive_file {1 << 29}\n')
	assert rv.read_memory_state(str(proc), str(cgroup)) == (3 << 30, 4 << 30, 12.0)
	# and so is what the kernel keeps of the files and folders that were looked up, a walk of the whole tree's
	(cgroup / 'system.slice' / 'memory.stat').write_text(f'anon 0\nfile {(2 << 30) + (1 << 29)}\ninactive_file {2 << 30}\nslab {3 << 28}\nslab_reclaimable {1 << 29}\n')
	assert rv.read_memory_state(str(proc), str(cgroup)) == ((3 << 30) + (1 << 29), 4 << 30, 12.0)
	assert rv.read_memory_state(str(tmp_path / 'missing'), str(tmp_path / 'missing')) == (None, None, None)


@pytest.mark.parametrize('short', [(8 << 30, 16 << 30, 50.0), (20 * 900 * 4, 16 << 30, 0.0)], ids=['stalled', 'under 5% available'])
def test_memory_short_at_a_compaction_point_gives_up_the_queue_before_compacting(monkeypatch, short):
	# compacting holds every distinct path it meets: it must not run when memory is already short, the batch too large for it too or not
	monkeypatch.setattr(rv, 'QUEUE_KEEP_EVENTS', 20)
	monkeypatch.setattr(rv, 'QUEUE_COMPACT_EVENTS', 30)
	monkeypatch.setattr(rv, 'MEMORY_CHECK_SECONDS', 10**6)
	monkeypatch.setattr(rv.ChangeEventQueue, 'compact', lambda self: pytest.fail('compacted while memory was short'))
	queue = rv.ChangeEventQueue('/m')
	_memory(monkeypatch, 8 << 30, 16 << 30, 0.0)
	queue.append(_ev(0, 'create', '/m/first'))
	for t in range(1, 21):
		queue.append(_ev(t, 'create', f'/m/f{t}'))
	_memory(monkeypatch, *short)
	for t in range(21, 30):
		queue.append(_ev(t, 'create', f'/m/f{t}'))
	assert queue.full_scan_requested


@pytest.mark.parametrize('room', [100, 30], ids=['the look at memory compacts nothing', 'the look at memory compacts'])
def test_a_queue_is_compacted_once_for_one_event(monkeypatch, room):
	# FAILS on 0.56.7 where the events would take more memory than there is for a batch: the look at memory compacts the queue to ask by its paths, and then it was compacted again for the same event, as long as the first.
	# A file made and written, over and over: 20 paths, 2 events each, of which compacting drops none as they come (a create and a modify take turns)
	monkeypatch.setattr(rv, 'QUEUE_COMPACT_EVENTS', 40)
	monkeypatch.setattr(rv, 'QUEUE_KEEP_EVENTS', 20)
	monkeypatch.setattr(rv, 'MEMORY_CHECK_SECONDS', 10**6)
	_memory(monkeypatch, room * 900 * 4, room * 900 * 4, 0.0)
	at, compact = [], rv.ChangeEventQueue.compact
	monkeypatch.setattr(rv.ChangeEventQueue, 'compact', lambda self: (at.append(self._count), compact(self))[1])
	queue = rv.ChangeEventQueue('/m')
	for t in range(80):
		queue.append(_ev(t, ('create', 'modify')[t % 2], f'/m/f{t // 2 % 20}'))
	assert at == [40, 80] and len(queue) == 80 and not queue.full_scan_requested


def test_the_next_compaction_waits_until_the_queue_has_doubled_by_what_its_events_count(monkeypatch):
	# long paths count as several events each: had the next one waited for twice their number, every append from the first compaction on would compact again
	monkeypatch.setattr(rv, 'QUEUE_COMPACT_EVENTS', 100)
	compacted, compact = [], rv.ChangeEventQueue.compact
	monkeypatch.setattr(rv.ChangeEventQueue, 'compact', lambda self: (compacted.append(len(self)), compact(self)))
	queue = rv.ChangeEventQueue('/m')
	long = '/m/' + 'x' * 1000
	for t in range(200):
		queue.append(_ev(t, 'create', f'{long}{t}'))
	# at a count of 100, 200, 400 and 800, 4 an event
	assert compacted == [25, 50, 100, 200]


def test_a_long_path_counts_as_more_events(monkeypatch):
	# what the batch takes follows its paths, each of which it holds more than once: 5 events of 3,000 bytes are asked about as 55 of a usual path are, a rename by both
	# its paths; what the queue holds packed says nothing of it
	monkeypatch.setattr(rv, 'QUEUE_KEEP_EVENTS', 50)
	monkeypatch.setattr(rv, 'MEMORY_CHECK_SECONDS', 0)
	monkeypatch.setattr(rv, 'MEMORY_LOW_FRACTION', 0.0)
	_memory(monkeypatch, 55 * 900 * 4 - 1, 16 << 30, 0.0)
	def full_scan_after(*events):
		queue = rv.ChangeEventQueue('/m')
		for count, event in enumerate(events, 1):
			queue.append(event)
			if queue.full_scan_requested:
				return count
	long = '/m/' + 'x' * 2997
	assert full_scan_after(*[_ev(t, 'create', long[:-1] + str(t)) for t in range(9)]) == 5
	assert full_scan_after(*[_ev(t, 'move', long[:1500] + str(t), moved_from=long[:1500] + 'from' + str(t)) for t in range(9)]) == 5
	assert full_scan_after(*[_ev(t, 'create', f'/m/{t}') for t in range(99)]) == 55


def test_a_path_counts_by_the_bytes_it_takes():
	# a name in Chinese takes 2 bytes a character in memory and one with an emoji 4, and the batch holds them so
	for char, weight, renamed in (('x', 4, 4), ('\u4e2d', 7, 8), ('\U0001f600', 14, 14)):
		queue = rv.ChangeEventQueue('/m')
		for t in range(3):
			queue.append(_ev(t, 'modify', '/m/' + char * 1000))
		assert queue._load == 3 * weight, weight
		queue.compact()
		assert queue._load == weight
		# and a rename by the path it came from too
		queue.append(_ev(3, 'move', '/m/b', moved_from='/m/' + char * 1000))
		assert queue._load == weight + renamed


def test_what_compacting_drops_counts_no_more(monkeypatch):
	monkeypatch.setattr(rv, 'QUEUE_BLOCK_EVENTS', 7)
	long, queue = '/m/' + 'x' * 1000, rv.ChangeEventQueue('/m')
	for t in range(20):
		queue.append(_ev(t, 'modify', long))
		queue.append(_ev(t, 'modify', '/m/short'))
	assert queue._load == 20 * 4 + 20
	queue.compact()
	assert [event.path for event in queue] == [long, '/m/short'] and queue._load == 4 + 1
	assert queue.take()._load == 5 and queue._load == 0


def test_the_queue_counts_what_its_batch_takes():
	# the two numbers against what a batch of today holds, its entries and its scopes, measured: never much more than counted, nor a third of it
	import tracemalloc
	for length in (60, 1000, 3800):
		queue = rv.ChangeEventQueue('/m')
		base = '/m' + ('/' + 'd' * 199) * (length // 200)
		for t in range(4000):
			queue.append(_ev(1000 + t, 'create', f'{base}/file-{t:040d}'))
		tracemalloc.start()
		try:
			held = rv.change_events_to_backup_entries(queue, '/m'), rv.touched_scopes(queue, '/m')
			measured = tracemalloc.get_traced_memory()[1]
		finally:
			tracemalloc.stop()
		counted = queue._load * rv.BATCH_EVENT_BYTES
		assert held and counted / 3 < measured < counted * 1.5, (length, measured // 4000, counted // 4000)


def test_the_queue_counts_what_its_batch_takes_for_each_event_of_one_path():
	import tracemalloc
	queue = rv.ChangeEventQueue('/m')
	for t in range(60_000):
		queue.append(_ev(1000 + t, ('create', 'delete')[t % 2], '/m/db-journal'))
	tracemalloc.start()
	try:
		held = rv.change_events_to_backup_entries(queue, '/m'), rv.touched_scopes(queue, '/m')
		measured = tracemalloc.get_traced_memory()[1] / len(queue)
	finally:
		tracemalloc.stop()
	assert held and measured / 1.5 < rv.EVENT_TIME_BYTES < measured * 1.5, measured

