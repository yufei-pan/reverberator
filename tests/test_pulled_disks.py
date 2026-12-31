'''
A FAT disk that is pulled while it stays mounted and whose device stays too, as a mapped device over it or a card reader keeps it: FAT lists a folder that it cannot read as an empty one, so a read of the device tells.
'''
import errno
import os
import shutil

import pytest

import reverberator as rv
from tests.crash_batches import backup_events
from tests.harness import committed_versions, run_backup, seed_monitor, write_tree
from tests.test_inner_disks_out import _BelowAPoolsDisks, _write
from tests.test_inner_mounts import _real_table
from tests.test_io_errors import _Batches, _read
from tests.test_restore_lock import _logged_lines

pytestmark = pytest.mark.unit


class Stick:
	'''A FAT disk on the mapped device 253:0, mounted at rel of the monitored folder. asked: the reads of its device; dead: from which of them on it answers none, None for well.'''
	def __init__(self, job, monkeypatch, tmp_path, rel='usb'):
		self.job, self.monkeypatch, self.folder, self.aside = job, monkeypatch, os.path.join(os.path.realpath(job.monitor), rel).rstrip('/'), str(tmp_path / 'aside')
		blocks = tmp_path / 'blocks'
		for device in {'253:0', *(os.fsdecode(mount[1]) for _, mount in _real_table())}:
			(blocks / device).mkdir(parents=True)
		monkeypatch.setattr(rv, 'SYS_DEV_BLOCK_PATH', str(blocks))
		self.asked, self.dead = [], None
		monkeypatch.setattr(rv, 'reads', lambda device: self.asked.append(device) or self.dead is None or len(self.asked) < self.dead, raising=False)
		self.mounted()

	def mounted(self, is_mounted=True):
		table = _real_table() + [(self.folder, (b'900', b'253:0', b'/', b'/dev/mapper/stick', b'vfat'))] * is_mounted
		self.monkeypatch.setattr(rv, 'read_mount_table', lambda: list(table))

	def pull(self, at=1):
		'''From the at-th read of the device on it answers none, and what the mount lists is empty.'''
		self.asked.clear()
		self.dead = at
		shutil.copytree(self.folder, self.aside)
		for name in os.listdir(self.folder):
			path = os.path.join(self.folder, name)
			shutil.rmtree(path) if os.path.isdir(path) else os.unlink(path)

	def put_back(self):
		self.dead = None
		for folder, _, names in os.walk(self.aside):
			for name in names:
				path = os.path.join(self.folder, os.path.relpath(os.path.join(folder, name), self.aside))
				os.makedirs(os.path.dirname(path), exist_ok=True)
				os.rename(os.path.join(folder, name), path)


@pytest.mark.parametrize('rel', ['usb', ''], ids=['inside the monitored folder', 'the monitored folder itself'])
def test_what_a_pulled_fat_disk_held_is_not_recorded_as_deleted(job, monkeypatch, tmp_path, rel):
	# FAILS on 0.56.10: its device is still there, so what it held was recorded as deleted, with no line
	stick = Stick(job, monkeypatch, tmp_path, rel)
	seed_monitor(job, {'a': 'a', 'usb/d/f': 'the only copy', 'usb/g': 'g'})
	run_backup(job)
	stick.pull()
	if rel:
		run_backup(job)
	else:
		with pytest.raises(rv.JobFailure, match='its device 253:0 cannot be read'):
			run_backup(job)
	newest = committed_versions(job)[-1]
	assert _read(newest, 'usb/d/f') == 'the only copy' and _read(newest, 'usb/g') == 'g'


def test_a_well_fat_disk_costs_three_reads_a_backup_and_loses_what_is_deleted_on_it(job, monkeypatch, tmp_path):
	# FAILS on 0.56.10 for the reads alone, one at each of a backup's looks at the mounts. The looks that a wait makes over and over read nothing
	stick = Stick(job, monkeypatch, tmp_path)
	seed_monitor(job, {'a': 'a', 'usb/d/f': 'f', 'usb/g': 'g'})
	run_backup(job)
	stick.asked.clear()
	shutil.rmtree(os.path.join(stick.folder, 'd'))
	run_backup(job)
	assert stick.asked == ['253:0'] * 3 and not os.path.lexists(os.path.join(committed_versions(job)[-1], 'usb/d')) and _read(committed_versions(job)[-1], 'usb/g') == 'g'
	stick.asked.clear()
	write_tree(job.monitor, {'a': '2'})
	backup_events(job, [(False, 'modify', 'a', None)])
	assert stick.asked == ['253:0'] * 3
	assert rv.vault_disk_problem(stick.folder) is None and len(stick.asked) == 3


@pytest.mark.parametrize('ends', ['it answers again', 'it is mounted again'])
@pytest.mark.parametrize('at', [1, 2], ids=['pulled before the backup', 'pulled during the backup'])
def test_what_changed_on_a_fat_disk_that_did_not_answer_is_backed_up_once_it_does(job, poll_fast, monkeypatch, tmp_path, at, ends):
	# FAILS where a pause that ends with no mount is not told: photo's event is dropped by the backup that finds the disk out, and no later one had it until the next start. One mounted again is compared as the watcher queues it, and no second time
	stick = Stick(job, monkeypatch, tmp_path)
	seed_monitor(job, {'a': 'a', 'usb/g': 'g'})
	batches = _Batches(job)
	try:
		batches.control.note_inner_mounts({'usb/'})
		write_tree(job.monitor, {'usb/photo': 'new', 'a': '1'})
		stick.pull(at)
		batches.batch((False, 'create', 'usb/photo'), (False, 'modify', 'a'))
		newest = committed_versions(job)[-1]
		assert (_read(newest, 'a'), _read(newest, 'usb/g'), os.path.lexists(os.path.join(newest, 'usb/photo'))) == ('1', 'g', False)
		stick.put_back()
		events = [(False, 'modify', 'a')]
		if ends == 'it is mounted again':
			batches.control.note_inner_mounts(set())
			batches.control.note_inner_mounts({'usb/'})
			events.append((True, 'scan', 'usb'))
		write_tree(job.monitor, {'a': '2'})
		batches.batch(*events)
		with batches.lock:
			assert [(event.event, event.path) for event in batches.queue] == [('scan', os.path.join(job.monitor, 'usb'))] * (ends == 'it answers again')
		if ends == 'it answers again':
			batches.batch()
		assert _read(committed_versions(job)[-1], 'usb/photo') == 'new' and _read(committed_versions(job)[-1], 'usb/g') == 'g'
		write_tree(job.monitor, {'a': '3'})
		batches.batch((False, 'modify', 'a'))
		assert not batches.queue
	finally:
		batches.stop()


def test_a_fat_disk_that_answers_again_is_not_taken_for_one_that_was_unmounted(job, poll_fast, monkeypatch, tmp_path):
	# FAILS where the batch that finds it answering leaves it out once more: its line said that it had been unmounted, and what the batch held of it waited for the comparison after
	stick = Stick(job, monkeypatch, tmp_path)
	seed_monitor(job, {'a': 'a', 'usb/g': 'g'})
	batches = _Batches(job)
	try:
		batches.control.note_inner_mounts({'usb/'})
		write_tree(job.monitor, {'a': '1'})
		stick.pull()
		batches.batch((False, 'modify', 'a'))
		stick.put_back()
		write_tree(job.monitor, {'usb/g': 'written', 'a': '2'})
		lines = _logged_lines(monkeypatch)
		batches.batch((False, 'modify', 'usb/g'), (False, 'modify', 'a'))
		assert _read(committed_versions(job)[-1], 'usb/g') == 'written' and not [line for line in lines if line.startswith('Inner mounts unmounted')]
	finally:
		batches.stop()


@pytest.mark.parametrize('again', ['as its comparison comes', 'during the backup that met it well again'])
def test_a_fat_disk_that_fails_again_before_its_comparison_is_done_is_compared_once_it_answers(job, poll_fast, monkeypatch, tmp_path, again):
	# FAILS where a comparison that leaves the folder out as paused forgets that it is owed: the card answered once more after it, and no backup had the photo until the next start
	stick = Stick(job, monkeypatch, tmp_path)
	seed_monitor(job, {'a': 'a', 'usb/g': 'g'})
	batches = _Batches(job)
	try:
		batches.control.note_inner_mounts({'usb/'})
		write_tree(job.monitor, {'usb/photo': 'new', 'a': '1'})
		stick.pull()
		batches.batch((False, 'create', 'usb/photo'), (False, 'modify', 'a'))
		stick.put_back()
		if again.startswith('during'):
			shutil.rmtree(stick.aside)
			# it answers the start's look of the batch, and no later one
			stick.pull(2)
		write_tree(job.monitor, {'a': '2'})
		batches.batch((False, 'modify', 'a'))
		if again.startswith('as'):
			shutil.rmtree(stick.aside)
			stick.pull()
		# the comparison that was queued finds the card out
		batches.batch()
		assert not os.path.lexists(os.path.join(committed_versions(job)[-1], 'usb/photo')) and _read(committed_versions(job)[-1], 'usb/g') == 'g'
		stick.put_back()
		for text in '34':
			write_tree(job.monitor, {'a': text})
			batches.batch((False, 'modify', 'a'))
			if batches.queue:
				batches.batch()
		assert _read(committed_versions(job)[-1], 'usb/photo') == 'new' and _read(committed_versions(job)[-1], 'usb/g') == 'g'
	finally:
		batches.stop()


@pytest.mark.parametrize('answers, reads', [('a block', True), ('its end', True), ('no such node', True), (errno.EACCES, True), (errno.EPERM, True), (errno.ENOMEDIUM, False), (errno.ENXIO, False), ('no block', False), ('blocks larger than the read', True)])
def test_a_device_reads_but_where_it_answers_that_it_does_not(tmp_path, monkeypatch, answers, reads):
	# where the device may not be opened, or is not in /dev, as in a container that was not given it, nobody can tell, and it counts as well
	node = tmp_path / 'node'
	if answers != 'no such node':
		node.write_bytes(b'x' * ((1 << 20) + 4096 * (answers != 'its end')))
	opened, read = os.open, os.preadv
	def by_number(path, flags, *args, **kwargs):
		if path != '/dev/block/253:0':
			return opened(path, flags, *args, **kwargs)
		assert flags & os.O_DIRECT
		if isinstance(answers, int):
			raise OSError(answers, os.strerror(answers), path)
		return opened(node, os.O_RDONLY)
	def of_the_disk(fd, buffers, offset, *args):
		# past what the kernel can still hold in memory of an image file on a disk that is gone, which is its start
		assert offset == 1 << 20
		if answers in ('no block', 'blocks larger than the read'):
			raise OSError(errno.EIO if answers == 'no block' else errno.EINVAL, 'the device')
		return read(fd, buffers, offset, *args)
	monkeypatch.setattr(os, 'open', by_number)
	monkeypatch.setattr(os, 'preadv', of_the_disk)
	assert rv.reads('253:0') is reads


def test_a_fat_disk_is_read_once_for_each_look_at_the_mounts_however_many_folders_are_asked_about(job, tmp_path, fake_pool, monkeypatch, poll_fast):
	# FAILS where each folder that is asked about on a pool reads the device again: 200 folders chmodded, as a chmod of a tree brings them, read the stick several times each
	monkeypatch.setenv('REVERB_VIEW_GROUND_TRUTH', '0')
	p = _BelowAPoolsDisks(job, tmp_path, fake_pool, {'d2': 'x/data/usb'})
	p.write('d1', {f'x/data/usb/f{n}/g': 'g' for n in range(200)})
	p.write('d2', {'x/data/usb/on': 'o'})
	folders = [os.path.join(p.job.monitor, f'usb/f{n}') for n in range(200)]
	asked = []
	monkeypatch.setattr(rv, 'reads', lambda number: asked.append(number) or True)
	batches = _Batches(p.job)
	try:
		_write(p.job.monitor, 'k', 'k')
		asked.clear()
		batches.batch((False, 'create', 'k'))
		one = len(asked)
		for folder in folders:
			os.chmod(folder, 0o700)
		asked.clear()
		batches.batch(*((True, 'attrib', f'usb/f{n}') for n in range(200)))
		assert len(asked) <= one + 3, (one, len(asked))
	finally:
		batches.stop()
