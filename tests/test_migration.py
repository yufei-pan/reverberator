'''
The one-time conversion of a 0.54 vault (spec section 7, plan S1): every version becomes a plain tree of hard links to the ends
of its chains, newest first, then a sizes pass, then the layout. It rewrites real backup history, so each version is read
before and after by the oracle (tests/vault_oracle.py), which shares no rule with the daemon, and by the commands' own walk at
every kill point.

The vaults are real: tests/legacy054.py builds them with the 0.54.1 module. REVERB_CRASH_FULL=1 runs every kill point of the
sweep; by default a stride of them.
'''
import errno
import os
import random
import shutil
import sqlite3
import subprocess
import tempfile
from collections import OrderedDict

import pytest

import reverberator as rv
from tests.conftest import REAL_SYNC_VAULT_FILESYSTEMS
from tests.crash_batches import apply_batch1, apply_batch2, backup_events, change_batch3, put_text, seed_base, T0
from tests.crash_child import in_child
from tests.harness import create_job, link_text_limit, vault_unit
from tests.scratch_images import f2fs_mount, flush_scratch, LoopImage, needs_f2fs, SCRATCH, shut_down_scratch
from tests.vault_oracle import check_vault, daemon_links, entry_view, read_view, recorded_design_r, sizes_by_newest_holder, snapshot_tree, version_number
from tests.version_view_ground_truth import committed_folders, wrong_lists

pytestmark = pytest.mark.skipif(os.geteuid() != 0, reason='the root record is a trusted.* attribute, and a file is chowned')

KEEP = 4
DEFAULT_KILL_POINTS = 120
SALT, MARKER = rv.PRUNE_SALT_FILE_NAME, rv.PRUNE_MARKER_FILE_NAME
PREPARED = {}


def change_batch4(monitor):
	'''A chain three hops long, a file moved a second time to another depth, a special file, a file gone.'''
	put_text(monitor, 'a/x.txt', 'ax4')
	os.rename(os.path.join(monitor, 'g/h/other.txt'), os.path.join(monitor, 'g/moved.txt'))
	os.rename(os.path.join(monitor, 'chain3.txt'), os.path.join(monitor, 'a/chain4.txt'))
	os.mkfifo(os.path.join(monitor, 'pipe'))
	os.remove(os.path.join(monitor, 'e0.txt'))
	return [(False, 'modify', 'a/x.txt', None), (False, 'move', 'g/moved.txt', 'g/h/other.txt'), (False, 'move', 'a/chain4.txt', 'chain3.txt'),
		(False, 'create', 'pipe', None), (False, 'delete', 'e0.txt', None)]


# every item of spec section 9 that a 0.54 vault can hold, its first version pruned
EVERY_ITEM = [seed_base, apply_batch1, apply_batch2, change_batch3, change_batch4]


def small_seed(monitor):
	for rel, text in (('a.txt', 'a0'), ('b.txt', 'b0'), ('d/c.txt', 'c0'), ('d/e/f.txt', 'f0')):
		put_text(monitor, rel, text, T0)
	os.symlink('a.txt', os.path.join(monitor, 'lnk'))
	os.setxattr(os.path.join(monitor, 'd'), 'user.tag', b'folder')
	os.chmod(os.path.join(monitor, 'd', 'e'), 0o750)
	for folder in ('d/e', 'd', ''):
		os.utime(os.path.join(monitor, folder), ns=(T0, T0 + 7))


def small_batch1(monitor):
	put_text(monitor, 'b.txt', 'b1')
	return [(False, 'modify', 'b.txt', None)]


def small_batch2(monitor):
	put_text(monitor, 'd/c.txt', 'c2')
	return [(False, 'modify', 'd/c.txt', None)]


SMALL = [small_seed, small_batch1, small_batch2]


@pytest.fixture
def small(tmp_path, v054):
	'''A 0.54 vault of V0 whole and V1, V2 of chain links.'''
	job = create_job(str(tmp_path))
	v054.build(job, SMALL, keep_n_versions=9)
	return job


@pytest.fixture
def every_item(tmp_path, v054):
	job = create_job(str(tmp_path))
	v054.build(job, EVERY_ITEM, keep_n_versions=KEEP)
	return job


def folders_of(job):
	'''{version number: folder name}, the oldest first.'''
	return dict(sorted((version_number(name), name) for name in committed_folders(job.job_vault)))


def views(job):
	return {name: read_view(job.job_vault, name) for name in folders_of(job).values()}


def expected(job):
	'''views(), by number, as check_vault() takes them.'''
	return {number: read_view(job.job_vault, name) for number, name in folders_of(job).items()}


def walk_cli(job_vault, number, rel, backward):
	return rv.read_walked(job_vault, number, rel, rv.VaultReading(backward, None, None))


def cli_differences(job_vault, wanted):
	'''
	What the commands read differently from wanted, {version number: view}: each path by read_walked(), each version listed
	by iter_version_entries(), on the layout as a command reads it.
	'''
	backward = rv.read_vault_layout_for_command(job_vault) != 'r'
	lines = []
	for number, view in wanted.items():
		listed = {rel for rel, walked in rv.iter_version_entries(job_vault, number, '', backward) if rel}
		if listed != set(view) - {''}:
			lines.append(f'V{number} lists {sorted(listed ^ (set(view) - {""}))} apart from the oracle')
		for rel, entry in view.items():
			if not rel:
				continue
			walked = walk_cli(job_vault, number, rel, backward)
			if walked.kind not in ('file', 'folder', 'symlink'):
				lines.append(f'V{number}:{rel!r}: the commands read {walked.kind}')
			elif entry_view(walked.path) != entry:
				lines.append(f'V{number}:{rel!r}: the commands read {entry_view(walked.path)}, the oracle {entry}')
	return lines


def migrate(job, stop=None):
	'''
	The conversion as a first start runs it: the scan, then the migration when the layout says it is not done, in a unit of vault
	work as convert_at_start() opens it. Its answer.
	'''
	manifest = rv.VaultManifest(job.job_vault)
	try:
		rv.get_vault_info(job.job_vault, manifest=manifest)
		if manifest.layout() == 'r':
			return True
		with vault_unit(job.job_vault):
			return rv.migrate_job_vault(job.job_vault, manifest, job.job_name, stop)
	finally:
		manifest.close()


def layout_of(job):
	manifest = rv.VaultManifest(job.job_vault)
	try:
		return manifest.layout()
	finally:
		manifest.close()


def plain_links(job):
	return {name: daemon_links(job.job_vault, name) for name in folders_of(job).values()}


@pytest.mark.unit
def test_the_054_module_cannot_flush_the_disks(tmp_path, v054, monkeypatch):
	# a real syncfs would flush the live filesystem under /tmp: the stub on rv does not reach a second module
	module = v054.module
	assert module.__name__ == 'reverberator054' and module.__version__ == '0.54.1'
	assert module.sync_vault_filesystems is not rv.sync_vault_filesystems
	assert module.sync_vault_filesystems.__code__ is not rv.sync_vault_filesystems.__code__
	assert module.sync_vault_filesystems.__module__ == 'tests.legacy054'
	assert module.sync_vault_filesystems(str(tmp_path)) == {}
	fd = os.open(str(tmp_path), os.O_RDONLY | os.O_DIRECTORY)
	try:
		with pytest.raises(AssertionError):
			module.LIBC_SYNCFS(fd)
	finally:
		os.close(fd)
	flushed = []
	monkeypatch.setattr(module, 'sync_vault_filesystems', lambda job_vault: flushed.append(job_vault) or {})
	job = create_job(str(tmp_path))
	v054.build(job, SMALL, keep_n_versions=2)
	# the prune of a build syncs through the stub, and the refused binding would have failed the build
	assert set(flushed) <= {job.job_vault}


@pytest.mark.unit
def test_a_built_vault_is_a_real_054_vault(small):
	names = folders_of(small)
	assert sorted(names) == [0, 1, 2]
	assert os.readlink(os.path.join(small.job_vault, names[2], 'a.txt')).startswith('../V1--')
	assert not os.path.islink(os.path.join(small.job_vault, names[2], 'd/c.txt'))
	assert layout_of(small) is None
	assert not os.path.lexists(rv.staging_path(small.job_vault))


def long_rel(room):
	'''A relative path of exactly room bytes, in parts of 200.'''
	parts = []
	while room > 201:
		parts.append('d' * 200)
		room -= 201
	parts.append('f' * room)
	return '/'.join(parts)


def put_long(root, rel, text):
	'''A file at a path too long to name at once, made a folder at a time.'''
	fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
	parts = rel.split('/')
	for part in parts[:-1]:
		try:
			os.mkdir(part, dir_fd=fd)
		except FileExistsError:
			pass
		below = os.open(part, os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
		os.close(fd)
		fd = below
	file_fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT, 0o644, dir_fd=fd)
	os.write(file_fd, text.encode())
	os.close(file_fd)
	os.close(fd)


V0_FOLDER = 'V0--2026-11-06_04-58-06_-0800'


def rel_with_a_link_that_fits(room, limit):
	'''
	The longest relative path of at most room bytes whose 0.54 chain link, a ../ for each folder it is in and for the version, then the version's
	folder and the path, has a text of at most limit bytes: the link is as long as the path and more, and a filesystem takes only so much text
	(4,095 bytes on ext4 and f2fs, 1,023 on XFS).
	'''
	for length in range(room, 0, -1):
		rel = long_rel(length)
		if 3 * (rel.count('/') + 1) + len(V0_FOLDER) + 1 + len(rel) <= limit:
			return rel


def rows_of(job):
	conn = sqlite3.connect(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME))
	try:
		return conn.execute('SELECT * FROM entries ORDER BY path').fetchall()
	finally:
		conn.close()


def lists_of(job):
	return sorted(name for name in os.listdir(job.job_vault) if name.endswith(rv.CONTENT_FILE_EXTENSION_NAME))


def prepared_vault(tmp_path_factory, v054):
	'''The EVERY_ITEM vault with a salt, built once by the first test wanting it, and a copy to go back to: (job, template, views by number).'''
	if 'job' not in PREPARED:
		root = str(tmp_path_factory.mktemp('migration'))
		job = create_job(root)
		v054.build(job, EVERY_ITEM, keep_n_versions=KEEP)
		with open(os.path.join(job.job_vault, SALT), 'wb') as f:
			f.write(b'0' * 16)
		template = os.path.join(root, 'template')
		subprocess.run(['cp', '-a', job.vault, template], check=True)
		PREPARED.update(job=job, template=template, before=expected(job), times=root_times(job))
	job = PREPARED['job']
	shutil.rmtree(job.vault)
	subprocess.run(['cp', '-a', PREPARED['template'], job.vault], check=True)
	return job, PREPARED['before']


def kill_points(total):
	if os.environ.get('REVERB_CRASH_FULL'):
		return list(range(1, total + 3))
	stride = max(1, total // DEFAULT_KILL_POINTS)
	return sorted({*range(1, total + 3, stride), total - 3, total - 2, total - 1, total, total + 1})


def steps_of(job):
	outcome = in_child(job, None, lambda: migrate(job))
	assert outcome.error is None and outcome.committed is True
	return outcome


def after_the_cut(job, before, point):
	'''What a cut conversion must show to every reader, its layout set only with every list right.'''
	wrong = []
	if recorded_design_r(job.job_vault):
		wrong += [f'the layout is set, but {line}' for line in wrong_lists(job.job_vault)]
	for number, name in folders_of(job).items():
		view = read_view(job.job_vault, name)
		if view != before[number]:
			wrong.append(f'V{number} reads differently from the oracle: {sorted(rel for rel in set(view) | set(before[number]) if view.get(rel) != before[number].get(rel))[:5]}')
	wrong += cli_differences(job.job_vault, before)
	return [f'kill at {point}: {line}' for line in wrong]


def root_times(job):
	'''{version folder name: its own mtime}, which no view holds.'''
	return {name: os.lstat(os.path.join(job.job_vault, name)).st_mtime_ns for name in folders_of(job).values()}


def moving_the_mtime(module):
	'''An exchange as f2fs makes it: the folder moved across folders gets a new mtime, as its .. changes. ext4, under the tests, keeps it.'''
	real = module.rename_exchange
	def exchange(a, b):
		real(a, b)
		os.utime(b)
	module.rename_exchange = exchange


def after_the_resume(job, before, times, point):
	wrong = check_vault(job.job_vault, before, set())
	if root_times(job) != times:
		wrong.append('a version folder has another mtime')
	wrong += cli_differences(job.job_vault, before)
	wrong += wrong_lists(job.job_vault)
	if not recorded_design_r(job.job_vault):
		wrong.append('no layout')
	if any(plain_links(job).values()):
		wrong.append('a chain link is left')
	if os.path.lexists(os.path.join(job.job_vault, SALT)):
		wrong.append('the salt is left')
	return [f'kill at {point}, resumed: {line}' for line in wrong]


def failing_rename_after(count):
	'''os.rename, failing as a disk would from the count-th rename of a change list on.'''
	real = os.rename
	seen = []
	def rename(source, dest, **kwargs):
		if os.fsdecode(dest).endswith(rv.CONTENT_FILE_EXTENSION_NAME):
			seen.append(dest)
			if len(seen) >= count:
				raise OSError(errno.EIO, os.strerror(errno.EIO), dest)
		return real(source, dest, **kwargs)
	return rename


def a_batch_is_refused(job):
	'''Whether a batch that would also prune fails its attempt, with the vault as it was.'''
	before = views(job)
	lists = lists_of(job)
	put_text(job.monitor, 'b.txt', 'a change')
	with pytest.raises(rv.JobFailure):
		rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, only_sync_attributes=False, keep_n_versions=2, backup_size_limit='1')
	assert views(job) == before
	assert lists_of(job) == lists
	return True


@pytest.mark.unit
def test_a_vault_with_a_lost_manifest_is_no_conversion_to_refuse(tmp_path):
	# only a vault whose manifest says a conversion began waits for it: the scan and the roll-forward read one whose manifest is lost
	job = create_job(str(tmp_path))
	os.makedirs(job.job_vault)
	put_text(job.monitor, 'a.txt', 'a')
	_, manifest, committed = rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, only_sync_attributes=False, keep_n_versions=3, backup_size_limit='0')
	manifest.close()
	assert committed is True
	os.remove(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME))
	put_text(job.monitor, 'a.txt', 'b')
	_, manifest, committed = rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, only_sync_attributes=False, keep_n_versions=3, backup_size_limit='0')
	manifest.close()
	assert committed is True


def run_options(keep):
	return dict(only_sync_attributes=False, keep_n_versions=keep, backup_size_limit='0')


def flushing_for_real(module):
	'''
	A conversion's flushes reach the loop image, at the binding: the real helper above it syncs through the handles of the unit the
	conversion opened, and an fd's path finds its image (flush_scratch()). A stub higher up would count a version done that a power
	loss loses.
	'''
	module.sync_vault_filesystems = REAL_SYNC_VAULT_FILESYSTEMS
	module.LIBC_SYNCFS = lambda fd: flush_scratch(os.readlink(f'/proc/self/fd/{fd}')) or 0


