'''
The vault of the crash runs: batches 0-2 kept to 3 versions, and a mixed batch 3 (spec section 9) to kill. What each version
must hold is read from the monitored tree with the oracle's own snapshot, before the daemon sees the batch.
'''
import os
import pickle
import shutil
import subprocess
import time
from collections import deque, namedtuple, OrderedDict

import reverberator as rv
from tests.harness import create_job
from tests.vault_oracle import paths_sharing_an_inode, sizes_by_newest_holder, snapshot_tree, version_number
from tests.version_view_ground_truth import committed_folders

KEEP = 3
# every batch of a crash run, as a rule row gives them. no Only Sync Attributes, so batch 3's chmod of a file is copied (spec
# section 9's non-OSA attrib): nothing changes a shared inode, and every version's file metadata stays exact
OPTIONS = dict(only_sync_attributes=False, keep_n_versions=KEEP, backup_size_limit='0')
# a name ending so reads as not readable in the crash child (crash_child.failing_copy_command)
UNREADABLE = '.unreadable'
BATCH3_FILE = 'crash_batch3.pickle'
T0 = 1700000000_000000000
BAD_NAME = os.fsdecode(b'bad\xff.txt')
NEWLINE_NAME = 'new\nline.txt'


def put_text(monitor: str, rel: str, text: str, mtime: int = None) -> None:
	path = os.path.join(monitor, rel)
	os.makedirs(os.path.dirname(path), exist_ok=True)
	with open(path, 'w') as f:
		f.write(text)
	stamp = time.time_ns() if mtime is None else mtime
	os.utime(path, ns=(stamp, stamp))


def raw_events(monitor: str, events: list) -> deque:
	'''The watcher's ChangeEvents of events, each (is_dir, event, rel, moved_from rel or None), in this order.'''
	return deque(rv.ChangeEvent(float(i), is_dir, event, os.path.join(monitor, rel), None if source is None else os.path.join(monitor, source))
		for i, (is_dir, event, rel, source) in enumerate(events, 1))


def attempt_events(job, events: list, **kwargs) -> bool:
	'''One batch of raw events, as the backuper runs a fresh one: collapsed, then verified by what they touched. Whether it committed (a stop does not).'''
	raw = raw_events(job.monitor, events)
	_, manifest, committed = rv.do_backup(rv.change_events_to_backup_entries(deque(raw), job.monitor), job_name=job.job_name, monitor_path=job.monitor,
		vault_path=job.vault, touched=rv.touched_scopes(raw, job.monitor), matched_since=time.time_ns(), **{**OPTIONS, **kwargs})
	manifest.close()
	return committed


def backup_events(job, events: list, **kwargs) -> None:
	'''attempt_events(), which must commit.'''
	assert attempt_events(job, events, **kwargs) is True


def past_inline(tag: str) -> str:
	'''Text past f2fs's inline size, real bytes all through it: a copy not on the disk at a cut after the commit reads all NUL, at its right size.'''
	return ''.join(f'{tag}{i:05d}\n' for i in range(1536))


def seed_base(monitor: str) -> None:
	files = {'a/x.txt': 'ax0', 'a/sub/m.txt': 'm0', 'a/sub/deep/k.txt': 'k0', 'b/y.txt': 'y0', 'b/w.txt': 'w0', 'c/z.txt': 'z0',
		'c/keep.txt': 'keep0', 'd/g': 'g0', 'd/h': 'h0', 's1/one.txt': 's1', 's2/two.txt': 's2',
		# past the inline size, as batch 3's swap of these two is the verification's to fix: the verification copies them after the replay, so
		# only the commit's flush puts them on the disk (no comparison syncs), and a cut past the end shows a commit that did not
		'f1.txt': past_inline('F1'), 'f2.txt': past_inline('F2'), 'q.txt': 'q0', 'r.txt': 'r0', 'rr/inside.txt': 'rr0', 'chain1.txt': 'c0', 'top.txt': 't0',
		'g/h/i/j.txt': 'j0', 'g/h/i/gone.txt': 'gone0', 'g/h/other.txt': 'o0', 'g/top.txt': 'gt0',
		'w/old.txt': 'o0', f'w/x{UNREADABLE}': 'b0', 'w/sub/s.txt': 's0', 'attrs.txt': 'attrs0', 'owned.txt': 'owned0',
		'in1/k.txt': 'k0', 'in1/sub/l.txt': 'l0', 'in2.txt': 'i0',
		# past the inline size too, as batch 3 moves both into a new folder and links them there (the no-copy move): a link and its placement
		# that a cut after the commit loses read as a copy the disk never got, at its right size
		'kept.bin': past_inline('KB'), 'keptdir/k.bin': past_inline('KD')}
	for i in range(6):
		files[f'big/f{i}.txt'] = f'big{i}'
	files['big/inner/f.txt'] = 'bi'
	for i, (rel, text) in enumerate(sorted(files.items())):
		put_text(monitor, rel, text, T0 + i * 1000000000)
	os.symlink('a/x.txt', os.path.join(monitor, 'lnk'))
	os.symlink('/etc/hostname', os.path.join(monitor, 'abs'))
	# a user's relative link leading up, the same shape as a daemon link until its version name
	os.symlink('../a/x.txt', os.path.join(monitor, 'g', 'up'))
	# what else a version must keep: a file's and a folder's attributes, an owner, a folder's mode
	os.setxattr(os.path.join(monitor, 'attrs.txt'), 'user.tag', b'file')
	os.setxattr(os.path.join(monitor, 'a'), 'user.tag', b'folder')
	os.chown(os.path.join(monitor, 'owned.txt'), 1234, 1235)
	os.chmod(os.path.join(monitor, 'c'), 0o750)
	# folder times as a settled tree has them
	for root, _, _ in os.walk(monitor, topdown=False):
		os.utime(root, ns=(T0, T0 + 500))


def apply_batch1(monitor: str) -> list:
	put_text(monitor, 'top.txt', 't1')
	put_text(monitor, 'a/new1.txt', 'n1')
	os.remove(os.path.join(monitor, 'c/keep.txt'))
	return [(False, 'modify', 'top.txt', None), (False, 'create', 'a/new1.txt', None), (False, 'delete', 'c/keep.txt', None)]


def apply_batch2(monitor: str) -> list:
	put_text(monitor, 'a/x.txt', 'ax2')
	put_text(monitor, 'b/w.txt', 'w2')
	put_text(monitor, 'e0.txt', 'e0')
	return [(False, 'modify', 'a/x.txt', None), (False, 'modify', 'b/w.txt', None), (False, 'create', 'e0.txt', None)]


def expected_of(now: dict, prev: dict) -> dict:
	'''
	What a version holds of the monitored tree now, its last version holding prev: a file that cannot be read keeps its
	last copy, and one with no last copy is not there.
	'''
	out = dict(now)
	for rel in now:
		if rel.endswith(UNREADABLE):
			if prev.get(rel) is not None and prev[rel].kind == 'f':
				out[rel] = prev[rel]
			else:
				del out[rel]
	return out


def build_base(job, **options) -> dict:
	'''Batches 0-2 of the crash vault, options over OPTIONS; {version number: what it must hold}.'''
	os.makedirs(job.job_vault, exist_ok=True)
	seed_base(job.monitor)
	expected = {0: snapshot_tree(job.monitor)}
	_, manifest, committed = rv.do_backup(OrderedDict(), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault, matched_since=time.time_ns(), **{**OPTIONS, **options})
	manifest.close()
	assert committed is True
	for number, apply_batch in ((1, apply_batch1), (2, apply_batch2)):
		events = apply_batch(job.monitor)
		expected[number] = snapshot_tree(job.monitor)
		backup_events(job, events, **options)
	return expected


def change_batch3(monitor: str) -> list:
	'''Change the monitored tree as batch 3 does; its events, as (is_dir, event, rel, moved_from rel or None).'''
	def at(rel):
		return os.path.join(monitor, rel)
	put_text(monitor, 'n1.txt', 'n1')
	put_text(monitor, 'newf/a.txt', 'na')
	put_text(monitor, 'newf/sub/b.txt', 'nb')
	# moved into a folder of the batch, as the watcher records it when a take lands between the folder's create and the move
	os.mkdir(at('movein'))
	os.rename(at('in1'), at('movein/in1'))
	os.rename(at('in2.txt'), at('movein/in2.txt'))
	put_text(monitor, 'a/x.txt', 'ax3')
	put_text(monitor, 'b/y.txt', 'y3a')
	put_text(monitor, 'b/y.txt', 'y3b')
	os.remove(at('c/z.txt'))
	shutil.rmtree(at('big'))
	os.rename(at('d/g'), at('y'))
	shutil.rmtree(at('d'))
	os.rename(at('a/sub'), at('e'))
	put_text(monitor, 'e/m.txt', 'new')
	put_text(monitor, 'e/new.txt', 'n')
	put_text(monitor, 'e/deep/k.txt', 'k3')
	os.rename(at('s1'), at('tmp'))
	os.rename(at('s2'), at('s1'))
	os.rename(at('tmp'), at('s2'))
	os.rename(at('f1.txt'), at('t'))
	os.rename(at('f2.txt'), at('f1.txt'))
	os.rename(at('t'), at('f2.txt'))
	put_text(monitor, 'q.txt', 'q3')
	os.remove(at('q.txt'))
	os.rename(at('chain1.txt'), at('chain2.txt'))
	os.rename(at('chain2.txt'), at('chain3.txt'))
	os.chmod(at('b'), 0o700)
	os.remove(at('r.txt'))
	os.mkdir(at('r.txt'))
	put_text(monitor, 'r.txt/in.txt', 'rin')
	shutil.rmtree(at('rr'))
	put_text(monitor, 'rr', 'rr is a file')
	os.remove(at('lnk'))
	os.symlink('b/y.txt', at('lnk'))
	os.chmod(at('top.txt'), 0o600)
	put_text(monitor, 'g/h/i/j.txt', 'j3')
	os.remove(at('g/h/i/gone.txt'))
	put_text(monitor, 'g/h/i/new.txt', 'gn')
	# a folder copied over the folder already there, the collapse leaving one create: a file that cannot be read keeps its
	# last copy, and one never copied is not there
	os.remove(at('w/old.txt'))
	put_text(monitor, f'w/x{UNREADABLE}', 'b3')
	put_text(monitor, f'w/fresh{UNREADABLE}', 'f3')
	put_text(monitor, 'w/sub/s.txt', 's3')
	put_text(monitor, 'w/new.txt', 'wn')
	put_text(monitor, BAD_NAME, 'bad name')
	put_text(monitor, NEWLINE_NAME, 'newline name')
	# the no-copy move: a file and a folder moved into a folder of the batch, unchanged. The watcher keeps no move into a folder new to the
	# batch: each source's move-out expires into its delete, and the new folder's create takes what it holds. The deletes give the names
	# (released_names()), so the copy step links both files to their old copies in the version before (copy_or_link(), link_kept())
	os.mkdir(at('reused'))
	os.rename(at('kept.bin'), at('reused/kept.bin'))
	os.rename(at('keptdir'), at('reused/keptdir'))
	# an rm -r has a delete for each entry before the folder's own, as the watcher gives them: the whole folder goes into the version before by one
	# exchange, one with a file moved out of it first (d) entry by entry
	return [(True, 'create', 'w', None), (True, 'create', 'movein', None), (True, 'move', 'movein/in1', 'in1'), (False, 'move', 'movein/in2.txt', 'in2.txt'),
		(False, 'modify', 'g/h/i/j.txt', None), (False, 'delete', 'g/h/i/gone.txt', None), (False, 'create', 'g/h/i/new.txt', None),
		(False, 'delete', 'c/z.txt', None), *((False, 'delete', f'big/f{i}.txt', None) for i in range(6)),
		(False, 'delete', 'big/inner/f.txt', None), (True, 'delete', 'big/inner', None), (True, 'delete', 'big', None),
		(False, 'move', 'y', 'd/g'), (False, 'delete', 'd/h', None), (True, 'delete', 'd', None),
		(True, 'move', 'e', 'a/sub'), (False, 'modify', 'e/m.txt', None), (False, 'create', 'e/new.txt', None), (False, 'modify', 'e/deep/k.txt', None),
		(True, 'move', 'tmp', 's1'), (True, 'move', 's1', 's2'), (True, 'move', 's2', 'tmp'),
		(False, 'move', 't', 'f1.txt'), (False, 'move', 'f1.txt', 'f2.txt'), (False, 'move', 'f2.txt', 't'),
		(False, 'modify', 'q.txt', None), (False, 'delete', 'q.txt', None),
		(False, 'move', 'chain2.txt', 'chain1.txt'), (False, 'move', 'chain3.txt', 'chain2.txt'),
		(True, 'attrib', 'b', None),
		(False, 'delete', 'r.txt', None), (True, 'create', 'r.txt', None),
		(False, 'delete', 'rr/inside.txt', None), (True, 'delete', 'rr', None), (False, 'create', 'rr', None),
		(False, 'create', 'n1.txt', None), (True, 'create', 'newf', None), (False, 'modify', 'a/x.txt', None), (False, 'modify', 'b/y.txt', None), (False, 'modify', 'b/y.txt', None),
		(False, 'delete', 'lnk', None), (False, 'create', 'lnk', None), (False, 'attrib', 'top.txt', None),
		(False, 'create', BAD_NAME, None), (False, 'create', NEWLINE_NAME, None),
		(False, 'delete', 'kept.bin', None), (True, 'delete', 'keptdir', None), (True, 'create', 'reused', None)]


def apply_batch3(job) -> OrderedDict:
	'''
	Change the monitored tree as batch 3 does; its backup entries. Its raw events are kept beside the job, for the crash child.
	'''
	monitor = job.monitor
	raw = raw_events(monitor, change_batch3(monitor))
	with open(os.path.join(job.root, BATCH3_FILE), 'wb') as f:
		pickle.dump(list(raw), f)
	return rv.change_events_to_backup_entries(deque(raw), monitor)


def batch3_of(job) -> tuple:
	'''(backup entries, touched scopes) of the batch apply_batch3() kept beside job, for a backup of it.'''
	with open(os.path.join(job.root, BATCH3_FILE), 'rb') as f:
		raw = deque(pickle.load(f))
	return rv.change_events_to_backup_entries(deque(raw), job.monitor), rv.touched_scopes(raw, job.monitor)


def after_retries(job_vault: str, expected: dict) -> dict:
	'''
	expected (versions 1 to 3) as the vault's newest version asks: a retry after the commit compares again, finds the file
	that cannot be read still differing and makes one more version holding what version 3 holds, which keep-N pays for. So
	the kept versions are the KEEP up to the newest, from version 3 on holding what it holds.
	'''
	numbers = [number for number in map(version_number, os.listdir(job_vault)) if number is not None]
	newest = max(numbers, default=3)
	if newest <= 3:
		return expected
	return {number: expected[min(number, 3)] for number in range(newest - KEEP + 1, newest + 1)}


def link_shape_wrong(job_vault: str) -> list:
	'''
	What is wrong with the shape the no-copy move's links leave in job_vault (spec section 9), as lines; [] when right. A line for each
	committed version that holds two paths on one inode (paths_sharing_an_inode()): no move leaves one, so neither may a link, as a change
	synced onto one would reach the other. One for a version holding a link the look cannot read to its end (the ValueError of
	paths_sharing_an_inode(): one that leads nowhere, or one whose text a power cut lost), as what it would reach is unread, never "no
	sharing": check_vault() names such a link of a version too, so a line here fails no state it passes. And one when what
	rv.measure_previous() counts of the older of the two newest committed versions, measured against the newer (as a roll-forward measures
	the newest committed version against its cut tree), differs from the oracle's count of it over the committed versions (sizes_by_newest_holder()). A cut batch's tree is no version yet, and is
	left out of both: an inode the older of the two shares with that tree alone (an earlier batch's no-copy move linked it into the tree the
	cut batch's hand-over renamed) would be the tree's to the oracle counting the tree, and is the older's to measure_previous() of the two, so a
	right vault would differ. The checks of check_vault() and view_truth.wrong_lists() are theirs.
	'''
	lines = []
	# the newest first
	folders = committed_folders(job_vault)
	for name in folders:
		try:
			shared = paths_sharing_an_inode(job_vault, name)
		except ValueError as e:
			lines.append(f'V{version_number(name)}: {e}')
			continue
		if shared:
			lines.append(f'V{version_number(name)}: paths of one inode: {shared}')
	if len(folders) > 1:
		before = version_number(folders[1])
		measured = rv.measure_previous(os.path.join(job_vault, folders[1]), os.path.join(job_vault, folders[0]))
		counted = sizes_by_newest_holder(job_vault, folders)[before]
		if measured != counted:
			lines.append(f'V{before}: measure_previous() counts {measured} (bytes, inodes) of what it alone holds, the oracle {counted}')
	return lines


# options: what every batch of this vault runs with, over OPTIONS
CrashVault = namedtuple('CrashVault', ['job', 'template', 'base', 'expected', 'options'], defaults=[{}])


def prepare(root: str, **options) -> CrashVault:
	'''
	The crash vault under root (on a mount of REVERB_CRASH_ROOT's, when the caller chose it): built by the real daemon, in
	this process, under isolated_runtime(), so call it from a test, not from a fixture wider than a test's. base is what
	each version must hold before batch 3 ({0, 1, 2}), expected after it ({1, 2, 3}). The monitored tree stays as batch 3
	left it: restore() puts back only the vault, so what a retry compares has the ctimes a real restart would see.
	'''
	job = create_job(root)
	base = build_base(job, **options)
	template = os.path.join(root, 'template')
	subprocess.run(['cp', '-a', job.vault, template], check=True)
	apply_batch3(job)
	subprocess.run(['cp', '-a', job.monitor, monitor_template(job)], check=True)
	after = expected_of(snapshot_tree(job.monitor), base[2])
	return CrashVault(job, template, base, {1: base[1], 2: base[2], 3: after}, options)


def monitor_template(job) -> str:
	return os.path.join(job.root, 'monitor_template')


def restore(vault: CrashVault) -> None:
	'''The vault back as batch 2 left it. A vault that is a mount point, a pool's, stays one.'''
	if os.path.ismount(vault.job.vault):
		shutil.rmtree(vault.job.job_vault)
		subprocess.run(['cp', '-a', os.path.join(vault.template, vault.job.job_name), vault.job.vault], check=True)
		return
	shutil.rmtree(vault.job.vault)
	subprocess.run(['cp', '-a', vault.template, vault.job.vault], check=True)


def restore_monitor(vault: CrashVault) -> None:
	'''The monitored tree back as batch 3 left it, for a test that changed it: its names, contents, modes and times, though not its ctimes.'''
	shutil.rmtree(vault.job.monitor)
	subprocess.run(['cp', '-a', monitor_template(vault.job), vault.job.monitor], check=True)
