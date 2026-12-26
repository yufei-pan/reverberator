'''
Random batches through the real watcher on real inotify: folders made, files and folders moved (into new folders most of all),
written, removed, moved out of the tree and back in, given another mode or time, links made, a file where a folder of its name was
and the other way round, files copied into a new folder under their own names or others and then removed (a
twin, poked one time in two), with takes landing anywhere. After each round everything settles, a marker goes into every folder
(one with no working watch shows then), and the newest version must equal the tree. The tests behind it are hand-picked orders;
this found what they did not.

The sample that runs with the suite is small, so it cannot rot. REVERB_WATCH_FUZZ=<seeds> runs that many, from seed
REVERB_WATCH_FUZZ_FROM (0 by default). A failure prints its seed and every step and batch before it: to run it alone,
REVERB_WATCH_FUZZ=1 REVERB_WATCH_FUZZ_FROM=<seed>. The same seed gives the same steps, but not the same interleaving with the
watcher, so a failure may need several runs to show again.

Besides the version equalling the tree, the suite's ground truth plugin (tests/version_view_ground_truth.py) checks that no
older version changed, and each change list's size record; after each round no version holds two paths on one inode
(paths_sharing_an_inode()), where a change synced onto one would reach the other. At the end each change of a version is named by its
change list (unlisted_changes()), each version as it read when it was made: under Only Sync Attributes a chmod goes onto the file the
version before shares, so read later both hold the new mode and the row alone tells it. Each checked row describes its entry (rows_match_vault()), and a comparison of the whole tree, as a
start makes it, finds nothing and makes no version.
'''
import os
import random
import shutil
import time

import pytest

import reverberator as rv
from tests.harness import committed_versions, run_backup
from tests.test_moves_into_new_folders import live_view, session, version_view  # session is the fixture
from tests.vault_oracle import paths_sharing_an_inode, read_view, rows_match_vault, unlisted_changes, version_number

pytestmark = pytest.mark.inotify

SEEDS = int(os.environ.get('REVERB_WATCH_FUZZ', '64'))
FIRST = int(os.environ.get('REVERB_WATCH_FUZZ_FROM', '0'))
ROUNDS = 8
FOLDER_NAMES = ['a', 'b', 'c', 's', 't']
# s is a folder's name too: a name that changes its kind, which the collapse keeps under two keys
FILE_NAMES = ['f', 'g', 'h', 's']
TREE = {'a/f': 'a' * 3000, 'a/s/g': 'b' * 3000, 'a/s/t/h': 'c' * 3000, 'b/f': 'd' * 3000, 'b/s/g': 'e' * 3000, 'c/h': 'f' * 3000, 'f': 'g' * 3000, 'g': 'h' * 3000, 'keep/': None}
# by name and by place, for a seed in six
PATTERNS = ['t/', '/n0/c/', '/a/n1/', '/keep/s/']


def folders_of(root):
	# a link to a folder is a name like a file's (files_of()): nothing is made in what it leads to by its name, and rm removes it
	return [os.path.relpath(os.path.join(base, name), root) for base, names, _ in os.walk(root) for name in names if not os.path.islink(os.path.join(base, name))]


def files_of(root):
	return [os.path.relpath(os.path.join(base, name), root) for base, folders, names in os.walk(root)
		for name in names + [name for name in folders if os.path.islink(os.path.join(base, name))] if not name.startswith(('.probe', 'mark'))]


def step(r, monitor, outside, log):
	'''One random operation; what it did goes to log. One that fails (a folder into itself, a name taken) is logged as failed.'''
	folders, files = folders_of(monitor), files_of(monitor)
	where = lambda: r.choice(['.'] + folders)
	at = lambda rel: os.path.normpath(os.path.join(monitor, rel))
	into = lambda source, names: r.choice([os.path.basename(source), r.choice(names)])
	kind = r.choices(['mkdir', 'mvd', 'mvf', 'write', 'append', 'rm', 'rmtree', 'out', 'in', 'mvd_new', 'mvf_new', 'twin', 'chmod', 'touch', 'link'],
		[4, 6, 4, 2, 1, 1, 3, 2, 2, 8, 5, 3, 2, 2, 2])[0]
	try:
		if kind == 'mkdir':
			path = os.path.normpath(os.path.join(where(), r.choice(FOLDER_NAMES)))
			log.append(('mkdir', path))
			os.makedirs(at(path))
		elif kind == 'mvd' and folders:
			source, path = r.choice(folders), os.path.normpath(os.path.join(where(), r.choice(FOLDER_NAMES)))
			log.append(('mv', source, path))
			os.rename(at(source), at(path))
		elif kind == 'mvf' and files:
			source = r.choice(files)
			path = os.path.normpath(os.path.join(where(), r.choice(FILE_NAMES + [os.path.basename(source)])))
			log.append(('mv', source, path))
			os.rename(at(source), at(path))
		elif kind in ('mvd_new', 'mvf_new'):
			# the shape under test: mkdir n; mv x n/x, or under another name ( mv x n/y )
			pool = folders if kind == 'mvd_new' else files
			if pool:
				source = r.choice(pool)
				new = os.path.normpath(os.path.join(where(), 'n%d' % r.randrange(3)))
				log.append(('mkdir', new))
				os.makedirs(at(new))
				path = os.path.join(new, into(source, FOLDER_NAMES if kind == 'mvd_new' else FILE_NAMES))
				log.append(('mv', source, path))
				os.rename(at(source), at(path))
		elif kind == 'twin' and files:
			# pin: the no-copy move's links (Task 4) under random batches, so it passes on the code it checks: a copy of a file (shutil.copy2:
			# its bytes, mode and times) into a new folder under its own name or another, then the file removed, so the batch deletes the name the
			# twin's path holds, or that entry alone. An unpoked twin can be linked to its source's old copy only when the source is unchanged since the version
			# before and its delete and the copy land in one batch; a poked one (other bytes than its source's, the same size and times) only
			# to an old copy that holds its very bytes, as only the compare tells (a twin of a poked twin, poked again, holds the first
			# source's). The step asserts neither: the round's oracles below are the bytes and the shape
			source = r.choice(files)
			folder, k = where(), r.randrange(3)
			# a free name, so the step is made: an earlier twin, mvd_new or mvf_new may have taken n<k> there
			while os.path.lexists(at(os.path.join(folder, 'n%d' % k))):
				k += 1
			new = os.path.normpath(os.path.join(folder, 'n%d' % k))
			copy, poked = os.path.join(new, into(source, FILE_NAMES)), r.random() < 0.5
			log.append(('twin', source, copy, poked))
			os.makedirs(at(new))
			shutil.copy2(at(source), at(copy))
			if poked:
				# a byte inside the file flipped, its times put back, as test_moves_into_new_folders.py's Session.apply() pokes but always to
				# other bytes (a twin of a poked twin already begins with what that poke writes); no file of the fuzz is empty
				st = os.lstat(at(copy))
				with open(at(copy), 'r+b') as f:
					first = f.read(1)
					f.seek(0)
					f.write(bytes([first[0] ^ 0xff]))
				os.utime(at(copy), ns=(st.st_atime_ns, st.st_mtime_ns))
			os.remove(at(source))
		elif kind == 'write':
			path = os.path.normpath(os.path.join(where(), r.choice(FILE_NAMES)))
			log.append(('write', path))
			open(at(path), 'w').write(str(r.random()) * 50)
		elif kind == 'append' and files:
			path = r.choice(files)
			log.append(('append', path))
			open(at(path), 'a').write('z')
		elif kind == 'chmod' and (folders or files):
			path = r.choice(folders + files)
			# of what a link leads to, as chmod does
			mode = r.choice([0o700, 0o750, 0o755] if os.path.isdir(at(path)) else [0o600, 0o640, 0o644])
			log.append(('chmod', path, oct(mode)))
			os.chmod(at(path), mode)
		elif kind == 'touch' and (folders or files):
			path = r.choice(folders + files)
			log.append(('touch', path))
			st = os.stat(at(path))
			os.utime(at(path), ns=(st.st_atime_ns, st.st_mtime_ns - r.randrange(1, 10 ** 10)))
		elif kind == 'link':
			# ln -s: to a file, a folder or nothing, whatever that name is beside it
			path, text = os.path.normpath(os.path.join(where(), r.choice(FILE_NAMES + FOLDER_NAMES))), r.choice(FILE_NAMES + FOLDER_NAMES)
			log.append(('link', path, text))
			os.symlink(text, at(path))
		elif kind == 'rm' and files:
			path = r.choice(files)
			log.append(('rm', path))
			os.remove(at(path))
		elif kind == 'rmtree' and folders:
			path = r.choice(folders)
			log.append(('rmtree', path))
			shutil.rmtree(at(path))
		elif kind == 'out' and (folders or files):
			source = r.choice(folders + files)
			log.append(('out', source))
			os.rename(at(source), os.path.join(outside, f'{len(log)}_{os.path.basename(source)}'))
		elif kind == 'in':
			held = os.listdir(outside)
			if held:
				source = r.choice(held)
				path = os.path.normpath(os.path.join(where(), source.split('_', 1)[1]))
				log.append(('in', source, path))
				os.rename(os.path.join(outside, source), at(path))
	except OSError as e:
		log.append(('failed', os.strerror(e.errno)))


def jitter(monkeypatch, r):
	'''Small random delays around every watch added and every read, so the watcher lags the steps by different amounts.'''
	real_add, real_read = rv.inotify_simple.INotify.add_watch, rv.inotify_simple.INotify.read
	def add_watch(inotify, path, mask):
		time.sleep(r.choice([0, 0, 0.00005, 0.0002, 0.001]))
		wd = real_add(inotify, path, mask)
		time.sleep(r.choice([0, 0, 0.00005, 0.0002, 0.001]))
		return wd
	def read(inotify, *args, **kwargs):
		time.sleep(r.choice([0, 0.0001, 0.0005, 0.002]))
		return real_read(inotify, *args, **kwargs)
	monkeypatch.setattr(rv.inotify_simple.INotify, 'add_watch', add_watch)
	monkeypatch.setattr(rv.inotify_simple.INotify, 'read', read)


@pytest.fixture
def folders_removed(tmp_path):
	'''Asked for before session, so torn down after its watcher stopped: a seed's folders go with it, as thousands of seeds leave millions of inodes.'''
	yield
	shutil.rmtree(tmp_path, ignore_errors=True)


@pytest.mark.parametrize('seed', range(FIRST, FIRST + SEEDS))
def test_random_batches_end_as_the_tree(folders_removed, session, job, tmp_path, monkeypatch, seed):
	r = random.Random(seed)
	outside = str(tmp_path / 'outside')
	os.makedirs(outside)
	patterns = PATTERNS if seed % 6 == 5 else []
	# half of the seeds hand the vault's state and its open database from batch to batch, as the daemon does; in the others each batch reads the vault anew
	one = session(TREE, only_sync_attributes=r.random() < 0.7, patterns=patterns, carried=seed % 8 >= 4)
	if seed % 4 == 3:
		jitter(monkeypatch, random.Random(seed + 1))
	log = []
	views = {}
	def as_made():
		for name in map(os.path.basename, committed_versions(job)):
			if version_number(name) not in views:
				views[version_number(name)] = read_view(job.job_vault, name)
	as_made()
	real_back_up = one.back_up
	def back_up(batch):
		log.append(('batch', [(e.event, 'D' if e.is_dir else 'F', os.path.relpath(e.path, job.monitor), e.moved_from and os.path.relpath(e.moved_from, job.monitor))
			for e in batch if '.probe' not in e.path and e.event != 'attrib']))
		given = real_back_up(batch)
		as_made()
		return given
	one.back_up = back_up
	def kept(views):
		def left_out(rel, view):
			parts = rel.split('/')
			return any(one.skip_list.skips('/'.join(parts[:i]) + ('/' if i < len(parts) or view[0] == 'd' else '')) for i in range(1, len(parts) + 1))
		return {rel: view for rel, view in views.items() if not left_out(rel, view)}
	def fail(what):
		pytest.fail(f'seed {seed}: {what}\nrun it alone: REVERB_WATCH_FUZZ=1 REVERB_WATCH_FUZZ_FROM={seed}\nsteps and batches:\n' + '\n'.join(map(str, log)), pytrace=False)
	for rnd in range(ROUNDS):
		log.append(('round', rnd))
		timing = r.choice(['unread', 'unread', 'at_once', 'apart'])
		count = r.randrange(2, 9)
		def run(n):
			for _ in range(n):
				step(r, job.monitor, outside, log)
				if timing == 'apart':
					time.sleep(0.003)
		if timing == 'unread':
			# the first steps are all done before the watcher reads any of them
			held = r.randrange(1, count + 1)
			log.append(('hold',))
			with one.unread():
				run(held)
			log.append(('release',))
			if r.random() < 0.5:
				time.sleep(r.choice([0.002, 0.02, 0.1]))
			run(count - held)
		else:
			run(count)
		if r.random() < 0.3:
			# a take landing anywhere, as a max delay's does, with its backup and more changes behind it
			log.append(('take',))
			with one.lock:
				batch = one.queue.take()
			one.flag.clear()
			one.back_up(batch)
			run(r.randrange(0, 3))
		one.back_up_next()
		time.sleep(0.01)
		one.back_up_next()
		log.append(('markers',))
		for folder in ['.'] + folders_of(job.monitor):
			open(os.path.join(job.monitor, folder, f'mark{rnd}'), 'w').write('m')
		one.back_up_next()
		version, tree = version_view(job), kept(live_view(job))
		if version != tree:
			fail(f'round {rnd}: ' + str({rel: ('MISSING' if rel not in version else 'present', 'MISSING' if rel not in tree else 'present', version.get(rel, [None])[1:2] == tree.get(rel, [None])[1:2])
				for rel in sorted(set(version) | set(tree)) if version.get(rel) != tree.get(rel)}))
		# a link of the no-copy move joins a path of the newest version to one of the version before, never two paths of one version
		for folder in map(os.path.basename, committed_versions(job)):
			try:
				shared = paths_sharing_an_inode(job.job_vault, folder)
			except ValueError as e:
				fail(f'round {rnd}: {e}')
			if shared:
				fail(f'round {rnd}: {folder} holds paths on one inode: {shared}')
	# a version no batch of this run made would be read only now, with the later changes on the files it shares
	unread = [name for name in map(os.path.basename, committed_versions(job)) if version_number(name) not in views]
	assert not unread, f'seed {seed}: {unread} were not read as they were made'
	unlisted = unlisted_changes(job.job_vault, job.monitor, views, raced=True)
	if unlisted:
		fail('changes that no row of their change list names: ' + '\n'.join(unlisted[:10]))
	rows = rows_match_vault(job.job_vault)
	if rows:
		fail('rows that do not describe their entry: ' + '\n'.join(rows[:10]))
	made = committed_versions(job)
	again = run_backup(job, matched_since=time.time_ns(), **one.options)
	if again != made:
		newest = next(name for name in os.listdir(job.job_vault) if rv.change_list_names(name, os.path.basename(again[-1])))
		fail('a comparison of the whole tree still found: ' + str([row[::2] for row in rv.iter_change_list(os.path.join(job.job_vault, newest))]))
