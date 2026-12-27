'''
Users' symlinks whose text has the form of the vault's own links (round 8): pruning, history, restore and the attribute sync
keep them as links, and no other file's copy moves, changes or disappears in any kept version. Since round 0.56 design R reads
every link that is not its forward link as a user's (the 0.54 tests of this module, which told a user's link from a chain link by
its version's moves, went with the 0.54 reader). Most tests invert one of the investigation's repros, each of which passed while its
bug was there.
'''
import errno
import os
import shutil
import stat
from collections import deque, OrderedDict
import pytest
import TSVZ
import reverberator as rv
from tests.harness import create_job, seed_monitor, run_backup, event_entry, write_rule
from tests.vault_oracle import users_text

pytestmark = pytest.mark.unit

T1 = '2021-01-02_00-00-00_-0800'


def fresh_job(tmp_path, tree=None):
	'''A job whose V0 holds tree: by default a private D/secret and keep.'''
	job = create_job(str(tmp_path))
	seed_monitor(job, {'D/secret': 'secret', 'keep': 'k'} if tree is None else tree)
	if os.path.exists(os.path.join(job.monitor, 'D/secret')):
		os.chmod(os.path.join(job.monitor, 'D/secret'), 0o600)
	run_backup(job)
	return job


def latest(job):
	return rv.list_versions(job.job_vault)[-1]


def add_user_link(job, rel, text, **kwargs):
	'''The monitored symlink rel -> text (its folder made too), backed up as the watcher queues it: a create.'''
	folder = os.path.dirname(rel)
	entries = OrderedDict()
	if folder and not os.path.isdir(os.path.join(job.monitor, folder)):
		os.makedirs(os.path.join(job.monitor, folder))
		entries.update([event_entry(job, folder + '/', 'create')])
	os.symlink(text, os.path.join(job.monitor, rel))
	if not entries:
		entries.update([event_entry(job, rel, 'create')])
	run_backup(job, entries, **kwargs)
	return latest(job)


def bump(job, n, **kwargs):
	'''n more versions, each modifying keep.'''
	for i in range(n):
		with open(os.path.join(job.monitor, 'keep'), 'w') as f:
			f.write(f'{i}-{len(rv.list_versions(job.job_vault))}')
		run_backup(job, OrderedDict([event_entry(job, 'keep', 'modify')]), **kwargs)


def chain_text(version_name, rel):
	'''The text the referenced copy writes for rel, linking it to the version named version_name.'''
	return '../' * (rel.count('/') + 1) + f'{version_name}/{rel}'


def holds_user_link(job, version, rel, text):
	'''Whether version holds the user's link rel -> text: the link itself, with ./ before a text of the form of the vault's own (users_text()). The loop below follows 0.54's backward chain links down to it, which a
	design R vault never holds (the daemon's links point forward), so its second step never matches.'''
	below = {kept.number: kept for kept in rv.list_versions(job.job_vault)}
	while True:
		path = os.path.join(version.path, rel)
		if not os.path.islink(path):
			return False
		found = os.readlink(path)
		if users_text(found) == text:
			return True
		version = below.get(version.number - 1)
		if version is None or found != chain_text(version.name, rel):
			return False


def snapshot(job, versions, links):
	'''
	What each of versions holds, as the kernel reads it through the daemon's forward links: every rel, each file's bytes, mode,
	owner and mtime, each folder's mode and owner; a link to a folder (a forward link of the daemon's, which iter_tree_entries() gives
	as a file) by its text, as read through it the open of a folder fails (round 0.56.1 spec section 14, t18: at keep 3 and 4 a version
	holds one); a rel of links (rel -> the user's text) as whether it is that link.
	'''
	seen = {}
	for version in versions:
		held = {}
		for path, rel, is_dir in rv.iter_tree_entries(version.path):
			if rel in links:
				held[rel] = ('user link', holds_user_link(job, version, rel, links[rel]))
			elif is_dir:
				st = os.lstat(path)
				held[rel] = ('folder', st.st_mode, st.st_uid, st.st_gid)
			elif os.path.islink(path) and os.path.isdir(path):
				held[rel] = ('folder link', os.readlink(path))
			elif not os.path.exists(path):
				held[rel] = ('broken', os.readlink(path))
			else:
				st = os.stat(path)
				with open(path, 'rb') as f:
					held[rel] = ('file', f.read(), st.st_mode, st.st_uid, st.st_gid, st.st_mtime_ns)
		seen[version.number] = held
	return seen


@pytest.fixture
def pruning_keeps(monkeypatch):
	'''
	watch(job, links) checks every removal of the oldest version from then on (design R's, prune_tree_version()): each kept version holds
	what it held before, as snapshot() reads it. Returns the list of what each removal returned.
	'''
	removals = []
	def watch(job, links):
		real = rv.prune_tree_version
		def checked(vault_info_dict, *args, **kwargs):
			kept = rv.list_versions(job.job_vault)[1:]
			before = snapshot(job, kept, links)
			removed = real(vault_info_dict, *args, **kwargs)
			after = snapshot(job, [version for version in rv.list_versions(job.job_vault) if version.number in before], links)
			assert after == before
			removals.append(removed)
			return removed
		monkeypatch.setattr(rv, 'prune_tree_version', checked)
		return removals
	return watch


def command(tmp_path, capsys, *argv):
	capsys.readouterr()
	code = rv.run_command([*argv, '--rule', str(tmp_path / 'rule.tsv'), '--state_dir', str(tmp_path / 'state')])
	out = capsys.readouterr()
	return code, out.out, out.err


# --- pruning ---


def test_pruning_keeps_a_user_link_naming_a_missing_file(tmp_path, pruning_keeps):
	# repro test_r8_prune: removed as a dangling chain link
	job = fresh_job(tmp_path)
	text = f'../../{latest(job).name}/no/such/file'
	add_user_link(job, 'a/U', text)
	removals = pruning_keeps(job, {'a/U': text})
	bump(job, 3, keep_n_versions=2)
	# a prune ran, and two versions are kept (final review, t36-2: the removals were never read, so a retention that never pruned passed)
	assert any(removed != (0, 0) for removed in removals), removals
	assert len(rv.list_versions(job.job_vault)) == 2
	assert all(holds_user_link(job, version, 'a/U', text) for version in rv.list_versions(job.job_vault))


def test_a_user_link_naming_a_folder_never_wedges_pruning(tmp_path, pruning_keeps, monkeypatch):
	# repro test_r8_folder_target: the folder's rename onto the link failed at every prune, so retention stopped for good
	job = fresh_job(tmp_path)
	text = f'../../{latest(job).name}/D'
	add_user_link(job, 'a/U', text)
	renamed = []
	real_rename = os.rename
	def recording_rename(source, dest, *args, **kwargs):
		if os.path.isdir(source) and not os.path.islink(source):
			renamed.append((os.fspath(source), os.fspath(dest)))
		return real_rename(source, dest, *args, **kwargs)
	monkeypatch.setattr(rv.os, 'rename', recording_rename)
	pruning_keeps(job, {'a/U': text})
	bump(job, 6, keep_n_versions=2)
	assert [version.number for version in rv.list_versions(job.job_vault)] == [6, 7]
	# the user's link copy itself is moved on as the versions go, but never a folder onto it
	assert not [pair for pair in renamed if pair[1].endswith('/a/U')]
	assert all(holds_user_link(job, version, 'a/U', text) for version in rv.list_versions(job.job_vault))


# --- history and restore ---


def test_restore_gives_a_user_link_naming_a_folder_as_the_link(tmp_path, capsys):
	# repro test_r8_folder_target: restore made a private folder in the link's place and failed each file in it
	job = fresh_job(tmp_path)
	text = f'../../{latest(job).name}/D'
	add_user_link(job, 'a/U', text)
	bump(job, 1)
	write_rule(job)
	versions = rv.list_versions(job.job_vault)
	assert rv.path_kind(job.job_vault, versions, 'a/U') == 'file'
	code, out, err = command(tmp_path, capsys, 'history', os.path.join(job.monitor, 'a/U'))
	assert code == 0 and 'moved' not in out
	dest = tmp_path / 'out'
	dest.mkdir()
	code, out, err = command(tmp_path, capsys, 'restore', os.path.join(job.monitor, 'a/U'), str(dest), '--version', '2')
	assert code == 0, err
	assert os.path.islink(dest / 'U') and os.readlink(dest / 'U') == text


def test_an_absolute_link_into_a_pruned_version_restores_as_the_link(tmp_path, capsys):
	# repro test_r8_history_restore: called dangling, and refused
	job = fresh_job(tmp_path)
	v0 = latest(job)
	bump(job, 2)
	text = os.path.join(job.job_vault, v0.name, 'D/secret')
	add_user_link(job, 'a/U', text, keep_n_versions=5)
	bump(job, 3, keep_n_versions=3)
	write_rule(job)
	newest = latest(job)
	assert rv.resolve_version_entry(job.job_vault, newest.path, 'a/U', job.monitor).kind == 'symlink'
	dest = tmp_path / 'out'
	dest.mkdir()
	code, out, err = command(tmp_path, capsys, 'restore', os.path.join(job.monitor, 'a/U'), str(dest), '--version', str(newest.number))
	assert code == 0, err
	assert os.readlink(dest / 'U') == text


def test_a_copied_vault_in_the_tree_restores_as_links(tmp_path, capsys):
	# repro test_r8_history_restore: a copy of another vault, whose V2 links x to its V1, a name with this job's V1
	# number: called dangling, and refused
	job = fresh_job(tmp_path)
	bump(job, 1)
	foreign = os.path.join(job.monitor, 'old')
	os.makedirs(os.path.join(foreign, 'V1--2020-01-02_00-00-00_-0800'))
	os.makedirs(os.path.join(foreign, 'V2--2020-01-03_00-00-00_-0800'))
	with open(os.path.join(foreign, 'V1--2020-01-02_00-00-00_-0800', 'x'), 'w') as f:
		f.write('x')
	text = '../V1--2020-01-02_00-00-00_-0800/x'
	os.symlink(text, os.path.join(foreign, 'V2--2020-01-03_00-00-00_-0800', 'x'))
	run_backup(job, OrderedDict([event_entry(job, 'old/', 'create')]))
	bump(job, 1)
	write_rule(job)
	rel = 'old/V2--2020-01-03_00-00-00_-0800/x'
	for version in rv.list_versions(job.job_vault)[2:]:
		assert rv.resolve_version_entry(job.job_vault, version.path, rel, job.monitor).kind == 'symlink'
	dest = tmp_path / 'out'
	dest.mkdir()
	code, out, err = command(tmp_path, capsys, 'restore', os.path.join(job.monitor, 'old'), str(dest), '--version', str(latest(job).number))
	assert code == 0, err
	assert os.readlink(dest / rel) == text


# --- carried from Task 1's reviews ---


def test_a_change_list_is_written_in_a_private_folder(job, monkeypatch):
	# probe haiku3/t_race: a name planted in the job vault, before or while the list is written, never takes the rows
	seed_monitor(job, {'a': 'a'})
	run_backup(job)
	victim = os.path.join(job.root, 'victim')
	with open(victim, 'w') as f:
		f.write('ORIGINAL\n')
	written = []
	real_append = TSVZ.appendLinesTabularFile
	def planting_append(path, *args, **kwargs):
		folder = os.path.dirname(path)
		st = os.lstat(folder)
		written.append((folder, stat.S_ISDIR(st.st_mode), stat.S_IMODE(st.st_mode)))
		# the list's own name behind a dot in the job vault, planted as the rows go in
		planted = os.path.join(job.job_vault, '.' + os.path.basename(path).lstrip('.'))
		if not os.path.lexists(planted):
			os.symlink(victim, planted)
		return real_append(path, *args, **kwargs)
	monkeypatch.setattr(TSVZ, 'appendLinesTabularFile', planting_append)
	with open(os.path.join(job.monitor, 'a'), 'w') as f:
		f.write('a1')
	run_backup(job, OrderedDict([event_entry(job, 'a', 'modify')]))
	monkeypatch.undo()
	assert open(victim).read() == 'ORIGINAL\n'
	folder, is_dir, mode = written[-1]
	assert os.path.dirname(folder) == job.job_vault and os.path.basename(folder).startswith(rv.CHANGE_LIST_FOLDER_PREFIX)
	assert is_dir and mode == 0o700 and not os.path.lexists(folder)
	change_list = rv.list_versions(job.job_vault)[-1].change_list
	assert stat.S_ISREG(os.lstat(change_list).st_mode)
	assert [row.path for row in rv.iter_change_list(change_list)] == [os.path.join(job.monitor, 'a')]


def test_the_scan_removes_a_private_change_list_folder_a_crash_left(job):
	seed_monitor(job, {'a': 'a'})
	run_backup(job)
	left = os.path.join(job.job_vault, rv.CHANGE_LIST_FOLDER_PREFIX + 'abc123')
	os.makedirs(left)
	with open(os.path.join(left, f'V1--{T1}--8.00_KiB-2_ino{rv.CONTENT_FILE_EXTENSION_NAME}'), 'w') as f:
		f.write('path')
	# only a folder of this exact prefix, never through a link, nor another hidden name
	others = [os.path.join(job.job_vault, name) for name in ('.reverberator-change-lis', '.other')]
	for other in others:
		os.makedirs(other)
	outside = os.path.join(job.root, 'outside')
	os.makedirs(outside)
	with open(os.path.join(outside, 'kept'), 'w') as f:
		f.write('k')
	linked = os.path.join(job.job_vault, rv.CHANGE_LIST_FOLDER_PREFIX + 'link')
	os.symlink(outside, linked)
	rv.get_vault_info(job.job_vault)
	assert not os.path.lexists(left)
	assert all(os.path.isdir(other) for other in others)
	assert os.path.islink(linked) and os.path.exists(os.path.join(outside, 'kept'))
	assert [version.number for version in rv.list_versions(job.job_vault)] == [0]


# --- fix round 5 ---

def eio(path):
	return OSError(errno.EIO, os.strerror(errno.EIO), path)


def test_the_scan_reads_a_listed_version_folder_from_its_listing_and_never_stats_it_by_path(tmp_path, monkeypatch, capsys):
	# review8, also 0.43: os.path.exists() is False on any error, so one EIO looking at V0 when the vault was read
	# deleted its change list, and its folder went as an orphan, with every copy V1's links name. The scan has read V0 from its listing alone
	# since Task 2b, so no EIO of a look at its path reaches it: this pins that it makes no stat or lstat of V0's path (a reintroduced
	# os.path.exists() of V0 would be reached by the stand-ins below, which fail os.stat and os.lstat called through the os module; a look by
	# os.scandir, os.listdir, os.access or open of V0, or a DirEntry's own lstat, is not caught). The EIO of the listing itself, which fails the
	# scan, is pinned by test_a_job_vault_that_cannot_be_listed_never_makes_a_new_vault in tests/test_vault_scan.py
	job = fresh_job(tmp_path)
	bump(job, 1)
	v0, v1 = rv.list_versions(job.job_vault)
	inside = [False]
	real_scan = rv.get_vault_info
	def scan(*args, **kwargs):
		inside[0] = True
		try:
			return real_scan(*args, **kwargs)
		finally:
			inside[0] = False
	monkeypatch.setattr(rv, 'get_vault_info', scan)
	real_stat, real_lstat = os.stat, os.lstat
	looked = []
	def failing(real):
		def look(path, *args, **kwargs):
			if inside[0] and os.path.abspath(os.fspath(path)) == v0.path:
				looked.append(path)
				raise eio(path)
			return real(path, *args, **kwargs)
		return look
	monkeypatch.setattr(rv.os, 'stat', failing(real_stat))
	monkeypatch.setattr(rv.os, 'lstat', failing(real_lstat))
	capsys.readouterr()
	info = rv.get_vault_info(job.job_vault)
	monkeypatch.undo()
	# Task 2b: a folder listed with its change list is the list's, and is not looked at again; an error looking at an
	# entry of the listing fails the scan (tests/test_vault_scan.py). So the stand-in above is a guard, not a fault the scan meets: it reads
	# V0 from its listing (os.scandir()), never by path, and was not reached (final review, t36-1: the test passed whatever the handling)
	assert looked == []
	assert os.path.isdir(v0.path) and os.path.isfile(v0.change_list)
	assert list(info.vault_info_dict) == [0, 1] and info.vault_info_dict[0].size == v0.size
	assert open(os.path.join(v1.path, 'D/secret')).read() == 'secret'


# --- the version being written ---

def record_of(job, rel):
	manifest = rv.VaultManifest(job.job_vault)
	try:
		return manifest.lookup(rel)
	finally:
		manifest.close()


def full_comparisons_make_no_version(job, times=3):
	'''Whether times full comparisons, one after another, all find the tree as the vault holds it.'''
	for _ in range(times):
		before = latest(job).number
		run_backup(job)
		if latest(job).number != before:
			return False
	return True


def backup_with_events(job, events):
	'''A batch of the watcher's raw events, collapsed and verified as the backuper runs it; returns what the verification fixed.'''
	verified = []
	real = rv.do_reverb_backup
	def keeping(*args, **kwargs):
		kwargs['verified'] = verified
		return real(*args, **kwargs)
	rv.do_reverb_backup = keeping
	try:
		_, manifest, committed = rv.do_backup(rv.change_events_to_backup_entries(deque(events), job.monitor), job_name=job.job_name,
			monitor_path=job.monitor, vault_path=job.vault, only_sync_attributes=True,
			keep_n_versions=0, backup_size_limit='0', touched=rv.touched_scopes(deque(events), job.monitor))
		manifest.close()
	finally:
		rv.do_reverb_backup = real
	assert committed is True
	return verified


@pytest.mark.parametrize('end', ['user_link', 'referenced'])
def test_an_attribute_sync_of_a_users_link_lands_on_its_own_copy_and_records_the_link(tmp_path, end):
	# repro test_r8_sync_attributes: the sync wrote the link's owner and times onto the entry its text names, in an older
	# version; and the backup recorded the link as that entry, so the next comparison copied it again
	if end == 'user_link':
		job = fresh_job(tmp_path)
		os.symlink('elsewhere', os.path.join(job.monitor, 'D/L'))
		run_backup(job, OrderedDict([event_entry(job, 'D/L', 'create')]))
		target_rel = 'D/L'
	else:
		job = create_job(str(tmp_path))
		seed_monitor(job, {'D/secret': 'secret', 'keep': 'k'})
		run_backup(job)
		target_rel = 'D/secret'
	before = latest(job)
	target = os.path.join(before.path, target_rel)
	target_before = os.lstat(target)
	text = f'../../{before.name}/{target_rel}'
	v_link = add_user_link(job, 'a/U', text)
	record = record_of(job, 'a/U')
	assert (record.kind, record.link) == ('l', './' + text)
	own = os.path.join(v_link.path, 'a/U')
	monitored = os.path.join(job.monitor, 'a/U')
	os.lchown(monitored, 4242, 4242)
	os.utime(monitored, ns=(1_000_000_000, 1_000_000_000), follow_symlinks=False)
	run_backup(job, OrderedDict([event_entry(job, 'a/U', 'attrib')]))
	st = os.lstat(target)
	assert (st.st_uid, st.st_mtime_ns) == (target_before.st_uid, target_before.st_mtime_ns)
	assert (os.lstat(own).st_uid, os.lstat(own).st_mtime_ns, os.readlink(own)) == (4242, 1_000_000_000, './' + text)
	record = record_of(job, 'a/U')
	assert (record.kind, record.link, record.uid) == ('l', './' + text, 4242)
	assert full_comparisons_make_no_version(job)


@pytest.mark.parametrize('form', ['one_up', 'right_depth', 'absolute'])
def test_a_users_link_is_recorded_as_a_link_and_not_copied_again(tmp_path, form):
	# repro test_r8_manifest: the backup recorded the link as the file its text names, so a comparison copied it again
	# (once for a relative link, every time for an absolute one)
	job = fresh_job(tmp_path)
	v0 = latest(job)
	text = {'one_up': f'../{v0.name}/D/secret', 'right_depth': f'../../{v0.name}/D/secret',
		'absolute': os.path.join(job.job_vault, v0.name, 'D/secret')}[form]
	add_user_link(job, 'a/U', text)
	held = text if form == 'absolute' else './' + text
	record = record_of(job, 'a/U')
	assert (record.kind, record.link, record.size, record.hash) == ('l', held, None, None)
	assert full_comparisons_make_no_version(job, 4)
	assert (record_of(job, 'a/U').kind, record_of(job, 'a/U').link) == ('l', held)


def test_a_users_link_a_move_carries_keeps_its_text(tmp_path):
	# repro test_r8_retarget (crafted entries): the replay copied the user's link, then a move to another depth carried
	# the copy along, and the retarget rewrote its text as a chain link's
	job = fresh_job(tmp_path, {'D/secret': 'secret', 'keep': 'k', 'a/old': 'o', 'p/x': 'x'})
	v0 = latest(job)
	text = f'../../{v0.name}/D/secret'
	os.symlink(text, os.path.join(job.monitor, 'a/U'))
	run_backup(job, OrderedDict([event_entry(job, 'a/U', 'create'), event_entry(job, 'p/q/', 'move', 'a/')]))
	v1 = latest(job)
	assert os.readlink(os.path.join(v1.path, 'p/q/U')) == './' + text
	# the files the move carried read as before: the daemon's links point forward, and nothing is re-targeted
	assert open(os.path.join(v1.path, 'p/q/old')).read() == 'o'


def test_a_users_link_made_where_a_folder_moved_from_is_never_retargeted(tmp_path):
	# repro test_r8_retarget: mv a p/q; mkdir a; ln -s TEXT a/U. The replay copies a/ with U, then moves a/ to p/q/,
	# carrying the fresh copy, whose text the retarget rewrote before the verification removed it
	job = fresh_job(tmp_path, {'D/secret': 'secret', 'keep': 'k', 'a/old': 'o', 'p/x': 'x'})
	v0 = latest(job)
	m = job.monitor
	os.rename(os.path.join(m, 'a'), os.path.join(m, 'p/q'))
	os.mkdir(os.path.join(m, 'a'))
	text = f'../../{v0.name}/D/secret'
	os.symlink(text, os.path.join(m, 'a/U'))
	backup_with_events(job, [rv.ChangeEvent(1.0, True, 'move', os.path.join(m, 'p/q'), os.path.join(m, 'a')),
		rv.ChangeEvent(2.0, True, 'create', os.path.join(m, 'a'), None), rv.ChangeEvent(3.0, False, 'create', os.path.join(m, 'a/U'), None)])
	v1 = latest(job)
	# the new a/ is copied after the move ( round 9 ), so the move carries no copy of U, and the link keeps its text
	assert os.readlink(os.path.join(v1.path, 'a/U')) == './' + text and not os.path.lexists(os.path.join(v1.path, 'p/q/U'))
	assert open(os.path.join(v1.path, 'p/q/old')).read() == 'o'


@pytest.mark.skipif(os.geteuid() != 0, reason='needs root: a chown to another owner (the container runs as uid 65534: the final review, t36-5)')
def test_a_setuid_file_keeps_its_bits_through_an_attribute_sync(tmp_path):
	# chown after copystat cleared S_ISUID and S_ISGID, even for root: 0o6755 was stored as 0o755
	job = create_job(str(tmp_path))
	seed_monitor(job, {'bin/tool': 'x', 'keep': 'k'})
	tool = os.path.join(job.monitor, 'bin/tool')
	os.chmod(tool, 0o6755)
	run_backup(job)
	v0 = latest(job)
	assert stat.S_IMODE(os.lstat(os.path.join(v0.path, 'bin/tool')).st_mode) == 0o6755
	os.chown(tool, 4242, 4242)
	os.chmod(tool, 0o6755)
	run_backup(job, OrderedDict([event_entry(job, 'bin/tool', 'attrib')]))
	st = os.lstat(os.path.join(v0.path, 'bin/tool'))
	assert (stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid) == (0o6755, 4242, 4242)
	assert full_comparisons_make_no_version(job, 1)


def test_a_moved_setuid_file_keeps_its_bits(tmp_path):
	# the move syncs the file's attributes onto the copy it lands on
	job = create_job(str(tmp_path))
	seed_monitor(job, {'bin/tool': 'x', 'keep': 'k'})
	tool = os.path.join(job.monitor, 'bin/tool')
	os.chmod(tool, 0o6755)
	run_backup(job)
	bump(job, 1)
	os.rename(tool, os.path.join(job.monitor, 'tool'))
	run_backup(job, OrderedDict([event_entry(job, 'tool', 'move', 'bin/tool')]))
	held = os.path.join(latest(job).path, 'tool')
	assert not os.path.islink(held) and stat.S_IMODE(os.lstat(held).st_mode) == 0o6755
	# and copy_file_meta() onto any copy
	plain = os.path.join(str(tmp_path), 'plain')
	shutil.copyfile(os.path.join(job.monitor, 'tool'), plain)
	assert rv.copy_file_meta(os.path.join(job.monitor, 'tool'), plain)
	assert stat.S_IMODE(os.lstat(plain).st_mode) == 0o6755
