import os
import shutil
import stat
import sys
import threading
import time
from collections import deque, OrderedDict
import pytest
import reverberator as rv
from tests.crash_batches import backup_events
from tests.harness import flag_up, SeenControl, committed_versions, create_job, ended_copies, header_counter, rows_without_a_record, seed_monitor, run_backup, latest_version, reads_the_file_before, write_tree as write_plain_tree
from tests.vault_oracle import compared, read_view, rows_match_vault

pytestmark = pytest.mark.unit

BASE = {'keep.txt': 'keep', 'D/old.txt': 'old', 'D/sub/deep.txt': 'deep'}
BAD = 'bad\udcff.txt'


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


def write_tree(root, tree):
	'''seed_monitor() for a tree whose values can also be ('link', text): a symlink holding text.'''
	for rel, content in tree.items():
		dest = os.path.join(root, rel.rstrip('/'))
		if isinstance(content, tuple):
			os.makedirs(os.path.dirname(dest), exist_ok=True)
			os.symlink(content[1], dest)
		else:
			write_plain_tree(root, {rel: content})


def make_tree(job, before, after):
	'''
	Make the monitored tree hold after (folders are keys ending in /, symlinks ('link', text) values) in place of before.
	A file whose contents some file of before held is copied from it with its times, as a rename keeps them; the others
	are written anew.
	'''
	snapshot = os.path.join(job.root, 'before')
	shutil.copytree(job.monitor, snapshot, symlinks=True)
	for name in os.listdir(job.monitor):
		rv.remove_entry(os.path.join(job.monitor, name))
	for rel, content in sorted(after.items()):
		dest = os.path.join(job.monitor, rel.rstrip('/'))
		if rel.endswith('/') or content is None:
			os.makedirs(dest, exist_ok=True)
			continue
		os.makedirs(os.path.dirname(dest), exist_ok=True)
		if isinstance(content, tuple):
			os.symlink(content[1], dest)
			continue
		same = [rel] if before.get(rel) == content else [old for old, held in before.items() if held == content]
		if same:
			shutil.copy2(os.path.join(snapshot, same[0]), dest)
		else:
			with open(dest, 'w') as f:
				f.write(content)
	shutil.rmtree(snapshot)


def raw_events(job, events_spec):
	'''The watcher's ChangeEvents for (event, rel, source rel or None, is_dir) specs, its paths without a trailing /.'''
	path = lambda rel: job.monitor if rel == '' else os.path.join(job.monitor, rel)
	return [rv.ChangeEvent(float(i), is_dir, event, path(rel), None if source is None else path(source))
		for i, (event, rel, source, is_dir) in enumerate(events_spec)]


def replay_sequence(tmp_path, before:dict, after:dict, events_spec:list, between=None, **kwargs):
	'''
	V0 of before, then one batch of events_spec run as the backuper runs it, over the monitored tree made into after
	(or after(job), once between has run). between(job), when given, runs once V0 is taken. Returns (job, the batch's
	version).
	'''
	job = create_job(str(tmp_path))
	write_tree(job.monitor, before)
	run_backup(job)
	if between is not None:
		between(job)
	if callable(after):
		after = after(job)
	make_tree(job, before, after)
	events = raw_events(job, events_spec)
	entries = rv.change_events_to_backup_entries(deque(events), job.monitor)
	run_backup(job, entries, touched=rv.touched_scopes(events, job.monitor), **kwargs)
	return job, rv.list_versions(job.job_vault)[-1]


def read_tree(root, links=None):
	'''
	{rel: bytes, None for a folder (rel ending with /), or ('link', text) for a symlink} under root. With links (the
	monitored tree's {rel: text}), root is a version: a symlink holding the same text at the same rel is a backed up
	symlink, and any other is followed, only to read a file's bytes.
	'''
	found = {}
	for folder, dirs, files in os.walk(root):
		rel_folder = os.path.relpath(folder, root)
		prefix = '' if rel_folder == '.' else rel_folder + '/'
		for name in dirs + files:
			path = os.path.join(folder, name)
			rel = prefix + name
			if os.path.islink(path) and (links is None or links.get(rel) == os.readlink(path)):
				found[rel] = ('link', os.readlink(path))
			elif name in dirs:
				found[rel + '/'] = None
			else:
				with open(path, 'rb') as f:
					found[rel] = f.read()
	return found


def manifest_rows(job):
	manifest = rv.VaultManifest(job.job_vault)
	try:
		return set(manifest.iter_folders()) | set(manifest.iter_files())
	finally:
		manifest.close()


def assert_version_matches_tree(job, version):
	'''The version folder and the manifest's rows hold what the monitored tree holds: names, kinds and file bytes.'''
	tree = read_tree(job.monitor)
	assert read_tree(version.path, {rel: held[1] for rel, held in tree.items() if isinstance(held, tuple)}) == tree
	assert manifest_rows(job) == set(tree)


def changes(job, version):
	'''(rel, event) of each row of version's change list, a folder's rel ending with /.'''
	return [(row.path[len(job.monitor) + 1:], row.event) for row in rv.iter_change_list(version.change_list)]


# name: (before, after, raw events, the verification's fixes)
SEQUENCES = {
	'a': ({**BASE, 'D/lnk': ('link', 'old.txt')}, {'keep.txt': 'keep', 'D/new.txt': 'new', 'D/lnk': ('link', 'new.txt')},
		[('delete', 'D', None, True), ('create', 'D', None, True)],
		{('D/old.txt', 'delete'), ('D/sub/', 'delete'), ('D/sub/deep.txt', 'delete')}),
	'c': ({**BASE, 'E/e.txt': 'e'}, {'keep.txt': 'keep', 'D/e.txt': 'e'},
		[('delete', 'D', None, True), ('move', 'D', 'E', True)],
		# the rename replaces the emptied D the version still held: nothing is left to fix
		set()),
	'd4': (BASE, {'keep.txt': 'keep', 'D/x.txt': 'moved in'},
		[('delete', 'D', None, True), ('create', 'D', None, True)],
		{('D/old.txt', 'delete'), ('D/sub/', 'delete'), ('D/sub/deep.txt', 'delete')}),
	'd6': (BASE, {'keep.txt': 'keep', 'D/old.txt': 'old', 'D/sub/other.txt': 'other'},
		[('delete', 'D/sub', None, True), ('create', 'D/sub', None, True)],
		{('D/sub/deep.txt', 'delete')}),
	'd7': (BASE, {'keep.txt': 'keep', 'D/sub/other.txt': 'other'},
		[('delete', 'D', None, True), ('create', 'D', None, True)],
		{('D/old.txt', 'delete'), ('D/sub/deep.txt', 'delete')}),
	'f1': (BASE, {'keep.txt': 'keep', 'D2/sub/deep.txt': 'deep'},
		[('move', 'D2', 'D', True), ('delete', 'D2/old.txt', None, False)],
		{('D2/old.txt', 'delete')}),
	'e1': ({'f': 'old', 'keep.txt': 'k'}, {'f~': 'old', 'f': 'new', 'keep.txt': 'k'},
		[('move', 'f~', 'f', False), ('create', 'f', None, False), ('modify', 'f', None, False)],
		# the new f is copied after the old one moved away: nothing is left to fix
		set()),
	'e2': ({'f': 'old', 'keep.txt': 'k'}, {'f': 'new', 'keep.txt': 'k'},
		[('move', 'f~', 'f', False), ('create', 'f', None, False), ('modify', 'f', None, False), ('delete', 'f~', None, False)],
		{('f', 'create')}),
	'e3': ({'D/old.txt': 'old', 'keep.txt': 'k'}, {'D/new.txt': 'new', 'keep.txt': 'k'},
		[('move', 'D2', 'D', True), ('create', 'D', None, True), ('delete', 'D2/old.txt', None, False), ('delete', 'D2', None, True)],
		{('D/', 'create'), ('D/new.txt', 'create')}),
	'e4': ({'D/old.txt': 'old', 'D.new/new.txt': 'new', 'keep.txt': 'k'}, {'D/new.txt': 'new', 'keep.txt': 'k'},
		[('move', 'D.old', 'D', True), ('move', 'D', 'D.new', True), ('delete', 'D.old/old.txt', None, False), ('delete', 'D.old', None, True)],
		{('D/', 'create'), ('D/new.txt', 'create'), ('D.new/', 'delete'), ('D.new/new.txt', 'delete')}),
	'd5': (BASE, {'keep.txt': 'keep', 'D2/old.txt': 'old', 'D2/sub/deep.txt': 'deep', 'D/new.txt': 'new'},
		[('move', 'D2', 'D', True), ('create', 'D', None, True)],
		# the new D is copied after the old one moved away: nothing is left to fix
		set()),
	'f3': (BASE, {'keep.txt': 'keep', 'D2/old.txt': 'old', 'D2/sub/deep.txt': 'deep', 'D2/new.txt': 'x'},
		[('create', 'D/new.txt', None, False), ('modify', 'D/new.txt', None, False), ('move', 'D2', 'D', True)],
		{('D2/new.txt', 'create')}),
	'f5': (BASE, {'keep.txt': 'keep', 'D2/old.txt': 'changed', 'D2/sub/deep.txt': 'deep'},
		[('modify', 'D/old.txt', None, False), ('modify', 'D/old.txt', None, False), ('move', 'D2', 'D', True)],
		{('D2/old.txt', 'modify')}),
	# git branch -D: the ref's new contents written to X.lock, renamed over X, then X deleted; the batch's collapsed
	# entries do not name X at all
	'git': ({'keep.txt': 'keep', 'refs/X': 'old ref'}, {'keep.txt': 'changed', 'refs/': None},
		[('create', 'refs/X.lock', None, False), ('modify', 'refs/X.lock', None, False), ('move', 'refs/X', 'refs/X.lock', False),
		 ('delete', 'refs/X', None, False), ('modify', 'keep.txt', None, False), ('modify', 'keep.txt', None, False)],
		{('refs/X', 'delete')}),
	'swap': ({'a': 'A', 'b': 'B'}, {'a': 'B', 'b': 'A'},
		[('move', 'a.tmp', 'a', False), ('move', 'a', 'b', False), ('move', 'b', 'a.tmp', False)],
		{('a', 'create'), ('b', 'modify')}),
	'chain': ({'a': 'A'}, {'c': 'A more'},
		[('move', 'b', 'a', False), ('modify', 'b', None, False), ('move', 'c', 'b', False)],
		{('a', 'delete')}),
	# mv D/old.txt <outside>; mv D D2: the watcher holds the move out of the tree until it expires, so its delete is
	# queued after the batch holding D's rename was taken
	'late_delete': (BASE, {'keep.txt': 'keep', 'D2/sub/deep.txt': 'deep'},
		[('move', 'D2', 'D', True)],
		{('D2/old.txt', 'delete')}),
}


def check_sequence(tmp_path, name):
	before, after, events_spec, fixes = SEQUENCES[name]
	job, version = replay_sequence(tmp_path, before, after, events_spec)
	assert version.number == 1
	assert_version_matches_tree(job, version)
	assert fixes <= set(changes(job, version))
	return job, version


@pytest.mark.parametrize('present', [True, False], ids=['copied', 'source gone'])
def test_the_line_for_the_tracked_entries_missing_counts_what_was_copied(job, monkeypatch, present):
	# FAILS [source gone] (final review, t11 C2): 'Copying 1 tracked entries missing from <version>' was logged before the replay with the count
	# the sweep found, so an entry it then could not copy (its source gone: 'Not tracking ...') left a line that said a copy was made. Now the
	# line comes after the replay and counts what was copied, as 'Fixed N differences' counts the rows applied. The sweep is a stand-in that finds
	# c.txt missing from the version, which the monitored tree holds [copied] or does not [source gone]
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	seed_monitor(job, {'a.txt': 'a2', **({'c.txt': 'c'} if present else {})})
	real_sweep, real_log = rv.sweep_version_folder, rv.backuperTeeLogToTl
	found, lines = [], []
	def sweep(*args, **kwargs):
		removed, missing = real_sweep(*args, **kwargs)
		found.append(missing)
		return removed, [*missing, 'c.txt']
	def spy(path, message, **kwargs):
		lines.append(message)
		return real_log(path, message, **kwargs)
	monkeypatch.setattr(rv, 'sweep_version_folder', sweep)
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', spy)
	backup_events(job, [(False, 'modify', 'a.txt', None)])
	missing = [line for line in lines if 'tracked entries missing' in line]
	assert found
	if present:
		assert len(missing) == 1 and missing[0].startswith('Copying 1 tracked entries missing from ')
		assert 'c.txt' in read_view(job.job_vault, os.path.basename(latest_version(job).path))
	else:
		assert missing == []


def test_sequence_a(tmp_path):
	check_sequence(tmp_path, 'a')


def test_sequence_c(tmp_path):
	check_sequence(tmp_path, 'c')


def test_sequence_d4(tmp_path):
	check_sequence(tmp_path, 'd4')


def test_sequence_d6(tmp_path):
	check_sequence(tmp_path, 'd6')


def test_sequence_d7(tmp_path):
	check_sequence(tmp_path, 'd7')


def test_sequence_f1(tmp_path):
	check_sequence(tmp_path, 'f1')


def test_sequence_e1(tmp_path):
	check_sequence(tmp_path, 'e1')


def test_sequence_e2(tmp_path):
	job, version = check_sequence(tmp_path, 'e2')
	# the batch's own row says f was deleted; the verification's row after it says what the version holds
	rows = changes(job, version)
	assert rows.index(('f', 'create')) > rows.index(('f', 'delete'))


def test_sequence_e3(tmp_path):
	check_sequence(tmp_path, 'e3')


def test_sequence_e4(tmp_path):
	check_sequence(tmp_path, 'e4')


def test_sequence_d5(tmp_path):
	check_sequence(tmp_path, 'd5')


def test_sequence_f3(tmp_path):
	check_sequence(tmp_path, 'f3')


def test_sequence_f5(tmp_path):
	check_sequence(tmp_path, 'f5')


def test_sequence_git(tmp_path):
	job, version = check_sequence(tmp_path, 'git')
	assert not os.path.lexists(os.path.join(version.path, 'refs/X'))


def test_sequence_swap(tmp_path):
	check_sequence(tmp_path, 'swap')


def test_sequence_chain(tmp_path):
	check_sequence(tmp_path, 'chain')


def test_sequence_late_delete(tmp_path):
	check_sequence(tmp_path, 'late_delete')


def test_sequence_loop(tmp_path):
	job, version = replay_sequence(tmp_path, BASE, BASE, [('move', 'D2', 'D', True), ('move', 'D', 'D2', True)])
	assert_version_matches_tree(job, version)


def spy_on_compare_scopes(monkeypatch):
	'''The scopes of each compare_scopes() call.'''
	calls = []
	real = rv.compare_scopes

	def spy(*args, **kwargs):
		calls.append(args[4] if len(args) > 4 else kwargs['scopes'])
		compared = real(*args, **kwargs)
		calls.append(compared)
		return compared
	monkeypatch.setattr(rv, 'compare_scopes', spy)
	return calls


def test_a_single_modify_compares_one_path(tmp_path, monkeypatch):
	calls = []
	job, version = replay_sequence(tmp_path, {'a.txt': 'a', 'D/b.txt': 'b'}, {'a.txt': 'changed', 'D/b.txt': 'b'},
		[('modify', 'a.txt', None, False)], between=lambda job: calls.append(spy_on_compare_scopes(monkeypatch)))
	# a.txt as a file, and as a folder that would hold the rows of the folder it replaced
	assert calls[0][:2] == [rv.TouchedScopes(['a.txt/'], ['a.txt']), 1]
	assert changes(job, version) == [('a.txt', 'modify')]


def test_folder_attrib_compares_the_folder_only(tmp_path, monkeypatch):
	calls = []
	job, version = replay_sequence(tmp_path, {'D/x.txt': 'x', 'D/E/y.txt': 'y'}, {'D/x.txt': 'x', 'D/E/y.txt': 'y'},
		[('attrib', 'D', None, True), ('attrib', '', None, True)], between=lambda job: calls.append(spy_on_compare_scopes(monkeypatch)))
	# the root's attrib names no scope: it sets root, for the check of the root's own metadata (spec 8)
	assert calls[0][:2] == [rv.TouchedScopes([], ['D', 'D/'], root=True), 1]
	assert_version_matches_tree(job, version)


def test_touched_scopes(job):
	events = raw_events(job, [
		('create', 'N', None, True), ('modify', 'N/f.txt', None, False), ('move', 'M', 'S', True),
		('attrib', 'A', None, True), ('modify', 'A/g.txt', None, False), ('move', 'b.txt', 'a.txt', False),
		('delete', 'N/sub', None, True), ('scan', 'Q', None, True), ('attrib', '', None, True), ('modify', 'M', None, False)])
	events += [rv.ChangeEvent(20.0, True, 'move', os.path.join(job.monitor, 'in'), os.path.join(job.root, 'outside')),
		rv.ChangeEvent(21.0, False, 'modify', os.path.join(job.root, 'outside.txt'), None),
		rv.ChangeEvent(22.0, True, 'full_scan', job.monitor, None), rv.ChangeEvent(23.0, True, 'self_destruct', job.monitor, None)]
	# each touched name in both its forms, as a file and as a folder
	# the root's attrib sets root (spec 8). left has what a delete or a move took away, but not a place outside the monitored folder
	assert rv.touched_scopes(events, job.monitor) == rv.TouchedScopes(['A/g.txt/', 'M/', 'N/', 'S/', 'a.txt/', 'b.txt/', 'in/'],
		['A', 'A/', 'A/g.txt', 'M', 'N', 'S', 'a.txt', 'b.txt', 'in'], folders=('N',), root=True, left={'N/sub', 'S', 'a.txt'})
	assert rv.touched_scopes([], job.monitor) == rv.TouchedScopes([], [])
	# the folders whose times the events moved, where the folder moves after them leave them (round 18)
	assert rv.touched_scopes(raw_events(job, [('create', 'd/e/f', None, False), ('delete', 'd/x', None, False), ('move', 'D', 'd', True),
		('attrib', 'k/l', None, False)]), job.monitor).folders == ('D', 'D/e')
	# a job monitoring the root of the filesystem
	assert rv.touched_scopes([rv.ChangeEvent(1.0, False, 'modify', '/etc/x', None), rv.ChangeEvent(2.0, True, 'create', '/srv', None),
		rv.ChangeEvent(3.0, True, 'attrib', '/', None)], '/') == rv.TouchedScopes(['etc/x/', 'srv/'], ['etc/x', 'srv'], root=True)


def test_verification_respects_skip_list_and_paused_mounts(tmp_path, monkeypatch):
	def mounts(job, mounted):
		table = [('/', ('1',))] + [(os.path.join(job.monitor, rel.rstrip('/')), (rel,)) for rel in mounted]
		monkeypatch.setattr(rv, 'current_mount_table', lambda: table)
	skip_list = rv.SkipList(str(tmp_path / 'monitor'), ['*.tmp'])
	job = create_job(str(tmp_path))
	seed_monitor(job, {'D/a.txt': 'a', 'D/disk/f.txt': 'f'})
	mounts(job, ['D/disk/'])
	run_backup(job, skip_list=skip_list)
	# the disk is unmounted, leaving its empty mount point, and D is replaced by a folder holding it and a skipped file
	mounts(job, [])
	make_tree(job, {'D/a.txt': 'a'}, {'D/a.txt': 'a', 'D/disk/': None, 'D/x.tmp': 'skipped'})
	events = raw_events(job, [('delete', 'D', None, True), ('create', 'D', None, True)])
	run_backup(job, rv.change_events_to_backup_entries(deque(events)), touched=rv.touched_scopes(events, job.monitor), skip_list=skip_list)
	version = rv.list_versions(job.job_vault)[-1]
	assert os.path.lexists(os.path.join(version.path, 'D/disk/f.txt'))
	assert not os.path.lexists(os.path.join(version.path, 'D/x.tmp'))
	assert manifest_rows(job) == {'D/', 'D/a.txt', 'D/disk/', 'D/disk/f.txt'}
	assert ('D/disk/f.txt', 'delete') not in changes(job, version)


def test_verification_handles_non_utf8_names(tmp_path):
	before, after, events_spec, fixes = SEQUENCES['a']
	job, version = replay_sequence(tmp_path, {**before, f'D/{BAD}': 'bad'}, after, events_spec)
	assert_version_matches_tree(job, version)
	assert fixes | {(f'D/{BAD}', 'delete')} <= set(changes(job, version))


def reading_back(monkeypatch):
	'''The rels read back from the vault from now on: every read_vault_record() but a commit's record of its own copies (record_dirty_entries()).'''
	reads = []
	real = rv.read_vault_record
	def read(version_path, rel, *args, **kwargs):
		if not sys._getframe(1).f_code.co_qualname.startswith('record_dirty_entries.'):
			reads.append(rel)
		return real(version_path, rel, *args, **kwargs)
	monkeypatch.setattr(rv, 'read_vault_record', read)
	return reads


def unchecked_rows(job):
	'''The rels of the rows with a record whose copies a release up to 0.56.11, come back to, reads back.'''
	manifest = rv.VaultManifest(job.job_vault)
	try:
		return {rv.stored_name(rel) for (rel,) in manifest.conn.execute('SELECT path FROM entries WHERE kind IS NOT NULL AND unchecked IS NOT 0')}
	finally:
		manifest.close()


def test_a_batchs_copies_are_recorded_checked_and_never_read_back(job, monkeypatch):
	# fails on 2c47969: a batch's 20 copies were recorded unchecked, and the next full comparison read each back (an lstat and its
	# last 64 KiB) and wrote its row again
	seed_monitor(job, {'keep.txt': 'k'})
	run_backup(job)
	names = [f'new/f{i:02d}.txt' for i in range(20)]
	seed_monitor(job, {name: name * 10000 for name in names})
	backup_events(job, [(True, 'create', 'new', None)] + [(False, 'create', name, None) for name in names])
	assert unchecked_rows(job) == set()
	reads = reading_back(monkeypatch)
	written = []
	real_set = rv.VaultManifest.set_records
	monkeypatch.setattr(rv.VaultManifest, 'set_records', lambda self, records: real_set(self, [written.append(rel) or (rel, record) for rel, record in records]))
	run_backup(job)
	assert reads == []
	assert [rel for rel in written if rel in names] == []


def test_a_row_that_an_older_release_marked_unchecked_is_taken_as_any_other(job, monkeypatch):
	# FAILS on 0.56.11, which reads the copy back: 0.55.4 and older marked every new copy so, and each release from 0.55.5 on ended that at its first start.
	# The mark stays until the row's record is written again, with 0 in the column, which an older release come back to reads
	seed_monitor(job, {'a.txt': 'a' * 100000, 'b.txt': 'b'})
	run_backup(job)
	manifest = rv.VaultManifest(job.job_vault)
	manifest.conn.execute("UPDATE entries SET unchecked = 1 WHERE kind = 'f'")
	manifest.close()
	reads = reading_back(monkeypatch)
	assert len(run_backup(job)) == 1
	assert reads == [] and unchecked_rows(job) == {'a.txt', 'b.txt'}
	seed_monitor(job, {'a.txt': 'changed'})
	backup_events(job, [(False, 'modify', 'a.txt', None)])
	assert reads == [] and unchecked_rows(job) == {'b.txt'}


def test_the_verification_syncs_attributes_the_replay_missed(tmp_path):
	# the batch lost the chmod's event ( a race ): the verification compares mode and owner too, and syncs them onto the
	# shared copy at the chain's end, as an attrib's replay does
	job = create_job(str(tmp_path))
	seed_monitor(job, {'D/a.txt': 'a', 'D/b.txt': 'b'})
	run_backup(job)
	v0 = latest_version(job).path
	b_mode = stat.S_IMODE(os.lstat(os.path.join(v0, 'D/b.txt')).st_mode)
	os.rename(os.path.join(job.monitor, 'D'), os.path.join(job.monitor, 'D2'))
	os.chmod(os.path.join(job.monitor, 'D2/a.txt'), 0o600)
	assert stat.S_IMODE(os.lstat(os.path.join(v0, 'D/a.txt')).st_mode) != 0o600
	events = raw_events(job, [('move', 'D2', 'D', True)])
	run_backup(job, rv.change_events_to_backup_entries(deque(events)), touched=rv.touched_scopes(events, job.monitor))
	version = rv.list_versions(job.job_vault)[-1]
	assert changes(job, version) == [('D2/', 'move'), ('D2/a.txt', 'attrib')]
	assert stat.S_IMODE(os.lstat(os.path.join(v0, 'D/a.txt')).st_mode) == 0o600
	assert stat.S_IMODE(os.lstat(os.path.join(v0, 'D/b.txt')).st_mode) == b_mode
	assert reads_the_file_before(version.path, 'D2/a.txt', 'D/a.txt')


@pytest.mark.skipif(os.geteuid() != 0, reason='chown needs root')
def test_the_verification_syncs_an_owner_the_replay_missed_and_a_user_links_own(tmp_path):
	job = create_job(str(tmp_path))
	seed_monitor(job, {'D/a.txt': 'a'})
	os.symlink('a.txt', os.path.join(job.monitor, 'D/l'))
	run_backup(job)
	v0 = latest_version(job).path
	os.rename(os.path.join(job.monitor, 'D'), os.path.join(job.monitor, 'D2'))
	os.chown(os.path.join(job.monitor, 'D2/a.txt'), 1234, 1234)
	os.lchown(os.path.join(job.monitor, 'D2/l'), 1234, 1234)
	events = raw_events(job, [('move', 'D2', 'D', True)])
	run_backup(job, rv.change_events_to_backup_entries(deque(events)), touched=rv.touched_scopes(events, job.monitor))
	version = rv.list_versions(job.job_vault)[-1]
	assert sorted(changes(job, version)) == [('D2/', 'move'), ('D2/a.txt', 'attrib'), ('D2/l', 'attrib')]
	for rel in ('D/a.txt', 'D/l'):
		st = os.lstat(os.path.join(v0, rel))
		assert (st.st_uid, st.st_gid) == (1234, 1234), rel
	assert os.readlink(os.path.join(v0, 'D/l')) == 'a.txt'


def older_versions(job, synced=()):
	'''
	{version folder: {rel: (what the version reads there, by the oracle's walk, which never follows a user's link, and the inode)}} of
	every version. The rels of synced are the entries an attribute sync may write, which reaches every version sharing them (spec
	section 2.4): only their kind, data and inode are compared.
	'''
	listing = {}
	for version in rv.list_versions(job.job_vault):
		inodes = {}
		view = read_view(job.job_vault, version.name, inodes)
		listing[version.name] = {rel: (compared(entry, True, rel in synced), inodes.get(rel)) for rel, entry in view.items()}
	return listing


def second_version(job):
	'''
	V1 of the tree with the times of keep.txt (or of its first file) changed, so that the version a batch then writes
	takes the tree from V1, which V0 forwards to.
	'''
	keep = os.path.join(job.monitor, 'keep.txt')
	if not os.path.lexists(keep):
		keep = os.path.join(job.monitor, sorted(name for name in os.listdir(job.monitor) if os.path.isfile(os.path.join(job.monitor, name)))[0])
	os.utime(keep, ns=(os.lstat(keep).st_atime_ns, os.lstat(keep).st_mtime_ns - 10 ** 9))
	run_backup(job)
	assert rv.list_versions(job.job_vault)[-1].number == 1


def link_into_v0(job, rel):
	'''The absolute path of rel in V0, for a user's link into the vault.'''
	return os.path.join(rv.list_versions(job.job_vault)[0].path, rel)


def with_users_link(job):
	'''second_version(), with D/lnk made a user's link to sub/deep.txt first, so that V1 holds it.'''
	os.symlink('sub/deep.txt', os.path.join(job.monitor, 'D/lnk'))
	second_version(job)


def attrib_after(job):
	os.chmod(os.path.join(job.monitor, 'D/old.txt'), 0o600)
	os.setxattr(os.path.join(job.monitor, 'D/old.txt'), 'user.guard', b'1')
	os.chmod(os.path.join(job.monitor, 'D'), 0o700)
	os.utime(os.path.join(job.monitor, 'D/lnk'), ns=(10 ** 18, 10 ** 18), follow_symlinks=False)


# name: (before, between(job) making V1, after (or after(job)), raw events, after_tree(job) run on the made tree, the
# rels whose attributes the batch syncs, in every version sharing them)
GUARD_SEQUENCES = {
	# D, D/old.txt and D/lnk given other attributes: they are synced onto the one shared copy of D/old.txt and the user
	# link D/lnk, never what the link leads to
	'attrib': (BASE, with_users_link, {**BASE, 'D/lnk': ('link', 'sub/deep.txt')},
		[('attrib', 'D/old.txt', None, False), ('attrib', 'D', None, True), ('attrib', 'D/lnk', None, False)], attrib_after,
		lambda job: {'D/old.txt', 'D/lnk'}),
	# the folder D replaced by a user's link to V0's D, with an event of its old child after it: nothing of the version is
	# written or removed through the link
	'users_link_into_the_vault': (BASE, second_version, lambda job: {'keep.txt': 'keep', 'D': ('link', link_into_v0(job, 'D'))},
		[('delete', 'D/sub/deep.txt', None, False), ('create', 'D', None, False), ('modify', 'D/old.txt', None, False)], None,
		lambda job: set()),
}


@pytest.mark.parametrize('name', sorted(SEQUENCES) + sorted(GUARD_SEQUENCES))
def test_older_versions_are_untouched(tmp_path, name):
	if name in GUARD_SEQUENCES:
		before, between, after, events_spec, after_tree, synced = GUARD_SEQUENCES[name]
	else:
		# V1 of the same tree first, so that the older versions hold forward links too
		before, after, events_spec, _ = SEQUENCES[name]
		between, after_tree, synced = second_version, None, lambda job: set()
	job = create_job(str(tmp_path))
	write_tree(job.monitor, before)
	run_backup(job)
	between(job)
	synced = synced(job)
	older = older_versions(job, synced)
	make_tree(job, before, after(job) if callable(after) else after)
	if after_tree is not None:
		after_tree(job)
	events = raw_events(job, events_spec)
	run_backup(job, rv.change_events_to_backup_entries(deque(events), job.monitor), touched=rv.touched_scopes(events, job.monitor))
	version = rv.list_versions(job.job_vault)[-1]
	assert version.number == 2
	now = older_versions(job, synced)
	del now[version.name]
	assert now == older
	if name == 'attrib':
		# the syncs were made, and every version sharing the entries reads them
		v0, v1 = (read_view(job.job_vault, kept.name) for kept in rv.list_versions(job.job_vault)[:2])
		assert v0['D/old.txt'].mode == 0o600 and ('user.guard', b'1') in v0['D/old.txt'].xattrs
		assert v1['D/lnk'].mtime_ns == 10 ** 18
	assert_version_matches_tree(job, version)


@pytest.mark.parametrize('name', ['a', 'c'])
def test_interrupted_verification_commits_nothing(tmp_path, monkeypatch, name):
	before, after, events_spec, _ = SEQUENCES[name]
	job = create_job(str(tmp_path))
	write_tree(job.monitor, before)
	run_backup(job)
	manifest = rv.VaultManifest(job.job_vault)
	rows_before = list(manifest.conn.execute('SELECT * FROM entries ORDER BY path'))
	manifest.close()
	make_tree(job, before, after)

	real_sweep = rv.sweep_version_folder
	swept = []

	def interrupted(*args, **kwargs):
		# the comparison's fixes are replayed and the sweep has removed what no row tracks, all in the open transaction
		swept.append(real_sweep(*args, **kwargs))
		rv.GREEN_LIGHT.clear()
		return swept[-1]
	monkeypatch.setattr(rv, 'sweep_version_folder', interrupted)
	events = raw_events(job, events_spec)
	try:
		_, manifest, committed = rv.do_backup(rv.change_events_to_backup_entries(deque(events)), job_name=job.job_name, monitor_path=job.monitor,
			vault_path=job.vault, only_sync_attributes=True, keep_n_versions=0, backup_size_limit='0',
			touched=rv.touched_scopes(events, job.monitor))
		manifest.close()
	finally:
		rv.GREEN_LIGHT.set()
	assert committed is False
	if name == 'c':
		# the rename replaced the emptied D, so there is nothing to sweep
		assert swept == [([], [])]
	manifest = rv.VaultManifest(job.job_vault)
	try:
		assert list(manifest.conn.execute('SELECT * FROM entries ORDER BY path')) == rows_before
	finally:
		manifest.close()
	incomplete = [name for name in os.listdir(job.job_vault) if name.startswith('V1--')]
	assert incomplete
	# the tree stays, and the next attempt finishes it
	monkeypatch.undo()
	info = rv.get_vault_info(job.job_vault)
	assert info.tree is not None and os.path.basename(info.tree) == incomplete[0]
	assert [version.number for version in rv.list_versions(job.job_vault)] == [0]
	run_backup(job)
	assert [version.number for version in rv.list_versions(job.job_vault)] == [0, 1]
	assert_version_matches_tree(job, rv.list_versions(job.job_vault)[-1])


def test_backuper_passes_what_each_batch_touched(job, monkeypatch):
	import threading
	from tests.harness import wait_for_committed_count
	seed_monitor(job, {'a.txt': 'a', 'D/b.txt': 'b'})
	run_backup(job)
	passed = []
	real = rv.do_backup

	def recording(*args, **kwargs):
		passed.append(kwargs.get('touched'))
		return real(*args, **kwargs)
	monkeypatch.setattr(rv, 'do_backup', recording)
	queue = rv.ChangeEventQueue(job.monitor)
	lock = threading.Lock()
	flag = threading.Event()
	control = SeenControl(job.job_name)
	control.start_attempt()
	thread = threading.Thread(target=rv.backuper, args=(job.job_name, queue, lock, job.monitor, job.vault, 'N/A', flag, flag_up()),
		kwargs=dict(job=control), daemon=True)
	thread.start()
	try:
		# the start's full comparison, then a batch of a file changed
		assert control.committed.wait(10)
		open(os.path.join(job.monitor, 'a.txt'), 'w').write('changed')
		with lock:
			queue.append(rv.ChangeEvent(1.0, False, 'modify', os.path.join(job.monitor, 'a.txt'), None))
		flag.set()
		wait_for_committed_count(job, 2)
		# then a folder created, and a full comparison
		seed_monitor(job, {'N/c.txt': 'c'})
		with lock:
			queue.append(rv.ChangeEvent(2.0, True, 'create', os.path.join(job.monitor, 'N'), None))
		flag.set()
		wait_for_committed_count(job, 3)
		open(os.path.join(job.monitor, 'D/b.txt'), 'w').write('changed')
		with lock:
			queue.append(rv.ChangeEvent(3.0, False, 'full_scan', job.monitor, None))
		flag.set()
		wait_for_committed_count(job, 4)
	finally:
		rv.GREEN_LIGHT.clear()
		thread.join(timeout=5)
		rv.GREEN_LIGHT.set()
	assert passed == [None, rv.TouchedScopes(['a.txt/'], ['a.txt']), rv.TouchedScopes(['N/'], ['N']), None]


def test_the_sweep_never_follows_links(job):
	seed_monitor(job, {'D/a.txt': 'a', 'E/b.txt': 'b', 'keep.txt': 'k'})
	run_backup(job)
	v0 = latest_version(job).path
	v1 = os.path.join(job.job_vault, 'V1--2021-01-02_00-00-00_-0800')
	manifest = rv.VaultManifest(job.job_vault)
	manifest.begin()
	try:
		writer = rv.hand_over(job.job_vault, v0, v1, manifest)
		# what is planted in D below does not reach V0 by its forward link
		assert writer.ensure_real('D')
		before = older_versions(job)
		# untracked: a link to an older version's folder, a real folder holding a link, and a link where a parent folder is
		os.symlink(os.path.join(v0, 'E'), os.path.join(v1, 'D/to_e'))
		os.makedirs(os.path.join(v1, 'D/stale'))
		os.symlink(os.path.join(v0, 'E/b.txt'), os.path.join(v1, 'D/stale/b.txt'))
		os.symlink(os.path.join(v0, 'E'), os.path.join(v1, 'L'))
		os.symlink(os.path.join(v0, 'E/b.txt'), os.path.join(v1, 'D', BAD))
		removed, missing = rv.sweep_version_folder(manifest, v1, rv.TouchedScopes(['D/', 'L/x/', 'E/'], []), writer)
		assert sorted(removed) == sorted([f'D/{BAD}', 'D/stale/', 'D/to_e']) and missing == []
		# L is not a folder of the version, so nothing under it is looked at
		assert os.path.islink(os.path.join(v1, 'L'))
		os.remove(os.path.join(v1, 'L'))
		assert older_versions(job) == before
		assert read_tree(os.path.join(v1, 'E')) == {'b.txt': b'b'}
		# a tracked entry gone from the version is missing; the version itself is never removed
		writer.record('D/a.txt', False)
		assert rv.sweep_version_folder(manifest, v1, rv.TouchedScopes(['D/'], []), writer) == ([], ['D/a.txt'])
		for rel in ('D/', 'D/a.txt', 'E/', 'E/b.txt', 'keep.txt'):
			manifest.discard(rel)
		assert rv.sweep_version_folder(manifest, v1, rv.TouchedScopes([''], []), writer) == (['D/', 'E/', 'keep.txt'], [])
		assert os.path.isdir(v1)
	finally:
		manifest.rollback()
		manifest.close()


@pytest.mark.parametrize('kind', ['absolute', 'relative', 'into_tree', 'into_version'])
def test_links_in_the_version_are_never_followed(tmp_path, kind):
	"""
	mv P <outside>/P_old; mkdir P; ln -s <a folder> P/A: the folder create copies the link to <version>/P/A, while the
	rows of the old real folder P/A/ stay until the verification deletes them. Nothing may be removed or written
	through the link: not outside the vault, not in the monitored tree, not elsewhere in the version.
	"""
	job = create_job(str(tmp_path))
	outside = os.path.join(job.root, 'data')
	os.makedirs(outside)
	write_tree(job.monitor, {'P/A/B/X': 'precious', 'P/A/y': 'y2', 'keep': 'k', 'Q/A/B/X': 'q precious', 'Q/A/y': 'qy'})
	run_backup(job)
	older = older_versions(job)
	shutil.move(os.path.join(job.monitor, 'P'), os.path.join(outside, 'P_old'))
	os.makedirs(os.path.join(job.monitor, 'P'))
	target = {'absolute': os.path.join(outside, 'P_old/A'), 'relative': os.path.relpath(os.path.join(outside, 'P_old/A'), os.path.join(job.monitor, 'P')),
		'into_tree': os.path.join(job.monitor, 'Q/A'), 'into_version': '../Q/A'}[kind]
	os.symlink(target, os.path.join(job.monitor, 'P/A'))
	targets = {path: read_tree(path) for path in (os.path.join(outside, 'P_old/A'), os.path.join(job.monitor, 'Q/A'))}
	events = raw_events(job, [('delete', 'P', None, True), ('create', 'P', None, True), ('create', 'P/A', None, False)])
	run_backup(job, rv.change_events_to_backup_entries(deque(events)), touched=rv.touched_scopes(events, job.monitor))
	version = rv.list_versions(job.job_vault)[-1]
	assert {path: read_tree(path) for path in targets} == targets
	assert os.readlink(os.path.join(version.path, 'P/A')) == target
	assert_version_matches_tree(job, version)
	assert not [row for row in manifest_rows(job) if row.startswith('P/A/')]
	now = older_versions(job)
	del now[version.name]
	assert now == older


def test_the_sweep_never_writes_through_links(job):
	seed_monitor(job, {'D/a.txt': 'a', 'keep': 'k'})
	run_backup(job)
	v0 = latest_version(job).path
	outside = os.path.join(job.root, 'outside')
	os.makedirs(os.path.join(outside, 'B'))
	v1 = os.path.join(job.job_vault, 'V1--2021-01-02_00-00-00_-0800')
	manifest = rv.VaultManifest(job.job_vault)
	manifest.begin()
	try:
		writer = rv.hand_over(job.job_vault, v0, v1, manifest)
		# the version holds links at D/L and at L, while stale rows still name folders under them
		os.symlink(outside, os.path.join(v1, 'D/L'))
		os.symlink(outside, os.path.join(v1, 'L'))
		for rel in ('D/L', 'D/L/', 'D/L/B/', 'D/L/B/x', 'L', 'L/', 'L/x/', 'L/x/y'):
			manifest.add(rel)
		removed, missing = rv.sweep_version_folder(manifest, v1, rv.TouchedScopes(['D/', 'L/x/'], []), writer)
		# a version cannot hold them there: their rows go, and nothing is copied through the links
		assert missing == []
		assert sorted(removed) == ['D/L/', 'D/L/B/', 'D/L/B/x', 'L/x/', 'L/x/y']
		assert [rel for rel in ('D/L', 'D/L/', 'D/L/B/', 'D/L/B/x', 'L', 'L/', 'L/x/', 'L/x/y') if manifest.lookup(rel) is not None] == ['D/L', 'L', 'L/']
		assert read_tree(outside) == {'B/': None}
	finally:
		manifest.rollback()
		manifest.close()


def test_an_inner_mount_unmounted_during_the_verification_keeps_its_rows(tmp_path, monkeypatch):
	job = create_job(str(tmp_path))
	table = [('/', ('1',)), (os.path.join(job.monitor, 'D/disk'), ('disk',))]
	monkeypatch.setattr(rv, 'current_mount_table', lambda: list(table))
	seed_monitor(job, {'D/a.txt': 'a', 'D/disk/f.txt': 'f', 'keep': 'k'})
	run_backup(job)
	seed_monitor(job, {'D/sub/n.txt': 'n'})
	real = rv.compare_scopes

	def unmounting(*args, **kwargs):
		# the disk goes away while the verification walks, leaving its empty mount point
		table[:] = [('/', ('1',))]
		shutil.move(os.path.join(job.monitor, 'D/disk/f.txt'), os.path.join(job.root, 'f.txt'))
		return real(*args, **kwargs)
	monkeypatch.setattr(rv, 'compare_scopes', unmounting)
	events = raw_events(job, [('delete', 'D', None, True), ('create', 'D', None, True)])
	run_backup(job, rv.change_events_to_backup_entries(deque(events)), touched=rv.touched_scopes(events, job.monitor))
	version = rv.list_versions(job.job_vault)[-1]
	assert version.number == 1
	assert os.path.lexists(os.path.join(version.path, 'D/disk/f.txt'))
	assert 'D/disk/f.txt' in manifest_rows(job)
	assert not [row for row in changes(job, version) if row[0].startswith('D/disk/') and row[1] == 'delete']


def test_the_root_mount_changed_during_the_verification_fails_the_job(tmp_path, monkeypatch):
	job = create_job(str(tmp_path))
	table = [('/', ('1',))]
	monkeypatch.setattr(rv, 'current_mount_table', lambda: list(table))
	seed_monitor(job, {'D/a.txt': 'a', 'keep': 'k'})
	run_backup(job, root_mount=rv.mount_fingerprint(table, os.path.realpath(job.monitor)))
	root_mount = rv.mount_fingerprint(table, os.path.realpath(job.monitor))
	seed_monitor(job, {'D/sub/n.txt': 'n'})
	real = rv.compare_scopes

	def remounting(*args, **kwargs):
		# another filesystem now shows at the monitored path
		table[:] = [('/', ('1',)), (job.monitor, ('other',))]
		return real(*args, **kwargs)
	monkeypatch.setattr(rv, 'compare_scopes', remounting)
	events = raw_events(job, [('delete', 'D', None, True), ('create', 'D', None, True)])
	with pytest.raises(rv.JobFailure):
		rv.do_backup(rv.change_events_to_backup_entries(deque(events)), job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault,
			only_sync_attributes=True, keep_n_versions=0, backup_size_limit='0', root_mount=root_mount,
			touched=rv.touched_scopes(events, job.monitor))
	assert [version.number for version in rv.list_versions(job.job_vault)] == [0]


def test_fixes_the_replay_could_not_apply_are_not_recorded(tmp_path, monkeypatch):
	before, after, events_spec, _ = SEQUENCES['e2']
	real_compare, real_sweep = rv.compare_scopes, rv.sweep_version_folder

	def vanishing(entries, manifest, version_path, monitor_path, *args, **kwargs):
		compared = real_compare(entries, manifest, version_path, monitor_path, *args, **kwargs)
		# f, which the comparison found missing from the version, is gone again before its copy
		os.remove(os.path.join(monitor_path, 'f'))
		return compared

	def ghost(*args, **kwargs):
		removed, missing = real_sweep(*args, **kwargs)
		# a tracked rel missing from the version whose monitored source is gone
		return removed, missing + ['ghost.txt']
	monkeypatch.setattr(rv, 'compare_scopes', vanishing)
	monkeypatch.setattr(rv, 'sweep_version_folder', ghost)
	job, version = replay_sequence(tmp_path, before, after, events_spec)
	rows = changes(job, version)
	assert ('f', 'create') not in rows and ('ghost.txt', 'create') not in rows
	assert_version_matches_tree(job, version)


def test_self_move_is_dropped(job):
	folder = os.path.join(job.monitor, 'D')
	assert rv.change_events_to_backup_entries(deque([rv.ChangeEvent(1.0, True, 'move', folder, folder)])) == OrderedDict()


def start_backuper(job, queue):
	'''The job's backuper on queue, as the daemon runs it, with no watcher: (thread, to_process_lock, to_process_flag).'''
	import threading
	lock = threading.Lock()
	flag = threading.Event()
	control = SeenControl(job.job_name)
	control.start_attempt()
	thread = threading.Thread(target=rv.backuper, args=(job.job_name, queue, lock, job.monitor, job.vault, 'N/A', flag, flag_up()),
		kwargs=dict(job=control), daemon=True)
	thread.start()
	return thread, lock, flag


def stop_backuper(thread):
	rv.GREEN_LIGHT.clear()
	thread.join(timeout=5)
	rv.GREEN_LIGHT.set()


def queued_full_scan(queue, lock):
	with lock:
		return queue.full_scan_requested


def test_an_ordinary_batch_is_not_followed_by_a_full_comparison(job):
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	backuper = RunningBackuper(job)
	try:
		with open(os.path.join(job.monitor, 'a.txt'), 'w') as f:
			f.write('changed')
		backuper.back_up([rv.ChangeEvent(1.0, False, 'modify', os.path.join(job.monitor, 'a.txt'), None)])
		time.sleep(0.5)
		# the start's full comparison, then the batch, and nothing after it
		assert [(count, scopes, committed) for count, scopes, committed in backuper.calls] == [
			(0, None, True), (1, rv.TouchedScopes(['a.txt/'], ['a.txt']), True)]
		assert not queued_full_scan(backuper.queue, backuper.lock)
	finally:
		backuper.stop()
	assert len(rv.list_versions(job.job_vault)) == 2


class RunningBackuper:
	'''
	The job's backuper as the daemon runs it, past its startup comparison: each batch is queued and signalled as the
	watcher does, and waited for until the do_backup() it leads to returns. calls holds (entries, touched, committed) of
	each do_backup() call, the startup comparison's first.
	'''

	def __init__(self, job):
		from tests.harness import wait_until
		self.calls = []
		real = rv.do_backup

		def recording(entries, *args, **kwargs):
			count = len(entries)
			result = real(entries, *args, **kwargs)
			self.calls.append((count, kwargs.get('touched'), result[2]))
			return result
		self.patch = pytest.MonkeyPatch()
		self.patch.setattr(rv, 'do_backup', recording)
		self.queue = rv.ChangeEventQueue(job.monitor)
		self.thread, self.lock, self.flag = start_backuper(job, self.queue)
		wait_until(lambda: len(self.calls) == 1, message='no startup comparison')

	def back_up(self, events, timeout=10.0):
		'''Hand the backuper events as one batch. Returns its do_backup() call; it fails when there is none.'''
		from tests.harness import wait_until
		count = len(self.calls)
		with self.lock:
			for event in events:
				self.queue.append(event)
		self.flag.set()
		wait_until(lambda: len(self.calls) > count, timeout=timeout, message='the backuper did not back up the batch')
		return self.calls[count]

	def stop(self):
		try:
			stop_backuper(self.thread)
		finally:
			self.patch.undo()


def replace_then_delete(job):
	'''git's ref written to X.lock, renamed over the existing X, then X deleted: the raw events, made in the tree.'''
	ref = lambda name: os.path.join(job.monitor, 'refs', name)
	with open(ref('X.lock'), 'w') as f:
		f.write('new ref')
	os.rename(ref('X.lock'), ref('X'))
	os.remove(ref('X'))
	return [rv.ChangeEvent(1.0, False, 'create', ref('X.lock'), None), rv.ChangeEvent(2.0, False, 'modify', ref('X.lock'), None),
		rv.ChangeEvent(3.0, False, 'move', ref('X'), ref('X.lock')), rv.ChangeEvent(4.0, False, 'delete', ref('X'), None)]


def test_a_lone_replace_then_delete_is_verified(job):
	seed_monitor(job, {'refs/X': 'old ref', 'keep.txt': 'k'})
	run_backup(job)
	backuper = RunningBackuper(job)
	try:
		events = replace_then_delete(job)
		assert rv.change_events_to_backup_entries(deque(events), job.monitor) == OrderedDict()
		count, scopes, committed = backuper.back_up(events)
		assert (count, scopes, committed) == (0, rv.touched_scopes(events, job.monitor), True)
	finally:
		backuper.stop()
	versions = rv.list_versions(job.job_vault)
	assert [version.number for version in versions] == [0, 1]
	assert not os.path.lexists(os.path.join(versions[-1].path, 'refs/X'))
	assert ('refs/X', 'delete') in changes(job, versions[-1])
	assert_version_matches_tree(job, versions[-1])


def test_a_swap_back_over_an_existing_file_is_verified(job):
	seed_monitor(job, {'a': 'A', 'b': 'B'})
	run_backup(job)
	backuper = RunningBackuper(job)
	try:
		m = lambda name: os.path.join(job.monitor, name)
		os.rename(m('a'), m('b'))
		os.rename(m('b'), m('a'))
		events = [rv.ChangeEvent(1.0, False, 'move', m('b'), m('a')), rv.ChangeEvent(2.0, False, 'move', m('a'), m('b'))]
		assert backuper.back_up(events)[0::2] == (0, True)
	finally:
		backuper.stop()
	versions = rv.list_versions(job.job_vault)
	assert [version.number for version in versions] == [0, 1]
	# the old b went with the first move
	assert sorted(os.listdir(versions[-1].path)) == ['a']
	with open(os.path.join(versions[-1].path, 'a')) as f:
		assert f.read() == 'A'
	assert_version_matches_tree(job, versions[-1])


def test_an_empty_batch_whose_touched_places_match_the_vault_makes_no_version(job):
	seed_monitor(job, {'X': 'x', 'keep.txt': 'k'})
	run_backup(job)
	rows = manifest_rows(job)
	backuper = RunningBackuper(job)
	try:
		lock = os.path.join(job.monitor, 'X.lock')
		with open(lock, 'w') as f:
			f.write('tmp')
		os.remove(lock)
		events = [rv.ChangeEvent(1.0, False, 'create', lock, None), rv.ChangeEvent(2.0, False, 'modify', lock, None),
			rv.ChangeEvent(3.0, False, 'delete', lock, None)]
		count, scopes, committed = backuper.back_up(events)
		assert (count, scopes, committed) == (0, rv.touched_scopes(events, job.monitor), True)
	finally:
		backuper.stop()
	assert [version.number for version in rv.list_versions(job.job_vault)] == [0]
	assert manifest_rows(job) == rows


def test_scans_with_an_empty_collapse_compare_the_touched_places_too(job):
	seed_monitor(job, {'refs/X': 'old ref', 'S/s.txt': 's'})
	run_backup(job)
	backuper = RunningBackuper(job)
	try:
		events = [rv.ChangeEvent(0.5, True, 'scan', os.path.join(job.monitor, 'S'), None)] + replace_then_delete(job)
		assert backuper.back_up(events)[0::2] == (0, True)
	finally:
		backuper.stop()
	versions = rv.list_versions(job.job_vault)
	assert [version.number for version in versions] == [0, 1]
	assert not os.path.lexists(os.path.join(versions[-1].path, 'refs/X'))
	assert_version_matches_tree(job, versions[-1])


def test_an_empty_collapse_that_does_not_commit_leaves_nothing_queued(job, monkeypatch):
	from tests.harness import wait_until
	seed_monitor(job, {'refs/X': 'old ref'})
	run_backup(job)
	real = rv.do_backup
	calls = []

	def failing(entries, *args, **kwargs):
		calls.append(kwargs.get('touched'))
		if len(calls) == 1:
			return real(entries, *args, **kwargs)
		# the batch's backup did not commit
		return None, None, False
	monkeypatch.setattr(rv, 'do_backup', failing)
	queue = rv.ChangeEventQueue(job.monitor)
	thread, lock, flag = start_backuper(job, queue)
	try:
		wait_until(lambda: len(calls) == 1, message='no startup comparison')
		with lock:
			for event in replace_then_delete(job):
				queue.append(event)
		flag.set()
		# its events are gone from the queue, and nothing is handed back: the next attempt compares the whole tree first
		thread.join(timeout=10)
		assert not thread.is_alive() and len(calls) == 2 and calls[1] is not None
		with lock:
			assert len(queue) == 0
	finally:
		stop_backuper(thread)


def test_an_event_on_the_root_gives_no_entry_and_no_row(tmp_path, monkeypatch):
	# the event gives no entry and no row of its own. The rule of the root's own comparison (root_meta_differs(), which the check before
	# the locks and the batch's reading of the root share, where the record is kept as root keeps it) is stood in for: make_tree moves the
	# root's mtime, which the rule would take for a change and name the root for, as it should
	monkeypatch.setattr(rv, 'root_meta_differs', lambda *args, **kwargs: False)
	job = create_job(str(tmp_path))
	queue = rv.ChangeEventQueue(job.monitor)
	queue.append(rv.ChangeEvent(1.0, True, 'attrib', job.monitor, None))
	queue.append(rv.ChangeEvent(2.0, True, 'modify', job.monitor + '/', None))
	assert rv.change_events_to_backup_entries(deque(queue), job.monitor) == OrderedDict()
	# the queue knows its monitored path
	assert rv.change_events_to_backup_entries(queue) == OrderedDict()
	job, version = replay_sequence(tmp_path / 'replayed', {'a.txt': 'a'}, {'a.txt': 'changed'},
		[('attrib', '', None, True), ('modify', 'a.txt', None, False)])
	assert version.number == 1
	assert changes(job, version) == [('a.txt', 'modify')]
	assert_version_matches_tree(job, version)


def test_the_manifest_and_the_referenced_copy_reject_the_root(job, monkeypatch):
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job)
	v0 = latest_version(job).path
	manifest = rv.VaultManifest(job.job_vault)
	manifest.begin()
	try:
		for rel in ('', '.', './', '/', 'a/../b', 'a/./b', '/etc/x'):
			manifest.add(rel)
		assert manifest_rows_of(manifest) == {'a.txt'}
	finally:
		manifest.rollback()
		manifest.close()


def manifest_rows_of(manifest):
	return set(manifest.iter_folders()) | set(manifest.iter_files())


def xattrs_supported(path):
	probe = os.path.join(path, 'xattr-probe')
	with open(probe, 'w') as f:
		f.write('x')
	try:
		os.setxattr(probe, 'user.probe', b'1')
		return True
	except OSError:
		return False
	finally:
		os.remove(probe)


def entry_meta(path, xattrs):
	st = os.stat(path)
	held = {name: os.getxattr(path, name) for name in os.listxattr(path)} if xattrs else None
	return stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid, st.st_mtime_ns, held


def set_meta(path, mode, owner, mtime_ns, note, xattrs):
	os.chmod(path, mode)
	os.chown(path, owner, owner)
	os.utime(path, ns=(mtime_ns, mtime_ns))
	if xattrs:
		os.setxattr(path, 'user.note', note)


@pytest.mark.parametrize('kind', ['outside', 'into_vault'])
def test_attrib_never_syncs_through_a_users_symlink(tmp_path, kind):
	'''
	A user's symlink L is backed up as a link, so the version's L leads, by its chain link, to it in V0 and then to
	where its text points: an outside file, or for a relative link, another file of the vault. An attrib batch on L
	syncs the link's own owner and times only, and nothing it points to changes.
	'''
	job = create_job(str(tmp_path))
	xattrs = xattrs_supported(job.root)
	outside = os.path.join(job.root, 'outside')
	os.makedirs(outside)
	for name in ('A', 'B'):
		with open(os.path.join(outside, name), 'w') as f:
			f.write(name)
	if kind == 'outside':
		write_tree(job.monitor, {'keep.txt': 'k', 'L': ('link', os.path.join(outside, 'A'))})
	else:
		write_tree(job.monitor, {'keep.txt': 'k', 'target': 'in the vault', 'L': ('link', 'target')})
	run_backup(job)
	v0 = latest_version(job).path
	assert os.path.islink(os.path.join(v0, 'L'))
	victim = os.path.join(outside, 'A') if kind == 'outside' else os.path.join(v0, 'target')
	set_meta(victim, 0o640, 1234, 1_600_000_000_000_000_000, b'victim', xattrs)
	held = entry_meta(victim, xattrs)
	# what the monitored link leads to now has other attributes: another outside file, or the monitored target
	if kind == 'outside':
		os.remove(os.path.join(job.monitor, 'L'))
		os.symlink(os.path.join(outside, 'B'), os.path.join(job.monitor, 'L'))
		led_to = os.path.join(outside, 'B')
	else:
		led_to = os.path.join(job.monitor, 'target')
	set_meta(led_to, 0o600, 4321, 1_500_000_000_000_000_000, b'source', xattrs)
	link = os.path.join(job.monitor, 'L')
	os.lchown(link, 1111, 1111)
	os.utime(link, ns=(1_400_000_000_000_000_000, 1_400_000_000_000_000_000), follow_symlinks=False)
	events = raw_events(job, [('attrib', 'L', None, False)])
	run_backup(job, rv.change_events_to_backup_entries(deque(events), job.monitor), touched=rv.touched_scopes(events, job.monitor))
	assert entry_meta(victim, xattrs) == held
	version = rv.list_versions(job.job_vault)[-1]
	assert version.number == 1
	# the version's L is the backed up link, which took the link's own owner and times, as V0 reads it too. a link whose text
	# changed under the attrib ( outside ) holds other contents than the backed up one, and is copied as a link instead
	end = os.path.join(version.path, 'L')
	st = os.lstat(end)
	assert stat.S_ISLNK(st.st_mode) and os.readlink(end) == os.readlink(link)
	assert (st.st_uid, st.st_mtime_ns) == (1111, 1_400_000_000_000_000_000)
	older = read_view(job.job_vault, os.path.basename(v0))['L']
	if kind == 'into_vault':
		assert (older.kind, older.uid, older.mtime_ns) == ('l', 1111, 1_400_000_000_000_000_000)
	else:
		assert older.data == os.path.join(outside, 'A')


def test_copy_file_meta_gives_a_link_only_its_own_owner_and_times(tmp_path):
	xattrs = xattrs_supported(str(tmp_path))
	source, target, link = (os.path.join(str(tmp_path), name) for name in ('source', 'target', 'link'))
	for path in (source, target):
		with open(path, 'w') as f:
			f.write(path)
	set_meta(target, 0o640, 1234, 1_600_000_000_000_000_000, b'target', xattrs)
	set_meta(source, 0o600, 4321, 1_500_000_000_000_000_000, b'source', xattrs)
	held = entry_meta(target, xattrs)
	os.symlink(target, link)
	assert rv.copy_file_meta(source, link)
	assert entry_meta(target, xattrs) == held
	st = os.lstat(link)
	assert (st.st_uid, st.st_gid, st.st_mtime_ns) == (4321, 4321, 1_500_000_000_000_000_000)


def test_the_sweep_checks_the_folders_above_what_it_removes(job):
	outside = os.path.join(job.root, 'outside')
	os.makedirs(outside)
	with open(os.path.join(outside, 'x'), 'w') as f:
		f.write('precious')
	v1 = os.path.join(job.job_vault, 'V1--2021-01-02_00-00-00_-0800')
	os.makedirs(v1)
	os.symlink(outside, os.path.join(v1, 'L'))
	manifest = rv.VaultManifest(job.job_vault)
	manifest.begin()
	try:
		removed = []
		assert rv.sweep_entry(manifest, v1, os.path.join(v1, 'L/x'), 'L/x', False, set(), removed) == []
		assert removed == [] and os.path.isfile(os.path.join(outside, 'x'))
	finally:
		manifest.rollback()
		manifest.close()


@pytest.mark.parametrize('parent', ['file', 'link'])
def test_a_copy_whose_folder_was_replaced_goes_nowhere(job, parent):
	outside = os.path.join(job.root, 'outside')
	os.makedirs(outside)
	src = os.path.join(job.monitor, 'a.txt')
	with open(src, 'w') as f:
		f.write('a')
	version = os.path.join(job.job_vault, 'V1--2021-01-02_00-00-00_-0800')
	os.makedirs(version)
	# the folder D that the copy goes into was replaced, after the copy was made, by a file or a link
	if parent == 'file':
		with open(os.path.join(version, 'D'), 'w') as f:
			f.write('now a file')
	else:
		os.symlink(outside, os.path.join(version, 'D'))
	manifest = rv.VaultManifest(job.job_vault)
	manifest.begin()
	try:
		manifest.add('D/a.txt', dirty=True)
		assert rv.finish_copies(ended_copies(job, [(src, os.path.join(version, 'D/a.txt'), 'a')]), manifest, version, job.job_name) == []
		assert manifest.lookup('D/a.txt') is None
	finally:
		manifest.rollback()
		manifest.close()
	assert os.listdir(outside) == [] and os.listdir(version) == ['D'] and os.listdir(rv.staging_path(job.job_vault)) == []


@pytest.mark.parametrize('how', ['failed', 'discarded'])
def test_nothing_behind_a_link_is_removed_for_a_copy(job, how):
	outside = os.path.join(job.root, 'outside')
	os.makedirs(outside)
	with open(os.path.join(outside, 'a.txt'), 'w') as f:
		f.write('not the copy')
	src = os.path.join(job.monitor, 'a.txt')
	with open(src, 'w') as f:
		f.write('a')
	version = os.path.join(job.job_vault, 'V1--2021-01-02_00-00-00_-0800')
	os.makedirs(version)
	# the folder D that the copy goes into is a link by the time the copy is dealt with
	os.symlink(outside, os.path.join(version, 'D'))
	copies = ended_copies(job, [(src, os.path.join(version, 'D/a.txt'), 'half')], 1, ["cp: error reading '{src}': Input/output error"])
	manifest = rv.VaultManifest(job.job_vault)
	manifest.begin()
	try:
		if how == 'failed':
			rv.finish_copies(copies, manifest, version, job.job_name)
		else:
			rv.stop_copies(rv.multiCMD.AsyncExecutor(semaphore=threading.Semaphore(4), quiet=True), copies, version)
	finally:
		manifest.rollback()
		manifest.close()
	assert open(os.path.join(outside, 'a.txt')).read() == 'not the copy' and os.listdir(outside) == ['a.txt']
	assert os.listdir(rv.staging_path(job.job_vault)) == []


def test_a_version_being_written_is_never_trusted_for_its_folders(tmp_path):
	'''
	An attrib on D/f, then D replaced by a link out of the tree in the same batch. Then a link of chain form naming that
	version's D/g, and a touch -h on it: nothing about the version written first may be taken as known, or the attribute
	sync reaches through D to the outside file.
	'''
	job = create_job(str(tmp_path))
	xattrs = xattrs_supported(job.root)
	outside = os.path.join(job.root, 'outside_dir')
	os.makedirs(outside)
	victim = os.path.join(outside, 'g')
	with open(victim, 'w') as f:
		f.write('root owned')
	set_meta(victim, 0o600, 0, 1_600_000_000_000_000_000, b'victim', xattrs)
	held = entry_meta(victim, xattrs)
	before = {'D/f': 'x', 'keep': 'k'}
	write_tree(job.monitor, before)
	run_backup(job)
	make_tree(job, before, {'D': ('link', outside), 'keep': 'k'})
	events = raw_events(job, [('attrib', 'D/f', None, False), ('create', 'D', None, False)])
	run_backup(job, rv.change_events_to_backup_entries(deque(events), job.monitor), touched=rv.touched_scopes(events, job.monitor))
	v1 = rv.list_versions(job.job_vault)[-1]
	assert os.path.islink(os.path.join(v1.path, 'D'))
	os.makedirs(os.path.join(job.monitor, 'a'))
	os.symlink(f'../{v1.name}/D/g', os.path.join(job.monitor, 'a', 'U'))
	decoy = os.path.join(job.monitor, v1.name, 'D', 'g')
	os.makedirs(os.path.dirname(decoy))
	with open(decoy, 'w') as f:
		f.write('decoy')
	set_meta(decoy, 0o666, 4242, 1_500_000_000_000_000_000, b'decoy', xattrs)
	events = raw_events(job, [('create', 'a', None, True), ('create', v1.name, None, True)])
	run_backup(job, rv.change_events_to_backup_entries(deque(events), job.monitor), touched=rv.touched_scopes(events, job.monitor))
	os.lchown(os.path.join(job.monitor, 'a', 'U'), 4243, 4243)
	events = raw_events(job, [('attrib', 'a/U', None, False)])
	run_backup(job, rv.change_events_to_backup_entries(deque(events), job.monitor), touched=rv.touched_scopes(events, job.monitor))
	assert rv.list_versions(job.job_vault)[-1].number == 3
	assert entry_meta(victim, xattrs) == held


def test_copy_file_meta_never_follows_a_link_named_with_a_trailing_slash(tmp_path):
	source, target, link = (os.path.join(str(tmp_path), name) for name in ('source', 'target', 'link'))
	for path in (source, target):
		os.makedirs(path)
	os.chmod(target, 0o700)
	os.utime(target, ns=(1_600_000_000_000_000_000, 1_600_000_000_000_000_000))
	os.chmod(source, 0o755)
	os.utime(source, ns=(1_500_000_000_000_000_000, 1_500_000_000_000_000_000))
	held = os.stat(target)
	os.symlink(target, link)
	assert rv.copy_file_meta(source, link + '/')
	st = os.stat(target)
	assert (st.st_mode, st.st_uid, st.st_mtime_ns) == (held.st_mode, held.st_uid, held.st_mtime_ns)
	assert os.lstat(link).st_mtime_ns == 1_500_000_000_000_000_000


def spy_on_log(monkeypatch):
	'''(message, error, warning) of each backuper log line.'''
	lines = []
	real = rv.backuperTeeLogToTl

	def spy(path, message, error=False, ok=False, warning=False, debug=False):
		lines.append((message, error, warning))
		return real(path, message, error=error, ok=ok, warning=warning, debug=debug)
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', spy)
	return lines


def test_a_folder_replaced_by_a_file_logs_one_line(tmp_path, monkeypatch):
	lines = []
	before = {'big/' + f'sub{i}/f{j}.txt': 'x' for i in range(3) for j in range(5)}
	job, version = replay_sequence(tmp_path, {**before, 'keep.txt': 'k'}, {'big': 'now a file', 'keep.txt': 'k'},
		[('create', 'big', None, False)], between=lambda job: lines.append(spy_on_log(monkeypatch)))
	assert_version_matches_tree(job, version)
	logged = [message for message, error, _ in lines[0] if 'big' in message and (error or 'in its place' in message)]
	assert len(logged) == 1 and 'in its place' in logged[0], logged


@pytest.mark.parametrize('name', ['file_over_folder', 'gone_folder_named_as_a_folder'])
def test_the_other_kind_of_a_touched_name_is_compared(tmp_path, name):
	if name == 'file_over_folder':
		# rm -rf L; echo > L, its events reduced to the create of the file
		before, after, events_spec = {'L/x.txt': 'x', 'L/sub/y.txt': 'y', 'keep.txt': 'k'}, {'L': 'now a file', 'keep.txt': 'k'}, [('create', 'L', None, False)]
	else:
		# a folder's event for a name the version holds as a file, now gone
		before, after, events_spec = {'L': 'a file', 'keep.txt': 'k'}, {'keep.txt': 'k', 'M/': None}, [('attrib', 'L', None, True), ('create', 'M', None, True)]
	job, version = replay_sequence(tmp_path, before, after, events_spec)
	assert_version_matches_tree(job, version)
	# and the next batch backs up as any other
	seed_monitor(job, {'keep.txt': 'changed'})
	events = raw_events(job, [('modify', 'keep.txt', None, False)])
	run_backup(job, rv.change_events_to_backup_entries(deque(events), job.monitor), touched=rv.touched_scopes(events, job.monitor))
	latest = rv.list_versions(job.job_vault)[-1]
	assert latest.number == 2
	assert_version_matches_tree(job, latest)


def run_batch(job, spec):
	events = raw_events(job, spec)
	run_backup(job, rv.change_events_to_backup_entries(deque(events), job.monitor), touched=rv.touched_scopes(events, job.monitor))
	return rv.list_versions(job.job_vault)[-1]


@pytest.mark.parametrize('depth', [1, 2])
def test_a_users_link_of_chain_form_never_redirects_an_attribute_sync(tmp_path, monkeypatch, depth):
	"""
	A user's link whose text has a chain link's form, naming a file of the version before the one holding it, and a
	decoy file it reaches in the monitored tree (depth 2), or beside it (depth 1). The text rule took the stored link
	for a chain link to that file's copy: an attribute sync of the link, a symlink in the tree, must not land there.
	Since 0.44 its version's rows tell it for the user's link, which is the end of its chain: it gets the link's
	owner, as a file's copy gets its file's attributes, and nothing else changes.
	"""
	job = create_job(str(tmp_path))
	xattrs = xattrs_supported(job.root)
	write_tree(job.monitor, {'D/secret': 'secret', 'keep': 'k'})
	set_meta(os.path.join(job.monitor, 'D/secret'), 0o600, 0, 1_600_000_000_000_000_000, b'secret', xattrs)
	run_backup(job)
	v0 = rv.list_versions(job.job_vault)[-1]
	if depth == 2:
		os.makedirs(os.path.join(job.monitor, 'a'))
		link = os.path.join(job.monitor, 'a', 'U')
		decoy = os.path.join(job.monitor, v0.name, 'D', 'secret')
		spec = [('create', 'a', None, True), ('create', v0.name, None, True)]
	else:
		link = os.path.join(job.monitor, 'U')
		decoy = os.path.join(job.root, v0.name, 'D', 'secret')
		spec = [('create', 'U', None, False)]
	os.symlink(f'../{v0.name}/D/secret', link)
	os.makedirs(os.path.dirname(decoy))
	with open(decoy, 'w') as f:
		f.write('decoy')
	set_meta(decoy, 0o666, 4242, 1_500_000_000_000_000_000, b'decoy', xattrs)
	run_batch(job, spec)
	os.lchown(link, 4243, 4243)
	rel = os.path.relpath(link, job.monitor)
	held = older_versions(job, {rel})
	secret_held = read_view(job.job_vault, v0.name)['D/secret']
	decoy_held = os.lstat(decoy)
	own_link = os.path.join(rv.list_versions(job.job_vault)[1].path, rel)
	own_text, own_inode = os.readlink(own_link), os.lstat(own_link).st_ino
	lines = spy_on_log(monkeypatch)
	version = run_batch(job, [('attrib', rel, None, False)])
	assert version.number == 2
	after = older_versions(job, {rel})
	del after[version.name]
	assert after == held
	assert read_view(job.job_vault, v0.name)['D/secret'] == secret_held
	assert (os.lstat(decoy).st_uid, os.lstat(decoy).st_mode, os.lstat(decoy).st_mtime_ns) == (decoy_held.st_uid, decoy_held.st_mode, decoy_held.st_mtime_ns)
	# the link itself, its text and inode, as it was, now the tree's: only its owner and times are set, and the version that holds it reads that
	own_link = os.path.join(version.path, rel)
	assert (os.readlink(own_link), os.lstat(own_link).st_ino) == (own_text, own_inode) == (f'./../{v0.name}/D/secret', own_inode)
	seen = read_view(job.job_vault, rv.list_versions(job.job_vault)[1].name)[rel]
	assert (seen.kind, seen.uid, seen.gid) == ('l', 4243, 4243)
	assert not [message for message, error, _ in lines if error and 'Not syncing the attributes' in message]


def test_an_attribute_sync_of_a_link_naming_a_folder_lands_on_the_link_alone(tmp_path, monkeypatch):
	job = create_job(str(tmp_path))
	write_tree(job.monitor, {'D/g': 'g', 'keep': 'k'})
	run_backup(job)
	v0 = rv.list_versions(job.job_vault)[-1]
	folder = os.path.join(v0.path, 'D')
	os.chmod(folder, 0o750)
	held = os.stat(folder)
	# what the monitored link reaches: a decoy folder beside the monitored tree
	decoy = os.path.join(job.root, v0.name, 'D')
	os.makedirs(decoy)
	os.chmod(decoy, 0o777)
	os.chown(decoy, 4242, 4242)
	os.symlink(f'../{v0.name}/D', os.path.join(job.monitor, 'U'))
	run_batch(job, [('create', 'U', None, False)])
	os.lchown(os.path.join(job.monitor, 'U'), 4243, 4243)
	lines = spy_on_log(monkeypatch)
	run_batch(job, [('attrib', 'U', None, False)])
	st = os.stat(folder)
	assert (st.st_mode, st.st_uid, st.st_mtime_ns) == (held.st_mode, held.st_uid, held.st_mtime_ns)
	# since 0.44 a link naming a folder is the user's (the daemon links files only), which gets the link's owner
	assert read_view(job.job_vault, rv.list_versions(job.job_vault)[1].name)['U'].uid == 4243
	assert not [message for message, error, _ in lines if error and 'ends at the folder' in message]


def test_what_a_copy_left_that_cannot_be_removed_fails_no_backup(job, monkeypatch):
	# it is in staging, where the next scan takes it: the version has nothing of it
	write_tree(job.monitor, {'a.txt': 'a', 'b.txt': 'b'})
	real, stuck, lines = os.rmdir, [], spy_on_log(monkeypatch)

	def rmdir(path, *args, **kwargs):
		if os.path.dirname(os.fspath(path)) == rv.staging_path(job.job_vault) and kwargs.get('dir_fd') is None:
			stuck.append(path)
			raise PermissionError(13, 'Permission denied', path)
		return real(path, *args, **kwargs)
	with monkeypatch.context() as patched:
		patched.setattr(os, 'rmdir', rmdir)
		run_backup(job)
	version, = rv.list_versions(job.job_vault)
	assert sorted(os.listdir(version.path)) == ['a.txt', 'b.txt'] and rows_match_vault(job.job_vault) == []
	assert stuck and [message for message, error, _ in lines if error and message == f'Failed to remove the partial copy {stuck[0]}: [Errno 13] Permission denied: {stuck[0]!r}']
	assert os.listdir(rv.staging_path(job.job_vault)) == [os.path.basename(stuck[0])]
	run_backup(job)
	assert os.listdir(rv.staging_path(job.job_vault)) == []


@pytest.mark.skipif(os.geteuid() != 0, reason='chown and trusted.* extended attributes need root')
def test_version_folders_stay_the_daemons_and_keep_the_monitored_roots_metadata_of_their_batch(job):
	# the user's choice of 2026-10-22, kept on 2026-11-04 ("A: root-owned + saved metadata"): the monitored root's owner
	# (www-data for a Nextcloud folder) must not be able to change the top level of committed versions, so each version
	# folder stays the daemon's, and the root's owner, mode, times and xattrs of its batch are kept on it in
	# trusted.reverberator.root, for a whole-job restore
	seed_monitor(job, {'a.txt': 'a'})
	os.setxattr(job.monitor, 'user.top', b'0')
	run_backup(job)
	# with no set (the vault database and the job vault's file hold it), and all of the root's attributes kept
	root_meta = lambda path: (lambda st: rv.RootMeta(st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode), st.st_atime_ns, st.st_mtime_ns,
		{name: os.getxattr(path, name) for name in os.listxattr(path)}, False))(os.lstat(path))
	v0_meta = root_meta(job.monitor)
	assert rv.load_root_meta(rv.list_versions(job.job_vault)[0].path) == v0_meta
	with open(os.path.join(job.monitor, 'a.txt'), 'w') as f:
		f.write('changed')
	os.chmod(job.monitor, 0o777)
	os.chown(job.monitor, 1234, 5678)
	os.setxattr(job.monitor, 'user.top', b'1')
	os.utime(job.monitor, ns=(10 ** 18, 10 ** 18))
	# the root's own events give no entry
	version = run_batch(job, [('attrib', '', None, True), ('modify', 'a.txt', None, False)])
	assert version.number == 1
	assert rv.load_root_meta(version.path) == root_meta(job.monitor)
	assert rv.load_root_meta(version.path)[:5] == (1234, 5678, 0o777, 10 ** 18, 10 ** 18)
	assert rv.load_root_meta(rv.list_versions(job.job_vault)[0].path) == v0_meta
	for path in (version.path, rv.list_versions(job.job_vault)[0].path):
		st = os.lstat(path)
		assert (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode)) == (os.geteuid(), os.getegid(), 0o755)
		assert st.st_mtime_ns != 10 ** 18
		assert os.listxattr(path) == [rv.ROOT_META_XATTR]


@pytest.mark.parametrize('kind', ['file', 'folder'])
def test_copy_file_meta_never_takes_a_links_target_onto_an_entry_that_is_not_one(tmp_path, monkeypatch, kind):
	# the monitored entry is a symlink now, while the version still holds a real copy of it
	target = os.path.join(str(tmp_path), 'target')
	dest = os.path.join(str(tmp_path), 'dest')
	if kind == 'file':
		write_plain_tree(str(tmp_path), {'target': 'elsewhere', 'dest': 'copy'})
	else:
		os.makedirs(target)
		os.makedirs(dest)
	os.chmod(target, 0o600)
	os.chown(target, 1234, 5678)
	os.setxattr(target, 'user.target', b'1')
	link = os.path.join(str(tmp_path), 'link')
	os.symlink(target, link)
	before = os.lstat(dest)
	lines = spy_on_log(monkeypatch)
	assert rv.copy_file_meta(link + ('/' if kind == 'folder' else ''), dest) is False
	after = os.lstat(dest)
	assert (after.st_mode, after.st_uid, after.st_gid, after.st_mtime_ns, after.st_ctime_ns) == (before.st_mode, before.st_uid, before.st_gid, before.st_mtime_ns, before.st_ctime_ns)
	assert os.listxattr(dest) == []
	assert len([message for message, error, _ in lines if error]) == 1


@pytest.mark.parametrize('first', [True, False])
@pytest.mark.parametrize('kind', ['link', 'folder'])
def test_a_version_folder_already_there_fails_the_attempt(job, monkeypatch, first, kind):
	'''A leftover of the new version's exact name, a link out of the vault or a folder holding one, is never written into.'''
	outside = os.path.join(job.root, 'outside')
	os.makedirs(outside)
	seed_monitor(job, {'D/a.txt': 'a', 'keep.txt': 'k'})
	if not first:
		run_backup(job)
	stamp = '2021-01-03_00-00-00_-0800'
	real_format = rv.VAULT_TIMESTAMP_FORMAT
	os.makedirs(job.job_vault, exist_ok=True)
	leftover = os.path.join(job.job_vault, f'V{0 if first else 1}--{stamp}')
	real_info = rv.get_vault_info

	def info_then_leftover(*args, **kwargs):
		# listing the vault removes the incomplete versions it finds: the leftover appears after that, and the new version
		# is named as it is ( strftime() gives back a format without directives as it is )
		info = real_info(*args, **kwargs)
		monkeypatch.setattr(rv, 'VAULT_TIMESTAMP_FORMAT', stamp)
		if kind == 'link':
			os.symlink(outside, leftover)
		else:
			os.makedirs(leftover)
			os.symlink(outside, os.path.join(leftover, 'D'))
			os.symlink(os.path.join(outside, 'k'), os.path.join(leftover, 'keep.txt'))
		return info
	monkeypatch.setattr(rv, 'get_vault_info', info_then_leftover)
	older = older_versions(job)
	with open(os.path.join(job.monitor, 'D/a.txt'), 'w') as f:
		f.write('changed')
	lines = spy_on_log(monkeypatch)
	entries = OrderedDict() if first else OrderedDict([event_entry_for(job, 'D/a.txt', 'modify')])
	_, manifest, committed = rv.do_backup(entries, job_name=job.job_name, monitor_path=job.monitor, vault_path=job.vault,
		only_sync_attributes=True, keep_n_versions=0, backup_size_limit='0')
	manifest.close()
	assert os.listdir(outside) == []
	assert committed is False
	monkeypatch.setattr(rv, 'get_vault_info', real_info)
	monkeypatch.setattr(rv, 'VAULT_TIMESTAMP_FORMAT', real_format)
	assert older_versions(job) == older
	assert [message for message, error, _ in lines if error and leftover in message]
	assert [version.number for version in rv.list_versions(job.job_vault)] == ([] if first else [0])


def event_entry_for(job, rel, event):
	from tests.harness import event_entry
	return event_entry(job, rel, event)


def test_a_sweep_removal_that_fails_fails_the_batch_and_the_retry_commits(job, monkeypatch):
	import errno
	seed_monitor(job, {'keep.txt': 'k', 'b.txt': 'b'})
	run_backup(job)
	v0 = committed_versions(job)[0]
	# no row names it, so only the sweep finds it: a delete's record would take it out of the tree with no removal to fail
	with open(os.path.join(v0, 'stray.txt'), 'w') as f:
		f.write('s')
	os.remove(os.path.join(job.monitor, 'b.txt'))
	spec = [('delete', 'b.txt', None, False)]
	def entries():
		events = raw_events(job, spec)
		return rv.change_events_to_backup_entries(deque(events), job.monitor), rv.TouchedScopes([''], [])
	real_remove = rv.remove_entry
	def remove_entry(path, *args):
		if path.endswith('/stray.txt'):
			raise PermissionError(errno.EPERM, os.strerror(errno.EPERM), path)
		return real_remove(path, *args)
	with monkeypatch.context() as m:
		m.setattr(rv, 'remove_entry', remove_entry)
		batch, touched = entries()
		with pytest.raises(rv.JobFailure) as exc:
			run_backup(job, batch, touched=touched)
	assert 'stray.txt' in exc.value.reason and 'Operation not permitted' in exc.value.reason
	assert committed_versions(job) == [v0]
	run_backup(job)                     # the next attempt finishes the tree
	assert not os.path.lexists(os.path.join(committed_versions(job)[-1], 'stray.txt'))
	assert not os.path.lexists(os.path.join(committed_versions(job)[-1], 'b.txt'))


def test_a_batch_whose_events_miss_a_change_logs_fixed_after_the_replay(job, monkeypatch):
	# FAILS: 0.55.9 logs 'Fixing 1 differences' before the fix's replay; here 'Fixed 1 differences' comes after the replay's lines, with no 'Fixing'
	# round 0.56 (spec section 5): a folder moved, then a file in it changed with its event lost (a race). The check of the move's places finds
	# the change and copies it; its one line comes once the fix is in place, counting the rows applied, after every Processing line (the
	# batch's and the fix's), where 0.55.9 logged "Fixing 1 differences" before the fix's replay
	seed_monitor(job, {'D/a.txt': 'a', 'D/b.txt': 'b'})
	run_backup(job)
	os.rename(os.path.join(job.monitor, 'D'), os.path.join(job.monitor, 'D2'))
	with open(os.path.join(job.monitor, 'D2/a.txt'), 'w') as f:
		f.write('changed')
	events = raw_events(job, [('move', 'D2', 'D', True)])
	spied = spy_on_log(monkeypatch)
	run_backup(job, rv.change_events_to_backup_entries(deque(events)), touched=rv.touched_scopes(events, job.monitor))
	lines = [message for message, _, _ in spied]
	version = rv.list_versions(job.job_vault)[-1]
	assert changes(job, version) == [('D2/', 'move'), ('D2/a.txt', 'modify')]
	assert [line for line in lines if line.startswith(('Fixing ', 'Fixed '))] == [
		f'Fixed 1 differences between {version.path} and the touched places of the monitored tree']
	fixed = next(i for i, line in enumerate(lines) if line.startswith('Fixed '))
	processing = [i for i, line in enumerate(lines) if line.startswith('Processing ')]
	assert len(processing) == 2 and max(processing) < fixed
	assert_version_matches_tree(job, version)


# ---- a batch whose events collapse to no entry

def journal_state(job):
	st = os.stat(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME + '-journal'))
	return st.st_size, st.st_mtime_ns


def all_checked(job):
	'''V0 of a.txt and d/b.txt, its rows recorded checked at its commit (nothing reads a copy back, L9), then a full comparison that finds no difference.'''
	seed_monitor(job, {'a.txt': 'a', 'd/b.txt': 'b'})
	run_backup(job)
	run_backup(job)


def collapsed(job, *events, touching=()):
	'''
	A batch of raw events (event, rel) whose entries collapse to none, backed up with its touched scopes, as the backuper runs
	one; touching adds rels to those scopes, as events the collapse took out would.
	'''
	raw = deque(rv.ChangeEvent(float(i), False, event, os.path.join(job.monitor, rel), None) for i, (event, rel) in enumerate(events, 1))
	entries = rv.change_events_to_backup_entries(deque(raw), job.monitor)
	assert not entries
	scopes = rv.touched_scopes(deque(list(raw) + [rv.ChangeEvent(9.0, False, 'attrib', os.path.join(job.monitor, rel), None) for rel in touching]), job.monitor)
	return run_backup(job, entries, touched=scopes)


def test_a_collapsed_batch_with_no_difference_commits_nothing(job):
	# fails on main: a file made and removed, its batch backed up with its touched scopes and no entries
	all_checked(job)
	before, before_journal, versions_before = header_counter(job.job_vault), journal_state(job), len(committed_versions(job))
	time.sleep(0.01)
	tmp = os.path.join(job.monitor, 'tmp.txt')
	open(tmp, 'w').write('t')
	os.remove(tmp)
	collapsed(job, ('create', 'tmp.txt'), ('delete', 'tmp.txt'))
	assert header_counter(job.job_vault) == before
	assert journal_state(job) == before_journal
	assert len(committed_versions(job)) == versions_before


def test_a_collapsed_batch_reading_a_copy_back_commits_its_record(job):
	# pin: a row in the touched scope that has no record: the comparison reads the copy back, and its record commits
	all_checked(job)
	rows_without_a_record(job, ['a.txt'])
	before = header_counter(job.job_vault)
	tmp = os.path.join(job.monitor, 'a.txt.tmp')
	open(tmp, 'w').write('t')
	os.remove(tmp)
	collapsed(job, ('create', 'a.txt.tmp'), ('delete', 'a.txt.tmp'), touching=['a.txt'])
	assert header_counter(job.job_vault) != before
	manifest = rv.VaultManifest(job.job_vault)
	try:
		assert manifest.lookup('a.txt').kind == 'f'
	finally:
		manifest.close()


def test_a_skip_list_change_commits_its_fingerprint_with_no_difference(job):
	# pin
	all_checked(job)
	skip_list = rv.SkipList(job.monitor, ['*.tmp'])
	run_backup(job, skip_list=skip_list)
	manifest = rv.VaultManifest(job.job_vault)
	try:
		assert manifest.skip_fingerprint == skip_list.fingerprint
	finally:
		manifest.close()
