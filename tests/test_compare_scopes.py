import os
import shutil
from collections import OrderedDict
import pytest
import reverberator as rv
from tests.harness import mark_unchecked_by_hand, seed_monitor, run_backup, latest_version

pytestmark = pytest.mark.unit

T1 = '2021-01-02_00-00-00_-0800'


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	return poll_fast


def backed_up(job, tree):
	'''The monitored tree seeded with tree and backed up as V0, and the job's manifest describing it.'''
	seed_monitor(job, tree)
	run_backup(job)
	return latest_version(job).path, rv.VaultManifest(job.job_vault)


def events(job, entries):
	return {path[len(job.monitor) + 1:]: values.event for path, values in entries.items()}


def compare(job, manifest, scopes, version_path=None, **kwargs):
	'''The events compare_scopes() finds, in a transaction rolled back afterwards, as the batch's would be on a failure.'''
	entries = OrderedDict()
	# the version's path first: latest_version() scans the vault, which asks for the write lock
	version_path = version_path or latest_version(job).path
	manifest.begin()
	try:
		rv.compare_scopes(entries, manifest, version_path, job.monitor, scopes, **kwargs)
	finally:
		manifest.rollback()
	return events(job, entries)


def rows(manifest):
	return list(manifest.conn.execute('SELECT * FROM entries ORDER BY path'))


def test_a_single_path_reports_its_modify(job):
	_, manifest = backed_up(job, {'a.txt': 'hello', 'b.txt': 'b'})
	open(os.path.join(job.monitor, 'a.txt'), 'w').write('changed')
	# not named, so not compared
	open(os.path.join(job.monitor, 'b.txt'), 'w').write('changed too')
	assert compare(job, manifest, rv.TouchedScopes([], ['a.txt'])) == {'a.txt': 'modify'}


def test_a_subtree_reports_rows_the_tree_lacks(job):
	_, manifest = backed_up(job, {'D/old.txt': 'o', 'D/keep.txt': 'k', 'E/old.txt': 'e'})
	os.remove(os.path.join(job.monitor, 'D/old.txt'))
	os.remove(os.path.join(job.monitor, 'E/old.txt'))
	assert compare(job, manifest, rv.TouchedScopes(['D/'], [])) == {'D/old.txt': 'delete'}


def test_trusted_rels_are_not_read_from_the_vault(job, monkeypatch):
	v0, manifest = backed_up(job, {'D/a.txt': 'a', 'p.txt': 'p'})
	seed_monitor(job, {'D/new.txt': 'n', 'p.txt': 'p again'})
	manifest.begin()
	# rows the replay copied, the two of them gone from the tree since
	for rel in ('D/new.txt', 'D/gone.txt', 'p.txt', 'q.txt'):
		manifest.add(rel, dirty=True)
	trusted = manifest.dirty_rels()
	assert trusted == {'D/new.txt', 'D/gone.txt', 'p.txt', 'q.txt'}
	read = rv.read_vault_record

	def guarded(version_path, rel, *args):
		assert rel not in trusted, f'{rel} was read from the vault'
		return read(version_path, rel, *args)
	monkeypatch.setattr(rv, 'read_vault_record', guarded)
	entries = OrderedDict()
	rv.compare_scopes(entries, manifest, v0, job.monitor, rv.TouchedScopes(['D/'], ['p.txt', 'q.txt']), trusted=trusted)
	assert events(job, entries) == {'D/gone.txt': 'delete', 'q.txt': 'delete'}
	# not recorded here: the backup records each at its commit, as checked, and nothing reads a copy back (L9)
	assert manifest.dirty_rels() == trusted
	manifest.rollback()


def test_it_leaves_the_transaction_open(job, monkeypatch):
	v0, manifest = backed_up(job, {'a.txt': 'a', 'D/x.txt': 'x'})
	# copies an older release left unchecked, which the comparison reads back
	mark_unchecked_by_hand(job)
	open(os.path.join(job.monitor, 'a.txt'), 'w').write('changed')
	before = rows(manifest)
	manifest.begin()

	def refused(*args, **kwargs):
		raise AssertionError('compare_scopes() must leave the transaction to its caller')
	for name in ('begin', 'commit', 'rollback', 'rebuild', 'prefetch', 'reset'):
		monkeypatch.setattr(manifest, name, refused)
	entries = OrderedDict()
	assert rv.compare_scopes(entries, manifest, v0, job.monitor, rv.TouchedScopes([''], [])) == len(before)
	monkeypatch.undo()
	assert events(job, entries) == {'a.txt': 'modify'}
	assert manifest.conn.in_transaction
	assert manifest.describes(v0)
	# the unchecked copies were read back and recorded, in the transaction
	assert rows(manifest) != before
	manifest.rollback()
	assert rows(manifest) == before


def test_it_reads_the_version_it_is_given(job, capsys):
	v0, manifest = backed_up(job, {'D/x.txt': 'x', 'D/y.txt': 'y'})
	# the batch's new version, the tree handed over from V0, whose D the replay renamed
	v1 = os.path.join(job.job_vault, f'V1--{T1}')
	manifest.begin()
	assert rv.hand_over(job.job_vault, v0, v1, manifest).rename('D', 'D2')
	manifest.move_tree('D/', 'D2/')
	os.rename(os.path.join(job.monitor, 'D'), os.path.join(job.monitor, 'D2'))
	# rows with no record, as a 0.55.4 daemon left the rows it moved: the comparison reads the vault for them
	manifest.set_records([('D2/x.txt', None), ('D2/y.txt', None)])
	assert manifest.lookup('D2/x.txt').kind is None
	capsys.readouterr()
	scopes = rv.TouchedScopes(['D2/'], [])
	# the committed version has no D2 to read
	entries = OrderedDict()
	rv.compare_scopes(entries, manifest, v0, job.monitor, scopes)
	assert 'Cannot read' in capsys.readouterr().out
	assert set(events(job, entries).values()) == {'create'}
	entries = OrderedDict()
	assert rv.compare_scopes(entries, manifest, v1, job.monitor, scopes) == 3
	assert 'Cannot read' not in capsys.readouterr().out
	assert events(job, entries) == {}
	assert manifest.lookup('D2/x.txt').kind == 'f'
	manifest.rollback()


def test_attributes_false_leaves_attrib_out(job):
	_, manifest = backed_up(job, {'a.txt': 'a', 'D/': None})
	os.chmod(os.path.join(job.monitor, 'a.txt'), 0o600)
	os.chmod(os.path.join(job.monitor, 'D'), 0o700)
	whole = rv.TouchedScopes([''], [])
	assert compare(job, manifest, whole, attributes=False) == {}
	assert compare(job, manifest, whole, attributes=True) == {'a.txt': 'attrib', 'D/': 'attrib'}


def test_a_folder_path_is_compared_alone(job):
	_, manifest = backed_up(job, {'D/x.txt': 'x', 'E/y.txt': 'y'})
	os.chmod(os.path.join(job.monitor, 'D'), 0o700)
	open(os.path.join(job.monitor, 'D/x.txt'), 'w').write('changed')
	os.remove(os.path.join(job.monitor, 'E/y.txt'))
	os.rmdir(os.path.join(job.monitor, 'E'))
	# in neither the tree nor the manifest
	scopes = rv.TouchedScopes([], ['D/', 'E/', 'missing.txt', 'missing/'])
	assert compare(job, manifest, scopes) == {'D/': 'attrib', 'E/': 'delete'}


def test_a_path_that_changed_kind_is_compared_as_what_it_now_is(job):
	_, manifest = backed_up(job, {'f': 'f', 'D/x.txt': 'x'})
	os.remove(os.path.join(job.monitor, 'f'))
	os.mkdir(os.path.join(job.monitor, 'f'))
	os.remove(os.path.join(job.monitor, 'D/x.txt'))
	os.rmdir(os.path.join(job.monitor, 'D'))
	open(os.path.join(job.monitor, 'D'), 'w').write('now a file')
	scopes = rv.TouchedScopes([], ['f', 'D/'])
	assert compare(job, manifest, scopes) == {'f/': 'create', 'f': 'delete', 'D': 'create', 'D/': 'delete'}


def test_nested_scopes_are_compared_once(job):
	v0, manifest = backed_up(job, {'D/x.txt': 'x', 'D/E/y.txt': 'y', 'z.txt': 'z'})
	os.remove(os.path.join(job.monitor, 'D/E/y.txt'))
	cases = (
		# D/, D/x.txt, D/E/ and z.txt are still in the tree
		(rv.TouchedScopes([''], []), 4),
		(rv.TouchedScopes(['D/E/', 'D/', ''], ['D/x.txt', 'z.txt', 'D/E/']), 4),
		(rv.TouchedScopes(['D/E/', 'D/', 'D/'], ['D/x.txt', 'D/E/', 'D']), 3),
	)
	for scopes, count in cases:
		entries = OrderedDict()
		manifest.begin()
		assert rv.compare_scopes(entries, manifest, v0, job.monitor, scopes) == count
		manifest.rollback()
		assert events(job, entries) == {'D/E/y.txt': 'delete'}


def test_an_unreadable_root_raises(job):
	v0, manifest = backed_up(job, {'D/x.txt': 'x'})
	os.rename(job.monitor, job.monitor + '.away')
	for scopes in (rv.TouchedScopes([''], []), rv.TouchedScopes(['D/'], []), rv.TouchedScopes([], ['D/x.txt'])):
		manifest.begin()
		with pytest.raises(rv.JobFailure):
			rv.compare_scopes(OrderedDict(), manifest, v0, job.monitor, scopes)
		# what to do with the transaction is the caller's call
		assert manifest.conn.in_transaction
		manifest.rollback()


def test_delta_generation_is_unchanged(job):
	'''Delta generation, scoped or not, finds what compare_scopes() finds, and commits the manifest describing the version.'''
	v0, manifest = backed_up(job, {'a.txt': 'a', 'gone.txt': 'g', 'D/x.txt': 'x', 'D/old.txt': 'o', 'm': 'm'})
	seed_monitor(job, {'new.txt': 'n', 'D/new.txt': 'n'})
	open(os.path.join(job.monitor, 'a.txt'), 'w').write('changed')
	os.chmod(os.path.join(job.monitor, 'D/x.txt'), 0o600)
	os.remove(os.path.join(job.monitor, 'gone.txt'))
	os.remove(os.path.join(job.monitor, 'D/old.txt'))
	expected = {'a.txt': 'modify', 'gone.txt': 'delete', 'new.txt': 'create', 'D/new.txt': 'create', 'D/x.txt': 'attrib', 'D/old.txt': 'delete'}
	assert compare(job, manifest, rv.TouchedScopes([''], [])) == expected
	assert compare(job, manifest, rv.TouchedScopes(['D/'], [])) == {rel: event for rel, event in expected.items() if rel.startswith('D/')}
	# a whole scope's comparison compares folders' mtimes too: D/, whose entries were made and removed, is an attrib
	expected['D/'] = 'attrib'
	scoped = OrderedDict()
	assert rv.delta_generate_backup_entries(scoped, latest_version(job), job.monitor, manifest=manifest, scope_rel='D/', paused=frozenset()) is manifest
	assert events(job, scoped) == {rel: event for rel, event in expected.items() if rel.startswith('D/')}
	assert not manifest.conn.in_transaction
	whole = OrderedDict()
	rv.delta_generate_backup_entries(whole, latest_version(job), job.monitor, manifest=manifest, paused=frozenset())
	assert events(job, whole) == expected
	assert not manifest.conn.in_transaction and manifest.describes(v0)
	manifest.close()


def test_the_root_is_never_a_path(job):
	v0, manifest = backed_up(job, {'a.txt': 'a'})
	os.chmod(job.monitor, 0o700)
	entries = OrderedDict()
	manifest.begin()
	try:
		assert rv.compare_scopes(entries, manifest, v0, job.monitor, rv.TouchedScopes([], ['', '/'])) == 0
	finally:
		manifest.rollback()
	assert entries == {}


def test_folders_come_before_their_contents_across_scopes(job):
	v0, manifest = backed_up(job, {'a.txt': 'a'})
	seed_monitor(job, {'D/x/y.txt': 'y', 'D/z.txt': 'z'})
	entries = OrderedDict()
	manifest.begin()
	try:
		# the folder only as a path, and a subtree under it
		rv.compare_scopes(entries, manifest, v0, job.monitor, rv.TouchedScopes(['D/x/'], ['D/']))
	finally:
		manifest.rollback()
	assert list(events(job, entries).items()) == [('D/', 'create'), ('D/x/', 'create'), ('D/x/y.txt', 'create')]


def test_a_path_named_both_ways_is_compared_once(job):
	v0, manifest = backed_up(job, {'X/a.txt': 'a', 'f': 'f'})
	os.chmod(os.path.join(job.monitor, 'X'), 0o700)
	entries = OrderedDict()
	manifest.begin()
	try:
		assert rv.compare_scopes(entries, manifest, v0, job.monitor, rv.TouchedScopes([], ['X', 'X/', 'f', 'f/'])) == 2
	finally:
		manifest.rollback()
	assert events(job, entries) == {'X/': 'attrib'}


def test_a_path_that_cannot_be_looked_at_keeps_its_row(job, monkeypatch):
	import errno
	_, manifest = backed_up(job, {'a.txt': 'a', 'b.txt': 'b'})
	os.remove(os.path.join(job.monitor, 'b.txt'))
	failing = os.path.join(job.monitor, 'a.txt')
	real_lstat = os.lstat

	def lstat(path, *args, **kwargs):
		if path == failing:
			raise OSError(errno.EIO, 'Input/output error', path)
		return real_lstat(path, *args, **kwargs)
	monkeypatch.setattr(rv.os, 'lstat', lstat)
	assert compare(job, manifest, rv.TouchedScopes([], ['a.txt', 'b.txt'])) == {'b.txt': 'delete'}


def test_paths_in_paused_or_skipped_folders_give_nothing(job):
	_, manifest = backed_up(job, {'P/x.txt': 'x', 'S/y.txt': 'y', 'S/z.txt': 'z', 'k.txt': 'k'})
	for rel in ('P/x.txt', 'S/y.txt', 'k.txt'):
		os.remove(os.path.join(job.monitor, rel))
	open(os.path.join(job.monitor, 'S/z.txt'), 'w').write('changed')
	skip = lambda rel: rel == 'S/'
	scopes = rv.TouchedScopes([], ['P/x.txt', 'S/y.txt', 'S/z.txt', 'P/', 'k.txt'])
	assert compare(job, manifest, scopes, skip=skip, paused={'P/'}) == {'k.txt': 'delete'}


def test_paused_mounts_under_several_subtrees_keep_their_rows(job):
	_, manifest = backed_up(job, {'A/m/x.txt': 'x', 'A/gone.txt': 'g', 'B/n/y.txt': 'y', 'B/gone.txt': 'g'})
	for rel in ('A/m/x.txt', 'A/gone.txt', 'B/n/y.txt', 'B/gone.txt'):
		os.remove(os.path.join(job.monitor, rel))
	scopes = rv.TouchedScopes(['A/', 'B/'], [])
	assert compare(job, manifest, scopes, paused={'A/m/', 'B/n/'}) == {'A/gone.txt': 'delete', 'B/gone.txt': 'delete'}


def test_stopping_during_the_paths_reports_no_deletions(job, monkeypatch):
	_, manifest = backed_up(job, {'D/gone.txt': 'g', 'a.txt': 'a', 'b.txt': 'b'})
	for rel in ('D/gone.txt', 'a.txt', 'b.txt'):
		os.remove(os.path.join(job.monitor, rel))
	real = rv.scope_path_entry

	def stopping(*args, **kwargs):
		rv.GREEN_LIGHT.clear()
		return real(*args, **kwargs)
	monkeypatch.setattr(rv, 'scope_path_entry', stopping)
	try:
		found = compare(job, manifest, rv.TouchedScopes(['D/'], ['a.txt', 'b.txt']))
	finally:
		rv.GREEN_LIGHT.set()
	assert 'delete' not in found.values()


def test_a_stop_ends_the_looks_at_the_names_that_went(job, monkeypatch):
	# FAILS where the first pass over the names that events took away does not ask for a stop: on a share each look is a round trip, and a removal of a large folder makes many
	names = ['a.txt', 'b.txt', 'c.txt']
	_, manifest = backed_up(job, {name: name for name in names})
	asked = []

	def looking(monitor_path, rel, *args):
		asked.append(rel)
		rv.GREEN_LIGHT.clear()
	monkeypatch.setattr(rv, 'renamed_in_case', looking)
	try:
		compare(job, manifest, rv.TouchedScopes([], names, left=frozenset(names)))
	finally:
		rv.GREEN_LIGHT.set()
	assert asked == ['a.txt']


def test_a_root_gone_during_the_pass_raises_before_any_deletion(job, monkeypatch):
	v0, manifest = backed_up(job, {'A/x.txt': 'x', 'B/y.txt': 'y', 'c.txt': 'c'})
	real = rv.iter_scope_entries

	def vanishing(monitor_path, scope_rel, *args, **kwargs):
		if scope_rel == 'B/':
			# the root goes once A/ was walked
			os.rename(job.monitor, job.monitor + '.away')
		return real(monitor_path, scope_rel, *args, **kwargs)
	monkeypatch.setattr(rv, 'iter_scope_entries', vanishing)
	entries = OrderedDict()
	manifest.begin()
	try:
		with pytest.raises(rv.JobFailure):
			rv.compare_scopes(entries, manifest, v0, job.monitor, rv.TouchedScopes(['A/', 'B/'], ['c.txt']))
		assert manifest.conn.in_transaction
	finally:
		manifest.rollback()
	assert 'delete' not in events(job, entries).values()
	# delta generation, which compares through compare_scopes(), rolls back and raises too
	os.rename(job.monitor + '.away', job.monitor)
	monkeypatch.setattr(rv, 'iter_scope_entries', vanishing)
	before = rows(manifest)
	with pytest.raises(rv.JobFailure):
		rv.delta_generate_backup_entries(OrderedDict(), latest_version(job), job.monitor, manifest=manifest, scope_rel='B/', paused=frozenset())
	assert not manifest.conn.in_transaction and rows(manifest) == before
	manifest.close()


@pytest.mark.parametrize('pulled', [True, False], ids=['its_device_goes', 'it_stays'])
def test_a_plain_disk_whose_device_goes_during_the_pass_raises_before_any_deletion(job, fake_pool, monkeypatch, pulled):
	# FAILS: B/ and c.txt are deleted. A FAT stick pulled while it stays mounted lists what it cannot read as empty, and a look at its root answers from
	# memory. The disk is asked about only where something went
	disk = fake_pool.add_mount(job.monitor, 'vfat', device='8:33')
	v0, manifest = backed_up(job, {'A/x.txt': 'x', 'B/y.txt': 'y', 'c.txt': 'c'})
	asked, problem = [], rv.plain_disk_problem
	monkeypatch.setattr(rv, 'plain_disk_problem', lambda path, table: (asked.append(path), problem(path, table))[1])
	assert compare(job, manifest, rv.TouchedScopes([''], []), v0) == {} and asked == []
	shutil.rmtree(os.path.join(job.monitor, 'B'))
	os.unlink(os.path.join(job.monitor, 'c.txt'))
	if pulled:
		walk = rv.iter_tree_entries
		def then_gone(path, *args, **kwargs):
			fake_pool.unplug(disk)
			yield from walk(path, *args, **kwargs)
		monkeypatch.setattr(rv, 'iter_tree_entries', then_gone)
		with pytest.raises(rv.JobFailure, match=f'cannot read {job.monitor}: disk {disk} cannot be read: its device 8:33 is gone'):
			compare(job, manifest, rv.TouchedScopes([''], []), v0)
	else:
		assert compare(job, manifest, rv.TouchedScopes([''], []), v0) == {'B/': 'delete', 'B/y.txt': 'delete', 'c.txt': 'delete'}
	assert asked == [job.monitor]
	manifest.close()


def test_a_mount_table_that_cannot_be_read_as_something_goes_raises_before_any_deletion(job, tmp_path, monkeypatch):
	# FAILS: c.txt is deleted. Whether the monitored folder's disk is still there cannot be told then, and the next attempt reads the table again
	v0, manifest = backed_up(job, {'A/x.txt': 'x', 'c.txt': 'c'})
	os.unlink(os.path.join(job.monitor, 'c.txt'))
	with monkeypatch.context() as patched:
		patched.setattr(rv, 'MOUNTINFO_PATH', str(tmp_path / 'absent'))
		with pytest.raises(rv.JobFailure, match=f'cannot read {job.monitor}: the mount table cannot be read'):
			compare(job, manifest, rv.TouchedScopes([''], []), v0)
	assert compare(job, manifest, rv.TouchedScopes([''], []), v0) == {'c.txt': 'delete'}
	manifest.close()
