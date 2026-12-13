'''
A job's first start (spec sections 2.8, 3.1, 4.4 and 7, plan S1 and S2): a new vault is no conversion, a vault on design R that lost its
manifest gets its layout before any batch, and Keep 1 Complete Backup means what it means on design R. A vault of 0.54, which this
start converted until round 0.56, is refused there now (tests/test_r_scan.py, spec section 1.1).

Each step is observed from inside the start or from an event it sets, never by a sleep: a thread's order is forced, not assumed.
'''
import os
import threading

import pytest

import reverberator as rv
from tests.harness import create_job, run_backup, seed_monitor, wait_until, write_rule
from tests.test_r_scan import build_base, cut_batch, KEPT, kept_versions_wrong
from tests.test_migration import expected
from tests.vault_oracle import check_vault
from tests.version_view_ground_truth import committed_folders

pytestmark = pytest.mark.skipif(os.geteuid() != 0, reason='the root record is a trusted.* attribute, and a file is chowned')

KEEP_LINE = 'Keep 1 Complete Backup is False for {}: from 0.55 its first version is always a complete copy'
RULE = dict(only_sync_attributes=False, keep_n_versions=9, backup_size_limit='0')


@pytest.fixture(autouse=True)
def _fast(poll_fast):
	os.makedirs(rv.state_dir_path(), exist_ok=True)


def committed_versions(job):
	'''The committed versions' folders, the oldest first, by their lists: a list's name on design R is no du of its folder, which the harness's reads.'''
	return [os.path.join(job.job_vault, name) for name in reversed(committed_folders(job.job_vault))] if os.path.isdir(job.job_vault) else []


def wait_for_committed_count(job, count, timeout=10):
	wait_until(lambda: len(committed_versions(job)) >= count, timeout=timeout, message=f'expected {count} committed versions, got {committed_versions(job)}')
	return committed_versions(job)


def control_of(job):
	control = rv.JobControl(job.job_name)
	control.start_attempt()
	return control


def start(job, control, monitor_flag=None, **rule):
	'''The job's backuper on a thread, with nothing queued: what a start with nothing to resume runs, the batch being a full comparison.'''
	if monitor_flag is None:
		monitor_flag = threading.Event()
		monitor_flag.set()
	thread = threading.Thread(target=rv.backuper, args=(job.job_name, rv.ChangeEventQueue(job.monitor), threading.Lock(), job.monitor, job.vault, 'N/A', threading.Event(), monitor_flag),
		kwargs=dict(job=control, **{**RULE, **rule}), daemon=True)
	thread.start()
	return thread


def stop(control, *threads):
	control.fail('test done')
	for thread in threads:
		thread.join(timeout=10)
		assert not thread.is_alive()


def before_the_conversion(monkeypatch, look):
	'''Run look() as the migration is called, with what it gives kept in the list returned, as an assert on the backuper's thread would only fail its job.'''
	seen = []
	real = rv.migrate_job_vault
	def migrate(*args, **kwargs):
		seen.append(look())
		return real(*args, **kwargs)
	monkeypatch.setattr(rv, 'migrate_job_vault', migrate)
	return seen


def batches(monkeypatch, look=lambda *args, **kwargs: None):
	'''Run look(backup_entries, **do_backup's keywords) as each do_backup begins, with what it gives kept in the list returned.'''
	seen = []
	real = rv.do_backup
	def do_backup(*args, **kwargs):
		seen.append(look(*args, **kwargs))
		return real(*args, **kwargs)
	monkeypatch.setattr(rv, 'do_backup', do_backup)
	return seen


@pytest.mark.unit
def test_a_new_vault_is_no_conversion(tmp_path, monkeypatch):
	job = create_job(str(tmp_path))
	os.makedirs(job.job_vault)
	seed_monitor(job, {'a.txt': 'a'})
	calls = before_the_conversion(monkeypatch, lambda: None)
	control = control_of(job)
	thread = start(job, control)
	wait_for_committed_count(job, 1)
	stop(control, thread)
	assert calls == [] and rv.recorded_layout(job.job_vault)[0] == 'r'


@pytest.mark.unit
@pytest.mark.parametrize('cell, line', [('False', True), ('no', True), ('True', False), ('none', False)])
def test_keep_one_is_read_as_true(cell, line, capsys):
	assert rv.read_keep_one_complete_backup(cell, 'job') is True
	out = capsys.readouterr()
	assert (out.out + out.err).count(KEEP_LINE.format('job')) == (1 if line else 0)


@pytest.mark.process
def test_keep_one_false_logs_one_line_and_copies_the_first_version(job, run_reverberator):
	seed_monitor(job, {'a.txt': 'hello', 'd/b.txt': 'b'})
	write_rule(job, keep_one_complete_backup='False')
	proc = run_reverberator(job.rule_path)
	v0 = wait_for_committed_count(job, 1, timeout=15)[0]
	wait_until(lambda: 'Started job' in ''.join(proc._out_buf + proc._err_buf), timeout=10, message='the daemon did not say it started')
	output = ''.join(proc._out_buf + proc._err_buf)
	assert len([line for line in output.splitlines() if KEEP_LINE.format(job.job_name) in line]) == 1
	for rel in ('a.txt', 'd/b.txt'):
		assert not os.path.islink(os.path.join(v0, rel))
		assert os.path.isfile(os.path.join(v0, rel))


@pytest.mark.process
def test_keep_one_true_says_nothing(job, run_reverberator):
	seed_monitor(job, {'a.txt': 'hello'})
	write_rule(job)
	proc = run_reverberator(job.rule_path)
	wait_for_committed_count(job, 1, timeout=15)
	assert 'Keep 1 Complete Backup is False' not in ''.join(proc._out_buf + proc._err_buf)


def row_of(job, rel):
	manifest = rv.VaultManifest(job.job_vault)
	try:
		return manifest.lookup(rel)
	finally:
		manifest.close()


@pytest.mark.unit
def test_a_lost_manifest_on_r_gets_its_layout_before_any_batch(tmp_path, monkeypatch):
	# the batch reads links by the manifest's layout (record_dirty_entries(), compare_scopes()): a link of the user's with a chain link's text
	# must stay the link, which the rows of VaultMoves would not say on a vault still 'converting'
	job = create_job(str(tmp_path))
	seed_monitor(job, {'a.txt': 'a'})
	run_backup(job, keep_n_versions=9)
	seed_monitor(job, {'a.txt': 'b'})
	run_backup(job, keep_n_versions=9)
	versions = committed_versions(job)
	os.remove(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME))
	before = expected(job)
	text = f'../{os.path.basename(versions[0])}/user.lnk'
	os.symlink(text, os.path.join(job.monitor, 'user.lnk'))
	layouts = batches(monkeypatch, lambda *args, **kwargs: rv.recorded_layout(job.job_vault)[0])
	control = control_of(job)
	thread = start(job, control)
	wait_for_committed_count(job, 3)
	stop(control, thread)
	assert layouts[0] == 'r'
	assert check_vault(job.job_vault, {**before, 2: expected(job)[2]}, set()) == []
	assert row_of(job, 'user.lnk').kind == 'l' and row_of(job, 'user.lnk').link == text
	assert os.readlink(os.path.join(committed_versions(job)[-1], 'user.lnk')) == text


@pytest.mark.unit
def test_a_lost_manifest_with_a_cut_tree_rolls_forward_after_the_start(tmp_path, monkeypatch):
	job = create_job(str(tmp_path))
	wanted = build_base(job, **KEPT)
	tree = cut_batch(job)
	os.remove(os.path.join(job.job_vault, rv.MANIFEST_FILE_NAME))
	seen = batches(monkeypatch, lambda entries, vaultInfo, **kwargs: (vaultInfo.tree, rv.recorded_layout(job.job_vault)[0]))
	control = control_of(job)
	thread = start(job, control, **KEPT)
	wait_for_committed_count(job, len(wanted) + 1)
	stop(control, thread)
	assert seen[0] == (tree, 'r')
	assert kept_versions_wrong(job, wanted) == []
