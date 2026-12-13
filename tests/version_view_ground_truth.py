'''
pytest plugin: around every do_backup() in the suite on a design R vault, each version committed before the batch reads the
same after it, whatever the batch did and however it ended. Reading is the oracle's (tests/vault_oracle.py), which imports
nothing of the daemon.

Only file metadata under Only Sync Attributes may differ, as spec section 2.4 has an attribute change reach every version
sharing the file. A link that led nowhere before may be gone after: the version read as holding nothing there both ways. A
version pruned by the batch is not compared. A vault with no staging folder is not read (one lexists), so the suite's cost
stays flat: a new vault's first batch, a 0.54 vault the layout check refuses, or one that lost its staging folder, which the
check makes again. A tree of more than MAX_ENTRIES is not read either, and nothing is checked while tracemalloc
traces, so a memory test measures the daemon alone. REVERB_VIEW_GROUND_TRUTH=0 turns the plugin off.

After a batch that committed, each kept version's change list must also name what the oracle counts it as holding (spec section 6).

A test that means to break a version (a negative control) takes the lines out of WRONG, having looked at them.
'''
import os
import tracemalloc
import pytest
import reverberator as rv
from tests.vault_oracle import STAGING, VERSION_LIST, compared, read_view, sizes_by_newest_holder, version_number

ENABLED = os.environ.get('REVERB_VIEW_GROUND_TRUTH', '1') != '0'
MAX_ENTRIES = 5000
TOTALS = {'batches': 0, 'versions': 0, 'too_big': 0}
# what differs, for this test: failed at its end, as a daemon thread may have run the batch
WRONG = []
# the do_backup() this plugin stands in front of, for the running test
_wrapped = None


def committed_folders(job_vault: str) -> list:
	'''The names of job_vault's folders that have a change list, the newest first: its committed versions.'''
	names = os.listdir(job_vault)
	listed = {match[1] for match in map(VERSION_LIST.fullmatch, names) if match is not None}
	return sorted((name for name in names if name in listed and version_number(name) is not None), key=version_number, reverse=True)


def views_of(job_vault: str):
	'''{folder name: read_view()} of the committed versions, None when the tree is past MAX_ENTRIES.'''
	views = {}
	for name in committed_folders(job_vault):
		views[name] = read_view(job_vault, name)
		if len(views[name]) > MAX_ENTRIES:
			TOTALS['too_big'] += 1
			return None
	return views


def differences(job_vault: str, before: dict, only_sync_attributes: bool) -> list:
	'''What each version of before reads differently now, as lines.'''
	lines = []
	for name, view in before.items():
		if not os.path.lexists(os.path.join(job_vault, name)):
			continue
		TOTALS['versions'] += 1
		now = read_view(job_vault, name)
		for rel in sorted(set(view) | set(now)):
			was, held = view.get(rel), now.get(rel)
			if was is not None and was.kind == 'dangling' and held is None:
				continue
			if compared(was, True, only_sync_attributes) != compared(held, True, only_sync_attributes):
				lines.append(f'{name}:{rel!r}: read {was} before the batch, {held} after it')
	return lines


def wrong_lists(job_vault: str) -> list:
	'''The kept versions whose change list does not name what the oracle counts, as lines.'''
	sizes = sizes_by_newest_holder(job_vault)
	names = os.listdir(job_vault)
	lines = []
	for name in names:
		number = version_number(name)
		if number is None:
			continue
		wanted = os.path.basename(rv.change_list_path(os.path.join(job_vault, name), *sizes[number]))
		if wanted not in names:
			lines.append(f'{name}: its list should be {wanted}, the lists are {sorted(listed for listed in names if listed.startswith(name + "--"))}')
	return lines


def checking_do_backup(backup_entries, job_name, monitor_path, vault_path, *args, **kwargs):
	job_vault = os.path.join(vault_path, job_name)
	if tracemalloc.is_tracing() or not os.path.lexists(os.path.join(job_vault, STAGING)):
		return _wrapped(backup_entries, job_name, monitor_path, vault_path, *args, **kwargs)
	before = views_of(job_vault)
	only_sync_attributes = args[0] if args else kwargs.get('only_sync_attributes')
	result = None
	try:
		try:
			result = _wrapped(backup_entries, job_name, monitor_path, vault_path, *args, **kwargs)
			if before is not None and result[2]:
				WRONG.extend(wrong_lists(job_vault))
		finally:
			if before is not None:
				TOTALS['batches'] += 1
				WRONG.extend(differences(job_vault, before, bool(only_sync_attributes)))
	except BaseException:
		# a check that raises once do_backup() returned keeps its result from the caller, who closes the manifest do_backup() opened when
		# it was given none: closed here instead, so no vault database is left open (a loop or pool vault then could not be unmounted at the
		# test's end, "target is busy"). One the caller gave is the caller's to close (do_backup()'s tenth positional parameter)
		if result is not None and result[1] is not None and kwargs.get('manifest', args[5] if len(args) > 5 else None) is None:
			result[1].close()
		raise
	return result


@pytest.fixture(autouse=True)
def version_view_ground_truth():
	global _wrapped
	if not ENABLED:
		yield
		return
	WRONG.clear()
	_wrapped = rv.do_backup
	rv.do_backup = checking_do_backup
	try:
		yield
	finally:
		rv.do_backup = _wrapped
	if WRONG:
		pytest.fail('version view ground truth (tests/version_view_ground_truth.py): ' + '; '.join(WRONG[:10]), pytrace=False)


def pytest_terminal_summary(terminalreporter, exitstatus, config):
	if ENABLED and os.environ.get('REVERB_VIEW_GROUND_TRUTH_TOTALS'):
		terminalreporter.write_line('version view ground truth: ' + ', '.join(f'{key} {value}' for key, value in TOTALS.items()))
