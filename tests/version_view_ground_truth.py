'''
pytest plugin: around every do_backup() in the suite on a design R vault, each version committed before the batch reads the
same after it, whatever the batch did and however it ended. Reading is the oracle's (tests/vault_oracle.py), whose reading imports
nothing of the daemon but two definitions (its row oracle, rows_match_vault(), uses the daemon's name rules, and its reading of extended
attributes the kernel's namespaces, rv.XATTR_NAMESPACES, where the code under test has it: 0.56.1's has not, and every name is read there,
vault_oracle.namespaced()).

Only file metadata under Only Sync Attributes may differ, but for a file's mtime (vault_oracle.compared()), as spec section 2.4 has an attribute
change reach every version sharing the file. A link that led nowhere before may be gone after: the version read as holding nothing there both ways. A
version pruned by the batch is not compared. A vault with no staging folder is not read (one lexists), so the suite's cost
stays flat: a new vault's first batch, a 0.54 vault the layout check refuses, or one that lost its staging folder (which the check
makes again where versions show and the database records no layout, V0's start where no version folder shows, hand_over() before the next
version's skeleton where the vault has versions and the database records 'r', and prune_version()'s makedirs where a batch over its size or
inode limit prunes first). A tree of more than MAX_ENTRIES is not read either, and nothing is checked while tracemalloc
traces, so a memory test measures the daemon alone. REVERB_VIEW_GROUND_TRUTH=0 turns the plugin off.

An entry that an NTFS disk holds before or after the batch (a pool with one in its list, or a vault on one) is compared as that disk stores it:
a time to 100 ns, ntfs-3g's mode and owner (vault_oracle.ntfs_judged(), by the disk's type in the mount table; ntfs3's own attributes are in no view where the code under test filters names: vault_oracle.namespaced()). The
pool shows an entry's part on the first disk of its list that has it, so a folder can read as the NTFS disk's part after a batch and as the
other disk's before. An entry on any other disk is compared whole. A blind spot of that: an entry a batch moves between an ntfs-3g part
and a non-NTFS part of one pool is judged as ntfs-3g stores it in both reads, so a change of its owner, group or mode, or of its time under
100 ns, on the non-NTFS side gives no line (only real NTFS pools, the VM, can show it).

After a batch that committed, each kept version's change list must also name what the oracle counts it as holding (spec section 6).

A test that means to break a version (a negative control) takes the lines out of WRONG, having looked at them.
'''
import os
import tracemalloc
import pytest
import reverberator as rv
from tests.vault_oracle import STAGING, VERSION_LIST, compared, ntfs_judged, read_view, sizes_by_newest_holder, version_number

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
	return sorted((name for name in names if name in listed and version_number(name) is not None and os.path.isdir(os.path.join(job_vault, name))), key=version_number, reverse=True)


def views_of(job_vault: str):
	'''{folder name: (read_view(), {rel: the NTFS disk holding it})} of the committed versions, None when the tree is past MAX_ENTRIES.'''
	views = {}
	for name in committed_folders(job_vault):
		on_ntfs = {}
		views[name] = (read_view(job_vault, name, ntfs=on_ntfs), on_ntfs)
		if len(views[name][0]) > MAX_ENTRIES:
			TOTALS['too_big'] += 1
			return None
	return views


def differences(job_vault: str, before: dict, only_sync_attributes: bool) -> list:
	'''
	What each version of before reads differently now, as lines. An entry an NTFS disk held before the batch or holds now (ntfs_judged(): the pool
	shows the part of the first disk of its list that has the path, and a batch can make the part of an NTFS disk, which a folder then reads as
	that disk stores it) is compared as that disk stores it, both reads; an entry no NTFS disk holds, whole.
	'''
	lines = []
	for name, (view, held_before) in before.items():
		if not os.path.lexists(os.path.join(job_vault, name)):
			continue
		TOTALS['versions'] += 1
		held_now = {}
		now = read_view(job_vault, name, ntfs=held_now)
		for rel in sorted(set(view) | set(now)):
			was, held = view.get(rel), now.get(rel)
			if was is not None and was.kind == 'dangling' and held is None:
				continue
			disk = held_now.get(rel) or held_before.get(rel)
			if disk is None:
				same = compared(was, True, only_sync_attributes) == compared(held, True, only_sync_attributes)
			else:
				same = (compared(ntfs_judged(was, disk, rel in held_before), True, only_sync_attributes)
					== compared(ntfs_judged(held, disk, rel in held_now), True, only_sync_attributes))
			if not same:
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
