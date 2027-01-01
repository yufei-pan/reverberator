'''
Round 20 took out the 0.54 writer (spec section 8), and round 0.56 the 0.54 reader, prune and conversion (spec section 1.2): their names are
gone, and what design R still needs of them stays. The module's top-level names are read from it (module_names()), and its manifest's
methods with ast, so a name that comes back, or goes too soon, fails here.
'''
import ast
import inspect
import signal

import pytest

import reverberator as rv
from tests.harness import rule_row, seed_monitor, wait_for_committed_count

# spec section 8's removed list, and what the plan's Task 16 adds to it
REMOVED = {
	'do_referenced_copy', 'recopy_rels', 'chain_form_missing_version', 'batch_rewrites', 'chain_end', 'measure_version_usage', 'copy_threads_auto',
	'retarget_moved_links', 'CopiedSizes', 'link_chain_end', 'retarget_chain_link', 'referenced_link_text', 'read_chain_length', 'kernel_cannot_follow',
	'command_monitor_paths', 'read_copy_threads', 'learn_copy_version', 'recopy_hops', 'recopy_threshold', 'sysfs_device_rotational', 'recopy_size',
	'effective_copy_version', 'block_device_rotational', 'manifest_monitor_paths', 'copied_hop', 'CopyInterrupted', 'NEW_VAULT_LAYOUT',
}
# spec section 8's kept list, which round 0.56 removed with the 0.54 reader (spec section 1.2): the names whose definition carried its marker
REMOVED |= {
	'decrement_stepper', 'VersionMoves', 'vault_chain_hop', 'VaultMoves', 'rows_dropping', 'in_row_order', 'is_real_folder_under', 'PathHashes',
	'read_change_list_moves', 'write_prune_marker', 'undo_cut_off_commit', 'read_prune_marker', 'CommittedMoves', 'prune_link_path',
	'read_recorded_monitor_paths', 'read_version_moves', 'remember_version_moves', 'written_under', 'forget_real_vault_folders', 'change_list_rows_ended',
	'UnexplainedChainLink', 'forget_version_moves', 'recorded_monitor_paths', 'UnreadablePruneMarker', 'vault_prune_salt', 'is_prune_temp',
	'is_previous_version_name',
}
# the rest of what 59231e2 (Task 2) took out: the conversion, its markers and the 0.54 prune's files and constants
REMOVED |= {
	'convert_at_start', 'materialize_version', 'migrate_job_vault', 'remove_054_files', 'version_being_converted', 'finish_conversion_renames',
	'finish_cut_prune', 'forget_manifest_meta', 'recorded_latest_version', 'LatestRecord', 'UncheckedVaultLink', 'is_chain_link', 'needs_plain_tree',
	'plain_tree_entry', 'sizes_pass', 'layout_known', 'vault_layout', 'BY_THE_TEXT', 'CONVERTED_NAME', 'READY_NAME', 'REPLACED_NAME', 'VERSION_MOVES',
	'VERSION_MOVES_KEPT', 'VERSION_MOVES_LOCK', 'VERSION_MOVES_ROWS_KEPT', 'VERSION_MOVES_WARNED', 'REAL_VAULT_FOLDERS', 'REAL_VAULT_FOLDERS_KEPT',
	'REAL_VAULT_FOLDERS_LOCK', 'PRUNE_ABORTED', 'PRUNE_MARKER_FILE_NAME', 'PRUNE_SALT_BYTES', 'PRUNE_SALT_FILE_NAME', 'PRUNE_SALT_MISSING',
	'PRUNE_SALT_TEMP_INFIX', 'REFERENCED_COPY_CHUNK', 'REFERENCED_COPY_THREADS', 'REFERENCED_COPY_WINDOW',
}
# the methods of VaultManifest that went with the conversion and the 0.54 reader
REMOVED_MANIFEST_METHODS = {
	'migrated', 'add_migrated', 'begin_migration', 'version_times', 'monitor_paths', 'note_monitor_path', '_upgrade', '_upgrade_from_schema_1',
	'conversion_unfinished',
}
# what told a vault of 0.54 by its links before the change lists were asked first
REMOVED |= {'parse_chain_text', 'first_version_link'}
# what stays of it: design R's prune and the scan's removal of an orphan, and same_inode() (same_landing(), which path_history() calls)
KEPT = {'remove_orphan', 'same_inode', 'prune_oldest'}


def module_names() -> set:
	'''
	Every name the module holds at its top level, its imports too (a removed name imported again is not gone either): read from the module,
	so an annotated assignment, a tuple's target or a name bound under a top-level if counts as a def does (round 0.56.1 spec section 14, t17
	F6: the walk of the module's ast this replaced passed them).
	'''
	return set(vars(rv))


@pytest.mark.unit
def test_the_removed_names_are_gone():
	assert sorted(REMOVED & module_names()) == []


@pytest.mark.unit
def test_the_removed_manifest_methods_are_gone():
	with open(rv.__file__, encoding='utf-8') as f:
		tree = ast.parse(f.read())
	manifest = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'VaultManifest')
	methods = {node.name for node in manifest.body if isinstance(node, ast.FunctionDef)}
	assert methods, 'VaultManifest has no methods'
	assert sorted(REMOVED_MANIFEST_METHODS & methods) == []


@pytest.mark.unit
def test_the_kept_names_are_there():
	assert sorted(KEPT - module_names()) == []


@pytest.mark.unit
def test_the_scan_no_longer_measures_with_du():
	assert 'recalculate' not in inspect.signature(rv.get_vault_info).parameters


@pytest.mark.unit
def test_nothing_of_a_batch_takes_a_chain_length_or_copy_threads():
	for function in (rv.backuper, rv.do_backup):
		assert not {'chain_length', 'copy_threads'} & set(inspect.signature(function).parameters)


@pytest.mark.unit
def test_columns_14_and_15_stay_in_the_rule_file():
	assert rv.REVERB_RULE_TSV_HEADER[13:15] == ['Chain Length', 'Copy threads']
	assert rv.REVERB_RULE_HEADER[-2:] == ['chain_length', 'copy_threads']


@pytest.mark.process
@pytest.mark.parametrize('cell', ['40', 'none', 'junk', ''])
def test_any_chain_length_or_copy_threads_cell_is_accepted_with_no_line(job, run_reverberator, cell):
	seed_monitor(job, {'a.txt': 'hello'})
	with open(job.rule_path, 'w', encoding='utf-8') as f:
		f.write('\t'.join(rv.REVERB_RULE_TSV_HEADER) + '\n')
		f.write('\t'.join(rule_row(job) + ['', cell, cell]) + '\n')
	proc = run_reverberator(job.rule_path, extra_args=('-v',))
	wait_for_committed_count(job, 1, timeout=15)
	proc.send_signal(signal.SIGTERM)
	proc.wait(timeout=15)
	output = ''.join(proc._out_buf + proc._err_buf).lower()
	assert 'started job' in output
	assert 'chain length' not in output and 'copy threads' not in output
