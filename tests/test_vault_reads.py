'''
A vault on a mergerfs pool never acts on what the pool cannot see: mergerfs lists a folder that one of its disks cannot read by the others alone, and answers a look at what that disk holds as at
nothing. So a listing of a vault's folder goes by vault_entries() (or listed_names(), which is it) with the question to the disks (PoolGuard.vault_tell), and a look by name whose "nothing there" would
decide something goes by kind_in_version() or gone_from_version(). reverberator.py is read with ast, as in tests/test_tree_writes.py, so a new listing, a call that leaves the question out, or a new
function that looks by name fails here on the day it is written, in code no test runs too: it is then put under the reason it needs no question, or given one.
'''
import ast

import pytest
import reverberator as rv

pytestmark = pytest.mark.unit

# what lists a folder
LISTINGS = {'os.scandir', 'os.listdir', 'os.walk', 'os.fwalk'}
# what looks at a name, and may answer that nothing is there
LOOKS = {'os.lstat', 'os.stat', 'os.readlink', 'os.path.lexists', 'os.path.exists', 'os.path.isdir', 'os.path.isfile', 'os.path.islink', 'os.access', 'kind_at', 'there_now', 'text_of_link', 'forwards_to_version', 'lstat_in_version'}

# every function that lists a folder by itself, and why it may
LISTERS = {
	'the door': 'vault_entries listed_names iter_tree_entries',
	'asks each disk, lists a disk\'s own folder, or hands its listing to whole_listing()': 'disks_tell folders_missed entries_on_disks finish_tree_rename finish_skeleton_rename put_back_staged_links TreeWriter.unfold remove_entry',
	'what it removes is what it lists: a name left out stays': 'sweep_version_folder remove_cut_prunes_part',
	'words a refusal, or how a share lists a link': 'layout_refusal first_version_link version_entries',
	'a name left out makes a copy in place of a link, or a vault that folds names': 'old_copy names_in',
	'the part left at the old name after a rename, which takes two faults at once': 'part_left',
	'a command, which changes nothing and asks the disks to warn': 'version_without_folder list_versions vault_reading walk_version iter_folder_entries read_status job_view whole_lists_waiting cut_backup_problems',
	'no vault: the monitored folder, a restore\'s target, the daemon\'s own files': 'folder_gone quiet_look inner_folder_look entries_all_drop_out remove_stale_partials holds_nothing look_apart',
}

# every call of a function with a `tell`, the question to a pool's disks, that leaves it out: {the caller: the functions it calls so}
NOT_ASKED = {
	# the monitored folder's walks, and the first version's writer, with no version before it; a backup's copies read the monitored folder, and have its question in the names they are given
	'initializeFolderWatchers': {'iter_tree_entries'}, 'do_backup': {'iter_tree_entries', 'TreeWriter', 'cp_af_copy_path'}, 'do_reverb_backup': {'iter_tree_entries'},
	'TreeWriter.copy': {'cp_af_copy_path'},
	'iter_scope_entries': {'iter_tree_entries'}, 'compare_scopes': {'iter_tree_entries'}, 'get_unskipped_size_inodes': {'iter_tree_entries'},
	# the private folders named in a refusal's step, which the refusal makes anyway
	'layout_refusal': {'private_change_lists'}, 'refused_privates': {'private_change_lists'}, 'read_job_vault': {'private_change_lists'},
	'finish_r_commit': {'private_change_lists'}, 'read_job_vault_r': {'private_change_lists'},
	# a name left out makes a copy, a word or a line, and nothing goes; a pruned version's list left behind is only cleared away
	'prune_version': {'version_change_list'}, 'old_place': {'listed_in_version'}, 'VaultNames.say_second': {'listed_in_version'}, 'with_names_alike': {'listed_in_version'}, 'sweep_version_folder': {'listed_in_version', 'TreeWriter'},
	'VaultManifest.hold_to_folder': {'version_entries'},
	# what is there is no folder, or a restore's temp
	'put_back_recorded': {'remove_entry'}, 'TreeWriter.discard_temp': {'remove_entry'},
	# a writer with no version before it: a restore's, or one made by default for a caller that has none
	'discard_copies': {'TreeWriter'}, 'finish_copies': {'TreeWriter'}, 'WrittenFolders.settle': {'TreeWriter'},
	# commands
	'resolve_version_entry': {'walk_folder'}, 'say_made_under': {'walk_folder'}, 'cut_backup_problems': {'walk_version', 'handed_over_to'},
}

# every function that looks by name, by what a "nothing there" of it can do
LOOKERS = {
	'asks each disk where it finds nothing, or is the question': 'disks_tell kind_in_version real_folders_to TreeWriter.forwards WrittenFolders.settle VaultManifest.hold_to_folder remove_mixed_names get_vault_info',
	'is the look: its caller says what nothing means': 'kind_at there_now text_of_link forwards_to_version',
	'raises where nothing is there': 'lstat_in_version ShownEntry.__init__ listed_name give_link_text TreeWriter.ensure_real TreeWriter.unfold',
	'at what a whole listing just gave, or at a disk\'s own entry': ('private_change_lists remove_orphan empty_staging put_back_staged_links remove_shadowed_links finish_tree_rename '
		'finish_skeleton_rename give_back_folder_times new_in_tree is_skeleton version_entries'),
	'at what the batch or the writer just made, renamed or was handed': 'TreeWriter.record TreeWriter.exchange_in TreeWriter.keep_entry TreeWriter.link_kept TreeWriter.respell copy_link give_attribute make_real_folder hand_over staged_name remove_entry',
	'the worst of nothing is a copy made again, or a copy or size counted otherwise': ('same_file put_back_recorded record_vouches read_vault_record old_place read_rows_from_tree vault_copy_matches attribs_to_copy same_contents '
		'VaultManifest.look_at_rooms BatchSizes.names_now tree_totals growth_check file_in_place_of_folder sweep_version_folder read_where TreeWriter.drop_given_list by_the_pool'),
	'one name in the job\'s own folder, where nothing there refuses, ends the step, or leaves it to the next start': ('current_version_name current_version_on_disks move_current_version_forward swap_current_version finish_previous_list '
		'unplaced_change_list recorded_layout first_version_link layout_refusal read_job_vault do_backup VaultManifest._open VaultUnit.holding command_to_close backuper read_command_version textless_link_way_out'),
	'a command, which changes nothing': ('list_versions as_listed walk_folder followed_unchanged vault_reading vault_numbers job_view never_backed_up require_job_vault whole_lists_waiting cut_backup_problems'),
	'a restore, which writes outside the vault': ('place_new_entry link_read_back_slashed finish_restore_copies restore_folder_meta read_restore_marker write_restore_marker move_aside make_restore_folder already_restored remove_stale_partials '
		'open_restore_disks claim_parts marker_places restore_look sync_restore restore_entry accept_restore unsafe_folder_on_path unsafe_folder_on_disks unsafe_folder_reason restore_target holds_nothing require_empty_root '
		'move_target_aside target_pool refuse_hidden_restore refuse_pool_split warn_left_copies check_target confirm_whole_job_in_place'),
	'no vault: the monitored folder, or the daemon\'s own files': ('follow_links wait_for_path MonitorGate.resolve run_daemon replace_file_text nearest_existing_folder signature_folder_problem parse_rules watchFolder '
		'initializeFolderWatchers follow_inner_mounts quiet_look links_now disk_failed pool_state branch_mount place_identity watched_inner_mounts pools_among inner_pool_wait_ended inner_folder_look link_on_the_way '
		'unread_to_scan drop_compared is_regular_file scope_path_entry iter_scope_entries with_names_alike held_by_a_disk compare_entry compare_monitor_entry compare_scopes delta_generate_backup_entries get_unskipped_size_inodes '
		'entries_all_drop_out do_reverb_backup link_too_long link_refused_by_copy source_readable monitored_stat root_meta_now entry_metadata copy_file_meta link_refused_by_vault unreadable_end '
		'get_args rule_file_stamp'),
}


def module_functions(tree) -> dict:
	'''Each function of the module, a method as Class.name, a closure as part of the function around it.'''
	functions = {}
	for node in tree.body:
		if isinstance(node, ast.FunctionDef):
			functions[node.name] = node
		elif isinstance(node, ast.ClassDef):
			for sub in node.body:
				if isinstance(sub, ast.FunctionDef):
					functions[f'{node.name}.{sub.name}'] = sub
	return functions


def dotted(node) -> 'str | None':
	parts = []
	while isinstance(node, ast.Attribute):
		parts.append(node.attr)
		node = node.value
	if isinstance(node, ast.Name):
		parts.append(node.id)
		return '.'.join(reversed(parts))


def users(tree, names:set) -> set:
	'''The functions that refer to one of names, called or not.'''
	return {name for name, node in module_functions(tree).items() if any(dotted(sub) in names for sub in ast.walk(node) if isinstance(sub, (ast.Attribute, ast.Name)))}


def not_asked(tree) -> dict:
	'''{caller: the functions with a `tell` that it calls without one}.'''
	functions = module_functions(tree)
	# the position of tell among the arguments of a call: None for one that is given by its name alone
	takes = {}
	for name, node in functions.items():
		positional = [arg.arg for arg in node.args.posonlyargs + node.args.args]
		if 'tell' in positional or 'tell' in (arg.arg for arg in node.args.kwonlyargs):
			called, method = (name.split('.')[0] if name.endswith('.__init__') else name.split('.')[-1]), '.' in name
			takes[called] = positional.index('tell') - method if 'tell' in positional else None
	missing = {}
	for name, node in functions.items():
		for sub in ast.walk(node):
			if isinstance(sub, ast.Call) and (called := (dotted(sub.func) or '').split('.')[-1]) in takes:
				position = takes[called]
				if not (any(keyword.arg in ('tell', None) for keyword in sub.keywords) or position is not None and len(sub.args) > position):
					missing.setdefault(name, set()).add(called)
	return missing


def source_tree():
	with open(rv.__file__, encoding='utf-8') as f:
		return ast.parse(f.read())


def named(groups:dict) -> set:
	return {name for names in groups.values() for name in names.split()}


def differences(found:set, wanted:set) -> dict:
	return {'new, to be given a reason or a question': sorted(found - wanted), 'named here and gone': sorted(wanted - found)}


def test_who_lists_a_folder_by_itself():
	assert differences(users(source_tree(), LISTINGS), named(LISTERS)) == {'new, to be given a reason or a question': [], 'named here and gone': []}


def test_who_leaves_the_question_to_the_disks_out():
	assert not_asked(source_tree()) == NOT_ASKED


def test_who_looks_by_name():
	assert differences(users(source_tree(), LOOKS), named(LOOKERS)) == {'new, to be given a reason or a question': [], 'named here and gone': []}


def test_each_kind_of_new_read_is_found():
	# the tests above mean nothing if the reading misses a form a read can take
	for body in ('os.listdir(x)', 'with os.scandir(x) as entries: pass', 'walk = os.walk'):
		assert users(ast.parse(f'def new():\n\t{body}\n'), LISTINGS) == {'new'}, body
	for body in ('os.lstat(x)', 'os.path.lexists(x)', 'look = os.stat', 'kind_at(x)', 'def closure():\n\t\tos.readlink(x)'):
		assert users(ast.parse(f'def new():\n\t{body}\n'), LOOKS) == {'new'}, body
	assert users(ast.parse('def new():\n\tkind_in_version(x)\n'), LOOKS) == set()
	source = 'def listed_names(folder, tell): pass\nclass W:\n\tdef __init__(self, tree, previous = None, tell = None): pass\ndef new():\n\tlisted_names(x)\n\tW(a)\ndef asks():\n\tlisted_names(x, y)\n\tW(a, b, c)\n\tW(a, tell=c)\n'
	assert not_asked(ast.parse(source)) == {'new': {'listed_names', 'W'}}
