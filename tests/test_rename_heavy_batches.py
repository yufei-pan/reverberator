# Batches where a file made or saved in the batch is moved into a folder, the folder is moved, and the file is moved on
# again: the collapse copies it where it ends, so the replay never renames a path the version does not hold.
import errno
import os
import pytest
import reverberator as rv
from tests.harness import carried_from_before, seed_monitor, run_backup
from tests.test_moves_then_changes import BAD_LINES, batch, logged, tracked, verified, assert_version_is_the_tree  # noqa: F401
from tests.vault_oracle import read_view

pytestmark = pytest.mark.unit

# the heads of the line of a move the version does not rename (Not renaming <source> to <target>: <head>...; <tail>), up to the ';'
NOT_IN_VERSION = 'its source or the folder it goes into is not in the version'
INSIDE_OLD_PLACE = 'its new place is inside its old one in the version'
VAULT_REFUSES = 'the vault refuses that rename'
HEADS = (NOT_IN_VERSION, INSIDE_OLD_PLACE, VAULT_REFUSES)
# its tails, the branch the copy took: the entry there, copied; or gone from that place since, only its source removed from the version.
# Literals, as the daemon's words they pin
COPYING_INSTEAD = 'copying it instead'
ONLY_SOURCE_GOES = 'it has left that place since, so only its source goes from the version'
TAILS = (COPYING_INSTEAD, ONLY_SOURCE_GOES)


def fallbacks(lines:list) -> list:
	'''The first line of each logged line of an error, a traceback, or a rename or copy that found nothing (a head with any tail or none).'''
	return [line.splitlines()[0] for line in lines if line.startswith('ERROR ') or
		any(word in line for word in ('Traceback', *HEADS, 'Not tracking', 'Cannot read', *BAD_LINES))]


def warned(lines:list) -> list:
	'''The first line of each logged line of a rename the version did not make, copied instead: a head, then either tail.'''
	return [line.splitlines()[0] for line in lines if any(head in line for head in HEADS) and any(f'; {tail}' in line for tail in TAILS)]


def apply(monitor:str, steps:list) -> None:
	'''Make steps in monitor: ('w', rel, text), ('mv', a, b), ('mkdir', rel), ('rmdir', rel), ('rm', rel), ('chmod', rel).'''
	for kind, *args in steps:
		path = os.path.join(monitor, args[0])
		if kind == 'w':
			with open(path, 'w') as f:
				f.write(args[1])
		elif kind == 'mv':
			os.rename(path, os.path.join(monitor, args[1]))
		elif kind == 'mkdir':
			os.mkdir(path)
		elif kind == 'rmdir':
			os.rmdir(path)
		elif kind == 'rm':
			os.remove(path)
		elif kind == 'chmod':
			os.chmod(path, 0o600)
		else:
			raise AssertionError(kind)


def watched(events:list, form:str) -> list:
	'''events as the watcher queues them: create alone (form 'create', as for an empty file), or ('create_modify')
	a modify after each create of a file, as for a file written with text.'''
	if form == 'create':
		return list(events)
	return [e for event in events for e in ([event, (False, 'modify', event[2], None)] if event[:2] == (False, 'create') else [event])]


FORMS = ['create', 'create_modify']


CASES = {
	# name: (seed, steps, the watcher's events of the steps)
	'new_file': ({'d/': None}, [('w', 'f', 'new\n'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('mv', 'D/g', 'h')],
		[(False, 'create', 'f', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'), (False, 'move', 'h', 'D/g')]),
	'saved_file': ({'d/': None, 'f': 'old\n'}, [('w', 'f', 'saved\n'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('mv', 'D/g', 'h')],
		[(False, 'modify', 'f', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'), (False, 'move', 'h', 'D/g')]),
	'older_file_replaced': ({'d/g': 'OLD\n'}, [('w', 'f', 'new\n'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('mv', 'D/g', 'h')],
		[(False, 'create', 'f', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'), (False, 'move', 'h', 'D/g')]),
	'older_file_replaced_then_back_into_D': ({'d/g': 'OLD\n'},
		[('w', 'f', 'new\n'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('mv', 'D/g', 'D/h')],
		[(False, 'create', 'f', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'), (False, 'move', 'D/h', 'D/g')]),
	'two_folder_moves': ({'d/': None}, [('w', 'f', 'new\n'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('mv', 'D', 'E'), ('mv', 'E/g', 'h')],
		[(False, 'create', 'f', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'), (True, 'move', 'E', 'D'), (False, 'move', 'h', 'E/g')]),
	'moved_on_twice': ({'d/': None}, [('w', 'f', 'new\n'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('mv', 'D/g', 'h'), ('mv', 'h', 'k')],
		[(False, 'create', 'f', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'), (False, 'move', 'h', 'D/g'), (False, 'move', 'k', 'h')]),
	'moved_out_then_its_folder_moved': ({'d/': None, 'e/': None},
		[('w', 'f', 'new\n'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('mv', 'D/g', 'e/h'), ('mv', 'e', 'E')],
		[(False, 'create', 'f', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'), (False, 'move', 'e/h', 'D/g'), (True, 'move', 'E', 'e')]),
	'removed_after_the_folder_move': ({'d/': None, 'd/k': 'K\n'}, [('w', 'f', 'new\n'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('rm', 'D/g')],
		[(False, 'create', 'f', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'), (False, 'delete', 'D/g', None)]),
	'moved_out_then_removed': ({'d/': None}, [('w', 'f', 'new\n'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('mv', 'D/g', 'h'), ('rm', 'h')],
		[(False, 'create', 'f', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'), (False, 'move', 'h', 'D/g'), (False, 'delete', 'h', None)]),
	'chmod_between': ({'d/': None}, [('w', 'f', 'new\n'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('chmod', 'D/g'), ('mv', 'D/g', 'h')],
		[(False, 'create', 'f', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'), (False, 'attrib', 'D/g', None), (False, 'move', 'h', 'D/g')]),
	'save_between': ({'d/': None}, [('w', 'f', 'new\n'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('w', 'D/g', 'again\n'), ('mv', 'D/g', 'h')],
		[(False, 'create', 'f', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'), (False, 'modify', 'D/g', None), (False, 'move', 'h', 'D/g')]),
	'existing_file_control': ({'d/': None, 'f': 'old\n'}, [('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('mv', 'D/g', 'h')],
		[(False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'), (False, 'move', 'h', 'D/g')]),
	# another file moved out of D/g before the copy's folder move reaches it
	'other_out_first_rmdir': ({'d/': None, 'D/g': 'OLD\n'},
		[('w', 'f', 'new\n'), ('mv', 'f', 'd/g'), ('mv', 'D/g', 'z'), ('rmdir', 'D'), ('mv', 'd', 'D'), ('mv', 'D/g', 'h')],
		[(False, 'create', 'f', None), (False, 'move', 'd/g', 'f'), (False, 'move', 'z', 'D/g'), (True, 'delete', 'D', None), (True, 'move', 'D', 'd'),
		(False, 'move', 'h', 'D/g')]),
	'other_out_first_onto_empty': ({'d/': None, 'D/g': 'OLD\n'},
		[('w', 'f', 'new\n'), ('mv', 'f', 'd/g'), ('mv', 'D/g', 'z'), ('mv', 'd', 'D'), ('mv', 'D/g', 'h')],
		[(False, 'create', 'f', None), (False, 'move', 'd/g', 'f'), (False, 'move', 'z', 'D/g'), (True, 'move', 'D', 'd'), (False, 'move', 'h', 'D/g')]),
	# the older file at d/g moved away before the new file takes its name, out of the folder or within it
	'older_moved_away_first': ({'d/g': 'OLD\n'},
		[('mv', 'd/g', 'x'), ('w', 'f', 'new\n'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('mv', 'D/g', 'h')],
		[(False, 'move', 'x', 'd/g'), (False, 'create', 'f', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'), (False, 'move', 'h', 'D/g')]),
	'older_moved_in_folder_first': ({'d/g': 'OLD\n'},
		[('mv', 'd/g', 'd/x'), ('w', 'f', 'new\n'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('mv', 'D/g', 'h')],
		[(False, 'move', 'd/x', 'd/g'), (False, 'create', 'f', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'), (False, 'move', 'h', 'D/g')]),
	'back_into_folder_then_folder_moves': ({'d/': None},
		[('w', 'f', 'new\n'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('mv', 'D/g', 'D/h'), ('mv', 'D', 'E')],
		[(False, 'create', 'f', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'), (False, 'move', 'D/h', 'D/g'), (True, 'move', 'E', 'D')]),
	# moved out, then a new file at D/g also moved out
	'two_files_through_D_g': ({'d/': None},
		[('w', 'f', 'new\n'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('mv', 'D/g', 'h'), ('w', 'D/g', 'two\n'), ('mv', 'D/g', 'k')],
		[(False, 'create', 'f', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'), (False, 'move', 'h', 'D/g'), (False, 'create', 'D/g', None),
		(False, 'move', 'k', 'D/g')]),
	'out_and_back': ({'d/': None},
		[('w', 'f', 'new\n'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('mv', 'D/g', 'h'), ('mv', 'h', 'D/g')],
		[(False, 'create', 'f', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'), (False, 'move', 'h', 'D/g'), (False, 'move', 'D/g', 'h')]),
	'onto_existing': ({'d/': None, 'h': 'OLDH\n'},
		[('w', 'f', 'new\n'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('mv', 'D/g', 'h')],
		[(False, 'create', 'f', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'), (False, 'move', 'h', 'D/g')]),
	'folder_moved_away_then_remade': ({'d/g': 'OLD\n'},
		[('mv', 'd', 'e'), ('mkdir', 'd'), ('w', 'f', 'new\n'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('mv', 'D/g', 'h')],
		[(True, 'move', 'e', 'd'), (True, 'create', 'd', None), (False, 'create', 'f', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'),
		(False, 'move', 'h', 'D/g')]),
	'saved_after_move_out': ({'d/': None},
		[('w', 'f', 'new\n'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('mv', 'D/g', 'h'), ('w', 'h', 'again\n')],
		[(False, 'create', 'f', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'), (False, 'move', 'h', 'D/g'), (False, 'modify', 'h', None)]),
	'chmod_after_move_out': ({'d/': None},
		[('w', 'f', 'new\n'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('mv', 'D/g', 'h'), ('chmod', 'h')],
		[(False, 'create', 'f', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'), (False, 'move', 'h', 'D/g'), (False, 'attrib', 'h', None)]),
	'into_moved_folder_again': ({'d/': None, 'e/': None},
		[('w', 'f', 'new\n'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('mv', 'D/g', 'e/h'), ('mv', 'e', 'E'), ('mv', 'E/h', 'k')],
		[(False, 'create', 'f', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'), (False, 'move', 'e/h', 'D/g'), (True, 'move', 'E', 'e'),
		(False, 'move', 'k', 'E/h')]),
	'move_onto_then_rm': ({'a': 'A\n', 'q': 'Q\n'}, [('mv', 'q', 'a'), ('rm', 'a')],
		[(False, 'move', 'a', 'q'), (False, 'delete', 'a', None)]),
	'moved_onto_first': ({'d/g': 'OLD\n', 'q': 'Q\n'},
		[('mv', 'q', 'd/g'), ('w', 'f', 'new\n'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('mv', 'D/g', 'h')],
		[(False, 'move', 'd/g', 'q'), (False, 'create', 'f', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'), (False, 'move', 'h', 'D/g')]),
	'folder_made_in_batch': ({},
		[('mkdir', 'd'), ('w', 'f', 'new\n'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('mv', 'D/g', 'h')],
		[(True, 'create', 'd', None), (False, 'create', 'f', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'), (False, 'move', 'h', 'D/g')]),
	# a folder made in the batch, with a new file in it, moved the same way
	'folder_escalated_new_inside': ({'d/': None},
		[('mkdir', 'x'), ('w', 'x/f', 'new\n'), ('mv', 'x', 'd/x'), ('mv', 'd', 'D'), ('mv', 'D/x', 'h')],
		[(True, 'create', 'x', None), (False, 'create', 'x/f', None), (True, 'move', 'd/x', 'x'), (True, 'move', 'D', 'd'), (True, 'move', 'h', 'D/x')]),
	'back_to_first_destination': ({'d/': None},
		[('w', 'f', 'new\n'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('mv', 'D/g', 'x'), ('mv', 'D', 'd'), ('mv', 'x', 'd/g')],
		[(False, 'create', 'f', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'), (False, 'move', 'x', 'D/g'), (True, 'move', 'd', 'D'),
		(False, 'move', 'd/g', 'x')]),
	'two_new_files_one_folder': ({'d/': None},
		[('w', 'f1', '1\n'), ('w', 'f2', '2\n'), ('mv', 'f1', 'd/a'), ('mv', 'f2', 'd/b'), ('mv', 'd', 'D'), ('mv', 'D/a', 'h1'), ('mv', 'D/b', 'h2')],
		[(False, 'create', 'f1', None), (False, 'create', 'f2', None), (False, 'move', 'd/a', 'f1'), (False, 'move', 'd/b', 'f2'), (True, 'move', 'D', 'd'),
		(False, 'move', 'h1', 'D/a'), (False, 'move', 'h2', 'D/b')]),
	'nested_folder_moves': ({'d/e/': None},
		[('w', 'f', 'new\n'), ('mv', 'f', 'd/e/g'), ('mv', 'd', 'D'), ('mv', 'D/e', 'E'), ('mv', 'E/g', 'h')],
		[(False, 'create', 'f', None), (False, 'move', 'd/e/g', 'f'), (True, 'move', 'D', 'd'), (True, 'move', 'E', 'D/e'), (False, 'move', 'h', 'E/g')]),
	'older_at_end_path': ({'d/': None, 'h': 'OLDH\n', 'k': 'K\n'},
		[('w', 'f', 'new\n'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('mv', 'h', 'k'), ('mv', 'D/g', 'h')],
		[(False, 'create', 'f', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'), (False, 'move', 'k', 'h'), (False, 'move', 'h', 'D/g')]),
	# the older file at d/g, or its folder, moved away after the new file was made and before it took the name: an
	# editor's save with a backup, then the folder moved and the file out; and the same through a chain ( f -> x -> d/g )
	'backup_save_then_folder_moves': ({'d/g': 'OLD\n'},
		[('w', 'f', 'new\n'), ('mv', 'd/g', 'y'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('mv', 'D/g', 'h')],
		[(False, 'create', 'f', None), (False, 'move', 'y', 'd/g'), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'), (False, 'move', 'h', 'D/g')]),
	'older_folder_out_after_create': ({'d/g': 'OLD\n'},
		[('w', 'f', 'new\n'), ('mv', 'd', 'e'), ('mkdir', 'd'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('mv', 'D/g', 'h')],
		[(False, 'create', 'f', None), (True, 'move', 'e', 'd'), (True, 'create', 'd', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'),
		(False, 'move', 'h', 'D/g')]),
	'older_out_between_chain': ({'d/g': 'OLD\n'},
		[('w', 'f', 'new\n'), ('mv', 'f', 'x'), ('mv', 'd/g', 'y'), ('mv', 'x', 'd/g'), ('mv', 'd', 'D'), ('mv', 'D/g', 'h')],
		[(False, 'create', 'f', None), (False, 'move', 'x', 'f'), (False, 'move', 'y', 'd/g'), (False, 'move', 'd/g', 'x'), (True, 'move', 'D', 'd'),
		(False, 'move', 'h', 'D/g')]),
	'older_folder_out_between_chain': ({'d/g': 'OLD\n'},
		[('w', 'f', 'new\n'), ('mv', 'f', 'x'), ('mv', 'd', 'e'), ('mkdir', 'd'), ('mv', 'x', 'd/g'), ('mv', 'd', 'D'), ('mv', 'D/g', 'h')],
		[(False, 'create', 'f', None), (False, 'move', 'x', 'f'), (True, 'move', 'e', 'd'), (True, 'create', 'd', None), (False, 'move', 'd/g', 'x'),
		(True, 'move', 'D', 'd'), (False, 'move', 'h', 'D/g')]),
	# moved on and back to its first destination, which another folder took in the meantime
	'back_to_first_destination_in_another_folder': ({'e/': None, 'E/D/': None},
		[('w', 'e/g', 'new\n'), ('mv', 'e/g', 'e/d'), ('mv', 'e', 'E/g'), ('mv', 'E/g/d', 'E/D/d'), ('mv', 'E/D', 'e')],
		[(False, 'create', 'e/g', None), (False, 'move', 'e/d', 'e/g'), (True, 'move', 'E/g', 'e'), (False, 'move', 'E/D/d', 'E/g/d'), (True, 'move', 'e', 'E/D')]),
	# the same editor's save, then the copy removed after a folder move carried it; and with the older file's folder moved
	# away before the copy came, and with the folder moved before the save
	'backup_save_then_folder_moved_then_removed': ({'d/g': 'OLD\n'},
		[('w', 'f', 'new\n'), ('mv', 'd/g', 'y'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('rm', 'D/g')],
		[(False, 'create', 'f', None), (False, 'move', 'y', 'd/g'), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'), (False, 'delete', 'D/g', None)]),
	'older_folder_out_then_removed': ({'d/g': 'OLD\n'},
		[('w', 'f', 'new\n'), ('mv', 'd', 'e'), ('mkdir', 'd'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('rm', 'D/g')],
		[(False, 'create', 'f', None), (True, 'move', 'e', 'd'), (True, 'create', 'd', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'),
		(False, 'delete', 'D/g', None)]),
	# the folder moved away and made again before the copy came, which is then removed: the version's older file
	# moves with the folder, so nothing removes it first
	'folder_moved_away_and_remade_then_removed': ({'d/g': 'OLD\n'},
		[('mv', 'd', 'e'), ('mkdir', 'd'), ('w', 'f', 'new\n'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('rm', 'D/g')],
		[(True, 'move', 'e', 'd'), (True, 'create', 'd', None), (False, 'create', 'f', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'),
		(False, 'delete', 'D/g', None)]),
	'saved_file_into_a_folder_moved_away_and_remade_then_removed': ({'d/g': 'OLD\n', 'f': 'F\n'},
		[('mv', 'd', 'e'), ('mkdir', 'd'), ('w', 'f', 'saved\n'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('rm', 'D/g')],
		[(True, 'move', 'e', 'd'), (True, 'create', 'd', None), (False, 'modify', 'f', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'),
		(False, 'delete', 'D/g', None)]),
	'folder_moved_then_backup_save_then_removed': ({'d/g': 'OLD\n'},
		[('mv', 'd', 'D'), ('w', 'f', 'new\n'), ('mv', 'D/g', 'y'), ('mv', 'f', 'D/g'), ('rm', 'D/g')],
		[(True, 'move', 'D', 'd'), (False, 'create', 'f', None), (False, 'move', 'y', 'D/g'), (False, 'move', 'D/g', 'f'), (False, 'delete', 'D/g', None)]),
	# the new file overwritten after the version's file at its first destination was replaced and then moved out ( mv g a;
	# mv a D ), or moved out by a chain the save made a copy of: nothing renames the version's file, so its delete stays
	'replaced_then_moved_out_then_overwritten': ({'g': 'seed g\n', 'a': 'seed a\n', 'b': 'seed b\n'},
		[('w', 'g', 'save 1\n'), ('chmod', 'b'), ('mkdir', 'd'), ('w', 'h', 'new 5\n'), ('mv', 'g', 'a'), ('mv', 'a', 'D'), ('mv', 'h', 'a'), ('mv', 'D', 'a'),
		('mv', 'a', 'g'), ('w', 'b', 'save 14\n'), ('mv', 'g', 'd/g')],
		[(False, 'modify', 'g', None), (False, 'attrib', 'b', None), (True, 'create', 'd', None), (False, 'create', 'h', None), (False, 'move', 'a', 'g'),
		(False, 'move', 'D', 'a'), (False, 'move', 'a', 'h'), (False, 'move', 'a', 'D'), (False, 'move', 'g', 'a'), (False, 'modify', 'b', None),
		(False, 'move', 'd/g', 'g')]),
	'saved_moved_out_then_overwritten': ({'g': 'seed g\n', 'h': 'seed h\n', 'a': 'seed a\n'},
		[('w', 'd', 'new 2\n'), ('w', 'a', 'save 3\n'), ('mv', 'a', 'D'), ('rm', 'h'), ('chmod', 'g'), ('rm', 'g'), ('mv', 'd', 'a'), ('w', 'e', 'new 10\n'),
		('mv', 'D', 'a'), ('mv', 'a', 'b'), ('mv', 'e', 'E')],
		[(False, 'create', 'd', None), (False, 'modify', 'a', None), (False, 'move', 'D', 'a'), (False, 'delete', 'h', None), (False, 'attrib', 'g', None),
		(False, 'delete', 'g', None), (False, 'move', 'a', 'd'), (False, 'create', 'e', None), (False, 'move', 'a', 'D'), (False, 'move', 'b', 'a'),
		(False, 'move', 'E', 'e')]),
}
# where the older file of those cases is in the end: its own move keeps its chain link
OLDER_MOVED_AWAY = {'backup_save_then_folder_moves': 'y', 'older_folder_out_after_create': 'e/g', 'older_out_between_chain': 'y',
	'older_folder_out_between_chain': 'e/g', 'backup_save_then_folder_moved_then_removed': 'y', 'older_folder_out_then_removed': 'e/g',
	'folder_moved_then_backup_save_then_removed': 'y', 'folder_moved_away_and_remade_then_removed': 'e/g',
	'saved_file_into_a_folder_moved_away_and_remade_then_removed': 'e/g'}
# without the verification these keep the version's older file under a move onto it then removed ( mv q a; rm a ); not an
# issue (the user's pick 2026-11-14), as the verification after every batch removes it
BARE_DIFFERS = {'move_onto_then_rm', 'moved_onto_first'}


@pytest.mark.parametrize('form', FORMS)
@pytest.mark.parametrize('with_verification', [True, False], ids=['verified', 'bare'])
@pytest.mark.parametrize('name', sorted(CASES))
def test_a_file_made_in_the_batch_moved_through_folder_moves_is_copied_where_it_ends(job, logged, name, with_verification, form):
	seed, steps, events = CASES[name]
	events = watched(events, form)
	seed_monitor(job, seed)
	run_backup(job)
	apply(job.monitor, steps)
	del logged[:]
	v = verified(job, *events) if with_verification else run_backup(job, batch(job, *events))[-1]
	assert not fallbacks(logged), fallbacks(logged)
	if with_verification or name not in BARE_DIFFERS:
		assert_version_is_the_tree(job, v)
	if name in OLDER_MOVED_AWAY:
		assert carried_from_before(v, OLDER_MOVED_AWAY[name]) and open(os.path.join(v, OLDER_MOVED_AWAY[name])).read() == 'OLD\n'


def test_the_minimal_batch_copies_h_and_leaves_nothing_at_D_g(job, logged):
	# the investigation's reproduction: today the rename of D/g to h fails with a traceback and the fallback copies h
	seed_monitor(job, {'d/': None})
	run_backup(job)
	apply(job.monitor, [('w', 'f', 'new\n'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('mv', 'D/g', 'h')])
	del logged[:]
	v = verified(job, (False, 'create', 'f', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'), (False, 'move', 'h', 'D/g'))
	assert open(os.path.join(v, 'h')).read() == 'new\n'
	assert not os.path.lexists(os.path.join(v, 'D/g')) and os.path.isdir(os.path.join(v, 'D'))
	assert not fallbacks(logged), fallbacks(logged)


@pytest.mark.parametrize('with_verification', [True, False], ids=['verified', 'bare'])
@pytest.mark.parametrize('then', ['moved_out', 'removed'])
def test_a_file_the_version_holds_saved_twice_then_moved_through_a_moved_folder(job, logged, then, with_verification):
	# an editor's two saves before the move: the move is escalated to one copy, once
	seed_monitor(job, {'d/': None, 'd/k': 'K\n', 'f': 'old\n'})
	run_backup(job)
	last = ('mv', 'D/g', 'h') if then == 'moved_out' else ('rm', 'D/g')
	apply(job.monitor, [('w', 'f', 'save 1\n'), ('w', 'f', 'save 2\n'), ('mv', 'f', 'd/g'), ('mv', 'd', 'D'), last])
	del logged[:]
	events = [(False, 'modify', 'f', None), (False, 'modify', 'f', None), (False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'),
		(False, 'move', 'h', 'D/g') if then == 'moved_out' else (False, 'delete', 'D/g', None)]
	v = verified(job, *events) if with_verification else run_backup(job, batch(job, *events))[-1]
	assert not fallbacks(logged), fallbacks(logged)
	assert_version_is_the_tree(job, v)
	assert carried_from_before(v, 'D/k')
	if then == 'moved_out':
		assert open(os.path.join(v, 'h')).read() == 'save 2\n'


@pytest.mark.parametrize('with_verification', [True, False], ids=['verified', 'bare'])
def test_a_file_the_version_holds_moved_the_same_way_is_not_copied(job, logged, with_verification):
	seed_monitor(job, {'d/': None, 'f': 'old\n'})
	run_backup(job)
	apply(job.monitor, [('mv', 'f', 'd/g'), ('mv', 'd', 'D'), ('mv', 'D/g', 'h')])
	del logged[:]
	events = [(False, 'move', 'd/g', 'f'), (True, 'move', 'D', 'd'), (False, 'move', 'h', 'D/g')]
	v = verified(job, *events) if with_verification else run_backup(job, batch(job, *events))[-1]
	assert carried_from_before(v, 'h') and open(os.path.join(v, 'h')).read() == 'old\n'
	assert not fallbacks(logged), fallbacks(logged)


# the probe's alpha writer log between its two backups ( its steps 1-71 ) and the watcher's events of the second batch
PROBE_STEPS = [
	'create empty/new1.txt', 'create sub/new3.txt', 'create new5.txt', 'create sub/deeper/new7.txt',
	'create empty/new9.txt', 'create empty/new11.txt', 'create sub/new13.txt', 'delete empty/new9.txt',
	'save sub/new13.txt', 'save sub/deeper/new7.txt', 'mkdir dir17/', 'delete empty/new11.txt',
	'create sub/new18.txt', 'rename z.bin -> dir17/mv20.txt', 'create new21.txt', 'create sub/new23.txt', 'noop',
	'save sub/new18.txt', 'rename a.txt -> sub/deeper/mv26.txt', 'delete sub/new13.txt', 'delete sub/new23.txt',
	'save sub/deeper/c.txt', 'mkdir dir28/', 'save sub/deeper/new7.txt', 'rename empty/new1.txt -> dir28/mv30.txt',
	'delete sub/b.txt', 'create sub/deeper/new31.txt', 'save sub/new18.txt', 'mkdir dir34/', 'save dir17/mv20.txt',
	'mkdir dir36/', 'create dir36/new37.txt', 'delete dir17/mv20.txt', 'rename new5.txt -> dir36/mv39.txt',
	'chmod new21.txt 0o755', 'save sub/deeper/new7.txt', 'delete sub/deeper/new7.txt', 'create dir17/new41.txt',
	'chmod dir17/new41.txt 0o664', 'rename dir28/mv30.txt -> sub/mv43.txt', 'delete dir36/new37.txt', 'noop',
	'create sub/deeper/new44.txt', 'create sub/deeper/new46.txt', 'rename folder dir28/ -> mvdir48/',
	'create new49.txt', 'create dir17/new51.txt', 'save sub/new18.txt', 'create sub/new54.txt',
	'chmod sub/new18.txt 0o664', 'chmod sub/deeper/new46.txt 0o755', 'mkdir dir56/', 'save sub/new54.txt',
	'rename dir17/new51.txt -> dir56/mv58.txt', 'rename folder sub/ -> mvdir59/',
	'rename new49.txt -> dir17/mv60.txt', 'create new61.txt', 'rename folder dir17/ -> mvdir63/',
	'save mvdir59/deeper/new31.txt', 'noop', 'rename folder mvdir48/ -> mvdir65/', 'create new66.txt',
	'create empty/new68.txt', 'delete dir36/mv39.txt', 'mkdir dir70/', 'rename mvdir63/mv60.txt -> empty/mv71.txt',
	'delete new61.txt', 'create dir36/new72.txt', 'create mvdir65/new74.txt',
	'rename mvdir59/deeper/c.txt -> dir36/mv76.txt', 'mkdir dir77/',
]
PROBE_EVENTS = [
	(False, 'create', 'sub/deeper/new44.txt', None),
	(False, 'create', 'sub/deeper/new46.txt', None),
	(True, 'move', 'mvdir48', 'dir28'),
	(False, 'create', 'new49.txt', None),
	(False, 'create', 'dir17/new51.txt', None),
	(False, 'create', 'sub/new18.txt', None),
	(False, 'create', 'sub/new54.txt', None),
	(False, 'attrib', 'sub/new18.txt', None),
	(False, 'attrib', 'sub/deeper/new46.txt', None),
	(True, 'create', 'dir56', None),
	(False, 'create', 'sub/new54.txt', None),
	(True, 'move', 'mvdir59', 'sub'),
	(False, 'move', 'dir17/mv60.txt', 'new49.txt'),
	(False, 'create', 'new61.txt', None),
	(True, 'move', 'mvdir63', 'dir17'),
	(False, 'create', 'mvdir59/deeper/new31.txt', None),
	(True, 'move', 'mvdir65', 'mvdir48'),
	(False, 'create', 'new66.txt', None),
	(False, 'create', 'empty/new68.txt', None),
	(False, 'delete', 'dir36/mv39.txt', None),
	(True, 'create', 'dir70', None),
	(False, 'move', 'empty/mv71.txt', 'mvdir63/mv60.txt'),
	(False, 'delete', 'new61.txt', None),
	(False, 'create', 'dir36/new72.txt', None),
	(False, 'create', 'mvdir65/new74.txt', None),
	(False, 'move', 'dir36/mv76.txt', 'mvdir59/deeper/c.txt'),
	(True, 'create', 'dir77', None),
	(False, 'delete', 'dir17/new51.txt', None),
]


def probe_step(monitor:str, what:str) -> None:
	'''Make one step of the probe's writer log in monitor.'''
	kind, _, rest = what.partition(' ')
	if kind in ('create', 'save'):
		with open(os.path.join(monitor, rest), 'w') as f:
			f.write(f'{what}\n')
	elif kind == 'chmod':
		rel, mode = rest.rsplit(' ', 1)
		os.chmod(os.path.join(monitor, rel), int(mode, 8))
	elif kind == 'delete':
		os.remove(os.path.join(monitor, rest))
	elif kind == 'rename':
		if rest.startswith('folder '):
			rest = rest[len('folder '):]
		a, b = rest.split(' -> ')
		os.rename(os.path.join(monitor, a.rstrip('/')), os.path.join(monitor, b.rstrip('/')))
	elif kind == 'mkdir':
		os.mkdir(os.path.join(monitor, rest.rstrip('/')))
	elif kind == 'rmdir':
		os.rmdir(os.path.join(monitor, rest.rstrip('/')))
	else:
		assert what == 'noop', what


def test_the_probe_batch_replays_without_a_rename_fallback(job, logged):
	# new49.txt is made, moved into dir17, dir17 moved to mvdir63, then the file moved on to empty/mv71.txt. the
	# watcher's late delete of dir17/new51.txt ( event 28, under its folder's old name ) still logs Not tracking
	# mvdir63/new51.txt, which is not this batch's rename
	seed_monitor(job, {'a.txt': 'a', 'sub/b.txt': 'b', 'sub/deeper/c.txt': 'c', 'empty/': None, 'z.bin': 'z' * 300})
	run_backup(job)
	for what in PROBE_STEPS[:41]:
		probe_step(job.monitor, what)
	run_backup(job)
	for what in PROBE_STEPS[41:]:
		probe_step(job.monitor, what)
	del logged[:]
	v = verified(job, *PROBE_EVENTS)
	assert_version_is_the_tree(job, v)
	assert open(os.path.join(v, 'empty/mv71.txt')).read() == 'create new49.txt\n'
	assert not [l for l in logged if 'Failed to move' in l or 'Traceback' in l or NOT_IN_VERSION in l or 'Not tracking mvdir63/mv60.txt' in l]


# a folder of the version that a file or folder is moved out of and that is then removed ( mv d/g y; rm -r d ): its
# delete replays after the moves out of it, so they rename what the version holds there
EMPTIED = {
	# name: (seed, steps, the watcher's events of the steps, the moved-out entries, never copied)
	'file_out': ({'d/g': 'G\n', 'd/k': 'K\n'}, [('mv', 'd/g', 'y'), ('rm', 'd/k'), ('rmdir', 'd')],
		[(False, 'move', 'y', 'd/g'), (False, 'delete', 'd/k', None), (True, 'delete', 'd', None)], ['y']),
	'folder_out': ({'d/s/a': 'A\n', 'd/k': 'K\n'}, [('mv', 'd/s', 'z'), ('rm', 'd/k'), ('rmdir', 'd')],
		[(True, 'move', 'z', 'd/s'), (False, 'delete', 'd/k', None), (True, 'delete', 'd', None)], ['z/a']),
	'several_out': ({'d/g1': 'G1\n', 'd/g2': 'G2\n', 'd/s/a': 'A\n', 'd/k': 'K\n'},
		[('mv', 'd/g1', 'y1'), ('mv', 'd/s', 'z'), ('mv', 'd/g2', 'y2'), ('rm', 'd/k'), ('rmdir', 'd')],
		[(False, 'move', 'y1', 'd/g1'), (True, 'move', 'z', 'd/s'), (False, 'move', 'y2', 'd/g2'), (False, 'delete', 'd/k', None),
		(True, 'delete', 'd', None)], ['y1', 'y2', 'z/a']),
	'moved_in_then_carried_out': ({'d/s/a': 'A\n', 'd/k': 'K\n', 'e/f': 'F\n'},
		[('mv', 'e', 'd/s/b'), ('mv', 'd/s', 'z'), ('rm', 'd/k'), ('rmdir', 'd')],
		[(True, 'move', 'd/s/b', 'e'), (True, 'move', 'z', 'd/s'), (False, 'delete', 'd/k', None), (True, 'delete', 'd', None)], ['z/a', 'z/b/f']),
	'out_of_a_subfolder': ({'d/e/g': 'G\n', 'd/e/k': 'K\n', 'd/k': 'K\n'},
		[('mv', 'd/e/g', 'y'), ('rm', 'd/e/k'), ('rmdir', 'd/e'), ('rm', 'd/k'), ('rmdir', 'd')],
		[(False, 'move', 'y', 'd/e/g'), (False, 'delete', 'd/e/k', None), (True, 'delete', 'd/e', None), (False, 'delete', 'd/k', None),
		(True, 'delete', 'd', None)], ['y']),
	# the folder remade after: the collapse folds its delete into the folder's create, which keeps these as they were
	'remade_and_refilled': ({'d/g': 'G\n', 'd/k': 'K\n'},
		[('mv', 'd/g', 'y'), ('rm', 'd/k'), ('rmdir', 'd'), ('mkdir', 'd'), ('w', 'd/n', 'x\n')],
		[(False, 'move', 'y', 'd/g'), (False, 'delete', 'd/k', None), (True, 'delete', 'd', None), (True, 'create', 'd', None),
		(False, 'create', 'd/n', None)], ['y']),
	'moved_into_after': ({'d/g': 'G\n', 'd/k': 'K\n', 'q': 'Q\n'},
		[('mv', 'd/g', 'y'), ('rm', 'd/k'), ('rmdir', 'd'), ('mkdir', 'd'), ('mv', 'q', 'd/q')],
		[(False, 'move', 'y', 'd/g'), (False, 'delete', 'd/k', None), (True, 'delete', 'd', None), (True, 'create', 'd', None),
		(False, 'move', 'd/q', 'q')], ['y', 'd/q']),
	# a folder moved onto the removed one's parent after the delete, then a file moved out of the new folder at the
	# removed one's path ( rm -rf site; mv site.new site; mv site/assets/x elsewhere ): the delete is the old folder's
	'ancestor_moved_in_then_out': ({'d/s/g0': 'G0\n', 'x/s/g': 'XG\n', 'x/s/h': 'XH\n'},
		[('rm', 'd/s/g0'), ('rmdir', 'd/s'), ('rmdir', 'd'), ('mv', 'x', 'd'), ('mv', 'd/s/g', 'y')],
		[(False, 'delete', 'd/s/g0', None), (True, 'delete', 'd/s', None), (True, 'delete', 'd', None), (True, 'move', 'd', 'x'),
		(False, 'move', 'y', 'd/s/g')], ['y', 'd/s/h']),
	'ancestor_replaced_then_out': ({'d/s/g0': 'G0\n', 'd/k': 'K\n', 'x/s/g': 'XG\n', 'x/s/h': 'XH\n'},
		[('rm', 'd/s/g0'), ('rmdir', 'd/s'), ('mv', 'd', 'D'), ('mv', 'x', 'd'), ('mv', 'd/s/g', 'y')],
		[(False, 'delete', 'd/s/g0', None), (True, 'delete', 'd/s', None), (True, 'move', 'D', 'd'), (True, 'move', 'd', 'x'),
		(False, 'move', 'y', 'd/s/g')], ['y', 'd/s/h', 'D/k']),
	# a file made in the removed folder's place, which the collapse keeps beside the folder's delete
	'file_in_its_place': ({'d/g': 'G\n', 'd/k': 'K\n'}, [('mv', 'd/g', 'y'), ('rm', 'd/k'), ('rmdir', 'd'), ('w', 'd', 'x\n')],
		[(False, 'move', 'y', 'd/g'), (False, 'delete', 'd/k', None), (True, 'delete', 'd', None), (False, 'create', 'd', None)], ['y']),
}


@pytest.mark.parametrize('form', FORMS)
@pytest.mark.parametrize('with_verification', [True, False], ids=['verified', 'bare'])
@pytest.mark.parametrize('name', sorted(EMPTIED))
def test_a_folder_emptied_by_moves_then_removed_lets_them_rename(job, logged, name, with_verification, form):
	seed, steps, events, linked = EMPTIED[name]
	events = watched(events, form)
	seed_monitor(job, seed)
	run_backup(job)
	apply(job.monitor, steps)
	del logged[:]
	v = verified(job, *events) if with_verification else run_backup(job, batch(job, *events))[-1]
	assert not fallbacks(logged), fallbacks(logged)
	assert_version_is_the_tree(job, v)
	for rel in linked:
		assert carried_from_before(v, rel), rel


# a folder moved aside and made again, then a new file written in it at the old file's path and moved on: the old
# file goes with its folder, so the new file's escalation removes nothing first
ASIDE = {
	# name: (seed, steps, the watcher's events of the steps, (the old file where the folder move takes it, its text))
	'build_aside': ({'build/app': 'APP\n', 'dist/': None},
		[('mv', 'build', 'build.old'), ('mkdir', 'build'), ('w', 'build/app', 'NEW\n'), ('mv', 'build/app', 'dist/app')],
		[(True, 'move', 'build.old', 'build'), (True, 'create', 'build', None), (False, 'create', 'build/app', None),
		(False, 'move', 'dist/app', 'build/app')], ('build.old/app', 'APP\n')),
	'log_rotation': ({'logs/app.log': 'L1\n'},
		[('mv', 'logs', 'logs.1'), ('mkdir', 'logs'), ('w', 'logs/app.log', 'L2\n'), ('mv', 'logs/app.log', 'logs/app.log.1')],
		[(True, 'move', 'logs.1', 'logs'), (True, 'create', 'logs', None), (False, 'create', 'logs/app.log', None),
		(False, 'move', 'logs/app.log.1', 'logs/app.log')], ('logs.1/app.log', 'L1\n')),
	'written_twice': ({'build/app': 'APP\n', 'dist/': None},
		[('mv', 'build', 'build.old'), ('mkdir', 'build'), ('w', 'build/app', 'NEW 1\n'), ('w', 'build/app', 'NEW 2\n'), ('mv', 'build/app', 'dist/app')],
		[(True, 'move', 'build.old', 'build'), (True, 'create', 'build', None), (False, 'create', 'build/app', None),
		(False, 'modify', 'build/app', None), (False, 'move', 'dist/app', 'build/app')], ('build.old/app', 'APP\n')),
	'then_a_folder_move': ({'d/f': 'OLD\n', 'e/': None},
		[('mv', 'd', 'd.old'), ('mkdir', 'd'), ('w', 'd/f', 'new\n'), ('mv', 'd/f', 'e/f'), ('mv', 'e', 'E')],
		[(True, 'move', 'd.old', 'd'), (True, 'create', 'd', None), (False, 'create', 'd/f', None), (False, 'move', 'e/f', 'd/f'),
		(True, 'move', 'E', 'e')], ('d.old/f', 'OLD\n')),
	# saved again after a folder move carried the new file: the earliest save's delete is the one at the old file's path
	'saved_again_after_a_folder_move': ({'d/f': 'OLD\n'},
		[('mv', 'd', 'd.old'), ('mkdir', 'd'), ('w', 'd/f', 'new\n'), ('mv', 'd', 'D'), ('w', 'D/f', 'again\n'), ('mv', 'D/f', 'x')],
		[(True, 'move', 'd.old', 'd'), (True, 'create', 'd', None), (False, 'create', 'd/f', None), (True, 'move', 'D', 'd'),
		(False, 'modify', 'D/f', None), (False, 'move', 'x', 'D/f')], ('d.old/f', 'OLD\n')),
	# and the folder moved back over the emptied new one: the old file is where it was
	'aside_and_back': ({'build/app': 'APP\n', 'build/k': 'K\n', 'dist/': None},
		[('mv', 'build', 'build.old'), ('mkdir', 'build'), ('w', 'build/app', 'NEW\n'), ('mv', 'build/app', 'dist/app'), ('rmdir', 'build'),
		('mv', 'build.old', 'build')],
		[(True, 'move', 'build.old', 'build'), (True, 'create', 'build', None), (False, 'create', 'build/app', None),
		(False, 'move', 'dist/app', 'build/app'), (True, 'delete', 'build', None), (True, 'move', 'build', 'build.old')], ('build/app', 'APP\n')),
}


@pytest.mark.parametrize('form', FORMS)
@pytest.mark.parametrize('with_verification', [True, False], ids=['verified', 'bare'])
@pytest.mark.parametrize('name', sorted(ASIDE))
def test_a_new_file_at_the_path_of_an_old_one_its_folder_move_took_keeps_that_one(job, logged, name, with_verification, form):
	seed, steps, events, (old, text) = ASIDE[name]
	events = watched(events, form)
	seed_monitor(job, seed)
	run_backup(job)
	apply(job.monitor, steps)
	del logged[:]
	v = verified(job, *events) if with_verification else run_backup(job, batch(job, *events))[-1]
	assert not fallbacks(logged), fallbacks(logged)
	assert_version_is_the_tree(job, v)
	assert carried_from_before(v, old) and open(os.path.join(v, old)).read() == text


@pytest.mark.parametrize('with_verification', [True, False], ids=['verified', 'bare'])
def test_a_delete_under_a_folder_moved_after_it_stays_at_the_front(job, logged, with_verification):
	# mv d/s/g t; rm -r d/s; mv d D; mv t y: the collapse merges the chain to y <- d/s/g across the move of d ( the
	# rename finds nothing there, as 6fa2c69's does: the chain merge across a folder move ). The delete of d/s stays
	# before the move of d, which would otherwise carry the version's d/s to D/s, out of its reach
	seed_monitor(job, {'d/s/g': 'G\n', 'd/s/h': 'H\n', 'd/k': 'K\n'})
	run_backup(job)
	apply(job.monitor, [('mv', 'd/s/g', 't'), ('rm', 'd/s/h'), ('rmdir', 'd/s'), ('mv', 'd', 'D'), ('mv', 't', 'y')])
	del logged[:]
	events = [(False, 'move', 't', 'd/s/g'), (False, 'delete', 'd/s/h', None), (True, 'delete', 'd/s', None), (True, 'move', 'D', 'd'),
		(False, 'move', 'y', 't')]
	v = verified(job, *events) if with_verification else run_backup(job, batch(job, *events))[-1]
	assert len(warned(logged)) == 1 and fallbacks(logged) == warned(logged)       # the rename of the chain merge finds nothing
	assert_version_is_the_tree(job, v)
	assert carried_from_before(v, 'D/k')


@pytest.mark.parametrize('is_dir', [False, True], ids=['file', 'folder'])
@pytest.mark.parametrize('moved_on', [False, True], ids=['stays', 'moved_on'])
def test_a_move_whose_source_never_reached_the_version_is_copied(job, logged, is_dir, moved_on):
	# a live race: batch 1's create of sub/x finds nothing, as x moved on before its copy ran; batch 2 moves it
	seed_monitor(job, {'sub/': None, 'd/': None})
	run_backup(job)
	if is_dir:
		apply(job.monitor, [('mkdir', 'sub/x'), ('w', 'sub/x/in', 'in\n')])
	else:
		apply(job.monitor, [('w', 'sub/x', 'new\n')])
	apply(job.monitor, [('mv', 'sub/x', 'd/y')] + ([('mv', 'd', 'D')] if moved_on else []))
	del logged[:]
	verified(job, (is_dir, 'create', 'sub/x', None))
	del logged[:]
	v2 = verified(job, (is_dir, 'move', 'd/y', 'sub/x'), *([(True, 'move', 'D', 'd')] if moved_on else []))
	assert len(warned(logged)) == 1
	assert fallbacks(logged) == warned(logged)          # no traceback, no ERROR line: no Not tracking, no Cannot read
	assert_version_is_the_tree(job, v2)


@pytest.mark.parametrize('where', ['entry', 'in_its_folder'])
def test_the_copy_of_an_entry_gone_from_the_live_tree_logs_a_warning(job, monkeypatch, where):
	# the ordinary race of an entry removed before its copy ran: the vault is right, so the line is no ERROR line
	seed_monitor(job, {'d/': None})
	run_backup(job)
	lines = []
	real = rv.backuperTeeLogToTl
	def record(*args, **kwargs):
		lines.append(kwargs)
		return real(*args, **kwargs)
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', record)
	if where == 'entry':
		events, gone = [(False, 'create', 'gone', None)], 'gone'
	else:
		# gone from the folder while its copy walks it
		apply(job.monitor, [('mkdir', 'n'), ('w', 'n/keep', 'k\n'), ('w', 'n/gone', 'g\n')])
		real_walk = rv.iter_tree_entries
		def walk(*args, **kwargs):
			for entry in real_walk(*args, **kwargs):
				if entry[1] == 'n/gone' and os.path.lexists(entry[0]):
					os.remove(entry[0])
				yield entry
		monkeypatch.setattr(rv, 'iter_tree_entries', walk)
		events, gone = [(True, 'create', 'n', None)], 'n/gone'
	run_backup(job, batch(job, *events))
	assert [kwargs for kwargs in lines if 'Not tracking' in kwargs.get('message', '')] == \
		[{'path': job.monitor, 'warning': True, 'message': f'Not tracking {gone}: source no longer exists'}]


WARNED_ONCE = {
	# a move into, or out of, a folder the version holds elsewhere (a folder made in the batch, a chain merged across a
	# folder move), and the approved entry of docs/limitations.md
	'mkdir_then_mv_into_then_folder_moved': ({'old': 'old\n'}, [('mkdir', 'x'), ('mv', 'old', 'x/f'), ('mv', 'x', 'y')],
		[(True, 'create', 'x', None), (False, 'move', 'x/f', 'old'), (True, 'move', 'y', 'x')]),
	'chain_merge_across_a_folder_move': ({'a/f': 'f\n', 'a/k': 'k\n'}, [('mv', 'a/f', 'g'), ('mv', 'a', 'A'), ('mv', 'g', 'h')],
		[(False, 'move', 'g', 'a/f'), (True, 'move', 'A', 'a'), (False, 'move', 'h', 'g')]),
	'chain_merge_across_a_folder_move_then_moved_on_again': ({'a/f': 'f\n', 'a/k': 'k\n', 'e/': None},
		[('mv', 'a/f', 'g'), ('mv', 'a', 'A'), ('mv', 'g', 'e/h'), ('mv', 'e', 'E')],
		[(False, 'move', 'g', 'a/f'), (True, 'move', 'A', 'a'), (False, 'move', 'e/h', 'g'), (True, 'move', 'E', 'e')]),
	'approved_entry_mv_d_e_mkdir_e_sub_mv_x_e_sub_x': ({'d/': None, 'x': 'x\n'},
		[('mv', 'd', 'e'), ('mkdir', 'e/sub'), ('mv', 'x', 'e/sub/x')],
		[(True, 'move', 'e', 'd'), (True, 'create', 'e/sub', None), (False, 'move', 'e/sub/x', 'x')]),
}


@pytest.mark.parametrize('name', sorted(WARNED_ONCE))
def test_a_move_into_or_out_of_a_folder_the_version_has_elsewhere_is_copied_with_one_warning(job, logged, name):
	seed, steps, events = WARNED_ONCE[name]
	seed_monitor(job, seed)
	run_backup(job)
	apply(job.monitor, steps)
	del logged[:]
	v = verified(job, *events)
	assert len(warned(logged)) == 1 and fallbacks(logged) == warned(logged)
	assert_version_is_the_tree(job, v)


@pytest.mark.parametrize('with_verification', [True, False], ids=['verified', 'bare'])
def test_a_copy_for_a_rename_whose_entry_went_before_it_ran_leaves_no_row(job, logged, monkeypatch, with_verification):
	# the live entry goes after the copy instead of the rename saw it there, and before the copy ran: the rows the
	# rename's move_file put at the target go with it, as the vault holds nothing there
	seed, steps, events = WARNED_ONCE['chain_merge_across_a_folder_move']
	seed_monitor(job, seed)
	run_backup(job)
	apply(job.monitor, steps)
	live = os.path.join(job.monitor, 'h')
	armed = []
	recorder = rv.backuperTeeLogToTl
	def arm(*args, **kwargs):
		if NOT_IN_VERSION in kwargs.get('message', ''):
			armed.append(True)
		return recorder(*args, **kwargs)
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', arm)
	real_lexists = os.path.lexists
	# the replay's look at the monitored entry ( monitored_there(), round 0.55.7 Task 6; os.path.lexists() before ). The line comes after
	# copy_instead_of_move()'s own look ( round 0.55.9, spec 2 ), so the removal lands at the copy's look ( copy_path()'s ), which is answered
	# afresh: gone
	real_there = rv.monitored_there
	def there_then_gone(path):
		there = real_there(path)
		if armed and there and os.fspath(path) == live:
			os.remove(live)
			return real_there(path)
		return there
	monkeypatch.setattr(rv, 'monitored_there', there_then_gone)
	del logged[:]
	v = verified(job, *events) if with_verification else run_backup(job, batch(job, *events))[-1]
	assert armed and not real_lexists(live)
	assert not tracked(job, 'h') and not real_lexists(os.path.join(v, 'h'))
	assert [line for line in logged if 'Not tracking' in line] == ['Not tracking h: source no longer exists']
	if with_verification:
		assert_version_is_the_tree(job, v)


def test_a_folder_made_in_the_batch_with_an_old_file_and_a_new_one(job, logged):
	# the folder is copied whole (Task 1); the old file's move into it finds nothing, and warns once
	seed_monitor(job, {'d/': None, 'old': 'old\n'})
	run_backup(job)
	apply(job.monitor, [('mkdir', 'x'), ('w', 'x/n', 'n\n'), ('mv', 'old', 'x/o'), ('mv', 'x', 'd/x'), ('mv', 'd', 'D'), ('mv', 'D/x', 'h')])
	del logged[:]
	v = verified(job, (True, 'create', 'x', None), (False, 'create', 'x/n', None), (False, 'move', 'x/o', 'old'), (True, 'move', 'd/x', 'x'),
		(True, 'move', 'D', 'd'), (True, 'move', 'h', 'D/x'))
	assert len(warned(logged)) == 1 and fallbacks(logged) == warned(logged)
	assert_version_is_the_tree(job, v)


@pytest.mark.parametrize('error', ['permission', 'not_the_renames'])
def test_any_other_rename_error_keeps_the_traceback(job, logged, monkeypatch, error):
	seed_monitor(job, {'f': 'f\n'})
	run_backup(job)
	apply(job.monitor, [('mv', 'f', 'h')])
	real_rename = os.rename
	def rename(src, dst, *args, **kwargs):
		if str(dst).endswith(os.sep + 'h'):
			if error == 'permission':
				raise PermissionError(errno.EACCES, 'refused', src, None, dst)
			raise FileNotFoundError(errno.ENOENT, 'gone')
		return real_rename(src, dst, *args, **kwargs)
	monkeypatch.setattr(rv.os, 'rename', rename)
	del logged[:]
	v = verified(job, (False, 'move', 'h', 'f'))
	assert any(l.startswith('ERROR Failed to move') for l in logged) and any('Traceback' in l for l in logged)
	assert 'Doing delete & copy instead' in logged and not warned(logged)
	assert open(os.path.join(v, 'h')).read() == 'f\n'


def renames_not_made(monkeypatch) -> list:
	'''(warning, error, message) of each line logged from now on that names a rename the version did not make (Not renaming ...).'''
	seen = []
	real = rv.backuperTeeLogToTl
	def record(path, message, **kwargs):
		if str(message).startswith('Not renaming '):
			seen.append((bool(kwargs.get('warning')), bool(kwargs.get('error')), str(message)))
		return real(path, message, **kwargs)
	monkeypatch.setattr(rv, 'backuperTeeLogToTl', record)
	return seen


def refused_across_disks(monkeypatch, job, source:str, target:str) -> list:
	'''
	A stand-in os.rename answering EXDEV for the move's own rename alone, source to target inside one version folder, as a mergerfs pool whose
	create policy keeps paths answers a rename between its disks: never a record's rename into the version before, nor a copy's landing, as a
	basename would also catch. Returns the renames it refused.
	'''
	real_rename = os.rename
	refused = []
	def rename(src, dst, *args, **kwargs):
		place, to = os.path.relpath(os.fspath(src), job.job_vault).split(os.sep, 1), os.path.relpath(os.fspath(dst), job.job_vault).split(os.sep, 1)
		if place[1:] == [source] and to == [place[0], target]:
			refused.append((src, dst))
			raise OSError(errno.EXDEV, os.strerror(errno.EXDEV), src, None, dst)
		return real_rename(src, dst, *args, **kwargs)
	monkeypatch.setattr(rv.os, 'rename', rename)
	return refused


def names_and_bytes(job, version:str) -> dict:
	'''{rel: (kind, its bytes' digest or its link's text)} of version, read through its links.'''
	return {rel: (view.kind, view.data) for rel, view in read_view(job.job_vault, os.path.basename(version)).items() if rel}


CROSS_DEVICE = {
	# shape: (seed, steps, the watcher's events, the move's own rename (source, target), the line's tail)
	'file': ({'f': 'F\n', 'd/k': 'k\n'}, [('mv', 'f', 'd/f')], [(False, 'move', 'd/f', 'f')], ('f', 'd/f'), COPYING_INSTEAD),
	'folder': ({'s/a': 'A\n', 's/b/c': 'C\n', 'd/k': 'k\n'}, [('mv', 's', 'd/s')], [(True, 'move', 'd/s', 's')], ('s', 'd/s'), COPYING_INSTEAD),
	# mv d/a d/h; mv d e: the entry has left d/h when its rename is refused, and the verification copies it where it ends
	'moved_on': ({'d/a': 'A\n', 'd/k': 'k\n'}, [('mv', 'd/a', 'd/h'), ('mv', 'd', 'e')], [(False, 'move', 'd/h', 'd/a'), (True, 'move', 'e', 'd')],
		('d/a', 'd/h'), ONLY_SOURCE_GOES),
}


@pytest.mark.parametrize('shape', sorted(CROSS_DEVICE))
def test_a_move_the_vault_refuses_as_cross_device_is_one_warning(job, logged, monkeypatch, shape):
	# FAILS: 0.55.8 logs ERROR Failed to move <source> to <target>, a traceback ending in OSError: [Errno 18] Invalid cross-device link, and
	# Doing delete & copy instead. Spec 2: the move's own rename answers EXDEV (a stand-in, as a mergerfs pool whose create policy keeps paths
	# answers a rename between its disks): one WARNING, the VAULT_REFUSES head and the shape's tail; the version right through verified(), and
	# the version before reading as it held it, names and bytes
	seed, steps, events, (source, target), tail = CROSS_DEVICE[shape]
	seed_monitor(job, seed)
	v0 = run_backup(job)[-1]
	before = names_and_bytes(job, v0)
	apply(job.monitor, steps)
	refused = refused_across_disks(monkeypatch, job, source, target)
	lines = renames_not_made(monkeypatch)
	del logged[:]
	v = verified(job, *events)
	assert refused
	# no ERROR line, no traceback, no Failed to move, no Doing delete & copy instead, no Not tracking
	assert fallbacks(logged) == warned(logged) and len(warned(logged)) == 1
	assert lines == [(True, False, f'Not renaming {os.path.join(v, source)} to {os.path.join(v, target)}: '
		f'the vault refuses that rename (Invalid cross-device link); {tail}')]
	assert_version_is_the_tree(job, v)
	assert names_and_bytes(job, v0) == before


def test_a_copy_instead_of_a_move_whose_entry_is_there_names_the_copy(job, logged, monkeypatch):
	# pin: WARNED_ONCE's chain_merge_across_a_folder_move, whose rename finds its source gone from the version (NotRenamed) while the entry
	# is there: one WARNING, NotRenamed's head and the copy's tail, word for word as 0.55.8 logs it
	seed, steps, events = WARNED_ONCE['chain_merge_across_a_folder_move']
	seed_monitor(job, seed)
	run_backup(job)
	apply(job.monitor, steps)
	lines = renames_not_made(monkeypatch)
	v = verified(job, *events)
	assert lines == [(True, False, f'Not renaming {os.path.join(v, "a/f")} to {os.path.join(v, "h")}: '
		'its source or the folder it goes into is not in the version; copying it instead')]
	assert_version_is_the_tree(job, v)


def test_a_copy_instead_of_a_move_whose_entry_moved_on_names_only_its_source(job, logged, monkeypatch):
	# FAILS: 0.55.8 says copying it instead, though the entry has left that place and nothing is copied there. WARNED_ONCE's
	# chain_merge_across_a_folder_move_then_moved_on_again (NotRenamed, the entry moved on in the batch): one WARNING, NotRenamed's head and
	# ONLY_SOURCE_GOES
	seed, steps, events = WARNED_ONCE['chain_merge_across_a_folder_move_then_moved_on_again']
	seed_monitor(job, seed)
	run_backup(job)
	apply(job.monitor, steps)
	lines = renames_not_made(monkeypatch)
	v = verified(job, *events)
	assert lines == [(True, False, f'Not renaming {os.path.join(v, "a/f")} to {os.path.join(v, "e/h")}: '
		'its source or the folder it goes into is not in the version; it has left that place since, so only its source goes from the version')]
	assert_version_is_the_tree(job, v)


@pytest.mark.parametrize('with_verification', [True, False], ids=['verified', 'bare'])
def test_folder_remade_at_the_source_of_a_moved_on_rename(job, logged, with_verification):
	# mkdir x; mv S x/f; mv x y; mkdir S; echo n > S/n: the rename of S to x/f finds nothing, and x/f moved on to y/f.
	# the removal of the version's S must be done before the folder made again at S is replayed, or it removes under it
	seed_monitor(job, {'S/': None, **{f'S/k{i}': f'k{i}\n' for i in range(300)}})
	run_backup(job)
	apply(job.monitor, [('mkdir', 'x'), ('mv', 'S', 'x/f'), ('mv', 'x', 'y'), ('mkdir', 'S'), ('w', 'S/n', 'n\n')])
	del logged[:]
	events = [(True, 'create', 'x', None), (True, 'move', 'x/f', 'S'), (True, 'move', 'y', 'x'), (True, 'create', 'S', None),
		(False, 'create', 'S/n', None)]
	v = verified(job, *events) if with_verification else run_backup(job, batch(job, *events))[-1]
	assert len(warned(logged)) == 1 and fallbacks(logged) == warned(logged)
	if with_verification:
		assert_version_is_the_tree(job, v)
	assert open(os.path.join(v, 'S/n')).read() == 'n\n'


def test_file_source_remade_as_a_folder_after_a_moved_on_rename(job, logged):
	# mkdir x; mv old x/f; mv x y; mkdir old; echo n > old/n: the removal of the version's file old must be done before
	# the folder made at old is replayed
	seed_monitor(job, {'old': 'old\n'})
	run_backup(job)
	apply(job.monitor, [('mkdir', 'x'), ('mv', 'old', 'x/f'), ('mv', 'x', 'y'), ('mkdir', 'old'), ('w', 'old/n', 'n\n')])
	del logged[:]
	v = verified(job, (True, 'create', 'x', None), (False, 'move', 'x/f', 'old'), (True, 'move', 'y', 'x'), (True, 'create', 'old', None),
		(False, 'create', 'old/n', None))
	assert len(warned(logged)) == 1 and fallbacks(logged) == warned(logged)
	assert_version_is_the_tree(job, v)


INSIDE_ITS_OLD_PLACE = {
	# a move whose target lies under its own source: the version can never rename it ( EINVAL for a folder, NotARealFolder for a file )
	'folder_into_a_new_folder_of_its_name': ({'D/': None, 'D/a': 'A\n', 'D/s/b': 'B\n'},
		[('mv', 'D', 'x'), ('mkdir', 'D'), ('mv', 'x', 'D/D')],
		[(True, 'move', 'x', 'D'), (True, 'create', 'D', None), (True, 'move', 'D/D', 'x')]),
	'file_into_a_new_folder_of_its_name': ({'f': 'F\n'}, [('mv', 'f', 'x'), ('mkdir', 'f'), ('mv', 'x', 'f/f')],
		[(False, 'move', 'x', 'f'), (True, 'create', 'f', None), (False, 'move', 'f/f', 'x')]),
	'folder_swapped_into_its_replacement': ({'E/e/': None, 'E/e/a': 'A\n', 'd/': None, 'd/h': 'H\n'},
		[('mv', 'E/e', 'b'), ('mv', 'd', 'E/e'), ('mv', 'b', 'E/e/E')],
		[(True, 'move', 'b', 'E/e'), (True, 'move', 'E/e', 'd'), (True, 'move', 'E/e/E', 'b')]),
	# the live entry gone again in the batch ( its new folder D moved to W, then D/D removed )
	'folder_moved_on_again': ({'D/': None},
		[('mv', 'D', 'x'), ('mkdir', 'D'), ('mv', 'x', 'D/D'), ('mv', 'D', 'W'), ('rmdir', 'W/D')],
		[(True, 'move', 'x', 'D'), (True, 'create', 'D', None), (True, 'move', 'D/D', 'x'), (True, 'move', 'W', 'D'), (True, 'delete', 'W/D', None)]),
}


@pytest.mark.parametrize('with_verification', [True, False], ids=['verified', 'bare'])
@pytest.mark.parametrize('name', sorted(INSIDE_ITS_OLD_PLACE))
def test_a_move_whose_target_lies_under_its_own_source_is_not_tried_but_warned_once(job, logged, name, with_verification):
	seed, steps, events = INSIDE_ITS_OLD_PLACE[name]
	seed_monitor(job, seed)
	run_backup(job)
	apply(job.monitor, steps)
	del logged[:]
	v = verified(job, *events) if with_verification else run_backup(job, batch(job, *events))[-1]
	assert len(warned(logged)) == 1 and INSIDE_OLD_PLACE in warned(logged)[0]
	assert fallbacks(logged) == warned(logged)          # no ERROR line, no traceback
	assert_version_is_the_tree(job, v)
