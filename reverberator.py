#! /usr/bin/env python3
import multiCMD
import TSVZ
import inotify_simple
import Tee_Logger
import argparse
import atexit
import xxhash
import pathspec

from collections import deque
from collections import Counter
import time
from collections import namedtuple
from collections import OrderedDict
import os
import threading
import functools
import itertools
import sys
import signal
import resource
import datetime
import unicodedata
import re
import math
import hashlib
import select
import contextlib
import ctypes
import inspect
import sqlite3
import json
import base64
import tempfile
import stat
import array
import bisect
import errno
import fcntl
import termios
import marshal
import zlib
from concurrent.futures import Future, ThreadPoolExecutor
import shutil
import uuid
import urllib.parse
from shutil import copystat

# for the lib wrapping aroung inotify, I tried
# wtr-wather, watchdog, watchfiles
# None of them seem to work well with the most basic tests
# I need it to work with:
# 1. able to notice changes recursively
# 2. able to notice changes in the folders
# 3. do not incorrectly group move events
# 4. recognize mkdir -p properly
# 5. notice umount events and notify properly
# 6. notice mount events and notify properly
# 7. compatible with symlink events 


__version__ = "0.55.6"

## WIP

# @dataclass
# class ChangeEvent:
# 	monotonic_time:float
# 	# type can be file or dir.
# 	type:str
# 	# if type is dir, event can be create 
# 	#  ( need to recursively copy everything as inotifywait does not caputre mkdir -p properly for all sub folders),
# 	#  ,delete, attrib, move
# 	# if type is file, event can be delete, change, attrib, move
# 	# move detection will be handled by monitor if moved_from moved_to events were captured. 
# 	# it will use an tsv storing all the path inode number and hash to detect move.
# 	event:str
# 	path:str
# 	moved_from:str = None


# if type is dir, event can be create 
#  ( need to recursively copy everything as inotifywait does not caputre mkdir -p properly for all sub folders),
#  ,delete, attrib, move
# if type is file, event can be delete, change, attrib, move
# move detection will be handled by monitor if moved_from moved_to events were captured. 
# it will use an tsv storing all the path inode number and hash to detect move.
CHANGED_EVENT_HEADER = ['monotonic_time', 'is_dir', 'event', 'path','moved_from']
BACKUP_ENTRY_VALUES_HEADER = ['iso_time','event','source_path']
BACKUP_JOURNAL_HEADER = ['at_path','iso_time','event','source_path']
REVERB_RULE_TSV_HEADER = ['Job Name (Unique Key)', 'Path Monitoring', 'Vault Path','Monitoring File System Signature', 
		'Minium snapshot interval', 'Maximum snapshot interval','Keep 1 Compelete Backup', 
		'Only Sync Attributes (permissions)', 'Keep N versions', 'Backup Size Limit', 
		'Vault File System Signature', 'Skip List File', 'Full Comparison Interval', 'Chain Length', 'Copy threads']
REVERB_RULE_HEADER = ['job_name', 'mon_path','vault_path', 'mon_fs_signature', 
		'min_shapshot_time','max_shapshot_time' , 'keep_one_complete_backup', 
		'only_sync_attributes', 'keep_n_versions', 'backup_size_limit',
		'vault_fs_signature', 'skip_list_file', 'full_comparison_interval', 'chain_length', 'copy_threads']
SKIP_LIST_COLUMN_DESCRIPTIONS = ('A gitignore style list of paths not to back up, matched relative to the monitored path', 'Relative paths resolve against the rule file folder. Once a job has used patterns, set none to back up everything')
VAULT_ENTRY_HEADER = ['version_number','path','timestamp','size','inode']
VAULT_INFO_HEADER = ['vault_info_dict', 'vault_size' , 'vault_inodes', 'tree', 'recorded']
VAULT_TIMESTAMP_FORMAT = '%Y-%m-%d_%H-%M-%S_%z'
MANIFEST_RECORD_HEADER = ['kind','size','mtime_ns','mode','uid','gid','hash','link','unchecked']

CONTENT_FILE_EXTENSION_NAME = '.modified_contents.nsv'
# a stop of 0.55.4 or older wrote it in the job vault; nothing reads, writes or removes it since 0.55.6 (the tests name it)
PENDING_TRANSACTIONS_FILE_NAME = '.reverberator_pending_transactions.nsv'
MANIFEST_FILE_NAME = '.reverberator_manifest.sqlite'

ChangeEvent = namedtuple('ChangeEvent', CHANGED_EVENT_HEADER)
BackupEntryValues = namedtuple('BackupEntryValues', BACKUP_ENTRY_VALUES_HEADER)

def strip_suffix(s, suffix):
	'''
	Remove a trailing suffix when present.

	Examples:
		>>> strip_suffix('hello.txt', '.txt')
		'hello'
		>>> strip_suffix('hello', '.txt')
		'hello'
		>>> strip_suffix('hello.txt', '')
		'hello.txt'
	'''
	return s[:-len(suffix)] if suffix and s.endswith(suffix) else s

def strip_prefix(s, prefix):
	'''
	Remove a leading prefix when present.

	Examples:
		>>> strip_prefix('V12--2026-01-01', 'V')
		'12--2026-01-01'
		>>> strip_prefix('hello', 'V')
		'hello'
		>>> strip_prefix('hello', '')
		'hello'
	'''
	return s[len(prefix):] if prefix and s.startswith(prefix) else s

def as_folder_entry(rel_path:str) -> str:
	'''
	Normalize a relative folder path for tracking sets (always ends with '/').

	Examples:
		>>> as_folder_entry('foo')
		'foo/'
		>>> as_folder_entry('foo/')
		'foo/'
		>>> as_folder_entry('a/b')
		'a/b/'
	'''
	# tracking sets store folder entries with a trailing slash; normalize to that convention
	return rel_path if rel_path.endswith('/') else rel_path + '/'

def read_memory_state(proc_root:str = '/proc', cgroup_root:str = '/sys/fs/cgroup') -> tuple:
	'''
	(available bytes, total bytes, stall percent): the tighter of the machine and the limits of this process's cgroups,
	and the largest share of the last minute their tasks spent stalled waiting for memory. What cannot be read is None.

	Examples:
		>>> available, total, stall = read_memory_state()
		>>> available is None or 0 <= available <= total
		True
	'''
	available = total = stall = None
	try:
		meminfo = {}
		with open(os.path.join(proc_root, 'meminfo')) as f:
			for line in f:
				name, _, value = line.partition(':')
				if value.split():
					meminfo[name] = int(value.split()[0]) * 1024
		available, total = meminfo['MemAvailable'], meminfo['MemTotal']
	except (OSError, KeyError, ValueError):
		pass
	pressure_files = [os.path.join(proc_root, 'pressure', 'memory')]
	try:
		with open(os.path.join(proc_root, 'self', 'cgroup')) as f:
			cgroup_path = next((line[3:].strip() for line in f if line.startswith('0::')), None)
	except OSError:
		cgroup_path = None
	if cgroup_path is not None:
		# a limit on any cgroup up the tree applies to this process too
		parts = [part for part in cgroup_path.split('/') if part]
		for depth in range(len(parts), -1, -1):
			cgroup = os.path.join(cgroup_root, *parts[:depth])
			pressure_files.append(os.path.join(cgroup, 'memory.pressure'))
			try:
				limits = []
				for name in ('memory.max', 'memory.high'):
					try:
						with open(os.path.join(cgroup, name)) as f:
							value = f.read().strip()
					except FileNotFoundError:
						continue
					if value.isdigit():
						limits.append(int(value))
				if limits:
					with open(os.path.join(cgroup, 'memory.current')) as f:
						headroom = max(min(limits) - int(f.read()), 0)
					if available is None or headroom < available:
						available, total = headroom, min(limits)
			except (OSError, ValueError):
				pass
	for path in pressure_files:
		try:
			with open(path) as f:
				for line in f:
					if line.startswith('some '):
						for field in line.split()[1:]:
							name, _, value = field.partition('=')
							if name == 'avg60':
								stall = max(stall or 0.0, float(value))
		except (OSError, ValueError):
			pass
	return available, total, stall

class ChangeEventQueue:
	'''
	A job's change events waiting for the backuper, oldest first. Callers hold the job's to_process_lock.

	Events are kept zlib compressed in blocks of QUEUE_BLOCK_EVENTS. As the queue grows, it drops the modify and attrib
	events the backup conversion would skip anyway, and once longer than QUEUE_KEEP_EVENTS it becomes one full scan
	when memory runs short. A queued full scan absorbs every later event, as the backuper compares the whole tree for it.
	A 'scan' event (compare that one folder with the vault) is kept like any other event.
	first_wall_ns is the wall clock time, in ns, at which the first event came into an empty queue (None while empty),
	which take() moves along too: with the first event's monotonic time, the batch's verification tells which entries it
	changed even when the wall clock stepped between ( ctime_bound() ).
	read_wall_ns is the wall clock time, in ns, at which the watcher began its latest read whose events are all queued
	(None until the watcher sets it): every change made before it has its event in the queue or an earlier batch.
	Only the watcher sets it, under the lock, and clear() and a full scan leave it: an older stamp is a safe claim. take()
	copies it into the batch and keeps it here.
	pending_move_outs is the set of absolute paths whose move-out the watcher holds and whose pair can no longer come: no
	event of the queue says they are gone. The watcher sets it once a read's events are all queued: after a read with
	events, the move-outs held since an earlier read (a pair can straddle one read boundary); after an empty read, every
	one held. take() copies it into the batch and keeps it here, and touched_scopes() compares those paths, so a batch
	taken while one is held has no phantom at its old place, and a rename split by a take stays a move.
	takes counts the batches take() moved out, which clear() leaves: the watcher compares it with the count it saw last
	to learn of every take, signalled or not, and records events in the folders it created meanwhile again.

	Examples:
		>>> queue = ChangeEventQueue('/m')
		>>> for t in range(3):
		...     queue.append(ChangeEvent(float(t), False, 'modify', '/m/log', None))
		>>> queue.append(ChangeEvent(3.0, False, 'create', '/m/new', None))
		>>> queue.append(ChangeEvent(3.5, True, 'scan', '/m/disk', None))
		>>> queue.compact()
		>>> [(event.monotonic_time, event.event) for event in queue]
		[(2.0, 'modify'), (3.0, 'create'), (3.5, 'scan')]
		>>> taken = queue.take()
		>>> (len(taken), len(queue))
		(3, 0)
		>>> queue.append(ChangeEvent(4.0, False, 'full_scan', '/m', None))
		>>> queue.append(ChangeEvent(5.0, False, 'modify', '/m/log', None))
		>>> [event.event for event in queue]
		['full_scan']
		>>> queue.read_wall_ns = 7
		>>> queue.take().read_wall_ns, queue.read_wall_ns
		(7, 7)
		>>> queue.pending_move_outs.add('/m/gone')
		>>> queue.take().pending_move_outs, queue.pending_move_outs
		({'/m/gone'}, {'/m/gone'})
		>>> queue.takes
		3
		>>> queue.clear()
		>>> queue.takes
		3
	'''
	def __init__(self, monitor_path:str = ''):
		self.monitor_path = monitor_path
		self.read_wall_ns = None
		self.pending_move_outs = set()
		self.takes = 0
		self.clear()

	def clear(self):
		self.first_wall_ns = None
		# (event count, zlib compressed marshal of the events' fields), oldest first
		self._blocks = []
		# the newest events, not packed yet
		self._recent = []
		self._count = 0
		self._packed_bytes = 0
		self._full_scan = None
		self._compact_at = QUEUE_COMPACT_EVENTS
		self._next_memory_check = 0.0

	def __len__(self):
		return self._count

	def __bool__(self):
		return self._count > 0

	@property
	def full_scan_requested(self) -> bool:
		return self._full_scan is not None

	def nbytes(self) -> int:
		'''Roughly how much memory the queued events take.'''
		return self._packed_bytes + len(self._recent) * QUEUED_EVENT_BYTES

	def __iter__(self):
		if self._full_scan is not None:
			yield self._full_scan
			return
		for _, block in self._blocks:
			for fields in marshal.loads(zlib.decompress(block)):
				yield ChangeEvent(*fields)
		yield from self._recent

	def __reversed__(self):
		if self._full_scan is not None:
			yield self._full_scan
			return
		yield from reversed(self._recent)
		for _, block in reversed(self._blocks):
			for fields in reversed(marshal.loads(zlib.decompress(block))):
				yield ChangeEvent(*fields)

	@staticmethod
	def _pack(events) -> tuple:
		# marshal only ever reads back blocks this queue packed in memory, never data from a file or another process
		return len(events), zlib.compress(marshal.dumps([tuple(event) for event in events]), 1)

	def append(self, event:ChangeEvent):
		if self._full_scan is not None:
			# the backuper compares the whole tree for a full scan, which covers this event
			return
		if event.event == 'full_scan':
			self.clear()
			self._full_scan = event
			self._count = 1
			return
		if not self._count:
			self.first_wall_ns = time.time_ns()
		self._recent.append(event)
		self._count += 1
		if len(self._recent) >= QUEUE_BLOCK_EVENTS:
			block = self._pack(self._recent)
			self._blocks.append(block)
			self._packed_bytes += len(block[1])
			self._recent = []
		if self._count >= self._compact_at:
			# compacting holds every distinct path it meets: check memory first, and wait while it would not fit
			if self._count > QUEUE_KEEP_EVENTS and self._give_up_if_memory_short():
				return
			if self._count <= QUEUE_KEEP_EVENTS or self._compaction_fits():
				self.compact()
			else:
				self._compact_at = 2 * self._count
		if self._count > QUEUE_KEEP_EVENTS and time.monotonic() >= self._next_memory_check:
			self._give_up_if_memory_short()

	def _give_up_if_memory_short(self) -> bool:
		'''Replace the queue with one full scan when memory is short, and say whether it did.'''
		self._next_memory_check = time.monotonic() + MEMORY_CHECK_SECONDS
		reason = self._memory_short()
		if reason:
			watcherTeeLogToTl(self.monitor_path,f'{self._count} events queued and {reason}: replacing them with a full scan',error=True)
			self.append(ChangeEvent(time.monotonic(),False,'full_scan',self.monitor_path,None))
		return bool(reason)

	def _compaction_fits(self) -> bool:
		available, _, _ = read_memory_state()
		return available is None or self._count * COMPACTION_EVENT_BYTES <= available * QUEUE_MEMORY_SHARE

	def take(self) -> 'ChangeEventQueue':
		'''Move every queued event into a new queue and empty this one, as the backuper takes its batch.'''
		taken = ChangeEventQueue(self.monitor_path)
		taken._blocks, taken._recent, taken._count = self._blocks, self._recent, self._count
		taken._packed_bytes, taken._full_scan = self._packed_bytes, self._full_scan
		taken.first_wall_ns = self.first_wall_ns
		taken.read_wall_ns = self.read_wall_ns
		taken.pending_move_outs = set(self.pending_move_outs)
		self.clear()
		self.takes += 1
		return taken

	def compact(self):
		'''
		Drop each modify or attrib event whose path's next event is the same kind, unless a later move takes the path
		as its source: the backup conversion keeps only the last of such a run, so the batch converts the same.
		'''
		drop = bytearray(self._count)
		next_touch = {}
		later_move_sources = set()
		index = self._count
		for event in reversed(self):
			index -= 1
			# keyed like change_events_to_backup_entries keys its entries
			path = os.path.abspath(event.path) + ('/' if event.is_dir else '')
			if event.event in ('modify','attrib') and next_touch.get(path) == event.event and path not in later_move_sources:
				drop[index] = 1
				continue
			next_touch[path] = event.event if event.moved_from is None else 'move'
			if event.moved_from is not None:
				source = os.path.abspath(event.moved_from) + ('/' if event.is_dir else '')
				next_touch[source] = 'move'
				later_move_sources.add(source)
		dropped = drop.count(1)
		if dropped:
			# packed again a block at a time, so compacting never holds every event unpacked
			blocks = []
			batch = []
			for event, gone in zip(self, drop):
				if not gone:
					batch.append(event)
					if len(batch) == QUEUE_BLOCK_EVENTS:
						blocks.append(self._pack(batch))
						batch = []
			self._blocks, self._recent = blocks, batch
			self._packed_bytes = sum(len(block) for _, block in blocks)
			self._count -= dropped
		self._compact_at = max(QUEUE_COMPACT_EVENTS, 2 * self._count)

	def _memory_short(self) -> str:
		'''Why memory is too short to keep queueing events, or '' when it is not.'''
		available, total, stall = read_memory_state()
		if stall is not None and stall >= MEMORY_STALL_PERCENT:
			return f'tasks stalled on memory {stall:.0f}% of the last minute'
		if available is not None and total:
			if available < total * MEMORY_LOW_FRACTION:
				return f'only {format_bytes(available,use_1024_bytes=True,to_str=True)}B of memory is available'
			held = self.nbytes()
			if held > (available + held) * QUEUE_MEMORY_SHARE:
				return f'they hold {format_bytes(held,use_1024_bytes=True,to_str=True)}B of {format_bytes(available + held,use_1024_bytes=True,to_str=True)}B available'
		return ''

def append_change_event(to_process:ChangeEventQueue, to_process_lock:threading.Lock, event:ChangeEvent):
	with to_process_lock:
		to_process.append(event)

class SkipList:
	'''A gitignore-style list of paths below a monitored folder that are not backed up.
	Patterns match paths relative to the monitored folder, folders carrying a trailing "/". The monitored folder itself is never skipped.'''
	def __init__(self, monitor_path:str, lines=(), source:str = ''):
		self.monitor_path = monitor_path
		self.source = source
		try:
			self._spec = pathspec.GitIgnoreSpec.from_lines(lines)
		except re.error as error:
			# a pattern pathspec accepts can still compile to a bad regex, such as the reversed range in [z-a]
			raise ValueError(f'Invalid skip pattern: {error}') from error
		# comments and blank lines compile to no pattern, so they never reach the fingerprint
		self.patterns = [p.pattern for p in self._spec.patterns if p.include is not None]
		self.fingerprint = xxhash.xxh64('\n'.join(self.patterns).encode('utf-8')).hexdigest() if self.patterns else ''
		self.location_dependent = any(self._location_dependent(p) for p in self.patterns)

	@classmethod
	def load(cls, monitor_path:str, path:str):
		'''Read a skip list file; OSError and ValueError (bad pattern, bad regex or encoding) propagate.'''
		with open(path, 'r', encoding='utf-8-sig') as f:
			# universal newlines already turned CR and CRLF into LF; splitlines() would also split on form feeds and the like
			return cls(monitor_path, f.read().split('\n'), path)

	@staticmethod
	def _location_dependent(pattern:str) -> bool:
		'''Whether a pattern depends on where an entry sits, not only on its own name.
		>>> [SkipList._location_dependent(p) for p in ['*.tmp','**/cache/','!keep','/top','a/b','!/top','a/**']]
		[False, False, False, True, True, True, True]
		'''
		if pattern.startswith('!'):
			pattern = pattern[1:]
		while pattern.startswith('**/'):
			pattern = pattern[3:]
		if pattern.endswith('/'):
			pattern = pattern[:-1]
		return '/' in pattern

	def __bool__(self) -> bool:
		return bool(self.patterns)

	def skips(self, rel:str) -> bool:
		'''Whether a root-relative path (trailing "/" for folders) is skipped.
		Callers guarantee its parent folder is not skipped, so only the entry itself is checked.'''
		if rel in ('', '/') or not self.patterns:
			return False
		return self._spec.match_file(rel)

	def deciding_pattern(self, rel:str, is_dir:bool) -> 'str | None':
		'''
		The pattern that skips a root-relative path, or the first skipped folder above it, as the walk never goes into a
		skipped folder; None when nothing skips it.
		>>> skip = SkipList('/m', ['build/', '*.tmp', '!keep.tmp', 'cache/', '!cache/keep'])
		>>> [skip.deciding_pattern(rel, is_dir) for rel, is_dir in (('build/x', False), ('cache/keep', False),
		...     ('a/b.tmp', False), ('a/keep.tmp', False), ('build', True), ('build', False), ('', True))]
		['build/', 'cache/', '*.tmp', None, 'build/', None, None]
		'''
		parts = rel.strip('/').split('/') if self.patterns and rel.strip('/') else []
		for depth in range(1, len(parts) + 1):
			entry = '/'.join(parts[:depth]) + ('/' if depth < len(parts) or is_dir else '')
			result = self._spec.check_file(entry)
			if result.include:
				return self._spec.patterns[result.index].pattern
		return None

	def skips_path(self, path:str, is_dir:bool) -> bool:
		'''Like skips() for an absolute path; the root and paths outside it are never skipped.'''
		if not self.patterns:
			return False
		root = self.monitor_path.rstrip('/')
		path = path.rstrip('/')
		if not path.startswith(root + '/'):
			return False
		return self.skips(path[len(root) + 1:] + ('/' if is_dir else ''))

	def folder_rel(self, folder_path:str) -> str:
		'''The root-relative path of a folder with a trailing "/", or "" for the root.'''
		root = self.monitor_path.rstrip('/')
		folder_path = folder_path.rstrip('/')
		if folder_path == root:
			return ''
		return folder_path[len(root) + 1:] + '/'

def skip_list_refused(recorded, current:str, explicit_none:bool) -> bool:
	'''Whether a job's current skip list fingerprint is refused: its recorded one (None when never recorded) was not empty and the current one is, with no explicit "none".
	Dropping a recorded list needs an explicit "none" so a missing or empty file cannot silently back up everything.
	>>> skip_list_refused(None, '', False), skip_list_refused('a', 'a', False), skip_list_refused('a', 'b', False)
	(False, False, False)
	>>> skip_list_refused('a', '', False), skip_list_refused('a', '', True)
	(True, False)
	'''
	return bool(recorded) and current == '' and not explicit_none

class JobStartup:
	'''
	Loads a job's skip list once, after its filesystems are ready, and shares it between the job's two threads.
	The backuper loads it and sets loaded either way; the watcher waits for loaded before adding any watch, and sets
	watching once its watches are in place. The backuper starts the start's full comparison only after both: its matched
	time is taken before it walks, so every change made while it walks must come as an event, which needs the watches.
	'''
	def __init__(self, job_name:str, monitor_path:str, skip_list_path:str = None, explicit_none:bool = False):
		self.job_name = job_name
		self.monitor_path = monitor_path
		self.skip_list_path = skip_list_path
		self.explicit_none = explicit_none
		self.skip_list = None
		self.failed = False
		# once load failed: why, and whether only a config change can fix it (so the job is not retried)
		self.failure_reason = None
		self.permanent = False
		self.loaded = threading.Event()
		self.watching = threading.Event()

	def load(self, recorded_fingerprint) -> bool:
		'''
		Load the list and compare it with the vault's recorded fingerprint; False when the job must not run: the list
		cannot be loaded, or it would drop the patterns the vault was backed up with (skip_list_refused()).
		Every start compares the whole tree, so a list changed otherwise needs nothing more.
		'''
		ok = False
		try:
			try:
				if self.skip_list_path is None:
					skip_list = SkipList(self.monitor_path)
				else:
					skip_list = SkipList.load(self.monitor_path, self.skip_list_path)
			except (OSError, ValueError) as e:
				# a missing or unreadable file may be on a disk still on its way; an undecodable file or a bad pattern
				# (ValueError, UnicodeDecodeError among them) needs a config change
				self.permanent = isinstance(e, ValueError)
				self.failure_reason = f'cannot load skip list file {self.skip_list_path}: {e}'
				backuperTeeLogToTl(self.job_name,f'Cannot load skip list file {self.skip_list_path} for job {self.job_name}: {e}. Not backing up this job',error=True)
				return False
			if skip_list_refused(recorded_fingerprint, skip_list.fingerprint, self.explicit_none):
				reason = f'{self.skip_list_path} has no patterns' if self.skip_list_path is not None else 'its Skip List File names no file'
				self.permanent = True
				self.failure_reason = f'backed up with skip patterns, but {reason}: set its Skip List File to none to back up everything'
				backuperTeeLogToTl(self.job_name,f'Job {self.job_name} was backed up with skip patterns, but {reason}. Not backing up this job: set its Skip List File to none to back up everything',error=True)
				return False
			self.skip_list = skip_list
			if self.skip_list_path is not None:
				source = self.skip_list_path
			else:
				source = 'Skip List File none' if self.explicit_none else 'no Skip List File'
			backuperTeeLogToTl(self.job_name,f'Skip list: {len(skip_list.patterns)} patterns from {source}',ok=True)
			ok = True
			return True
		except Exception as e:
			# without a JobControl the backuper stops every job on an error it catches, so anything else fails only this
			# one here; it is not permanent, as nothing says a config change would fix it
			import traceback
			self.failure_reason = f'unexpected error loading skip list file {self.skip_list_path}: {type(e).__name__}: {e}'
			backuperTeeLogToTl(self.job_name,f'Unexpected error loading skip list file {self.skip_list_path} for job {self.job_name}. Not backing up this job\n{traceback.format_exc()}',error=True)
			return False
		finally:
			# the watcher reads failed once loaded is set, so an unexpected error counts as a failure too
			self.failed = not ok
			self.loaded.set()

class JobFailure(Exception):
	'''Why a job cannot go on. Permanent failures need a config change, so the job is not retried.'''
	def __init__(self, reason:str, permanent:bool = False):
		super().__init__(reason)
		self.reason = reason
		self.permanent = permanent

class VaultScanError(JobFailure):
	'''
	The job vault cannot be read whole, or holds what its scan cannot be certain of (read_job_vault()): nothing was
	deleted, and the job's attempt fails with its FAILED marker, so no backup prunes or writes on a partial view. The
	next attempt reads the vault again.
	'''

class PoolNotReady(JobFailure):
	'''
	A disk of a mergerfs pool a step works on is missing, or was mounted again or left the pool during the step
	(PoolGuard): its reason is pool_problem()'s text. Never permanent: the next attempt waits for a missing disk, and
	for one that left the pool (left, the (pool, branch) of each: JobControl.left_reason()), which no wait sees, as it is
	still mounted; it begins with the pool as it is then.
	'''
	def __init__(self, reason:str, left:tuple = ()):
		super().__init__(reason, permanent=False)
		self.left = tuple(left)

class JobControl:
	'''
	One job's state across its attempts, shared by its watcher and backuper.
	The threads report a failure here instead of clearing GREEN_LIGHT, so only this job stops; the first failure of an
	attempt is the one kept. committed is set once the attempt has committed a backup.
	'''
	def __init__(self, job_name:str, shown_name:str = None):
		self.job_name = job_name
		# what the job's marker lines call it: row-<n> for a job whose cleaned name is empty, which log alerts accept
		self.shown_name = job_name if shown_name is None else shown_name
		self.running = threading.Event()
		self.failure = None
		self.committed = threading.Event()
		self._lock = threading.Lock()
		self.last_success = None
		self._state = 'starting'
		self._detail = ''
		self._since = time.time()
		self._retry_at = None
		self._failures = 0
		# (pool, branch) of each disk a failed attempt found taken out of its pool's list while still mounted (PoolNotReady.left): no wait
		# sees it, and an attempt that went on would act on a view of the pool that hides what it holds, so the next attempt waits for it to be
		# listed again (left_reason()). In process: a restart forgets it, which is how a disk taken out for good is let go
		self.left = set()
		# the waits for a disk now going on, oldest first, as [token, path, what, started]
		self._waits = []
		# the status records, taken in order under _lock and written outside it, one at a time ( _write() )
		self._writing = threading.Lock()
		self._published = 0
		self._written = 0

	def start_attempt(self):
		with self._lock:
			self.failure = None
			self.committed.clear()
			self.running.set()

	def fail(self, reason:str, permanent:bool = False, left:tuple = ()):
		'''Fail the attempt with reason (the first of an attempt is the one kept). left, PoolNotReady.left, is remembered whichever failure is kept.'''
		with self._lock:
			self.left.update(left)
			if self.failure is None:
				self.failure = JobFailure(reason, permanent)
			self.running.clear()

	def left_reason(self, path:str, mount_table:list = None) -> 'str | None':
		'''
		Why a wait for path goes on for the disks a failed attempt saw leave the pool holding path (left): None when none of them is
		out still, else the text of the wait. Each is out while the pool does not list it (its branch list read now, with no mount
		table read when nothing is remembered); one listed again is forgotten. A mount table or a branch list that cannot be read now
		is the wait's reason, as it is the pool's own (pool_state()): the wait goes on, not ends with a disk possibly still out. None
		too when path is on no pool now. mount_table, when given, is the one the wait looked at.
		'''
		with self._lock:
			remembered = set(self.left)
		if not remembered:
			return None
		try:
			table = read_mount_table() if mount_table is None else mount_table
		except OSError as e:
			return mount_table_unreadable(e)
		pool = mergerfs_mount(table, path)
		if pool is None:
			return None
		try:
			listed = {os.path.realpath(branch) for branch in read_pool_branches(pool)}
		except OSError as e:
			return f'the disks of pool {pool} cannot be listed: {e.strerror or e}'
		back = {(held, branch) for held, branch in remembered if held == pool and branch in listed}
		if back:
			with self._lock:
				self.left -= back
		out = sorted(branch for held, branch in remembered if held == pool and branch not in listed)
		if not out:
			return None
		many = len(out) > 1
		return (f'{"disks" if many else "disk"} {", ".join(out)} left pool {pool} during the last attempt: waiting for {"them" if many else "it"} '
			'to be listed again (restart reverberator if it was taken out for good)')

	def should_run(self) -> bool:
		return GREEN_LIGHT.is_set() and self.running.is_set()

	def mark_committed(self):
		self.committed.set()
		with self._lock:
			self.last_success = time.time()
			record = self._publish()
		self._write(record)

	def set_state(self, state:str, detail:str = '', retry_at:float = None, failures:int = 0):
		'''Record the job's state (starting, running, retrying or stopped) and publish it; a wait going on shows over it.'''
		with self._lock:
			self._state, self._detail, self._since = state, detail, time.time()
			self._retry_at, self._failures = retry_at, failures
			record = self._publish()
		self._write(record)

	def begin_wait(self, path:'str | None', what:str) -> object:
		'''Note the job waiting for path (None for a wait on no path, shown as what alone), and return the token update_wait, alerts and end_wait take.'''
		token = object()
		with self._lock:
			self._waits.append([token, path, what, time.time()])
			record = self._publish()
		self._write(record)
		return token

	def alerts(self, token) -> bool:
		'''
		Whether the wait of token is the one to alert for its path: no older wait of the job is for that path, so two
		threads waiting for one path (the watcher and the backuper) log one marker.
		'''
		with self._lock:
			index = next(i for i, wait in enumerate(self._waits) if wait[0] is token)
			path = self._waits[index][1]
			return not any(wait[1] == path for wait in self._waits[:index])

	def update_wait(self, token, what:str):
		'''Say what the wait of token waits for now, publishing it when that changed; the wait keeps its start.'''
		with self._lock:
			wait = next((wait for wait in self._waits if wait[0] is token), None)
			if wait is None or wait[2] == what:
				return
			wait[2] = what
			record = self._publish()
		self._write(record)

	def end_wait(self, token):
		with self._lock:
			self._waits = [wait for wait in self._waits if wait[0] is not token]
			record = self._publish()
		self._write(record)

	def _publish(self) -> tuple:
		'''
		The record for the status board, as (its number in the order taken, the record). The caller holds the lock and
		hands it to _write() once it has let go of it, so a status folder that stalls holds up no thread that only takes
		the lock, such as fail() or should_run().
		'''
		state, detail, since = self._state, self._detail, self._since
		if self._waits:
			path, what = self._waits[0][1:3]
			state, detail, since = 'waiting', what if path is None else f'{path}: {what}', self._waits[0][3]
		self._published += 1
		return self._published, {'job': self.job_name, 'state': state, 'detail': detail, 'since': since,
			'retry_at': self._retry_at, 'failures': self._failures, 'last_success': self.last_success, 'updated': time.time()}

	def _write(self, published:tuple):
		'''Write a record _publish() took to the status board, unless one taken after it is written already.'''
		board = STATUS_BOARD
		# the jobs whose name cleaned up to nothing would all write job-.json: status shows them from the rule file
		if board is None or self.job_name == '':
			return
		number, record = published
		with self._writing:
			if number > self._written:
				self._written = number
				board.write_job(self.job_name, record)

DEFAULT_STATE_DIR = '/run/reverberator'

def state_dir_path(override:str = None) -> str:
	'''
	The folder the daemon publishes its status in: override, else $REVERB_STATE_DIR, else DEFAULT_STATE_DIR.
	>>> state_dir_path('/x')
	'/x'
	'''
	return override or os.environ.get('REVERB_STATE_DIR') or DEFAULT_STATE_DIR

def process_start_ticks(pid:int) -> 'int | None':
	'''
	When process pid started, in clock ticks after boot (field 22 of its /proc stat), or None when unreadable.
	With the pid it tells a running daemon from a stale file whose pid another process took.
	>>> process_start_ticks(os.getpid()) > 0
	True
	'''
	try:
		with open(f'/proc/{pid}/stat', 'rb') as f:
			text = f.read().decode('utf-8', 'replace')
		# the command name in the first fields can hold spaces and brackets, so count from the last )
		return int(text[text.rindex(')') + 1:].split()[19])
	except (OSError, ValueError, IndexError):
		return None

class StatusBoard:
	'''
	The daemon's status files in state_dir: daemon.json for the daemon and job-<name>.json for each job, for the status
	command. A write never raises: the first error is logged and the rest are not, as a status must not stop a backup.
	'''
	def __init__(self, state_dir:str, rule_path:str):
		self.state_dir = state_dir
		# the jobs' threads write at the same time, and only one of them logs the first error
		self._failed_lock = threading.Lock()
		self._failed = False
		self._write('daemon.json', {'pid': os.getpid(), 'start_ticks': process_start_ticks(os.getpid()), 'version': __version__,
			'started_at': time.time(), 'rule_path': rule_path})

	def write_job(self, job_name:str, record:dict):
		self._write(f'job-{job_name}.json', record)

	def _write(self, name:str, record:dict):
		temp = None
		try:
			os.makedirs(self.state_dir, exist_ok=True)
			fd, temp = tempfile.mkstemp(prefix='.tmp-', dir=self.state_dir)
			with os.fdopen(fd, 'w', encoding='utf-8') as f:
				json.dump(record, f)
			os.chmod(temp, 0o644)
			os.replace(temp, os.path.join(self.state_dir, name))
			temp = None
		except (OSError, ValueError, TypeError) as e:
			with self._failed_lock:
				first, self._failed = not self._failed, True
			if first:
				tl.teeerror(log_text(f'Cannot write status files in {self.state_dir}: {e}'))
		finally:
			if temp is not None:
				with contextlib.suppress(OSError):
					os.remove(temp)

STATUS_BOARD = None

# re-entrant: the SIGTERM handler logs from the main thread, which may be mid-line
LOG_LOCK = threading.RLock()

class LockedLogger:
	'''
	A Tee_Logger whose every call runs holding LOG_LOCK, so each logged line reaches the output whole.

	Tee_Logger prints a line's text and its line break as two writes; a marker another thread logs
	between them lands mid-line, where the log alerts never see it.
	A missing method raises AttributeError, so getattr(tl, name, fallback) still falls back.
	This wrapper is one more stack frame, so a caller depth of 0 or more is passed on one deeper.
	'''
	def __init__(self, wrapped):
		self.wrapped = wrapped
		# method name -> {parameter name: its position among the positional arguments or None}, for the two
		# parameters the wrapper acts on
		self._params = {}

	def __getattr__(self, name):
		if name in ('wrapped', '_params'):
			# not set yet, as on a copy: no loop through self.wrapped
			raise AttributeError(name)
		value = getattr(self.wrapped, name)
		if not callable(value):
			return value
		# a partial adds no stack frame of its own: _call is the one frame between caller and logger
		return functools.partial(self._call, name, value)

	def _positions(self, name, method):
		if name not in self._params:
			try:
				params = list(inspect.signature(method).parameters.values())
			except (TypeError, ValueError):
				params = []
			found = {}
			for position, param in enumerate(params):
				if param.name in ('callerStackDepth', 'msg'):
					found[param.name] = position if param.kind in (param.POSITIONAL_ONLY, param.POSITIONAL_OR_KEYWORD) else None
			self._params[name] = found
		return self._params[name]

	def _call(self, name, method, /, *args, **kwargs):
		positions = self._positions(name, method)
		if 'callerStackDepth' in positions:
			position = positions['callerStackDepth']
			if position is not None and position < len(args):
				args = args[:position] + (self._one_deeper(args[position]),) + args[position + 1:]
			else:
				kwargs['callerStackDepth'] = self._one_deeper(kwargs.get('callerStackDepth', ...))
		if 'msg' in positions:
			position = positions['msg']
			if position is not None and position < len(args):
				if isinstance(args[position], str):
					args = args[:position] + (self._cut_lines(args[position]),) + args[position + 1:]
			elif isinstance(kwargs.get('msg'), str):
				kwargs['msg'] = self._cut_lines(kwargs['msg'])
		with LOG_LOCK:
			return method(*args, **kwargs)

	@staticmethod
	def _cut_lines(text):
		# as cut_line's own check: no line of it can be over the limit
		if len(text) * 4 <= LOG_LINE_LIMIT:
			return text
		return '\n'.join(cut_line(line) for line in text.split('\n'))

	def _one_deeper(self, depth):
		# a negative depth would make Tee_Logger name this wrapper as the caller: every logger that writes a log file
		# passes an explicit depth (run_daemon's uses 4)
		if depth is ...:
			depth = getattr(self.wrapped, 'callerStackDepth', -1)
		# a negative depth is Tee_Logger's "find the caller" default
		return depth + 1 if isinstance(depth, int) and depth >= 0 else depth

# how long a write to stdout or stderr waits for LOG_LOCK before it writes without it
WHOLE_LINE_WAIT_SECONDS = 5
# how long it waits instead after its thread's last wait timed out
WHOLE_LINE_RETRY_SECONDS = 0.1
# gave_up: this thread's last wait for LOG_LOCK timed out, on either stream, so a thread that gave up on stdout does not
# wait the full time again on stderr
WHOLE_LINE_LOCAL = threading.local()

class WholeLineStream:
	'''
	A text stream that holds each thread's text until its line ends, then writes the whole line at once, holding LOG_LOCK
	(or, past WHOLE_LINE_WAIT_SECONDS, without it: see _log_lock).

	Other code in the daemon (multiCMD, TSVZ, Tee_Logger's own threads, a thread's traceback) writes a line to
	stdout or stderr in pieces; a marker written between the pieces would sit mid-line, where the log alerts never
	see it.
	A held part is written as a line of its own when it outgrows twice LOG_LINE_LIMIT characters (tl's own longest line,
	a cut line plus its level tag or colour codes, is longer than the limit), when the next line is written after its
	thread has ended, when its thread dies with an uncaught exception, or by write_held() at exit, so no text is dropped. flush() does not write
	held parts: that would put a part mid-line.
	Every other attribute (fileno, isatty, encoding, buffer, ...) is the wrapped stream's.
	'''
	def __init__(self, stream):
		self.stream = stream
		# thread -> the part of a line it has written without its line break; an entry exists only while it holds one
		self._held = {}

	def __getattr__(self, name):
		if name in ('stream', '_held'):
			# not set yet, as on a copy: no loop through self.stream
			raise AttributeError(name)
		return getattr(self.stream, name)

	@contextlib.contextmanager
	def _log_lock(self):
		# the caller may hold a library lock (a logging handler's, say) that a LOG_LOCK holder is waiting for: after a
		# while the write goes ahead without LOG_LOCK, as a hang would silence every marker. The cost: this thread's
		# lines stay whole, but until it gets the lock again they are not ordered against other threads' writes.
		# A thread that holds LOG_LOCK already (LockedLogger printing, the SIGTERM handler) gets it at once.
		# A thread whose wait timed out waits only WHOLE_LINE_RETRY_SECONDS until it gets the lock again: the many
		# writes of a traceback it prints cost one long wait, not one each, while a lock held by an ordinary log call
		# is still waited for.
		# accepted: a signal handler that raises (the second signal's exit) right after the acquire, before the try,
		# leaves LOG_LOCK owned; that window is microseconds and on the force-exit path
		locked = LOG_LOCK.acquire(timeout=WHOLE_LINE_RETRY_SECONDS if getattr(WHOLE_LINE_LOCAL, 'gave_up', False) else WHOLE_LINE_WAIT_SECONDS)
		WHOLE_LINE_LOCAL.gave_up = not locked
		try:
			yield
		finally:
			if locked:
				LOG_LOCK.release()

	def write(self, text:str) -> int:
		if not isinstance(text, str):
			raise TypeError(f'write() argument must be str, not {type(text).__name__}')
		with self._log_lock():
			thread = threading.current_thread()
			# taken out first: a part being written is not held again if the stream raises
			joined = self._held.pop(thread, '') + text
			end = joined.rfind('\n') + 1
			out, rest = joined[:end], joined[end:]
			if len(rest) > 2 * LOG_LINE_LIMIT:
				# a writer that never ends its line: memory stays bounded. The cap is twice the limit because tl's own
				# longest line (a cut line and its tag or colour codes) is over the limit, and print writes its line
				# break as a separate write: a part cut earlier would leave that break as an empty record
				out, rest = joined + '\n', ''
			try:
				if out:
					if self._held:
						# parts of other threads: those that ended are written ahead, as lines of their own
						self._write_parts([part for other in list(self._held) if not other.is_alive() and (part := self._held.pop(other, None))])
					self.stream.write(out)
					self.stream.flush()
			finally:
				if rest:
					# after a write on this thread that came in while this one wrote (a signal handler's, say): this
					# text was written before that one's
					self._held[thread] = rest + self._held.pop(thread, '')
		return len(text)

	def writelines(self, lines):
		for line in lines:
			self.write(line)

	def flush(self):
		# no LOG_LOCK: it writes no held text, so it has no line to keep whole
		self.stream.flush()

	def write_held(self):
		'''Write every thread's held part as a line of its own, as at exit.'''
		with self._log_lock():
			self._write_parts([part for thread in list(self._held) if (part := self._held.pop(thread, None))])
			self.stream.flush()

	def write_held_of_this_thread(self):
		'''Write the calling thread's held part, if any, as a line of its own.'''
		with self._log_lock():
			if part := self._held.pop(threading.current_thread(), None):
				self._write_parts([part])
				self.stream.flush()

	def _write_parts(self, parts):
		for part in parts:
			try:
				self.stream.write(part + '\n')
			except (OSError, ValueError):
				# one the stream cannot take (a character it cannot encode, say) is skipped, not the rest
				pass

def install_daemon_output():
	'''Make the daemon's stdout and stderr WholeLineStreams that write their held parts at exit, and set threading.excepthook to log_thread_exception; a repeated call changes nothing.'''
	for name in ('stdout', 'stderr'):
		stream = getattr(sys, name)
		if stream is not None and not isinstance(stream, WholeLineStream):
			wrapped = WholeLineStream(stream)
			setattr(sys, name, wrapped)
			atexit.register(wrapped.write_held)
	threading.excepthook = log_thread_exception

def log_thread_exception(args) -> None:
	'''
	threading.excepthook: log a thread's uncaught exception through tl at error level, escaped and whole.

	The thread's unfinished stdout or stderr text is written as a line of its own first, so it is not glued to the
	traceback. When logging fails the escaped text goes to the log file, then to stderr; Python's own hook runs only when
	the text cannot be built, so no fallback writes unescaped text.
	'''
	if args.exc_type is SystemExit:
		return
	try:
		import traceback
		name = args.thread.name if args.thread is not None else '?'
		text = log_text(f'Uncaught exception in thread {name}:\n' + ''.join(traceback.format_exception(args.exc_type, args.exc_value, args.exc_traceback)).rstrip('\n'))
	except Exception:
		threading.__excepthook__(args)
		return
	for stream in (sys.stdout, sys.stderr):
		if isinstance(stream, WholeLineStream):
			with contextlib.suppress(Exception):
				stream.write_held_of_this_thread()
	try:
		tl.teeerror(text)
		return
	except Exception:
		pass
	try:
		tl.error(text)
	except Exception:
		pass
	try:
		sys.stderr.write(text + '\n')
	except Exception:
		pass

def job_log(job_name:str, text:str) -> str:
	'''Log a job's marker line at error level, where log alerts look for it, and return it.'''
	line = cut_line(shown(f'reverberator job {job_name} {text}'))
	tl.teeerror(line)
	return line

def daemon_error_log(reason:str) -> str:
	'''Log the marker line for the daemon exiting on an error at error level, and return it.'''
	line = cut_line(shown(f'reverberator EXITING with error: {reason}'))
	tl.teeerror(line)
	return line

class NamelessJobName(str):
	'''The cleaned job name '' of a rule whose name has nothing left after cleanup; raw is the name as written.'''
	def __new__(cls, raw:str):
		self = super().__new__(cls, '')
		self.raw = raw
		return self

def raw_job_name(rule) -> str:
	'''The name a rule is called in messages: the job name, or the name as written when it cleaned up to nothing.'''
	return getattr(rule.job_name, 'raw', rule.job_name)

def nameless_reason(rule_path:str, raw:str = None) -> str:
	'''Why a job whose name cleaned up to nothing is stopped; raw, when given, is the name as written.'''
	return f"its name{'' if raw is None else f' {raw!r}'} has no letters, digits, '-' or '_' left after cleanup; rename it in {rule_path}"

def nameless_start(rule_path:str, rule):
	'''The start function of a nameless row's supervisor: it fails the job at once, naming this rule's own name. The rule is bound here, so a later row cannot change what it quotes.'''
	raw = raw_job_name(rule)
	def start(job:JobControl, attempt:int) -> list:
		job.fail(nameless_reason(rule_path, raw), permanent=True)
		return []
	return start

# the last three columns are optional: 12 positional cells still make a rule
ReverbRule = namedtuple('ReverbRule', REVERB_RULE_HEADER, defaults=('', '', ''))
VaultEntry = namedtuple('VaultEntry', VAULT_ENTRY_HEADER)
# tree: on design R, the folder of a cut batch's tree, which the next attempt finishes (read_job_vault_r()); None with none.
# recorded: what that batch recorded in the previous version before it changed the tree (real folders ending with /, files and links),
# of which the roll-forward copies again each that is a regular file in the monitored tree now (prepare_roll_forward())
VaultInfo = namedtuple('VaultInfo', VAULT_INFO_HEADER, defaults=[None, ()])
ManifestRecord = namedtuple('ManifestRecord', MANIFEST_RECORD_HEADER)
# the mode of a folder row whose own metadata copy failed ( VaultManifest.mark_meta_retry() ): no entry has it, so the next comparison
# that meets the folder finds an attrib ( compare_monitor_entry(), the one reader of a row's mode that compares it ), and the replay
# copies all of its metadata again. A release that knows no mark reads it the same way, as a mode that differs
META_RETRY_MODE = -1
# a copy queued on an executor, which finish_copies() puts in place
PendingCopy = namedtuple('PendingCopy', ['task', 'source_path', 'temp_path', 'dest_path'])

# by defualt, set the max backup threads to 2* the number of cores
BACKUP_SEMAPHORE = threading.Semaphore(2*os.cpu_count())

DEFAULT_SNAPSHOT_DELAY = 60
DEFAULT_MAX_DELAY = 86400
DEFAULT_KEEP_ONE_COMPLETE_BACKUP = True
DEFAULT_ONLY_SYNC_ATTRIBUTES = True
DEFAULT_KEEP_N_VERSIONS = 0
DEFAULT_BACKUP_SIZE_LIMIT = '5%'
# parse_duration's units, in seconds
DURATION_UNITS = {unit:seconds for seconds, units in ((604800, 'w week weeks'), (86400, 'd day days'), (3600, 'h hr hrs hour hours'),
	(60, 'm min mins minute minutes'), (1, 's sec secs second seconds')) for unit in units.split()}

DEFAULT_POLL_WAIT_SECONDS = 3.0
POLL_WAIT_SECONDS = DEFAULT_POLL_WAIT_SECONDS

def apply_poll_wait_from_env():
	'''Set POLL_WAIT_SECONDS from REVERB_POLL_WAIT_SECONDS. Invalid/missing → 3.0.'''
	global POLL_WAIT_SECONDS
	raw = os.environ.get('REVERB_POLL_WAIT_SECONDS')
	if raw is None or not str(raw).strip():
		POLL_WAIT_SECONDS = DEFAULT_POLL_WAIT_SECONDS
		return POLL_WAIT_SECONDS
	try:
		POLL_WAIT_SECONDS = float(raw)
	except (TypeError, ValueError):
		POLL_WAIT_SECONDS = DEFAULT_POLL_WAIT_SECONDS
	return POLL_WAIT_SECONDS

apply_poll_wait_from_env()

MOVE_PAIR_TIMEOUT_SECONDS = 30

# a failed job waits JOB_RETRY_FIRST_SECONDS before its next attempt, twice as long after each failure in a row up to
# JOB_RETRY_MAX_SECONDS, and starts over once an attempt ran JOB_RETRY_RESET_SECONDS before failing
DEFAULT_JOB_RETRY_FIRST_SECONDS = 60
DEFAULT_JOB_RETRY_MAX_SECONDS = 3600
JOB_RETRY_FIRST_SECONDS = DEFAULT_JOB_RETRY_FIRST_SECONDS
JOB_RETRY_MAX_SECONDS = DEFAULT_JOB_RETRY_MAX_SECONDS
JOB_RETRY_RESET_SECONDS = 3600
# a job waiting for a disk or path logs nothing for DISK_WAIT_GRACE_SECONDS, then an alert every DISK_WAIT_REPEAT_SECONDS
DEFAULT_DISK_WAIT_GRACE_SECONDS = 900
DISK_WAIT_GRACE_SECONDS = DEFAULT_DISK_WAIT_GRACE_SECONDS
DISK_WAIT_REPEAT_SECONDS = 3600
# the filesystem signature monitor re-checks a pair that failed this often, as a re-created path changes no mount
FS_RECHECK_SECONDS = 60
# the exit status when every job is stopped, or the rule file is missing or holds no job: only a rule or skip list fix
# helps, so systemd is told not to restart
EXIT_ALL_STOPPED = 3
# the exit statuses of the status, history and restore commands: what was asked could not be done, or was asked wrongly
EXIT_COMMAND_FAILED = 1
EXIT_USAGE = 2

def env_seconds(name:str, default:float) -> float:
	'''Seconds from the environment variable name. Missing, unparsable, not above 0 or infinite → default.'''
	try:
		value = float(os.environ[name])
	except (KeyError, ValueError):
		return default
	return value if 0 < value < float('inf') else default

def apply_job_timing_from_env():
	'''
	Set the job retry timing from REVERB_JOB_RETRY_FIRST_SECONDS and REVERB_JOB_RETRY_MAX_SECONDS, and the disk wait's
	grace period before its first alert from REVERB_DISK_WAIT_GRACE_SECONDS. Invalid/missing → the defaults.
	'''
	global JOB_RETRY_FIRST_SECONDS
	global JOB_RETRY_MAX_SECONDS
	global DISK_WAIT_GRACE_SECONDS
	JOB_RETRY_FIRST_SECONDS = env_seconds('REVERB_JOB_RETRY_FIRST_SECONDS', DEFAULT_JOB_RETRY_FIRST_SECONDS)
	JOB_RETRY_MAX_SECONDS = env_seconds('REVERB_JOB_RETRY_MAX_SECONDS', DEFAULT_JOB_RETRY_MAX_SECONDS)
	DISK_WAIT_GRACE_SECONDS = env_seconds('REVERB_DISK_WAIT_GRACE_SECONDS', DEFAULT_DISK_WAIT_GRACE_SECONDS)

apply_job_timing_from_env()

def job_retry_delay(failures:int) -> float:
	'''
	Seconds before the next attempt of a job that failed this many attempts in a row.

	Examples:
		>>> [job_retry_delay(n) for n in (1, 2, 3, 7, 8)] == [60, 120, 240, 3600, 3600]
		True
	'''
	# the exponent stops growing long after the cap is reached, so months of failures cannot overflow a float
	return min(JOB_RETRY_FIRST_SECONDS * 2 ** min(failures - 1, 64), JOB_RETRY_MAX_SECONDS)

MOUNTINFO_PATH = '/proc/self/mountinfo'
# the mounts the admin means to have: a vault under one of them is on its disk only while it is mounted
FSTAB_PATH = '/etc/fstab'
# a mergerfs pool lists its branches (its disks) in an xattr of the control file at its root
MERGERFS_FSTYPE = b'fuse.mergerfs'
MERGERFS_CONTROL_FILE = '.mergerfs'
MERGERFS_BRANCHES_XATTR = 'user.mergerfs.srcmounts'
MERGERFS_FORGET_XATTR = 'user.mergerfs.cmd.invalidate-all-nodes'
# how often a PoolGuard's poll() checks the pools while a step writes into a version
POOL_CHECK_SECONDS = 1.0


COOKIE_DICT_MAX_SIZE = 16384
# queued change events are kept zlib compressed in blocks of this many, about 15 bytes an event instead of about 210
QUEUE_BLOCK_EVENTS = 4096
QUEUED_EVENT_BYTES = 210
# compacting holds about this much per queued event at most
COMPACTION_EVENT_BYTES = 250
# a queue this long drops the events the backup conversion would skip, and again each time it doubles
QUEUE_COMPACT_EVENTS = 16384
# a queue longer than this becomes one full scan when memory runs short: tasks stall on memory for MEMORY_STALL_PERCENT
# of the last minute, less than MEMORY_LOW_FRACTION of the memory (or of a cgroup limit) is available, or the queue
# would hold more than QUEUE_MEMORY_SHARE of the memory available to it. it reads the memory state every MEMORY_CHECK_SECONDS
QUEUE_KEEP_EVENTS = 65536
MEMORY_STALL_PERCENT = 10.0
MEMORY_LOW_FRACTION = 0.05
QUEUE_MEMORY_SHARE = 0.25
MEMORY_CHECK_SECONDS = 30
# wds: for a folder, the watches at or below it when it moved away, so they can go if its move never pairs
COOKIE_VALUE = namedtuple('COOKIE_VALUE',['wd','path','isDir','wds'],defaults=((),))

GREEN_LIGHT = threading.Event()
GREEN_LIGHT.set()

def wait_for_path(job:JobControl, flag:threading.Event, path:str, what:str, clock = time.monotonic, create:bool = False, table:list = None) -> bool:
	'''
	Wait until the disk holding path is there, flag is set and path is a directory. Returns False when the job (with
	job None, GREEN_LIGHT) says stop. The disk is checked live on every poll, as the flag can lag behind it, and the
	wait's reason is its problem while there is one, else what. Every wait, a monitored path's as well as the vault's,
	needs the disk holding path there (vault_disk_problem()): no fstab mount at or above path unmounted, fstab read (only
	its absence names nothing), no disk of a mergerfs pool holding it missing, and no disk a failed attempt of the job saw
	taken out of that pool's list listed again yet (JobControl.left_reason()). flag None: no signature flag, the wait
	ends once the disk is there and path is a folder. create: once the disk is there and nothing is at path, it is made
	(os.makedirs), so never under a bare mount point; a path that cannot be made raises JobFailure.
	Logs nothing for DISK_WAIT_GRACE_SECONDS, then an alert, repeated every DISK_WAIT_REPEAT_SECONDS, and once the wait
	it alerted for ends, one line saying the job goes on. Of the job's waits for one path, only the oldest alerts
	(JobControl.alerts).
	table, a one-item list a batch's waits share: the first poll looks at the Look it holds (the mount table and the fstab
	points read with it), or reads both and puts their Look there when it is empty, and every later poll reads both live
	and puts them there, so once the wait returns it holds the look the wait saw last, with no wait after it. Only a look
	whose two reads succeeded goes in it; a read that failed is the poll's reason.
	'''
	running = GREEN_LIGHT.is_set if job is None else job.should_run
	started = clock()
	next_alert = started + DISK_WAIT_GRACE_SECONDS
	token = None
	alerted = False
	polled = False
	try:
		while running():
			if table is None:
				reason = vault_disk_problem(path)
			else:
				reason = None
				if polled or not table:
					table.clear()
					try:
						mount_table = read_mount_table()
					except OSError as e:
						reason = mount_table_unreadable(e)
					else:
						try:
							table.append(Look(mount_table, fstab_mount_points(mount_table)))
						except OSError as e:
							reason = fstab_unreadable(e)
				if reason is None:
					reason = vault_disk_problem(path, table[0].mount_table, table[0].fstab)
			if reason is None and job is not None:
				reason = job.left_reason(path, table[0].mount_table if table else None)
			polled = True
			if reason is None and create and not os.path.lexists(path):
				try:
					os.makedirs(path, exist_ok=True)
				except OSError as e:
					raise JobFailure(f'vault path {path} does not exist and cannot be created: {e}')
			if reason is None:
				if (flag is None or flag.is_set()) and os.path.isdir(path):
					if alerted:
						tl.teeok(cut_line(shown(f'reverberator job {job.job_name} goes on: {path} is ready again after {int((clock() - started) // 60)} min')))
					return True
				# a file (anything not a folder) at path is not waited out by the flag: say what it is
				reason = f'{path} is not a folder' if os.path.lexists(path) and not os.path.isdir(path) else what
			if job is not None:
				if token is None:
					token = job.begin_wait(path, reason)
				else:
					job.update_wait(token, reason)
				# right after the poll, with its reason: once an older wait for path ends, this one only alerts when the
				# path is still not ready
				now = clock()
				if now >= next_alert and job.alerts(token):
					job_log(job.job_name, f'FAILED: waiting {int((now - started) // 60)} min for {path}: {reason}')
					alerted = True
					next_alert = now + DISK_WAIT_REPEAT_SECONDS
			if flag is None or flag.is_set():
				# no flag, or the flag is set while the wait goes on: the path is not a folder yet, an fstab mount at or
				# above it is not mounted, or a disk of its pool is out, so the flag cannot end the wait
				time.sleep(POLL_WAIT_SECONDS)
			else:
				flag.wait(POLL_WAIT_SECONDS)
		return False
	finally:
		if token is not None:
			job.end_wait(token)

WATCH_RESULT_OK = 'ok'
WATCH_RESULT_INIT_FAILED = 'init_failed'
WATCH_RESULT_SELF_DESTRUCT = 'self_destruct'
# an event queue overflow: nothing tells what the lost events did to the watches, so watcher() watches the tree afresh
WATCH_RESULT_OVERFLOW = 'overflow'

WATCHER_LOG_PREFIX = '👀'
BACKUPER_LOG_PREFIX = '📥'

HASH_SIZE = 1<<16
# threads per job comparing entries in delta generation: the vault disks serve many lookups at once
COMPARE_THREADS = 32
# how long before its first event a batch's changes may date, for the ctimes the verification of the batch reads its
# extended attributes by ( ctime_bound() ): the watcher times an event when it reads it, after the change, a ctime comes
# from a coarser clock, and chrony has stepped the wall clock by 1-2 s right after boot. a full comparison takes it off
# its version's time too ( full_comparison_since() )
VERIFY_CTIME_MARGIN_SECONDS = 10
# vault folders known to be real, kept so the many links through one folder look at it once
# goes with the 0.54 reader
REAL_VAULT_FOLDERS_KEPT = 16384
# manifest rows written or read per statement: enough to amortise sqlite calls, little to hold
MANIFEST_BATCH_SIZE = 10000
# a copy is written under a name of its own with this suffix, in its destination's folder, until it succeeded
PARTIAL_COPY_SUFFIX = '.reverberator-partial'
# the length of the vault's secret for the names pruning links copies under (vault_prune_salt())
# goes with the 0.54 reader
PRUNE_SALT_BYTES = 16
# how long a failed backup waits for its stopped copies before it gives up on them
COPY_STOP_WAIT_SECONDS = 60
# a stopping daemon waits less: a stopped command is killed within about a second ( multiCMD sends SIGKILL a second after SIGTERM )
COPY_STOP_GRACE_SECONDS = 2
# a restore puts its copies in place every RESTORE_COPY_BATCH of them, so a whole job's are never all waiting at once
RESTORE_COPY_BATCH = 1000
# copies a restore runs at once unless --threads says otherwise: enough to keep a disk busy, not so many that the
# daemon's own backups to the same vault disk crawl meanwhile
DEFAULT_RESTORE_THREADS = 4
# a restore's progress line is rewritten this often on a terminal, and written again this often anywhere else
RESTORE_PROGRESS_TERMINAL_SECONDS = 1
RESTORE_PROGRESS_LINE_SECONDS = 60
# while a restore copies, these signals only set RESTORE_STOP, which it looks at every RESTORE_WAIT_SECONDS at most:
# a KeyboardInterrupt raised inside the executor's bookkeeping can leave it waiting forever for a thread long gone
RESTORE_STOP_SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
RESTORE_STOP = threading.Event()
RESTORE_WAIT_SECONDS = 0.1
# a restore's summary repeats this many of its failures, and of its warnings: each was written as it happened
RESTORE_SUMMARY_LINES = 20
# the entries a restore's marker names as kept without all of their metadata: at most this many, and this many bytes of them
RESTORE_MARKER_UNSET_LIMIT = 1000
RESTORE_MARKER_UNSET_BYTES = 1 << 20
# what cp says when a copy's contents arrived but some of its metadata could not be kept
COPY_METADATA_FAILURES = ('failed to preserve ownership', 'failed to preserve authorship', 'preserving permissions for',
	'preserving times for', 'setting permissions for', 'setting attribute', 'getting attribute', 'listing attributes',
	'extended attributes', 'security context')
# what cp says when the source changed under the copy, which a later event covers
COPY_SOURCE_REPLACED = 'replaced while being copied'

DEBUG = False

SAMPLE_REVERB_RULE_FILE = '''
Job Name (Unique Key)	Path Monitoring	Vault Path	Monitoring File System Signature	Minium snapshot interval	Maximum snapshot interval	Keep 1 Compelete Backup	Only Sync Attributes (permissions) 	Keep N versions	Backup Size Limit	Vault File System Signature	Skip List File	Full Comparison Interval	Chain Length	Copy threads
# The name for the Job, will store in folder with this name 	The path to monitor file changes 	The Path to store the version history vault 	The UUID > Label > Device Name for the monitoring path	The minimum amount of time the script will wait before backup. 	The maximum amount of time the script will wait after IO before backup.	From 0.55 always True: the first version is a complete copy, and False is read as True with one line at start	Do not backup file content upon attr change	How many max versions of the file to keep in vault 	Keep purging old versions until 1 left if vault size exceed this limit. Use comma (,) to seperate multiple rules. Stricter (smaller) limits take precedence	The UUID > Label > path for the vault file system	A gitignore style list of paths not to back up, matched relative to the monitored path	How often the whole tree is compared with the vault, as 1d, 12h, 30m or 45s (a plain number is seconds)
# need to be unique for path distinction	Please use absolute path 	Please use absolute path	will auto record if not set, use string literal N/A if does not care about FS ( can be inefficient ) 	Will only backup upon X seconds of inactivity 	Will backup even if the content is still buzy after X seconds.	The first backup copies the whole monitoring path, so it can take long, or fail if backup space is small 	If true, file attr change will get synced to the most recent file backup 	set to 0 for infinity	Maybe inaccurate on CoW File systems. Use 0 for infinity, % numbers refer to disk usage %, use leading i to represent inodes	Will auto record if not set, use string literal N/A if does not care about FS	Relative paths resolve against the rule file folder. Once a job has used patterns, set none to back up everything	Blank or 0 for never. Catches writes no event reports, such as through mmap
# Incomplete V* directories (no .modified_contents.nsv) are removed on startup only when they hold nothing but links to themselves.
# Any other is the tree a cut backup was writing, and the job's next attempt finishes and commits it.
#_defaults_#		/var/reverbs/	auto	60	86400	True	True	0	5%,i5%	auto	
'''

tl = LockedLogger(Tee_Logger.teeLogger(systemLogFileDir='/dev/null', programName='reverberator', compressLogAfterMonths=0, deleteLogAfterYears=0, suppressPrintout=False,noLog=True))

#%% ---- Main CLI Functions ----
def run_job(job:JobControl, start_attempt, clock = time.monotonic) -> str:
	'''
	Supervise one job: run its attempts until the daemon stops ('exit') or the job fails for good ('stopped').

	start_attempt(job, attempt) starts an attempt's threads and returns them. An attempt ends when the job fails or one
	of its threads ends, and all of its threads have exited before anything else happens, so the next attempt never
	races them. A failure only a config change can fix stops the job. Any other is retried after job_retry_delay, which
	grows with each failed attempt in a row and starts over once an attempt ran JOB_RETRY_RESET_SECONDS. Each attempt
	compares the whole tree first, so a failed one's queue, kept in memory, needs nothing saved at a stop.
	'''
	global GREEN_LIGHT
	failures = 0
	attempt = 0
	while GREEN_LIGHT.is_set():
		attempt += 1
		job.start_attempt()
		job.set_state('starting')
		started = clock()
		try:
			threads = start_attempt(job, attempt)
		except Exception as e:
			# starting the attempt failed: it counts as that attempt's failure, with no thread to join
			threads = []
			if isinstance(e, JobFailure):
				job.fail(e.reason, e.permanent)
			else:
				job.fail(f'{type(e).__name__}: {e}')
		if job.failure is None:
			job.set_state('running')
		recovering = failures > 0
		while GREEN_LIGHT.is_set() and job.failure is None:
			if recovering and job.committed.is_set():
				job_log(job.job_name, f'RECOVERED after {failures} failed attempts')
				recovering = False
			ended = next((thread for thread in threads if not thread.is_alive()), None)
			# read after the thread ended: one that ended as the daemon stops is not a failure
			if ended is not None and GREEN_LIGHT.is_set():
				job.fail(f'{ended.name} exited unexpectedly')
				break
			time.sleep(POLL_WAIT_SECONDS)
		job.running.clear()
		for thread in threads:
			thread.join()
		ran = clock() - started
		if recovering and job.committed.is_set():
			job_log(job.job_name, f'RECOVERED after {failures} failed attempts')
		if not GREEN_LIGHT.is_set():
			break
		failure = job.failure
		if failure.permanent:
			job_log(job.shown_name, f'STOPPED: {failure.reason}')
			job.set_state('stopped', failure.reason, failures=failures)
			return 'stopped'
		failures = 1 if ran >= JOB_RETRY_RESET_SECONDS else failures + 1
		delay = job_retry_delay(failures)
		job_log(job.job_name, f'FAILED: {failure.reason}; retrying in {int(delay)}s')
		job.set_state('retrying', failure.reason, time.time() + delay, failures)
		deadline = time.monotonic() + delay
		while GREEN_LIGHT.is_set() and time.monotonic() < deadline:
			time.sleep(max(min(POLL_WAIT_SECONDS, deadline - time.monotonic()), 0))
	return 'exit'

class MonitorGate:
	'''
	For a rule kept because its monitored path was missing at parse time, with no filesystem signature to gate on.
	resolve() waits until the path exists and has a signature, then registers that pair with FS_SIGNATURE_MONITOR in
	place of the ungated one, so the job never reads or watches the tree before its disk is identified.
	'''
	def __init__(self, path:str, flag:threading.Event, signature:str):
		self.path = path
		self.flag = flag
		self.signature = signature
		self.resolved = False

	def resolve(self, job:JobControl) -> bool:
		'''Returns False when the job (or the daemon) is stopped before the signature is known.'''
		if self.resolved:
			return True
		signature = None
		started = time.monotonic()
		next_alert = started + DISK_WAIT_GRACE_SECONDS
		# a lookup runs df and lsblk: at once when the path is there, then again every FS_RECHECK_SECONDS while it is
		looked_up_at = None
		token = None
		try:
			while job.should_run():
				# a folder whose disk is there: a bare folder under an unmounted mount point would give the root disk's signature
				problem = signature_folder_problem(self.path)
				present = problem is None
				if not present:
					looked_up_at = None
				elif looked_up_at is None or time.monotonic() - looked_up_at >= FS_RECHECK_SECONDS:
					looked_up_at = time.monotonic()
					signatures = get_fs_signatures(self.path)
					if signatures and signatures[0]:
						signature = signatures[0]
						break
				if present:
					what = 'monitored filesystem signature unknown'
				elif not os.path.lexists(self.path):
					what = 'monitored path not there yet'
				elif not os.path.isdir(self.path):
					what = f'{self.path} {problem[0]}'
				else:
					# the disk's own text, as wait_for_path shows it
					what = vault_disk_problem(self.path) or f'{self.path} {problem[0]}'
				if token is None:
					token = job.begin_wait(self.path, what)
				else:
					# the path can appear, or go again, while the wait lasts
					job.update_wait(token, what)
				# job.running stays set while the job runs, so waiting on it would not wait at all
				time.sleep(POLL_WAIT_SECONDS)
				now = time.monotonic()
				if now >= next_alert:
					job_log(job.job_name, f'FAILED: waiting {int((now - started) // 60)} min for {self.path}: {what}')
					next_alert = now + DISK_WAIT_REPEAT_SECONDS
		finally:
			if token is not None:
				job.end_wait(token)
		if signature is None:
			return False
		new_flag = FS_SIGNATURE_MONITOR.register(self.path, signature)
		FS_SIGNATURE_MONITOR.unregister(self.path, self.signature, self.flag)
		self.flag, self.signature, self.resolved = new_flag, signature, True
		return True

def job_attempt_starter(job_name:str, startup_args:tuple, watcher_args:tuple, backuper_args:tuple, monitor_gate:MonitorGate = None, monitor_signature:str = None, backuper_kwargs:dict = None):
	'''
	A start_attempt for run_job: each attempt starts the job's watcher and backuper, sharing a fresh JobStartup.
	startup_args are JobStartup's, watcher_args and backuper_args their function's positional arguments before startup.
	With a monitor_gate, nothing starts until it has resolved the monitored filesystem's signature, and its flag is
	the monitored filesystem flag from then on (watcher_args[0] and backuper_args[7] are the ungated one).
	monitor_signature is the rule's, which the watcher hands to the filesystem monitor when its root disappears.
	backuper_kwargs are the backuper's keyword arguments (the rule's full_comparison_interval).
	'''
	def start_attempt(job:JobControl, attempt:int) -> list:
		w_args, b_args, signature = watcher_args, backuper_args, monitor_signature
		if monitor_gate is not None:
			if not monitor_gate.resolve(job):
				return []
			w_args = (monitor_gate.flag, *watcher_args[1:])
			b_args = (*backuper_args[:7], monitor_gate.flag, *backuper_args[8:])
			signature = monitor_gate.signature
		startup = JobStartup(*startup_args)
		threads = [
			threading.Thread(target=watcher, args=(*w_args, startup, job, signature), name=f'{job_name} watcher', daemon=True),
			threading.Thread(target=backuper, args=(*b_args, startup, job), kwargs=backuper_kwargs or {}, name=f'{job_name} backuper', daemon=True),
		]
		started = []
		try:
			for thread in threads:
				thread.start()
				started.append(thread)
		except RuntimeError as e:
			# out of threads: the attempt fails once the ones that did start have ended, and is retried
			job.fail(f'cannot start its threads: {e}')
		return started
	return start_attempt

def supervise_job(results:list, index:int, job:JobControl, start_attempt):
	'''A job's supervisor thread: runs the job and records how it ended in results[index].'''
	global GREEN_LIGHT
	try:
		results[index] = run_job(job, start_attempt)
	except Exception as e:
		import traceback
		tl.teeerror(log_text(traceback.format_exc()))
		daemon_error_log(f'supervisor of job {job.job_name} crashed: {type(e).__name__}: {e}')
		results[index] = 'crashed'
		# the other jobs stop cleanly; main exits 1
		GREEN_LIGHT.clear()

COMMANDS = ('status', 'history', 'restore')

def main(argv:list = None):
	'''The console entry point: runs a command when argv starts with one, else the daemon, and exits 1 with a marker line when it fails.'''
	argv = sys.argv[1:] if argv is None else argv
	if argv and argv[0] in COMMANDS:
		sys.exit(run_command(argv))
	try:
		# the daemon only: the commands print prompts without a line break
		install_daemon_output()
		run_daemon()
	except Exception as e:
		import traceback
		tl.teeerror(log_text(traceback.format_exc()))
		daemon_error_log(f'{type(e).__name__}: {e}')
		sys.exit(1)

def run_daemon():
	global BACKUP_SEMAPHORE
	global COMPARE_THREADS
	global tl
	global GREEN_LIGHT
	global DEFAULT_SNAPSHOT_DELAY
	global DEFAULT_MAX_DELAY
	global DEFAULT_KEEP_ONE_COMPLETE_BACKUP
	global DEFAULT_ONLY_SYNC_ATTRIBUTES
	global DEFAULT_KEEP_N_VERSIONS
	global DEFAULT_BACKUP_SIZE_LIMIT
	global DEBUG
	global STATUS_BOARD
	apply_poll_wait_from_env()
	apply_job_timing_from_env()
	signal.signal(signal.SIGINT, signal_handler)
	signal.signal(signal.SIGTERM, signal_handler)
	args, argString = get_args()
	# the compile of this file and the parse are garbage now: about 29 MB glibc would keep
	trim_heap()
	tl = LockedLogger(Tee_Logger.teeLogger(systemLogFileDir=args.log_dir, programName=args.program_name, compressLogAfterMonths=0, deleteLogAfterYears=args.log_delete_years, suppressPrintout=args.quiet, noLog=args.no_log,callerStackDepth=4,in_place_compression='xz'))
	tl.teeprint(log_text(argString))
	if args.verbose:
		DEBUG = True
	if args.drop_sample_reverb_rule_file:
		rule_path = os.path.abspath(args.rule_path)
		with open(rule_path, 'w', encoding='utf-8') as f:
			f.write(SAMPLE_REVERB_RULE_FILE.strip() + '\n')
		tl.teeok(log_text(f'Dropped sample rule file at {rule_path}'))
		return
	try:
		STATUS_BOARD = StatusBoard(state_dir_path(), os.path.abspath(args.rule_path))
	except Exception as e:
		tl.teeerror(log_text(f'Cannot publish status files: {e}'))
	# warn the user if reverberator is not run as root
	if os.geteuid() != 0:
		tl.teeerror(log_text('Warning: reverberator is not run as root, dynamic nofile tuning will not work. And file permissions can cause errors.'))
	irm = inotify_resource_manager()
	if args.threads == 0:
		# set the max backup threads to 200k, which is usually about the max for a user set in ulimit. pratically unlimited.
		BACKUP_SEMAPHORE = threading.Semaphore(200000)
	elif args.threads < 0:
		# set the max backup threads to -threads * number of cores
		BACKUP_SEMAPHORE = threading.Semaphore(-args.threads * os.cpu_count())
	else:
		BACKUP_SEMAPHORE = threading.Semaphore(args.threads)
	COMPARE_THREADS = max(1, args.compare_threads)
	# parse the rule file
	rules = parse_rules(args.rule_path)
	if not rules:
		tl.teeerror(log_text(f'Error: Rule file {args.rule_path} appears empty after parsing.'))
		daemon_error_log(f'rule file {args.rule_path} has no rules')
		sys.exit(EXIT_ALL_STOPPED)
	# one supervisor per job runs its watcher and backuper, and starts them again after a failure
	supervisors = []
	results = [None] * len(rules)
	colliding = colliding_job_names(rules)
	for index, reverb_rule in enumerate(rules):
		job_name = reverb_rule.job_name
		if job_name == '':
			# a name with nothing left would make the vault root the job's vault: stopped at once, before anything touches it
			# the marker calls it by its row, as the log alerts only accept a name of letters, digits, '-' and '_'
			supervisor = threading.Thread(target=supervise_job,args=(results,index,JobControl(job_name,f'row-{index + 1}'),nameless_start(args.rule_path,reverb_rule)),name=f'row-{index + 1} supervisor',daemon=True)
			supervisor.start()
			supervisors.append(supervisor)
			continue
		if job_name in colliding:
			# rows sharing a job name would share one vault folder: each is stopped at once, nothing of it starts
			def start_colliding(job:JobControl, attempt:int, job_name = job_name) -> list:
				job.fail(f'{colliding[job_name]} rows clean up to the job name {job_name}', permanent=True)
				return []
			supervisor = threading.Thread(target=supervise_job,args=(results,index,JobControl(job_name),start_colliding),name=f'{job_name} supervisor',daemon=True)
			supervisor.start()
			supervisors.append(supervisor)
			continue
		monitor_path = reverb_rule.mon_path
		monitor_path_signature = reverb_rule.mon_fs_signature
		min_snapshot_delay_seconds = DEFAULT_SNAPSHOT_DELAY
		try:
			min_snapshot_delay_seconds = int(reverb_rule.min_shapshot_time)
		except Exception as _:
			tl.teeerror(log_text(f'Error: Rule {job_name} has invalid min_snapshot_delay_seconds value: {reverb_rule.min_shapshot_time}'))
			tl.teeprint(log_text(f"Reverting to default value: {DEFAULT_SNAPSHOT_DELAY}"))
		max_shapshot_delay_seconds = DEFAULT_MAX_DELAY
		try:
			max_shapshot_delay_seconds = int(reverb_rule.max_shapshot_time)
		except Exception as _:
			tl.teeerror(log_text(f'Error: Rule {job_name} has invalid max_snapshot_delay_seconds value: {reverb_rule.max_shapshot_time}'))
			tl.teeprint(log_text(f"Reverting to default value: {DEFAULT_MAX_DELAY}"))
			max_shapshot_delay_seconds = DEFAULT_MAX_DELAY
		vault_path = reverb_rule.vault_path
		# the cell has no say on design R, but a False in it gets its line
		read_keep_one_complete_backup(reverb_rule.keep_one_complete_backup, job_name)
		if reverb_rule.only_sync_attributes.lower() == 'none':
			only_sync_attributes = DEFAULT_ONLY_SYNC_ATTRIBUTES
		else:
			only_sync_attributes = reverb_rule.only_sync_attributes.lower() in TRUE_CELLS
		keep_n_versions = DEFAULT_KEEP_N_VERSIONS
		try:
			keep_n_versions = int(reverb_rule.keep_n_versions)
		except Exception as _:
			tl.teeerror(log_text(f'Error: Rule {job_name} has invalid keep_n_versions value: {reverb_rule.keep_n_versions}'))
			tl.teeprint(log_text(f"Reverting to default value: {DEFAULT_KEEP_N_VERSIONS}"))
		full_comparison_interval = read_full_comparison_interval(reverb_rule.full_comparison_interval, job_name)
		backup_size_limit = reverb_rule.backup_size_limit
		vault_path_signature = reverb_rule.vault_fs_signature
		# the queue every attempt's threads share: what a failed attempt left in it is absorbed by the next attempt's start, which
		# compares the whole tree, so nothing is replayed from it
		to_process = ChangeEventQueue(monitor_path)
		to_process_lock = threading.Lock()
		to_process_flag = threading.Event()
		monitor_fs_flag = FS_SIGNATURE_MONITOR.register(monitor_path,monitor_path_signature)
		# every attempt loads the skip list again once the job's filesystems are ready, then compares the whole tree
		startup_args = (job_name, monitor_path, resolve_skip_list_path(reverb_rule.skip_list_file, args.rule_path), reverb_rule.skip_list_file.strip().lower() == 'none')
		watcher_args = (monitor_fs_flag,monitor_path,to_process,to_process_lock,to_process_flag,irm,min_snapshot_delay_seconds,max_shapshot_delay_seconds)
		backuper_args = (job_name,to_process,to_process_lock,monitor_path,vault_path,vault_path_signature,to_process_flag,monitor_fs_flag,only_sync_attributes,keep_n_versions,backup_size_limit,args.journal)
		gate = None
		if not os.path.exists(monitor_path) and monitor_path_signature.strip().lower() in ('', 'auto'):
			gate = MonitorGate(monitor_path, monitor_fs_flag, monitor_path_signature)
		start_attempt = job_attempt_starter(job_name, startup_args, watcher_args, backuper_args, gate, monitor_path_signature,
			dict(full_comparison_interval=full_comparison_interval))
		interval_text = f'{full_comparison_interval:.15g}s' if full_comparison_interval else 'off'
		tl.info(log_text(f'Backup thread will use only sync attributes: {only_sync_attributes}, keep n versions: {keep_n_versions}, backup size limit: {backup_size_limit}, full comparison interval: {interval_text}'))
		supervisor = threading.Thread(target=supervise_job,args=(results,index,JobControl(job_name),start_attempt),name=f'{job_name} supervisor',daemon=True)
		supervisor.start()
		supervisors.append(supervisor)
		tl.teeok(log_text(f'Started job {job_name} watching {monitor_path}:{monitor_path_signature} into vault {vault_path}:{vault_path_signature}'))
	for supervisor in supervisors:
		supervisor.join()
	if 'crashed' in results:
		raise RuntimeError(f'a job supervisor crashed: {results}')
	if not GREEN_LIGHT.is_set():
		tl.teeok(log_text('All jobs have exited. Exiting main thread.'))
		return
	if all(result == 'stopped' for result in results):
		daemon_error_log('every job is stopped')
		sys.exit(EXIT_ALL_STOPPED)
	# only a stop ends a job's supervisor without stopping the job, so one of them failed
	raise RuntimeError(f'job supervisors ended without a stop: {results}')

def signal_handler(sig, frame):
	global GREEN_LIGHT
	global tl
	'''
	Handle the Ctrl C signal

	Args:
		sig (int): The signal
		frame (frame): The frame

	Returns:
		None
	'''
	if GREEN_LIGHT.is_set():
		# cleared first: the log call takes LOG_LOCK, which a thread blocked on a full journal may hold, and the shutdown
		# must start (and a second signal take the other branch) without it
		GREEN_LIGHT.clear()
		tl.teeerror(log_text('Ctrl C caught, cleanning up and exiting... ( can take up to 5 seconds )'))
	else:
		tl.teeerror(log_text('Ctrl C caught again, exiting immediately!'))
		# wait for 0.1 seconds to allow the threads to exit
		time.sleep(0.1)
		sys.exit(1)

def get_args(args = None):
	'''
	Parse the arguments

	Args:
		args (list): The arguments

	Returns:
		args (Namespace): The parsed arguments
		argString (str): The non defualt arguments in string format

	Example:
		>>> get_args(['-ld','/tmp','--verbose','--threads=4','rule.tsv'])[0]
		Namespace(log_dir='/tmp', program_name='reverberator', log_delete_years=2, quiet=False, no_log=False, verbose=True, threads=4, compare_threads=32, journal=False, drop_sample_reverb_rule_file=False, rule_path='rule.tsv')
		>>> get_args(['-ld','/tmp','-pn','reverb','--log_delete_years=3','--quiet','--verbose','--threads=4','rule.tsv'])[1].partition('--')[2]
		"log_dir=\'/tmp\' --program_name=\'reverb\' --log_delete_years=\'3\' --quiet=\'True\' --verbose=\'True\' --threads=\'4\' \'rule.tsv\'"
		>>> get_args([])[0].rule_path
		'reverb_rule.tsv'
		>>> get_args(['--journal'])[0].journal
		True
		>>> get_args(['-t','0'])[0].threads
		0
	'''
	global __version__
	lib_vers = f'inotify_simple {inotify_simple.__version__}; xxhash {xxhash.VERSION}; Tee_Logger {Tee_Logger.__version__}; multiCMD {multiCMD.__version__}; TSVZ {TSVZ.__version__}'
	class MixedHelpFormatter(argparse.ArgumentDefaultsHelpFormatter, argparse.RawTextHelpFormatter):
		pass
	parser = argparse.ArgumentParser(
		description=(
			"reverberator watches source paths from a TSV rule file and creates recursive, "
			"versioned backups in configured vault locations."
		),
		epilog=(
			"Examples:\n"
			"  reverberator reverb_rule.tsv\n"
			"  reverberator --verbose --threads 4 /etc/reverb/custom_rules.tsv\n\n"
			"Commands (see each one's --help):\n"
			"  reverberator status\n"
			"  reverberator history PATH\n"
			"  reverberator restore PATH [DEST | --in-place]\n\n"
			"Thread mode:\n"
			"  --threads < 0 : multiplier of CPU count (e.g. -2 => 2x CPU count)\n"
			"  --threads = 0 : use a very large worker pool (200000)\n"
			"  --threads > 0 : exact worker thread count"
		),
		formatter_class=lambda prog: MixedHelpFormatter(
			prog,
			max_help_position=32,
			width=100
		)
	)
	parser.add_argument("-ld","--log_dir", type=str, help="Directory where log files are written.", default='/var/log')
	parser.add_argument("-pn","--program_name", type=str, help="Program name used as the log subdirectory.", default='reverberator')
	parser.add_argument("-ldy","--log_delete_years", type=int, help="Delete log files older than this many years.", default=2)
	parser.add_argument('-q', '--quiet', action='store_true', help='Suppress stdout output (errors may still be emitted).')
	parser.add_argument('-nl','--no_log', action='store_true', help='Disable writing log files to disk.')
	parser.add_argument('-v','--verbose','--debug', action='store_true', help='Enable verbose debug logging.')
	parser.add_argument('-V', '--version', action='version', version=f"%(prog)s {__version__} with {lib_vers}; reverb (REcursive VERsioning Backup) generator by pan@zopyr.us")
	parser.add_argument('-t','--threads', type=int, help='Worker thread count policy for backup processing (see thread mode details below).', default=-2)
	parser.add_argument('-ct','--compare_threads', type=int, help='Threads per job comparing the monitored tree against the vault in delta generation.', default=COMPARE_THREADS)
	parser.add_argument('-j','--journal', action='store_true', help='Write backup actions to a journal file in the vault path.')
	parser.add_argument('--drop_sample_reverb_rule_file', '--drop-sample-rule', action='store_true', help='Write SAMPLE_REVERB_RULE_FILE to RULE_PATH and exit.')
	parser.add_argument('rule_path', metavar='RULE_PATH', type=str, nargs='?', default='reverb_rule.tsv', help='Path to the TSV rule-definition file.')
	try:
		args = parser.parse_intermixed_args(args)
	except Exception as _:
		#eprint(f"Error while parsing arguments: {e!r}")
		# try to parse the arguments using parse_known_args
		args, unknown = parser.parse_known_args(args)
		# if there are unknown arguments, we will try to parse them again using parse_args
		if unknown:
			print(f"Error: Unrecognized arguments: {unknown!r}", file=sys.stderr)
			sys.exit(2)
	#print(f'Arguments: {vars(args)}')
	default_args_dict = vars(parser.parse_args([]))
	# format a long format argument of what the user supplied and echo it back
	startArgs = [f'> {sys.argv[0]}']
	for argumentName, value in vars(args).items():
		if value != default_args_dict[argumentName]:
			if argumentName == 'rule_path':
				continue
			if isinstance(value, list):
				for v in value:
					startArgs.append(f'--{argumentName}=\'{v}\'')
			else:
				startArgs.append(f'--{argumentName}=\'{value}\'')
	startArgs.append(f'\'{args.rule_path}\'')
	return args, ' '.join(startArgs)

def upgrade_rule_file_header(rule_file:str) -> bool:
	'''
	The 11 to 12 column upgrade: an old 11 column rule file gets the Skip List File column added in place, to the header
	and to the stock comment rows of 11 cells. A 12 column file is left as it is (the three columns after it are optional
	and never written). Every other byte, including line endings, is kept.

	Args:
		rule_file (str): The rule file

	Returns:
		changed (bool): Whether the file was rewritten
	'''
	rule_file = os.path.realpath(rule_file)
	with open(rule_file, 'r', newline='', encoding='utf-8') as f:
		text = f.read()
	lines = text.split('\n')
	def cells_of(line:str) -> list:
		return line.rstrip('\r').split('\t')
	if [cell.strip() for cell in cells_of(lines[0])] != REVERB_RULE_TSV_HEADER[:11]:
		return False
	def with_suffix(line:str, suffix:str) -> str:
		body = line.rstrip('\r')
		return body + suffix + line[len(body):]
	lines[0] = '\t'.join(REVERB_RULE_TSV_HEADER[:12]) + lines[0][len(lines[0].rstrip('\r')):]
	for i, line in enumerate(lines[1:], 1):
		for index, prefix in enumerate(('# The name for the Job', '# need to be unique')):
			if line.startswith(prefix) and len(cells_of(line)) == 11:
				lines[i] = with_suffix(line, '\t' + SKIP_LIST_COLUMN_DESCRIPTIONS[index])
	replace_file_text(rule_file, '\n'.join(lines))
	return True

def replace_file_text(path:str, text:str):
	'''
	Replace a text file's content through a temp file in the same folder, fsynced before the rename so a crash cannot
	leave an empty file in its place. The mode and owner are kept; path must already be the real path.
	'''
	directory = os.path.dirname(os.path.abspath(path))
	fd, temp_path = tempfile.mkstemp(dir=directory, prefix='.' + os.path.basename(path) + '.')
	try:
		with os.fdopen(fd, 'w', newline='', encoding='utf-8') as f:
			f.write(text)
			f.flush()
			os.fsync(f.fileno())
		original = os.stat(path)
		os.chmod(temp_path, stat.S_IMODE(original.st_mode))
		try:
			os.chown(temp_path, original.st_uid, original.st_gid)
		except OSError:
			pass
		os.replace(temp_path, path)
	except BaseException:
		if os.path.exists(temp_path):
			os.remove(temp_path)
		raise

def fsync_path(path:str, folder:bool = False) -> None:
	'''
	fsync the file, or the folder, at path, so a crash leaves what was written to it, or the names in it, on disk. A
	filesystem that cannot sync (EINVAL, ENOTSUP) is passed over; any other error raises.
	'''
	fd = os.open(path, os.O_RDONLY | (os.O_DIRECTORY if folder else os.O_NOFOLLOW))
	try:
		os.fsync(fd)
	except OSError as e:
		if e.errno not in (errno.EINVAL, errno.ENOTSUP, errno.EOPNOTSUPP):
			raise
	finally:
		os.close(fd)

def fsync_vault_folder(path:str, denied:list = None) -> None:
	'''
	fsync the vault folder at path on the disks themselves. On a mergerfs pool, whose fsyncdir is ENOSYS (the kernel then
	takes every later folder fsync through the pool for done), that is the folder on each branch holding it; a branch
	without it is passed over, and the first other error is raised once every branch was tried. A branch list that cannot
	be read raises its OSError. Off a pool it is fsync_path(path, folder=True). denied, a list, gets (the folder on a
	branch, error) for each one the user cannot open, passed over (on_vault_branches()).
	'''
	on_vault_branches(path, lambda folder: fsync_path(folder, folder=True), denied)

def vault_disks(path:str, roots:bool = False) -> tuple:
	'''
	(pooled, disks): the (disk, folder) of each disk holding the vault folder at path, and whether they are the branches of
	a mergerfs pool. A disk is named by the mount point holding it (the kernel reports a write error once per mounted
	filesystem), or by the path itself when the mount table has none; folders of one filesystem name the same disk. On a
	pool, whose own sync and folder sync do not reach the disks, that is (the disk holding the folder on the branch, the
	folder on the branch) for each branch the pool lists, whether it holds the folder or not: the filesystem the folder is
	on, so a mount nested under a branch at the folder's place is named, not the branch's own disk. With roots each pair
	gains the branch itself, (disk, folder on the branch, branch), for a caller that opens a place on the branch never above
	it; a branch list that cannot be read raises its OSError. Off a pool it is [(the disk holding path, path)], with roots
	[(that disk, path, path)]. The mount table is read once.
	'''
	table = read_mount_table()
	pool = mergerfs_mount(table, path)
	if pool is None:
		return False, [(disk_name(table, path), path) + ((path,) if roots else ())]
	rel = os.path.relpath(os.path.realpath(path), pool)
	folders = [(branch, os.path.join(branch, rel)) for branch in read_pool_branches(pool)]
	return True, [(disk_name(table, folder), folder) + ((branch,) if roots else ()) for branch, folder in folders]

def on_vault_branches(path:str, action, denied:list = None) -> None:
	'''
	Run action(folder) on the folder at path on the disks themselves (vault_disks()). On a mergerfs pool that is the folder
	on each branch holding it; a branch without it is passed over, and the first other OSError is raised once every
	branch was tried. A branch list that cannot be read raises its OSError. Off a pool it is action(path). With denied, a
	list, the folder on a branch that the user cannot open (PermissionError) is passed over too, appended to it as
	(that folder, error).
	'''
	pooled, disks = vault_disks(path)
	failure = None
	for _, folder in disks:
		try:
			action(folder)
		except OSError as e:
			if pooled and denied is not None and isinstance(e, PermissionError):
				denied.append((folder, e))
			elif not (pooled and isinstance(e, (FileNotFoundError, NotADirectoryError))):
				failure = failure or e
	if failure is not None:
		raise failure

# Python has no os.syncfs
LIBC_SYNCFS = ctypes.CDLL(None, use_errno=True).syncfs
LIBC_SYNCFS.argtypes = [ctypes.c_int]
LIBC_SYNCFS.restype = ctypes.c_int

# glibc keeps the memory its allocators freed (the compile of this file at the start, a batch's lists, each compare thread's
# arena) until told to give it back: about 59 of the 87 MB 0.55.4 held idle (the footprint report, spec section 6). None for
# a libc without it
try:
	LIBC_MALLOC_TRIM = ctypes.CDLL(None).malloc_trim
	LIBC_MALLOC_TRIM.argtypes = [ctypes.c_size_t]
	LIBC_MALLOC_TRIM.restype = ctypes.c_int
except (OSError, AttributeError):
	LIBC_MALLOC_TRIM = None

def trim_heap() -> None:
	'''Give the free memory glibc's allocators hold back to the system (malloc_trim(0), 0.3 to 4 ms); nothing on a libc without it.'''
	if LIBC_MALLOC_TRIM is not None:
		LIBC_MALLOC_TRIM(0)

def release_idle_memory(manifest:'VaultManifest') -> None:
	'''
	A job just committed and goes idle: sqlite gives back the page cache of its manifest's connection (PRAGMA shrink_memory,
	about 2 MB a connection; the next comparison reads it again from the OS page cache), unless a transaction is open, then glibc
	gives back what it freed (trim_heap()).
	'''
	if manifest is not None and not manifest.in_transaction:
		manifest.conn.execute('PRAGMA shrink_memory')
	trim_heap()

def syncfs_fd(fd:int, path:str = None) -> None:
	'''
	syncfs the filesystem holding the open file fd: every dirty page of it is written before this returns, and a
	writeback error the filesystem met since fd was opened is raised as OSError (naming path), even one another
	process's sync reported first.
	'''
	if LIBC_SYNCFS(fd) != 0:
		code = ctypes.get_errno()
		raise OSError(code, os.strerror(code), path)

def sync_each_disk(disks:list, sync) -> dict:
	'''
	sync(disk, folders) for each disk of disks, (disk, folder) pairs, with folders the disk's folders in their order
	(branches that are folders of one filesystem share its one sync): side by side, each disk on a thread of its own when
	there are several, as a pool's disks write out side by side. Returns {disk: what sync returned}, in the disks' order.
	'''
	folders = {}
	for disk, folder in disks:
		folders.setdefault(disk, []).append(folder)
	run = lambda disk: (disk, sync(disk, folders[disk]))
	if len(folders) > 1:
		with ThreadPoolExecutor(max_workers=len(folders)) as pool:
			synced = list(pool.map(run, folders))
	else:
		synced = [run(disk) for disk in folders]
	return dict(synced)

def nearest_existing_folder(branch:str, rel:str) -> str:
	'''
	The folder at rel on branch when it is one, else its nearest parent that is one, never above branch (branch itself at
	worst, there or not): where a handle of the filesystem that holds, or will hold, rel on the branch opens, as a folder
	made there later lands on the filesystem of the nearest parent that was there.
	'''
	parts = [part for part in os.path.normpath(rel).split(os.sep) if part not in ('', '.')]
	for count in range(len(parts), 0, -1):
		folder = os.path.join(branch, *parts[:count])
		if os.path.isdir(folder):
			return folder
	return branch

# the units of vault work open now (VaultUnit), each by the thread that opened it and its job vault: {(thread id,
# vault_unit_key()): VaultUnit}. A unit is opened, synced and closed on one thread, and each job's backuper runs on a
# thread of its own, so two jobs' units never meet here
VAULT_UNITS = {}

def vault_unit_key(job_vault:str) -> str:
	'''The spelling a job vault's unit is known by: absolute and normal, as PoolGuard holds a path.'''
	return os.path.normpath(os.path.abspath(job_vault))

class VaultUnit:
	'''
	The handles every vault sync of one unit of vault work goes through (sync_vault_filesystems()): a batch (do_backup()), a
	scan (get_vault_info()) or a conversion (convert_at_start()) opens them before its first write into the job vault, and
	they are closed when it ends, however it ends (close(), or as a context manager). Linux keeps a filesystem's writeback
	error in its superblock and reports it to a sync through each handle that was open when it happened, but to a handle
	opened later only while no sync has seen it: so a sync through these hears every write error the filesystem met since
	the unit began, whoever's sync met it first, another program's, a restore's or another job's.

	Whether the job vault is on a mergerfs pool, and its branches, are what guard, the step's PoolGuard, found when the step
	began: no mount table is read. Off a pool the handle is one fd of the job vault. On a pool it is an fd of each branch
	the pool listed, at the job vault's folder on it, or its nearest existing parent (nearest_existing_folder()), as a
	restore opens them (open_restore_disks()): so a job vault on a filesystem of its own on a branch (a mount nested under
	it, a btrfs subvolume) is heard through a handle of that filesystem, and a copy that lands on a disk where the job vault
	was not yet is heard too, as its folder is made on the filesystem of the nearest parent that was there. Branches whose
	handles are of one filesystem share one fd, by fstat().st_dev, as the kernel keeps the error once per filesystem. A
	handle that cannot be opened keeps its OSError, which every sync that needs it raises. A unit made while one of the
	same job vault is open on this thread is that one: it opens and closes nothing (get_vault_info() inside do_backup(),
	say).
	'''
	def __init__(self, job_vault:str, guard:'PoolGuard'):
		self.key = (threading.get_ident(), vault_unit_key(job_vault))
		self.own = self.key not in VAULT_UNITS
		if not self.own:
			return
		self.job_vault = job_vault
		# off a pool: the job vault's fd, and its filesystem once a sync asked (an fstat a unit that never syncs does without)
		self.fd = None
		self.dev = None
		# on a pool: the mount point and the job vault's place below it, and {st_dev: (the folder the fd was opened on, fd)}, one
		# per filesystem: the folder names the disk for an alert (a nested mount's, not its branch's)
		self.pool = None
		self.rel = None
		self.handles = {}
		# (path, OSError) of each handle that could not be opened
		self.failed = []
		state = guard.state_of(job_vault)
		try:
			if state is None:
				try:
					self.fd = os.open(job_vault, os.O_RDONLY | os.O_DIRECTORY)
				except OSError as e:
					self.failed.append((job_vault, e))
			elif state.pool is None:
				# the mount table could not be read when the step began, and the step's guard fails it
				self.failed.append((job_vault, OSError(f'the disks holding {job_vault} are not known: {state.problem}')))
			else:
				self.pool = state.pool
				self.rel = os.path.relpath(os.path.realpath(job_vault), state.pool)
				for branch, _ in state.ids:
					self.open_branch(branch)
		except BaseException:
			self.close_handles()
			raise
		VAULT_UNITS[self.key] = self

	def open_branch(self, branch:str) -> None:
		'''An fd of the job vault's folder on the branch, or its nearest existing parent, kept with that folder unless another branch's is of its filesystem.'''
		fd = None
		try:
			place = nearest_existing_folder(branch, self.rel)
			fd = os.open(place, os.O_RDONLY | os.O_DIRECTORY)
			dev = os.fstat(fd).st_dev
		except OSError as e:
			if fd is not None:
				os.close(fd)
			self.failed.append((branch, e))
			return
		if dev in self.handles:
			os.close(fd)
		else:
			self.handles[dev] = (place, fd)

	def holding(self) -> list:
		'''
		[(path, fd)]: the handle of each filesystem holding the job vault now, once each, picked by the st_dev of the job
		vault on each branch that holds it (off a pool, of the job vault itself). Raises OSError when one cannot be told
		(the branch list, or a branch's job vault, cannot be read; off a pool, the job vault is gone), when a handle it
		needs could not be opened, or when one holding it is on a filesystem no handle of this unit is on: a disk that
		joined the pool, or one mounted at a mount point since the unit began. That fd would miss an error another sync of
		it saw, so what was written there is not known to be on disk.
		'''
		if self.pool is None:
			if self.fd is None:
				raise self.failed[0][1]
			if self.dev is None:
				self.dev = os.fstat(self.fd).st_dev
			if os.stat(self.job_vault).st_dev != self.dev:
				raise self.not_opened(self.job_vault)
			return [(self.job_vault, self.fd)]
		picked = {}
		for branch in read_pool_branches(self.pool):
			folder = os.path.join(branch, self.rel)
			try:
				dev = os.stat(folder).st_dev
			except (FileNotFoundError, NotADirectoryError):
				# nothing of the job vault can have landed there
				continue
			if dev not in self.handles:
				# a branch that could not be opened may be this one
				raise self.failed[0][1] if self.failed else self.not_opened(folder)
			picked[dev] = self.handles[dev]
		return list(picked.values())

	@staticmethod
	def not_opened(folder:str) -> OSError:
		return OSError(f'{folder} is not on a filesystem this step opened: what was written there is not known to be on disk')

	def close_handles(self) -> None:
		if self.fd is not None:
			os.close(self.fd)
			self.fd = None
		for _, fd in self.handles.values():
			os.close(fd)
		self.handles = {}

	def close(self) -> None:
		'''The end of the unit: its handles closed, unless it is a unit open before it on this thread. Runs once.'''
		if self.own:
			self.own = False
			del VAULT_UNITS[self.key]
			self.close_handles()

	def __enter__(self) -> 'VaultUnit':
		return self

	def __exit__(self, *exc) -> None:
		self.close()

def disk_name(mount_table:list, folder:str) -> str:
	'''The disk holding folder, as an alert names it: the mount point holding it (the kernel reports a write error once per mounted filesystem), or folder itself when the table has none.'''
	held = mount_holding(mount_table, os.path.realpath(folder))
	return held[0] if held else folder

def sync_vault_filesystems(job_vault:str, job_name:str) -> dict:
	'''
	Write out everything dirty on the filesystems holding the job vault at job_vault, through the handles of the unit of
	vault work open for it on this thread (VaultUnit): each filesystem holding it once (VaultUnit.holding()), side by side
	(sync_each_disk()), never through a path opened now. A sync that fails names its disk, as the mount point holding its
	handle (disk_name()), and is alerted with the VAULT WRITE ERROR line; the caller commits nothing past it and fails the
	attempt, so a handle's error is heard once. Returns {disk: the OSError its sync raised}, of the disks that failed only.
	Raises OSError as VaultUnit.holding() does, with no alert, as that is no write error; RuntimeError when no unit is open
	for the job vault on this thread, a bug, as every sync must go through handles opened before the writes it vouches for.
	'''
	unit = VAULT_UNITS.get((threading.get_ident(), vault_unit_key(job_vault)))
	if unit is None:
		raise RuntimeError(f'no unit of vault work is open for {job_vault} on this thread, so its sync has no handle opened before its writes')
	def sync(index:int, handles:list):
		# None, or (the disk, the OSError) of its failed sync: handles is the one handle of a filesystem
		path, fd = handles[0]
		try:
			syncfs_fd(fd, path)
			return None
		except OSError as e:
			try:
				disk = disk_name(read_mount_table(), path)
			except OSError:
				disk = path
			job_log(job_name, f'VAULT WRITE ERROR: disk {disk} failed a sync ({e}): nothing is committed past it, and the next attempt copies again what this one changed')
			return disk, e
	return dict(failed for failed in sync_each_disk(list(enumerate(unit.holding())), sync).values() if failed is not None)

def flush_vault_disks(job_vault:str, job_name:str) -> list:
	'''
	Every filesystem holding the job vault written out (sync_vault_filesystems()), as a prune needs before it destroys the
	old state, and a commit before it says its copies are there: the sorted disks whose sync failed, each alerted. Raises
	OSError and RuntimeError as sync_vault_filesystems() does.
	'''
	return sorted(sync_vault_filesystems(job_vault, job_name))

# the private folder prepare_change_list() writes a change list in before place_change_list() renames it into place: made
# by mkdtemp() in the job vault, which no reader takes for a version or a change list, and removed by get_vault_info()
# when a crash leaves it
CHANGE_LIST_FOLDER_PREFIX = '.reverberator-change-list-'

def prepare_change_list(content_file_name:str, rows:list) -> str:
	'''
	The slow part of writing a change list: its rows written whole into a private folder of its own in the job vault
	(mkdtemp(), CHANGE_LIST_FOLDER_PREFIX), under its own name, and fsynced. Returns that file's path, for
	place_change_list() (or discard_change_list()). A crash before the manifest's commit leaves the private folder, which the job's next scan
	removes; after it the scan places the list (finish_r_commit()). An error removes it, and raises.
	'''
	job_vault = os.path.dirname(os.path.abspath(content_file_name))
	private = tempfile.mkdtemp(prefix=CHANGE_LIST_FOLDER_PREFIX,dir=job_vault)
	temp_path = os.path.join(private,os.path.basename(content_file_name))
	try:
		TSVZ.appendLinesTabularFile(temp_path,rows,header = ['path']+ BACKUP_ENTRY_VALUES_HEADER,createIfNotExist = True,verifyHeader = True,strict=False,teeLogger=tl,verbose=False)
		fsync_path(temp_path)
	except BaseException:
		discard_change_list(temp_path)
		raise
	return temp_path

def place_change_list(content_file_name:str, temp_path:str, sync:bool = True) -> None:
	'''
	A change list prepare_change_list() wrote at temp_path renamed into place, the last step of its version's commit (the
	commit point is the manifest's commit, spec section 2.6), then, with sync, the job vault fsynced, and the private folder
	removed. A failed sync of the folder after the rename is only logged, as the version is committed by then. A rename that
	fails raises, and leaves the list in its private folder: the job's next scan places it (finish_r_commit()). A batch off a
	pool passes no sync (do_backup()).
	'''
	job_vault = os.path.dirname(os.path.abspath(content_file_name))
	os.replace(temp_path,content_file_name)
	if sync:
		try:
			fsync_vault_folder(job_vault)
		except OSError as e:
			backuperTeeLogToTl(content_file_name,f'Could not sync the folder of {content_file_name} to disk: {e}',warning=True)
	discard_change_list(temp_path)

def discard_change_list(temp_path:str) -> None:
	'''The private folder of a change list prepare_change_list() wrote at temp_path removed, with what is left in it.'''
	# empty once the list is in place; one a crash leaves, or one not emptied here, is removed by the job's next scan
	with contextlib.suppress(OSError):
		os.remove(temp_path)
	with contextlib.suppress(OSError):
		os.rmdir(os.path.dirname(temp_path))

def rewrite_rule_rows(rule_file:str, rows:dict) -> None:
	'''
	Replace the leading cells of rule rows in place. rows maps the job name cell as written in the file to the row's new
	leading cells (the 12 columns the daemon fills in, resolved and merged with the defaults row as read).
	For each key the last line whose first cell, right-stripped as TSVZ keys it, equals it has its first len(new row) cells
	replaced, padded with empty cells when it is shorter; the cells after them (the optional columns 13 to 15, and any
	past the 15th) stay exactly as the line has them, blank or absent included, so the daemon never writes them. Earlier
	lines with that key are kept (TSVZ ignores them; parse_rules warns of them). A new job name cell that another line
	already carries, or a key on more than one line, is not written (the row keeps the name it has), as the lines would be
	rows of one job on the next read. Every other line is kept byte for byte, line endings included.

	Args:
		rule_file (str): The rule file
		rows (dict): Written job name cell -> the new leading cells (list)
	'''
	if not rows:
		return
	rule_file = os.path.realpath(rule_file)
	with open(rule_file, 'r', newline='', encoding='utf-8') as f:
		read = f.read()
	lines = read.split('\n')
	keys = [line.split('\t', 1)[0].rstrip() for line in lines]
	last_index = {key: i for i, key in enumerate(keys) if key in rows and not key.startswith('#')}
	taken = set(keys)
	result = []
	for i, line in enumerate(lines):
		key = keys[i]
		if key in last_index and last_index[key] == i:
			row = list(rows[key])
			# a key on more than one line keeps its name cell: the cleaned name would make the kept earlier line a second row
			if row[0].rstrip() != key and (row[0].rstrip() in taken or sum(1 for k in keys if k == key) > 1):
				row[0] = line.split('\t', 1)[0]
			cells = row + line.rstrip('\r').split('\t')[len(row):]
			result.append('\t'.join(cells) + line[len(line.rstrip('\r')):])
		else:
			result.append(line)
	text = '\n'.join(result)
	# a rewrite that changes nothing (a repeated name that stays dirty, every cell filled) leaves the file, its inode and mtime as they are
	if text != read:
		replace_file_text(rule_file, text)

def repeated_job_names(content:bytes) -> OrderedDict:
	'''
	The job name cells that key more than one line of a rule file, as TSVZ keys them: line 1 is the header and is never
	counted; a line is read with its \\x00 and line end stripped; an empty line or one starting with # (but not #_defaults_#)
	is a comment; the key is the first cell right-stripped, and an empty key or #_defaults_# is skipped. Maps each such name,
	in first-seen order, to [(line number from 1, whether a cell after the name has text), ...] in file order. TSVZ keeps
	the last line, and deletes the key when that line has no text after the name.

	>>> list(repeated_job_names(b'head\\nA\\tx\\n# A\\ty\\nB\\t1\\nA \\t\\n#_defaults_#\\tz\\n\\tq\\nB\\t2').items())
	[('A', [(2, True), (5, False)]), ('B', [(4, True), (8, True)])]
	'''
	seen = OrderedDict()
	for number, line in enumerate(content.split(b'\n'), 1):
		if number == 1:
			continue
		line = line.decode('utf-8', errors='replace').strip('\x00').rstrip('\r\n')
		if not line or (line.startswith('#') and not line.startswith('#_defaults_#')):
			continue
		cells = line.split('\t')
		name = cells[0].rstrip()
		if not name or name == '#_defaults_#':
			continue
		seen.setdefault(name, []).append((number, any(cell.rstrip() for cell in cells[1:])))
	return OrderedDict((name, where) for name, where in seen.items() if len(where) > 1)

def resolve_skip_list_path(cell:str, rule_file:str) -> 'str | None':
	'''
	Resolve the Skip List File cell to a path, None when the job has no skip list.

	>>> resolve_skip_list_path('', '/etc/r/rules.tsv') is None
	True
	>>> resolve_skip_list_path(' None ', '/etc/r/rules.tsv') is None
	True
	>>> resolve_skip_list_path('skip.txt', '/etc/r/rules.tsv')
	'/etc/r/skip.txt'
	>>> resolve_skip_list_path('/x/skip', '/etc/r/rules.tsv')
	'/x/skip'
	'''
	cell = cell.strip()
	if cell.lower() in ('', 'auto', 'none'):
		return None
	return os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(rule_file)), cell))

def parse_duration(text:str) -> float:
	'''
	A duration in seconds: a plain number (seconds) or one or more <number><unit> groups, spaces allowed at the ends, between
	a number and its unit and between groups. Units, in any case: w, d, h, m, s, with the spellings week(s), day(s), hr(s),
	hour(s), min(s), minute(s), sec(s), second(s). A bare uppercase M is an error (minute or month?), as are a sign, spaces
	inside a number, an empty text, a result that is not finite and anything else.

	>>> parse_duration('1d'), parse_duration('1h30m'), parse_duration('90'), parse_duration('1.5h')
	(86400.0, 5400.0, 90.0, 5400.0)
	>>> parse_duration('1w'), parse_duration('30min'), parse_duration('2 hours'), parse_duration('1 day'), parse_duration('5sec')
	(604800.0, 1800.0, 7200.0, 86400.0, 5.0)
	>>> parse_duration('1hr'), parse_duration('1H30Min'), parse_duration('1 h 30 min')
	(3600.0, 5400.0, 5400.0)
	>>> parse_duration('1M')
	Traceback (most recent call last):
	ValueError: not a duration: '1M'
	>>> parse_duration('1 30m')
	Traceback (most recent call last):
	ValueError: not a duration: '1 30m'
	'''
	number = r'(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)'
	group = f'({number})\\s*([a-zA-Z]+)'
	cleaned = text.strip()
	if re.fullmatch(number, cleaned):
		seconds = float(cleaned)
	elif re.fullmatch(f'{group}(?:\\s*{group})*', cleaned):
		seconds = 0.0
		for amount, unit in re.findall(group, cleaned):
			if unit == 'M' or unit.lower() not in DURATION_UNITS:
				raise ValueError(f'not a duration: {text!r}')
			seconds += float(amount) * DURATION_UNITS[unit.lower()]
	else:
		raise ValueError(f'not a duration: {text!r}')
	if not math.isfinite(seconds):
		raise ValueError(f'not a duration: {text!r}')
	return seconds

def read_full_comparison_interval(cell:str, job_name:str) -> float:
	'''
	The Full Comparison Interval cell in seconds, 0 for none. Blank, 0, none, off and auto give 0. A cell that is not a
	duration gives 0 too, after one error line.

	>>> read_full_comparison_interval(' 12H ', 'j'), read_full_comparison_interval('off', 'j'), read_full_comparison_interval('', 'j')
	(43200.0, 0, 0)
	'''
	if ''.join(cell.lower().split()) in ('', '0', 'none', 'off', 'auto'):
		return 0
	try:
		return parse_duration(cell)
	except ValueError:
		tl.teeerror(log_text(f'Error: Rule {job_name} has invalid Full Comparison Interval value: {cell}; use a duration like 1d, 12h, 30m or 45s (a plain number is seconds), or 0 for none. Running without scheduled full comparisons'))
		return 0

# what a yes or no cell of a rule says yes with
TRUE_CELLS = ['true','yes','1','t','y','on','enable','enabled','en','e']

def read_keep_one_complete_backup(cell:str, job_name:str) -> bool:
	'''
	The Keep 1 Complete Backup cell: always True, as on design R the first version is the tree every later version links
	forward to, and a tree of links to the monitored files would hold nothing. A cell saying False gets one line.

	>>> read_keep_one_complete_backup('True', 'j'), read_keep_one_complete_backup('none', 'j')
	(True, True)
	'''
	text = cell.strip().lower()
	if text != 'none' and text not in TRUE_CELLS:
		tl.teeprint(log_text(f'Keep 1 Complete Backup is False for {job_name}: from 0.55 its first version is always a complete copy'))
	return True

def rule_file_header(rule_file:str) -> list:
	'''
	The header to hand TSVZ for rule_file: the rule file's own first line when it holds the first 12 to 15 names of
	REVERB_RULE_TSV_HEADER by TSVZ's rule (the same cell count, each name inside its right-stripped cell), so TSVZ finds no
	mismatch in a 12 column file. Otherwise, or when the file cannot be read, the whole REVERB_RULE_TSV_HEADER.
	'''
	try:
		with TSVZ.openFileAsCompressed(rule_file, mode='rb') as f:
			cells = [cell.rstrip() for cell in f.readline().decode('utf-8', errors='replace').split('\t')]
	except Exception:
		return REVERB_RULE_TSV_HEADER
	for n in range(12, len(REVERB_RULE_TSV_HEADER) + 1):
		header = REVERB_RULE_TSV_HEADER[:n]
		if len(cells) == n and all(name in cell for name, cell in zip(header, cells)):
			return header
	return REVERB_RULE_TSV_HEADER

def signature_folder_problem(path:str) -> 'tuple | None':
	'''
	Why an auto file system signature cannot be looked up from path yet, as (what is wrong, what a start waits for), None
	when path is a folder whose disk is there. The signature of a bare folder under an unmounted mount point would be the
	root disk's. A disk is not there when vault_disk_problem() says so (not mounted, a pool's disk out, a failed one); when
	the mount table or fstab cannot be read it is not known to be there either, which is said as that, not as a missing disk.
	'''
	if not os.path.lexists(path):
		return 'does not exist yet', 'the folder is there'
	if not os.path.isdir(path):
		return 'is not a folder', 'a folder is there, which the job waits for'
	# the two reads vault_disk_problem() makes, here, so that a disk that cannot be looked at is not called one that is not there
	try:
		mount_table = read_mount_table()
	except OSError as e:
		return f'is on a disk that cannot be looked at: {mount_table_unreadable(e)}', 'the disk can be looked at'
	try:
		fstab = fstab_mount_points(mount_table)
	except OSError as e:
		return f'is on a disk that cannot be looked at: {fstab_unreadable(e)}', 'the disk can be looked at'
	problem = vault_disk_problem(path, mount_table, fstab)
	return None if problem is None else (f'is on a disk that is not there: {problem}', 'the disk is there')

def parse_rules(rule_file:str, read_only:bool = False):
	'''
	Parse the rule file using TSVZ and fill in the defaults and auto fields

	Args:
		rule_file (str): The rule file
		read_only (bool): For the commands: change nothing on disk, so no header upgrade, no
			signature looked up (those cells stay as written) and nothing written back, and a missing or empty
			rule file raises RuleFileError rather than ending the process

	Returns:
		rules (list): The rules
	'''
	# will read and parse the rule file using tsvz.
	# this will also responsible for filling in the defaults and auto fields and generating actual rules
	# and append to the end if the rule is not "explicit"
	# explicit: no fields empty / auto
	# will also exit if the rule file is not valid ( broken beyond repair ) / does not exit
	global DEBUG
	global DEFAULT_SNAPSHOT_DELAY
	global DEFAULT_KEEP_ONE_COMPLETE_BACKUP
	global DEFAULT_ONLY_SYNC_ATTRIBUTES
	global DEFAULT_KEEP_N_VERSIONS
	global DEFAULT_BACKUP_SIZE_LIMIT
	global tl
	global REVERB_RULE_TSV_HEADER
	if not os.path.exists(rule_file):
		if read_only:
			raise RuleFileError(f'Rule file {rule_file} does not exist.')
		tl.teeerror(log_text(f'Error: Rule file {rule_file} does not exist.'))
		daemon_error_log(f'rule file {rule_file} does not exist')
		sys.exit(EXIT_ALL_STOPPED)
	try:
		if read_only:
			pass
		elif upgrade_rule_file_header(rule_file):
			tl.info(log_text(f'Upgraded rule file {rule_file} header with the Skip List File column.'))
	except (OSError, ValueError) as e:
		# ValueError: a compressed or non UTF-8 rule file, which TSVZ still reads
		tl.teelog(log_text(f'Warning: Cannot upgrade rule file {rule_file} ({e}). The Skip List File column cannot be used until the header is upgraded.'),level='warning')

	rules = TSVZ.readTabularFile(rule_file,header=rule_file_header(rule_file),verifyHeader=True,strict=False,verbose=False,correctColumnNum=len(REVERB_RULE_TSV_HEADER))
	if not read_only:
		try:
			with TSVZ.openFileAsCompressed(rule_file, mode='rb') as f:
				repeated = repeated_job_names(f.read())
		except Exception:
			# a file TSVZ read but cannot be read again whole (a truncated .gz raises EOFError) gets no warning
			repeated = {}
		for name, where in repeated.items():
			lines = ', '.join(str(number) for number, _ in where)
			last, filled = where[-1]
			if filled:
				tl.teelog(log_text(f'Warning: Job name {name} is on lines {lines} of {rule_file}: line {last} is used and the others are ignored.'),level='warning')
			else:
				tl.teelog(log_text(f'Warning: Job name {name} is on lines {lines} of {rule_file}: line {last} has no cell after the name, so no line is used and the job does not run.'),level='warning')
	if DEBUG:
		tl.teeprint(log_text(f'Parsed rules: \n{rules}'))
	else:
		tl.info(log_text(f'Parsed rules: \n{rules}'))
	if not rules:
		if read_only:
			raise RuleFileError(f'Rule file {rule_file} has no rules.')
		tl.teeerror(log_text(f'Error: Rule file {rule_file} appears empty after parsing.'))
		daemon_error_log(f'rule file {rule_file} has no rules')
		sys.exit(EXIT_ALL_STOPPED)
	# fill in empty / auto and append:
	rulesToUpdate = {}
	returnReverbRules = []
	for ruleName in rules:
		# TSVZ pads or cuts every row to 15 cells, and has filled its blank cells from the defaults row
		ruleList = list(rules[ruleName])
		if DEBUG:
			tl.teeprint(log_text(f'Checking rule: {ruleList}'))
		ruleUpdated = False
		inRule = OrderedDict(zip(REVERB_RULE_HEADER, ruleList))
		# job_name
		if not inRule['job_name']:
			tl.teelog(log_text(f'Warning: Rule {ruleName} has empty Job Name. Ignoring rule...'),level='warning')
			continue
		cleanedJobName = slugify(inRule['job_name'])
		if not cleanedJobName:
			# kept as written for the messages and the row in the file; the job is stopped, not renamed
			tl.teelog(log_text(f'Warning: Rule {ruleName} has a Job Name with nothing left after cleanup. The job will be stopped.'),level='warning')
			inRule['job_name'] = NamelessJobName(inRule['job_name'])
		elif cleanedJobName != inRule['job_name']:
			tl.teelog(log_text(f'Warning: Rule {ruleName} has dirty Job Name. Changing to {cleanedJobName}'),level='warning')
			inRule['job_name'] = cleanedJobName
			ruleUpdated = True
		# mon_path
		if not inRule['mon_path']:
			tl.teelog(log_text(f'Warning: Rule {ruleName} has empty Path Monitoring. Ignoring rule...'),level='warning')
			continue
		mon_path_exists = os.path.exists(inRule['mon_path'])
		if not mon_path_exists:
			tl.teelog(log_text(f'Warning: Rule {ruleName} has Path Monitoring: {inRule["mon_path"]} which does not exist, the job will wait for it'),level='warning')
		newSourcePath = os.path.realpath(inRule['mon_path']) if mon_path_exists else inRule['mon_path']
		if newSourcePath != inRule['mon_path']:
			tl.teelog(log_text(f'Warning: Rule {ruleName} has dirty Path Monitoring. Changing to {newSourcePath}'),level='warning')
			inRule['mon_path'] = newSourcePath
			ruleUpdated = True
		# vault_path
		if not inRule['vault_path']:
			tl.teelog(log_text(f'Warning: Rule {ruleName} has empty Vault Path. Ignoring rule...'),level='warning')
			continue
		if is_subpath(inRule['vault_path'],inRule['mon_path']):
			tl.teelog(log_text(f'Warning: Rule {ruleName} has Vault Path: {inRule["vault_path"]} which is a subpath of the source path. Ignoring rule...'),level='warning')
			continue
		# mon_fs_signature
		if not mon_path_exists or read_only:
			pass
		elif not inRule["mon_fs_signature"] or inRule["mon_fs_signature"].lower() == 'auto':
			# only from a folder whose disk is there: a bare folder under an unmounted mount point is the root disk's
			why = signature_folder_problem(inRule["mon_path"])
			if why is not None:
				tl.teelog(log_text(f'Warning: Rule {ruleName} has Path Monitoring {inRule["mon_path"]} which {why[0]}: its Monitoring File System Signature stays auto until a start after {why[1]}'),level='warning')
				inRule["mon_fs_signature"] = 'auto'
			else:
				signatures = get_fs_signatures(inRule["mon_path"])
				if signatures and signatures[0]:
					inRule["mon_fs_signature"] = signatures[0]
					tl.teelog(log_text(f'Auto filled Monitoring File System Signature for {ruleName}: {inRule["mon_fs_signature"]}'),level='info')
					ruleUpdated = True
				else:
					tl.teelog(log_text(f'Warning: Rule {ruleName} failed to get the fs signature, disabling fs monitoring for this run...'),level='warning')
					inRule["mon_fs_signature"] = 'auto'
		# min_shapshot_time
		if not inRule["min_shapshot_time"] or inRule["min_shapshot_time"].lower() == 'none':
			inRule["min_shapshot_time"] = '0'
			tl.info(log_text(f'Zeroed Minium snapshot time for {ruleName}: {inRule["min_shapshot_time"]}'))
			ruleUpdated = True
		elif inRule["min_shapshot_time"].lower() == 'auto':
			inRule["min_shapshot_time"] = str(DEFAULT_SNAPSHOT_DELAY)
			tl.info(log_text(f'Auto filled Minium snapshot time for {ruleName}: {inRule["min_shapshot_time"]}'))
			ruleUpdated = True
		# max_shapshot_time
		if not inRule["max_shapshot_time"] or inRule["max_shapshot_time"].lower() == 'none':
			inRule["max_shapshot_time"] = str(DEFAULT_MAX_DELAY)
			tl.info(log_text(f'Auto filled Maximum snapshot time for {ruleName}: {inRule["max_shapshot_time"]}'))
			ruleUpdated = True
		elif inRule["max_shapshot_time"].lower() == 'auto':
			inRule["max_shapshot_time"] = str(DEFAULT_MAX_DELAY)
			tl.info(log_text(f'Auto filled Maximum snapshot time for {ruleName}: {inRule["max_shapshot_time"]}'))
			ruleUpdated = True
		# keep_one_complete_backup
		if not inRule["keep_one_complete_backup"] or inRule["keep_one_complete_backup"].lower() == 'auto' or inRule["keep_one_complete_backup"].lower() == 'none':
			inRule["keep_one_complete_backup"] = str(DEFAULT_KEEP_ONE_COMPLETE_BACKUP)
			tl.info(log_text(f'Auto filled Keep 1 Compelete Backup for {ruleName}: {inRule["keep_one_complete_backup"]}'))
			ruleUpdated = True
		# only_sync_attributes
		if not inRule["only_sync_attributes"] or inRule["only_sync_attributes"].lower() == 'auto' or inRule["only_sync_attributes"].lower() == 'none':
			inRule["only_sync_attributes"] = str(DEFAULT_ONLY_SYNC_ATTRIBUTES)
			tl.info(log_text(f'Auto filled Only Sync Attributes for {ruleName}: {inRule["only_sync_attributes"]}'))
			ruleUpdated = True
		# keep_n_versions
		if not inRule["keep_n_versions"] or inRule["keep_n_versions"].lower() == 'none':
			inRule["keep_n_versions"] = '0'
			tl.info(log_text(f'Zeroed Keep N versions for {ruleName}: {inRule["keep_n_versions"]}'))
			ruleUpdated = True
		elif inRule["keep_n_versions"].lower() == 'auto':
			inRule["keep_n_versions"] = str(DEFAULT_KEEP_N_VERSIONS)
			tl.info(log_text(f'Auto filled Keep N versions for {ruleName}: {inRule["keep_n_versions"]}'))
			ruleUpdated = True
		# backup_size_limit
		if not inRule["backup_size_limit"] or inRule["backup_size_limit"].lower() == 'auto' or inRule["backup_size_limit"].lower() == 'none':
			inRule["backup_size_limit"] = DEFAULT_BACKUP_SIZE_LIMIT
			tl.info(log_text(f'Auto filled Backup Size Limit for {ruleName}: {inRule["backup_size_limit"]}'))
			ruleUpdated = True
		# vault_fs_signature
		if read_only:
			pass
		elif not inRule["vault_fs_signature"] or inRule["vault_fs_signature"].lower() == 'auto':
			vault_path = inRule["vault_path"]
			# no folder is made here: the job's start makes it once its disk is there
			why = signature_folder_problem(vault_path)
			if why is not None:
				tl.teelog(log_text(f'Warning: Rule {ruleName} has Vault Path {vault_path} which {why[0]}: its Vault File System Signature stays auto until a start after {why[1]}'),level='warning')
				inRule["vault_fs_signature"] = 'auto'
			else:
				signatures = get_fs_signatures(vault_path)
				if signatures and signatures[0]:
					inRule["vault_fs_signature"] = signatures[0]
					tl.teelog(log_text(f'Auto filled Vault File System Signature for {ruleName}: {inRule["vault_fs_signature"]}'),level='info')
					ruleUpdated = True
				else:
					tl.teelog(log_text(f'Warning: Rule {ruleName} failed to get the fs signature, disabling fs monitoring for this run...'),level='warning')
					inRule["vault_fs_signature"] = 'auto'
		# check if the rule is explicit
		if ruleUpdated:
			tl.info(log_text(f'Updating rule {ruleName}: {inRule}'))
			# columns 1-12 are written back resolved; the optional columns 13 to 15 never are
			rulesToUpdate[ruleName] = (inRule['job_name'], list(inRule.values())[:12])
		returnReverbRules.append(ReverbRule(**inRule))
	# rewrite the updated rows in place once; a row whose cleaned name collides with another's is left as written,
	# as renaming it would merge the two rows in the file; a row whose name cleaned to nothing is left as written too
	colliding = colliding_job_names(returnReverbRules)
	rulesToUpdate = {name:changes for name,(job_name,changes) in rulesToUpdate.items() if job_name not in colliding and job_name != ''}
	if rulesToUpdate and not read_only:
		try:
			rewrite_rule_rows(rule_file,rulesToUpdate)
		except (OSError, ValueError) as e:
			# ValueError: a compressed or non UTF-8 rule file; the rules in memory are still right
			tl.teelog(log_text(f'Warning: Cannot write the filled in rows back to {rule_file} ({e}).'),level='warning')
	return returnReverbRules

def colliding_job_names(rules:list) -> dict:
	'''
	The job names used by more than one rule, with how many rules use each.

	>>> colliding_job_names([ReverbRule('a', *['']*11), ReverbRule('b', *['']*11), ReverbRule('a', *['']*11)])
	{'a': 2}
	'''
	counts = Counter(rule.job_name for rule in rules)
	return {name:count for name,count in counts.items() if count > 1}

def slugify(value, allow_unicode=False):
	"""
	Taken from https://github.com/django/django/blob/master/django/utils/text.py
	Convert to ASCII if 'allow_unicode' is False. Convert spaces or repeated
	dashes to single dashes. Remove characters that aren't alphanumerics,
	underscores, or hyphens. Convert to lowercase. Also strip leading and
	trailing whitespace, dashes, and underscores.

	Examples:
		>>> slugify('My Job Name!')
		'my-job-name'
		>>> slugify('  spaces--and___underscores  ')
		'spaces-and___underscores'
		>>> slugify('über')
		'uber'
		>>> slugify('café', allow_unicode=True)
		'café'
	"""
	value = str(value)
	if allow_unicode:
		value = unicodedata.normalize('NFKC', value)
	else:
		value = unicodedata.normalize('NFKD', value).encode('ascii', 'ignore').decode('ascii')
	value = re.sub(r'[^\w\s-]', '', value.lower())
	return re.sub(r'[-\s]+', '-', value).strip('-_')

#%% ---- IRM ----
def raise_open_file_limit() -> int:
	'''
	The soft limit of open files raised to the hard one, which needs no privilege: a walk holds a folder's handle and its listing a
	level of the tree while the folder is listed (iter_tree_entries(): two descriptors a level, as the listing is of a duplicate of
	the handle it keeps for its entries' stats; iter_folder_entries(): one, a listing by path), and a login shell starts a process
	with 1,024. Returns the hard limit, 0 when the limit cannot be read or raised. The daemon calls it at start
	(inotify_resource_manager) and restore at its own. history does not: it reads each version by lstat (read_walked()), walks
	no tree and holds no listing a level.
	'''
	try:
		soft , hard = resource.getrlimit(resource.RLIMIT_NOFILE)
		if soft < hard:
			resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
		return hard
	except Exception as _:
		return 0

class inotify_resource_manager:
	def __init__(self):
		global DEBUG
		self.current_user_instances = 0
		self.current_user_watches = 0
		self.can_set_max_queued_events = True
		self.can_set_max_user_instances = True
		self.can_set_max_user_watches = True
		self.can_set_max_no_files = True
		self.can_set_max_no_files_user = True
		self.debug = DEBUG
		self.max_queued_events = self.getSysctlValues('fs.inotify.max_queued_events')
		self.max_user_instances = self.getSysctlValues('fs.inotify.max_user_instances')
		self.max_user_watches = self.getSysctlValues('fs.inotify.max_user_watches')
		self.max_no_files = self.getSysctlValues('fs.file-max')
		self.max_no_files_user = raise_open_file_limit()

	def __iter__(self):
		for key in self.__dict__.keys():
			yield key, getattr(self,key)

	def __str__(self):
		# do not include the can_set in the string representation
		return str(dict((k, v) for k, v in self.__dict__.items() if not k.startswith('can_set_')))
	
	def __repr__(self):
		return str(dict(self))

	def getSysctlValues(self,field):
		global tl
		try:
			task = multiCMD.run_command(['sysctl',field],timeout=1,quiet=True,return_object=True)
			rtn = task.stdout
			if self.debug:
				# quiet, so multiCMD shows nothing: sysctl's error text is logged here
				tl.teeprint(log_text(f'sysctl {field}: {rtn}' + (f' {task.stderr}' if task.stderr else '')))
			if rtn and rtn[0]:
				return int(rtn[0].split('=')[-1].strip())
		except Exception as _:
			import traceback
			tl.error(log_text(traceback.format_exc()))
			tl.error(log_text(f'Failed to get {field} value'))
		return 0
	
	def setSysctlValues(self,field,value,value_name):
		global tl
		try:
			if not getattr(self,f'can_set_{value_name}'):
				return False
			if value is ...:
				value = getattr(self,value_name)
			# a limit is only ever raised above a value just read: a read that fails (sysctl past its timeout under load
			# gives 0) writes nothing, as doubling an unknown limit would write 0 over the host's
			rtn = self.getSysctlValues(field)
			if not rtn:
				tl.info(log_text(f'Not setting {field} to {value}: its current value cannot be read'))
				return False
			if rtn >= value:
				tl.info(log_text(f'Current {field} is already {rtn}, at least {value}'))
				setattr(self,value_name,rtn)
				return False
			task = multiCMD.run_command(['sudo','sysctl',f'{field}={value}'],timeout=1,quiet=True,return_object=True)
			rc = task.returncode
			if self.debug:
				# quiet, so multiCMD shows nothing: sudo's and sysctl's error text is logged here
				tl.teeprint(log_text(f'sudo sysctl {field}={value} return code = {rc}' + (f' {task.stderr}' if task.stderr else '')))
			else:
				tl.info(log_text(f'sudo sysctl {field}={value} return code = {rc}'))
			if rc:
				if self.debug:
					tl.teeprint(log_text(f'Failed to set {field} to {value}'))
				else:
					tl.info(log_text(f'Failed to set {field} to {value}'))
				setattr(self,f'can_set_{value_name}',False)
				if rtn:
					setattr(self,value_name,rtn)
				return False
			else:
				tl.teeok(log_text(f'Increased inotify {field} to {value}'))
				setattr(self,value_name,value)
				return True
		except Exception as _:
			try:
				import traceback
				tl.error(log_text(traceback.format_exc()))
				tl.teeerror(log_text(f'Failed to set {field} = {value} for {value_name}'))
				setattr(self,f'can_set_{value_name}',False)
				rtn = self.getSysctlValues(field)
				if rtn:
					setattr(self,value_name,rtn)
				else:
					setattr(self,value_name,-1)
			except Exception as _:
				tl.teeerror(log_text(f'Failed to set {field} value'))
		return False

	def increaseInotifyMaxQueueEvents(self,max_events:int = ...):
		if not self.can_set_max_queued_events:
			return False
		return self.setSysctlValues('fs.inotify.max_queued_events',max_events,'max_queued_events')

	def increaseInotifyMaxUserInstances(self,max_instances:int = ...):
		if not self.can_set_max_user_instances:
			return False
		return self.setSysctlValues('fs.inotify.max_user_instances',max_instances,'max_user_instances')

	def increaseInotifyMaxUserWatches(self,max_watches:int = ...):
		if not self.can_set_max_user_watches:
			return False
		rtn = self.setSysctlValues('fs.inotify.max_user_watches',max_watches,'max_user_watches')
		rtn2 = self.increaseNoFiles(max_watches)
		return rtn and rtn2

	def increaseNoFiles(self,nofile:int = ...):
		global tl
		if not self.can_set_max_no_files_user:
			return False
		if nofile is ...:
			nofile = self.max_no_files
		# attempt to increase the open file limit
		try:
			# check if the current value is less
			if resource.getrlimit(resource.RLIMIT_NOFILE)[0] > nofile:
				if self.debug:
					tl.teeprint(log_text(f'Current open file limit is already higher than {nofile}'))
				else:
					tl.info(log_text(f'Current open file limit is already higher than {nofile}'))
				self.max_no_files = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
				return False
			rtn = self.__increaseSystemNoFiles(nofile)
			resource.setrlimit(resource.RLIMIT_NOFILE, (nofile, nofile))
			tl.teeok(log_text(f'Increased open file limit to {nofile}'))
			self.max_no_files = nofile
			return rtn
		except Exception as _:
			import traceback
			tl.error(log_text(traceback.format_exc()))
			tl.teeerror(log_text(f'Failed to increase open file limit to {nofile}'))
			self.can_set_max_no_files_user = False
			return False

	def __increaseSystemNoFiles(self,nofile:int):
		if not self.can_set_max_no_files:
			return False
		return self.setSysctlValues('fs.file-max',nofile,'max_no_files')

	def increaseUserInstances(self,count:int = 1):
		self.current_user_instances += count
		if self.max_user_instances <= self.current_user_instances:
			self.increaseInotifyMaxUserInstances(self.max_user_instances * 2)
		return self.current_user_instances
	
	def decreaseUserInstances(self,count:int = 1):
		self.current_user_instances -= count
		return self.current_user_instances
	
	def increaseUserWatches(self,count:int = 1):
		self.current_user_watches += count
		if self.max_user_watches <= self.current_user_watches:
			self.increaseInotifyMaxUserWatches(self.max_user_watches * 2)
		return self.current_user_watches
	
	def decreaseUserWatches(self,count:int = 1):
		self.current_user_watches -= count
		return self.current_user_watches

class inotify_usage:
	'''
	What one watchFolder run took from the shared inotify_resource_manager, which it forwards everything to.
	Closing a run's inotify instance frees all of its watches, so leaving the with block gives back exactly what the run
	counted, however it ends: a job's retries do not add up in the shared counts.
	'''
	def __init__(self, irm:inotify_resource_manager):
		self.irm = irm
		self.instances = 0
		self.watches = 0

	def __getattr__(self, name):
		return getattr(self.irm, name)

	def __enter__(self):
		return self

	def __exit__(self, *exc_info):
		self.irm.decreaseUserWatches(self.watches)
		self.irm.decreaseUserInstances(self.instances)
		self.watches = self.instances = 0
		return False

	def increaseUserInstances(self,count:int = 1):
		self.instances += count
		return self.irm.increaseUserInstances(count)

	def decreaseUserInstances(self,count:int = 1):
		self.instances -= count
		return self.irm.decreaseUserInstances(count)

	def increaseUserWatches(self,count:int = 1):
		self.watches += count
		return self.irm.increaseUserWatches(count)

	def decreaseUserWatches(self,count:int = 1):
		self.watches -= count
		return self.irm.decreaseUserWatches(count)

class WatchNotes:
	'''
	What one watch's walks saw against what its events said, and the watches whose paths may not be their folders' until
	the kernel holds no event for it ( watchFolder()'s settle() ):
	found: wd -> the path a walk met the watch's folder at, another than the events gave it (they may still bring it
	there); found_takes: wd -> the take count the watcher knew at the read that noted it.
	leaving: the watches of a folder that left the tree or its place, removed at the settle if not at their path.
	doubtful: wd -> its path before the first folder move that took it from a path that held more than one watch, or
	its path when its folder's IN_MOVE_SELF found it not there (a move the events did not follow).
	outgoing: wd -> how many pending move-outs hold it (a folder moved out, then its old parent renamed: two).
	A watch that leaves the watch map leaves all of them ( forget() ).
	'''
	__slots__ = ('found', 'found_takes', 'leaving', 'doubtful', 'outgoing')

	def __init__(self):
		self.found = {}
		self.found_takes = {}
		self.leaving = set()
		self.doubtful = {}
		self.outgoing = {}

	def guarded(self, *wds) -> bool:
		'''
		Whether one of wds may report its events at another folder's path: found, leaving, doubtful, or held by a
		pending move-out.

		Examples:
			>>> notes = WatchNotes()
			>>> notes.hold((1, 2)); notes.hold((2,)); notes.release((1, 2))
			>>> notes.guarded(1), notes.guarded(2), notes.outgoing
			(False, True, {2: 1})
			>>> notes.release((2,)); notes.release((2, 9))
			>>> notes.guarded(2), notes.outgoing
			(False, {})
		'''
		return any(wd in self.found or wd in self.outgoing or wd in self.leaving or wd in self.doubtful for wd in wds)

	def hold(self, wds):
		'''A move-out read: its watches are outgoing until it lets them go, once.'''
		for wd in wds:
			self.outgoing[wd] = self.outgoing.get(wd, 0) + 1

	def release(self, wds):
		'''A move-out paired, expired or evicted: it lets its watches go. A watch gone already ( forget() ) is passed over.'''
		for wd in wds:
			left = self.outgoing.get(wd, 0) - 1
			if left > 0:
				self.outgoing[wd] = left
			else:
				self.outgoing.pop(wd, None)

	def forget(self, wd):
		'''The watch wd left the watch map.'''
		self.found.pop(wd, None)
		self.found_takes.pop(wd, None)
		self.leaving.discard(wd)
		self.doubtful.pop(wd, None)
		self.outgoing.pop(wd, None)

#%% ---- Watcher ----
def watcher(monitor_fs_flag:threading.Event,monitor_path:str,to_process:ChangeEventQueue,to_process_lock:threading.Lock,to_process_flag:threading.Event,irm:inotify_resource_manager,min_snapshot_delay_seconds:int=DEFAULT_SNAPSHOT_DELAY,max_shapshot_delay_seconds:int=DEFAULT_MAX_DELAY,startup:JobStartup = None,job:JobControl = None,monitor_signature:str = None):
	global GREEN_LIGHT
	# main monitoring function to deal with one reverb. with a job, a failure stops only that job, and so does the job failing
	running = GREEN_LIGHT.is_set if job is None else job.should_run
	root_lost = False
	# when the maximum delay counts from: a new watch after an overflow counts from the old watch's last take, or events
	# that never pause, with overflows the sysctl cannot stop, would put the batch off for ever ( watchFolder() )
	clock = [None]
	while running():
		# the backuper can wait for the same path (at its start, with a batch pending, or idle): the older wait alerts
		if not wait_for_path(job, monitor_fs_flag, monitor_path, 'monitored filesystem not ready'):
			return False
		skip_list = watching = None
		if startup is not None:
			# no watch is added until the backuper has loaded the job's skip list
			while running() and not startup.loaded.is_set():
				startup.loaded.wait(POLL_WAIT_SECONDS)
			if startup.loaded.is_set() and startup.failed:
				# only this job stops: the other jobs keep running
				watcherTeeLogToTl(monitor_path,f'Skip list for {monitor_path} failed to load, not watching it',error=True)
				if job is not None:
					# the same failure the backuper reports, so whichever thread reports first, the job sees one verdict
					job.fail(startup.failure_reason, permanent=startup.permanent)
				return False
			skip_list, watching = startup.skip_list, startup.watching
		if not running():
			watcherTeeLogToTl(monitor_path,f'Exiting watcher thread for {monitor_path}',ok=True)
			return False
		result = watchFolder(monitor_path=monitor_path,to_process=to_process,to_process_lock=to_process_lock,to_process_flag=to_process_flag,irm=irm,min_snapshot_delay_seconds=min_snapshot_delay_seconds,max_shapshot_delay_seconds=max_shapshot_delay_seconds,skip_list=skip_list,watching=watching,job=job,root_returned=root_lost,clock=clock)
		if result == WATCH_RESULT_INIT_FAILED or result is False:
			if job is None:
				watcherTeeLogToTl(monitor_path,f'Watch init/loop failed for {monitor_path}; requesting shutdown',error=True)
				GREEN_LIGHT.clear()
			else:
				watcherTeeLogToTl(monitor_path,f'Watch init/loop failed for {monitor_path}',error=True)
				job.fail(f'watching {monitor_path} failed')
			return False
		# the self_destruct event queued for it changes nothing in the vault: the next watch of the root compares it. so
		# after an overflow: the next watch is a new instance, which takes the raised queue limit, and walks the tree
		root_lost = result in (WATCH_RESULT_SELF_DESTRUCT, WATCH_RESULT_OVERFLOW)
		if result != WATCH_RESULT_OVERFLOW:
			clock[0] = None
		if result == WATCH_RESULT_SELF_DESTRUCT:
			watcherTeeLogToTl(monitor_path,f'Watch root disappeared for {monitor_path}; waiting for filesystem recovery',error=True)
			if monitor_signature is not None:
				# the flag stays set until the monitor sees the mount table change, which would let the wait pass at once
				FS_SIGNATURE_MONITOR.invalidate(monitor_path, monitor_signature)

def watchFolder(monitor_path:str,to_process:ChangeEventQueue,to_process_lock:threading.Lock,to_process_flag:threading.Event,irm:inotify_resource_manager,min_snapshot_delay_seconds:int=DEFAULT_SNAPSHOT_DELAY,max_shapshot_delay_seconds:int=DEFAULT_MAX_DELAY,skip_list:'SkipList' = None,watching:threading.Event = None,job:JobControl = None,root_returned:bool = False,clock:list = None):
	'''
	Watch monitor_path and queue its changes for the backuper until told to stop; returns a WATCH_RESULT_*.
	clock is a one-item list holding the monotonic time the maximum delay counts from: None starts it now; it moves at
	each take, so watcher() can hand it to the watch it starts after an overflow.
	'''
	global COOKIE_DICT_MAX_SIZE
	global DEBUG
	global GREEN_LIGHT
	flags = inotify_simple.flags
	watch_flags = flags.MODIFY | flags.ATTRIB | flags.MOVED_FROM | flags.MOVED_TO | flags.CREATE | flags.DELETE | flags.DELETE_SELF | flags.MOVE_SELF | flags.UNMOUNT | flags.Q_OVERFLOW
	selfDestructMask = flags.UNMOUNT | flags.DELETE_SELF | flags.MOVE_SELF
	cookieDic = OrderedDict()
	wdDic = {}
	pendingMoveFromEvents = OrderedDict()
	# the same move-outs by normalized path (path -> {cookie: None}, oldest first), so a create finds those at its path
	# without going through all of them. a path can have more than one: a folder renamed in brings another entry there
	pendingMoveFromPaths = {}
	def add_pending_move_from(cookie,change_event:ChangeEvent):
		pop_pending_move_from(cookie)
		pendingMoveFromEvents[cookie] = change_event
		pendingMoveFromPaths.setdefault(change_event.path.rstrip('/'),{})[cookie] = None
	def pop_pending_move_from(cookie) -> ChangeEvent:
		change_event = pendingMoveFromEvents.pop(cookie,None)
		if change_event is not None:
			path_norm = change_event.path.rstrip('/')
			cookies = pendingMoveFromPaths.get(path_norm)
			if cookies is not None:
				cookies.pop(cookie,None)
				if not cookies:
					del pendingMoveFromPaths[path_norm]
		return change_event
	def forget_moved_away(cookie_value):
		# the folder left for a place with no watch (out of the tree, or into a skipped folder) and took its watches
		# along: they would report its new contents under the old path. what under that path was unwatched is gone too
		if cookie_value.isDir:
			forget_unwatched_under(unwatched,cookie_value.path)
		# they go once the queue is empty, each one not where its path says by then ( settle() )
		notes.release(cookie_value.wds)
		leave(cookie_value.wds)
	def leave(wds):
		notes.leaving.update(wd for wd in wds if wd in wdDic)
	def move_watches(old_path:str, new_path:str) -> list:
		'''
		A folder move the events report: every watch at or under its old path goes with it; returns them, as (wd, path
		before). When the old path held more than one watch (a swap by RENAME_EXCHANGE, or a folder moved onto the place
		of one that just left) the events do not say which one moved: each watch the move took is doubtful, with its path
		before the first such move, for settle() to put where it is.
		'''
		old_path_norm = old_path.rstrip('/')
		old_prefix = old_path_norm + '/'
		new_path_norm = new_path.rstrip('/')
		moved = []
		tops = 0
		for wd, wd_path in wdDic.items():
			wd_path_norm = wd_path.rstrip('/')
			if wd_path_norm == old_path_norm:
				new_wd_path = new_path_norm
				tops += 1
			elif wd_path_norm.startswith(old_prefix):
				new_wd_path = new_path_norm + '/' + wd_path_norm[len(old_prefix):]
			else:
				continue
			if wd_path.endswith('/'):
				new_wd_path += '/'
			if DEBUG:
				watcherTeeLogToTl(monitor_path,f'Updating wdDic entry {wd}: {wd_path} -> {new_wd_path}')
			wdDic[wd] = new_wd_path
			moved.append((wd, wd_path))
		if tops > 1:
			for wd, wd_path in moved:
				notes.doubtful.setdefault(wd, wd_path)
		return moved
	def stamp_found():
		# the take count this read knew, for each watch a walk of it found: settle() copies its folder only after a take
		if len(notes.found_takes) != len(notes.found):
			for wd in notes.found:
				notes.found_takes.setdefault(wd, seen_takes)
	blind = object()
	def probe_at(path:str, strays:set, reals:dict):
		# the watch of the folder at path; None: not here (no folder, another one, one with no watch, or one through a
		# symlink); blind: the probe could not look, which is never taken for an absence. reals: through_link()'s
		# real paths of the parents, shared by one settle's probes (a MOVE_SELF probe passes its own)
		try:
			wd = inotify_obj.add_watch(path.rstrip('/') or '/', probe_flags)
		except OSError as error:
			return None if error.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP) else blind
		if wd not in wdDic:
			# a folder there with no watch: the probe's own goes again ( drop_strays() )
			strays.add(wd)
			return None
		return None if through_link(path, reals) else wd
	def drop_strays(strays:set):
		for wd in strays:
			try:
				inotify_obj.rm_watch(wd)
			except OSError:
				pass
	def at_or_under(path_norm:str, tops:set) -> bool:
		# whether path_norm (normalized, in the tree) or a folder above it, up to the root, is one of tops
		while path_norm not in tops:
			if path_norm == root_norm or path_norm == '/':
				return False
			path_norm = os.path.dirname(path_norm)
		return True
	def through_link(path:str, reals:dict) -> bool:
		# whether a folder below the root on the way to path is a symlink: add_watch follows it, as IN_DONT_FOLLOW covers the
		# last name only, and the walk never does, so the watch it gives is not of the tree's folder at that path
		path_norm = path.rstrip('/') or '/'
		if path_norm == root_norm:
			return False
		want = root_real.rstrip('/') + path_norm[len(root_norm.rstrip('/')):]
		# the probe found a folder at the last name (IN_ONLYDIR with IN_DONT_FOLLOW), so only the folders above it can be
		# links: one realpath for each parent, shared by the probes given the same reals
		parent, _, name = path_norm.rpartition('/')
		real = reals.get(parent)
		if real is None:
			real = reals[parent] = os.path.realpath(parent or '/')
		return real.rstrip('/') + '/' + name != want
	def settle():
		'''
		Once the kernel holds no event for this watch (FIONREAD), the map holds all the events said about every change
		so far, so a probe now sees what they would say: put each found watch where its walk found it, each doubtful one
		where it is, and remove each leaving watch not at its path. A found or doubtful watch found at neither its place
		nor its path left with its folder, and so did each watch its path holds: they leave, but for those at their
		paths. A folder whose watch was put in place is walked, as its events came at another path meanwhile, and copied
		where the batch does not copy it already.
		Each probe stands on its own, with no retry: a probe that finds a leaving watch not at its path, on a queue that
		was empty when the settle began, means its folder is not there, and a folder that comes back while the probes run
		comes back by a rename whose events come next: its move-in walks it again, and copies it if from outside.
		'''
		stamp_found()
		if not (notes.found or notes.leaving or notes.doubtful) or queued_events(inotify_obj):
			return
		strays = set()
		reals = {}
		def probe(path:str):
			return probe_at(path, strays, reals)
		# the folders whose watch is put in place here, each with whether the batch needs a copy of it
		placed = []
		with to_process_lock:
			takes = to_process.takes
		# 1. found: each watch the probe finds where its walk saw it goes there. one not there moved on before the queue
		# emptied, by a move its events matched at its path, not there (its paths are moved_on, below)
		kept = {}
		# the paths of the found and doubtful watches whose folders left them: what each holds, by the map, may have gone
		# with it, and the walk that found it could not list what moved on before it got there
		moved_on = set()
		for wd, place in notes.found.items():
			path = wdDic.get(wd)
			if path is None or path.rstrip('/') == place.rstrip('/'):
				continue
			got = probe(place)
			if got is blind:
				kept[wd] = place
			elif got == wd:
				wdDic[wd] = place
				# into newDirWDs now, as step 5's walk would put it: its folder can leave from a new folder before that walk
				newDirWDs.add(wd)
				# the probe just saw where it is: a rename that left it doubtful is settled too
				notes.doubtful.pop(wd, None)
				# with no take since the read that noted it, the batch holds the create whose walk noted it
				placed.append((place.rstrip('/'), notes.found_takes.get(wd, seen_takes) != takes))
			else:
				moved_on.add(path.rstrip('/') or '/')
		notes.found_takes = {wd: notes.found_takes.get(wd, seen_takes) for wd in kept}
		notes.found.clear()
		notes.found.update(kept)
		# 2. doubtful: every path one of them holds or held before is probed, and each goes where a probe finds it
		if notes.doubtful:
			paths = {}
			for wd, before in notes.doubtful.items():
				for path in (wdDic.get(wd), before):
					if path is not None:
						paths.setdefault(path.rstrip('/') or '/', path)
			where = {}
			unseen = set()
			for path_norm, path in paths.items():
				got = probe(path)
				if got is blind:
					unseen.add(path_norm)
				elif got in notes.doubtful:
					where.setdefault(got, path)
			kept = {}
			for wd, before in notes.doubtful.items():
				path = wdDic.get(wd)
				if path is None:
					continue
				if wd in where:
					if where[wd].rstrip('/') != path.rstrip('/'):
						wdDic[wd] = where[wd]
						newDirWDs.add(wd)
						# the batch recorded the swap as moves, which a change that keeps size, mtime and tail outlives
						placed.append((where[wd].rstrip('/'), True))
				elif (path.rstrip('/') or '/') in unseen or (before.rstrip('/') or '/') in unseen or wd in notes.found:
					# a found one stays for the walk that found it, whose place could not be probed
					kept[wd] = before
				else:
					# its folder left the tree, or a place no walk has reached yet
					moved_on.add(path.rstrip('/') or '/')
			notes.doubtful.clear()
			notes.doubtful.update(kept)
		if moved_on:
			# one pass over the map: the watches at or under those paths leave, but for those at their paths. no set names
			# them all (the map keeps no parent to children view, which would be state for each watch at rest). only the
			# outermost paths: one under another adds nothing to the prefix test, and each costs it a comparison per watch
			# (10,001 nested paths on a map of 30,001: 0.50 s, against 0.9 ms with the outermost one). a path is at a top
			# with or without its trailing slash
			outer = set()
			for top in sorted(moved_on, key=len):
				if not at_or_under(top, outer):
					outer.add(top)
			tops = tuple(top + '/' if top != '/' else '/' for top in outer)
			for wd, path in wdDic.items():
				if path in outer or path.startswith(tops):
					notes.leaving.add(wd)
		# 3. leaving: each one not at its path goes, at most half the queue's limit at a time, as each removal queues an
		# IN_IGNORED: the other half is for the tree's events until the next read takes them
		gone = []
		for wd in list(notes.leaving):
			path = wdDic.get(wd)
			if path is None:
				notes.leaving.discard(wd)
				continue
			if wd in notes.found or wd in notes.doubtful:
				# its walk's place, or a path it holds or held, could not be probed (steps 1 and 2): it waits for that
				continue
			if len(gone) + len(strays) >= removal_cap:
				break
			got = probe(path)
			if got is blind:
				continue
			notes.leaving.discard(wd)
			if got != wd:
				gone.append(wd)
		remove_watches(inotify_obj,wdDic,irm,gone,notes.forget)
		# 4. the probes' own watches
		drop_strays(strays)
		# 5. each folder put in place is watched in full, outermost first and once, as what was made in it while its
		# events came at another path has no watch, then copied where the batch needs it
		walked = set()
		copied = set()
		for place, copy in sorted(placed):
			if not at_or_under(place, walked):
				walked.add(place)
				# into newDirWDs: the batch holds a create that copies it (this one, or the one whose walk noted it)
				initializeFolderWatchers(inotify_obj,place,wdDic,irm,watch_flags,newDirWDs,skip_list=skip_list,job_name=job_name,unwatched=unwatched,found=notes.found,follow_root=False)
			if copy and not at_or_under(place, copied):
				copied.add(place)
				watcherTeeLogToTl(monitor_path,f'Copying {place}: its changes came at another path until the event queue ran empty')
				# after its walk: a change made after the copy passed it raises its event
				append_change_event(to_process, to_process_lock, ChangeEvent(time.monotonic(),True,'create',place,None))
		stamp_found()
	def queue_pending_move_from_at(path:str,monTime:float):
		# something new is at the path a folder or file moved away from: that move was not a deletion that can wait,
		# or the delete it expires into would land after this create and remove what is there
		for cookie in list(pendingMoveFromPaths.get(path.rstrip('/'),())):
			expire_move_out(cookie)
	def expire_move_out(cookie):
		if DEBUG:
			watcherTeeLogToTl(monitor_path,f'Adding expired unmatched move_from as delete for cookie {cookie}')
		# also drop the cookie so a late MOVED_TO is treated as a create instead of a move from a deleted source
		cookie_value = cookieDic.pop(cookie,None)
		if cookie_value is not None:
			# gone before its delete is queued
			forget_moved_away(cookie_value)
		append_change_event(to_process, to_process_lock, pop_pending_move_from(cookie))
	newDirWDs = set()
	# the folders of newDirWDs whose discarded events were logged: one line per folder until a take clears both, as one
	# busy new folder (a test run's traces) wrote hundreds of thousands of lines
	discardLoggedWDs = set()
	# the folders that exist and that this watcher should watch but does not (unreadable, or their watch failed): no event
	# reports a change in them, so while it holds one, for its whole life, it publishes no read time
	unwatched = set()
	# what the walks saw against what the events said, settled once the kernel holds no event ( settle() )
	notes = WatchNotes()
	# the probes of settle() look a folder up, never follow a symlink at its last name, and take the watch's own mask
	probe_flags = watch_flags | flags.ONLYDIR | flags.DONT_FOLLOW
	root_norm = monitor_path.rstrip('/') or '/'
	root_real = os.path.realpath(root_norm)
	# the takes this watcher knows of: one made before it started says nothing of the folders it creates
	with to_process_lock:
		seen_takes = to_process.takes
	move_pair_timeout = max(min_snapshot_delay_seconds, MOVE_PAIR_TIMEOUT_SECONDS)
	# the inner mounts followed (path -> fingerprint), from a table read before any watch is added: every mount change
	# after it shows in a table the monitor hands over later. on a mergerfs pool, the mounts under its disks below the
	# monitored path's place too, its disks read with that table ( watched_pool(), which reads none off a pool ), and kept for the next
	# table's read to fall back on
	start_table = current_mount_table()
	pool_seen = [watched_pool(monitor_path, start_table, None)]
	inner_mounts = watched_inner_mounts(start_table, monitor_path, skip_list, pool=pool_seen[0])
	# the newest mount table from the monitor, until the loop takes it
	latest_mount_table = [None]
	mount_table_lock = threading.Lock()
	def store_mount_table(mount_table):
		with mount_table_lock:
			latest_mount_table[0] = mount_table
	irm = inotify_usage(irm)
	irm.increaseUserInstances()
	# the kernel reads its queue limit only when an instance is made: settle() removes at most half of this one's at a time
	# (16,384, the kernel's default, if the sysctl could not be read)
	removal_cap = max((irm.max_queued_events if irm.max_queued_events > 0 else 16384) // 2, 1)
	with irm, inotify_simple.INotify() as inotify_obj, FS_SIGNATURE_MONITOR.subscription(store_mount_table):
		job_name = None if job is None else job.job_name
		mainWatchDescriptor = initializeFolderWatchers(inotify_obj,monitor_path,wdDic,irm,watch_flags,skip_list=skip_list,job_name=job_name,unwatched=unwatched)
		if mainWatchDescriptor == -1:
			watcherTeeLogToTl(monitor_path,f'Failed to initialize folder watchers for {monitor_path}',error=True)
			return WATCH_RESULT_INIT_FAILED
		if watching is not None:
			watching.set()
		if root_returned:
			# the root came back after it was lost (remounted, or deleted and made again): nothing tells what changed in
			# it meanwhile, so the backuper compares the whole tree with the vault, now that its changes are watched
			append_change_event(to_process, to_process_lock, ChangeEvent(time.monotonic(),False,'full_scan',monitor_path,None))
		lastReadTime = time.monotonic()
		lastProcessTime = time.monotonic() if clock is None or clock[0] is None else clock[0]
		if clock is not None:
			clock[0] = lastProcessTime
		# with a job, also stop once it failed, so its supervisor can join this thread
		running = GREEN_LIGHT.is_set if job is None else job.should_run
		while running():
			read_delay = max(min(POLL_WAIT_SECONDS, min_snapshot_delay_seconds), 0.00001)
			# every change made before this moment is in this read or an earlier one
			read_began = time.time_ns()
			events =  inotify_obj.read(timeout=read_delay * 1000)
			with to_process_lock:
				taken = to_process.takes != seen_takes
				seen_takes = to_process.takes
			if taken:
				# a batch was taken, signalled or not (the backuper's startup take, or one a predecessor's flag asked
				# for), so its recursive folder copies run from now on: record events in those folders again. right after
				# the read: an event read before the take happened before it, and the copy holds it; one read after it
				# may come after the copy passed its entry, and is kept (a kept duplicate costs nothing)
				newDirWDs.clear()
				discardLoggedWDs.clear()
				lastProcessTime = time.monotonic()
				if clock is not None:
					clock[0] = lastProcessTime
			with mount_table_lock:
				mount_table, latest_mount_table[0] = latest_mount_table[0], None
			if mount_table is not None and follow_inner_mounts(inotify_obj,monitor_path,mount_table,inner_mounts,pool_seen,wdDic,irm,watch_flags,to_process,to_process_lock,skip_list,job_name,unwatched,found=notes.found,forget=notes.forget):
				# like an event, so the backuper waits for the tree to settle before comparing the folders
				lastReadTime = time.monotonic()
			now = time.monotonic()
			expired_move_cookies = [cookie for cookie, change_event in pendingMoveFromEvents.items() if now - change_event.monotonic_time > move_pair_timeout]
			for cookie in expired_move_cookies:
				expire_move_out(cookie)
			if not events:
				quiet = time.monotonic() - lastReadTime > min_snapshot_delay_seconds
				if quiet:
					# a rename queues its move-in right after its move-out, so once a read finds the tree quiet no pair is
					# still coming: no grace is needed. each move-out still held is its delete now, in this batch, even
					# one signalled and not taken yet, rather than a phantom at its old place until the pair timeout
					for cookie in list(pendingMoveFromEvents):
						expire_move_out(cookie)
				# before the stamp below: its claim covers every change made before this read, the settle's copies too
				settle()
				# nothing more is pending from this read, so its time is the batch's matched time (none while a folder is
				# unwatched), and no pair is still coming for a move-out held now
				with to_process_lock:
					to_process.read_wall_ns = None if unwatched else read_began
					to_process.pending_move_outs = set(pendingMoveFromPaths)
				if quiet and to_process and not to_process_flag.is_set():
					watcherTeeLogToTl(monitor_path,'Timeout elapsed, signaling backuper to process')
					to_process_flag.set()
				continue
			if to_process and not to_process_flag.is_set() and time.monotonic() - lastProcessTime > max_shapshot_delay_seconds:
				watcherTeeLogToTl(monitor_path,'Max Delay timeout elapsed, signaling backuper to process')
				to_process_flag.set()
			lastReadTime = time.monotonic()
			if DEBUG:
				decodedEvents = [[event.wd, flags.from_mask(event.mask),event.cookie, event.name] for event in events]
				watcherTeeLogToTl(monitor_path,'\n'+multiCMD.pretty_format_table(decodedEvents,header=['wd', 'mask','cookie','name']))
			monTime = time.monotonic()
			for event in events:
				if event.mask & flags.Q_OVERFLOW:
					watcherTeeLogToTl(monitor_path,'Queue overflow, event maybe lost',error=True)
					watcherTeeLogToTl(monitor_path,'Attempting to increase inotify max_queued_events')
					irm.increaseInotifyMaxQueueEvents(irm.max_queued_events * 2)
					# events were lost: request a full rescan so the backuper delta-generates against the latest version
					append_change_event(to_process, to_process_lock, ChangeEvent(monTime,False,'full_scan',monitor_path,None))
					# nothing tells what the lost events did to the watches: a new instance (which takes the raised limit)
					# watches the tree afresh, as after a lost root, and the comparison queued here covers its walk
					watcherTeeLogToTl(monitor_path,'Watching the tree again after the overflow')
					return WATCH_RESULT_OVERFLOW
				isDir = True if event.mask & flags.ISDIR else False
				if event.mask & selfDestructMask:
					if event.wd == mainWatchDescriptor:
						# if UNMOUNT or IGNORED or DELETE_SELF, MOVE_SELF, return false
						watcherTeeLogToTl(monitor_path,'Main dir self destruct event detected, terminating')
						append_change_event(to_process, to_process_lock, ChangeEvent(monTime,isDir,'self_destruct',monitor_path,None))
						return WATCH_RESULT_SELF_DESTRUCT
					elif event.mask & flags.DELETE_SELF:
						watcherTeeLogToTl(monitor_path,f'Sub dir delete self event detected, removing watch for {wdDic.get(event.wd,None)}')
						if wdDic.pop(event.wd, None) is not None:
							irm.decreaseUserWatches()
							notes.forget(event.wd)
						continue
					elif event.mask & flags.UNMOUNT:
						# the disk mounted inside the tree went away and took this watch along. watching the path again
						# here raised for each of its folders that is gone now; the mount table change re-watches the
						# mount point folder it uncovers (follow_inner_mounts)
						if event.wd in wdDic:
							watcherTeeLogToTl(monitor_path,f'Sub dir unmount event detected, dropping the watch for {wdDic[event.wd]}')
							del wdDic[event.wd]
							irm.decreaseUserWatches()
							notes.forget(event.wd)
						elif DEBUG:
							# follow_inner_mounts already removed it, with every other watch of the disk: one line per folder
							watcherTeeLogToTl(monitor_path,f'Sub dir unmount event detected, but watch not in wdDic found for {event.wd}')
						continue
					elif event.mask & flags.MOVE_SELF:
						# this watch's folder was renamed, as the kernel tells its own watch after the rename's MOVED_FROM and
						# MOVED_TO. the events may have left the watch at a path its folder is not at (a move read in a folder
						# made since the last take keeps no cookie; one read at a path the events lag behind holds another
						# folder's watches; an ancestor's move-out that pairs takes it along; a move-out pending at its path
						# may be another folder's), and no condition tells those apart from a move they followed, so a probe
						# looks, every time: unless the watch is there, settle() looks for it ( its step 2; a found one that
						# step 1 puts in place is settled there ). one whose own move-out is pending is not there, and leaves
						# by the settle; its expiry then passes over its gone watches
						path = wdDic.get(event.wd)
						if path is not None:
							strays = set()
							if probe_at(path, strays, {}) != event.wd:
								notes.doubtful.setdefault(event.wd, path)
							drop_strays(strays)
						continue
				if not event.name:
					if event.mask & flags.IGNORED:
						# the kernel dropped a watch, as ours do when we remove one or its folder is deleted
						if DEBUG:
							watcherTeeLogToTl(monitor_path,f'Watch {event.wd} ignored by the kernel')
						continue
					# a chmod or touch of a watched folder comes to its own watch with no name, and, with its name, to its
					# parent's watch when the parent is watched (the monitored root's parent is not, and the parent of the top
					# folder of a filesystem mounted inside the tree is told nothing of it): one line per folder, so a chmod -R
					# of thousands writes thousands
					if DEBUG:
						watcherTeeLogToTl(monitor_path,'Event name not found, ignoring event')
					continue
				if event.wd not in wdDic:
					watcherTeeLogToTl(monitor_path,f'Watch descriptor {event.wd} not found, ignoring event')
					continue
				eventPath = os.path.join(wdDic[event.wd],event.name)
				skipped = skip_list is not None and skip_list.skips_path(eventPath,isDir)
				if event.wd in newDirWDs:
					if event.wd not in discardLoggedWDs:
						discardLoggedWDs.add(event.wd)
						watcherTeeLogToTl(monitor_path,f'Discarding events for new recursive folder {wdDic[event.wd]} until its copy runs')
					if isDir and event.mask & flags.MOVED_TO and event.cookie in cookieDic:
						# a folder moved in from the tree: the recursive copy holds it, and its source stays in cookieDic so it
						# still expires into its delete. it lets its watches go here, once, so its expiry lets go of nothing
						cookie_value = cookieDic[event.cookie]
						if skipped:
							# not watched there: they go once the queue is empty
							notes.release(cookie_value.wds)
							leave(cookie_value.wds)
							leave(watches_under(wdDic,cookie_value.path))
							cookieDic[event.cookie] = cookie_value._replace(wds=())
						elif not notes.guarded(cookie_value.wd, event.wd):
							# its watches go with it, as the events say, and its events are discarded with the new folder's
							newDirWDs.update(wd for wd, _ in move_watches(cookie_value.path, eventPath))
							notes.release(cookie_value.wds)
							cookieDic[event.cookie] = cookie_value._replace(wds=())
						forget_unwatched_under(unwatched,cookie_value.path)
					if isDir and not skipped and event.mask & (flags.CREATE | flags.MOVED_TO):
						# the recursive copy holds this folder, but it still needs watches for later changes. a watch the walk
						# finds held at another path stays where the events put it until they bring it, or settle() does
						initializeFolderWatchers(inotify_obj,eventPath,wdDic,irm,watch_flags,newDirWDs,skip_list=skip_list,job_name=job_name,unwatched=unwatched,found=notes.found,follow_root=False)
						# a take since this read: its copy may have passed this folder before the watch above, so the next batch compares it
						with to_process_lock:
							if to_process.takes != seen_takes:
								to_process.append(ChangeEvent(monTime,True,'scan',eventPath,None))
					if isDir and event.mask & flags.MOVED_FROM and unwatched and (eventPath.rstrip('/') or '/') in unwatched:
						# no cookie is kept (the new folder's copy holds what it was), and the kernel tells the moved folder's own
						# watch (IN_MOVE_SELF, above), which this one lacks, as adding it failed: its subfolders' watches, at or
						# under its path, go once the queue is empty, but for those a walk finds in the tree by then
						leave(watches_under(wdDic,eventPath))
					if isDir and event.mask & (flags.DELETE | flags.MOVED_FROM):
						# gone from here; its new place, if in the tree, is walked when its move-in is read
						forget_unwatched_under(unwatched,eventPath)
					continue
				if skipped and not event.mask & (flags.MOVED_FROM | flags.MOVED_TO):
					if DEBUG:
						watcherTeeLogToTl(monitor_path,f'Skipping event for skipped path {eventPath}')
					continue
				if event.mask & flags.CREATE:
					if DEBUG:
						watcherTeeLogToTl(monitor_path,f'Create event detected for {eventPath}')
					queue_pending_move_from_at(eventPath,monTime)
					if isDir:
						initializeFolderWatchers(inotify_obj,eventPath,wdDic,irm,watch_flags,newDirWDs,skip_list=skip_list,job_name=job_name,unwatched=unwatched,found=notes.found,follow_root=False)
					append_change_event(to_process, to_process_lock, ChangeEvent(monTime,isDir,'create',eventPath,None))
				elif event.mask & flags.DELETE:
					if DEBUG:
						watcherTeeLogToTl(monitor_path,f'Delete event detected for {eventPath}')
					if isDir:
						# the kernel drops its watch; a folder in it that was unwatched is gone with it
						forget_unwatched_under(unwatched,eventPath)
					append_change_event(to_process, to_process_lock, ChangeEvent(monTime,isDir,'delete',eventPath,None))
				elif event.mask & flags.ATTRIB:
					if DEBUG:
						watcherTeeLogToTl(monitor_path,f'Attrib event detected for {eventPath}')
					append_change_event(to_process, to_process_lock, ChangeEvent(monTime,isDir,'attrib',eventPath,None))
				elif event.mask & flags.MOVED_FROM:
					if skipped:
						# no cookie is recorded, so a matching MOVED_TO is handled as a create
						if DEBUG:
							watcherTeeLogToTl(monitor_path,f'Skipping move from event for skipped path {eventPath}')
						continue
					if DEBUG:
						watcherTeeLogToTl(monitor_path,f'Move from event detected for {eventPath}')
					cookieDic[event.cookie] = COOKIE_VALUE(event.wd,eventPath,isDir,watches_under(wdDic,eventPath) if isDir else ())
					# they left with it: until it lets them go, a move they report is not renamed in the vault
					notes.hold(cookieDic[event.cookie].wds)
					while len(cookieDic) > COOKIE_DICT_MAX_SIZE:
						watcherTeeLogToTl(monitor_path,'Cookie dictionary is full, popping oldest item')
						evicted_cookie,cookie_value = cookieDic.popitem(last=False)
						# drop the matching pending move_from so its expiry does not emit a second delete
						pop_pending_move_from(evicted_cookie)
						if DEBUG:
							watcherTeeLogToTl(monitor_path,f'Adding delete event for {cookie_value.path}')
						forget_moved_away(cookie_value)
						append_change_event(to_process, to_process_lock, ChangeEvent(monTime,cookie_value.isDir,'delete',cookie_value.path,None))
					#append_change_event(to_process, to_process_lock, ChangeEvent(monTime,isDir,'move',eventPath,None))
					add_pending_move_from(event.cookie,ChangeEvent(monTime,isDir,'delete',eventPath,None))
				elif event.mask & flags.MOVED_TO:
					if DEBUG:
						watcherTeeLogToTl(monitor_path,f'Move to event detected for {eventPath}')
					if skipped:
						# the destination is not backed up: a known source is gone from the backup, otherwise there is nothing to record
						if event.cookie in cookieDic:
							cookie_value = cookieDic.pop(event.cookie)
							pop_pending_move_from(event.cookie)
							append_change_event(to_process, to_process_lock, ChangeEvent(monTime,cookie_value.isDir,'delete',cookie_value.path,None))
							if cookie_value.isDir:
								# not watched there: they go once the queue is empty ( settle() )
								notes.release(cookie_value.wds)
								leave(cookie_value.wds)
								leave(watches_under(wdDic,cookie_value.path))
								forget_unwatched_under(unwatched,cookie_value.path)
						elif DEBUG:
							watcherTeeLogToTl(monitor_path,f'Skipping move to event for skipped path {eventPath}')
						continue
					if event.cookie in cookieDic and notes.guarded(cookieDic[event.cookie].wd, event.wd):
						# the folder it left or the one it came to may not be at its path: a delete and a create, never a rename
						watcherTeeLogToTl(monitor_path,f'Copying {eventPath}, moved from {cookieDic[event.cookie].path}: a watch of the move is not settled')
						expire_move_out(event.cookie)
					if event.cookie in cookieDic:
						if DEBUG:
							watcherTeeLogToTl(monitor_path,f'Cookie found for {event.cookie}')
							watcherTeeLogToTl(monitor_path,f'Adding move event for {cookieDic[event.cookie].path} to {eventPath}')
						cookie_value = cookieDic.pop(event.cookie)
						pop_pending_move_from(event.cookie)
						# what moved away from the destination is gone before the move lands on its name, or its late
						# delete would remove the moved-in entry
						queue_pending_move_from_at(eventPath,monTime)
						# a take waits for the move and its walk: between them it would copy the folder before its watches are in
						# place (mkdir d; mv d e), so a file written then raises no event, and with the move queued after the walk it
						# would hold the folder's changes without their move, and its comparison would drop them as gone
						with to_process_lock:
							to_process.append(ChangeEvent(monTime,isDir,'move',eventPath,cookie_value.path))
							if isDir:
								# every watch at or under the old path goes with it, as the events say, and it lets them go
								move_watches(cookie_value.path, eventPath)
								notes.release(cookie_value.wds)
								forget_unwatched_under(unwatched,cookie_value.path)
								if skip_list is not None and skip_list.location_dependent:
									remove_newly_skipped_watches(inotify_obj,eventPath,wdDic,irm,skip_list,notes.forget)
								# the folder can move before its watches are all in place: renamed before its create was handled
								# (mkdir d; mv d e), while the walk was inside it, or with a subfolder whose create is handled at
								# the old path. this walk watches the rest; a watch it finds held at another path stays there
								# until the events bring it, or settle() does
								initializeFolderWatchers(inotify_obj,eventPath,wdDic,irm,watch_flags,skip_list=skip_list,job_name=job_name,unwatched=unwatched,found=notes.found,new_folders=newDirWDs,follow_root=False)
					else:
						if DEBUG:
							watcherTeeLogToTl(monitor_path,f'Cookie not found for {event.cookie}')
							watcherTeeLogToTl(monitor_path,f'Treating move as create event for {eventPath}')
						queue_pending_move_from_at(eventPath,monTime)
						if isDir:
							initializeFolderWatchers(inotify_obj,eventPath,wdDic,irm,watch_flags,newDirWDs,skip_list=skip_list,job_name=job_name,unwatched=unwatched,found=notes.found,follow_root=False)
						append_change_event(to_process, to_process_lock, ChangeEvent(monTime,isDir,'create',eventPath,None))
				elif event.mask & flags.MODIFY:
					if DEBUG:
						watcherTeeLogToTl(monitor_path,f'Modify event detected for {eventPath}')
					append_change_event(to_process, to_process_lock, ChangeEvent(monTime,isDir,'modify',eventPath,None))
				else:
					watcherTeeLogToTl(monitor_path,f'Unprocessed event {event}')
			# before the stamp below: its claim covers every change made before this read, the settle's copies too
			settle()
			# a pair can straddle one read boundary: a move-out read in this read may still pair in the next one, so only
			# those held since an earlier read are carried (a batch carrying one whose move then came would lose it)
			unpaired = {path for path, cookies in pendingMoveFromPaths.items() if any(pendingMoveFromEvents[cookie].monotonic_time < monTime for cookie in cookies)}
			# every event of this read is queued: a batch taken from now on may claim the vault matched the tree as of read_began,
			# unless a folder is unwatched
			with to_process_lock:
				to_process.read_wall_ns = None if unwatched else read_began
				to_process.pending_move_outs = unpaired
	return WATCH_RESULT_OK

def watcherTeeLogToTl(monitor_path:str,message:str,error=False,ok=False):
	global tl
	global DEBUG
	# the whole line is cut once, so that its notice counts every byte left out
	message = log_text(f'{WATCHER_LOG_PREFIX}| {monitor_path} | {message}')
	if error:
		tl.teeerror(message,callerStackDepth=4)
	elif ok:
		tl.teeok(message,callerStackDepth=4)
	elif DEBUG:
		tl.teeprint(message,callerStackDepth=4)
	else:
		tl.info(message,callerStackDepth=4)

def initializeFolderWatchers(inotify_obj:inotify_simple.INotify,monitor_path:str,wdDic:dict,irm:inotify_resource_manager,watch_flags:int,newDirWds = None,skip_list:'SkipList' = None,job_name:str = None,unwatched:set = None,found:dict = None,new_folders:set = None,follow_root:bool = True):
	'''
	Watch monitor_path and every folder under it that the skip list keeps; returns monitor_path's watch, or -1 without one.
	Each folder's watch is added as the walk reaches it, before the walk reads the folder: a folder made in it afterwards
	raises its create, and one made before is in the walk, so cp -r or tar x racing the walk leaves nothing unwatched.
	A folder the walk cannot read gets no watch from it: nothing can be told about what is in it. One whose watch was held
	before the walk keeps it ( a subfolder renamed after the walk listed its parent ): its own rename or delete event handles it.
	Each folder left unwatched that is still there (unreadable: any error of the walk's but a folder gone, a FolderGone; or
	its watch failed other than by being gone) is added to unwatched when given: no event reports a change in it. The walk
	tells again what under monitor_path is unwatched, so what unwatched held there before goes first ( a folder made again,
	or a disk mounted again, is watched in full ).
	With found (a dict), a watch held at another path than the one the walk finds its folder at stays where the events put
	it, and found gets that path: the walk sees the tree ahead of the events still queued, which may bring it there yet.
	The watcher settles it once the kernel holds no event ( watchFolder()'s settle() ). Without found, as at the first
	walk, the walk puts each watch it finds where it finds it.
	newDirWds gets every watch the walk holds at its path, monitor_path's too: the walk's folders are new. new_folders (the
	watcher's newDirWDs, for a walk not given it as newDirWds) gets each watch the walk adds in a folder whose watch is in it.
	Each folder below monitor_path is watched at its path without the trailing /, with IN_ONLYDIR and IN_DONT_FOLLOW, and
	opened by the walk without following a link ( iter_tree_entries() ): a link that took a folder's place is never watched
	or listed through (its watch fails with ENOTDIR, a folder gone). monitor_path is watched and opened following a link
	when follow_root, as a configured path may be given through one, and like the others when not: a folder the tree just
	made, or an inner mount.
	'''
	if not os.path.exists(monitor_path):
		return -1
	root_norm = monitor_path.rstrip('/') or '/'
	# the watches this walk added, not ones it found held: only those does it take back
	added = set()
	# the walk goes into inner mounts too, so what it drops there it adds back if it still fails
	forget_unwatched_under(unwatched,root_norm)
	no_link_flags = watch_flags | inotify_simple.flags.ONLYDIR | inotify_simple.flags.DONT_FOLLOW
	def watch(folder:str, parent_wd:int = None, follow:bool = False):
		irm.increaseUserWatches()
		try:
			# a path with a trailing / makes the kernel follow a link there whatever the flags
			wd = inotify_obj.add_watch(folder, watch_flags) if follow else inotify_obj.add_watch(folder.rstrip('/') or '/', no_link_flags)
		except Exception as e:
			# a folder made and removed before its watch was added ( ENOENT, or ENOTDIR for one a file or a link replaced )
			# is a normal race that misses nothing, as the folder is gone: an info line. any other failure leaves it unwatched
			gone = getattr(e,'errno',None) in (errno.ENOENT, errno.ENOTDIR)
			watcherTeeLogToTl(monitor_path,f'Failed to add watch for {folder}: {e}',error=not gone)
			# counted above but never taken: an inner mount that keeps failing would add up over a long run
			irm.decreaseUserWatches()
			if unwatched is not None and not gone:
				unwatched.add(folder.rstrip('/') or '/')
			return None
		if wd in wdDic:
			# held already: a folder made while its parent's walk ran is in the walk and raises its create too
			irm.decreaseUserWatches()
			if found is not None and wdDic[wd].rstrip('/') != folder.rstrip('/'):
				# held at another path: the walk sees the tree ahead of the events still queued, which may bring it here
				# yet, so it stays where they put it, and the watcher settles it once they are read
				found[wd] = folder
				return wd
		else:
			added.add(wd)
			if new_folders is not None and parent_wd in new_folders:
				# below a folder made since the last take: its copy holds this one too
				new_folders.add(wd)
		if newDirWds is not None:
			newDirWds.add(wd)
		wdDic[wd] = folder
		return wd
	watcherTeeLogToTl(monitor_path,f'Adding watch for {monitor_path}')
	parentWatchDescriptor = watch(monitor_path, follow=follow_root)
	if parentWatchDescriptor is None:
		return -1
	rel_base = '' if skip_list is None else skip_list.folder_rel(monitor_path)
	errors = []
	watched = {}
	for folder, _, is_dir in iter_tree_entries(monitor_path, rel_base, skip=None if skip_list is None else skip_list.skips, errors=errors, follow_root=follow_root):
		if is_dir:
			parent_wd = None
			if new_folders is not None:
				parent = os.path.dirname(folder.rstrip('/'))
				parent_wd = parentWatchDescriptor if parent == root_norm else watched.get(parent)
			wd = watch(folder, parent_wd)
			if wd is not None:
				watched[folder.rstrip('/')] = wd
	for rel, error in errors:
		folder = unreadable_path(monitor_path, rel[len(rel_base):])
		if unwatched is not None and not isinstance(error, FolderGone):
			# no event reports a change in it: one its parent lists and the kernel cannot open (ENOENT every time, as a FUSE, CIFS
			# or sshfs mount's name trouble gives) too, which only its parent's listing tells from a folder gone
			unwatched.add(folder)
		if folder == root_norm:
			# keeps its watch, for the events of what is in it
			continue
		wd = watched.pop(folder, None)
		if wd is not None and wd not in added:
			# held before this walk ( a subfolder renamed after the walk listed its parent ): its own rename or delete
			# event handles it, and the events already queued on its watch still come
			continue
		if not isinstance(error, FolderGone):
			# a folder gone when the walk reached it has had its line, an info one ( iter_tree_entries() )
			watcherTeeLogToTl(monitor_path,f'Not watching unreadable folder {folder}: {error}',error=True)
		# only while the watch is still the folder's here: one moved ahead of the walk (renamed before it was read, into a
		# folder not walked yet) is found again at its new name, and add_watch hands back the same watch for it
		if wd is not None and wdDic.get(wd, '').rstrip('/') == folder:
			try:
				inotify_obj.rm_watch(wd)
			except OSError:
				pass
			del wdDic[wd]
			# added by this walk, so in no set of the watcher's but these
			for new in (newDirWds, new_folders):
				if new is not None:
					new.discard(wd)
			irm.decreaseUserWatches()
	watcherTeeLogToTl(monitor_path,f'Watching {len(watched)} sub folders')
	return parentWatchDescriptor

def queued_events(inotify_obj) -> int:
	'''How many bytes of events the kernel holds for inotify_obj that are not read yet (FIONREAD).'''
	held = array.array('i', [0])
	fcntl.ioctl(inotify_obj.fileno(), termios.FIONREAD, held, True)
	return held[0]

def watches_under(wdDic:dict,folder_path:str) -> tuple:
	'''The watch descriptors mapped to folder_path or below it.'''
	folder_norm = folder_path.rstrip('/')
	prefix = folder_norm + '/'
	return tuple(wd for wd, wd_path in wdDic.items() if wd_path.rstrip('/') == folder_norm or wd_path.startswith(prefix))

def remove_watches(inotify_obj:inotify_simple.INotify,wdDic:dict,irm:inotify_resource_manager,wds,forget = None) -> int:
	'''
	Remove the watches wds held in wdDic, passing over any it no longer holds; returns how many were removed. forget(wd),
	when given, is told of each one removed ( WatchNotes.forget() ).
	Each removal queues an IN_IGNORED event, which the kernel counts against the queue limit it read when the instance
	was made: raising the sysctl now makes no room for them ( watchFolder()'s settle() removes a big set in parts ).
	'''
	removed = 0
	for wd in wds:
		if wd not in wdDic:
			continue
		try:
			inotify_obj.rm_watch(wd)
		except OSError:
			pass
		del wdDic[wd]
		irm.decreaseUserWatches()
		if forget is not None:
			forget(wd)
		removed += 1
	return removed

def remove_watches_under(inotify_obj:inotify_simple.INotify,wdDic:dict,irm:inotify_resource_manager,folder_path:str,forget = None) -> int:
	'''Remove the watch on folder_path and every watch below it; returns how many were removed.'''
	return remove_watches(inotify_obj,wdDic,irm,watches_under(wdDic,folder_path),forget)

def forget_unwatched_under(unwatched:set,folder_path:str) -> None:
	'''
	Drop folder_path and every folder below it from unwatched (a set of normalized folder paths, or None).

	Examples:
		>>> unwatched = {'/m/a', '/m/a/b', '/m/ab', '/m/c'}
		>>> forget_unwatched_under(unwatched, '/m/a/')
		>>> sorted(unwatched)
		['/m/ab', '/m/c']
		>>> forget_unwatched_under(unwatched, '/')
		>>> unwatched
		set()
	'''
	if unwatched:
		folder_norm = folder_path.rstrip('/') or '/'
		prefix = folder_norm.rstrip('/') + '/'
		unwatched.difference_update([folder for folder in unwatched if folder == folder_norm or folder.startswith(prefix)])

def follow_inner_mounts(inotify_obj:inotify_simple.INotify,monitor_path:str,mount_table:list,inner_mounts:dict,pool_seen:list,wdDic:dict,irm:inotify_resource_manager,watch_flags:int,to_process:ChangeEventQueue,to_process_lock:threading.Lock,skip_list:'SkipList' = None,job_name:str = None,unwatched:set = None,found:dict = None,forget = None) -> int:
	'''
	Bring the watches in line with a new mount table. Each inner mount mounted, unmounted or replaced since inner_mounts
	(path -> fingerprint, updated here) is watched again from what is there now, and gets a 'scan' event so the backuper
	compares that folder with the vault. Returns how many folders it queued. Folders left unwatched go into unwatched,
	and a watch the walk finds held at another path goes into found ( initializeFolderWatchers() ); forget is told of
	each watch removed ( remove_watches() ).
	An unmounted disk's watches go with its IN_UNMOUNT events, or here if those come later (a lazy unmount sends none
	while the disk is still in use); the mount point folder it uncovers is watched in their place.
	On a mergerfs pool, a disk mounted under one of its disks below the monitored path's place is followed at the path the
	pool shows it at (watched_inner_mounts()); the pool's disks are read with each table, alone (watched_pool()), and pool_seen,
	a one-item list that holds what the table before gave, keeps its list when a read fails.
	'''
	pool_seen[0] = watched_pool(monitor_path, mount_table, pool_seen[0])
	current = watched_inner_mounts(mount_table, monitor_path, skip_list, pool=pool_seen[0])
	queued = 0
	for mount_point in sorted(current.keys() | inner_mounts.keys()):
		fingerprint = current.get(mount_point)
		if fingerprint == inner_mounts.get(mount_point):
			continue
		if fingerprint is not None and not os.path.isdir(mount_point):
			# a file mounted over a file, or a disk that does not answer: nothing to watch, looked at again with the next table
			continue
		change = 'mounted' if mount_point not in inner_mounts else 'unmounted' if fingerprint is None else 'replaced'
		watcherTeeLogToTl(monitor_path,f'Inner mount {mount_point} {change}, watching what is there now and comparing it with the vault')
		remove_watches_under(inotify_obj,wdDic,irm,mount_point,forget)
		# not into newDirWDs: the scan compares what is there already, and later events in it are recorded as they come
		initializeFolderWatchers(inotify_obj,mount_point,wdDic,irm,watch_flags,skip_list=skip_list,job_name=job_name,unwatched=unwatched,found=found,follow_root=False)
		if fingerprint is None:
			del inner_mounts[mount_point]
		else:
			inner_mounts[mount_point] = fingerprint
		# queued after its watches are in place, so the comparison cannot run first and miss a change made in between
		append_change_event(to_process, to_process_lock, ChangeEvent(time.monotonic(),True,'scan',mount_point,None))
		queued += 1
	return queued

def remove_newly_skipped_watches(inotify_obj:inotify_simple.INotify,folder_path:str,wdDic:dict,irm:inotify_resource_manager,skip_list:'SkipList',forget = None) -> int:
	'''After a folder moved, remove the watches below it on folders the skip list leaves out at the new location, or that
	are in one it leaves out; returns how many were removed. The walk of the moved folder watches those it wants there.'''
	folder_norm = folder_path.rstrip('/')
	prefix = folder_norm + '/'
	return remove_watches(inotify_obj,wdDic,irm,[wd for wd, wd_path in wdDic.items() if wd_path.startswith(prefix)
		and wd_path.rstrip('/') != folder_norm and skips_folder_or_parent(skip_list.skips,skip_list.folder_rel(wd_path))],forget)

def iter_tree_entries(path:str, rel_prefix:str = '', list_folders_first:bool = False, skip = None, errors:list = None, follow_root:bool = True):
	'''
	Walk path depth first, yielding (entry_path, rel_path, is_dir) with each folder right before its contents.
	Folder paths end with /. Symlinks to folders are not followed and come out as files.
	Nothing is listed up front, so walking a tree of 500k entries holds only the open folders of one branch: a stack of
	them, not a call a level, so Python's limit of 1,000 frames sets no depth. A folder is opened when the caller asks
	for what comes after it, so a watch added for it at its yield comes before its listing.
	Each folder is opened by its path without following a link at its name (O_NOFOLLOW) and listed through that handle, so
	one replaced by a link after its parent listed it (mv d d.old; ln -s /srv/other d) is never listed through the link. The
	walk root is opened following a link when follow_root, as a configured path may be given through one, and like the
	others when not: a walk from a folder the tree just made, or a scope whose lstat just found a folder.
	With list_folders_first, each folder is read in full before its entries are yielded, so the caller can replace
	entries as it goes: renaming into a folder still being read can make the listing skip an entry (through mergerfs
	the entry can move to another branch).
	skip(rel_path) -> bool leaves an entry out; a skipped folder is not descended into.
	A folder that cannot be read is logged, and (its rel_prefix, error) is appended to errors when given: its entries
	are missing from the walk, which is not the same as being deleted. The walk root reports rel_prefix as given. A
	folder gone when the walk reaches it (made and removed while the walk passed, as git or a build does, or replaced by a
	link or a file) is a race its delete event or the next full comparison covers, so it gets one info line, at every
	level, the walk root's too, and is appended as a FolderGone. Its open tells it: ENOTDIR or ELOOP from an open that does
	not follow a link (a link or a file took its place; its parent is not asked), or ENOENT (or ENOTDIR at a root opened
	following a link) with its parent no longer listing it (folder_gone() for the walk root). Below the root a folder whose
	open answers ENOENT is gone at once when the names kept from its parent's last such listing lack it, and is set aside
	when they still hold it or the parent has had no such listing yet. The folders set aside in one parent are judged
	together by one listing of it, whose names are kept, at the first of: its next entry that is no folder (before that
	entry's yield), its next folder whose open works (right after that open), and the end of its listing. So a run of failed
	opens, a deletion running just ahead of the walk, costs one listing of their parent, not one a folder. A deletion in
	another order, or keeping pace with the walk (gone folders between live ones), can still cost a listing a folder, no
	more than in 0.55.6. Any other error, one its parent's listing does not confirm (a folder listed that cannot be opened or
	looked up, as a FUSE mount's name trouble gives every time), or one met while listing, keeps its error line.
	Only an OSError of the walk's own reads is caught: a folder's open and listing, an entry's type. Anything else, an error
	of skip() included, an OSError too, is raised to the caller with its traceback, so a bug is never taken for an unreadable
	folder; an error the caller throws in at a yield is not a read's either.
	A walk the caller stops early (a break, close(), an exception) closes every listing it holds, and judges no folder it set
	aside.

	Examples:
		>>> import tempfile
		>>> root = tempfile.mkdtemp()
		>>> os.makedirs(os.path.join(root, 'd', 'e'))
		>>> open(os.path.join(root, 'd', 'e', 'f'), 'w').close()
		>>> os.symlink('d', os.path.join(root, 'link'))
		>>> sorted((rel_path, is_dir) for _, rel_path, is_dir in iter_tree_entries(root))
		[('d/', True), ('d/e/', True), ('d/e/f', False), ('link', False)]
		>>> [entry_path == os.path.join(root, rel_path) for entry_path, rel_path, _ in iter_tree_entries(root)]
		[True, True, True, True]
		>>> sorted(rel_path for _, rel_path, _ in iter_tree_entries(root, skip=lambda rel: rel == 'd/e/'))
		['d/', 'link']
		>>> sorted(rel_path for _, rel_path, _ in iter_tree_entries(os.path.join(root, 'link') + '/'))
		['e/', 'e/f']
		>>> import shutil; shutil.rmtree(root)
	'''
	# the folders the walk is in, the deepest last, each [its path, its rel, its listing, the entries left of it, its handle, the
	# folders set aside in it, its names]: the listing is None until the folder is opened, which is when the caller asks for what
	# comes after its yield. the handle stays open until the listing is closed, as each entry stats through it (DirEntry.is_dir()
	# where the filesystem gives no type). the folders set aside are None, or a list of (path, rel, error) while some wait for
	# their judgement; its names are None until the first judgement lists it, then the names that listing found
	# ( judge_set_aside() )
	root = [path, rel_prefix, None, None, None, None, None]
	stack = [root]
	# a name with a trailing / makes the kernel follow a link there whatever the flags: the root's is opened without it
	root_name = path.rstrip('/') or path[:1]
	no_link = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
	root_flags = no_link & ~os.O_NOFOLLOW if follow_root else no_link
	def close(frame):
		listing, fd = frame[2], frame[4]
		frame[2] = frame[4] = None
		if listing is not None:
			listing.close()
		if fd is not None:
			os.close(fd)
	def give_verdict(folder_path:str, rel:str, error:OSError, gone:bool):
		# a folder that could not be read: gone (a FolderGone and an info line) or not (its error and an error line)
		if gone:
			if errors is not None:
				errors.append((rel, FolderGone(error.errno, error.strerror, folder_path)))
			watcherTeeLogToTl(folder_path,f'{folder_path} was gone when the walk reached it: {error}')
			return
		if errors is not None:
			errors.append((rel, error))
		watcherTeeLogToTl(folder_path,f'Error scanning {folder_path}: {error}',error=True)
	def judge_set_aside(frame):
		# the folders set aside in frame's folder, judged together by one listing of it made now, by path (folder_gone()'s rule):
		# each is gone when the listing lacks it, and keeps its error when it names it. its names are kept, so a later failure
		# they lack is gone with no listing. a listing made at each failure would still name the folders a deletion running ahead
		# of the walk removes next, and list again for each
		set_aside, frame[5] = frame[5], None
		try:
			with os.scandir(frame[0]) as listing:
				names = frame[6] = {entry.name for entry in listing}
		except OSError as e:
			# the folder gone too, or no longer one: every one is gone with it. another error tells none gone
			names = set() if e.errno in (errno.ENOENT, errno.ENOTDIR) else None
		for folder_path, rel, error in set_aside:
			give_verdict(folder_path, rel, error, names is not None and os.path.basename(folder_path) not in names)
	try:
		while stack:
			frame = stack[-1]
			folder_path, rel, listing, entries, fd, _, _ = frame
			# the folder's open and listing are in a try of their own; the entries' reads below are in another, which marks the body
			# (skip(), the yields) so that what it raises goes on up with its traceback
			error = None
			if entries is None:
				try:
					fd = frame[4] = os.open(folder_path, no_link) if frame is not root else os.open(root_name, root_flags)
					listing = frame[2] = os.scandir(fd)
					entries = frame[3] = iter(list(listing) if list_folders_first else listing)
				except OSError as e:
					error = e
				else:
					# a folder whose open works ends its parent's run of failed opens: they are judged now
					if frame is not root and stack[-2][5] is not None:
						judge_set_aside(stack[-2])
			if error is None:
				# a listing of a handle names its entries only: each path is the folder's joined with the name, as os.path.join()
				# joins them
				prefix = folder_path if folder_path.endswith('/') else folder_path + '/'
				# a try costs nothing until it catches (CPython 3.11+), so the loop keeps its for, and the reads (the listing's next
				# entry, an entry's type) are caught where they happen, by the try around it, while the body's errors (skip(), the
				# yields: the caller's own) are marked by the inner one and let go on up with their traceback, an OSError too
				in_body = False
				try:
					for entry in entries:
						is_dir = entry.is_dir(follow_symlinks=False)
						try:
							rel_path = rel + entry.name
							if is_dir:
								if skip is not None and skip(rel_path + '/'):
									continue
								entry_path = prefix + entry.name
								yield entry_path + '/', rel_path + '/', True
								stack.append([entry_path, rel_path + '/', None, None, None, None, None])
								break
							if skip is not None and skip(rel_path):
								continue
							if frame[5] is not None:
								# an entry that is no folder ends the run of failed opens before it: judged before its yield
								judge_set_aside(frame)
							yield prefix + entry.name, rel_path, False
						except BaseException:
							in_body = True
							raise
				except OSError as e:
					if in_body:
						raise
					error = e
				if stack[-1] is not frame:
					# into the folder just yielded; this one's listing goes on after it
					continue
			stack.pop()
			opened = frame[4] is not None
			close(frame)
			if frame[5] is not None:
				# the end of its listing ends the run: judged now
				judge_set_aside(frame)
			if error is None:
				continue
			if not opened and frame is not root and error.errno == errno.ENOENT:
				parent = stack[-1]
				if parent[6] is not None and os.path.basename(folder_path) not in parent[6]:
					# its parent's last listing lacks it: gone, with no listing
					give_verdict(folder_path, rel, error, True)
					continue
				# set aside, with no listing: judged with the folders of its parent whose opens fail after it
				if parent[5] is None:
					parent[5] = []
				parent[5].append((folder_path, rel, error))
				continue
			gone = not opened and ((error.errno in (errno.ENOTDIR, errno.ELOOP) and (frame is not root or not follow_root))
				or (frame is root and error.errno in (errno.ENOENT, errno.ENOTDIR) and folder_gone(folder_path)))
			give_verdict(folder_path, rel, error, gone)
	finally:
		for frame in stack:
			close(frame)

class FolderGone(OSError):
	'''A walk's error for a folder gone when the walk reached it (iter_tree_entries()): no UNREADABLE line and no unwatched folder.'''

def folder_gone(path:str) -> bool:
	'''
	Whether path is gone, as its parent says: the parent's listing no longer names it, or fails with ENOENT or ENOTDIR (the parent is
	gone, or no longer a folder). A name the parent still lists is not gone, whatever an open or an lstat of it answers: a FUSE, CIFS or
	NTFS mount can list a name it cannot look up, and fails an lstat of it with ENOENT too, every time. False when the parent cannot
	be listed for another reason. One listing of the parent, on the error path only: iter_tree_entries() asks it of its root, and
	below that judges by the same rule, with one listing of a parent for each run of failed opens in it, whose names it keeps.
	'''
	parent, name = os.path.split(os.path.abspath(path))
	try:
		with os.scandir(parent) as entries:
			return all(entry.name != name for entry in entries)
	except OSError as e:
		return e.errno in (errno.ENOENT, errno.ENOTDIR)

def unreadable_path(root:str, rel:str) -> str:
	'''The absolute path of the folder rel (relative to root, '' for root itself).'''
	return os.path.join(root, rel).rstrip('/') or '/'

def log_unreadable(job_name:str, root:str, errors:list, reported:set = None):
	'''Log one UNREADABLE line for each unreadable folder in errors, as collected by a walk of root, but a folder gone when the walk
	reached it (FolderGone), which is no unreadable folder. reported holds the paths already logged by this backup, so a folder
	walked twice is logged once.'''
	for rel, error in errors:
		if isinstance(error, FolderGone):
			continue
		path = unreadable_path(root, rel)
		if reported is not None:
			if path in reported:
				continue
			reported.add(path)
		job_log(job_name, f'UNREADABLE: {path}: {error}; keeping its last backed-up copy')


def unreadable_end(dest_path:str, previous_path:'str | None') -> str:
	'''
	How the UNREADABLE line of a file that cannot be copied ends, by what the version being made holds at dest_path and what the version before holds at
	previous_path (None: no version before). Nothing at dest_path: the file is new, and left out of this version. An entry of the version before: its last
	backed-up copy stays. Otherwise the copy there is the cut backup's own (a roll-forward over a lost manifest on a pool leaves it, as it cannot tell it
	from a removed entry): it stays, and may be damaged. Only ENOENT and ENOTDIR are nothing there: a look that fails otherwise (EIO, EACCES) is said as
	what it is, as what stays is not known then: at previous_path too where nothing is at dest_path.

	Examples:
		>>> with tempfile.TemporaryDirectory() as folder:
		...     new, old = os.path.join(folder, 'new'), os.path.join(folder, 'old')
		...     open(old, 'w').close()
		...     [unreadable_end(new, None), unreadable_end(old, old), unreadable_end(old, new)]
		['left out of this version', 'keeping its last backed-up copy', 'keeping the copy a cut backup made of it, which may be damaged']
	'''
	try:
		os.lstat(dest_path)
	except (FileNotFoundError, NotADirectoryError):
		if previous_path is not None:
			try:
				os.lstat(previous_path)
			except (FileNotFoundError, NotADirectoryError):
				pass
			except OSError as e:
				# the version before may hold a copy that the version being made does not carry
				return f'left out of this version; the version before cannot be looked at ({e.strerror or e})'
		return 'left out of this version'
	except OSError as e:
		return f'what this version holds for it cannot be looked at ({e.strerror or e})'
	if previous_path is not None:
		try:
			os.lstat(previous_path)
			return 'keeping its last backed-up copy'
		except (FileNotFoundError, NotADirectoryError):
			pass
		except OSError as e:
			return f'keeping the copy this version holds, which may be one a cut backup made, and damaged: the version before cannot be looked at ({e.strerror or e})'
	return 'keeping the copy a cut backup made of it, which may be damaged'

def check_fs_signature(path:str,signature:str):
	'''
	Return whether path still lives on the filesystem identified by signature.

	When signature is empty, ``N/A``, or ``auto``, monitoring is not gated on FS identity.

	Examples:
		>>> check_fs_signature('/tmp', 'N/A')
		True
		>>> check_fs_signature('/tmp', 'auto')
		True
		>>> check_fs_signature('/tmp', '')
		True
	'''
	# not: as findmnt not garenteed to have inode number, and lsblk have more fileds anyway.
		# use findmnt --json --output SOURCE,TARGET,FSTYPE,LABEL,UUID,PARTLABEL,PARTUUID,SIZE,USE%,FSROOT --target 
		# if FS UUID is not available / not match, try part uuid, then fs label, then part label, then dev path
	# df --no-sync --output=source,ipcent,pcent,target for use percentage
	# lsblk --raw --paths --output=kname,label,model,name,partlabel,partuuid,uuid,serial,fstype,wwn <dev> for infos
	if not signature or signature == 'N/A' or signature == 'auto':
		return True
	pathSignatures = get_fs_signatures(path)
	if not pathSignatures:
		return False
	return signature in pathSignatures

def get_fs_signatures(path:str) -> list:
	global DEBUG
	# df --no-sync --output=source,ipcent,pcent,target for use percentage
	# lsblk --raw --paths --output=kname,label,model,name,partlabel,partuuid,uuid,serial,fstype,wwn <dev> for infos
	rtnHost = multiCMD.run_command(['df','--no-sync','--output=source',path],timeout=60,quiet=True,return_object=True)
	if rtnHost.returncode != 0 or not rtnHost.stdout or len(rtnHost.stdout) <= 1:
		return []
	deviceName = rtnHost.stdout[1].split()[0]
	rtnHost = multiCMD.run_command(['lsblk','--raw','--output=uuid,label,partuuid,partlabel,wwn,serial,model,name,kname,pkname',deviceName],timeout=60,quiet=True,return_object=True)
	if rtnHost.returncode != 0 or not rtnHost.stdout or len(rtnHost.stdout) <= 1:
		return [deviceName]
	fields = rtnHost.stdout[1].split()
	# lsblk do \x escape for some characters, we need to unescape them
	fields = [bytes(f, 'utf-8').decode('unicode_escape') for f in fields if f]
	return fields

def unescape_octal(field:bytes) -> bytes:
	r'''
	A mountinfo or fstab field with its \NNN octal escapes (space, tab, newline, backslash) decoded. An escape above
	\377 is masked to a byte, as libmount reads it.

	Examples:
		>>> unescape_octal(b'/mnt/my\\040disk\\134\\500')
		b'/mnt/my disk\\@'
	'''
	return re.sub(rb'\\([0-7]{3})', lambda m: bytes([int(m.group(1), 8) & 0xff]), field)

def parse_mount_table(mountinfo:bytes) -> list:
	r'''
	Parse /proc/self/mountinfo content into (mount_point, fingerprint) pairs in kernel order.

	The fingerprint (mount id, device, fs root, source, fstype) changes whenever the mount is replaced,
	and later entries stack on top of earlier ones at the same mount point.

	Examples:
		>>> table = parse_mount_table(b'22 1 8:1 / / rw shared:1 - ext4 /dev/sda1 rw\n'
		...     b'40 22 8:17 /data /mnt/my\\040disk rw - xfs /dev/sdb1 rw\n')
		>>> [mount_point for mount_point, _ in table]
		['/', '/mnt/my disk']
		>>> table[1][1]
		(b'40', b'8:17', b'/data', b'/dev/sdb1', b'xfs')
		>>> parse_mount_table(b'garbage\n')
		[]
	'''
	mount_table = []
	for line in mountinfo.splitlines():
		fields = line.split()
		if len(fields) < 5:
			continue
		# optional fields end at a lone '-', followed by fs type and source
		try:
			separator = fields.index(b'-', 6)
			fstype, source = fields[separator + 1], fields[separator + 2]
		except (ValueError, IndexError):
			fstype = source = b''
		# mountinfo octal-escapes space, tab, newline and backslash
		mount_table.append((os.fsdecode(unescape_octal(fields[4])), (fields[0], fields[2], fields[3], source, fstype)))
	return mount_table

def mount_fingerprint(mount_table:list, path:str):
	'''
	Fingerprint of the mount containing path: the deepest mount point, topmost when stacked.

	Examples:
		>>> table = [('/', ('root',)), ('/mnt', ('a',)), ('/mnt', ('b',)), ('/mnt2', ('c',))]
		>>> mount_fingerprint(table, '/mnt/x/y')
		('b',)
		>>> mount_fingerprint(table, '/mnt2x')
		('root',)
		>>> mount_fingerprint([], '/mnt') is None
		True
	'''
	fingerprint = None
	deepest = -1
	for mount_point, mount_id in mount_table:
		if mount_point == '/' or path == mount_point or path.startswith(mount_point + '/'):
			if len(mount_point) >= deepest:
				deepest = len(mount_point)
				fingerprint = mount_id
	return fingerprint

def mount_holding(mount_table:list, path:str):
	'''
	(mount point, source) of the mount holding path, the one mount_fingerprint() finds; None when the table has none.

	Examples:
		>>> mount_holding([('/', (b'1', b'8:1', b'/', b'/dev/sda1')), ('/mnt/a', (b'2', b'8:17', b'/', b'/dev/sdb1'))], '/mnt/a/x')
		('/mnt/a', '/dev/sdb1')
		>>> mount_holding([], '/mnt') is None
		True
	'''
	fingerprint = mount_fingerprint(mount_table, path)
	if fingerprint is None:
		return None
	# the mount id makes a fingerprint the one of a single mount
	return next(point for point, mount in mount_table if mount == fingerprint), os.fsdecode(fingerprint[3])

def inner_mount_points(mount_table:list, monitor_path:str, *, pool:'PoolState | None') -> list:
	'''
	The mount points in mount_table (as parse_mount_table gives it) strictly under monitor_path once resolved, sorted. With
	pool, the pool_state() of the mergerfs pool holding monitor_path, also each mount under a disk of the pool below the
	path's place on it, as the pool shows it (pool_inner_mounts()).

	Examples:
		>>> table = [('/', ('1',)), ('/tmp/reverb_doctest/m', ('2',)), ('/tmp/reverb_doctest/m/disk', ('3',)),
		...     ('/tmp/reverb_doctest/m/a b', ('4',)), ('/tmp/reverb_doctest/m/disk', ('5',)), ('/tmp/reverb_doctest/mx', ('6',))]
		>>> inner_mount_points(table, '/tmp/reverb_doctest/m/', pool=None)
		['/tmp/reverb_doctest/m/a b', '/tmp/reverb_doctest/m/disk']
		>>> inner_mount_points(table, '/', pool=None)[:2]
		['/tmp/reverb_doctest/m', '/tmp/reverb_doctest/m/a b']
		>>> inner_mount_points([], '/tmp/reverb_doctest/m', pool=None)
		[]
		>>> pool = PoolState('/tmp/reverb_doctest/pool', (('/tmp/reverb_doctest/d1', '7'),), None, '8')
		>>> inner_mount_points([('/', ('1',)), ('/tmp/reverb_doctest/d1/m/sub', ('9',))], '/tmp/reverb_doctest/pool/m', pool=pool)
		['/tmp/reverb_doctest/pool/m/sub']
	'''
	root = os.path.realpath(monitor_path)
	prefix = root.rstrip('/') + '/'
	points = {mount_point for mount_point, _ in mount_table if mount_point != root and mount_point.startswith(prefix)}
	if pool is not None:
		points.update(pool_inner_mounts(mount_table, root, pool))
	return sorted(points)

def pool_inner_mounts(mount_table:list, root:str, pool:'PoolState') -> dict:
	'''
	The mounts under the disks of a mergerfs pool (pool, as pool_state() or watched_pool() gives it, of the pool holding root)
	strictly below root's place on each, which the pool shows inside root while they are mounted: {the path the pool shows
	one at, under root: its mount point under the disk}. root is the monitored path resolved (os.path.realpath()). A disk's place
	is the disk's path joined with root's below the pool's mount point, as mergerfs maps it. A mount at the place itself is the
	fstab wait's (pool_state()), not an inner mount: the monitored root cannot be one (for a branch of /, with root the pool's own
	mount point, the place is / and the mount of / is that). Where two disks have one at the same place, the first disk's, in the pool's order, is the one named.
	Nothing when the pool's disks are not known. One pass over the table, whatever the number of disks.

	Examples:
		>>> pool = PoolState('/srv/pool', (('/mnt/disk1', '7'), ('/mnt/disk2', '8')), None, '9')
		>>> table = [('/', ('1',)), ('/mnt/disk1', ('7',)), ('/mnt/disk1/data', ('2',)), ('/mnt/disk1/data/sub', ('3',)),
		...     ('/mnt/disk2', ('8',)), ('/mnt/disk2/data/a/usb', ('4',)), ('/mnt/disk2/database', ('5',)), ('/srv/pool', ('9',))]
		>>> pool_inner_mounts(table, '/srv/pool/data', pool)
		{'/srv/pool/data/sub': '/mnt/disk1/data/sub', '/srv/pool/data/a/usb': '/mnt/disk2/data/a/usb'}
		>>> pool_inner_mounts(table, '/srv/pool', pool)['/srv/pool/data/sub']
		'/mnt/disk1/data/sub'
		>>> pool_inner_mounts(table, '/srv/pool/data', PoolState(None, (), 'the mount table cannot be read', None))
		{}
		>>> # two disks with a mount at the same place: the first disk's in the pool's order, whatever the table's order
		>>> pool_inner_mounts([('/mnt/disk2/data/sub', ('4',)), ('/mnt/disk1/data/sub', ('3',))], '/srv/pool/data', pool)
		{'/srv/pool/data/sub': '/mnt/disk1/data/sub'}
		>>> # a branch of / has the mount of / itself, which is no mount under its place
		>>> pool_inner_mounts([('/', ('1',)), ('/data', ('2',))], '/srv/pool', PoolState('/srv/pool', (('/', '1'),), None, '9'))
		{'/srv/pool/data': '/data'}
	'''
	mounts = {}
	if not pool.ids:
		return mounts
	rel = os.path.relpath(root, pool.pool)
	places = [os.path.normpath(os.path.join(branch, rel)) for branch, _ in pool.ids]
	prefixes = tuple(place.rstrip('/') + '/' for place in places)
	# (the disk's place in the pool's order, the path shown, the mount point) of each, the table's order within a disk
	found = []
	for mount_point, _ in mount_table:
		if mount_point.startswith(prefixes):
			for index, place in enumerate(places):
				if mount_point != place and mount_point.startswith(prefixes[index]):
					found.append((index, os.path.join(root, os.path.relpath(mount_point, place)), mount_point))
	for _, shown, mount_point in sorted(found, key=lambda hit: hit[0]):
		mounts.setdefault(shown, mount_point)
	return mounts

def read_mount_table() -> list:
	'''The mount table now, as parse_mount_table gives it. Raises OSError when it cannot be read.'''
	with open(MOUNTINFO_PATH, 'rb') as f:
		return parse_mount_table(f.read())

def current_mount_table() -> list:
	'''The mount table now, as parse_mount_table gives it; [] when it cannot be read.'''
	try:
		return read_mount_table()
	except Exception:
		return []

# statx(2): the unique mount id (never reused, unlike mountinfo's) and whether a path is the root of a mount
AT_FDCWD = -100
STATX_MNT_ID_UNIQUE = 0x4000
STATX_NLINK = 0x4
AT_SYMLINK_NOFOLLOW = 0x100
AT_STATX_FORCE_SYNC = 0x2000
STATX_ATTR_MOUNT_ROOT = 0x2000
STATX_SIZE = 256
# f2fs keeps a dead disk mounted and answers statx and readdir from cache: its checkpoint's flags (in hex in sysfs, under
# the name of its device) carry CP_ERROR_FLAG once it has stopped on an error
F2FS_FSTYPE = b'f2fs'
F2FS_SYSFS_PATH = '/sys/fs/f2fs'
F2FS_CP_ERROR_FLAG = 0x8
# the device of a mount by its major:minor, which names it in F2FS_SYSFS_PATH; and the f2fs mount points already warned of
# for lacking a checkpoint status
SYS_DEV_BLOCK_PATH = '/sys/dev/block'
F2FS_UNTOLD = set()

def load_statx():
	'''libc's statx(), None when this libc has none.'''
	try:
		statx = ctypes.CDLL(None, use_errno=True).statx
	except (OSError, AttributeError):
		return None
	statx.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_uint, ctypes.c_void_p]
	statx.restype = ctypes.c_int
	return statx

LIBC_STATX = load_statx()

def statx_mount(path:str) -> 'tuple | None':
	'''
	(unique mount id, whether path is a mount root) of path from statx; None when there is no statx, or the kernel
	reports no unique mount id or mount root flag. Raises OSError as statx fails, FileNotFoundError for a missing path.
	'''
	if LIBC_STATX is None:
		return None
	buffer = ctypes.create_string_buffer(STATX_SIZE)
	if LIBC_STATX(AT_FDCWD, os.fsencode(path), 0, STATX_MNT_ID_UNIQUE, buffer) != 0:
		code = ctypes.get_errno()
		if code == errno.ENOSYS:
			return None
		raise OSError(code, os.strerror(code), path)
	raw = buffer.raw
	field = lambda offset, size: int.from_bytes(raw[offset:offset + size], sys.byteorder)
	# struct statx: stx_mask at 0, stx_attributes at 8, stx_attributes_mask at 56, stx_mnt_id at 144
	if not field(0, 4) & STATX_MNT_ID_UNIQUE or not field(56, 8) & STATX_ATTR_MOUNT_ROOT:
		return None
	return field(144, 8), bool(field(8, 8) & STATX_ATTR_MOUNT_ROOT)

def links_now(path:str) -> int:
	'''
	How many names the file at path has, not followed, as the filesystem says at this moment: mergerfs keeps an attribute for each
	name for a second, so an lstat of one name misses a link or a removal made under another; an NFS client does the same. Raises OSError.

	Examples:
		>>> with tempfile.TemporaryDirectory() as folder:
		...     path = os.path.join(folder, 'f')
		...     open(path, 'w').close()
		...     os.link(path, path + '2')
		...     links_now(path)
		2
	'''
	if LIBC_STATX is None:
		return os.lstat(path).st_nlink
	buffer = ctypes.create_string_buffer(STATX_SIZE)
	if LIBC_STATX(AT_FDCWD, os.fsencode(path), AT_SYMLINK_NOFOLLOW | AT_STATX_FORCE_SYNC, STATX_NLINK, buffer) != 0:
		code = ctypes.get_errno()
		if code == errno.ENOSYS:
			return os.lstat(path).st_nlink
		raise OSError(code, os.strerror(code), path)
	# struct statx: stx_nlink at 16
	return int.from_bytes(buffer.raw[16:20], sys.byteorder)

def read_pool_branches(mount_point:str) -> list:
	'''
	The branches (disks) of the mergerfs pool mounted at mount_point, as mergerfs lists them: expanded absolute paths.
	Raises OSError as os.getxattr does (ENODATA, ENOTSUP, EIO).
	'''
	value = os.fsdecode(os.getxattr(os.path.join(mount_point, MERGERFS_CONTROL_FILE), MERGERFS_BRANCHES_XATTR))
	return [branch for branch in value.split(':') if branch]

def mergerfs_mount(mount_table:list, path:str) -> 'str | None':
	'''
	The mount point of the mergerfs mount holding path once resolved; None when the mount holding it is not mergerfs.

	Examples:
		>>> table = [('/', (b'1', b'8:1', b'/', b'/dev/sda1', b'ext4')), ('/mnt/pool', (b'2', b'0:42', b'/', b'pool', b'fuse.mergerfs'))]
		>>> mergerfs_mount(table, '/mnt/pool/reverb_doctest/vault')
		'/mnt/pool'
		>>> mergerfs_mount(table, '/reverb_doctest') is None
		True
		>>> mergerfs_mount([('/', ('1',))], '/reverb_doctest') is None
		True
	'''
	fingerprint = mount_fingerprint(mount_table, os.path.realpath(path))
	if fingerprint is None or fingerprint[4:5] != (MERGERFS_FSTYPE,):
		return None
	return next(point for point, mount in mount_table if mount == fingerprint)

def mount_id_at(mount_table:list, mount_point:str):
	'''
	The mount id of what is mounted at mount_point (a resolved path), None when nothing is: statx's unique id, or
	without one mountinfo's id of the topmost mount there. Raises OSError when statx fails.
	'''
	try:
		found = statx_mount(mount_point)
	except FileNotFoundError:
		return None
	if found is not None:
		return found[0] if found[1] else None
	# mountinfo ids are reused, so a disk dropped and mounted again within a step can come back with the same one
	ids = [fingerprint[0] for point, fingerprint in mount_table if point == mount_point]
	return ids[-1] if ids else None

def f2fs_failed(mount_table:list, mount_point:str) -> bool:
	'''
	Whether the f2fs mounted at mount_point (the topmost mount there) has stopped on an error; False when it is not f2fs,
	or when only its checkpoint status is missing from a sysfs folder that is there (an old kernel): warned of once per
	mount point and taken for whole, as nothing says it failed. Raises OSError when it cannot be told: its device is gone
	(ENODEV, as for a disk the kernel removed that stays mounted), its sysfs folder is not there, or its status cannot be read.
	'''
	fingerprints = [fingerprint for point, fingerprint in mount_table if point == mount_point]
	if not fingerprints or fingerprints[-1][4:5] != (F2FS_FSTYPE,):
		return False
	# sysfs names it after its device, which mountinfo's major:minor finds whatever the source is called (/dev/root,
	# /dev/mapper/x, UUID=...): /sys/dev/block/<major:minor> leads to sda1, dm-<n>, nvme0n1p1. It goes with the device
	# when the kernel removes it, while /sys/fs/f2fs/<device> stays until umount, with the error flag set
	major_minor = os.fsdecode(fingerprints[-1][1])
	link = os.path.join(SYS_DEV_BLOCK_PATH, major_minor)
	if not os.path.lexists(link):
		raise OSError(errno.ENODEV, f'its device {major_minor} is gone')
	device = os.path.basename(os.path.realpath(link))
	try:
		with open(os.path.join(F2FS_SYSFS_PATH, device, 'stat', 'cp_status'), 'rb') as f:
			return bool(int(f.read(), 16) & F2FS_CP_ERROR_FLAG)
	except FileNotFoundError:
		if not os.path.isdir(os.path.join(F2FS_SYSFS_PATH, device)):
			raise
		if mount_point not in F2FS_UNTOLD:
			F2FS_UNTOLD.add(mount_point)
			backuperTeeLogToTl(mount_point, f'Cannot tell whether the f2fs disk {mount_point} has failed: {os.path.join(F2FS_SYSFS_PATH, device, "stat", "cp_status")} is not there. Taking it for whole', warning=True)
		return False

# pool: the mergerfs mount point; ids: (branch realpath, mount id or None while it is missing) in branch order;
# problem: what is wrong with the pool, or None; pool_id: the pool's own mount id.
# pool is None when the mount table cannot be read (problem says so): which pool holds the path is not known.
PoolState = namedtuple('PoolState', ['pool', 'ids', 'problem', 'pool_id'])

def pool_state(path:str, mount_table:list = None, fstab:list = None) -> 'PoolState | None':
	'''
	The state of the mergerfs pool holding path: its branches' mount ids, and what is wrong (pool_problem()'s texts).
	None when path is on no mergerfs mount; no branch list is read then. A branch is missing when nothing is mounted at
	its resolved path, when its statx fails, as for a shut-down XFS that is still mounted, or when it is an f2fs whose
	checkpoint reports an error. A disk fstab names under a branch, at or above path's place on it, that is not mounted is
	a missing disk of the pool too (unmounted_fstab_point()), its text saying fstab names it. fstab, the points a look
	read (fstab_mount_points()), is what that rule takes; with none, fstab is read here, on a pool only, after the branch list,
	and a read that fails is a problem of the pool (fstab_unreadable()), as such a disk cannot be told. A branch list that
	cannot be read returns first, with that problem alone: fstab is not read then, so its failure is not told with it.
	'''
	if mount_table is None:
		try:
			mount_table = read_mount_table()
		except OSError as e:
			return PoolState(None, (), f'the mount table cannot be read: {e.strerror or e}', None)
	pool = mergerfs_mount(mount_table, path)
	if pool is None:
		return None
	try:
		pool_id = mount_id_at(mount_table, pool)
	except OSError:
		# a mergerfs that does not answer: its branch list cannot be read either, which says so
		pool_id = None
	try:
		branches = read_pool_branches(pool)
	except OSError as e:
		return PoolState(pool, (), f'the disks of pool {pool} cannot be listed: {e.strerror or e}', pool_id)
	ids = []
	unmounted = []
	failed = []
	for branch in branches:
		branch = os.path.realpath(branch)
		try:
			mount_id = mount_id_at(mount_table, branch)
			if mount_id is None:
				unmounted.append(branch)
			elif f2fs_failed(mount_table, branch):
				failed.append(f'disk {branch} of pool {pool} has failed: its f2fs checkpoint reports an error')
				mount_id = None
		except OSError as e:
			failed.append(f'disk {branch} of pool {pool} cannot be read: {e.strerror or e}')
			mount_id = None
		ids.append((branch, mount_id))
	# a disk of its own nested under a branch, where a pool's path leads (F2 serves a job vault on one): fstab names it and no
	# mount is there, so the branch's own mount says nothing of it, and what a batch writes into the bare mount point is hidden
	# when the disk is mounted again. The rule of vault_disk_problem(), on the path's place on each branch; a point at or
	# above a branch is the branch's own check above
	nested = []
	unread = None
	if fstab is None:
		try:
			fstab = fstab_mount_points(mount_table)
		except OSError as e:
			fstab, unread = [], fstab_unreadable(e)
	inner = [point for point in fstab if any(point.startswith(branch.rstrip('/') + '/') for branch, _ in ids)]
	if inner:
		rel = os.path.relpath(os.path.realpath(path), pool)
		for branch, _ in ids:
			missing = unmounted_fstab_point(os.path.realpath(os.path.join(branch, rel)), mount_table, inner)
			if missing is not None and missing not in unmounted + nested:
				nested.append(missing)
	problems = []
	# a nested one says fstab names it, as the reason of a disk off a pool does (vault_disk_problem()): a plain folder under a
	# branch is not otherwise a disk
	for disks, named in ((unmounted, ''), (nested, f' ({FSTAB_PATH} names it)')):
		if len(disks) == 1:
			problems.append(f'disk {disks[0]} of pool {pool} is not mounted{named}')
		elif disks:
			problems.append(f'disks {", ".join(disks)} of pool {pool} are not mounted{named}')
	if unread is not None:
		problems.append(unread)
	problems.extend(failed)
	return PoolState(pool, tuple(ids), '; '.join(problems) or None, pool_id)

def pool_problem(path:str, since:'PoolState' = None, mount_table:list = None, fstab:list = None, left:list = None) -> 'str | None':
	'''
	What is wrong now with the mergerfs pool holding path, None when nothing is or path is on no pool. With since (a
	pool_state() taken when a step began), the pool gone or mounted again since then counts too, and so does a disk
	mounted since then, even one dropped and back, and a disk the pool no longer lists, taken out through mergerfs's
	control file while still mounted: the step's flush syncs only the disks listed by then, and what the pool shows hides
	what that disk holds. A step that began with a problem (since's) keeps it: with no whole pool to compare with, the
	step fails, and the next one takes a fresh state. fstab goes to pool_state(). left, a list, gets (the pool, the
	branch) of each disk named as left the pool: PoolNotReady keeps them for the job's next attempt to wait for.
	'''
	if since is not None and since.problem:
		return since.problem
	state = pool_state(path, mount_table, fstab)
	if state is None:
		# a lazy umount of the pool leaves the path on its empty mount folder
		return None if since is None else f'pool {since.pool} is not mounted'
	if state.pool is None:
		return state.problem
	problems = [state.problem] if state.problem else []
	if since is not None:
		# a pool id statx could not read is not compared
		if None not in (state.pool_id, since.pool_id) and state.pool_id != since.pool_id:
			problems.insert(0, f'pool {state.pool} was mounted again during this step')
		before = dict(since.ids)
		problems.extend(f'disk {branch} of pool {state.pool} was mounted again during this step'
			for branch, mount_id in state.ids if mount_id is not None and before.get(branch) != mount_id)
		# a branch list that cannot be read has no ids, and its problem says so: it names no disk as gone
		if state.ids or not state.problem:
			listed = dict(state.ids)
			gone = [branch for branch, _ in since.ids if branch not in listed]
			problems.extend(f'disk {branch} left pool {state.pool} during this step' for branch in gone)
			if left is not None:
				left.extend((state.pool, branch) for branch in gone)
	return '; '.join(problems) or None

def parse_fstab(content:bytes) -> list:
	r'''
	The mount points (field 2) of /etc/fstab content, in file order. Blank and comment lines, lines with fewer than 2
	fields, and fields that are not absolute paths (none, swap) are skipped; fstab's octal escapes are decoded and the
	path normalised, a leading run of slashes reading as one.

	Examples:
		>>> parse_fstab(b'# /dev/old /mnt/old xfs 0 0\n\nUUID=1 /mnt/my\\040disk/ xfs defaults 0 0\nnone swap sw 0 0\nlonely\n')
		['/mnt/my disk']
	'''
	mount_points = []
	for line in content.splitlines():
		fields = line.split()
		if len(fields) < 2 or fields[0].startswith(b'#'):
			continue
		# libmount cuts a field at a NUL
		mount_point = os.fsdecode(unescape_octal(fields[1]).split(b'\0', 1)[0])
		if mount_point.startswith('/'):
			# normpath keeps a leading '//', which the kernel reads as '/'
			mount_points.append(os.path.normpath('/' + mount_point.lstrip('/')))
	return mount_points

def fstab_mount_points(mount_table:list) -> list:
	'''
	The mount points FSTAB_PATH names now, resolved as the mount table lists them; [] when there is no such file, which
	names none. Raises the OSError of a read that failed otherwise (EIO, EISDIR): that is no answer, and a disk the file
	names would count as there. One the table lists is resolved already, so no mounted filesystem is asked (a hung one
	would block, an automount fire).
	'''
	try:
		with open(FSTAB_PATH, 'rb') as f:
			points = parse_fstab(f.read())
	except FileNotFoundError:
		return []
	mounted = {point for point, _ in mount_table}
	return [point if point in mounted else os.path.realpath(point) for point in points]

def mount_table_unreadable(e:OSError) -> str:
	'''What a wait says while the mount table cannot be read.'''
	return f'the mount table cannot be read: {e.strerror or e}'

def fstab_unreadable(e:OSError) -> str:
	'''What a wait, and a pool's state, say while FSTAB_PATH cannot be read (fstab_mount_points() raised e).'''
	return f'{FSTAB_PATH} cannot be read: {e.strerror or e}'

# what one look at the disks read: the mount table and the fstab points read with it (fstab_mount_points()). A batch's
# waits share one (wait_for_path(table=)), and its PoolGuard keeps the points
Look = namedtuple('Look', ['mount_table', 'fstab'])

def vault_disk_problem(path:str, mount_table:list = None, fstab:list = None) -> 'str | None':
	'''
	Why the disk holding the vault path is not there, None when it is. It is not there when the longest fstab mount
	point at or above the path is not mounted (a bare folder left under it is not that disk, and neither is anything
	mounted below it: telling a disk from a bind mount or a tmpfs there needs rules this host has no use for), when the mount table cannot be
	read, or fstab cannot be read for another reason than its absence, when a mergerfs pool holding the path has a disk
	missing (pool_problem()'s text, a disk fstab names under a branch at the path's place on it included), or when the
	disk holding it off a pool has failed as a pool's disk can (plain_disk_problem()). path need not exist. mount_table
	and fstab (its points, fstab_mount_points()), when given, are what to look at: neither is read then.
	'''
	if mount_table is None:
		try:
			mount_table = read_mount_table()
		except OSError as e:
			return mount_table_unreadable(e)
	if fstab is None:
		try:
			fstab = fstab_mount_points(mount_table)
		except OSError as e:
			return fstab_unreadable(e)
	missing = unmounted_fstab_point(os.path.realpath(path), mount_table, fstab)
	if missing is not None:
		return f'{missing} is not mounted ({FSTAB_PATH} names it)'
	return pool_problem(path, mount_table=mount_table, fstab=fstab) or plain_disk_problem(path, mount_table)

def unmounted_fstab_point(real:str, mount_table:list, points:list) -> 'str | None':
	'''
	The longest of points (fstab mount points, fstab_mount_points()) at or above real (a resolved path) when mount_table
	has no mount there: the disk fstab names for it is not mounted. None when it is mounted, or none is above real.

	Examples:
		>>> unmounted_fstab_point('/mnt/a/x', [('/', ())], ['/mnt/a', '/mnt'])
		'/mnt/a'
		>>> unmounted_fstab_point('/mnt/a/x', [('/', ()), ('/mnt/a', ())], ['/mnt/a', '/mnt'])
		>>> unmounted_fstab_point('/mnt/ab', [('/', ())], ['/mnt/a'])
	'''
	above = [point for point in points if real == point or real.startswith(point + '/')]
	if above:
		longest = max(above, key=len)
		if not any(point == longest for point, _ in mount_table):
			return longest
	return None

def plain_disk_problem(path:str, mount_table:list) -> 'str | None':
	'''
	What is wrong with the disk holding path when it is on no mergerfs pool, as pool_state() tells it of a pool's disk:
	its statx fails, as for a shut-down XFS that is still mounted, or it is an f2fs whose checkpoint reports an error.
	None when nothing is, when path is on a pool (pool_state() checks its disks), or when the table has no mount for it.
	'''
	fingerprint = mount_fingerprint(mount_table, os.path.realpath(path))
	if fingerprint is None or fingerprint[4:5] == (MERGERFS_FSTYPE,):
		return None
	disk = next(point for point, mount in mount_table if mount == fingerprint)
	try:
		mount_id_at(mount_table, disk)
		if f2fs_failed(mount_table, disk):
			return f'disk {disk} has failed: its f2fs checkpoint reports an error'
	except OSError as e:
		return f'disk {disk} cannot be read: {e.strerror or e}'
	return None

class PoolGuard:
	'''
	The mergerfs pools holding paths, as they were when a step began. require() fails the step with PoolNotReady once a
	disk of one is missing, was mounted again since, or is no longer listed (pool_problem()); poll() does so at most once
	every POOL_CHECK_SECONDS, so it can run per entry. Paths on no pool are never checked; while the mount table cannot be
	read, each path counts as on one.
	A path is held and asked in its normal spelling (os.path.normpath), as a rule's vault path is not normalised: a guard built on
	vault// and asked about vault/job must agree. mount_table, when given, is the table the step began with: none is read
	for the pools' states then. fstab, when given, is the points the step's look read (Look.fstab): every check of the
	guard takes them, so it reads no fstab, and a change to fstab during the step reaches the next step's look; with none,
	each check reads fstab.
	'''
	def __init__(self, paths, clock = time.monotonic, mount_table:list = None, fstab:list = None):
		self.fstab = fstab
		self.states = [(path, state) for path, state in ((path, pool_state(path, mount_table, fstab)) for path in map(os.path.normpath, paths)) if state is not None]
		self.clock = clock
		self.next_check = None
		self.lock = threading.Lock()

	def problem(self, left:list = None) -> 'str | None':
		'''
		The first path's problem (pool_problem()). left, a list, gets (the pool, the branch) of each disk that left the pool of any
		path, the paths after the first with a problem included, as the job waits for each of them: with none, the check stops there.
		'''
		first = None
		for path, since in self.states:
			problem = pool_problem(path, since, fstab=self.fstab, left=left)
			first = first or problem
			if first and left is None:
				break
		return first

	def require(self) -> None:
		left = []
		problem = self.problem(left)
		if problem:
			raise PoolNotReady(problem, left)

	def covers(self, path:str) -> bool:
		'''Whether path, one of the paths, was on a pool when the step began (or the mount table could not be read).'''
		return self.state_of(path) is not None

	def state_of(self, path:str) -> 'PoolState | None':
		'''The pool_state() of path, one of the paths, as the step began: None when it was on no pool.'''
		path = os.path.normpath(path)
		return next((state for held, state in self.states if held == path), None)

	def poll(self) -> None:
		# threads poll too: of those that come at once, one checks and the others go on
		with self.lock:
			now = self.clock()
			if self.next_check is not None and now < self.next_check:
				return
			self.next_check = now + POOL_CHECK_SECONDS
		self.require()

def watched_pool(monitor_path:str, mount_table:list, last:'PoolState | None') -> 'PoolState | None':
	'''
	The mergerfs pool holding monitor_path as a watcher needs it, to follow the mounts under its disks (pool_inner_mounts()): its
	mount point and its branches (as pool_state() resolves them), read from the pool's control file alone. It leaves out what
	pool_state() checks for a step (fstab, a statx of each disk, an f2fs's checkpoint), which the monitor's own call and the steps'
	guards make, and which a watcher given each table would repeat for nothing. None when monitor_path is on no mergerfs mount. When the
	branch list cannot be read, last's stays, when it was this pool's: with none, a disk mounted under a branch would read as
	unmounted, its watches go and its folder is compared twice, for a read that failed. A pool never read has no disks until a table
	reads them.

	Examples:
		>>> watched_pool('/tmp/reverb_doctest/m', [('/', ('1',))], None) is None
		True
	'''
	pool = mergerfs_mount(mount_table, monitor_path)
	if pool is None:
		return None
	try:
		branches = read_pool_branches(pool)
	except OSError:
		return last if last is not None and last.pool == pool else PoolState(pool, (), None, None)
	return PoolState(pool, tuple((os.path.realpath(branch), None) for branch in branches), None, None)

def watched_inner_mounts(mount_table:list, monitor_path:str, skip_list:'SkipList' = None, *, pool:'PoolState | None') -> dict:
	'''
	The inner mounts a watcher of monitor_path follows: each mount point strictly under it, as a path under monitor_path
	as given, mapped to the fingerprint of what is mounted there (the topmost of stacked mounts). A mount point the skip
	list leaves out, or one in a folder it leaves out, is not followed. With pool (inner_mount_points()), a mount under a
	disk of the pool is fingerprinted, and looked at, at its mount point under the disk: the pool's own mount holds the
	path the pool shows it at, whatever is mounted under the disk.

	Examples:
		>>> table = [('/', ('1',)), ('/tmp/reverb_doctest/m/disk', ('2',)), ('/tmp/reverb_doctest/m/disk', ('3',)),
		...     ('/tmp/reverb_doctest/m/cache/usb', ('4',))]
		>>> watched_inner_mounts(table, '/tmp/reverb_doctest/m/', pool=None)
		{'/tmp/reverb_doctest/m/cache/usb': ('4',), '/tmp/reverb_doctest/m/disk': ('3',)}
		>>> watched_inner_mounts(table, '/tmp/reverb_doctest/m', SkipList('/tmp/reverb_doctest/m', ['cache/']), pool=None)
		{'/tmp/reverb_doctest/m/disk': ('3',)}
		>>> pool = PoolState('/tmp/reverb_doctest/pool', (('/tmp/reverb_doctest/d1', ('7',)),), None, ('8',))
		>>> watched_inner_mounts([('/', ('1',)), ('/tmp/reverb_doctest/pool', ('8',)), ('/tmp/reverb_doctest/d1', ('7',)),
		...     ('/tmp/reverb_doctest/d1/m/sub', ('9',))], '/tmp/reverb_doctest/pool/m', pool=pool)
		{'/tmp/reverb_doctest/pool/m/sub': ('9',)}
	'''
	real_root = os.path.realpath(monitor_path)
	# where each is looked at: a mount under a disk of the pool at its mount point there, unless one is mounted at the path itself
	places = {} if pool is None else pool_inner_mounts(mount_table, real_root, pool)
	places.update((mount_point, mount_point) for mount_point in inner_mount_points(mount_table, monitor_path, pool=None))
	mounts = {}
	for shown, mount_point in sorted(places.items()):
		rel = os.path.relpath(shown, real_root)
		try:
			is_file_mount = not stat.S_ISDIR(os.lstat(mount_point).st_mode)
		except OSError:
			# a disk that does not answer stays followed: it is paused, not unmounted
			is_file_mount = False
		if is_file_mount:
			# a file bind mount: no folder to watch or compare
			continue
		if skip_list is not None and skips_folder_or_parent(skip_list.skips, rel + '/'):
			continue
		mounts[os.path.join(monitor_path, rel)] = mount_fingerprint(mount_table, mount_point)
	return mounts

def skips_folder_or_parent(skip, rel:str) -> bool:
	'''
	Whether skip(rel) leaves out the folder rel (ending with /) or a folder it is in: skip checks an entry alone.

	Examples:
		>>> skips_folder_or_parent(lambda rel: rel == 'a/', 'a/b/c/')
		True
		>>> skips_folder_or_parent(lambda rel: rel == 'a/', 'ab/')
		False
		>>> skips_folder_or_parent(None, 'a/')
		False
	'''
	if skip is None:
		return False
	parts = rel.rstrip('/').split('/')
	return any(skip('/'.join(parts[:depth]) + '/') for depth in range(1, len(parts) + 1))

def inner_mount_rels(mount_table:list, monitor_path:str, skip = None, *, pool:'PoolState | None') -> set:
	'''
	The inner mount points in mount_table, as folder rels of monitor_path, but those skip leaves out or that are in a
	folder it leaves out. With pool, those under a disk of the pool too (inner_mount_points()).

	Examples:
		>>> table = [('/', ('1',)), ('/tmp/reverb_doctest/m/disk', ('2',)), ('/tmp/reverb_doctest/m/a/usb', ('3',))]
		>>> sorted(inner_mount_rels(table, '/tmp/reverb_doctest/m', pool=None))
		['a/usb/', 'disk/']
		>>> sorted(inner_mount_rels(table, '/tmp/reverb_doctest/m', lambda rel: rel == 'a/', pool=None))
		['disk/']
	'''
	real_root = os.path.realpath(monitor_path)
	rels = {os.path.relpath(mount_point, real_root) + '/' for mount_point in inner_mount_points(mount_table, monitor_path, pool=pool)}
	return {rel for rel in rels if not skips_folder_or_parent(skip, rel)}

def paused_inner_mounts(monitor_path:str, remembered:list, mount_table:list, skip = None, *, pool:'PoolState | None') -> set:
	'''
	The remembered inner mount points (folder rels of monitor_path) that are paused: not mounted in mount_table, with
	their folder there and empty, as an unmounted disk leaves it, or a folder that cannot be looked at. Walks leave a
	paused folder out and keep what the vault holds for it. A folder that is gone, is not a folder, or holds entries of
	its own is not paused: it is backed up as what it now is, which is how a user retires an inner disk. Neither is one
	that skip (a skip list's skips) leaves out, or that is in a folder it leaves out. With pool, the pool_state() of the
	mergerfs pool holding monitor_path, one under a disk of the pool is mounted while mount_table shows it there
	(inner_mount_points()), and its folder is looked at through the pool.
	'''
	mounted = inner_mount_rels(mount_table, monitor_path, pool=pool)
	paused = set()
	for rel in remembered:
		if rel in mounted or skips_folder_or_parent(skip, rel):
			continue
		folder = os.path.join(monitor_path, rel.rstrip('/'))
		try:
			if not stat.S_ISDIR(os.lstat(folder).st_mode):
				continue
			with os.scandir(folder) as entries:
				if next(entries, None) is None:
					paused.add(rel)
		except (FileNotFoundError, NotADirectoryError):
			continue
		except OSError:
			# whether its disk is back cannot be told: it stays paused, and remembered, until it can
			paused.add(rel)
	return paused

def inner_mounts_to_remember(monitor_path:str, remembered:list, paused:set, *mount_tables, skip = None, pool:'PoolState | None') -> list:
	'''
	The inner mount points a backup records with its committed state: those mounted in any of mount_tables, the paused
	ones, and the remembered ones inside a paused folder, which went away with its disk. Nothing is forgotten when no
	table could be read. Those skip leaves out, or that are in a folder it leaves out, are not recorded. With pool, those
	under a disk of the pool count as mounted (inner_mount_points()).

	Examples:
		>>> table = [('/', ('1',)), ('/tmp/reverb_doctest/m/new', ('2',))]
		>>> inner_mounts_to_remember('/tmp/reverb_doctest/m', ['old/', 'old/inner/', 'retired/'], {'old/'}, table, [], pool=None)
		['new/', 'old/', 'old/inner/']
		>>> inner_mounts_to_remember('/tmp/reverb_doctest/m', ['retired/'], set(), [], pool=None)
		['retired/']
		>>> inner_mounts_to_remember('/tmp/reverb_doctest/m', ['old/', 'old/inner/'], {'old/'}, table, skip=lambda rel: rel in ('new/', 'old/inner/'), pool=None)
		['old/']
	'''
	tables = [table for table in mount_tables if table]
	if not tables:
		return sorted(rel for rel in remembered if not skips_folder_or_parent(skip, rel))
	kept = set(paused)
	for table in tables:
		kept |= inner_mount_rels(table, monitor_path, skip, pool=pool)
	kept.update(rel for rel in remembered if any(rel.startswith(folder) for folder in paused))
	return sorted(rel for rel in kept if not skips_folder_or_parent(skip, rel))

def remembered_inner_mounts(manifest:'VaultManifest', newest_path:'str | None') -> list:
	'''
	The inner mount points a batch remembers (folder rels ending with /): manifest's, when it has recorded them; else those
	the root-meta record of newest_path, the newest committed version's folder, holds (record_root_meta()), so a manifest lost or
	removed while an inner disk is unmounted still pauses it; else none: no record there (ENODATA, or ENOTSUP on a filesystem
	with no extended attributes), or one with no such field (0.55.5's, or one trimmed for room). A record that is there and cannot be
	read (EIO) or decoded is no answer: JobFailure, naming the version folder and the error, as the record is the only place the
	set lives with the manifest gone, and an empty one would let an inner disk unmounted at that moment read as a folder emptied, its
	files out of the new version. A comparison's commit of a rebuilt manifest leaves the key absent, so an attempt that fails after
	it still reads the record.
	'''
	remembered = manifest.inner_mounts
	if remembered is None and newest_path is not None:
		try:
			remembered = load_root_meta(newest_path).inner_mounts
		except (OSError, ValueError) as e:
			if not (isinstance(e, OSError) and e.errno in (errno.ENODATA, errno.ENOTSUP)):
				raise JobFailure(f'cannot read the inner mount points the vault database lost and {newest_path} remembers ({ROOT_META_XATTR}): {e}; with the database gone nothing else says which inner disks are unmounted, so no backup is made until it reads (removing the attribute, setfattr -x {ROOT_META_XATTR} {newest_path}, lets the backup go on without them)')
	return [] if remembered is None else remembered

def skip_paused(skip, paused:set):
	'''
	A walk's skip predicate (or None) that also leaves out the paused folders.

	Examples:
		>>> skip = skip_paused(lambda rel: rel == 'cache/', {'disk/'})
		>>> [skip(rel) for rel in ('disk/', 'cache/', 'disk', 'other/')]
		[True, True, False, False]
		>>> skip_paused(None, set()) is None
		True
	'''
	if not paused:
		return skip
	if skip is None:
		return lambda rel: rel in paused
	return lambda rel: rel in paused or skip(rel)

def check_monitored_mount(monitor_path:str, mount_table:list, root_mount) -> None:
	'''
	Raise JobFailure when the mount holding monitor_path is no longer root_mount (not checked when None): another
	filesystem shown there, compared with the vault, would read as its entries deleted.

	Examples:
		>>> check_monitored_mount('/tmp/reverb_doctest/m', [('/', ('1',))], ('1',))
		>>> try:
		...     check_monitored_mount('/tmp/reverb_doctest/m', [('/', ('1',)), ('/tmp/reverb_doctest/m', ('2',))], ('1',))
		... except JobFailure as e:
		...     print(e.reason)
		the monitored filesystem changed under /tmp/reverb_doctest/m
	'''
	if root_mount is not None and mount_fingerprint(mount_table, os.path.realpath(monitor_path)) != root_mount:
		raise JobFailure(f'the monitored filesystem changed under {monitor_path}')

def scan_scopes(monitor_path:str, folders) -> list:
	'''
	The folder rels of monitor_path that scan events naming folders ask to compare, outer folders absorbing the folders
	inside them; [''] when one names monitor_path itself. A folder outside monitor_path is left out.

	Examples:
		>>> scan_scopes('/m', ['/m/a/b', '/m/c', '/m/a', '/m/a/b/', '/m/a b', '/elsewhere'])
		['a b/', 'a/', 'c/']
		>>> scan_scopes('/m/', ['/m/x', '/m'])
		['']
		>>> scan_scopes('/m', [])
		[]
	'''
	root = os.path.abspath(monitor_path)
	prefix = root.rstrip('/') + '/'
	rels = set()
	for folder in folders:
		path = os.path.abspath(folder)
		if path == root:
			return ['']
		if path.startswith(prefix):
			rels.add(path[len(prefix):] + '/')
	scopes = []
	# sorted, a folder comes right before the folders inside it
	for rel in sorted(rels):
		if not scopes or not rel.startswith(scopes[-1]):
			scopes.append(rel)
	return scopes

def drop_untracked_deletes(backup_entries:dict, manifest:'VaultManifest', monitor_path:str) -> int:
	'''
	Drop the delete entries of paths the manifest does not track ( no row at the path, at the path with /, or under it ),
	which have nothing in the vault to delete; returns how many went. Every other entry and the order stay.
	A move-out carried over a phantom is deleted at the pair timeout, after the phantom's removal took its path from the vault.
	The manifest describes the newest version: a batch with entries comes after its attempt's first batch, the whole tree's
	comparison, a roll-forward or a first version, each of which leaves it so.
	'''
	untracked = [path for path, values in backup_entries.items() if values.event == 'delete' and not manifest.tracks(os.path.relpath(path, monitor_path))]
	for path in untracked:
		del backup_entries[path]
	return len(untracked)


def drop_entries_under(backup_entries:dict, folder_paths:list) -> int:
	'''
	Drop the backup entries at or under any of folder_paths (absolute, ending with /), whose vault entries a comparison
	of that folder, or its pause, decides instead; returns how many went. A move out of such a folder copies its
	destination instead, as the vault entry it would take stays the folder's, and a move into one deletes its source.

	Examples:
		>>> entries = OrderedDict((path, BackupEntryValues('t', event, source)) for path, event, source in [
		...     ('/m/d/', 'attrib', None), ('/m/d/f', 'modify', None), ('/m/d', 'create', None), ('/m/dx', 'modify', None),
		...     ('/m/out/', 'move', '/m/d/sub/'), ('/m/d/in', 'move', '/m/src'), ('/m/e/in', 'move', '/m/d/x')])
		>>> drop_entries_under(entries, ['/m/d/', '/m/e/'])
		5
		>>> [(path, values.event) for path, values in entries.items()]
		[('/m/dx', 'modify'), ('/m/out/', 'create'), ('/m/src', 'delete')]
	'''
	def under(path):
		return any(path == folder[:-1] or path.startswith(folder) for folder in folder_paths)
	dropped = [path for path in backup_entries if under(path)]
	for path, values in list(backup_entries.items()):
		if values.event == 'move' and not under(path) and under(values.source_path):
			backup_entries[path] = BackupEntryValues(values.iso_time, 'create', None)
	for path in dropped:
		values = backup_entries.pop(path)
		if values.event == 'move' and not under(values.source_path):
			backup_entries.setdefault(values.source_path, BackupEntryValues(values.iso_time, 'delete', None))
	return len(dropped)

class fs_signature_monitor:
	'''
	One shared daemon thread keeping a flag per (path, signature) pair set while the path lives
	on the filesystem identified by signature.

	Replaces a findmnt --poll subprocess (plus its multiCMD threads) per path: /proc/self/mountinfo
	raises POLLPRI on every mount table change, the same signal findmnt --poll waits on. A pair is
	only re-checked (df + lsblk) when the mount containing its path changes, like findmnt --target,
	and rules sharing a path share that check. Every mount table it reads also goes to its subscribers
	(watchers following the mounts inside their trees).
	'''
	def __init__(self, mountinfo_path:str = MOUNTINFO_PATH):
		self.mountinfo_path = mountinfo_path
		self.lock = threading.Lock()
		# (path, signature) -> [threading.Event], one per register() call
		self.flags = {}
		# (path, signature) -> fingerprint of the mount containing path at its last check
		self.fingerprints = {}
		# (path, signature) -> result of its last check
		self.states = {}
		# (path, signature) -> bumped by invalidate(), so a check that started before it does not store its stale result
		self.generations = {}
		# token -> callback(mount_table), told each time the mount table is read
		self.subscribers = {}
		self.thread = None
		self.wake_r, self.wake_w = os.pipe()
		os.set_blocking(self.wake_r, False)
		os.set_blocking(self.wake_w, False)

	def register(self, path:str, signature:str) -> threading.Event:
		'''
		Get a flag for path / signature. Every caller gets its own Event, so a caller clearing
		it (watcher on self destruct) stays blocked until the containing mount changes.
		'''
		fs_event = threading.Event()
		key = (path, signature)
		with self.lock:
			if self.states.get(key):
				fs_event.set()
			self.flags.setdefault(key, []).append(fs_event)
		self.start()
		return fs_event

	def start(self):
		with self.lock:
			if self.thread is None or not self.thread.is_alive():
				# mount changes were not observed while stopped
				self.fingerprints.clear()
				self.thread = threading.Thread(target=self.run, name='fs_signature_monitor', daemon=True)
				self.thread.start()
		self.wake()

	def unregister(self, path:str, signature:str, fs_event:threading.Event):
		key = (path, signature)
		with self.lock:
			fs_events = self.flags.get(key, [])
			if fs_event in fs_events:
				fs_events.remove(fs_event)
			if not fs_events:
				self.flags.pop(key, None)
				self.fingerprints.pop(key, None)
				self.states.pop(key, None)

	def subscribe(self, callback) -> object:
		'''
		Have callback(mount_table) run on the monitor thread each time it reads the mount table: once right after
		subscribing, then on every mount table change and every periodic re-check. Returns a token for unsubscribe().
		The callback runs outside the monitor's lock (it takes its own) and must not block.
		'''
		token = object()
		with self.lock:
			self.subscribers[token] = callback
		# start() wakes the monitor: its next pass is the call right after subscribing
		self.start()
		return token

	def unsubscribe(self, token):
		'''Stop calling a subscriber back; a pass already under way may still call it once.'''
		with self.lock:
			self.subscribers.pop(token, None)

	@contextlib.contextmanager
	def subscription(self, callback):
		'''subscribe() for the length of a with block.'''
		token = self.subscribe(callback)
		try:
			yield token
		finally:
			self.unsubscribe(token)

	def notify(self, mount_table:list):
		'''Hand a mount table to every subscriber; one that raises is logged and does not keep it from the others.'''
		with self.lock:
			callbacks = list(self.subscribers.values())
		for callback in callbacks:
			try:
				callback(mount_table)
			except Exception:
				import traceback
				watcherTeeLogToTl(self.mountinfo_path, traceback.format_exc(), error=True)

	def invalidate(self, path:str, signature:str):
		'''Clear every flag of a pair now and have the monitor check it again, as a watched root was unmounted or removed.'''
		key = (path, signature)
		with self.lock:
			for fs_event in self.flags.get(key, []):
				fs_event.clear()
			if key in self.flags:
				self.states[key] = False
			self.fingerprints.pop(key, None)
			self.generations[key] = self.generations.get(key, 0) + 1
		self.wake()

	def wake(self):
		try:
			os.write(self.wake_w, b'\0')
		except BlockingIOError:
			# pipe full: a wake up is already pending
			pass

	def check_changed(self, recheck_failed:bool = False):
		'''
		Re-check every pair whose containing mount changed since its last check, and with recheck_failed those whose last
		check failed. The mount table read for it goes to the subscribers first.
		'''
		table_read = False
		try:
			with open(self.mountinfo_path, 'rb') as f:
				mount_table = parse_mount_table(f.read())
		except Exception:
			# not handed to the subscribers: they would take every inner mount for unmounted
			mount_table = []
		else:
			table_read = True
			# before the signature checks, so a slow df or lsblk does not hold back a watcher following an inner mount
			self.notify(mount_table)
		with self.lock:
			keys = list(self.flags)
		for key in keys:
			path, signature = key
			if not table_read:
				with self.lock:
					last = self.fingerprints.get(key)
				# a pool's disks cannot be told without the table: its flag stays as it is for this pass
				if last is not None and last[1] is not None:
					continue
			real = os.path.realpath(path)
			# a pool's branches are mounts of their own: one dropping or coming back changes the fingerprint too
			state = pool_state(real, mount_table)
			# off a pool, its own disk failing as a pool's can: what pausing says, as a pool's problem
			problem = plain_disk_problem(real, mount_table) if state is None else state.problem
			fingerprint = (mount_fingerprint(mount_table, real), state, problem)
			with self.lock:
				if self.fingerprints.get(key, ...) == fingerprint and (self.states.get(key) or not recheck_failed):
					continue
				generation = self.generations.get(key, 0)
			# df and lsblk run only on a whole disk or pool
			fs_ok = problem is None and check_fs_signature(path, signature)
			with self.lock:
				if key not in self.flags or self.generations.get(key, 0) != generation:
					continue
				changed = self.states.get(key) != fs_ok
				self.fingerprints[key] = fingerprint
				self.states[key] = fs_ok
				for fs_event in self.flags[key]:
					if fs_ok:
						fs_event.set()
					else:
						fs_event.clear()
			if changed and problem is not None:
				watcherTeeLogToTl(path, f'{path}: {problem}, pausing.')
			elif changed:
				watcherTeeLogToTl(path, f'FS signature {signature} for {path} ' + ('verified.' if fs_ok else 'does not match, pausing.'))

	def run(self):
		global GREEN_LIGHT
		poller = select.poll()
		poller.register(self.wake_r, select.POLLIN)
		mountinfo_file = None
		try:
			mountinfo_file = open(self.mountinfo_path, 'rb')
			# the mount table always polls readable, POLLPRI | POLLERR only fire on a change
			poller.register(mountinfo_file.fileno(), select.POLLPRI)
		except Exception as e:
			watcherTeeLogToTl(self.mountinfo_path, f'Failed to watch mount table, fs signatures will not be re-checked on mount changes: {e}', error=True)
		recheck_at = 0.0
		try:
			while True:
				with self.lock:
					# decided under the lock so register() never hands a pair to an exiting thread
					if not GREEN_LIGHT.is_set():
						self.thread = None
						return
				recheck_failed = time.monotonic() >= recheck_at
				try:
					self.check_changed(recheck_failed=recheck_failed)
				except Exception:
					import traceback
					watcherTeeLogToTl(self.mountinfo_path, traceback.format_exc(), error=True)
				# a pair that failed is re-checked every FS_RECHECK_SECONDS: a deleted and re-created path changes no mount.
				# counted from the pass that re-checked them, so mount table changes coming more often cannot put it off
				if recheck_failed:
					recheck_at = time.monotonic() + FS_RECHECK_SECONDS
				while GREEN_LIGHT.is_set() and not poller.poll(int(max(POLL_WAIT_SECONDS * 1000, 1))):
					if time.monotonic() >= recheck_at:
						break
				try:
					while os.read(self.wake_r, 4096):
						pass
				except BlockingIOError:
					pass
		finally:
			if mountinfo_file is not None:
				mountinfo_file.close()

FS_SIGNATURE_MONITOR = fs_signature_monitor()

#%% ---- Backup ----
def compare_scanned_folders(backup_entries:dict,scan_folders:list,job_name:str,monitor_path:str,vault_path:str,vaultInfo:VaultInfo = None,
			 manifest:'VaultManifest' = None,skip_list:'SkipList' = None,root_mount = None,reported:set = None,pool_guard:'PoolGuard' = None,job:JobControl = None,
			 mount_table:list = None) -> tuple:
	'''
	Fold a batch's scan events (scan_folders, the folders they name) into its backup_entries: each scanned folder is
	compared with the latest version, and what that finds replaces the batch's entries at or under it. A folder inside
	another scanned one is compared with it, and one in a paused inner mount compares nothing.
	Returns (vaultInfo, manifest, full_comparison): full_comparison asks for the whole tree instead, for a scan of the
	monitored path itself, a vault with no version yet or a cut batch to roll forward. JobFailure is raised, before anything is compared, when the
	monitored path no longer shows the filesystem root_mount fingerprints. reported holds the unreadable paths this batch
	already logged. pool_guard goes to each comparison (delta_generate_backup_entries()), and its state of the pool holding
	monitor_path to the paused inner mounts (paused_inner_mounts()). With no vaultInfo the vault is
	scanned, which can change it, so under the job's locks: job (a JobControl) is whose wait that is, and a stop during it
	returns with nothing compared. mount_table is the batch's (backuper()), read when None.
	'''
	scopes = scan_scopes(monitor_path,scan_folders)
	if scopes == ['']:
		return vaultInfo, manifest, True
	if not scopes:
		return vaultInfo, manifest, False
	if mount_table is None:
		mount_table = current_mount_table()
	check_monitored_mount(monitor_path,mount_table,root_mount)
	job_vault = os.path.join(vault_path,job_name)
	if not vaultInfo or not vaultInfo.vault_info_dict:
		locks = BackupLocks(job_name, job=job)
		if not locks.take():
			return vaultInfo, manifest, False
		try:
			vaultInfo = get_vault_info(job_vault_path=job_vault,manifest=manifest)
		finally:
			locks.release()
	if not vaultInfo.vault_info_dict or vaultInfo.tree is not None:
		# nothing to compare with: the first backup copies the whole tree. a cut batch's tree is compared whole by its roll-forward
		return vaultInfo, manifest, True
	# a manifest opened here is closed here if the comparison raises, as the caller never gets it back
	opened_manifest = manifest is None
	if opened_manifest:
		manifest = VaultManifest(job_vault)
	try:
		latest_version_info = vaultInfo.vault_info_dict[next(reversed(vaultInfo.vault_info_dict))]
		# the batch's guard holds the pool of the monitored path, whose disks' mounts below its place are inner mounts too
		paused = paused_inner_mounts(monitor_path,remembered_inner_mounts(manifest,latest_version_info.path),mount_table,None if skip_list is None else skip_list.skips,
			pool=None if pool_guard is None else pool_guard.state_of(monitor_path))
		backuperTeeLogToTl(job_name,f'Comparing {", ".join(scopes)} with the vault')
		drop_entries_under(backup_entries,[os.path.abspath(os.path.join(monitor_path,rel)) + '/' for rel in scopes])
		if reported is None:
			reported = set()
		for scope_rel in scopes:
			if not GREEN_LIGHT.is_set():
				break
			found = OrderedDict()
			delta_generate_backup_entries(found,latest_version_info,monitor_path,manifest=manifest,skip_list=skip_list,job_name=job_name,
				reported=reported,scope_rel=scope_rel,paused=paused,pool_guard=pool_guard,changed_since_wall=full_comparison_since(vaultInfo.vault_info_dict))
			backup_entries.update(found)
	except BaseException:
		if opened_manifest:
			manifest.close()
		raise
	return vaultInfo, manifest, False

def backuper(job_name:str,to_process:ChangeEventQueue,to_process_lock:threading.Lock,monitor_path:str,vault_path:str,vault_path_signature:str,
			 to_process_flag:threading.Event,monitor_fs_flag:threading.Event=None,
			 only_sync_attributes:bool = DEFAULT_ONLY_SYNC_ATTRIBUTES, keep_n_versions:int = DEFAULT_KEEP_N_VERSIONS, 
			 backup_size_limit:str = DEFAULT_BACKUP_SIZE_LIMIT, log_journal:bool = False, startup:JobStartup = None, job:JobControl = None,
			 full_comparison_interval:float = 0):
	# full_comparison_interval: seconds between whole-tree comparisons, 0 for none (the rule's Full Comparison Interval).
	global BACKUP_SEMAPHORE
	global BACKUP_ENTRY_VALUES_HEADER
	global GREEN_LIGHT
	# main function for handling the backup for one reverb. with a job, a failure stops only that job, and so does the job failing
	running = GREEN_LIGHT.is_set if job is None else job.should_run
	if monitor_fs_flag is None:
		# no monitor fs gating requested: use an always-set event
		monitor_fs_flag = threading.Event()
		monitor_fs_flag.set()
	vault_fs_flag = None
	manifest = None
	skip_list = None
	# the batch taken and not committed yet: a stop drops it, as it drops the queue, and after a failed attempt the next one
	# compares the whole tree first, as every start does
	backupEntries = OrderedDict()
	# the folders its scan events name, compared with the vault before it is backed up
	scan_folders = []
	# what its raw events touched, verified after its replay; None for a full comparison or a batch of scans only
	touched = None
	full_comparison = False
	# when the last full comparison of any kind (the start's, a scans escalation, a lost-events full scan or the interval's
	# own) committed, counted from its end. it is in memory: a restart begins with a full comparison anyway. a
	# batch that runs delays the next one, as the interval is not checked until the batch has returned
	last_full_comparison = time.monotonic()
	def comparison_due():
		# compared, never waited on: a rule cell can read as large as a float allows (about 1.8e308 s), far past threading.TIMEOUT_MAX, which a wait refuses
		return full_comparison_interval > 0 and time.monotonic() - last_full_comparison >= full_comparison_interval
	def batch_scopes(batch):
		scopes = touched_scopes(batch, monitor_path)
		return scopes if scopes.subtrees or scopes.paths else None
	try:
		job_vault = os.path.join(vault_path,job_name)
		def wait_for_vault(flag, table = None):
			# the rule's Vault Path, then the job's own folder in it: a disk fstab names at the folder's place (off a pool, or at its
			# place on a pool's branch) lies below the Vault Path's, so only a wait on the folder sees it missing, and the job waits
			# for it as for any disk, instead of failing its scan and retrying; it waits the same while a file stands at that place.
			# the folder is made once its disk is there, like the Vault Path
			wait_for_path(job, flag, vault_path, 'vault filesystem not ready', table=table)
			wait_for_path(job, None, job_vault, 'job vault not made yet', create=True, table=table)
		# made once its disk is there, never under a bare mount point (a bare folder there is not the disk's, so this
		# runs even for a path that shows); registered after, so the signature monitor checks the new folder at once
		if not wait_for_path(job, None, vault_path, 'vault path not made yet', create=True):
			return
		vault_fs_flag = FS_SIGNATURE_MONITOR.register(vault_path,vault_path_signature)
		wait_for_vault(vault_fs_flag)
		# the vault is scanned before the monitored path is waited for (the scan only reads the vault): what a killed
		# copy left in it goes now, though the path may be long in coming back. a scan that fails fails the attempt
		def scan():
			# the scan can change the vault: under the job's backup and restore locks, so no restore reads it meanwhile. they
			# are held through a conversion from 0.54, and go before the wait for the monitored path: a disk that died is when a
			# restore is wanted, and the versions read exact from here on, as the scan prepared a cut batch's roll-forward
			# (prepare_roll_forward()). None when the job stops while it waits for them or while it converts: nothing goes
			# on past a stop, so no batch finds the conversion unfinished
			locks = BackupLocks(job_name, job=job)
			if not locks.take(running):
				return None
			try:
				info = get_vault_info(job_vault)
				if info.vault_info_dict:
					return convert_at_start(job_vault, info, job_name, monitor_path, running, job)
				return info
			finally:
				locks.release()
		# the waits made the job vault, or the job is stopping
		scanned = scan() if running() else None
		wait_for_path(job, monitor_fs_flag, monitor_path, 'monitored filesystem not ready')
		# batches are compared with the vault only while the monitored path shows the filesystem it shows now
		root_mount = mount_fingerprint(current_mount_table(),os.path.realpath(monitor_path))
		if startup is not None and running():
			# the list is read now that both filesystems are ready, so one on a disk that mounts late still loads
			recorded = None
			if os.path.isdir(job_vault):
				manifest = VaultManifest(job_vault)
				recorded = manifest.skip_fingerprint
			if not startup.load(recorded):
				# only this job stops: its watcher sees the failure and exits too
				if job is not None:
					job.fail(startup.failure_reason, permanent=startup.permanent)
				return
			skip_list = startup.skip_list
			# the start's full comparison takes its matched time before it walks, so every change made while it walks must
			# come as an event: it waits for the watches
			while running() and not startup.watching.is_set():
				startup.watching.wait(POLL_WAIT_SECONDS)
		if not running():
			return
		# every attempt's first batch compares the whole tree, which absorbs whatever the watcher queued meanwhile and what a
		# failed attempt left queued: the take empties the queue, and the watcher learns of it by its count, as of any take
		with to_process_lock:
			to_process.take()
		full_comparison = True
		# the start's scan: the first batch does not scan again
		vaultInfo = scanned
		# to_process: ChangeEventQueue of ChangeEvent(monotonic_time, is_dir, event, path, moved_from), oldest first
		while running():
			# the look the batch's waits read last (a Look: the mount table and the fstab points read with it): one look checks
			# the vault's disk, the monitored path's, the pools and the batch's inner mounts, a wait that polls again reading both
			# live ( wait_for_path() ), so no table the batch takes was read before a wait, and fstab is read once a batch
			table = []
			wait_for_vault(vault_fs_flag, table)
			if not running():
				break
			# an unmounted fstab mount at or above the monitored path, or a disk of its pool out, would show its files as deleted: the batch waits for it too
			wait_for_path(job, monitor_fs_flag, monitor_path, 'monitored filesystem not ready', table=table)
			if not running():
				break
			# the pools as the batch begins: a disk that drops from here on stops it ( do_backup() ), by the job's own folder, which is what the writer asks of them
			pool_guard = PoolGuard([job_vault, monitor_path], mount_table=table[0].mount_table, fstab=table[0].fstab)
			# whether scanned folders were walked since the waits
			walked = False
			# an unreadable path is reported once for the batch, by its comparison or its backup
			reported = set()
			if scan_folders and not full_comparison:
				vaultInfo,manifest,full_comparison = compare_scanned_folders(backupEntries,scan_folders,job_name,monitor_path,vault_path,
					vaultInfo=vaultInfo,manifest=manifest,skip_list=skip_list,root_mount=root_mount,reported=reported,pool_guard=pool_guard,job=job,
					mount_table=table[0].mount_table)
				if not running():
					break
				walked = not full_comparison
				if full_comparison:
					backupEntries.clear()
				elif not backupEntries and touched is None:
					backuperTeeLogToTl(job_name,'Compared folders match the vault; no new version for this batch',ok=True)
					# done, as a full comparison finding no differences is
					if job is not None:
						job.mark_committed()
						release_idle_memory(manifest)
			else:
				# do_backup compares the whole tree for an empty batch, and only what its events touched for a batch whose
				# events collapsed to no entry
				full_comparison = full_comparison or (not backupEntries and touched is None)
			if backupEntries or full_comparison or touched is not None:
				# from when the attempt sees the whole tree: a full comparison's walk sees every change made before it
				# begins; a batch, the one taken last, holds every change made before the watcher's read time it carries
				matched_since = time.time_ns() if full_comparison else to_process_temp.read_wall_ns
				# read again after a walk of scanned folders: an inner disk unmounted while it ran is paused by do_backup(), which
				# drops their deletes
				batch_table = current_mount_table() if walked else table[0].mount_table
				vaultInfo,manifest,committed = do_backup(backupEntries,job_name=job_name,monitor_path=monitor_path,vault_path=vault_path,
					  only_sync_attributes=only_sync_attributes, keep_n_versions=keep_n_versions, 
					  backup_size_limit=backup_size_limit, log_journal=log_journal,vaultInfo=vaultInfo,manifest=manifest,skip_list=skip_list,root_mount=root_mount,
					  reported=reported,touched=None if full_comparison else touched,pool_guard=pool_guard,matched_since=matched_since,job=job,mount_table=batch_table)
				if not committed:
					# a stop, or the job's own failure, is no failure to commit
					if running():
						if job is None:
							backuperTeeLogToTl(job_name,'Backup did not commit while daemon is running; requesting shutdown',error=True)
							GREEN_LIGHT.clear()
						else:
							backuperTeeLogToTl(job_name,'Backup did not commit while daemon is running',error=True)
							job.fail('backup did not commit')
					break
				if full_comparison:
					last_full_comparison = time.monotonic()
				if job is not None:
					job.mark_committed()
					release_idle_memory(manifest)
			backupEntries.clear()
			scan_folders = []
			touched = None
			full_comparison = False
			# a batch whose events collapsed to no entry is backed up too, as what they touched can differ from the vault
			while not backupEntries and not full_comparison and not scan_folders and touched is None and running():
				while running() and not to_process_flag.is_set() and not comparison_due():
					# an idle job waits, with its marker, while a filesystem it needs is not ready, as a pool missing a disk
					if not vault_fs_flag.is_set():
						wait_for_vault(vault_fs_flag)
					elif not monitor_fs_flag.is_set():
						wait_for_path(job, monitor_fs_flag, monitor_path, 'monitored filesystem not ready')
					else:
						to_process_flag.wait(POLL_WAIT_SECONDS)
				if not running():
					break
				with to_process_lock:
					backuperTeeLogToTl(job_name,f'Backuper processing, {len(to_process)} events to process')
					if comparison_due():
						# also when the watcher has signalled already: a busy job's comparison is not starved. the full scan
						# absorbs the events counted above
						backuperTeeLogToTl(job_name,f'The full comparison interval ({full_comparison_interval:.15g} s) has passed since the last one: comparing the whole tree',ok=True)
						to_process.append(ChangeEvent(time.monotonic(),False,'full_scan',monitor_path,None))
					to_process_temp = to_process.take()
				to_process_flag.clear()
				if to_process_temp.full_scan_requested:
					# events were lost (e.g. inotify queue overflow): discard the partial batch and
					# let do_backup delta-generate against the latest version instead
					backuperTeeLogToTl(job_name,'Full scan requested, forcing delta generation')
					full_comparison = True
				else:
					backupEntries = change_events_to_backup_entries(to_process_temp,monitor_path)
					scan_folders = [event.path for event in to_process_temp if event.event == 'scan']
					touched = batch_scopes(to_process_temp)
					backuperTeeLogToTl(job_name,f'Converted {len(to_process_temp)} events to {len(backupEntries)} backup entries and {len(scan_folders)} folders to compare')
			if log_journal:
				journalPath = os.path.join(vault_path,job_name,'journal.tsv')
				log_events_to_journal(backupEntries,journalPath)
	except JobFailure as e:
		backuperTeeLogToTl(job_name, f'Job failed: {e.reason}', error=True)
		if job is None:
			GREEN_LIGHT.clear()
		else:
			job.fail(e.reason, e.permanent, e.left if isinstance(e, PoolNotReady) else ())
	except Exception as e:
		import traceback
		backuperTeeLogToTl(job_name, traceback.format_exc(), error=True)
		if job is None:
			GREEN_LIGHT.clear()
		else:
			job.fail(f'{type(e).__name__}: {e}')
	finally:
		if manifest is not None:
			manifest.close()
		if vault_fs_flag is not None:
			FS_SIGNATURE_MONITOR.unregister(vault_path,vault_path_signature,vault_fs_flag)

def backuperTeeLogToTl(path:str,message:str,error=False,ok=False,warning=False,debug=False):
	global tl
	global DEBUG
	# the whole line is cut once, so that its notice counts every byte left out
	message = log_text(f'{BACKUPER_LOG_PREFIX}| {path} | {message}')
	if error:
		tl.teeerror(message,callerStackDepth=4)
	elif ok:
		tl.teeok(message,callerStackDepth=4)
	elif warning:
		# Tee_Logger before 6.42 has no teewarning or teedebug
		getattr(tl,'teewarning',tl.teeprint)(message,callerStackDepth=4)
	elif debug:
		if DEBUG:
			getattr(tl,'teedebug',tl.teeprint)(message,callerStackDepth=4)
		else:
			tl.info(message,callerStackDepth=4)
	elif DEBUG:
		tl.teeprint(message,callerStackDepth=4)
	else:
		tl.info(message,callerStackDepth=4)

def touched_scopes(events, monitor_path:str) -> 'TouchedScopes':
	'''
	What a batch's raw watcher events touched in monitor_path, for the comparison after its replay: each event's path
	and each move's source, as the collapse into backup entries can lose some of them.
	A folder created, deleted or moved is a subtree (its rel ending with /), compared with everything under it; a folder
	whose attributes or contents changed is a path ending with /, compared alone; a file is a path. Each name is also
	compared as the other kind, as the batch may not say what it replaced: a file as a subtree, whose walk finds it and
	any rows of a folder it replaced, and a folder as the file path. Scans, full scans, self destructs, the root itself
	and paths outside monitor_path are left out, and so is a scope inside a subtree (a path inside one above it: its own
	subtree can be skipped by a pattern for folders, which the file is not).
	The paths whose move-out the watcher held when the batch was taken (a ChangeEventQueue's pending_move_outs) are
	compared as either kind too: such a path is gone from the tree, and its delete may come only in a later batch.
	changed_since is the monotonic time of the first event: an inode the batch changed (its extended attributes too, or a
	rename of it) has a ctime from about then on. changed_since_wall is the wall clock time a ChangeEventQueue took when
	its first event came in (first_wall_ns), None for events of another kind.
	folders are the folders whose times the batch moved, each event's folder (a create's, delete's or move's, the
	move's source's too) followed through the folder moves after it (WrittenFolders).

	Examples:
		>>> touched_scopes([ChangeEvent(1.0, True, 'move', '/m/E', '/m/D'), ChangeEvent(2.0, False, 'modify', '/m/E/f', None),
		...     ChangeEvent(3.0, True, 'attrib', '/m/A', None), ChangeEvent(4.0, False, 'move', '/m/b', '/m/a'),
		...     ChangeEvent(5.0, True, 'attrib', '/m', None), ChangeEvent(6.0, True, 'create', '/m/N', '/elsewhere'),
		...     ChangeEvent(7.0, True, 'scan', '/m/S', None)], '/m')[:2]
		(['D/', 'E/', 'N/', 'a/', 'b/'], ['A', 'A/', 'D', 'E', 'N', 'a', 'b'])
		>>> touched_scopes([ChangeEvent(1.0, False, 'modify', '/etc/x', None), ChangeEvent(2.0, True, 'attrib', '/', None)], '/')[:2]
		(['etc/x/'], ['etc/x'])
		>>> touched_scopes([ChangeEvent(2.0, False, 'modify', '/m/x', None), ChangeEvent(1.5, False, 'modify', '/m/y', None)], '/m').changed_since
		1.5
		>>> queue = ChangeEventQueue('/m')
		>>> queue.append(ChangeEvent(1.0, False, 'modify', '/m/x', None))
		>>> queue.pending_move_outs.update({'/m/gone', '/m/x/old'})
		>>> touched_scopes(queue, '/m')[:2]
		(['gone/', 'x/'], ['gone', 'x'])
	'''
	root = os.path.abspath(monitor_path)
	def rel_of(path):
		rel = os.path.relpath(os.path.abspath(path), root)
		# the root itself, or a path outside it, is None
		return None if rel == '.' or rel == '..' or rel.startswith('../') else rel
	subtrees = set()
	paths = set()
	first = None
	folders = WrittenFolders()
	for event in events:
		if event.event in ('scan', 'full_scan', 'self_destruct'):
			continue
		if first is None or event.monotonic_time < first:
			first = event.monotonic_time
		rels = [rel_of(event.path)]
		if event.event == 'move' and event.moved_from:
			rels.append(rel_of(event.moved_from))
		if event.event in ('create', 'delete', 'move'):
			for rel in rels:
				if rel is not None:
					folders.wrote_in(rel)
			if event.is_dir and event.event == 'move' and None not in rels and len(rels) == 2:
				folders.moved(rels[1], rels[0])
		rels = [rel for rel in rels if rel is not None]
		if event.is_dir and event.event in ('create', 'delete', 'move'):
			subtrees.update(rel + '/' for rel in rels)
		elif event.is_dir:
			# chmod, touch or setfattr on a folder change only the folder
			paths.update(rel + '/' for rel in rels)
		else:
			paths.update(rels)
			# a file made where a folder was ( rm -rf L; echo > L ) leaves that folder's rows under L/
			subtrees.update(rel + '/' for rel in rels)
		if event.is_dir:
			# a folder made where a file was leaves the file's row
			paths.update(rels)
	for path in getattr(events, 'pending_move_outs', ()):
		rel = rel_of(path)
		if rel is not None:
			subtrees.add(rel + '/')
			paths.add(rel)
			folders.wrote_in(rel)
	subtrees = sorted(rel for rel in subtrees if not inside_folders(rel, subtrees))
	kept = set(subtrees)
	def covered(rel):
		# by a subtree above it, or for a folder by its own subtree
		folders = scope_folders(rel)
		return any(folder in kept for folder in (folders if rel.endswith('/') else folders[:-1]))
	return TouchedScopes(subtrees, sorted(rel for rel in paths if not covered(rel)), first,
		getattr(events, 'first_wall_ns', None) if first is not None else None, tuple(folders.rels))

def ctime_bound(changed_since:float, changed_since_wall:int = None) -> int:
	'''
	The ctime, in ns, from which an entry counts as changed by a batch whose changes date from changed_since on the
	monotonic clock and changed_since_wall (ns) on the wall clock (TouchedScopes): the earlier of changed_since_wall and
	now less the time since changed_since, so a wall clock step either way between the two hides no change, less
	VERIFY_CTIME_MARGIN_SECONDS. None when neither is known.

	Examples:
		>>> ctime_bound(None), ctime_bound(None, 10 ** 12) == 10 ** 12 - VERIFY_CTIME_MARGIN_SECONDS * 10 ** 9
		(None, True)
		>>> abs(ctime_bound(time.monotonic()) - (time.time_ns() - VERIFY_CTIME_MARGIN_SECONDS * 10 ** 9)) < 10 ** 8
		True
	'''
	since = [] if changed_since_wall is None else [changed_since_wall]
	if changed_since is not None:
		since.append(time.time_ns() - int((time.monotonic() - changed_since) * 10 ** 9))
	if not since:
		return None
	return max(0, min(since) - int(VERIFY_CTIME_MARGIN_SECONDS * 10 ** 9))

def change_events_to_backup_entries(change_events:deque, monitor_path:str = None) -> OrderedDict:
	'''
	Collapse a chronological batch of watcher ChangeEvents into backup entries.

	An event on monitor_path itself (by default the monitored path of a ChangeEventQueue given), such as the attrib the
	watcher reports for the root folder, gives no entry: the version folder is no entry of itself. Nor does a move onto
	itself, as a folder moved away and back in one batch collapses to; the comparison after the replay checks it.

	Examples use fixed ``/tmp/reverb_doctest/...`` paths so results are stable across cwd.

	Examples:
		>>> entries = change_events_to_backup_entries(deque([
		...     ChangeEvent(1.0, False, 'modify', '/tmp/reverb_doctest/a', None),
		...     ChangeEvent(2.0, False, 'delete', '/tmp/reverb_doctest/a', None),
		... ]))
		>>> len(entries)
		1
		>>> entries['/tmp/reverb_doctest/a'].event
		'delete'
		>>> change_events_to_backup_entries(deque([
		...     ChangeEvent(1.0, False, 'create', '/tmp/reverb_doctest/new', None),
		...     ChangeEvent(2.0, False, 'delete', '/tmp/reverb_doctest/new', None),
		... ]))
		OrderedDict()
		>>> move = change_events_to_backup_entries(deque([
		...     ChangeEvent(1.0, False, 'move', '/tmp/reverb_doctest/b', '/tmp/reverb_doctest/a'),
		... ]))
		>>> move['/tmp/reverb_doctest/b'].event
		'move'
		>>> move['/tmp/reverb_doctest/b'].source_path
		'/tmp/reverb_doctest/a'
		>>> list(change_events_to_backup_entries(deque([
		...     ChangeEvent(1.0, True, 'create', '/tmp/reverb_doctest/d', None),
		... ])).keys())[0]
		'/tmp/reverb_doctest/d/'
		>>> import io, contextlib
		>>> _buf_out, _buf_err = io.StringIO(), io.StringIO()
		>>> with contextlib.redirect_stdout(_buf_out), contextlib.redirect_stderr(_buf_err):
		...     _out = change_events_to_backup_entries(deque([
		...         ChangeEvent(1.0, True, 'self_destruct', '/tmp/reverb_doctest', None),
		...     ]))
		>>> _out
		OrderedDict()
		>>> change_events_to_backup_entries(deque([ChangeEvent(1.0, True, 'scan', '/tmp/reverb_doctest/m', None)]))
		OrderedDict()
		>>> change_events_to_backup_entries(deque([ChangeEvent(1.0, True, 'attrib', '/tmp/reverb_doctest', None),
		...     ChangeEvent(2.0, True, 'move', '/tmp/reverb_doctest/D2', '/tmp/reverb_doctest/D'),
		...     ChangeEvent(3.0, True, 'move', '/tmp/reverb_doctest/D', '/tmp/reverb_doctest/D2')]), '/tmp/reverb_doctest/')
		OrderedDict()
	'''
	# possibile events are create, delete, attrib, move, modify ( and scan, a folder the backuper compares itself )
	# CHANGED_EVENT_HEADER = ['monotonic_time', 'is_dir', 'event', 'path','moved_from']
	# BACKUP_ENTRY_VALUES_HEADER = ['iso_time','event','source_path']
	# collapse the change events
	# for a single file, only these events will be kept:
	# 	modify, attrib, move, delete ( create will be treated as modify as we will be copying the entire file )
	# 	modify will be exclusive to file
	# for a single directory, only the following kinds of events will be kept:
	# 	create, delete, attrib, move ( modify should not be possible but just in case, it will be treated as create )
	# 	folder create will recursively copy all its contents 
	# 	create should be exclusive to folder
	# Only move what with a moved_from will be kept, all moves without moved_from will be treated as delete
	# will get the iso_time using (datetime.datetime.now() - datetime.timedelta(seconds=time.monotonic() - monTime)).isoformat())
	# will indicate if a path is a dir by making sure it ends with /
	# self_destruct events ( monitor root deleted / moved / unmounted ) are logged and skipped: vault history is kept 
	global DEBUG
	if monitor_path is None:
		monitor_path = getattr(change_events, 'monitor_path', '') or None
	root = None if monitor_path is None else os.path.abspath(monitor_path)
	backuperTeeLogToTl('convertor','Converting the following change events to backup entries')
	if DEBUG:
		backuperTeeLogToTl('convertor','\n'+multiCMD.pretty_format_table(list(change_events),header = CHANGED_EVENT_HEADER))
	backup_entries = OrderedDict()
	pendingMoveSourceParents = set()
	moveSourceToDestDict = {}
	# the first destinations of the moves the escalation made copies of and carried on, or of copies removed after the
	# moves carried them, where it left a delete of what the version holds there
	escalation_deletes = set()
	# the sources of the moves the escalation made copies of, each with where a save's escalation left its source's delete
	# ( None for a create's ): a move is escalated once, by the latest content event of its source before it ( the
	# watcher's modify after a create, or a later save ). a move out of the path is another move
	escalated_sources = {}
	# what the events after the one at hand did to each path ( a folder's ending with / ), as (when, where to): a move
	# out of the path, or None for what ended it there ( a delete, or a move onto it ). when counts down the batch, so the
	# greatest is the soonest after the event at hand
	later = {}
	# when the event of each entry was made, or for one a move carried there, when that move was
	entry_when = {}
	def carried(path, bound = None, moved = False):
		# where what was at path is at the end of the batch, as the moves after it ( after the event when was bound )
		# carried it, each found at path or a folder above it ( its depth, not the number of moves ), with when the last
		# of them was made ( bound when none did ): path itself when none did, or when one of the path itself comes
		# first, which the exact-path handling below takes. None when something ended it after a move carried it ( or,
		# with moved, after bound, as the entry was carried that far )
		while True:
			best = None
			key = path
			while key:
				entries = later.get(key)
				if entries:
					# appended as when grows: the soonest before bound is the last below it
					i = len(entries) if bound is None else bisect.bisect_left(entries, (bound,))
					if i and (best is None or entries[i - 1][0] > best[0]):
						best = (entries[i - 1][0], key, entries[i - 1][1])
				key = key.rstrip('/').rpartition('/')[0]
				key = key and key + '/'
			if best is None or (best[2] is not None and best[1] == path):
				return path, bound
			if best[2] is None:
				return (None if moved else path), bound
			path, bound, moved = best[2] + path[len(best[1]):], best[0], True
	def stands(path, bound):
		# whether the entry at path stands against one the move made when bound carried there: an entry of what the
		# batch did there after that move, or of what came with it, ends it, and so does a move there from before it,
		# which the replay still needs ( mv q F/c0; mv F G; mv D F ). any other entry from before it is of what that move
		# replaced ( rm e/*; mv d e ), and gives way
		return entry_when[path] <= bound or backup_entries[path].event == 'move'
	def moved_away(path, bound):
		# whether a move the replay still makes took what the version holds at path away: the first of what the events
		# after the event at hand and before the move that brought an entry to path when bound was did to path, or to a
		# folder above it, is a move out, and it is still a move ( echo new > f; mv d/g y; mv f d/g ). a delete there
		# would remove what it needs. a delete or a move onto it first ( mv g a; mv a D ), or a move made a copy, did not
		first = None
		key = path
		while key:
			entries = later.get(key)
			# appended as when grows: the last is the soonest after the event at hand
			if entries and entries[-1][0] > bound and (first is None or entries[-1][0] > first[0]):
				first = (entries[-1][0], entries[-1][1], key)
			key = key.rstrip('/').rpartition('/')[0]
			key = key and key + '/'
		if first is None or first[1] is None:
			return False
		dest = moveSourceToDestDict.get(first[2])
		return dest in backup_entries and backup_entries[dest].event == 'move' and backup_entries[dest].source_path == first[2]
	when = 0
	for changeEvent in reversed(change_events):
		# get the absolute path
		to_add = True
		abs_path = os.path.abspath(changeEvent.path)
		if changeEvent.moved_from:
			abs_moved_from = os.path.abspath(changeEvent.moved_from)
			if changeEvent.is_dir:
				abs_moved_from += '/'
		else:
			abs_moved_from = None
		event = changeEvent.event
		if changeEvent.is_dir:
			abs_path += '/'
		if DEBUG:
			backuperTeeLogToTl(abs_path,f'Processing {event} with source {abs_moved_from}')
		if event == 'self_destruct':
			# the monitored root itself was deleted / moved / unmounted.
			# do not turn this into vault operations ( we want to keep the existing history ),
			# just surface it loudly and skip.
			backuperTeeLogToTl(abs_path,f'Monitor root self destructed ({abs_path}), keeping existing vault content untouched',error=True)
			continue
		if event == 'scan':
			# a folder to compare with the vault (an inner mount came or went, or a take came before its watch), not an entry of its own
			continue
		if os.path.abspath(changeEvent.path) == root:
			# the monitored root itself ( an attrib on it ): its version is the version folder, no entry of it
			continue
		when += 1
		event_path = abs_path
		carried_on = False
		carry_bound = None
		if event in ('create', 'modify', 'attrib'):
			# a change before a move of its path or of a folder above it is replayed where the live tree has it, once the
			# moves are made ( mv d e; chmod e/y; mv e f is an attrib of f/y )
			now_at, carry_bound = carried(abs_path)
			if now_at is None:
				if DEBUG:
					backuperTeeLogToTl(abs_path,f'Skipping {event} on {abs_path}: moved, then removed')
				continue
			carried_on = now_at != abs_path
			abs_path = now_at
		if event == 'delete':
			later.setdefault(event_path, []).append((when, None))
		elif event == 'move' and abs_moved_from:
			later.setdefault(abs_moved_from, []).append((when, abs_path))
			later.setdefault(abs_path, []).append((when, None))
		# pre handle move events
		if event == 'move':
			if abs_moved_from:
				pendingMoveSourceParents.add(abs_moved_from)
				escalated_sources.pop(abs_moved_from, None)
				# an earlier move takes what the version holds there away ( mv d/g x; echo new > f; mv f d/g; mv d D;
				# mv D/g h ), so the escalation's delete there would remove what this move still needs
				gone_at = [p for p in escalation_deletes if p.startswith(abs_moved_from)] if abs_moved_from.endswith('/') else \
					[abs_moved_from] if abs_moved_from in escalation_deletes else []
				for gone in gone_at:
					escalation_deletes.discard(gone)
					if gone in backup_entries and backup_entries[gone].event == 'delete':
						del backup_entries[gone]
				if abs_path in moveSourceToDestDict:
					# chain move, we will modify the chronologically later move event's source to this event's source
					finialTarget = moveSourceToDestDict[abs_path]
					moveSourceToDestDict[abs_moved_from] = finialTarget
					del moveSourceToDestDict[abs_path]
					if finialTarget in backup_entries:
						backup_entries[finialTarget] = BackupEntryValues(backup_entries[finialTarget].iso_time,backup_entries[finialTarget].event,abs_moved_from)
						if DEBUG:
							if backup_entries[finialTarget].event != 'move':
								backuperTeeLogToTl(abs_path,f'  Chain move (now {backup_entries[finialTarget].event}) from {abs_moved_from} through {abs_path} to {finialTarget}')
							else:
								backuperTeeLogToTl(abs_path,f'  Chain move from {abs_moved_from} through {abs_path} to {finialTarget}')
					else:
						# this means the later move event was deleted, no need to update it
						if DEBUG:
							backuperTeeLogToTl(abs_path,f'  Already removed chain move event from {abs_moved_from} through {abs_path} to {finialTarget}')
						if abs_path in backup_entries:
							if DEBUG:
								backuperTeeLogToTl(abs_path,f'    Removing {backup_entries[abs_path].event} event on {abs_path}')
							del backup_entries[abs_path]
					to_add = False
				else:
					moveSourceToDestDict[abs_moved_from] = abs_path
			else:
				if abs_path in pendingMoveSourceParents:
					# we have handled this event's children, so we can ignore this event
					pendingMoveSourceParents.remove(abs_path)
					if DEBUG:
						backuperTeeLogToTl(abs_path,f'Skipping child move event {abs_path}')
					to_add = False
				else:
					# virgin move, treat as create
					if DEBUG:
						backuperTeeLogToTl(abs_path,f'Virgin move event {abs_path}')
					event = 'create'
		elif abs_path in moveSourceToDestDict:
			# This means the path was chronologically later moved.
			# the event can be 'create', 'modify', 'attrib', 'delete' at this point
			# in all cases, as we cannot simply perform a recursive link as a move in the backup, ( need to backup source data )
			# we will break the move event into a delete of source and a {event} of dest
			# here, escalate the current event to the chronologically later move
			source_key = abs_path
			moveDest = moveSourceToDestDict[abs_path]
			if event == 'delete':
				# Later move-from means dest should not become delete. A paired
				# move relocates the entry. Recreate-then-move already
				# escalated dest to create, which does not remove the old source,
				# so still record a source delete.
				if DEBUG:
					backuperTeeLogToTl(abs_path,f'Delete event detected immediately before a move with {abs_path} as source. Ignoring delete')
				if moveDest in backup_entries and backup_entries[moveDest].event == 'create':
					to_add = True
				else:
					to_add = False
					continue
			elif event == 'attrib':
				# the move's own step syncs the attributes onto the moved entry, which stays a link
				if DEBUG:
					backuperTeeLogToTl(abs_path,f'  Leaving the attributes of {abs_path} to its move to {moveDest}')
				continue
			else:
				if source_key in escalated_sources:
					# its move is a copy already, which takes what the file holds when it is replayed: an earlier content
					# event leaves it as it is ( echo new > f is a create and a modify; mv f d/g; mv d D; rm D/g ). a save
					# before a folder move above it still has its source's link go, where it still is
					if DEBUG:
						backuperTeeLogToTl(abs_path,f'  Leaving the escalated move of {abs_path} to {moveDest} as it is')
					if event == 'create':
						# a new file: what the version holds where a save's escalation left its source's delete is another
						# entry's, which an earlier move out of it, or of a folder above it, takes ( mv d d.old; mkdir d;
						# echo new > d/f; mv d/f x )
						left = escalated_sources[source_key]
						if left is not None and left in backup_entries and backup_entries[left].event == 'delete':
							escalation_deletes.add(left)
						continue
					event = 'delete'
					abs_path, carried_on = event_path, False
					# the earliest save's, where an earlier create finds it
					escalated_sources[source_key] = event_path
				elif moveDest in backup_entries:
					if DEBUG:
						backuperTeeLogToTl(abs_path,f'  Seperating move event from {abs_path} to {moveDest}')
					escalated_sources[source_key] = None if event == 'create' else event_path
					if event == 'create':
						to_add = False
						escalated_event = 'create'
					else:
						escalated_event = event
						event = 'delete'
						# the source's link goes before the moves, where it still is
						abs_path, carried_on = event_path, False
					if DEBUG:
						backuperTeeLogToTl(abs_path,f'    Escalating {backup_entries[moveDest].event} to {escalated_event} at {backup_entries[moveDest].iso_time} on {moveDest}')
					# the move's own entry, not one another move from elsewhere left at its destination
					own = backup_entries[moveDest].event == 'move' and backup_entries[moveDest].source_path == source_key
					backup_entries[moveDest] = BackupEntryValues(backup_entries[moveDest].iso_time,escalated_event,abs_path)
					# no longer a move, it is replayed where the moves after the move it was carried it ( echo new > a;
					# mv a d/a; mv d e is a modify of e/a ), once they are made
					now_at, escalated_bound = carried(moveDest, entry_when.get(moveDest), True) if own else (moveDest, None)
					# the entry's own later moves, which the carry reached through a moved folder above it ( mv f d/g;
					# mv d D; mv D/g h ), go with it: this move is a copy now, so the version never holds their source.
					# each is the move the carry stopped at, found by when, and dropped, and the carry goes on from it
					dropped_own = False
					while own and now_at is not None and now_at != moveDest:
						stops = later.get(now_at) or []
						i = bisect.bisect_left(stops, (escalated_bound,))
						if not i or stops[i - 1][1] is None:
							# something ended the entry there: the copy lands as it would without its own moves
							break
						dest = stops[i - 1][1]
						if not (dest in backup_entries and backup_entries[dest].event == 'move' and backup_entries[dest].source_path == now_at):
							# chain merged on to its end ( mv D/g h; mv h k ): the dict's, only when nothing came to the
							# path between them
							if i != len(stops) or now_at not in moveSourceToDestDict:
								break
							dest = moveSourceToDestDict[now_at]
							if dest not in backup_entries or backup_entries[dest].event != 'move' or backup_entries[dest].source_path != now_at:
								break
						del backup_entries[dest]
						if moveSourceToDestDict.get(now_at) == dest:
							del moveSourceToDestDict[now_at]
						dropped_own = True
						now_at, escalated_bound = carried(dest, entry_when.get(dest), True)
					if now_at is None:
						# removed after the moves carried it ( mv d e; rm -r e ): nothing of it is copied, and what the version
						# holds at its key goes. the key stays taken, so no earlier event of the path is replayed either
						if not moved_away(moveDest, entry_when.get(moveDest)):
							backup_entries[moveDest] = BackupEntryValues(backup_entries[moveDest].iso_time,'delete',None)
							# an earlier move out of it, or of a folder above it, takes that delete back ( mv d e; mkdir d;
							# echo new > f; mv f d/g; mv d D; rm D/g ), as it does the one below
							escalation_deletes.add(moveDest)
						else:
							# unless a move the replay still makes took that away before the copy came ( mv d/g y; mv f d/g;
							# mv d D; rm D/g ): its delete would remove what that move needs. what came to the path after
							# that move is not in the version, and what was there before goes with it
							del backup_entries[moveDest]
					elif now_at != moveDest or dropped_own:
						# it lands after the moves that carried it, even back at its own key ( mv f d/g; mv d D; mv D/g h; mv h D/g; mv D d )
						escalated = backup_entries.pop(moveDest)
						if dropped_own and now_at != moveDest and not moved_away(moveDest, entry_when.get(moveDest)):
							# what the version holds at the first destination ( a file the move replaced ) goes, as the
							# dropped moves would have taken it away
							backup_entries[moveDest] = BackupEntryValues(escalated.iso_time,'delete',None)
							escalation_deletes.add(moveDest)
						if now_at not in backup_entries or backup_entries[now_at].event == 'attrib' or not stands(now_at, escalated_bound):
							backup_entries[now_at] = escalated
							entry_when[now_at] = escalated_bound
							backup_entries.move_to_end(now_at)
						moveSourceToDestDict[source_key] = now_at
				else:
					if DEBUG:
						backuperTeeLogToTl(abs_path,f'    Already removed event on {moveDest}, skipping escalating')
					if abs_path in backup_entries:
						if DEBUG:
							backuperTeeLogToTl(abs_path,f'    Removing {backup_entries[abs_path].event} event on {abs_path}')
						del backup_entries[abs_path]
					continue
			
		if carried_on and abs_path in backup_entries and not stands(abs_path, carry_bound):
			# made before the move that carried this one there, and of what that move replaced
			if DEBUG:
				backuperTeeLogToTl(abs_path,f'  Replacing the {backup_entries[abs_path].event} on {abs_path}, made before the move that carried this {event} there')
			del backup_entries[abs_path]
		# handle repeated events on the same path
		if abs_path in backup_entries:
			if DEBUG:
				backuperTeeLogToTl(abs_path,f'  {abs_path} already exists in backup entries')
			# handle repeated events on the same path
			later_event_on_path = backup_entries[abs_path].event
			if event == 'create':
				if later_event_on_path == 'delete':
					# if the path was new and then chronologically later deleted, then we ignore both events
					if DEBUG:
						backuperTeeLogToTl(abs_path,f'Skipping event as Creating {abs_path} that is later deleted.')
					if DEBUG:
						backuperTeeLogToTl(abs_path,f'  Removing delete event {abs_path}:{backup_entries[abs_path]} as it was created in this iteration')
					del backup_entries[abs_path]
					to_add = False
				elif later_event_on_path in ('modify','attrib'):
					# this is a new file that is later modified. We need to remove the later entry add this create instead.
					if DEBUG:
						backuperTeeLogToTl(abs_path,f'Escalating later {later_event_on_path} event to create on {abs_path}')
					del backup_entries[abs_path]
				elif later_event_on_path == 'move':
					# this is a new file that later got moved to. we can safely ignore this event
					if DEBUG:
						backuperTeeLogToTl(abs_path,f'Skipping event as Creating {abs_path} that is later moved to.')
					to_add = False
			elif later_event_on_path in ('delete','modify','move','create'):
				# if the path is chronologically later deleted, then we simply do not need to perform backups
				# if the path is chronologically later modified, because the current event can be modify / attrib / move / delete , in all cases we will ignore this event
				# if the path is chronologically later moved to, meaning it was later overwriiten moved to. We do not care what it had been done to before then.
				# in this version of reverberator, create is a complete file tree copy, so if it is chronologically later "created", all previoud events no longer matter.
				# in the case of move, because we are skipping this event without adding it to the move sources,
				# the next chronological move event of the source will be treated as a delete
				if event == 'move':
					# we also need to add a event to remove the source 
					if DEBUG:
						backuperTeeLogToTl(abs_path,f'Moving to {abs_path} that is later {later_event_on_path}d.')
					if later_event_on_path == 'delete':
						if DEBUG:
							backuperTeeLogToTl(abs_path,f'  Removing delete event {abs_path}:{backup_entries[abs_path]} as it was created by move in this iteration')
						del backup_entries[abs_path]
					abs_path = abs_moved_from
					abs_moved_from = None
					event = 'delete'
				else:
					if DEBUG:
						backuperTeeLogToTl(abs_path,f'Skipping {event} on {abs_path}')
					to_add = False
			elif later_event_on_path == 'attrib':
				if event in ('attrib','delete'):
					# delete: the path was chronologically later attributed, so it must exist later, thus we ignore the delete
					if DEBUG:
						backuperTeeLogToTl(abs_path,f'Skipping dup {event} on {abs_path}')
					to_add = False
				if event in ('modify', 'create', 'move'):
					# we need to escalate the chronologically later event to modify / create / move as attrib only copies the metadata
					if DEBUG:
						backuperTeeLogToTl(abs_path,f'Escalating attrib event to {event} on {abs_path}')
					del backup_entries[abs_path]
		if to_add:
			# derive the wall clock time of this specific event from its monotonic timestamp
			iso_time = (datetime.datetime.now() - datetime.timedelta(seconds=time.monotonic() - changeEvent.monotonic_time)).isoformat()
			backuperTeeLogToTl(abs_path,f'Adding {event} on {abs_path} at {iso_time} with source {abs_moved_from}')
			backup_entries[abs_path] = BackupEntryValues(iso_time,event,abs_moved_from)
			entry_when[abs_path] = carry_bound if carried_on else when
			# one carried by a later move goes after the moves, at its place once they are made
			backup_entries.move_to_end(abs_path,last=carried_on)
	for path in [path for path, values in backup_entries.items() if values.event == 'move' and values.source_path == path]:
		# moved away and back ( mv D D2; mv D2 D ): nothing to rename
		backuperTeeLogToTl(path,f'Dropping the move of {path} onto itself')
		del backup_entries[path]
	backuperTeeLogToTl('convertor','Converted backup entries')
	if DEBUG:
		backuperTeeLogToTl('convertor','\n'+multiCMD.pretty_format_table(backup_entries,header = ['path'] + BACKUP_ENTRY_VALUES_HEADER))
	return backup_entries

def entry_row(path:str, values:'BackupEntryValues') -> list:
	'''
	The row a change list or the journal records the backup entry of path with. TSVZ writes a lone surrogate as '?', so
	both paths are written as storable_name() gives them, which iter_change_list() turns back.

	Examples:
		>>> entry_row('/m/b\\udcff', BackupEntryValues('t', 'move', '/m/a')), entry_row('/m/c', BackupEntryValues('t', 'create', None))
		(['/m/b\\U0010fe00\\U0010ffff', 't', 'move', '/m/a'], ['/m/c', 't', 'create', None])
	'''
	source = values.source_path
	return [storable_name(path), values.iso_time, values.event, source if source is None else storable_name(source)]

def log_to_journal(journal_path:str, at_path:str, event:str, source_path:str):
	'''Add a row for one step of a backup to the journal, its paths as entry_row() writes them.'''
	TSVZ.appendTabularFile(journal_path,[storable_name(at_path),datetime.datetime.now().isoformat(),event,storable_name(source_path)],teeLogger=tl,header=BACKUP_JOURNAL_HEADER,createIfNotExist=True,verifyHeader=True,strict=False)

def log_events_to_journal(backup_entries:dict,journal_path:str):
	# this function will log the journal of the changes
	# the journal will be a nsv file with the following fields:
	# monotonic_time, event, type, path
	# this will be used to recover the changes in the case of a crash
	global tl
	lines = [entry_row(path,entry) for path,entry in backup_entries.items()]
	TSVZ.appendLinesTabularFile(journal_path,lines,header = BACKUP_JOURNAL_HEADER,createIfNotExist = True,verifyHeader = True,strict=False,teeLogger=tl)

def drop_unmounted_entries(backup_entries:dict, job_name:str, monitor_path:str, root_mount, remembered_mounts:list, mount_table:list, skip, paused:set, walk:str, first_version:bool = False, *, pool:'PoolState | None') -> tuple:
	'''
	After a walk of the monitored tree, or the wait for the job's locks that follows a comparison (named by walk in the
	log): a disk unmounted meanwhile was walked as the empty folder it left, or is gone now, so what the batch found under
	it is dropped from backup_entries, and its rows are linked forward as for a disk paused before the walk. JobFailure is
	raised when the monitored root itself shows another filesystem than root_mount. mount_table is the one read before
	the walk, remembered_mounts the inner mounts the manifest recorded. With first_version, after a first version's walk,
	which copied as it went and keeps no last copy under such a disk: backup_entries is empty, and the line says the walk
	left out what it had not reached under it. pool, the batch's pool_state() of monitor_path, brings in the mounts under
	the pool's disks (inner_mount_points()). Returns (paused with the inner mounts that went away added, the table read
	now).
	'''
	walked_table = current_mount_table()
	check_monitored_mount(monitor_path,walked_table,root_mount)
	seen_mounts = sorted(set(remembered_mounts) | inner_mount_rels(mount_table,monitor_path,skip,pool=pool))
	unmounted = paused_inner_mounts(monitor_path,seen_mounts,walked_table,skip,pool=pool) - paused
	if unmounted:
		dropped = drop_entries_under(backup_entries,[os.path.abspath(os.path.join(monitor_path,rel)) + '/' for rel in unmounted])
		if first_version:
			backuperTeeLogToTl(job_name,f'Inner mounts unmounted during the {walk}, which left out what it had not reached under them: {", ".join(sorted(unmounted))}')
		else:
			backuperTeeLogToTl(job_name,f'Inner mounts unmounted during the {walk}, keeping their last backed-up contents: {", ".join(sorted(unmounted))}; dropped {dropped} backup entries')
	return paused | unmounted, walked_table

def check_walk_errors(job_name:str, monitor_path:str, errors:list, manifest:'VaultManifest' = None, reported:set = None):
	'''After a first-backup walk of monitor_path: fail the job when its root could not be read, else log each unreadable folder.'''
	root_error = next((error for rel, error in errors if not rel), None)
	if root_error is not None:
		if manifest is not None:
			manifest.rollback()
		raise JobFailure(f'cannot read {monitor_path}: {root_error}')
	log_unreadable(job_name, monitor_path, errors, reported)

def do_backup(backup_entries:dict,
			 job_name:str,monitor_path:str,vault_path:str,
			 only_sync_attributes:bool, keep_n_versions:int , 
			 backup_size_limit:str,log_journal:bool = False,
			 vaultInfo:VaultInfo = None,manifest:'VaultManifest' = None,skip_list:'SkipList' = None,root_mount = None,reported:set = None,
			 touched:'TouchedScopes' = None,pool_guard:'PoolGuard' = None,matched_since:int = None,job:'JobControl' = None,mount_table:list = None):
	# returns (vaultInfo, manifest, committed): pass both back in for the next backup of this job
	# root_mount: the fingerprint of the mount the monitored path showed when the job started, when it is to be checked
	# reported: the unreadable paths already logged for this batch, so each is logged once
	# touched: touched_scopes() of the batch's raw events, verified after the replay ( see do_reverb_backup ); a full
	# comparison has none. with no backup_entries, only the touched scopes are compared with the latest version: a new
	# version, its replay verified with touched, is made only when they differ
	# move events sync attrs from source where the vault entry is a real file/dir ( see do_reverb_backup )
	# pool_guard: the mergerfs pools holding the job's own folder and monitor_path as they were when the batch began ( the
	# backuper builds it per batch, and it is taken here when None ). its poll stops the copies once a disk of one drops or
	# a pool is gone, and nothing is committed unless they are whole and never mounted again since: PoolNotReady fails the
	# attempt. it does not see a pool that appears after the batch began: a path it found on no pool stays one for this batch
	# matched_since: the wall clock time, in ns, from which this attempt sees the whole tree ( a full comparison, or a fresh
	# batch's read time ), None when it does not. the commit records it as the vault's matched time ( VaultManifest.matched )
	# only when no inner mount was paused, nothing was logged unreadable and every metadata copy worked; else it carries
	# the old time forward
	# job: the job's JobControl, None outside the daemon: the wait for the locks shows in its status and ends when it stops running
	# mount_table: the mount table the batch takes ( backuper(): its waits' last read, or one read after its scans walk ), read
	# here when None, and read again here after the locks: those a vault with no version takes first, and those a later version
	# takes after its comparison, before its estimate ( drop_unmounted_entries() )
	# a vaultInfo with a tree (design R) holds a cut batch's tree: this backup rolls it forward, a batch with no hand-over that
	# compares the whole tree and always commits (spec section 3, plan S4); it is the first batch of an attempt, the start's full
	# comparison, and the entries given are not used (roll_forward_entries())
	global DEBUG
	global BACKUP_SEMAPHORE
	global BACKUP_JOURNAL_HEADER
	global VAULT_TIMESTAMP_FORMAT
	global CONTENT_FILE_EXTENSION_NAME
	global GREEN_LIGHT
	global BACKUP_ENTRY_VALUES_HEADER
	# this function will do the actual backup
	skip = None if skip_list is None else skip_list.skips
	# a batch with no entries and no touched scopes compares the whole tree; taken before any entry drops out
	came_empty = not backup_entries
	job_vault = os.path.join(vault_path,job_name)
	if pool_guard is None:
		pool_guard = PoolGuard([job_vault, monitor_path])
	# the mergerfs pool holding the monitored path as the batch began (None off a pool): the mounts under its disks below the
	# path's place are inner mounts too ( inner_mount_points() ), its disks the guard's, with no read of their own
	pool = pool_guard.state_of(monitor_path)
	if not os.path.lexists(job_vault):
		try:
			os.makedirs(job_vault,exist_ok=True)
		except Exception as _:
			backuperTeeLogToTl(job_name,f'Warning: Vault path {job_vault} does not exist and failed to create it. Backuper Stopped!',error=True)
			if vaultInfo is None:
				vaultInfo = VaultInfo({}, 0, 0)
			return vaultInfo, manifest, False
	# a manifest opened here is closed here if the backup raises, as the caller never gets it back
	if reported is None:
		reported = set()
	# the entries whose metadata could not be copied, which may lack their extended attributes in the new version
	unsynced = []
	# the folders of unsynced the commit does not mark ( META_RETRY_MODE ): those the replay copied the metadata of again for their rows'
	# mark, and those whose attributes it did not copy where the version holds no real folder (no copy was tried)
	unmarked = set()
	opened_manifest = manifest is None
	# every vault sync of this backup goes through the handles opened here, before its first write into the job vault, and
	# closed when it ends: a write error another program's sync met first is still heard (VaultUnit)
	unit = VaultUnit(job_vault, pool_guard)
	try:
		if opened_manifest:
			manifest = VaultManifest(job_vault)
	except BaseException:
		unit.close()
		raise
	# the job's backup and restore locks, held from before the versions are changed (from a first version's vault scan, or a
	# later version's estimate) to the end of this backup, so no restore reads them while they change. the comparison, which
	# commits what it read of the vault, and the check's probe link in staging (entries_all_drop_out()), which no restore reads,
	# run without them
	locks = BackupLocks(job_name, job=job)
	try:
		if not vaultInfo or not vaultInfo.vault_info_dict:
			# the scan can change the vault: under the locks, which a vault with no version keeps for its first backup. the
			# locks can be waited for, and a disk can go meanwhile, so the checks below look at a table read after them
			if not locks.take():
				return VaultInfo({}, 0, 0) if vaultInfo is None else vaultInfo, manifest, False
			vaultInfo = get_vault_info(job_vault_path=job_vault,manifest=manifest)
			mount_table = current_mount_table()
		# inner mounts the backup has seen and that are unmounted now are paused: every walk below leaves them out, and
		# they keep what the vault holds for them
		if mount_table is None:
			mount_table = current_mount_table()
		# the table read after the delta's walk ( drop_unmounted_entries() ), which a batch that commits no version remembers
		# inner mounts from, as no copy follows its walk. a commit reads the table again, after its copies
		walked_table = None
		check_monitored_mount(monitor_path,mount_table,root_mount)
		# a manifest with none of its own takes those of the newest version's record
		newest = next(reversed(vaultInfo.vault_info_dict), None)
		remembered_mounts = remembered_inner_mounts(manifest,None if newest is None else vaultInfo.vault_info_dict[newest].path)
		paused = paused_inner_mounts(monitor_path,remembered_mounts,mount_table,skip,pool=pool)
		if paused:
			backuperTeeLogToTl(job_name,f'Inner mounts not mounted, keeping their last backed-up contents: {", ".join(sorted(paused))}')
		walk_skip = skip_paused(skip,paused)
		if log_journal:
			journalPath = os.path.join(job_vault,'journal.tsv')
			log_to_journal(journalPath,monitor_path,f'start_reverb_backup_{len(backup_entries)}_enties',job_vault)
		backuperTeeLogToTl(job_name,'-'* 60)
		backuperTeeLogToTl(job_name,f'Backing up {monitor_path} to {job_vault}')
		# NOTE: intentionally not holding BACKUP_SEMAPHORE here: the AsyncExecutors below
		# acquire permits from the same semaphore per command, and holding a permit while
		# waiting for them deadlocks when permits are exhausted (e.g. --threads 1).
		# do the actual backup
		# get the latest current version path
		vault_info_dict = vaultInfo.vault_info_dict
		vault_size = vaultInfo.vault_size
		vault_inodes = vaultInfo.vault_inodes
		# a batch cut after its hand-over, which this backup finishes
		tree = vaultInfo.tree
		# the newest version is the one real tree, and a batch hands it over (hand_over()). a vault still on 0.54 has no such tree:
		# the start of an attempt converts it (backuper()), so one that showed only after that scan waits for the next attempt
		if vault_info_dict and vault_layout(job_vault,manifest) == '0.54':
			raise JobFailure(f'{job_vault} is on 0.54: no backup runs until it is converted, and the next attempt converts it')
		if vault_info_dict and manifest.conversion_unfinished():
			# until the sizes pass ends, the versions are part converted and the lists hold 0.54's sizes, which the size limit would prune by
			raise JobFailure(f'the conversion of {job_vault} from 0.54 has not ended: no backup or prune runs until it has, and the next start goes on with it')
		# what the verification of the replay fixed, written after the batch's own rows
		verified = []
		# design R's writer of this batch, once the tree is handed over
		writer = None
		# asked once for the batch, of the guard built when it began, before the first version's path splits off, as both reach
		# the commit: it stops the batch on a pool going or a disk dropping, but does not see a pool that appears meanwhile (the
		# next batch's guard does), so this answer holds for the whole batch
		on_pool = pool_guard.covers(job_vault)
		if not vault_info_dict:
			# the locks are held since the scan above
			backuperTeeLogToTl(job_name,f'Failed to get any version for {job_vault}, treating the vault as new.',error=True)
			this_version_number = 0
			this_timestamp = datetime.datetime.now().astimezone().strftime(VAULT_TIMESTAMP_FORMAT)
			backup_folder = os.path.join(job_vault,f'V0--{this_timestamp}')
			latest_version_info = None
			# on the disk before V0's folder: a vault whose manifest is lost reads as design R by it (vault_layout())
			os.makedirs(staging_path(job_vault),exist_ok=True)
			fsync_vault_folder(job_vault)
			if not make_version_folder(job_name,backup_folder):
				return VaultInfo(vault_info_dict, vault_size, vault_inodes), manifest, False
			manifest.begin()
			manifest.set_layout('r')
			# the first version is always a complete copy: the tree must hold what a link only points at
			backuperTeeLogToTl(job_name,f'Creating a complete backup of {monitor_path} to {backup_folder}',ok=True)
			if log_journal:
				log_to_journal(journalPath,monitor_path,'initial_complete_backup',backup_folder)
			manifest.reset(backup_folder)
			mcae = multiCMD.AsyncExecutor(semaphore=BACKUP_SEMAPHORE,quiet=True)
			pending = []
			try:
				# the walk yields each folder before its contents
				walk_errors = []
				# the folders made, which get their metadata once their copies are in place, as each copy put in place
				# moves its folder's times
				folders = []
				# the rels the length rule leaves out ( vault_path_too_long() ), before anything is written for them: a folder with all
				# under it, as the walk does not go into it. counted in V1, the version after this one, as every write is
				version_bytes = length_rule_bytes(backup_folder,pool_guard,job_vault,after=1)
				too_long = []
				def first_skip(rel):
					if walk_skip is not None and walk_skip(rel):
						return True
					if vault_path_too_long(version_bytes,rel,not rel.endswith('/')):
						too_long.append(rel)
						return True
					return False
				for monitorEntry, relativePath, isDir in iter_tree_entries(monitor_path,skip=first_skip,errors=walk_errors):
					pool_guard.poll()
					# a folder's rel ends with /, which makes its path a byte longer than the rule measured
					backupEntryPath = os.path.join(backup_folder,relativePath.rstrip('/'))
					manifest.add(relativePath,dirty=True)
					if isDir:
						os.makedirs(backupEntryPath,exist_ok=True)
						folders.append((monitorEntry,backupEntryPath))
					else:
						cp_af_copy_path(monitorEntry,backupEntryPath,mcae,pending)
				for rel in too_long:
					report_path_too_long(job_name,os.path.join(monitor_path,rel.rstrip('/')),reported,False)
				# copies still running must stop writing before a failed root orphans this version
				while GREEN_LIGHT.is_set() and mcae.runningThreads:
					pool_guard.poll()
					mcae.wait(timeout=POLL_WAIT_SECONDS)
				if GREEN_LIGHT.is_set():
					finish_copies(pending,manifest,backup_folder,job_name,reported,unsynced)
					for monitorEntry, backupEntryPath in folders:
						copy_file_meta(monitorEntry,backupEntryPath,unsynced)
					# an inner disk unmounted while the walk and its copies ran left out what the walk had not reached under it: it
					# is paused, so the commit holds the matched time and remembers it, and a comparison with it back copies the rest
					paused, walked_table = drop_unmounted_entries({},job_name,monitor_path,root_mount,remembered_mounts,mount_table,skip,paused,"first version's walk",first_version=True,pool=pool)
			finally:
				# however the backup ends, no copy is left writing into this version. a copy finish_copies did not reach
				# means this V0 is not committed: the whole folder is removed as an orphan ( by the job's next vault scan ), so unlinking each
				# partial file of a large tree first would only hold up the stop
				stop_copies(mcae,pending,backup_folder,discard=False)
			mcae.cleanup(timeout=POLL_WAIT_SECONDS)
			check_walk_errors(job_name,monitor_path,walk_errors,manifest,reported)
			record_dirty_entries(manifest,backup_folder)
		else:
			# Now we have made sure the vault is within the size limit, we can proceed to do the backup
			latest_version_info = vault_info_dict[next(reversed(vault_info_dict))]
			# why the prunes below postponed removing a version: each loop tries again, but only the first says so
			postponed = []
			def remove_oldest() -> bool:
				# prune_oldest(), vault_size and vault_inodes kept the sums of the versions' records: whether the oldest version
				# went, the only sign of progress, as finishing a removal cut short frees nothing more, and a removal kept
				# can change the records too, by the links it replaced first
				nonlocal vault_size, vault_inodes
				oldest = next(iter(vault_info_dict))
				removed_size, removed_inodes = prune_oldest(vault_info_dict,job_name,monitor_path,postponed,on_tree=True,pool_guard=pool_guard)
				vault_size -= removed_size
				vault_inodes -= removed_inodes
				return next(iter(vault_info_dict), None) != oldest
			def all_drop_out() -> None:
				# a batch whose every entry would leave the version as it holds it is dropped and goes on as one with none: compared at
				# the places it touched when it came with entries, or committing no version when no comparison follows it (a batch of
				# scanned folders, or the findings of a comparison, which are checked again)
				if backup_entries and entries_all_drop_out(backup_entries,monitor_path,latest_version_info.path,job_vault,pool_guard,job_name,reported,manifest,only_sync_attributes):
					backuperTeeLogToTl(job_name,f'Each of the {len(backup_entries)} backup entries would be left out of a version: dropping them')
					backup_entries.clear()
			def drop_what_changes_nothing() -> None:
				# a delete of what the vault holds no path of would make a version with no change. dropping it is safe: deletes
				# replay first, onto a version that holds only the tracked rows, so such a delete would remove nothing. after
				# a paused drop, as a move into a paused folder deletes its source, which may be untracked
				dropped = drop_untracked_deletes(backup_entries,manifest,monitor_path)
				if dropped:
					backuperTeeLogToTl(job_name,f'Dropped {dropped} delete entries of paths the vault does not track')
				all_drop_out()
			if tree is None and backup_entries:
				if paused:
					# what the watcher saw in a paused folder before its disk went is compared when the disk is back
					dropped = drop_entries_under(backup_entries,[os.path.abspath(os.path.join(monitor_path,rel)) + '/' for rel in paused])
					if dropped:
						backuperTeeLogToTl(job_name,f'Dropped {dropped} backup entries in unmounted inner mounts')
						if not backup_entries:
							backuperTeeLogToTl(job_name,'No backup entries left outside unmounted inner mounts',ok=True)
				drop_what_changes_nothing()
			if tree is not None:
				backuperTeeLogToTl(job_name,f'Rolling forward {tree}, the tree of a batch that was cut')
				rolled = roll_forward_entries(vaultInfo,manifest,monitor_path,skip=None if skip_list is None else skip_list.skips,paused=paused,job_name=job_name,reported=reported,
					changed_since_wall=full_comparison_since(vault_info_dict,manifest.matched),pool_guard=pool_guard)
				if not GREEN_LIGHT.is_set():
					# the tree stays, and the next attempt compares it whole again
					manifest.rollback()
					backuperTeeLogToTl(job_name,f'The comparison of {tree} was interrupted: the next attempt finishes it',error=True)
					return vaultInfo, manifest, False
				backup_entries = rolled
				paused, _ = drop_unmounted_entries(backup_entries,job_name,monitor_path,root_mount,remembered_mounts,mount_table,skip,paused,'comparison',pool=pool)
				# the cut batch may have left anything in the tree, whose root is always real in the previous version: the
				# verification compares and sweeps all of it, through the writer
				touched = TouchedScopes([''],[])
			elif not backup_entries and (came_empty or touched is not None):
				# a batch that came with no entries is compared as it came: the places it touched, or the whole tree for a full
				# comparison. one whose entries all dropped out above is compared at the places it touched, where a change its
				# collapse hid can be found; one that came with none (a batch of compared scan folders, whose entries were that
				# comparison's) is not compared again, as with no touched scopes that would walk the whole tree
				if touched is None:
					backuperTeeLogToTl(job_name,'Empty backup entries, Delta generating backup entries')
				else:
					# events that cancel out in the collapse ( a file replaced, then deleted ) can still have changed the
					# tree: what they touched is compared, and what differs is replayed and verified as a batch is
					backuperTeeLogToTl(job_name,'The batch has no backup entries left, comparing the places it touched with the vault')
				delta_generate_backup_entries(backupEntries=backup_entries,latest_version_info=latest_version_info,monitor_path=monitor_path,manifest=manifest,skip_list=skip_list,job_name=job_name,reported=reported,
					scope_rel='' if touched is None else touched,paused=paused,pool_guard=pool_guard,changed_since_wall=full_comparison_since(vault_info_dict,manifest.matched))
				if not GREEN_LIGHT.is_set():
					# a partial delta is no batch: the next start compares the whole tree again
					backup_entries.clear()
					backuperTeeLogToTl(job_name, 'Delta generation interrupted; not creating a new version', error=True)
					return VaultInfo(vault_info_dict, vault_size, vault_inodes), manifest, False
				paused, walked_table = drop_unmounted_entries(backup_entries,job_name,monitor_path,root_mount,remembered_mounts,mount_table,skip,paused,'comparison',pool=pool)
				all_drop_out()
				if log_journal:
					log_to_journal(journalPath,monitor_path,f'delta_generated_{len(backup_entries)}_differences',monitor_path)
					log_events_to_journal(backup_entries,journalPath)
			def no_differences() -> tuple:
				# a batch with nothing to back up, here or once the look after the locks dropped what was left: no version
				backuperTeeLogToTl(job_name, 'No differences after delta; skipping new version', ok=True)
				# no differences after a complete walk, or none left outside paused folders: the tree matches the
				# manifest under this skip list, if every disk of both pools was there all along
				pool_guard.require()
				manifest.begin()
				manifest.set_skip_fingerprint(skip_list.fingerprint if skip_list is not None else '')
				manifest.set_inner_mounts(inner_mounts_to_remember(monitor_path,remembered_mounts,paused,mount_table,current_mount_table() if walked_table is None else walked_table,skip=skip,pool=pool))
				# the matched time moves only when the whole tree was compared: a batch that came with entries, which all
				# dropped out, or whose events collapsed to none compared a part of it. an older matched time is always true,
				# and only widens the next full comparison's extended-attribute bound
				full = came_empty and touched is None and not paused and not unreadable_reported(reported)
				manifest.record_matched(latest_version_info.path,matched_since if full else None,latest_version_info.path)
				# with nothing written, this commit makes no I/O ( VaultManifest.commit() )
				manifest.commit()
				# the scan's own, as a later version has one
				return vaultInfo, manifest, True
			if not backup_entries and tree is None:
				return no_differences()
			# from the estimate on, under the locks: the vault changes from the prunes on, and the estimate, the limits and the prunes
			# count what the batch copies once the look below has dropped what a disk that went during the wait took along
			if not locks.take():
				if tree is not None:
					# what the comparison read of the tree stands only if the version commits
					manifest.rollback()
				return VaultInfo(vault_info_dict, vault_size, vault_inodes, tree, vaultInfo.recorded), manifest, False
			# the wait (behind a restore that copies, say) can outlast a disk: the monitored one gone fails the attempt, as during
			# a walk, and an inner one gone is paused, the entries under it dropped. a roll-forward goes on with what is left, as
			# it always commits
			paused_before_the_look = paused
			try:
				paused, walked_table = drop_unmounted_entries(backup_entries,job_name,monitor_path,root_mount,remembered_mounts,mount_table,skip,paused,'wait for the locks',pool=pool)
			except JobFailure:
				if tree is not None:
					manifest.rollback()
				raise
			if tree is None and backup_entries and paused != paused_before_the_look:
				# a disk the look paused took its entries along: what is left may be deletes of paths the vault does not track now (a move
				# into the disk's folder deleted its source), or entries that all drop out (a gone create), which would make a version that
				# changes nothing, and prune the oldest under Keep N or a size limit. Checked as before the wait, under the locks now
				drop_what_changes_nothing()
			if tree is None and not backup_entries:
				locks.release()
				return no_differences()
			# an attribute change copies its file where the vault's copy holds other contents ( do_reverb_backup() )
			# what the size limit counts is against the tree, wherever it is now
			tree_now = latest_version_info.path if tree is None else tree
			attrib_copies = attribs_to_copy(backup_entries,manifest,monitor_path,tree_now) if only_sync_attributes else frozenset()
			# vault_inodes already holds the tree, and only what the batch adds is new: a delete frees nothing on design R
			# the new version's folder is the tree's when it is handed over already, else the next number after the newest's, and what the replay
			# leaves out for its path's length ( vault_path_too_long(), in the version after the new one ) is not counted
			estimate_bytes = length_rule_bytes(tree,pool_guard,job_vault,after=1) if tree is not None else length_rule_bytes(latest_version_info.path,pool_guard,job_vault,after=2)
			estimated_backup_size, estimated_backup_inode = get_backup_size_inode(backup_entries=backup_entries,only_sync_attributes=only_sync_attributes,last_vault_version_path = tree_now,monitor_path = monitor_path,skip_list = skip_list,copied = attrib_copies,version_bytes = estimate_bytes)
			backuperTeeLogToTl(job_name,f'Estimated backup size {estimated_backup_size} and estimated backup inodes {estimated_backup_inode}')
			this_version_number = latest_version_info.version_number + 1
			vault_fs_size, vault_fs_inode = get_path_fs_info(vault_path)
			backuperTeeLogToTl(job_name,f'Got vault fs size {vault_fs_size} and vault fs inode {vault_fs_inode}')
			backup_limit_size, backup_limit_inode = get_backup_limits_from_str(backup_size_limit=backup_size_limit,vault_fs_size=vault_fs_size,vault_fs_inode=vault_fs_inode)
			backuperTeeLogToTl(job_name,f'Calculated backup size limit {backup_limit_size} and backup inode limit {backup_limit_inode}')
			backuperTeeLogToTl(job_name,f'Vault size {vault_size} and vault inodes {vault_inodes}')
			if backup_limit_size:
				while vault_size + estimated_backup_size > backup_limit_size:
					backuperTeeLogToTl(job_name,f'Vault size {vault_size} + estimated backup size {estimated_backup_size} exceeds backup size limit {backup_limit_size}')
					# we need to remove the oldest version
					if not remove_oldest():
						break
			if backup_limit_inode:
				while vault_inodes + estimated_backup_inode > backup_limit_inode:
					backuperTeeLogToTl(job_name,f'Vault inodes {vault_inodes} + estimated backup inodes {estimated_backup_inode} exceeds backup inode limit {backup_limit_inode}')
					# we need to remove the oldest version
					if not remove_oldest():
						break
			while keep_n_versions and len(vault_info_dict) >= keep_n_versions:
				backuperTeeLogToTl(job_name,f'Vault has {len(vault_info_dict)} versions, exceeding keep n versions {keep_n_versions}')
				# we need to remove the oldest version
				if not remove_oldest():
					break
			this_timestamp = datetime.datetime.now().astimezone().strftime(VAULT_TIMESTAMP_FORMAT)
			backup_folder = os.path.join(job_vault,f'V{this_version_number}--{this_timestamp}')
			if tree is not None:
				# it is handed over already, and what it recorded stands, so a record only acts where a forward link still does
				backup_folder = tree
				this_timestamp = os.path.basename(tree).partition('--')[2]
				writer = TreeWriter(tree,previous=latest_version_info.path,job_vault=job_vault,manifest=manifest,pooled=on_pool)
			else:
				# the manifest describes the newest version: a batch with entries comes after its attempt's first batch (the whole tree's comparison,
				# which lists the tree into a manifest that does not describe it, while the tree still has the latest version's name: once it is
				# handed over, that name holds links), a roll-forward or a first version (drop_untracked_deletes())
				manifest.begin()
				try:
					writer = hand_over(job_vault,latest_version_info.path,backup_folder,manifest,on_pool)
				except FileExistsError:
					log_version_folder_taken(job_name,backup_folder)
					manifest.rollback()
					return VaultInfo(vault_info_dict, vault_size, vault_inodes), manifest, False
			backuperTeeLogToTl(job_name,f'Creating a reverb backup of {monitor_path} to {backup_folder}',ok=True)
			def recheck_mounts(fixes):
				# the verification walked the tree too: the commit reads the table again after it
				nonlocal paused
				paused, _ = drop_unmounted_entries(fixes,job_name,monitor_path,root_mount,remembered_mounts,mount_table,skip,paused,'verification',pool=pool)
			do_reverb_backup(backup_entries,backup_folder,only_sync_attributes,manifest,monitor_path,writer,skip_list,job_name,reported,
				touched=touched,paused=paused,verified=verified,recheck_mounts=recheck_mounts,pool_guard=pool_guard,unsynced=unsynced,unmarked=unmarked)
		backup_finished = GREEN_LIGHT.is_set()
		if not backup_finished:
			manifest.rollback()
			if writer is not None:
				# the tree stays, and what is told here of the vault is old: with no versions in it, any next call scans
				backuperTeeLogToTl(job_name, f'Backup incomplete for {backup_folder}: the next attempt finishes it', error=True)
				return VaultInfo({}, 0, 0), manifest, False
			backuperTeeLogToTl(job_name, f'Backup incomplete for {backup_folder}; not writing content file', error=True)
			return vaultInfo, manifest, False
		# a folder whose own metadata copy was tried and failed, recorded from what the version holds, is marked ( META_RETRY_MODE ), so
		# the next comparison that meets it copies its metadata again, its extended attributes among them, which no record holds; one the
		# replay took for its mark keeps the record, so a copy that fails every time is tried once more, and then left, where the record
		# then matches the monitored folder's mode, owner and mtime (its extended attributes alone failed); a failure that leaves one of
		# those different is retried at every comparison that compares it (a folder's mtime: a full comparison), as before (spec section
		# 16, step 2). One whose copy the replay never tried (the version holds no real folder there) is not marked ( unmarked )
		if unsynced:
			manifest.mark_meta_retry(rel for rel in (as_folder_entry(os.path.relpath(path,monitor_path)) for path in unsynced) if rel not in unmarked)
		# check the size of the backup
		this_size, this_inodes = tree_totals(manifest, backup_folder)
		vault_size += this_size
		vault_inodes += this_inodes
		content_file_name = change_list_path(backup_folder,this_size,this_inodes)
		previous_entry = previous_list = previous_new_list = None
		if writer is not None:
			# what was the newest version holds only what the tree let go in this batch, and its list is named for that from
			# this commit on, as the size limit counts it. the numbers are the batch's, not its old whole tree's
			# a roll-forward's counters know nothing of what the cut batch did
			previous_size, previous_inodes = writer.sizes.result(writer.two_renames) if tree is None else measure_previous(latest_version_info.path,tree)
			previous_entry = latest_version_info._replace(size=previous_size,inode=previous_inodes)
			vault_size += previous_size - latest_version_info.size
			vault_inodes += previous_inodes - latest_version_info.inode
			previous_list = version_change_list(job_vault,latest_version_info)
			if previous_list is None:
				manifest.rollback()
				raise JobFailure(f'the change list of {latest_version_info.path} is not there; if a disk is missing, it comes back at the next attempt')
			previous_new_list = change_list_path(previous_entry.path,previous_size,previous_inodes)
		content_file_content = [entry_row(path,values) for path,values in backup_entries.items()]
		content_file_content += [entry_row(path,values) for path,values in verified]
		# commit before the content file: with no commit a first version is removed by the job's vault scan, a later one's
		# tree waits for the roll-forward, and a list naming neither would describe a version the manifest does not hold
		manifest.set_skip_fingerprint(skip_list.fingerprint if skip_list is not None else '')
		# a disk mounted while this backup copied is in the version and is remembered too, so the table is read now, after the
		# copy phase ( a full comparison's verification does not run, so no read since the last walk would show it )
		remember = inner_mounts_to_remember(monitor_path,remembered_mounts,paused,mount_table,current_mount_table(),skip=skip,pool=pool)
		# the version's folder keeps the monitored root's metadata as of this batch and the inner mounts it remembers, which a
		# manifest lost later is read with ( remembered_inner_mounts() ): written before the commit, as the version's copies are
		record_root_meta(monitor_path,backup_folder,remember)
		manifest.set_inner_mounts(remember)
		# a commit says its copies are on the disk (spec section 2.6). they are flushed before the change list is written, as the
		# list's fsync is a checkpoint, which keeps a new file's size and not its data: whenever the batch placed a copy
		# (manifest.copies_unsynced), through the handles its unit opened before its first write, so a write error another
		# program's sync met first is still heard. a roll-forward always flushes: it commits what the cut batch left in the tree,
		# and nothing tells which of it is on the disk yet. so does a batch of two renames: a disk's own order says nothing of the
		# manifest's on another, whatever the batch changed
		if tree is not None or manifest.copies_unsynced or (writer is not None and writer.two_renames):
			try:
				flush_copies(job_vault,job_name,backup_folder)
			except JobFailure:
				manifest.rollback()
				raise
		manifest.copies_unsynced = False
		# the change list's rows first, written whole and synced in its private folder: the slow part, before the manifest names
		# this version, so a cut there leaves its list in a private folder, which the next scan removes, and the tree for the next
		# attempt's roll-forward (a first version's alone is an orphan, removed). then the commit point, the manifest's commit (spec
		# section 2.6): from it the version is committed, and what follows it (current_version, the previous list's rename, this list's
		# placement) is finished by the next scan if a cut stops it (finish_r_commit()). the scan does that only while this list is
		# still in its private folder and no disk of the vault is missing; a manifest naming a version whose list is nowhere is
		# refused, as a missing disk may hide it
		prepared_list = prepare_change_list(content_file_name,content_file_content)
		# a disk of either pool missing now, or mounted again since the batch began, fails the attempt before anything is
		# committed: a copy may have landed on no disk of the vault, or a file of a missing monitored disk may read as deleted
		try:
			pool_guard.require()
		except JobFailure:
			discard_change_list(prepared_list)
			manifest.rollback()
			raise
		# from here on the manifest names this version. a failure, a kill, or a disk dropping leaves it, and the list in its
		# private folder, as they are: nothing is written while a disk may be out (a link or a list could land in its
		# empty folder on the root disk, and be hidden once it is back), and the job's next scan, once every disk is
		# there, finishes the commit (finish_r_commit()), current_version and the list's placement, and the next attempt goes on
		# the paused inner mounts as the verification left them
		manifest.record_matched(backup_folder,matched_since if not paused and not unreadable_reported(reported) and not unsynced else None,
			None if latest_version_info is None else latest_version_info.path)
		if writer is not None:
			# named in the commit, so the scan can finish the rename of a commit cut off before it
			manifest.set_previous_list(os.path.basename(previous_list),os.path.basename(previous_new_list))
		# the version committed and the length of the next one's path as spelled, which the length rule counts this batch's writes in: a
		# later batch tells from it whether its version's path grew since ( spec section 1 )
		manifest.set_rule_bytes(this_version_number,next_version_bytes(backup_folder))
		manifest.commit(backup_folder)
		swap_current_version(job_vault,os.path.basename(backup_folder))
		# the link and the list may sit on different disks of a pool: the link is on its disk before the list is placed.
		# a flush that fails fails the attempt, with the list still in its private folder: the next scan settles the commit.
		# off a pool there is one filesystem, which keeps the order of its own changes, and a power cut that loses them leaves a
		# state the next start's scan settles ( finish_r_commit() ): neither this flush nor the list's is needed there
		# ( docs/limitations.md, "A power cut right after a backup hides its version until the next start" )
		if on_pool:
			try:
				fsync_vault_folder(job_vault)
			except OSError as e:
				raise JobFailure(f'cannot sync {job_vault} to disk after moving current_version: {e}; not placing the change list of {backup_folder}')
		# a disk dropped since the check above
		pool_guard.require()
		if writer is not None:
			# needs no sync of its own: a power loss may keep the new list and lose this, and the scan renames it whenever the
			# old name is still there (finish_previous_list())
			os.rename(previous_list,previous_new_list)
		place_change_list(content_file_name,prepared_list,sync=on_pool)
		# a vault this daemon committed to has versions: one that later shows none went away under it
		VAULTS_WITH_VERSIONS.add(os.path.abspath(job_vault))
		backuperTeeLogToTl(job_name,f'Created new backup at {backup_folder} with {content_file_name}',ok=True)
		if previous_entry is not None:
			vault_info_dict[previous_entry.version_number] = previous_entry
		vault_info_dict[this_version_number] = VaultEntry(this_version_number,backup_folder,this_timestamp,this_size,this_inodes)
		if log_journal:
			tracked_files, tracked_folders = manifest.counts()
			log_to_journal(journalPath,monitor_path,f'end_reverb_backup_{tracked_files}files_{tracked_folders}folders_tracked',job_vault)
		return VaultInfo(vault_info_dict,vault_size,vault_inodes), manifest, True
	except BaseException:
		if opened_manifest:
			manifest.close()
		raise
	finally:
		locks.release()
		unit.close()

def flush_copies(job_vault:str, job_name:str, version_path:str) -> None:
	'''
	The copies of the version at version_path written out before its commit (flush_vault_disks()). On f2fs a checkpoint keeps a
	new file's size and not its data, and a folder's fsync in the commit is a checkpoint: a power cut within the writeback window
	would leave those copies all NUL in a committed version. Raises JobFailure, the disk first as status cuts a reason short,
	when a sync failed: the caller commits nothing.
	'''
	flush_or_fail(job_vault,job_name,f'{version_path} is not committed, and no version of this job is until a sync of the disk works; look at the disk')

def flush_or_fail(job_vault:str, job_name:str, stopped:str) -> None:
	'''flush_vault_disks(), for a step that must not go on past a disk not written out: JobFailure, the disk first as status cuts a reason short, ending in stopped, when a sync failed.'''
	try:
		failed_disks = flush_vault_disks(job_vault,job_name)
	except OSError as e:
		raise JobFailure(f'{e}: the disks of {job_vault} cannot be flushed, so {stopped}')
	if failed_disks:
		raise JobFailure(f'{", ".join(failed_disks)} failed a sync, so {stopped}')

def swap_current_version(job_vault:str, text:str) -> None:
	'''Point job_vault's current_version link at text, swapped in under a temporary name, so the link is never missing.'''
	temp_link = os.path.join(job_vault,'.current_version.tmp')
	if os.path.lexists(temp_link):
		os.unlink(temp_link)
	os.symlink(text,temp_link,target_is_directory=True)
	os.replace(temp_link,os.path.join(job_vault,'current_version'))

def make_version_folder(job_name:str, path:str) -> bool:
	'''
	Make path, the folder of a job's first version, which must not be there: the complete backup writes into it as into an
	empty folder of its own, and a leftover of that name (an attempt that did not commit, in the same second) could hold a
	link it would write through. When something is there,
	an error line says so and nothing is made: the attempt fails, the next one gets a name of its own, and the leftover
	goes at the job's next scan, as any incomplete version does (get_vault_info()). Other errors are
	raised.
	'''
	try:
		os.mkdir(path)
	except FileExistsError:
		log_version_folder_taken(job_name,path)
		return False
	return True

def log_version_folder_taken(job_name:str, path:str) -> None:
	backuperTeeLogToTl(job_name,f'Not backing up into {path}: something is there already, left by an attempt that did not commit; this attempt fails and writes nothing',error=True)

def vault_layout(job_vault:str, manifest:'VaultManifest') -> str:
	'''
	Which rules job_vault gets, the one answer for the scan and the start (the commands read the manifest's layout alone,
	read_command_layout()): 'r' when its manifest says so;
	'converting' when it does not but staging is there, as a manifest can be lost and the 0.54 rules would remove a cut
	batch's tree as an orphan, while staging is made before any such tree (hand_over()); '0.54' with neither and a version
	folder there; 'r' with no version folder, as a new vault is on design R. Raises OSError when the job vault cannot be listed.
	'''
	known = layout_known(job_vault, manifest.layout())
	if known is not None:
		return known
	with os.scandir(job_vault) as entries:
		return '0.54' if any(is_version_folder_name(entry.name) for entry in entries) else 'r'

def layout_known(job_vault:str, recorded:'str | None') -> 'str | None':
	'''
	The layout of a vault whose manifest records recorded, as far as the manifest and staging tell: 'r', 'converting', or None
	when neither says it is on design R (vault_layout()). A look at staging that fails raises OSError: it is no
	answer that staging is not there, and that answer can bring the 0.54 rules down on a cut batch's tree.

	Examples:
		>>> with tempfile.TemporaryDirectory() as folder:
		...     layouts = [layout_known(folder, 'r'), layout_known(folder, None)]
		...     os.mkdir(staging_path(folder))
		...     layouts + [layout_known(folder, None)]
		['r', None, 'converting']
	'''
	if recorded == 'r':
		return 'r'
	try:
		os.lstat(staging_path(job_vault))
		return 'converting'
	except (FileNotFoundError, NotADirectoryError):
		return None

def recorded_layout(job_vault:str) -> 'str | None':
	'''
	The layout job_vault's manifest records, read as recorded_latest_version() reads it: creating nothing and discarding
	nothing, as the 0.54 rules read that manifest as they find it. None with no manifest, or one that is no database (it
	answered: it records nothing). Raises sqlite3.Error or OSError when it cannot be asked, as when locked or on a failing disk.
	'''
	path = os.path.join(job_vault, MANIFEST_FILE_NAME)
	try:
		os.lstat(path)
	except (FileNotFoundError, NotADirectoryError):
		return None
	conn = sqlite3.connect(f'file:{urllib.parse.quote(os.fsencode(path))}?mode=rw', uri=True, timeout=1)
	try:
		row = conn.execute("SELECT value FROM meta WHERE key = 'layout'").fetchone()
	except sqlite3.OperationalError as e:
		if 'no such table' in str(e):
			return None
		raise
	except sqlite3.DatabaseError:
		return None
	finally:
		conn.close()
	return None if row is None else row[0]

def scan_gets_r_rules(job_vault:str, manifest:'VaultManifest' = None) -> bool:
	'''
	Whether the scan of job_vault is design R's, by vault_layout()'s own rows: a vault with neither has no cut tree, whatever a new
	vault's layout is, and the 0.54 rules read it as they find it. Raises VaultScanError when it cannot be told, as no rule may then remove anything.
	'''
	try:
		return layout_known(job_vault, manifest.layout() if manifest is not None else recorded_layout(job_vault)) is not None
	except (OSError, sqlite3.Error) as e:
		# the error first, as status cuts a reason at 40 characters; and what fixes it, as the open of the manifest would say it, for a
		# manifest that cannot be opened keeps every attempt from getting that far
		reason = f'{e}: cannot tell the layout of {job_vault} (if it stays, remove {os.path.join(job_vault, MANIFEST_FILE_NAME)}: only a listing of the vault is lost, unless a backup was cut off, whose folder times it holds)'
		backuperTeeLogToTl(job_vault, f'Cannot read the vault, nothing in it is removed: {reason}', error=True)
		raise VaultScanError(reason)

# what a change list's name holds after its version folder's name and --: the size and inodes it records, as
# change_list_path() writes them (format_bytes(), its spaces as _ or left out), and the change list extension
CHANGE_LIST_RECORD = re.compile(r'([0-9]+(?:\.[0-9]+)?)_?((?:[KMGTP]i)?)B-([0-9]+(?:\.[0-9]+)?)([KMGTP]?)_ino' + re.escape(CONTENT_FILE_EXTENSION_NAME))

def change_list_names(name:str, folder_name:str) -> bool:
	'''
	Whether name is that of a change list of the version folder named folder_name: folder_name, --, and the record
	change_list_record() reads. read_job_vault(), the prune's look at what is left of a version (decrement_stepper()) and
	parse_change_list_name() (so read_version_moves() and list_versions()) all tell a version's change list by it.

	Examples:
		>>> [change_list_names(name, 'V1--2021-01-01_00-00-00_-0800') for name in ('V1--2021-01-01_00-00-00_-0800--1_B-1_ino.modified_contents.nsv',
		...     'V1--2021-01-01_00-00-00_-0800.stray', 'V1--2021-01-01_00-00-00_-0800--1_B-1_ino.modified_contents.nsv~')]
		[True, False, False]
	'''
	return name.startswith(folder_name + '--') and change_list_record(name[len(folder_name) + 2:]) is not None

def change_list_record(rest:str):
	'''
	(size, inodes) as rest, a change list's name after its version folder's name and --, records them; None when rest
	is not that.

	Examples:
		>>> [change_list_record(rest) for rest in ('12.00_KiB-4.00_ino.modified_contents.nsv', '1.50_GiB-1.50K_ino.modified_contents.nsv', '1_B-1_ino.modified_contents.nsv')]
		[(12288, 4), (1610612736, 1500), (1, 1)]
		>>> [change_list_record(rest) for rest in ('12--00_KiB-4.00_ino.modified_contents.nsv', '12.00_KiB-4.00_ino', '12.0.modified_contents.nsv', '١_B-1_ino.modified_contents.nsv')]
		[None, None, None, None]
	'''
	match = CHANGE_LIST_RECORD.fullmatch(rest)
	if match is None:
		return None
	size_number, size_unit, inodes_number, inodes_unit = match.groups()
	return format_bytes(size_number + size_unit, to_int=True), format_bytes(inodes_number + inodes_unit, use_1024_bytes=False, to_int=True)

# what read_job_vault() found in a job vault: versions, {number: VaultEntry} with the size and inodes its change list
# records; change_lists, {number: that list's path}; orphans, the paths of the version folders without a change list that
# may go; stale, the paths of the change lists whose version folder is not there and whose number no folder there
# carries; kept, the names of the entries kept as they are, though they name no folder there (whose name cannot be read,
# or of a number a folder there carries); unfinished, the private folders of change lists a crash cut off before
# place_change_list() renamed them into place, and the temps of the pruning secret one cut off before vault_prune_salt()
# linked it; cut_off, the path of the orphan of a commit cut off between its link swap and its list's placement, which is
# among orphans, but may go only with no disk of the vault missing (get_vault_info()), or None
VaultListing = namedtuple('VaultListing', ['versions', 'change_lists', 'orphans', 'stale', 'kept', 'unfinished', 'cut_off'])

# what a job vault records of its latest commit (recorded_latest_version()): number, the latest version a commit got
# under way for, by the current_version link, or failing that by the manifest; link, whether a current_version entry is
# there; manifest, whether a manifest file is there, and recorded, the version folder name it records (None when it
# records none, or was not read as the link gave the number)
# goes with the 0.54 reader
LatestRecord = namedtuple('LatestRecord', ['number', 'link', 'manifest', 'recorded'])

def no_link_error(link:str) -> VaultScanError:
	# never the daemon's own: it makes the entry by a link's swap alone
	return VaultScanError(f'{link} is no link, which the daemon\'s own never is: it is left as it is (move it away and the job goes on)')

# goes with the 0.54 reader
def recorded_latest_version(job_vault_path:str) -> LatestRecord:
	'''
	The latest version a commit got under way for, as job_vault_path records it: by the text of its current_version
	link (even dangling), or failing that by the version the manifest's meta records, read only and only then. A commit
	sets both before it writes its change list, the commit point (do_backup()), so neither names a version before one
	whose list is there. Raises VaultScanError when either cannot be read, or current_version is no link.
	'''
	link = os.path.join(job_vault_path, 'current_version')
	number = None
	try:
		text = os.readlink(link)
		number = vault_version_number(os.path.basename(os.fsdecode(text).rstrip('/')))
		if number is not None:
			return LatestRecord(number, True, None, None)
		has_link = True
	except FileNotFoundError:
		has_link = False
	except OSError as e:
		if e.errno == errno.EINVAL:
			raise no_link_error(link)
		raise VaultScanError(f'cannot read {link}: {e}')
	path = os.path.join(job_vault_path, MANIFEST_FILE_NAME)
	try:
		os.lstat(path)
	except FileNotFoundError:
		return LatestRecord(None, has_link, False, None)
	except OSError as e:
		raise VaultScanError(f'cannot look at {path}: {e}')
	try:
		# quoted as bytes, so a vault path that is not UTF-8 is opened as it is; creating nothing (mode=rw fails on a missing
		# file), and rolling back a hot journal a killed write left, which a read only open cannot
		conn = sqlite3.connect(f'file:{urllib.parse.quote(os.fsencode(path))}?mode=rw', uri=True, timeout=1)
		try:
			row = conn.execute("SELECT value FROM meta WHERE key = 'version'").fetchone()
		finally:
			conn.close()
	except sqlite3.Error as e:
		if 'no such table' in str(e):
			row = None
		else:
			raise VaultScanError(f'cannot read the version {path} records: {e}')
	recorded = None if row is None else str(row[0])
	return LatestRecord(None if recorded is None else vault_version_number(recorded), has_link, True, recorded)

def unplaced_change_list(unfinished:list, name:str) -> 'str | None':
	'''The path of the change list of the version folder name in a private folder of unfinished, as a commit cut off before its placement leaves it, or None; a folder that cannot be listed is no evidence.'''
	for path in unfinished:
		try:
			for listed in os.listdir(path):
				if change_list_names(listed, name):
					return os.path.join(path, listed)
		except OSError:
			continue
	return None

def read_job_vault(job_vault_path:str, judge_orphans:bool = True) -> VaultListing:
	'''
	What job_vault_path holds, read whole before anything in it is deleted; None when there is no job vault (it is not
	there: FileNotFoundError alone says so).

	A version folder is a folder (not a link to one) named V<n>--<timestamp>, n in ASCII digits and the timestamp
	VAULT_TIMESTAMP_FORMAT's (is_version_folder_name()); any other folder is no version, and is left alone. An entry of
	any type but a version folder belongs, as a change list, to each folder whose name, then --, begins its own name,
	matched by name before anything is parsed, so a list whose name cannot be read, or that is no file, still keeps its
	folder from being taken for an orphan. A version is a version folder with one change list, a regular file whose name
	is the folder's, --, and the record change_list_record() reads.

	A version folder without a change list, an orphan, may go only on positive evidence, as a listing can leave a list
	out with no error: when its number is the one after the latest version the vault records (recorded_latest_version()),
	which is a backup cut off before its commit got under way; or, for a first backup cut off so, when it is the only
	orphan and a V0, there is no current_version entry and no entry with a change list's name, and a manifest is there
	that records no version. The orphan at the latest version the vault records is listed too, as cut_off, when that is
	the newest committed version + 1 (V0 in a vault with none), the record is current_version's, or the manifest's with
	no current_version entry, and its list is still in the private folder it was written in (prepare_change_list()): a
	commit cut off between its manifest's commit or its link swap and its list's placement. A list removed or renamed by
	hand leaves no such folder. It is told from a committed version whose list the listing left out only by the caller,
	who knows whether a disk of the vault is missing. A
	change list that names no folder there is stale, to be deleted, only when it is a regular file, its folder's name
	is well formed, that folder is not there, no folder there carries its number, and its number is below the oldest
	committed version (what a removal cut short leaves, as the prune removes the folder first). Any other entry that
	names no folder there is kept, and holds back the orphans of its number (every orphan when its number cannot be
	read), but a folder that claims nothing and has no change list's name is left alone.

	Raises VaultScanError, with nothing to be deleted, when the job vault cannot be looked at or listed, or an entry in
	it cannot; when an entry with a version folder's name is a link; when an entry named after a folder there cannot be
	read as its change list (a committed version would be left out silently); when two version folders have one number,
	or one has two change lists; when an entry with a change list's name for no folder there is no regular file, or
	names a version folder that cannot be told gone, or is not below the oldest committed version; when the committed
	versions' numbers have a gap; and when an orphan may not go.

	Without judge_orphans, for design R, whose scan has its own rules (read_job_vault_r()): every orphan is listed but one a
	kept entry holds back, whatever the vault records, and cut_off stays None.
	'''
	try:
		os.lstat(job_vault_path)
	except FileNotFoundError:
		return None
	except OSError as e:
		raise VaultScanError(f'cannot look at the vault {job_vault_path}: {e}')
	# every folder named V...--, by name: its path; and every entry so named but a version folder, as (name, path,
	# regular file), each looked at as itself, never through a link
	folders = {}
	entries = []
	unfinished = []
	try:
		for entry in os.scandir(job_vault_path):
			name = entry.name
			if name.startswith(CHANGE_LIST_FOLDER_PREFIX):
				if entry.is_dir(follow_symlinks=False):
					unfinished.append(entry.path)
				continue
			if name.startswith(PRUNE_SALT_FILE_NAME + PRUNE_SALT_TEMP_INFIX):
				# the temp a kill left before the salt file was linked into place (vault_prune_salt()); never a folder of ours
				if not entry.is_dir(follow_symlinks=False):
					unfinished.append(entry.path)
				continue
			if not (name.startswith('V') and '--' in name):
				continue
			version_form = is_version_folder_name(name)
			if version_form and entry.is_symlink():
				raise VaultScanError(f'{name} in {job_vault_path} has a version folder\'s name but is a link')
			is_dir = entry.is_dir(follow_symlinks=False)
			if is_dir:
				folders[name] = entry.path
			if not (is_dir and version_form):
				entries.append((name, entry.path, entry.is_file(follow_symlinks=False), is_dir))
	except VaultScanError:
		raise
	except Exception as e:
		raise VaultScanError(f'cannot list the vault {job_vault_path}: {e}')
	try:
		numbered = {}
		for name in folders:
			if is_version_folder_name(name):
				number = vault_version_number(name)
				if number in numbered:
					raise VaultScanError(f'two version folders in {job_vault_path} are numbered {number}: {numbered[number]} and {name}')
				numbered[number] = name
		version_folders = set(numbered.values())
		# the numbers the folders there carry, version folders or not
		carried = {vault_version_number(name) for name in folders} - {None}
		# each version folder's change lists, and every folder some entry is named after
		own = {name: [] for name in version_folders}
		claimed = set()
		kept = []
		# the numbers of the orphans the kept entries may be the lists of, and whether one's number cannot be read
		held_back = set()
		hold_all = False
		gone = []
		# whether an entry has a change list's name, whatever it is: a vault that shows none may be a first backup's
		list_named = False
		for name, path, is_file, is_dir in entries:
			owners = []
			at = name.find('--')
			while at != -1:
				if name[:at] in folders:
					owners.append(name[:at])
				at = name.find('--', at + 1)
			if owners:
				list_named = True
				claimed.update(owners)
				usable = [owner for owner in owners if is_file and owner in version_folders and change_list_names(name, owner)]
				if not usable:
					raise VaultScanError(f'{name} in {job_vault_path} is named after the folder {owners[-1]}, but cannot be read as its change list (a regular file named after it and its record)')
				for owner in usable:
					own[owner].append(name)
				continue
			# no folder there is named in it: its version folder is the name up to its second --
			first, _, rest = name.partition('--')
			stamp, _, record = rest.partition('--')
			folder = f'{first}--{stamp}'
			number = vault_version_number(name)
			if is_version_folder_name(folder) and change_list_record(record) is not None:
				list_named = True
				if not is_file:
					raise VaultScanError(f'{name} in {job_vault_path} has a change list\'s name but is no regular file')
				if number not in carried:
					gone.append((number, folder, path))
					continue
			elif is_dir:
				# a user's folder named V…--…, which claims no folder and is no change list: left alone, as ever
				continue
			kept.append(name)
			if number is None:
				hold_all = True
			else:
				held_back.add(number)
		versions = {}
		change_lists = {}
		orphans = []
		cut_off = None
		for number, name in sorted(numbered.items()):
			if len(own[name]) > 1:
				raise VaultScanError(f'the version folder {name} in {job_vault_path} has {len(own[name])} change lists: {", ".join(sorted(own[name]))}')
			if not own[name]:
				if name not in claimed:
					orphans.append((number, name))
				continue
			change_list = own[name][0]
			size, inodes = change_list_record(change_list[len(name) + 2:])
			timestamp = datetime.datetime.strptime(name.partition('--')[2], VAULT_TIMESTAMP_FORMAT).timestamp()
			versions[number] = VaultEntry(number, folders[name], timestamp, size, inodes)
			change_lists[number] = os.path.join(job_vault_path, change_list)
		if versions and len(versions) != max(versions) - min(versions) + 1:
			# versions are made newest + 1 and pruned oldest first: a gap is a version deleted by hand or one the listing
			# left out, and pruning past it would take the version after it for the next one
			raise VaultScanError(f'versions are missing in {job_vault_path} between the committed versions {min(versions)} and {max(versions)}, of which {len(versions)} are there')
		if orphans:
			# a listing can leave out a change list with no error (a mergerfs branch out holds the lists while the
			# folders it spreads still show): an orphan goes only on what the vault records of its latest commit
			record = recorded_latest_version(job_vault_path) if judge_orphans else None
			for number, name in orphans:
				if hold_all or number in held_back:
					raise VaultScanError(f'{name} in {job_vault_path} has no change list, and {", ".join(sorted(kept))}, which name no folder there, may be its')
				if not judge_orphans:
					continue
				if not record.link and record.manifest and record.recorded is None and not list_named and len(orphans) == 1 and number == 0:
					# a first backup cut off before its manifest commit: the manifest it opened first records no version,
					# and no link or list was ever made
					continue
				if record.number is not None:
					# the version after the one the link (or the manifest) names is an attempt cut off before its commit
					# got under way; the one it names may be committed with its list out of the listing
					if number == record.number + 1:
						continue
					# the record names it, and it is the newest committed version + 1: a commit cut off before its list was
					# placed, unless a missing disk hides that list, which only the caller can tell
					if (number == record.number and number == (max(versions) + 1 if versions else 0) and cut_off is None
							and (record.manifest is None or not record.link) and unplaced_change_list(unfinished, name) is not None):
						cut_off = folders[name]
						continue
					if versions and number < min(versions):
						hint = 'a removal cut short left it (an oldest version whose list went first, which may hold the only copies of files of later versions: move it out of the job vault, keeping it, and the job goes on)'
					elif number == record.number:
						hint = 'its list may not have been listed, or a commit cut off before its list was placed left it (if it is still refused once every disk of the vault is there, move it out of the job vault, keeping it, and the job goes on)'
					else:
						hint = 'its list may not have been listed (check that every disk of the vault is there)'
					raise VaultScanError(f'{name} in {job_vault_path} has no change list, and is not the one after the latest recorded version, {record.number}: {hint}')
				raise VaultScanError(f'{name} in {job_vault_path} has no change list, and the latest committed version cannot be told')
		stale = []
		for number, folder, path in gone:
			if not versions or number >= min(versions):
				# only a removal cut short leaves a list whose folder went: below the oldest version
				raise VaultScanError(f'{os.path.basename(path)} in {job_vault_path} names no folder there, and is not below the oldest committed version')
			# not listed: only a folder that is not there is gone
			try:
				os.lstat(os.path.join(job_vault_path, folder))
			except (FileNotFoundError, NotADirectoryError):
				stale.append(path)
				continue
			except OSError as e:
				raise VaultScanError(f'cannot tell whether {folder}, which {os.path.basename(path)} records, is gone: {e}')
			raise VaultScanError(f'{os.path.basename(path)} records {folder}, which is in {job_vault_path} but was not listed as a folder')
	except VaultScanError:
		raise
	except Exception as e:
		raise VaultScanError(f'cannot read the vault {job_vault_path}: {type(e).__name__}: {e}')
	return VaultListing(versions, change_lists, [folders[name] for _, name in orphans], stale, sorted(kept), unfinished, cut_off)

def remove_orphan(job_vault_path:str, path:str) -> 'str | None':
	'''
	rm -rf of path, a version folder without a change list in job_vault_path: None when it is gone, else why it is not
	(rm's first stderr line when it failed, as failed_removal() reads it).
	'''
	backuperTeeLogToTl(job_vault_path, f'Removing incomplete orphan version (no content file): {path}', error=True)
	cause = None
	try:
		task = multiCMD.run_command(['rm', '-rf', path], quiet=True, return_object=True)
		if task.returncode != 0:
			cause = rm_cause(task)
	except Exception as e:
		cause = str(e)
		backuperTeeLogToTl(job_vault_path, f'Error removing orphan {path}: {e}', error=True)
	try:
		os.lstat(path)
	except (FileNotFoundError, NotADirectoryError):
		return None
	except OSError as e:
		backuperTeeLogToTl(job_vault_path, f'Cannot tell whether the orphan {path} went: {e}', error=True)
		return f'it cannot be looked at: {e}'
	backuperTeeLogToTl(job_vault_path, f'Failed to remove the orphan {path}' + (f': {cause}' if cause else ''), error=True)
	return cause or 'it is still there'

# goes with the 0.54 reader
def undo_cut_off_commit(job_vault_path:str, listing:VaultListing) -> None:
	'''
	The records of listing.cut_off, a commit cut off before its list was placed, put back as they were before it, so
	the scan removes it as the orphan at the link + 1: current_version swapped back to the newest committed version
	(swap_current_version(), the commit's own atomic replace), or, when there is none, removed and the manifest's
	recorded version forgotten, as before a first backup began, so a redo that fails before its commit leaves a
	leftover the next scan removes. Only once the vault was read whole with no disk of it missing, as nothing can hide
	a list then. Raises VaultScanError, having deleted nothing, when that fails: the orphan would be removed with the
	link still on it, or the undo is not on the disks.
	'''
	link_path = os.path.join(job_vault_path, 'current_version')
	name = os.path.basename(listing.cut_off)
	newest = os.path.basename(listing.versions[max(listing.versions)].path) if listing.versions else None
	where = f'moving {link_path} back to {newest}' if newest else f'removing {link_path}'
	backuperTeeLogToTl(job_vault_path, f'{name} has no change list, though nothing can hide one (no disk of the vault is missing), and its list is still in its private folder: a commit cut off before its list was placed left it; {where} and removing it', warning=True)
	try:
		if newest:
			swap_current_version(job_vault_path, newest)
		else:
			with contextlib.suppress(FileNotFoundError):
				os.remove(link_path)
			forget_manifest_meta(job_vault_path)
		# on its disks before anything is removed: a power loss that kept the removals and lost the swap back would leave
		# the commit stuck again
		fsync_vault_folder(job_vault_path)
	except (OSError, sqlite3.Error) as e:
		raise VaultScanError(f'cannot undo the records of {name}, a commit cut off before its list was placed ({where}): {e}')

# goes with the 0.54 reader
def forget_manifest_meta(job_vault_path:str, version:bool = True, gone:set = frozenset()) -> None:
	'''
	The version job_vault_path's manifest records forgotten (with version), and its matched key when it names one of the
	folder names gone, when there is a manifest: opened as recorded_latest_version() opens it, creating nothing. Raises
	sqlite3.Error, and OSError when the manifest cannot be looked at: only one not there records no version.
	'''
	path = os.path.join(job_vault_path, MANIFEST_FILE_NAME)
	try:
		os.lstat(path)
	except FileNotFoundError:
		return
	conn = sqlite3.connect(f'file:{urllib.parse.quote(os.fsencode(path))}?mode=rw', uri=True, timeout=1)
	try:
		conn.execute(MANIFEST_JOURNAL_MODE)
		with conn:
			if version:
				conn.execute("DELETE FROM meta WHERE key = 'version'")
			row = conn.execute("SELECT value FROM meta WHERE key = 'matched'").fetchone() if gone else None
			if row is not None and (parse_matched(row[0]) or (None,))[0] in gone:
				conn.execute("DELETE FROM meta WHERE key = 'matched'")
	except sqlite3.OperationalError as e:
		# a manifest that never had its meta table records no version
		if 'no such table' not in str(e):
			raise
	finally:
		conn.close()

def remove_unfinished_change_lists(job_vault_path:str, listing:VaultListing) -> None:
	'''
	Remove listing.unfinished, what a crash cut off, from a listing read_job_vault() made whole: the private folders of
	change lists, real folders whose names begin with CHANGE_LIST_FOLDER_PREFIX, which no reader takes for a version or
	a change list, before their rename into place (prepare_change_list()); and a temp of the pruning secret, a file whose
	name begins with PRUNE_SALT_FILE_NAME and PRUNE_SALT_TEMP_INFIX, before it was linked. A failure is logged, and leaves it.
	'''
	for path in listing.unfinished:
		folder = os.path.basename(path).startswith(CHANGE_LIST_FOLDER_PREFIX)
		what = 'change list' if folder else 'pruning secret'
		backuperTeeLogToTl(job_vault_path, f'Removing unfinished {what}: {path}', error=True)
		try:
			shutil.rmtree(path) if folder else os.remove(path)
		except OSError as e:
			backuperTeeLogToTl(job_vault_path, f'Failed to remove unfinished {what} {path}: {e}', error=True)

def move_current_version_forward(job_vault_path:str, listing:VaultListing) -> None:
	'''
	After a scan that read job_vault_path whole and deleted all it had to: when current_version is a link naming a
	version below the newest committed one listed, swap it forward to that version (swap_current_version(), the
	commit's own atomic replace), as a daemon before 0.44 left it, writing the change list before the link: a later
	attempt cut off then leaves its orphan at the link + 1 again, which the next scan removes. It never goes back, and
	anything there that is no link naming a version is left as it is. A failure is logged: the scan is still whole.
	'''
	if not listing.versions:
		return
	newest = max(listing.versions)
	link_path = os.path.join(job_vault_path, 'current_version')
	try:
		number = vault_version_number(os.path.basename(os.fsdecode(os.readlink(link_path)).rstrip('/')))
	except OSError:
		return
	if number is None or number >= newest:
		return
	name = os.path.basename(listing.versions[newest].path)
	backuperTeeLogToTl(job_vault_path, f'{link_path} names V{number}, behind the newest committed version {name}: moving it forward', warning=True)
	try:
		swap_current_version(job_vault_path, name)
	except OSError as e:
		backuperTeeLogToTl(job_vault_path, f'Cannot move {link_path} forward to {name}: {e}', error=True)

# the job vaults (absolute paths) a scan of this daemon found committed versions in: one that is not there afterwards,
# or shows no committed version, went away under the daemon (as a mergerfs branch dropping out shows it), and is no new
# vault to start at V0 in
VAULTS_WITH_VERSIONS = set()

def finish_previous_list(job_vault:str, manifest:'VaultManifest') -> bool:
	'''
	The rename of the previous version's change list that the manifest's last commit calls for, when its old name is still
	there: whether the new list was placed or not, as a power loss can keep that and lose the rename, and the old name
	says the version holds the whole tree. Whether it renamed. Raises OSError, with nothing changed.
	'''
	names = manifest.previous_list()
	if names is None or names['from'] == names['to'] or not os.path.lexists(os.path.join(job_vault, names['from'])):
		return False
	os.rename(os.path.join(job_vault, names['from']), os.path.join(job_vault, names['to']))
	return True

def finish_r_commit(job_vault:str, manifest:'VaultManifest', listing:VaultListing) -> bool:
	'''
	What a commit cut off after the manifest named its version has left to do, in the commit's own order (spec section 2.6):
	current_version, the previous list's rename, the new list's placement. Whether anything changed, so the listing is
	old. VaultScanError, with nothing changed, when the manifest names a version with no list in a private folder: a
	missing disk may be hiding it. Raises OSError when a step fails; the next scan does what is left.
	'''
	named = manifest.recorded_version()
	number = None if named is None else vault_version_number(named)
	newest = max(listing.versions) if listing.versions else -1
	private = None
	if number is not None and number > newest:
		if number == newest + 1 and named in {os.path.basename(path) for path in listing.orphans}:
			private = unplaced_change_list(listing.unfinished, named)
		if private is None:
			raise VaultScanError(f'the manifest of {job_vault} records {named} as committed, but its change list is not there, nor in a private folder. If a disk is missing, it comes back at the next attempt; if the list is gone for good, removing {MANIFEST_FILE_NAME} from the job vault lets the next attempt read the tree and finish it')
		swap_current_version(job_vault, named)
		fsync_vault_folder(job_vault)
	renamed = finish_previous_list(job_vault, manifest)
	if private is None:
		return renamed
	place_change_list(os.path.join(job_vault, os.path.basename(private)), private)
	return True

def empty_staging(job_vault:str, keep_for:'str | None' = None) -> None:
	'''
	Remove what staging holds: what a prune cut short left of a version that stopped being one at its rename, a record cut
	before it reached the previous version, whose tree entry stands, and links swapped out. Nothing else leads there. A
	link a cut between two renames moved there is the version before's: the scan gives it back when no manifest row can
	(put_back_staged_links()), and the rows do it otherwise (put_back_forward_links()). Over a lost manifest it is the entry's only
	record, so with keep_for, the name of the orphan the scan found (the cut batch's tree, or what read as a skeleton), a link whose
	text has the forward form to that folder (staged_forward_rel()) stays, however the scan judged it, until a scan finds no orphan by
	that name: the tree committed under it, which a roll-forward does after its flush of every vault disk, so the link given back is on
	the disk by then, or removed as a skeleton, which holds nothing such a link leads to. A failure, a link that cannot be read among
	them (any readlink error but EINVAL, no link: ENOENT too), is logged, and leaves it for the next scan: what reads staging
	otherwise (repair_pool_vault() and finish_conversion_renames(), by the names of a skeleton and of a conversion's trees) passes
	over any other name, and the put-back reads only forward-form links.
	'''
	staging = staging_path(job_vault)
	try:
		names = os.listdir(staging)
	except FileNotFoundError:
		return
	except OSError as e:
		backuperTeeLogToTl(job_vault, f'Cannot empty {staging} for now: {e}', error=True)
		return
	for name in names:
		if keep_for is not None:
			try:
				if staged_forward_rel(os.readlink(os.path.join(staging, name)), keep_for) is not None:
					continue
			except OSError as e:
				# EINVAL: no link. Any other error is no answer, ENOENT among them: on a pool a disk that is out answers it for a name the
				# listing showed, and the link kept there would be removed if the disk came back before the removal. An f2fs link whose
				# text missed the checkpoint (is_skeleton()) answers it too: it records nothing, and goes at the first scan with no orphan
				if e.errno != errno.EINVAL:
					backuperTeeLogToTl(job_vault, f'Cannot read {os.path.join(staging, name)} for now: {e}', error=True)
					continue
		task = multiCMD.run_command(['rm', '-rf', os.path.join(staging, name)], quiet=True, return_object=True)
		if task.returncode != 0:
			backuperTeeLogToTl(job_vault, f'Cannot remove {os.path.join(staging, name)} for now: {rm_cause(task)}', error=True)

def give_back_folder_times(previous:str, manifest:'VaultManifest') -> list:
	'''
	Each real folder of previous, the version a cut batch was recording into, gets the mtime its manifest row records, written
	only where it differs, as version n's rows stand until the batch commits and a cut can fall between a change in a
	folder and giving its times back. A rename never moves the atime. A folder with no row or a row with no record keeps
	its time. Returns the recorded paths: what previous's real part holds, its forward links left out, folders ending
	with /. Raises OSError when a folder cannot be read or given its time. Idempotent.
	'''
	number = vault_version_number(os.path.basename(os.path.normpath(previous)))
	recorded = []
	errors = []
	for path, rel, is_dir in iter_tree_entries(previous, errors=errors):
		if is_dir:
			st = os.lstat(path)
			record = manifest.lookup(rel)
			if record is not None and record.mtime_ns is not None and record.mtime_ns != st.st_mtime_ns:
				os.utime(path, ns=(st.st_atime_ns, record.mtime_ns), follow_symlinks=False)
		elif forwards_to_version(path, rel, number + 1):
			continue
		recorded.append(rel)
	if errors:
		raise OSError(errno.EIO, f'cannot read {", ".join(rel or previous for rel, _ in errors)} in {previous}')
	return recorded

def put_back_recorded(previous:str, tree:str, recorded:list, remove_made:bool, guard:PoolGuard) -> bool:
	'''
	The tree of a cut batch made version n's again before anything reads its rows or compares it (spec section 1): what the batch
	changed or made there may be its own copy, which a write error some other sync saw, or a power cut, can have left wrong at its
	right size, mtime and tail, and no later look could tell. recorded is what give_back_folder_times() returns, each folder right
	before what is in it; previous holds version n's entry at each of those names.
	1. Before its first act the pool is checked (guard.require()), as recorded is what a walk through the pool listed: PoolNotReady, with the
	   tree as the batch left it. Each recorded file or link: whatever the tree holds there goes, and version n's entry is linked there (link_or_copy(), a link
	   as itself). Off a pool nothing is done where the tree holds that inode already; a pool shows an inode number of its own making,
	   and after a cut each disk comes back at its own point, so there every one is linked again. Each recorded folder: a real folder
	   of the tree stays; anything else there goes and a folder is made, which its entries, recorded names of their own (record()
	   recorded such a folder whole), then fill.
	2. With remove_made, what the batch made goes: each entry of a recorded folder of the tree, or of its root, whose name the
	   previous version's folder does not list (a create, a move's target, a partial copy). That rests on the previous version listing
	   every entry the tree should keep, a forward link a cut left in staging given back: by the manifest's rows
	   (put_back_forward_links()), or, over a manifest that does not describe previous, as a lost one, by the link's own text before
	   staging is emptied (put_back_staged_links()). Off a pool that is all, so the caller passes True whatever the manifest (spec
	   section 6, item 3). On a pool over such a manifest it passes False: a cut can leave a folder's record on one disk and not
	   another, and with no rows the repair cannot tell a removed entry from a new one (the known limitation "A manifest lost in the
	   same cut as a split on a pool"), so what the batch made stays, which the roll-forward copies again (new_in_tree()). It rests
	   on every disk of a pool being there as well: a branch that is gone hides the forward links on it, and the tree's entry that one
	   names is the only copy. So each folder's listing of previous is followed by guard.require() before that folder's removals, as
	   remove_stale_change_lists() does before its own: PoolNotReady, with version n's entries as they were.
	3. Each recorded folder of the tree, innermost first, gets its folder's metadata in previous (copy_file_meta()), as the links
	   made in it moved its times and the batch may have changed its mode or owner. One that fails raises JobFailure.
	On a pool the pool's cache is dropped once anything changed (forget_pool_cache()). A cut anywhere in it leaves previous as it was,
	so the next scan does it again. Returns whether any link_or_copy() copied, where hard links are refused, which the caller then
	flushes. Raises OSError, JobFailure or PoolNotReady.
	'''
	pooled = vault_disks(tree)[0]
	copied = changed = False
	# recorded is what a walk through the pool listed, and pass 1 removes what the tree holds at each of its names: no act before the pool is checked
	guard.require()
	for rel in recorded:
		name = rel.rstrip('/')
		kept, held = os.path.join(previous, name), os.path.join(tree, name)
		if rel.endswith('/'):
			if kind_at(held) != 'd':
				remove_entry(held)
				os.mkdir(held)
				changed = True
			continue
		if not pooled:
			try:
				st, kept_st = os.lstat(held), os.lstat(kept)
				if (st.st_dev, st.st_ino) == (kept_st.st_dev, kept_st.st_ino):
					continue
			except (FileNotFoundError, NotADirectoryError):
				pass
		remove_entry(held)
		copied = not link_or_copy(kept, held) or copied
		changed = True
	if remove_made:
		for folder in [''] + [rel.rstrip('/') for rel in recorded if rel.endswith('/')]:
			listed = set(os.listdir(os.path.join(previous, folder)))
			made = [name for name in os.listdir(os.path.join(tree, folder)) if name not in listed]
			if made:
				guard.require()
			for name in made:
				remove_entry(os.path.join(tree, folder, name))
				changed = True
	failed = []
	for rel in reversed(recorded):
		if rel.endswith('/'):
			copy_file_meta(os.path.join(previous, rel.rstrip('/')), os.path.join(tree, rel.rstrip('/')), failed)
			changed = True
	if pooled and changed:
		forget_pool_cache(tree)
	if failed:
		raise JobFailure(f'copying the metadata of {", ".join(failed)} onto the tree {tree} failed; the next attempt puts it back again')
	return copied

def forget_pool_cache(path:str) -> None:
	'''
	The mergerfs pool holding path drops what it and the kernel hold of its entries, after a change made directly on a disk: for about a second an entry
	would read as it was, and one of another kind as EIO. A mergerfs with no such command (the error is ignored) does more than read late: in Review 3's runs
	an attempt may fail on a stale answer and go on at the next, and an attempt may commit with a folder's time wrong (give_back_folder_times() sees the old
	attribute match the time recorded, and mends nothing). No data is wrong.
	'''
	pool = mergerfs_mount(read_mount_table(), path)
	if pool is not None:
		with contextlib.suppress(OSError):
			os.setxattr(os.path.join(pool, MERGERFS_CONTROL_FILE), MERGERFS_FORGET_XATTR, b'1')

def entries_on_disks(disks:list, folder:str) -> dict:
	'''{name: [the os.DirEntry on each disk holding it]} of the folder at folder, relative to each of disks, (disk, path) as vault_disks() gives them. A disk without the folder holds nothing of it. Raises OSError.'''
	held = {}
	for _, path in disks:
		try:
			with os.scandir(os.path.join(path, folder)) as entries:
				for entry in entries:
					held.setdefault(entry.name, []).append(entry)
		except (FileNotFoundError, NotADirectoryError):
			pass
	return held

def remove_shadowed_links(previous:str) -> None:
	'''
	A rename on a pool lands on one disk and takes the name away on another, and each disk comes back from a cut at its own last checkpoint: a name of
	the previous version can be a forward link on one disk and a real entry on another, its record cut half way, and which of them shows goes by the branch order.
	The real entry is what a record put there, so the link goes, on its own disk. Off a pool there is nothing to do. Raises OSError.
	'''
	pooled, disks = vault_disks(previous)
	if not pooled:
		return
	number = vault_version_number(os.path.basename(os.path.normpath(previous)))
	removed = False
	pending = ['']
	while pending:
		folder = pending.pop()
		for name, found in entries_on_disks(disks, folder).items():
			rel = os.path.join(folder, name)
			links = [entry for entry in found if entry.is_symlink() and forwards_to_version(entry.path, rel, number + 1)]
			if len(links) < len(found):
				for entry in links:
					os.unlink(entry.path)
					removed = True
				if any(entry.is_dir(follow_symlinks=False) for entry in found):
					pending.append(rel)
	if removed:
		forget_pool_cache(previous)

def remove_mixed_names(previous:str, tree:str, guard:PoolGuard) -> None:
	'''
	A name of the tree that is a folder on one disk and something else on another, as an apply phase cut half way leaves a change of its kind. Neither kind can
	be worked on through the pool, which would give a folder's mode to the file, whose inode an older version shares. It goes on every disk, and the comparison
	copies it again. The records of a phase were on every disk before it began, so the previous version holds what was there; the walk leaves out what
	that version forwards, as nothing changed there. The link is read through the pool, where a branch that is gone hides the links it holds: the read answers
	"no such name", as for a name the previous version never had, and a name that version forwards would count as not forwarded, its copies on the other disks
	version n's only ones. So the names to remove are collected first, and guard.require() runs before the first removal: PoolNotReady, with every copy as it was.
	Off a pool there is nothing to do. Raises OSError or PoolNotReady.
	'''
	pooled, disks = vault_disks(tree)
	if not pooled:
		return
	number = vault_version_number(os.path.basename(os.path.normpath(previous)))
	mixed = []
	pending = ['']
	while pending:
		folder = pending.pop()
		for name, found in entries_on_disks(disks, folder).items():
			rel = os.path.join(folder, name)
			try:
				if forwards_to_version(os.path.join(previous, rel), rel, number + 1):
					continue
			except (FileNotFoundError, NotADirectoryError):
				pass
			folders = sum(entry.is_dir(follow_symlinks=False) for entry in found)
			if folders == len(found):
				pending.append(rel)
			elif folders:
				mixed.extend(entry.path for entry in found)
	if mixed:
		guard.require()
		for path in mixed:
			remove_entry(path)
		forget_pool_cache(tree)

def put_back_forward_links(previous:str, tree:str, manifest:'VaultManifest', guard:PoolGuard) -> bool:
	'''
	A cut between two renames leaves the previous version with nothing at a path whose link was moved to staging (TreeWriter.exchange_in()):
	each row of that version under a real folder of it, with no entry there, gets its forward link again when the tree holds the entry, which
	is unchanged, as its record never ended. The folder's time is give_back_folder_times()'s. On a pool "no entry there" is an absence, which a
	disk that is gone makes true of what it holds: a link written beside that entry stays when the check at the end of the repair then fails the
	scan, and a restore run by hand while the disk is out follows it to the cut batch's bytes. So the links due are judged first, and
	guard.require() runs before the first is written: PoolNotReady, with nothing written. Whether a link was written: the caller flushes the vault
	then (prepare_roll_forward()), as a link a power cut left without its text would read as present at the next scan and never be written again.
	Raises OSError or PoolNotReady.
	'''
	errors = []
	real = {''}
	real.update(rel.rstrip('/') for _, rel, is_dir in iter_tree_entries(previous, errors=errors) if is_dir)
	if errors:
		raise OSError(errno.EIO, f'cannot read {", ".join(rel or previous for rel, _ in errors)} in {previous}')
	name = os.path.basename(os.path.normpath(tree))
	due = [rel for rel in (row.rstrip('/') for row in itertools.chain(manifest.iter_folders(), manifest.iter_files()))
		if os.path.dirname(rel) in real and kind_at(os.path.join(previous, rel)) is None and kind_at(os.path.join(tree, rel)) is not None]
	if due:
		guard.require()
		for rel in due:
			os.symlink(forward_text(rel, name), os.path.join(previous, rel))
		# a pool copying the folders above a link to another disk moves their mtimes, which an lstat would not show for a second, and they go unmended
		forget_pool_cache(previous)
	return bool(due)

def put_back_staged_links(previous:str, tree:str, job_vault:str, guard:PoolGuard) -> bool:
	'''
	What put_back_forward_links() does by the manifest's rows, over a manifest that does not describe previous, as a lost one, which has
	none (spec section 6, item 2): the link a cut between the two renames of TreeWriter.exchange_in() moved to staging says in its text
	where it stood. Each link in staging whose text is the forward form to the tree's own folder (staged_forward_rel()) at a rel where
	previous holds nothing, under real folders of previous, while the tree holds the entry, gets its forward link again, as
	put_back_forward_links() writes it. The text is the batch's own: it names the tree's folder, a name the batch made, which no entry of
	version n recorded into staging can hold, as it was made before that name existed. The staged link stays: empty_staging() keeps it
	while the tree stands, so a cut anywhere, or a judgement a disk gone made wrong, which a later check of the scan fails, leaves it for the
	next scan. On a pool "holds nothing" is an absence, which a disk that is gone makes true of what it holds: so the links due are judged
	first, and guard.require() runs before the first is written: PoolNotReady, with nothing written. A look that fails otherwise than as
	an absence (EIO) raises: a link judged not due on it would let the scan roll the tree forward and commit it without the link. A link
	there is no longer due, so a cut repeats it. A link with no text (readlink says ENOENT: f2fs can keep one whose text missed the checkpoint, as
	is_skeleton() reads it) names nothing, and is passed over. One listing of staging, and a readlink per link in it. Whether a link was
	written, as put_back_forward_links() says. Raises OSError or PoolNotReady.
	'''
	try:
		entries = os.scandir(staging_path(job_vault))
	except FileNotFoundError:
		return False
	name = os.path.basename(os.path.normpath(tree))
	due = set()
	with entries:
		for entry in entries:
			if not entry.is_symlink():
				continue
			try:
				text = os.readlink(entry.path)
			except FileNotFoundError:
				# a link probe a cut left (link_refused_by_vault()) whose text is lost: it records nothing, and must not fail every scan
				continue
			rel = staged_forward_rel(text, name)
			# the parent's folders first: a link above would lead the looks at rel out of the version. A look that fails is no absence (kind_at(),
			# real_folders_to( strict=True )): it raises, and the scan fails with the link kept
			if rel is not None and real_folders_to(previous, rel, strict=True) and kind_at(os.path.join(previous, rel)) is None and kind_at(os.path.join(tree, rel)) is not None:
				# once: a link kept in staging and a later cut at its rel leave two
				due.add(rel)
	if due:
		guard.require()
		for rel in sorted(due):
			os.symlink(forward_text(rel, name), os.path.join(previous, rel))
		# as put_back_forward_links(): the folders above a link a pool copied to another disk read their old mtimes for a second
		forget_pool_cache(previous)
	return bool(due)

def prepare_roll_forward(info:VaultInfo, manifest:'VaultManifest', guard:PoolGuard) -> list:
	'''
	The tree of a cut batch made ready for its roll-forward, under the locks of the scan (plan S4) and inside its unit of vault work
	(get_vault_info()), so the versions read exact from here on, and a restore can run before the monitored path is back. A record
	cut between two renames gets its link back first: by the manifest's rows (put_back_forward_links()), or, over a manifest that does
	not describe the previous version, as a lost one, which has no rows, by the text of the link the cut left in staging
	(put_back_staged_links(); empty_staging() kept it for this). A link hiding what a record put in on another disk goes before that
	(remove_shadowed_links()). Whichever wrote a link, the vault's disks are flushed before the attempt goes on (flush_or_fail()): a
	link whose text a power cut lost (f2fs can keep one when a checkpoint falls inside symlink(2)) reads as present at the next scan,
	which never writes it again, so the window for that is the write and this flush, not the roll-forward that follows. A name of the
	tree left of two kinds
	goes (remove_mixed_names()). Each real folder of the previous version gets its times back (give_back_folder_times()), and the
	tree is made version n's again (put_back_recorded()): each name the batch recorded holds version n's entry, and, with the
	manifest describing the previous version or off a pool whatever the manifest (spec section 6, item 3), what the batch made is
	gone, so the comparison finds every change since version n,
	the batch's own included, and nothing reads a copy the batch made. Where that took a copy (hard links refused), the vault's
	disks are flushed through the scan's own handles before the attempt goes on. Returns what the batch recorded in the previous
	version: its real folders, ending with /, its regular files and its links, each of the kind it was, of which the roll-forward
	copies again each regular file of the monitored tree (roll_forward_entries()). Idempotent: a cut here repeats it. On a pool a
	disk gone since the scan's whole read hides what it holds from every listing through the pool, so each act that trusts a listing
	is checked (guard.require()) before it: the links of the two put-backs are judged first and checked before the first is
	written, the removals of remove_mixed_names() and of put_back_recorded()'s pass 2 wait for it (R46, R45), and pass 1 of the put-back
	is checked before its first act. The times given back by give_back_folder_times() and pass 3's folder metadata are acts on what
	a walk saw, which the next scan does again; the end of the repair is the last act, so that no list of what the batch recorded, nor
	any of these, reaches a batch that reuses the scan unless every disk was there all along. remove_shadowed_links() reads each disk
	directly and removes a link only beside a real entry it saw, so a disk gone makes it do less and it needs none. Raises OSError,
	sqlite3.Error, JobFailure or PoolNotReady.
	'''
	previous = info.vault_info_dict[next(reversed(info.vault_info_dict))].path
	described = manifest.describes(previous)
	remove_shadowed_links(previous)
	job_vault = os.path.dirname(os.path.normpath(previous))
	if put_back_forward_links(previous, info.tree, manifest, guard) if described else put_back_staged_links(previous, info.tree, job_vault, guard):
		flush_or_fail(job_vault, os.path.basename(job_vault), f'{info.tree} is not made ready for its roll-forward; the next attempt goes on from there')
	remove_mixed_names(previous, info.tree, guard)
	recorded = give_back_folder_times(previous, manifest)
	# off a pool previous lists every entry the tree keeps whatever the manifest, a staged link given back by the scan: pass 2 runs
	if put_back_recorded(previous, info.tree, recorded, described or not vault_disks(info.tree)[0], guard):
		flush_or_fail(job_vault, os.path.basename(job_vault), f'{info.tree} is not made ready for its roll-forward; the next attempt puts it back again')
	# every step above read the previous version through the pool, where a disk gone since the whole read hides what it holds: a short
	# list of what the batch recorded, folders not given their times. The scan's result is used by a batch whose own guard begins after
	# the disk is back, so the check is here: with every disk there all along, the view stood (as read_vault_whole() does)
	guard.require()
	return recorded

def read_rows_from_tree(manifest:'VaultManifest', tree:str) -> None:
	'''
	The rows of version n as far as they say what is in the tree of a cut batch: each row's mode and owner, a folder's mtime and a
	link's text are read from the tree, and a row whose entry is gone or of another kind has no record, which the comparison
	treats as a new entry. That batch may have changed any of them, and the monitored tree may have gone back since: a
	comparison with the old row would say nothing differs. A folder row's mark ( META_RETRY_MODE ) stays in place of its mode, as
	the folder's metadata is still to be copied again. Over a standing manifest the scan made each name the batch recorded
	version n's entry again (prepare_roll_forward()), so a row read here reads version n's entry, and what the roll-forward does not
	copy again keeps version n's record. The caller holds the transaction, as these rows stand only if the version commits: a repeated
	roll-forward needs version n's folder times again. One look at each row, on a path that a crash alone takes.
	'''
	changed = []
	for rel in list(manifest.iter_folders()) + list(manifest.iter_files()):
		record = manifest.lookup(rel)
		if record is None or record.kind is None:
			continue
		path = os.path.join(tree, rel.rstrip('/'))
		try:
			st = os.lstat(path)
		except OSError:
			changed.append((rel, None))
			continue
		if entry_kind(st.st_mode) != record.kind:
			changed.append((rel, None))
			continue
		found = record._replace(mode=st.st_mode, uid=st.st_uid, gid=st.st_gid)
		if record.kind == 'd':
			# a folder marked to have its metadata copied again ( META_RETRY_MODE ) keeps the mark, which the comparison finds
			found = found._replace(mtime_ns=st.st_mtime_ns, mode=META_RETRY_MODE if record.mode == META_RETRY_MODE else st.st_mode)
		elif record.kind == 'l':
			found = found._replace(link=os.readlink(path))
		if found != record:
			changed.append((rel, found))
	manifest.set_records(changed)

def roll_forward_entries(info:VaultInfo, manifest:'VaultManifest', monitor_path:str, skip = None, paused:set = frozenset(), job_name:str = '', reported:set = None,
		changed_since_wall:int = None, pool_guard:'PoolGuard' = None) -> OrderedDict:
	'''
	What the roll-forward of the tree info.tree replays (plan S4): what a full comparison finds between the monitored tree and that
	tree, and one thing more. Each name the cut batch recorded in the previous version (info.recorded) holds version n's entry
	again (prepare_roll_forward()), but the change the batch made there can be one no comparison sees, a rewrite at its size with
	its mtime set back: each such file is copied again, never read back (a file may have replaced a link there, whose row, read from
	the tree, has no record to tell it by, or a folder, which has no row at the file's name until the manifest is rebuilt from the
	tree). Over a manifest that does not describe the previous version, as a lost one, whose rows are listed from the tree, the scan
	left what the batch made in the tree on a pool (off a pool its put-back removed it, and the comparison finds it new), and that is
	copied again too (new_in_tree()): a write error that some other sync saw before
	this attempt's handles opened, or a power cut, may have left it wrong at its right size, mtime and tail. Each of them whose monitored path is
	a regular file now, through real folders of the monitored tree only (a link above it leads out of that tree: what it leads to is
	no entry of it), is trusted by the comparison, as present and of its kind, and replayed as a modify; one that is not is compared
	as any other entry. A roll-forward is the first batch of an attempt, the full comparison every start runs, so it is given no
	entries. delta_generate_backup_entries() is never called on it, as it commits naming the
	version it compares, and it would name the tree. All of it is in a transaction the commit of the version ends, or a cut rolls back. A
	stop leaves the comparison partial, for the caller to throw away. JobFailure rolls back and goes on up. skip, paused, job_name,
	reported and changed_since_wall are compare_scopes()'s; pool_guard's pools must have stayed whole.
	'''
	previous = info.vault_info_dict[next(reversed(info.vault_info_dict))].path
	# what the cut batch wrote over, and, over a rebuilt manifest, what it made
	wrote = [rel.rstrip('/') for rel in info.recorded]
	manifest.begin()
	try:
		if not manifest.describes(previous):
			backuperTeeLogToTl(path=monitor_path,message=f'Manifest does not describe the version before {info.tree}, listing the tree')
			manifest.rebuild(previous,tree_path=info.tree)
			wrote += new_in_tree(previous, info.tree, [''] + [rel.rstrip('/') for rel in info.recorded if rel.endswith('/')])
		read_rows_from_tree(manifest, info.tree)
		walk_skip = skip_paused(skip, paused)
		# a regular file of the monitored tree, through no link: one a link of the monitored tree leads to is not its entry
		again = [os.path.join(monitor_path, rel) for rel in wrote if not skipped_rel(walk_skip, rel) and real_folders_to(monitor_path, rel) and is_regular_file(os.path.join(monitor_path, rel))]
		found = OrderedDict()
		compare_scopes(found, manifest, info.tree, monitor_path, TouchedScopes([''], [], None, changed_since_wall), skip=skip, paused=paused, job_name=job_name, reported=reported,
			trusted=frozenset(os.path.relpath(path, monitor_path) for path in again), folder_times=True)
		if pool_guard is not None:
			pool_guard.require()
	except JobFailure:
		manifest.rollback()
		raise
	for path in again:
		if path in found or path + '/' in found:
			continue
		if is_regular_file(path):
			found[path] = BackupEntryValues(datetime.datetime.now().isoformat(), 'modify', None)
	return found

def is_regular_file(path:str) -> bool:
	'''Whether path is a regular file now, not following a link; False when it cannot be looked at.'''
	try:
		return stat.S_ISREG(os.lstat(path).st_mode)
	except OSError:
		return False

def skipped_rel(skip, rel:str) -> bool:
	'''Whether skip (a walk's skip predicate, or None) leaves out the entry rel, a file\'s, or a folder it is in.'''
	parent = rel.rpartition('/')[0]
	return skip is not None and (skip(rel) or (bool(parent) and skips_folder_or_parent(skip, parent + '/')))

def new_in_tree(previous:str, tree:str, folders:list) -> list:
	'''
	The regular files of the tree of a cut batch that the batch made: each entry of a real folder of the previous version
	(folders, rels with no trailing /, '' for its root) that the folder does not list beside its twin in the tree, and all
	under such an entry. A real folder lists every entry the tree held when it was made real, and a new entry always has
	one as its parent, as TreeWriter.make_folders() makes it real first: so these are the batch's creates and the targets of
	its moves. So is a folder of the tree that took the place of a file or a link of the previous version, a name both list, whose
	twin there is neither a real folder nor a forward link: it holds no real folder to list beside, and all under it is new. What a
	file or a link of the tree took the place of is a name the batch recorded (prepare_roll_forward()), not found here. A folder gone
	from the tree, or not a real folder there (a link, as a cut exchange leaves one in a folder's place, is not followed), holds none.
	Raises OSError when a folder cannot be read.

	Examples:
		>>> with tempfile.TemporaryDirectory() as folder:
		...     kept, tree = os.path.join(folder, 'V1--2021-01-01_00-00-00_-0800'), os.path.join(folder, 'V2--2021-01-01_00-00-00_-0800')
		...     for path in (kept, tree, os.path.join(tree, 'new'), os.path.join(tree, 'was_file'), os.path.join(tree, 'real'), os.path.join(kept, 'real'), os.path.join(tree, 'same')): os.mkdir(path)
		...     for path in (os.path.join(kept, 'old'), os.path.join(kept, 'was_file'), os.path.join(tree, 'old'), os.path.join(tree, 'made'), os.path.join(tree, 'new', 'f'),
		...             os.path.join(tree, 'was_file', 'g'), os.path.join(tree, 'real', 'h'), os.path.join(tree, 'same', 'k')): open(path, 'w').close()
		...     os.symlink('old', os.path.join(tree, 'link'))
		...     os.symlink('../V2--2021-01-01_00-00-00_-0800/same', os.path.join(kept, 'same'))
		...     os.mkdir(os.path.join(kept, 'ln'))
		...     os.symlink('new', os.path.join(tree, 'ln'))
		...     sorted(new_in_tree(kept, tree, ['', 'ln']))
		['made', 'new/f', 'was_file/g']
	'''
	made = []
	errors = []
	number = vault_version_number(os.path.basename(os.path.normpath(previous)))
	for folder in folders:
		# a real folder of the tree only: a link there (a cut exchange leaves one, a user's may stand where a real folder was) leads out of it
		if folder and (not real_folders_to(tree, folder + '/') or kind_at(os.path.join(tree, folder)) != 'd'):
			continue
		with os.scandir(os.path.join(tree, folder)) as entries:
			held = list(entries)
		listed = set(os.listdir(os.path.join(previous, folder)))
		for entry in held:
			rel = os.path.join(folder, entry.name)
			if entry.name in listed:
				twin = os.path.join(previous, rel)
				# a name the batch recorded, or a folder that was a real folder or is unchanged: not new
				if not entry.is_dir(follow_symlinks=False) or kind_at(twin) == 'd' or forwards_to_version(twin, rel, number + 1):
					continue
			if entry.is_dir(follow_symlinks=False):
				made.extend(below for path, below, is_dir in iter_tree_entries(entry.path, rel + '/', errors=errors) if not is_dir and is_regular_file(path))
			elif entry.is_file(follow_symlinks=False):
				made.append(rel)
	if errors:
		raise OSError(errno.EIO, f'cannot read {", ".join(rel for rel, _ in errors)} in {tree}')
	return made

def measure_previous(previous:str, tree:str) -> tuple:
	'''
	(bytes, inodes) of what the previous version alone holds (spec section 6), from the two folders, for a roll-forward whose
	counters (BatchSizes) know nothing of the cut batch: each file not shared with the tree counts its size and an inode,
	each real folder 4 KiB and an inode, each link an inode. The version's root is no row of it. Raises OSError.

	Examples:
		>>> with tempfile.TemporaryDirectory() as folder:
		...     tree, kept = os.path.join(folder, 'V2--x'), os.path.join(folder, 'V1--x')
		...     for path in (tree, kept, os.path.join(kept, 'd')): os.mkdir(path)
		...     for path, text in ((os.path.join(tree, 'shared'), '123'), (os.path.join(kept, 'd', 'own'), '12345')):
		...         with open(path, 'w') as f: _ = f.write(text)
		...     os.link(os.path.join(tree, 'shared'), os.path.join(kept, 'shared'))
		...     os.symlink(forward_text('other', 'V2--x'), os.path.join(kept, 'other'))
		...     measure_previous(kept, tree)
		(4101, 3)
	'''
	shared = set()
	pending = [tree]
	while pending:
		with os.scandir(pending.pop()) as entries:
			for entry in entries:
				if entry.is_dir(follow_symlinks=False):
					pending.append(entry.path)
				elif not entry.is_symlink() and links_now(entry.path) > 1:
					shared.add(entry.stat(follow_symlinks=False).st_ino)
	return measure_version(previous, shared)

def measure_version(version:str, seen:set) -> tuple:
	'''
	(bytes, inodes) of what the version folder at version holds beyond the inodes of seen, which it adds its own to (spec section 6):
	each file not seen its size and an inode, each real folder 4 KiB and an inode, each link an inode. Its root is no row
	of it. Raises OSError.
	'''
	size = inodes = 0
	pending = [version]
	while pending:
		with os.scandir(pending.pop()) as entries:
			for entry in entries:
				if entry.is_dir(follow_symlinks=False):
					size += FOLDER_BYTES
					inodes += 1
					pending.append(entry.path)
				elif entry.is_symlink():
					inodes += 1
				else:
					st = entry.stat(follow_symlinks=False)
					if st.st_ino not in seen:
						# a file held twice here counts once
						seen.add(st.st_ino)
						size += st.st_size
						inodes += 1
	return size, inodes

def version_without_folder(job_vault:str) -> 'str | None':
	'''The folder name of the newest version whose change list is there and whose folder is not, None when there is none. Raises OSError.'''
	names = os.listdir(job_vault)
	wanting = [parsed for parsed in map(parse_change_list_name, names) if parsed is not None and parsed[1] not in names]
	return max(wanting)[1] if wanting else None

def finish_tree_rename(job_vault:str, name:str, guard:PoolGuard) -> bool:
	'''
	The rename of the tree of the version in folder name to its new name may be on one disk and not on another, as each comes back from a cut at its own
	last checkpoint. Each disk whose folder under the old name holds more than the links of a skeleton has it renamed there, directly on the disk. A
	skeleton's own rename came after a flush, so it never meets a tree cut half way. A new version with its change list is committed: a skeleton left beside it is stale, and nothing is renamed.
	That a new version has no list is an absence through the pool, which a disk that is gone makes true of the list it holds, so guard.require() runs before each rename:
	PoolNotReady, with nothing renamed after it. Whether a disk changed. Raises OSError or PoolNotReady.
	'''
	number = vault_version_number(name)
	listed = os.listdir(job_vault)
	new_names = [other for other in listed if is_version_folder_name(other) and vault_version_number(other) == number + 1]
	# a new version with its list is committed, so the skeleton in staging is a stale one, and its folder holds records
	if not new_names or any(change_list_names(other, new_names[0]) for other in listed):
		return False
	changed = []
	def finish(branch:str) -> None:
		folder = os.path.join(branch, name)
		with os.scandir(folder) as entries:
			held = [entry for entry in entries]
		if held and not all(entry.is_symlink() and forwards_to_version(entry.path, entry.name, number + 1) for entry in held):
			guard.require()
			os.rename(folder, os.path.join(branch, new_names[0]))
			changed.append(branch)
	on_vault_branches(job_vault, finish)
	if changed:
		forget_pool_cache(job_vault)
	return bool(changed)

# goes with the 0.54 reader
def version_being_converted(job_vault:str, manifest:'VaultManifest') -> 'str | None':
	'''The folder name of the version a conversion was at: the newest it has not done, as it goes newest first. A manifest lost has only a list with no folder to tell by. Raises OSError.'''
	done = manifest.migrated()
	waiting = [name for name in manifest.version_times() if name not in done]
	return max(waiting, key=vault_version_number) if waiting else version_without_folder(job_vault)

# goes with the 0.54 reader
def finish_conversion_renames(job_vault:str, manifest:'VaultManifest', names:list, guard:PoolGuard) -> bool:
	'''
	What a conversion's renames left, names being what staging shows (materialize_version()), directly on each disk, as a rename may be on one and not on another:
	- the old tree out on a disk or more and the tree not yet known to be out of all of them (CONVERTED_NAME shows, or the version shows no folder): it goes back, and the version is converted again;
	- the converted tree ready (READY_NAME): it goes in, under the version's name, as the old tree is out on every disk. On its way it may be on either side.
	  With no old tree beside it and the version showing it is a leftover of the first case, whose removal was cut off, and it goes with staging.
	Which of them to do is read through the pool (what staging shows, whether the version's folder does), where a disk that is gone hides what it holds, so
	guard.require() runs before the first rename: PoolNotReady, with nothing renamed. Whether anything moved. Raises OSError or PoolNotReady.
	'''
	going_in = READY_NAME in names and CONVERTED_NAME not in names
	source = READY_NAME if going_in else REPLACED_NAME
	if source not in names:
		return False
	name = version_being_converted(job_vault, manifest)
	# with the version there and no tree to go in (m shows, or n with the old tree beside it), the tree is in, or what is in staging is a leftover of a repair, and it goes with staging
	if name is None or (CONVERTED_NAME not in names and not (READY_NAME in names and REPLACED_NAME in names) and os.path.lexists(os.path.join(job_vault, name))):
		return False
	def finish(branch:str) -> None:
		staged = os.path.join(staging_path(branch), source)
		if os.path.lexists(staged):
			os.rename(staged, os.path.join(branch, name))
	guard.require()
	on_vault_branches(job_vault, finish)
	forget_pool_cache(job_vault)
	return True

def repair_pool_vault(job_vault:str, manifest:'VaultManifest', guard:PoolGuard) -> None:
	'''
	What a cut between two renames left, before the vault is read, as a version then has a list and no folder (spec section 5):
	- a hand-over's tree still under its old name on a disk gets its new name there (finish_tree_rename()), and every disk is flushed;
	- a hand-over's skeleton in staging, whose version's name is free, is renamed in: the tree is already under the new version's name;
	- a conversion's renames, on a vault still being converted, are finished one way or the other (finish_conversion_renames()), as one tree is built at
	  a time. A vault on design R has no such tree: a list with no folder there is a prune's.
	Anything else in staging goes as usual, a skeleton whose version stands among it. Then every disk is flushed. Run again it changes nothing.
	Each rename is judged by a listing through the pool, which a disk that is gone hides what it holds from, and so is checked first (guard.require(), the
	scan's own guard, made before this runs): PoolNotReady, with nothing renamed after the disk went; a rename a disk got before is a cut's state, which
	the next scan finishes. Raises OSError, PoolNotReady, or JobFailure when a flush fails.
	'''
	staging = staging_path(job_vault)
	try:
		names = os.listdir(staging)
	except (FileNotFoundError, NotADirectoryError):
		return
	repaired = False
	stopped = f'the scan of {job_vault} stops here; the next attempt goes on with it'
	for name in names:
		version = os.path.join(job_vault, name.removeprefix(SKELETON_PREFIX))
		if name.startswith(SKELETON_PREFIX) and os.path.lexists(version) and finish_tree_rename(job_vault, name.removeprefix(SKELETON_PREFIX), guard):
			flush_or_fail(job_vault, os.path.basename(job_vault), stopped)
		if name.startswith(SKELETON_PREFIX) and not os.path.lexists(version):
			guard.require()
			st = os.lstat(os.path.join(staging, name))
			os.rename(os.path.join(staging, name), version)
			os.utime(version, ns=(st.st_atime_ns, st.st_mtime_ns), follow_symlinks=False)
			repaired = True
	if manifest.layout() != 'r' and finish_conversion_renames(job_vault, manifest, names, guard):
		repaired = True
	if repaired:
		flush_or_fail(job_vault, os.path.basename(job_vault), stopped)

def read_job_vault_r(job_vault:str, manifest:'VaultManifest', job_name:str) -> VaultInfo:
	'''
	The scan of a vault on design R (spec section 3, plan S3), whose caller holds the job's locks. A version folder with no list
	may be the only real tree of a cut batch, so nothing goes by inference: the manifest is read first, and a commit it
	names is finished. Then the private list folders and staging are emptied, but for a link a cut between two renames left there, of the
	forward form to the orphan's folder: it stays in staging while the orphan does (empty_staging()), as over a lost manifest it is the
	entry's only record, and a disk gone or a cut can make a scan judge it wrong or stop it half way; once the tree is committed, after the
	roll-forward's flush, the next scan removes it. A tree found is given that link back when it is made ready (prepare_roll_forward()): by
	the manifest's rows, or, over a manifest that does not describe the newest version, as a lost one, by the link's text. Of the one orphan
	there may be, at the one after the newest version: a skeleton, empty or holding only links that name their own place (is_skeleton()),
	goes, with the previous version's folders given their times back first, so a cut between the two repeats it; any other is the tree,
	kept, made ready for its roll-forward (prepare_roll_forward()) and returned in VaultInfo.tree for the next attempt. On a pool the scan
	checks the pool before each act that a listing through it decides, as a disk gone makes an absence true: the staging repair's renames
	(repair_pool_vault(), for any vault with leftovers in staging), the skeleton's removal, right before it (which covers the judgement and
	the walk that gives the folder times back) and right after, and the tree's repair (its links given back are checked before the first is
	written), whose last check is at the end of prepare_roll_forward(): a batch that reuses the scan, with a guard of its own made once every
	disk is back, never gets the view of a scan taken with a disk gone. What goes by its name alone (the private list folders, staging once
	repaired, those links aside, the 0.54 files) is garbage whatever the pool shows, and goes unchecked. A lone V0 orphan goes. Any other
	orphan is an error, before anything is removed. A lost manifest names nothing: its private list goes, and the orphan is judged the same
	way, so a cut tree stays.
	Then a stale list below the oldest version goes and current_version moves forward, as on 0.54. A vault with no version and no orphan
	is one started over: the manifest's version is forgotten (a conversion begun is no more to finish), and the next batch is V0.
	A cut between two renames is finished first (repair_pool_vault()).
	Raises VaultScanError, or PoolNotReady with a disk of the vault's pool missing, as get_vault_info() does, or JobFailure when a flush fails.
	'''
	guard = PoolGuard([job_vault])
	try:
		repair_pool_vault(job_vault, manifest, guard)
	except OSError as e:
		raise VaultScanError(f'cannot finish a cut rename in {job_vault}: {e}')
	listing = read_vault_whole(job_vault, guard, judge_orphans=False)
	if listing is None:
		return VaultInfo({},0,0)
	# before anything acts: the move forward would replace a file there, and fail on a folder after the batch ran
	link = os.path.join(job_vault, 'current_version')
	try:
		os.readlink(link)
	except OSError as e:
		if e.errno == errno.EINVAL:
			raise no_link_error(link)
	if not listing.versions and not listing.orphans and manifest.recorded_version() is not None:
		# every version removed by hand, the hidden files kept: read_vault_whole() has shown it is no disk hiding them, and nothing
		# is left to finish. the vault starts at V0, as 0.54's did. a conversion begun is not touched: V0 sets the layout and ends it,
		# and folders put back before that still read as 0.54's (vault_layout())
		try:
			manifest.begin()
			manifest.forget_version()
			manifest.commit()
		except (OSError, sqlite3.Error) as e:
			raise VaultScanError(f'cannot forget the version the manifest of {job_vault} records, though the vault holds none: {e}')
	try:
		if finish_r_commit(job_vault, manifest, listing):
			listing = read_vault_whole(job_vault, guard, judge_orphans=False)
	except OSError as e:
		raise VaultScanError(f'cannot finish the last commit of {job_vault}: {e}')
	for name in listing.kept:
		backuperTeeLogToTl(job_name, f'Keeping {name}: it names no folder there, and its name does not say it is the change list of a version gone', error=True)
	newest = max(listing.versions) if listing.versions else None
	tree = skeleton = None
	if listing.orphans:
		orphan = listing.orphans[0]
		number = vault_version_number(os.path.basename(orphan))
		if len(listing.orphans) > 1 or number != (0 if newest is None else newest + 1):
			raise VaultScanError(f'{", ".join(os.path.basename(path) for path in listing.orphans)} in {job_vault} have no change list, and only one, at the number after the newest version, can be a backup cut off (if it is still refused once every disk of the vault is there, move what is wrong out of the job vault, keeping it, and the job goes on)')
		try:
			if newest is None or is_skeleton(orphan):
				skeleton = orphan
			else:
				tree = orphan
		except OSError as e:
			raise VaultScanError(f'cannot read {orphan}, nothing in the vault is removed: {e}')
	remove_unfinished_change_lists(job_vault, listing)
	# a link such a cut left stays while its orphan does, the tree or what read as a skeleton, whatever was judged of it: a disk gone since
	# the whole read can make the tree read as a skeleton, or its link not due, and a later check of this scan then fails it
	empty_staging(job_vault, os.path.basename(listing.orphans[0]) if listing.orphans else None)
	if manifest.layout() == 'r':
		remove_054_files(job_vault)
	if skeleton is not None:
		if newest is not None:
			try:
				give_back_folder_times(listing.versions[newest].path, manifest)
			except OSError as e:
				raise VaultScanError(f'cannot give back the folder times of {listing.versions[newest].path}: {e}')
		# the judgement above (no real entry shows) and the walk that gave the folder times back are views taken after the whole read: a disk
		# gone meanwhile hides what the tree holds, which the removal would take for nothing (or the tree itself, when the disk is back before
		# the rm -rf), and folders it holds would keep the cut batch's times. So the check comes before the removal, and the skeleton stays
		# for the next scan; and after it, as a disk that goes during the rm -rf keeps its part, which a batch would make a second version
		# folder of the same number beside (every later start then fails on it until a person moves one)
		guard.require()
		why = remove_orphan(job_vault, skeleton)
		guard.require()
		if why is not None:
			raise VaultScanError(f'cannot remove the incomplete version {skeleton} ({why}), and a backup would make a version of its number beside it')
	remove_stale_change_lists(job_vault, listing, guard)
	move_current_version_forward(job_vault, listing)
	vault_info_dict = OrderedDict(sorted(listing.versions.items()))
	info = VaultInfo(vault_info_dict, sum(entry.size for entry in vault_info_dict.values()), sum(entry.inode for entry in vault_info_dict.values()), tree)
	if tree is not None:
		try:
			info = info._replace(recorded=prepare_roll_forward(info, manifest, guard))
		except (OSError, sqlite3.Error) as e:
			raise VaultScanError(f'cannot make the tree {tree} ready for its roll-forward: {e}')
	return info

def read_vault_whole(job_vault_path:str, guard:PoolGuard, judge_orphans:bool = True) -> 'VaultListing | None':
	'''
	read_job_vault(), acted on only with every disk there all along (guard) and with no sign the vault went away under the
	daemon. Raises VaultScanError or PoolNotReady, with an error line, having deleted nothing.
	'''
	try:
		listing = read_job_vault(job_vault_path, judge_orphans)
	except VaultScanError as e:
		# what the read found wrong, as a change list missing, can be a disk's that dropped meanwhile
		left = []
		problem = guard.problem(left)
		if problem:
			backuperTeeLogToTl(job_vault_path, f'Cannot scan the vault, nothing in it is removed: {problem}', error=True)
			raise PoolNotReady(problem, left) from e
		backuperTeeLogToTl(job_vault_path, f'Cannot read the vault, nothing in it is removed: {e.reason}', error=True)
		raise
	try:
		guard.require()
	except PoolNotReady as e:
		backuperTeeLogToTl(job_vault_path, f'Cannot scan the vault, nothing in it is removed: {e.reason}', error=True)
		raise
	if listing is None:
		if os.path.abspath(job_vault_path) in VAULTS_WITH_VERSIONS:
			reason = f'the vault {job_vault_path} is not there, though this daemon found versions in it: not starting it again'
			backuperTeeLogToTl(job_vault_path, f'Cannot read the vault: {reason}', error=True)
			raise VaultScanError(reason)
		backuperTeeLogToTl(job_vault_path, f'Job vault path {job_vault_path} does not exist', error=True)
		return None
	if listing.versions:
		VAULTS_WITH_VERSIONS.add(os.path.abspath(job_vault_path))
	elif os.path.abspath(job_vault_path) in VAULTS_WITH_VERSIONS:
		# a vault shown empty (as a mergerfs branch dropping out can show it) is no new vault either
		reason = f'the vault {job_vault_path} shows no committed version, though this daemon found versions in it: not starting it again'
		backuperTeeLogToTl(job_vault_path, f'Cannot read the vault, nothing in it is removed: {reason}', error=True)
		raise VaultScanError(reason)
	return listing

def remove_stale_change_lists(job_vault_path:str, listing:VaultListing, guard:PoolGuard) -> None:
	'''
	Remove listing.stale, the lists whose folders are gone. Raises PoolNotReady, having removed none, with a disk missing once
	they are flushed, and JobFailure, having removed none, when the flush fails.
	'''
	stale = listing.stale
	if stale and guard.covers(job_vault_path):
		# on a pool the folder's removal may not be on every disk yet: one that comes back from a cut with a part of it
		# would hold a version folder no list names, which no scan takes. every disk is flushed first, and a flush that fails
		# fails the attempt with the lists kept, as nothing goes on past a failed sync
		flush_or_fail(job_vault_path, os.path.basename(job_vault_path), f'{", ".join(os.path.basename(path) for path in stale)}, whose folders are gone, stay for now; the next scan removes them')
		try:
			guard.require()
		except PoolNotReady as e:
			backuperTeeLogToTl(job_vault_path, f'Cannot finish the vault scan, no list or folder in it is removed: {e.reason}', error=True)
			raise
	for path in stale:
		backuperTeeLogToTl(job_vault_path, f'Vault path {path.rpartition("--")[0]} for content {os.path.basename(path)} does not exist, deleting content file...', error=True)
		try:
			os.remove(path)
		except Exception as e:
			backuperTeeLogToTl(job_vault_path, f'Error deleting {path}: {e}', error=True)

def get_vault_info(job_vault_path:str,manifest:'VaultManifest' = None) -> VaultInfo:
	'''
	The versions job_vault_path holds, oldest first, each with the size and inodes its change list records. A job vault that
	is not there, or holds no committed version, is an empty one, unless a scan of this daemon found committed versions in it (VAULTS_WITH_VERSIONS): it
	fails then, before anything is deleted, as a backup would start a whole V0 beside them once they showed again.

	The scan deletes only what it is certain of, once the whole vault was read (read_job_vault()): the change lists of
	version folders that are not there, the private folders of change lists a crash cut off, and the version folders
	without a change list that may go, the orphans of backups that did not commit and of removals cut short, and that of
	a commit cut off before its list was placed, once its link is put back (undo_cut_off_commit()); the manifest's
	matched key goes first when it names one of those folders (VaultManifest.matched). Then a
	current_version left behind the newest committed version is moved forward (move_current_version_forward()). Raises
	VaultScanError, having deleted nothing, when the vault cannot be read whole or for certain, and (after the
	deletions) when an orphan cannot be removed, as the next backup would make a version of its number beside it. The caller's job then fails its attempt, with its FAILED marker: no
	backup prunes or writes on a partial view. A disk of the vault's mergerfs pool missing once the vault was read, or
	mounted again since the read began, raises PoolNotReady the same way, having deleted nothing.

	A vault whose manifest or staging says it is on design R (scan_gets_r_rules()) gets read_job_vault_r() instead, and its manifest, opened here unless the
	caller has one open. Any scan that can reach
	such a vault changes it: its caller holds the job's locks (BackupLocks).
	'''
	# job vault subfolder should follow: V{version}--{ISO8601ish time}
	# ex. V0--2021-01-01_00-00-00_-0800
	# a disk of the vault pool that drops while the vault is read hides what it holds: what the read shows is acted on
	# only with every disk there all along
	guard = PoolGuard([job_vault_path])
	# every vault sync of the scan goes through the handles opened here, before it writes (VaultUnit): those of the batch
	# when a batch scans
	with VaultUnit(job_vault_path, guard):
		if scan_gets_r_rules(job_vault_path, manifest):
			try:
				guard.require()
			except PoolNotReady as e:
				backuperTeeLogToTl(job_vault_path, f'Cannot scan the vault, nothing in it is removed: {e.reason}', error=True)
				raise
			own_manifest = manifest is None
			if own_manifest:
				manifest = VaultManifest(job_vault_path)
			try:
				return read_job_vault_r(job_vault_path, manifest, os.path.basename(job_vault_path))
			finally:
				if own_manifest:
					manifest.close()
		listing = read_vault_whole(job_vault_path, guard)
		if listing is None:
			return VaultInfo({},0,0)
		for name in listing.kept:
			backuperTeeLogToTl(job_vault_path, f'Keeping {name}: it names no folder there, and its name does not say it is the change list of a version gone', error=True)
		if listing.cut_off is not None:
			# the guard above found every disk of the vault there all along
			undo_cut_off_commit(job_vault_path, listing)
		remove_stale_change_lists(job_vault_path, listing, guard)
		remove_unfinished_change_lists(job_vault_path, listing)
		if listing.orphans:
			# a matched key naming an orphan, as a commit cut off leaves it, goes first: a commit later in the same second
			# reuses the folder name, and the key would claim a time the vault never matched. one that cannot go stays, as
			# only that reuse makes it count, and a scan that fails over it would stop the job
			try:
				forget_manifest_meta(job_vault_path, version=False, gone={os.path.basename(path) for path in listing.orphans})
			except (OSError, sqlite3.Error) as e:
				backuperTeeLogToTl(job_vault_path, f'Cannot forget the matched time of a version being removed: {e}', error=True)
		kept = [(path, why) for path in listing.orphans if (why := remove_orphan(job_vault_path, path)) is not None]
		if kept:
			raise VaultScanError(f'cannot remove the incomplete versions {", ".join(f"{path} ({why})" for path, why in kept)}, and a backup would make a version of their number beside them')
		move_current_version_forward(job_vault_path, listing)
		vault_info_dict = OrderedDict()
		vault_size = 0
		vault_inodes = 0
		for number, entry in sorted(listing.versions.items()):
			vault_size += entry.size
			vault_inodes += entry.inode
			vault_info_dict[number] = entry
		return VaultInfo(vault_info_dict, vault_size, vault_inodes)


def is_subpath(child, parent):
	'''
	Checks if child is a subpath of parent

	Parameters:
		child (str): The child path
		parent (str): The parent path

	Returns:
		bool: True if child is a subpath of parent, False otherwise

	Examples:
		>>> is_subpath('/usr/local/bin', '/usr/local')
		True
		>>> is_subpath('/usr/local/bin', '/usr/local/bin')
		True
		>>> is_subpath('/usr', '/usr/local/bin/python')
		False
		>>> is_subpath('/usr/local/', '/usr/local/bin/python')
		False
		>>> is_subpath('/tmp/a/b', '/tmp/a')
		True
		>>> is_subpath('/tmp/a', '/tmp/a/b')
		False
	'''
	child = os.path.realpath(child)
	parent = os.path.realpath(parent)
	common = os.path.commonpath([child, parent])
	return common == parent

def prune_entries_covered_by_dir_creates(backup_entries:dict) -> OrderedDict:
	'''
	Drop the create, modify and attrib entries the walk of a folder create above them copies.

	A folder create copies its tree, so the changes inside it (nested folder creates too) are redundant, and unsafe to
	replay first. Its walk skips the batch's move destinations, which arrive by their moves (mkdir n; mv d n/d), so an
	entry at or under one of them inside the create is kept (chmod n/d/y), unless a create below that destination copies
	it (mkdir n/d/s; echo > n/d/s/f). Deletes and moves are kept. The cost is the depth of each entry.
	'''
	dir_creates = {path for path, values in backup_entries.items() if values.event == 'create' and path.endswith('/')}
	move_destinations = {path for path, values in backup_entries.items() if values.event == 'move'}
	pruned = OrderedDict()
	for path, values in backup_entries.items():
		if values.event in ('create', 'modify', 'attrib') and dir_creates:
			# each folder above it, nearest first: a create there copies it unless its walk skipped a destination below
			skipped = False
			folder = path.rstrip('/').rpartition('/')[0]
			covered = False
			while folder and not covered:
				covered = not skipped and folder + '/' in dir_creates
				skipped = skipped or folder + '/' in move_destinations
				folder = folder.rpartition('/')[0]
			if covered:
				continue
		pruned[path] = values
	return pruned

def order_backup_entries_for_replay(backup_entries:dict) -> OrderedDict:
	'''
	Order entries so vault replay is safe with async cp/rm:

	1. deletes, deepest paths first (children before parents)
	2. create/modify/attrib, shallowest first (parents before children)
	3. moves, preserving relative order
	4. create/modify/attrib at or under a path a move earlier in backup_entries landed on or left, shallowest first:
	   made before it, they would stand in its way ( mv d e; echo > e/new makes e/ before the rename onto it ), or be
	   moved away with it ( mv f f~; echo new > f )

	A delete at or above the source of a move is the exception ( mv d/g y; rm -r d ): it replays right after the last
	such move, and the entries of 2. at or under it right after it, so the moves out of it rename what the version holds
	there. One with a move made after it, up to that move, onto a place in it, or onto or out of a folder above it, stays
	in 1., as no order replays both.

	Examples:
		>>> list(order_backup_entries_for_replay(OrderedDict([('/m/d/y', BackupEntryValues('t', 'attrib', None)),
		...     ('/m/e/', BackupEntryValues('t', 'move', '/m/d/')), ('/m/e/new', BackupEntryValues('t', 'create', None)),
		...     ('/m/x', BackupEntryValues('t', 'modify', None))])))
		['/m/x', '/m/d/y', '/m/e/', '/m/e/new']
		>>> list(order_backup_entries_for_replay(OrderedDict([('/m/y', BackupEntryValues('t', 'move', '/m/d/g')),
		...     ('/m/d/k', BackupEntryValues('t', 'delete', None)), ('/m/d/', BackupEntryValues('t', 'delete', None)),
		...     ('/m/d', BackupEntryValues('t', 'create', None)), ('/m/e', BackupEntryValues('t', 'move', '/m/q'))])))
		['/m/d/k', '/m/y', '/m/d/', '/m/d', '/m/e']
	'''
	deletes = []
	moves = []
	rest = []
	after = []
	def at_and_above(path):
		# path without a trailing /, then each folder above it: what is looked up by them costs its depth, not the
		# number of moves
		path = path.rstrip('/')
		while path:
			yield path
			path = path.rpartition('/')[0]
	# where the moves seen so far landed and left, without a trailing /
	landed = set()
	for path, values in backup_entries.items():
		if values.event == 'delete':
			deletes.append((path, values))
		elif values.event == 'move':
			moves.append((path, values))
			landed.add(path.rstrip('/'))
			landed.add((values.source_path or '').rstrip('/'))
		elif landed and any(folder in landed for folder in at_and_above(path)):
			after.append((path, values))
		else:
			rest.append((path, values))
	deletes.sort(key=lambda pv: (-pv[0].rstrip('/').count(os.sep), -len(pv[0]), pv[0]))
	shallowest_first = lambda pv: (pv[0].rstrip('/').count(os.sep), len(pv[0]), pv[0])
	rest.sort(key=shallowest_first)
	after.sort(key=shallowest_first)
	# a delete holding the source of a move replays right after the last move out of it ( mv d/g y; rm -r d ), so the
	# moves rename what the version holds there; the rest of 2. at or under it stays after it, as at the front. a move
	# onto a place in it made after it ( in backup_entries' order, where the moves and deletes are in time order, but for
	# the escalation's delete at a copied move's first destination, which comes last ) that comes up to that last move
	# leaves it at the front, as no order replays both
	last_out = {}
	for i, (path, values) in enumerate(moves):
		for folder in at_and_above(values.source_path or ''):
			last_out[folder] = i
	moved_after = {path.rstrip('/'): last_out[path.rstrip('/')] for path, values in deletes if path.rstrip('/') in last_out}
	position = {path: i for i, path in enumerate(backup_entries)}
	# the first, of a file's and a folder's delete at one path
	deleted_at = {}
	for path, values in deletes:
		deleted_at[path.rstrip('/')] = min(position[path], deleted_at.get(path.rstrip('/'), position[path]))
	# so does a move made after it that lands on or leaves a folder above it, up to that last move, as it changes what
	# the delete's path names ( rm -r d; mv x d; mv d/s/g y ): each delete is found under the folders above it
	below = {}
	for folder in moved_after:
		for above in list(at_and_above(folder))[1:]:
			below.setdefault(above, []).append(folder)
	for i, (path, values) in enumerate(moves):
		touched = [*at_and_above(path), *below.get(path.rstrip('/'), ()), *below.get((values.source_path or '').rstrip('/'), ())]
		for folder in touched:
			if moved_after.get(folder, -1) >= i and position[path] > deleted_at[folder]:
				del moved_after[folder]
	# what replays right after each move ( by its index ): the deletes moved there, deepest first, then the entries of rest
	# under them, which go after the last of the deletes above them: the shallowest's
	behind = {}
	front = []
	for path, values in deletes:
		if path.rstrip('/') in moved_after:
			behind.setdefault(moved_after[path.rstrip('/')], []).append((path, values))
		else:
			front.append((path, values))
	kept = []
	for path, values in rest:
		above = [moved_after[folder] for folder in at_and_above(path) if folder in moved_after]
		if above:
			behind[above[-1]].append((path, values))
		else:
			kept.append((path, values))
	ordered = front + kept
	for i, move in enumerate(moves):
		ordered.append(move)
		ordered += behind.get(i, ())
	return OrderedDict(ordered + after)

def prepare_backup_entries_for_replay(backup_entries:dict) -> OrderedDict:
	'''Prune redundant child ops under dir creates, then order for safe replay.'''
	return order_backup_entries_for_replay(prune_entries_covered_by_dir_creates(backup_entries))

# the longest path Linux takes, in bytes: PATH_MAX, 4,096 with its terminating NUL, whatever the filesystem
PATH_LIMIT = 4095
# what partial_copy_path() adds to its folder's path: a slash, a dot, 32 hex digits and PARTIAL_COPY_SUFFIX
PARTIAL_COPY_EXTRA = len('/.' + '0' * 32 + PARTIAL_COPY_SUFFIX)

def partial_copy_path(dest_path:str) -> str:
	'''
	A new name in dest_path's folder for one copy to dest_path to be written under until it succeeded. It is unique to
	that copy, so it never names an entry of the version, whatever the monitored tree holds, nor another copy's file.
	It is PARTIAL_COPY_EXTRA bytes longer than its folder's path.

	Examples:
		>>> first, second = partial_copy_path('/vault/job/V1--x/d/a.txt'), partial_copy_path('/vault/job/V1--x/d/a.txt')
		>>> os.path.dirname(first), first.endswith(PARTIAL_COPY_SUFFIX), first != second
		('/vault/job/V1--x/d', True, True)
		>>> len(first) - len('/vault/job/V1--x/d') == PARTIAL_COPY_EXTRA == 55
		True
	'''
	return os.path.join(os.path.dirname(dest_path), '.' + uuid.uuid4().hex + PARTIAL_COPY_SUFFIX)

def vault_path_too_long(version_bytes:int, rel:str, copied:bool) -> bool:
	'''
	Whether the entry at rel of a version whose folder's path is version_bytes long cannot be written there by its path, as
	Linux refuses a path of more than PATH_LIMIT bytes (ENAMETOOLONG) whatever the filesystem: its path in the version
	passes it, or, when copied (anything but a folder, which is made in place), its folder's path plus PARTIAL_COPY_EXTRA
	does, as the copy is written under partial_copy_path() first. In bytes, os.fsencode(), never characters; rel's
	trailing / is dropped.

	Examples:
		>>> [vault_path_too_long(95, 'f' * size, False) for size in (3999, 4000)]
		[False, True]
		>>> vault_path_too_long(95, 'd' * 3999 + '/', False), [vault_path_too_long(size, 'f', True) for size in (4040, 4041)]
		(False, [False, True])
		>>> # a file in a folder of 4,040 and 4,041 bytes: its copy's temporary path is 4,095 and 4,096 bytes
		>>> [vault_path_too_long(95, 'd' * size + '/f', True) for size in (3944, 3945)], vault_path_too_long(95, 'd' * 3945 + '/f', False)
		([False, True], False)
	'''
	path = version_bytes + 1 + len(os.fsencode(rel.rstrip('/')))
	if path > PATH_LIMIT:
		return True
	if not copied:
		return False
	folder = rel.rstrip('/').rpartition('/')[0]
	return version_bytes + (1 + len(os.fsencode(folder)) if folder else 0) + PARTIAL_COPY_EXTRA > PATH_LIMIT

def next_version_bytes(newest_path:str, count:int = 1) -> int:
	'''
	The length in bytes of the path of the version folder count numbers after newest_path, a version's folder: newest_path's,
	plus the digits its number gains (V9 to V10), as the timestamp after it has a fixed width. count 0 is newest_path's own.

	Examples:
		>>> [next_version_bytes(f'/v/job/V{number}--2026-11-06_04-58-06_-0800') - len(f'/v/job/V{number}--2026-11-06_04-58-06_-0800') for number in (0, 9, 10, 99)]
		[0, 1, 0, 1]
		>>> # two numbers on: V8 to V10 and V98 to V100 gain a digit, V7 to V9 none; and no number on
		>>> [next_version_bytes(f'/v/job/V{number}--2026-11-06_04-58-06_-0800', 2) - len(f'/v/job/V{number}--2026-11-06_04-58-06_-0800') for number in (7, 8, 9, 98)]
		[0, 1, 1, 1]
		>>> next_version_bytes('/v/job/V9--2026-11-06_04-58-06_-0800', 0) == len('/v/job/V9--2026-11-06_04-58-06_-0800')
		True
	'''
	number = vault_version_number(os.path.basename(newest_path))
	return len(os.fsencode(newest_path)) + len(str(number + count)) - len(str(number))

def pool_surplus(pool_guard:'PoolGuard', job_vault:str) -> int:
	'''
	How many bytes longer than in the version a path below it is on the disks of job_vault's pool: mergerfs writes
	<branch>/<the path below the pool's mount point>, and Linux refuses that path past PATH_LIMIT whichever branch the entry
	lands on, so the rule counts the longest branch's path over the mount point's, and the vault's own path as the pool has it
	(os.path.realpath()) over the one as spelled: a vault reached through a shorter link into the pool has that many more
	bytes below the mount point than the version folder's path shows. 0 off a pool (pool_guard None, or job_vault on none when
	the step began), and when the branch is no longer than the mount point and the vault is spelled as long as the pool has
	it. The branches are the guard's (read once a batch), as it resolved them (realpath).

	Examples:
		>>> class Guard:
		...     def __init__(self, state): self.state = state
		...     def state_of(self, path): return self.state
		>>> pool = PoolState('/mnt/pool', (('/mnt/d2', 8), ('/mnt/disk1/data', 7)), None, 9)
		>>> pool_surplus(Guard(pool), '/mnt/pool/v/job'), pool_surplus(Guard(None), '/v/job'), pool_surplus(None, '/v/job')
		(6, 0, 0)
		>>> pool_surplus(Guard(PoolState('/mnt/pool', (('/mnt/d1', 7),), None, 9)), '/mnt/pool/v/job'), pool_surplus(Guard(PoolState(None, (), 'no table', None)), '/v/job')
		(0, 0)
		>>> # a vault reached through a shorter link into the pool counts the bytes the link leaves out
		>>> with tempfile.TemporaryDirectory() as folder:
		...     folder = os.path.realpath(folder)
		...     os.makedirs(os.path.join(folder, 'pool', 'backups'))
		...     os.symlink(os.path.join(folder, 'pool', 'backups'), os.path.join(folder, 'b'))
		...     guard = Guard(PoolState(os.path.join(folder, 'pool'), (('/mnt/' + 'd' * 300, 7),), None, 9))
		...     short = os.path.join(folder, 'b', 'job')
		...     real = os.path.realpath(short)
		...     pool_surplus(guard, short) - pool_surplus(guard, real) == len(real) - len(short) > 0
		True
	'''
	state = None if pool_guard is None else pool_guard.state_of(job_vault)
	if state is None or state.pool is None:
		return 0
	spelled = len(os.fsencode(job_vault))
	longer = len(os.fsencode(os.path.realpath(job_vault))) - spelled
	return max([0] + [len(os.fsencode(branch)) - len(os.fsencode(state.pool)) + longer for branch, _ in state.ids])

def length_rule_bytes(version_path:str, pool_guard:'PoolGuard', job_vault:str, after:int = 0) -> int:
	'''
	The version_bytes vault_path_too_long() takes for the version folder `after` numbers past the one at version_path
	(next_version_bytes()): its length in bytes, and a pool's surplus over it (pool_surplus()). Every write counts the
	version after the one it writes, so an entry the rule takes still fits when the next hand-over moves the tree to that
	version's folder (V9's 4,095 bytes are V10's 4,096); a delete counts the version it writes, where it reaches the entry
	now. One place for the sites that ask the rule: the first version's walk, the estimate, the check before the hand-over
	and the replay.

	Examples:
		>>> [length_rule_bytes('/v/job/V9--2026-11-06_04-58-06_-0800', None, '/v/job', after) for after in (0, 1)]
		[36, 37]
		>>> # from V8, the newest committed version: V9, the one written, then V10, the one after it
		>>> [length_rule_bytes('/v/job/V8--2026-11-06_04-58-06_-0800', None, '/v/job', after) for after in (1, 2)]
		[36, 37]
	'''
	return next_version_bytes(version_path, after) + pool_surplus(pool_guard, job_vault)

def growth_due(manifest:'VaultManifest', version_path:str) -> bool:
	'''
	Whether the batch writing version_path, a version's folder, runs the growth scan (growth_selection()): when the path of the
	version after it, as spelled (next_version_bytes()), is longer in bytes than the one the last version commit recorded
	(VaultManifest.rule_bytes(): the next number gains a digit, at V9, V99, ..., or the vault was moved or spelled longer), when
	none is recorded (a vault an older release wrote), or when the number recorded is not the version before version_path's (an
	older release committed since). A pool's surplus is out of it: a disk with a longer path joining the pool puts no entry already
	there out of reach, as mergerfs looks an entry up disk by disk, and every write already counts the longest disk. Every other
	batch compares two numbers.

	Examples:
		>>> with tempfile.TemporaryDirectory() as job_vault:
		...     manifest = VaultManifest(job_vault)
		...     due = [growth_due(manifest, os.path.join(job_vault, 'V9--2026-11-06_04-58-06_-0800'))]
		...     manifest.begin()
		...     for number in (8, 9, 98, 99):
		...         path = os.path.join(job_vault, f'V{number + 1}--2026-11-06_04-58-06_-0800')
		...         manifest.set_rule_bytes(number, next_version_bytes(os.path.join(job_vault, f'V{number}--2026-11-06_04-58-06_-0800')))
		...         due.append(growth_due(manifest, path))
		...     manifest.set_rule_bytes(8, next_version_bytes(os.path.join(job_vault, 'V8--2026-11-06_04-58-06_-0800')))
		...     due += [growth_due(manifest, os.path.join(job_vault, 'V10--2026-11-06_04-58-06_-0800')), growth_due(manifest, os.path.join(job_vault + 'x', 'V9--2026-11-06_04-58-06_-0800'))]
		...     manifest.close()
		>>> # none recorded; V9 and V99 gain a digit, V10 and V100 none; a newer number than the one after the recorded; a vault spelled longer
		>>> due
		[True, True, False, True, False, True, True]
	'''
	recorded = manifest.rule_bytes()
	if recorded is None:
		return True
	number, path_bytes = recorded
	return number != vault_version_number(os.path.basename(os.path.normpath(version_path))) - 1 or next_version_bytes(version_path) > path_bytes

def growth_selection(manifest:'VaultManifest', version_bytes:int, kept_bytes:int, gone:set = frozenset(), moved:set = frozenset()) -> tuple:
	'''
	(leave, past), two lists of rels (a folder's ending with /) in stored path order: what the growth scan of a batch (growth_due())
	does with the rows whose own path passes the limit at version_bytes, the replay's length rule (the version after the one written,
	a pool's surplus included). The candidates come from one query, with the stored path's length in bytes as a prefilter
	(VaultManifest.paths_longer_than()), then vault_path_too_long(version_bytes, rel, False) on each, which counts a name's bytes and
	not its stored form.
	- past: each topmost candidate already past the limit at kept_bytes, the version written itself (a folder's covering all below it):
	  it can be neither recorded nor removed by path, so it stays, named.
	- leave: each other topmost candidate with no row of past at or under it, to be left out of the version written before the
	  replay. A candidate subtree holding a row of past stays whole, as its record would walk that row (hard_link_tree() on two
	  renames).
	gone and moved are the rels (no trailing /) the batch deletes and moves away: their entries take them out of their place, so
	every row at one of moved, and every row strictly under a folder of gone or of moved, is in neither list (a line would name a
	path that is gone from the tree, a source left out would lose its rename, and the replay's rm -rf of a deleted folder removes a
	row already past under it by its short path). The rows under a folder moved away are Task 4's: its bound measures them at the
	target. A row of gone that is itself past keeps its line (delete_path() keeps it, under the same key), and one that is not is
	left out by nothing here.

	Examples:
		>>> a, b, c, g, n, p = 'a' * 95, 'b' * 95 + '/', 'c/', 'g/', 'n/', 'p' * 96 + '/'
		>>> rows = ['short', a, b, b + 'x', c, c + 'e' * 93, c + 'q' * 94, g, g + 'h' * 93, g + 'z' * 94, n, n + 'k' * 93, p, p + 'y']
		>>> with tempfile.TemporaryDirectory() as job_vault:
		...     manifest = VaultManifest(job_vault)
		...     manifest.begin()
		...     for rel in rows:
		...         manifest.add(rel)
		...     # a rel passes the limit at version_bytes 4,000 past 94 bytes, and at kept_bytes 3,999 past 95
		...     plain = growth_selection(manifest, 4000, 3999)
		...     batch = growth_selection(manifest, 4000, 3999, gone={'g'}, moved={a.rstrip('/'), 'n'})
		...     manifest.close()
		>>> # b holds a row already past, so it stays whole; p is past, and covers p/y; a file beside a past one is left out
		>>> plain == ([a, c + 'e' * 93, g + 'h' * 93, n + 'k' * 93], [b + 'x', c + 'q' * 94, g + 'z' * 94, p])
		True
		>>> # a moved away, n/k under a folder moved away, and g/h and the past g/z under a folder deleted are in neither list
		>>> batch == ([c + 'e' * 93], [b + 'x', c + 'q' * 94, p])
		True
	'''
	candidates = [rel for rel in manifest.paths_longer_than(PATH_LIMIT - 1 - version_bytes) if vault_path_too_long(version_bytes, rel, False)]
	if gone or moved:
		def below_taken(rel):
			# rel is strictly under a folder the batch deletes or moves away, or is itself a row it moves away
			rel = rel.rstrip('/')
			if rel in moved:
				return True
			while True:
				rel = rel.rpartition('/')[0]
				if not rel:
					return False
				if rel in gone or rel in moved:
					return True
		candidates = [rel for rel in candidates if not below_taken(rel)]
	def under(rel, folder):
		return folder is not None and folder.endswith('/') and rel.startswith(folder)
	past = []
	for rel in candidates:
		if past and under(rel, past[-1]):
			continue
		if vault_path_too_long(kept_bytes, rel, False):
			past.append(rel)
	if not candidates:
		return [], past
	# the candidate folders whose subtree holds a row of past: a folder's rows follow it in stored path order, so the folders still open
	# when a row of past comes up are those above it
	past_rows = set(past)
	holding = set()
	open_folders = []
	for rel in candidates:
		while open_folders and not rel.startswith(open_folders[-1]):
			open_folders.pop()
		if rel in past_rows:
			holding.update(open_folders)
		if rel.endswith('/'):
			open_folders.append(rel)
	leave = []
	# the last topmost candidate, whose subtree is passed over: left out or staying whole
	whole = None
	for rel in candidates:
		if under(rel, whole):
			continue
		if rel in past_rows or rel in holding:
			whole = rel
			continue
		if rel.rstrip('/') in gone:
			# the batch deletes it: its own entry takes it, and a line would name what is gone
			continue
		leave.append(rel)
		whole = rel
	return leave, past

def report_path_too_long(job_name:str, path:str, reported:set, kept:bool, past:bool = False) -> None:
	'''
	The NOT BACKED UP line of path, a monitored entry the length rule leaves out (vault_path_too_long()), once per batch
	through reported: kept when the version keeps what it holds there (a delete), else left out of it; past (with kept) for an
	entry the version written already holds past the limit, which the growth scan names (growth_selection()): left by an older
	release that crossed a digit with it, or by a vault moved or spelled longer, it stays, and a change in its folder fails the
	job's backups until it is removed from the vault by hand. Its key in reported is ('too long', path), so a batch logs one line
	for a path, the first; not the plain path an unreadable file has (unreadable_reported()): a left-out entry is no file the
	comparison could not read, so it does not hold the matched time.

	Examples:
		>>> reported = set()
		>>> report_path_too_long('job', '/m/f', reported, False)  # doctest: +ELLIPSIS
		[ERROR] ... NOT BACKED UP: /m/f: ...
		>>> reported, unreadable_reported(reported)
		({('too long', '/m/f')}, False)
		>>> report_path_too_long('job', '/m/g', reported, True, past=True)  # doctest: +ELLIPSIS
		[ERROR] ... NOT BACKED UP: /m/g: ...; this version keeps it, past the limit (left by an older release, or by a vault moved to a longer path): a change in its folder fails the job's backups until it is removed from the vault by hand
	'''
	key = ('too long', path)
	if key in reported:
		return
	reported.add(key)
	ending = 'left out of this version'
	if past:
		ending = ("this version keeps it, past the limit (left by an older release, or by a vault moved to a longer path): a change in its "
			"folder fails the job's backups until it is removed from the vault by hand")
	elif kept:
		ending = 'this version keeps it'
	job_log(job_name, f'NOT BACKED UP: {path}: its path in the vault would be longer than Linux takes ({PATH_LIMIT:,} bytes); ' + ending)

def unreadable_reported(reported:set) -> bool:
	'''
	Whether reported, what a batch has logged, holds a plain path: a file or folder the comparison or the copy could not read, so the
	vault may not match the tree there and the matched time is held. A key of another kind (report_path_too_long()'s) does not count.

	Examples:
		>>> unreadable_reported(set()), unreadable_reported({('too long', '/m/f')}), unreadable_reported({('too long', '/m/f'), '/m/g'})
		(False, False, True)
	'''
	return any(isinstance(key, str) for key in reported)

def remove_entry(path:str):
	'''Remove what is at path, a folder with everything in it; nothing there is fine.'''
	try:
		if os.path.isdir(path) and not os.path.islink(path):
			shutil.rmtree(path)
		else:
			os.remove(path)
	except FileNotFoundError:
		pass

def kind_at(path:str) -> 'str | None':
	'''
	entry_kind() of what is at path, not followed; None for nothing there. Other errors are raised.

	Examples:
		>>> with tempfile.TemporaryDirectory() as folder:
		...     os.symlink(folder, os.path.join(folder, 'link'))
		...     [kind_at(os.path.join(folder, name)) for name in ('.', 'link', 'gone', 'link/gone/x')]
		['d', 'l', None, None]
	'''
	try:
		return entry_kind(os.lstat(path).st_mode)
	except (FileNotFoundError, NotADirectoryError):
		return None

class NotARealFolder(OSError):
	'''What a backup would write or remove in a version lies behind a link there (see real_folders_to()).'''

def is_entry_rel(rel:str) -> bool:
	'''
	Whether rel names an entry below a version folder, as manifest rows do (a folder's rel ending with /): relative, and
	no part of it empty, . or .., so it is neither the version folder itself nor anything outside it.

	Examples:
		>>> [is_entry_rel(rel) for rel in ('a', 'a/b/', '.hidden', 'a..b', '', '.', './', '/', '/etc/x', 'a/../b', 'a/./b', 'a//b', '..', 'a//')]
		[True, True, True, True, False, False, False, False, False, False, False, False, False, False]
	'''
	if not rel or rel.startswith('/'):
		return False
	return all(part not in ('', '.', '..') for part in (rel[:-1] if rel.endswith('/') else rel).split('/'))

def real_folders_to(version_path:str, rel:str, make:bool = False, missing_ok:bool = False, made:list = None, strict:bool = False) -> bool:
	'''
	Whether every folder between version_path and the entry of rel in it (a folder's rel ending with /) is a real folder
	there: not a link, a file or nothing. Only then does what is written or removed at rel stay inside version_path, as
	the path to it follows no link. With make, the missing ones are made, as real folders, the rel of each (no trailing
	/) appended to made when it is given, outermost first; with missing_ok, a missing
	one is no obstacle (nothing below it exists to follow), and nothing is made. A rel that is no entry below the
	version (is_entry_rel(): absolute, the version itself, or with a . or .. part) is never one. A look at a folder that
	fails otherwise (EIO, EACCES) answers False, as no real folder; with strict it raises its OSError, for a caller that acts
	on the answer "no" and may not read a failure as one.

	Examples:
		>>> import tempfile
		>>> version = tempfile.mkdtemp()
		>>> os.makedirs(os.path.join(version, 'd', 'e'))
		>>> os.symlink('d', os.path.join(version, 'link'))
		>>> [real_folders_to(version, rel) for rel in ('d/e/f', 'd/e/', 'link', 'link/f', 'link/e/f', 'gone/f')]
		[True, True, True, False, False, False]
		>>> real_folders_to(version, 'gone/f', missing_ok=True), real_folders_to(version, 'new/sub/f', make=True), os.path.isdir(os.path.join(version, 'new', 'sub'))
		(True, True, True)
		>>> [real_folders_to(version, rel, make=True, missing_ok=True) for rel in ('', '.', './', 'd/../link/f', 'd/./e/f', '..', '../x', '/etc/x', 'd//e')]
		[False, False, False, False, False, False, False, False, False]
		>>> [real_folders_to(version, rel, strict=True) for rel in ('d/e/f', 'link/f', 'gone/f')]
		[True, False, False]
		>>> import shutil; shutil.rmtree(version)
	'''
	if not is_entry_rel(rel):
		return False
	path = version_path
	parts = rel.strip('/').split('/')[:-1]
	for depth, part in enumerate(parts, 1):
		path = os.path.join(path, part)
		try:
			if not stat.S_ISDIR(os.lstat(path).st_mode):
				return False
		except FileNotFoundError:
			if missing_ok:
				return True
			if not make:
				return False
			try:
				# its parent was found or made a real folder just before
				os.mkdir(path)
				if made is not None:
					made.append('/'.join(parts[:depth]))
			except FileExistsError:
				if not os.path.isdir(path) or os.path.islink(path):
					return False
			except OSError:
				return False
		except OSError:
			if strict:
				raise
			return False
	return True

def file_in_place_of_folder(version_path:str, rel:str):
	'''
	The rel (ending with /) of the first folder above rel in version_path that is a file or another entry that is no
	folder and no link, as a file made where a folder was leaves it; None when the folders above are real, or the first
	one that is not is a link, missing or cannot be looked at.

	Examples:
		>>> import tempfile
		>>> version = tempfile.mkdtemp()
		>>> os.makedirs(os.path.join(version, 'd'))
		>>> open(os.path.join(version, 'd', 'f'), 'w').close()
		>>> os.symlink('d', os.path.join(version, 'link'))
		>>> [file_in_place_of_folder(version, rel) for rel in ('d/f/x', 'd/f/sub/', 'd/x', 'link/f/x', 'gone/x')]
		['d/f/', 'd/f/', None, None, None]
		>>> import shutil; shutil.rmtree(version)
	'''
	parts = rel.rstrip('/').split('/')[:-1]
	for depth in range(1, len(parts) + 1):
		try:
			mode = os.lstat(os.path.join(version_path, *parts[:depth])).st_mode
		except OSError:
			return None
		if stat.S_ISLNK(mode):
			return None
		if not stat.S_ISDIR(mode):
			return '/'.join(parts[:depth]) + '/'
	return None

def make_real_folder(path:str) -> bool:
	'''
	Make path, in a real folder of a version being written (real_folders_to()), a real folder: an entry of another kind
	there is removed first, a link as a link, never followed. False, with an error line, when that cannot be done.
	'''
	try:
		try:
			if stat.S_ISDIR(os.lstat(path).st_mode):
				return True
			os.remove(path)
		except FileNotFoundError:
			pass
		os.mkdir(path)
		return True
	except OSError as e:
		backuperTeeLogToTl(path=path,error=True,message=f'Cannot make the folder {path}: {e}')
		return False

def replace_entry(temp_path:str, dest_path:str):
	'''Put temp_path in dest_path's place. A real folder there is removed first, as is anything a folder cannot be renamed over.'''
	if os.path.isdir(dest_path) and not os.path.islink(dest_path):
		shutil.rmtree(dest_path)
	elif os.path.isdir(temp_path) and not os.path.islink(temp_path) and os.path.lexists(dest_path):
		os.remove(dest_path)
	os.replace(temp_path, dest_path)

def source_readable(path:str) -> bool:
	'''
	Whether path can be read: it can be looked up and, for a regular file, opened.

	Examples:
		>>> with tempfile.TemporaryDirectory() as folder:
		...     open(os.path.join(folder, 'a.txt'), 'w').close()
		...     print(source_readable(os.path.join(folder, 'a.txt')), source_readable(os.path.join(folder, 'gone.txt')))
		True False
	'''
	try:
		if stat.S_ISREG(os.lstat(path).st_mode):
			os.close(os.open(path, os.O_RDONLY | os.O_NONBLOCK))
	except OSError:
		return False
	return True

def entries_all_drop_out(backup_entries:dict, monitor_path:str, newest_path:str, job_vault:str, pool_guard:'PoolGuard', job_name:str, reported:set, manifest:'VaultManifest', only_sync_attributes:bool) -> bool:
	'''
	Whether every entry of backup_entries, a batch with no tree to roll forward, would drop out of its version: the replay
	would leave the version as it holds it, so the batch is compared as one with none (do_backup()). In three passes,
	cheapest first, stopping at the first entry that would change the version (False):
	1. the replay's length rule (vault_path_too_long(), in the version after the one the batch writes, two numbers after
	   newest_path, and for a delete, a move's source's among them, in the one it writes, one number after, where its removal
	   reaches the entry now; and a pool's surplus: length_rule_bytes()), with no syscall for an entry (on a pool one realpath of
	   the vault for each of the two counts; a move asks the manifest
	   once, tracks(), and a source past the limit whose target is gone one lstat), on the entries the replay takes: what a folder create above an entry copies
	   is pruned as the replay prunes it (prune_entries_covered_by_dir_creates()), so a folder left out is one line, not one
	   for each entry below it. An entry the rule leaves out whole drops out, as nothing is written for it: a create, a modify
	   or an attrib whose path, or its copy's temporary path when it is no folder, passes the limit (a file's attrib under
	   only_sync_attributes by its own path alone, as the replay may sync it in place: one it copies instead and leaves out for
	   its temporary path makes a version that changes nothing, with its line); a delete whose own path does, which the
	   version keeps; and a move whose source's own path does and whose target's copy would, or whose target is gone (an lstat
	   that fails otherwise is its UNREADABLE line), replayed as the delete of its source and the copy to its target. A delete
	   or a move the rule leaves in changes the version (an untracked
	   delete has gone already, drop_untracked_deletes()), but for a move whose source the manifest does not track: the replay
	   renames nothing then, and copies the target, so it is the create of its target, taken as one below;
	2. every other entry (a create, a modify or an attrib, of a folder too) has its monitored path looked at, one lstat: a
	   folder changes it, as does a regular file that opens and reads, and an entry of another kind (a FIFO, a socket, a
	   device, which cp -a copies as itself). A regular file is opened once, non-blocking, and read through that handle: its
	   last HASH_SIZE bytes (64 KiB), the tail the comparison reads ( hash_file() ), which the copy then reads from the page
	   cache; one its handle shows of another kind (put there since the lstat) changes it unread, as does one whose open
	   answers ENXIO (a socket put there since) or ELOOP (a link put there since, which the open does not follow). A regular
	   file that does not open, or whose read fails (a bad sector under its tail, an EIO of a network filesystem), drops out, as its copy keeps
	   the last copy (an attrib too, under Only Sync Attributes: its record cannot vouch, as its tail cannot be read, so the
	   replay copies it); so does a path that cannot be looked at, and a path gone, which the replay passes over. Two things
	   keep an entry in the batch though its file does not open, or before its link is probed: an open that fails at once with
	   EWOULDBLOCK (BlockingIOError), as when another process holds a write lease on the file (an NFS server's delegation,
	   Samba's oplocks), which the O_NONBLOCK open of the check cannot wait for but the blocking cp of the copy does, and
	   the copy then backs it up; and a parent folder that newest_path does not hold as a real folder (one lstat of it,
	   once per parent): the replay's rows are the newest tree's (the attempt's first batch listed a manifest that does not
	   describe it, as a lost one, from the tree), so a parent with no row is one the tree lacks, and copy_path()'s untracked_folder_above() then copies that
	   folder whole. It comes from a folder's copy walk that cannot list a subfolder (EIO, say), which leaves that
	   subfolder's own folders out of the version, with no rows. An attrib entry asks it before its own lstat, as the
	   replay's attrib branch copies the folder before it looks at the entry: one that is gone or cannot be looked at counts
	   as a change there, where a create or a modify of a gone path drops out (copy_path() returns at its lexists check first);
	3. only when every entry is still in doubt, each symlink: it changes the version when newest_path, the newest version
	   (the tree before the hand-over), holds an entry at its place, as leaving the link out removes that entry, and otherwise
	   unless the vault refuses its text (link_refused_by_vault()). On a pool (pool_guard.covers(job_vault)) a symlink always
	   counts as a change and is never probed, as on 0.55.4: the probe sits in staging, on the branch staging is on, and a pool
	   of mixed filesystems may copy the link onto another disk, which refuses a text the probe's disk takes, or takes one it
	   refuses.
	When none would (True), each entry has been logged as the copy or the replay would log it: UNREADABLE and NOT BACKED UP
	once per batch through reported, and the replay's own line for a path gone. A file that turns unreadable or goes between
	this check and its copy still makes a version that changes nothing (a known limitation), as does one whose read fails
	only before its last 64 KiB, which the check does not read (a known limitation).
	'''
	# the lines the drop-outs get, written once every entry is known to drop out
	lines = []
	# what is written is measured in the version after the one the batch writes, and a delete in the one it writes, as the replay
	# measures them ( do_reverb_backup()'s version_bytes and kept_bytes )
	version_bytes = length_rule_bytes(newest_path, pool_guard, job_vault, after=2)
	kept_bytes = length_rule_bytes(newest_path, pool_guard, job_vault, after=1)
	rest = []
	for key, values in prune_entries_covered_by_dir_creates(backup_entries).items():
		path = key.rstrip('/')
		rel = os.path.relpath(path, monitor_path)
		copied = not key.endswith('/')
		if values.event == 'move':
			source = values.source_path.rstrip('/')
			source_rel = os.path.relpath(source, monitor_path)
			if manifest.tracks(source_rel):
				if vault_path_too_long(kept_bytes, source_rel, False):
					# the replay keeps the source ( its removal by path would fail ) and copies the target, unless that is left out or gone.
					# a source it can remove changes the version, renamed or not
					if vault_path_too_long(version_bytes, rel, copied):
						lines += [('kept', source, None), ('too long', path, None)]
						continue
					try:
						os.lstat(path)
					except (FileNotFoundError, NotADirectoryError):
						# the target went since the batch was taken: nothing is copied, so the version is as it was
						lines.append(('kept', source, None))
						continue
					except OSError as e:
						# no absence: the target cannot be looked at, so its copy fails and leaves it out of the version, with its line
						lines += [('kept', source, None), ('unreadable', path, e)]
						continue
				return False
			# nothing of the source is in the version to rename: the replay copies the target
			values = BackupEntryValues(values.iso_time, 'create', None)
		if values.event == 'delete':
			if not vault_path_too_long(kept_bytes, rel, False):
				return False
			lines.append(('kept', path, None))
			continue
		if vault_path_too_long(version_bytes, rel, copied and not (values.event == 'attrib' and only_sync_attributes)):
			lines.append(('too long', path, None))
			continue
		rest.append((key, values))
	# whether copy_path() would copy a folder whole for the entry at path: its parent is no real folder in newest_path, so the replay
	# has no row of it ( untracked_folder_above() ). the parents found real are kept, as an entry's siblings share the lstat
	real_parents = set()
	def under_untracked_folder(path):
		parts = os.path.relpath(path, monitor_path).split('/')[:-1]
		if not parts:
			return False
		parent = os.path.join(newest_path, *parts)
		if parent in real_parents:
			return False
		try:
			real = stat.S_ISDIR(os.lstat(parent).st_mode)
		except OSError:
			# the tree shows no folder there, so no row of one: the copy makes the folder
			return True
		if real:
			real_parents.add(parent)
		return not real
	links = []
	for key, values in rest:
		path = key.rstrip('/')
		if values.event == 'attrib' and under_untracked_folder(path):
			return False
		try:
			mode = os.lstat(path).st_mode
		except (FileNotFoundError, NotADirectoryError):
			lines.append(('gone', path, None))
			continue
		except OSError as e:
			lines.append(('unreadable', path, e))
			continue
		if stat.S_ISLNK(mode):
			if pool_guard.covers(job_vault) or under_untracked_folder(path):
				return False
			links.append(path)
			continue
		if not stat.S_ISREG(mode):
			return False
		try:
			# a link put at the file's place since the lstat is not followed (ELOOP): what it leads to is read by nothing here
			fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW)
		except (FileNotFoundError, NotADirectoryError):
			# gone between the lstat and the open
			lines.append(('gone', path, None))
			continue
		except BlockingIOError:
			# another process's lease on the file: the copy's blocking open waits for the break and reads it
			return False
		except OSError as e:
			if e.errno in (errno.ENXIO, errno.ELOOP):
				# a socket put at the file's place since the lstat (a FIFO opens, a socket answers ENXIO), or a link (ELOOP): an entry
				# of another kind, a change as the lstat pass counts one, which cp -a copies as itself, not an unreadable file
				return False
			if under_untracked_folder(path):
				return False
			lines.append(('unreadable', path, e))
			continue
		try:
			st = os.fstat(fd)
			if not stat.S_ISREG(st.st_mode):
				# another kind put there since the lstat (a FIFO, whose read would fail): a change, as the lstat pass counts one
				return False
			# the bytes the comparison's tail check reads ( hash_file() ), which the copy then reads from the page cache
			os.pread(fd, HASH_SIZE, max(st.st_size - HASH_SIZE, 0))
		except OSError as e:
			if under_untracked_folder(path):
				return False
			lines.append(('unreadable', path, e))
			continue
		finally:
			os.close(fd)
		return False
	for path in links:
		rel = os.path.relpath(path, monitor_path)
		if os.path.lexists(os.path.join(newest_path, rel)):
			return False
		try:
			text = os.readlink(path)
		except (FileNotFoundError, NotADirectoryError):
			lines.append(('gone', path, None))
			continue
		except OSError:
			return False
		if not link_refused_by_vault(text, job_vault):
			return False
		lines.append(('refused', path, None))
	for kind, path, error in lines:
		if kind == 'too long':
			try:
				os.lstat(path)
			except (FileNotFoundError, NotADirectoryError):
				# gone since the batch was taken: the replay says so, and has nothing to leave out
				kind = 'gone'
			except OSError:
				# no absence: it is left out of the version, as its line says
				pass
		if kind == 'gone':
			backuperTeeLogToTl(path=monitor_path,warning=True,message=f'Not tracking {os.path.relpath(path, monitor_path)}: source no longer exists')
			continue
		if kind in ('kept', 'too long'):
			report_path_too_long(job_name, path, reported, kind == 'kept')
			continue
		if path in reported:
			continue
		reported.add(path)
		if kind == 'unreadable':
			held = os.path.join(newest_path, os.path.relpath(path, monitor_path))
			job_log(job_name, f'UNREADABLE: {path}: {error}; {unreadable_end(held, held)}')
		else:
			job_log(job_name, f'NOT BACKED UP: {path}: a symlink whose text or path is longer than the vault\'s filesystem takes; left out of this version')
	return True

def link_refused_by_vault(text:str, job_vault:str) -> bool:
	'''
	Whether the vault's filesystem refuses a symlink of text as too long (ENAMETOOLONG), asked of it by doing: a link of text
	made in the job vault's staging folder (made when it is not there) and unlinked at once. For a vault on one filesystem
	only, not a pool's (entries_all_drop_out() leaves a link on a pool alone). Any other error is False, as would a copy of it
	be tried, which says what it is; a probe a cut leaves behind is a leftover of staging, which the scan empties.
	'''
	staging = staging_path(job_vault)
	probe = os.path.join(staging, f'.link-probe-{uuid.uuid4().hex}')
	try:
		os.makedirs(staging, exist_ok=True)
		os.symlink(text, probe)
	except OSError as e:
		return e.errno == errno.ENAMETOOLONG
	with contextlib.suppress(OSError):
		os.unlink(probe)
	return False

def copy_command(source_path:str, dest_path:str) -> list:
	'''
	The cp command copying source_path to dest_path, run with the C locale so it reports in the words finish_copies() reads.

	Examples:
		>>> copy_command('/m/a', '/v/.t.reverberator-partial')
		['env', 'LC_ALL=C', 'cp', '-af', '--reflink=auto', '--sparse=always', '/m/a', '/v/.t.reverberator-partial']
	'''
	return ['env', 'LC_ALL=C', 'cp', '-af', '--reflink=auto', '--sparse=always', source_path, dest_path]

def cp_af_copy_path(source_path:str,dest_path:str,mcae:multiCMD.AsyncExecutor = ...,pending:list = None):
	'''
	Copy source_path to dest_path with cp -a, written under partial_copy_path(dest_path): dest_path stays as it is until
	the copy succeeded, so a failed copy never loses what the version held there.

	Without mcae the copy runs now, takes dest_path's place (TreeWriter.place(), on dest_path's folder) when it succeeded, and its exit code is returned. On mcae it is queued, appended to pending as a
	PendingCopy and its task returned; finish_copies() puts it in place. Returns False when nothing is copied. A version's
	replay comes through TreeWriter.copy(), which has made dest_path's folders; only V0 and a restore can find them missing.
	'''
	global DEBUG
	if mcae is not ... and pending is None:
		raise ValueError(f'copying {source_path} on an executor needs a pending list to finish the copy from')
	if not os.path.lexists(source_path):
		# the source vanished between its event and this copy, which short lived
		# files such as git's index.stash.<pid> do routinely. dest is left alone:
		# an inherited link there still references the previous version's copy,
		# and dropping it would lose that reference for nothing.
		backuperTeeLogToTl(path=source_path,error=True,message=f'Not copying {source_path} to {dest_path}: source no longer exists')
		return False
	if os.path.lexists(dest_path):
		if dest_path == '/':
			backuperTeeLogToTl(path=source_path,error=True,message='Cannot copy as root directory')
			return False
		# a symlink there is replaced, never followed: realpath follows the link (e.g.
		# .venv/bin/python3.13 -> python3 -> /usr/bin/python3), so dest and source
		# can resolve to the same path and falsely trip the subpath guard.
		if not os.path.islink(dest_path) and is_subpath(dest_path,source_path):
			backuperTeeLogToTl(path=source_path,error=True,message=f'Cannot copy {source_path} to {dest_path} as it is a subpath of the source')
			return False
	dest_parent = os.path.dirname(dest_path)
	if dest_parent and not os.path.isdir(dest_parent):
		os.makedirs(dest_parent, exist_ok=True)
	temp_path = partial_copy_path(dest_path)
	while os.path.lexists(temp_path):
		# only this copy ever removes or renames its partial file, so it never takes over a path already there
		temp_path = partial_copy_path(dest_path)
	command = copy_command(source_path,temp_path)
	if mcae is not ...:
		task = mcae.run_command(command)
		pending.append(PendingCopy(task, source_path, temp_path, dest_path))
		return task
	writer = TreeWriter(os.path.dirname(dest_path))
	try:
		returncode = multiCMD.run_command(command,quiet=True,return_code_only=True,wait_for_return=True)
		if returncode == 0:
			writer.place(temp_path, os.path.relpath(dest_path, writer.tree))
	finally:
		# gone once it took dest_path's place; a failed or interrupted copy leaves no partial file
		writer.discard_temp(temp_path)
	return returncode

def discard_copies(pending:list, version_path:str = None, writer:'TreeWriter' = None):
	'''
	Remove the partial files of the copies in pending, which will not be finished, and empty it. With version_path, the
	version they were made in, one whose folder there is no longer a real folder is left alone: it went with the folder
	it was made in, and removing it would reach through a link (real_folders_to()). writer is the version's TreeWriter,
	by default one on version_path.
	'''
	if writer is None:
		writer = TreeWriter(version_path)
	for copy in pending:
		if version_path is not None and not real_folders_to(version_path, os.path.relpath(copy.temp_path, version_path), missing_ok=True):
			continue
		try:
			writer.discard_temp(copy.temp_path)
		except OSError as e:
			backuperTeeLogToTl(path=copy.temp_path,error=True,message=f'Failed to remove the partial copy {copy.temp_path}: {e}')
	pending.clear()

def cp_message(line:str) -> str:
	'''
	What cp itself says in a line, before the first quoted path ( cp: <message> '<path>'... ), where no file name can put words.

	Examples:
		>>> cp_message("cp: preserving times for '/v/failed to preserve ownership/x': Operation not permitted")
		'cp: preserving times for '
	'''
	return re.split('[\'"]', line, maxsplit=1)[0]

def cp_error(line:str) -> str:
	'''
	What cp says in a line after the last quoted path ( ...'<path>': <error> ), where no file name can put words either.

	Examples:
		>>> cp_error("cp: error reading '/m/No such file or directory': Input/output error")
		': Input/output error'
	'''
	return re.split('[\'"]', line)[-1]

def copy_metadata_failure(line:str, temp_name:str) -> bool:
	'''
	Whether a line cp wrote only says some metadata of the copy written to the partial file named temp_name (a base
	name) could not be kept: it names that file, and cp's message says so.

	Examples:
		>>> name = '.0f.reverberator-partial'
		>>> copy_metadata_failure(f"cp: failed to preserve ownership for '/v/{name}': Operation not permitted", name)
		True
		>>> copy_metadata_failure(f"cp: error writing '/v/failed to preserve ownership/{name}': No space left on device", name)
		False
	'''
	return temp_name in line and any(phrase in cp_message(line) for phrase in COPY_METADATA_FAILURES)

def cp_shown_prefix(path:str) -> str:
	'''
	The start of path that cp prints as it is under the C locale, which escapes bytes that are not printable ASCII and
	quotes some characters.

	Examples:
		>>> cp_shown_prefix('/m/a b.txt'), cp_shown_prefix('/m/café'), cp_shown_prefix("/m/a'b")
		('/m/a b.txt', '/m/caf', '/m/a')
	'''
	for index, char in enumerate(path):
		if not ' ' <= char <= '~' or char in '\'"\\$`':
			return path[:index]
	return path

def copy_failure_side(source_path:str, temp_path:str, lines:list) -> str:
	'''
	Where a failed copy of source_path into temp_path failed, from the lines cp wrote: 'vanished' when the source is
	gone (or was replaced under the copy), 'source' when it could not be read, and 'vault' when writing the copy failed.
	cp names the path it failed on, and only what no file name can forge counts: a line naming this copy's own partial
	file is the vault's, whether or not the source is still there; any other naming the source (or what is under it, as
	far as cp prints it unescaped) is the source's, and gone when cp's error after the path says so. Without such a line
	the source is tried, and what cannot be told apart is the vault's.

	Examples:
		>>> temp = '/v/.0f.reverberator-partial'
		>>> copy_failure_side('/', temp, [f"cp: cannot create regular file '{temp}': No such file or directory"])
		'vault'
		>>> copy_failure_side('/', temp, ["cp: error reading '/': Input/output error"])
		'source'
		>>> copy_failure_side('/', temp, ["cp: cannot stat '/': No such file or directory"]), copy_failure_side('/nowhere/gone', temp, [])
		('vanished', 'vanished')
		>>> copy_failure_side('/nowhere/gone', temp, [f"cp: error writing '{temp}': No space left on device"])
		'vault'
	'''
	vault = source = vanished = False
	temp_name = os.path.basename(temp_path)
	shown_source = cp_shown_prefix(source_path)
	for line in lines:
		if copy_metadata_failure(line, temp_name):
			continue
		if temp_name in line:
			vault = True
		elif shown_source and shown_source in line:
			error = cp_error(line)
			if os.strerror(errno.ENOENT) in error or COPY_SOURCE_REPLACED in error:
				vanished = True
			else:
				source = True
	if vault:
		return 'vault'
	if not os.path.lexists(source_path):
		return 'vanished'
	if source:
		return 'source'
	if vanished:
		return 'vanished'
	return 'vault' if source_readable(source_path) else 'source'

def copy_path_too_long(temp_path:str, lines:list) -> bool:
	'''
	Whether the lines cp wrote for a failed copy into temp_path say the filesystem written into refuses its path (or
	text) as too long: one names this copy's own partial file and ends, after the last quoted path, with ENAMETOOLONG's
	message (cp runs with the C locale).

	Examples:
		>>> temp = '/v/.0f.reverberator-partial'
		>>> line = f"cp: cannot create regular file '{temp}': File name too long"
		>>> copy_path_too_long(temp, [line]), copy_path_too_long(temp, ["cp: cannot stat '/x': File name too long"])
		(True, False)
	'''
	temp_name = os.path.basename(temp_path)
	return any(temp_name in line and cp_error(line).endswith(os.strerror(errno.ENAMETOOLONG)) for line in lines)

def link_too_long(source_path:str, temp_path:str, lines:list) -> bool:
	'''
	Whether a failed copy of source_path into temp_path is a symlink the filesystem written into refuses as too long, its
	text or its path (on XFS a link text of 1,024 bytes and up), from the lines cp wrote (copy_path_too_long()) and lstat,
	which shows source_path a symlink. No run again can copy such a link there. A regular file with a path too long is not
	one: for a backup that is the vault's failure, a restore's own (finish_restore_copies()) is one no run again fixes too.

	Examples:
		>>> temp = '/v/.0f.reverberator-partial'
		>>> line = f"cp: cannot create symbolic link '{temp}': File name too long"
		>>> link_too_long('/', temp, [line]), link_too_long('/', temp, ["cp: cannot stat '/x': File name too long"])
		(False, False)
	'''
	if not copy_path_too_long(temp_path, lines):
		return False
	try:
		return stat.S_ISLNK(os.lstat(source_path).st_mode)
	except OSError:
		return False

def finish_copies(pending:list, manifest:'VaultManifest', version_path:str, job_name:str, reported:set = None, unsynced:list = None, writer:'TreeWriter' = None) -> list:
	'''
	Put the copies of pending in place once the executor has finished them, and empty pending.

	A copy that succeeded takes its destination's place, as does one for which cp only reported metadata of its partial
	file it could not keep (a warning says so): a failed read or write of the contents gets a line of its own. One that
	failed leaves the destination as it was, keeping the last backed-up copy, when its source failed: silently when the
	source is gone, with an UNREADABLE line (once per backup, with reported; unreadable_end() says what stays) when it could not be read. A destination holding nothing then stops being tracked in manifest, whose paths
	are relative to version_path. The source of a copy put in place without all of its metadata is appended to unsynced,
	when given, as copy_file_meta() appends to failed. Each copy put in place is recorded in manifest as held by version_path, in the
	transaction committing that version, and returned (as its path relative to version_path). When writing into the
	vault is what failed, JobFailure is raised once every copy is dealt with, except for a symlink whose text or path the
	vault's filesystem refuses as too long (link_too_long()): it is left out of the version, as a delete leaves an entry
	out (TreeWriter.remove_now(), so the previous version keeps what it held there), its row goes, and a line says so
	(once per backup, with reported). writer is the version's TreeWriter, by default one on version_path.
	'''
	if writer is None:
		writer = TreeWriter(version_path)
	failure = None
	done = 0
	copied = []
	try:
		for copy in pending:
			lines = [line.strip() for line in copy.task.stderr if line.strip()]
			error = '; '.join(lines)
			succeeded = copy.task.returncode == 0
			temp_name = os.path.basename(copy.temp_path)
			if not succeeded and lines and all(copy_metadata_failure(line, temp_name) for line in lines) and os.path.lexists(copy.temp_path):
				backuperTeeLogToTl(path=copy.source_path,warning=True,message=f'Copied {copy.source_path} to {copy.dest_path} without all of its metadata: {error}')
				succeeded = True
				if unsynced is not None:
					unsynced.append(copy.source_path)
			if succeeded and not real_folders_to(version_path, os.path.relpath(copy.dest_path, version_path), missing_ok=True):
				# a folder above it is now a link or a file in the version: the copy is not put in place through it, and its
				# partial file is left alone, as removing it would reach through the link too. it went with the folder it was
				# made in ( a missing one took it along, and fails the copy as before )
				manifest.discard(os.path.relpath(copy.dest_path, version_path))
				backuperTeeLogToTl(path=copy.source_path,error=True,message=f'Not putting the copy of {copy.source_path} in place at {copy.dest_path}: a folder above it in the version is not a real folder; not tracking it')
			elif succeeded:
				writer.place(copy.temp_path, os.path.relpath(copy.dest_path, version_path))
				copied.append(os.path.relpath(copy.dest_path, version_path))
			else:
				if real_folders_to(version_path, os.path.relpath(copy.temp_path, version_path), missing_ok=True):
					# a partial file that cannot be removed would be committed with the version
					writer.discard_temp(copy.temp_path)
				else:
					# it went with the folder it was made in, which a link or a file has replaced: removing it would reach through
					backuperTeeLogToTl(path=copy.source_path,message=f'Leaving the partial copy {copy.temp_path}: a folder above it in the version is not a real folder')
				if link_too_long(copy.source_path, copy.temp_path, lines):
					rel = os.path.relpath(copy.dest_path, version_path)
					try:
						if os.path.lexists(copy.dest_path) and real_folders_to(version_path, rel, missing_ok=True):
							# what the tree held there is the version before's: recorded there, and gone from this one
							writer.remove_now(rel)
					except OSError as e:
						if failure is None:
							failure = JobFailure(f'removing {copy.dest_path} from the version failed: {e}')
					manifest.discard(rel)
					if reported is None or copy.source_path not in reported:
						if reported is not None:
							reported.add(copy.source_path)
						job_log(job_name, f'NOT BACKED UP: {copy.source_path}: a symlink whose text or path is longer than the vault\'s filesystem takes; left out of this version')
					done += 1
					continue
				side = copy_failure_side(copy.source_path, copy.temp_path, lines)
				if side == 'vault':
					if failure is None:
						cause = error or f'cp exited with {copy.task.returncode}'
						failure = JobFailure(f'copying {copy.source_path} into the vault failed: {cause}')
				else:
					if side == 'vanished':
						backuperTeeLogToTl(path=copy.source_path,debug=True,message=f'Not copying {copy.source_path}: it no longer exists; keeping its last backed-up copy')
					elif reported is None or copy.source_path not in reported:
						if reported is not None:
							reported.add(copy.source_path)
						rel = os.path.relpath(copy.dest_path, version_path)
						job_log(job_name, f'UNREADABLE: {copy.source_path}: {error or "copy failed"}; {unreadable_end(copy.dest_path, None if writer.previous is None else writer.kept_path(rel))}')
					if not os.path.lexists(copy.dest_path):
						manifest.discard(os.path.relpath(copy.dest_path, version_path))
			done += 1
		if copied:
			manifest.copies_unsynced = True
	finally:
		# an error above leaves no partial file of the copies it did not reach
		rest = pending[done:]
		pending.clear()
		discard_copies(rest, version_path, writer)
	if failure is not None:
		raise failure
	return copied

def rm_cause(task) -> str:
	'''Why the finished rm task failed: its first stderr line, else that it did not run or its exit code.'''
	lines = [line.strip() for line in task.stderr if line.strip()]
	if lines:
		# an rm -rf failing on many entries says so for each: the first is the cause shown
		return lines[0] + (f' (and {len(lines) - 1} more)' if len(lines) > 1 else '')
	if task.returncode is None:
		return 'rm did not run'
	return f'rm exited with {task.returncode}'

def failed_removal(removals:list) -> 'str | None':
	'''
	The reason of the first rm of removals, a list of (task, path) pairs of finished tasks, that failed while something
	is still at its path; None when there is none. A failed rm whose entry is gone is no failure. Empties removals.
	'''
	reason = None
	for task, path in removals:
		if reason is None and task.returncode != 0 and os.path.lexists(path):
			reason = f'removing {path} from the version failed: {rm_cause(task)}'
	removals.clear()
	return reason

def stop_copies(mcae:multiCMD.AsyncExecutor, pending:list, version_path:str, discard:bool = True):
	'''
	Stop what still runs on mcae, then discard the copies of pending, which will not be finished.

	Running commands are killed and waited for, as a retry removes the uncommitted version_path they write into: for
	COPY_STOP_WAIT_SECONDS at most, COPY_STOP_GRACE_SECONDS once the daemon is stopping. The ones still running then are
	named in an error line and left to finish on their own.
	With discard False, pending is only emptied: for a version_path that is never committed now, whose partial files go
	with it when it is removed.
	'''
	mcae.stop(timeout=0)
	deadline = time.monotonic() + COPY_STOP_WAIT_SECONDS
	while mcae.runningThreads:
		if not GREEN_LIGHT.is_set():
			deadline = min(deadline, time.monotonic() + COPY_STOP_GRACE_SECONDS)
		wait = min(POLL_WAIT_SECONDS, deadline - time.monotonic())
		if wait <= 0:
			break
		mcae.wait(timeout=wait)
	if mcae.runningThreads:
		running = [' '.join(task.command) for task in mcae.tasks if task.is_alive()]
		shown = '; '.join(running[:10]) + (f'; and {len(running) - 10} more' if len(running) > 10 else '')
		backuperTeeLogToTl(path=version_path,error=True,message=f'{len(running)} stopped commands still running after {COPY_STOP_WAIT_SECONDS}s, no longer waiting for them: {shown}')
	if discard:
		discard_copies(pending, version_path)
	else:
		pending.clear()

# threads replacing a 0.54 prune's links and removing its top folders: on a single f2fs SSD (170K files) 2 was the lightest of the fast counts
# goes with the 0.54 reader
REFERENCED_COPY_THREADS = 2
# entries a thread takes at once, and the chunks queued ahead of the one handled
# goes with the 0.54 reader
REFERENCED_COPY_CHUNK = 64
# goes with the 0.54 reader
REFERENCED_COPY_WINDOW = 32

# goes with the 0.54 reader
def in_row_order(pool:ThreadPoolExecutor, rows, work, handled, stop:threading.Event, check = None, alone = None) -> None:
	'''
	work(row) for each of rows on pool, REFERENCED_COPY_CHUNK rows a task, and handled(row, outcome) for each on the
	calling thread in row order, at most REFERENCED_COPY_WINDOW chunks ahead of it; check(), when given, after each
	row's work, on the thread that did it. A row alone(row) is true for, asked as it is taken from rows, is worked on the
	calling thread once every row before it is handled. What work or check raises sets stop, which ends every chunk at
	its next row, and is raised once the rows before it are handled. The caller sets stop and shuts pool down once done,
	so no chunk is left running when this raises. With no pool (one thread), each row is worked and handled in turn on
	the calling thread.
	'''
	if pool is None:
		for row in rows:
			handled(row, work(row))
			if check is not None:
				check()
		return
	def run(chunk:list) -> tuple:
		# on a thread: (the outcome of each row run, what stopped it or None)
		outcomes = []
		try:
			for row in chunk:
				if stop.is_set():
					break
				outcomes.append(work(row))
				if check is not None:
					check()
		except BaseException as e:
			stop.set()
			return outcomes, e
		return outcomes, None
	queue = deque()
	def handle(keep:int):
		while len(queue) > keep:
			chunk, future = queue.popleft()
			outcomes, raised = future.result()
			for row, outcome in zip(chunk, outcomes):
				handled(row, outcome)
			if raised is not None:
				raise raised
	def submit(chunk:list):
		queue.append((chunk, pool.submit(run, chunk)))
	chunk = []
	for row in rows:
		if alone is not None and alone(row):
			# everything before it is done first
			if chunk:
				submit(chunk)
				chunk = []
			handle(0)
			handled(row, work(row))
			if check is not None:
				check()
			continue
		chunk.append(row)
		if len(chunk) >= REFERENCED_COPY_CHUNK:
			submit(chunk)
			chunk = []
			handle(REFERENCED_COPY_WINDOW)
	if chunk:
		submit(chunk)
	handle(0)

def entry_metadata(path:str) -> tuple:
	'''
	What copy_file_meta() copies of the entry at path, by lstat, never followed: ('link', uid, gid, mtime_ns) for a
	symlink, else (st_mode, uid, gid, mtime_ns, its extended attributes as sorted (name, value) pairs), so two entries
	with equal ones need no copy between them. A filesystem without extended attributes has none. Raises OSError.

	Examples:
		>>> import tempfile
		>>> with tempfile.TemporaryDirectory() as folder:
		...     open(os.path.join(folder, 'a'), 'w').close()
		...     os.symlink('a', os.path.join(folder, 'l'))
		...     entry_metadata(os.path.join(folder, 'l'))[0], entry_metadata(os.path.join(folder, 'a'))[0] == os.lstat(os.path.join(folder, 'a')).st_mode
		('link', True)
	'''
	path = path.rstrip('/') or path
	st = os.lstat(path)
	if stat.S_ISLNK(st.st_mode):
		return ('link', st.st_uid, st.st_gid, st.st_mtime_ns)
	return (st.st_mode, st.st_uid, st.st_gid, st.st_mtime_ns,
		tuple(sorted((name, os.getxattr(path, name, follow_symlinks=False)) for name in xattr_names(path))))

def xattr_names(path:str) -> list:
	'''
	The names of the extended attributes of path itself, never followed. A filesystem without them (ENOTSUP, or ENOSYS as
	mergerfs with xattr=nosys gives) has none. Raises OSError.
	'''
	try:
		return os.listxattr(path, follow_symlinks=False)
	except OSError as e:
		if e.errno not in (errno.ENOTSUP, errno.ENOSYS):
			raise
		return []

def drop_xattrs_missing_from(source:str, dest:str):
	'''
	Remove from dest, never followed, the extended attributes source lacks: copystat() only sets those source has, so
	without this an attribute removed from the monitored entry (setfattr -x, or an ACL by setfacl -b, which is
	system.posix_acl_access) would stay on the vault's entry and come back on a restore. Every namespace is treated as
	copystat() treats it, security.* and system.* too, and one this filesystem or user cannot remove is left as
	copystat() leaves one it cannot set. A source whose filesystem keeps none (ENOTSUP, ENOSYS: a mergerfs pool switched
	to xattr=nosys) says nothing of which it lacks, so dest keeps them all, as copystat() leaves them. Raises OSError
	otherwise.
	'''
	names = xattr_names(dest)
	if not names:
		return
	try:
		kept = set(os.listxattr(source, follow_symlinks=False))
	except OSError as e:
		if e.errno in (errno.ENOTSUP, errno.ENOSYS):
			return
		raise
	for name in names:
		if name in kept:
			continue
		try:
			os.removexattr(dest, name, follow_symlinks=False)
		except OSError as e:
			if e.errno not in (errno.EPERM, errno.ENOTSUP, errno.ENODATA, errno.EINVAL, errno.EACCES):
				raise

def copy_new_folder_meta(source_folder:str, backup_folder_path:str, st, failed:list = None) -> bool:
	'''
	copy_file_meta() of the folder source_folder onto the folder backup_folder_path of a version being written, st being
	source_folder's lstat (False or None when there is none): its owner, mode and times by a
	request each, from st, when neither has extended attributes (a filesystem that keeps none has none: xattr_names()),
	as copy_file_meta() would set them. Each request is made on backup_folder_path itself, never followed: a link
	there (the precondition is a real folder) fails the mode's, and copy_file_meta() then gives the link only its
	owner and times. The folders above it are the callers' to keep real: a new version's folders (the complete copy
	makes them), or folders WrittenFolders.settle() looked at. Anything else (attributes on either
	side, ACLs among them, a folder that cannot be listed, a request that fails, no st) goes to copy_file_meta() from
	the start, which writes its own lines and appends to failed as ever.
	'''
	if st and os.name == 'posix':
		try:
			if not xattr_names(source_folder) and not xattr_names(backup_folder_path):
				os.chown(backup_folder_path, st.st_uid, st.st_gid, follow_symlinks=False)
				# Linux sets no mode on a link: one there raises NotImplementedError ( EOPNOTSUPP )
				os.chmod(backup_folder_path, stat.S_IMODE(st.st_mode), follow_symlinks=False)
				os.utime(backup_folder_path, ns=(st.st_atime_ns, st.st_mtime_ns), follow_symlinks=False)
				return True
		except (OSError, NotImplementedError):
			pass
	return copy_file_meta(source_folder, backup_folder_path, failed)

def copy_file_meta(source_file:str,backup_file_path:str,failed:list = None):
	'''
	Copy source_file's mode, times, owner and extended attributes onto backup_file_path, which keeps none source_file
	lacks (drop_xattrs_missing_from()). A symlink at backup_file_path is never followed, even named with a trailing / as
	a folder's rel is: it gets only its own owner and times, from source_file's own (by lstat), as a link has no mode or
	extended attributes of its own here. A symlink source_file onto anything else is refused, with an error line: what
	it leads to is another entry, whose metadata is not its own. Returns whether it worked; an error line says why not.
	source_file is appended to failed, when given, when an error may have left backup_file_path without its extended
	attributes: a comparison by the times reads them again only of an entry changed since ( VaultManifest.matched ).
	'''
	try:
		# a trailing / makes the kernel follow a link to a folder
		entry = backup_file_path.rstrip('/') or backup_file_path
		source = source_file.rstrip('/') or source_file
		if os.path.islink(entry):
			# a user's symlink backed up as one can lead anywhere, out of the vault say
			st = os.lstat(source)
			if os.name == 'posix':
				os.lchown(entry, st.st_uid, st.st_gid)
			os.utime(entry, ns=(st.st_atime_ns, st.st_mtime_ns), follow_symlinks=False)
			return True
		if os.path.islink(source):
			# the monitored entry became a symlink while the version still holds a copy of what it was
			backuperTeeLogToTl(path=source_file,error=True,message=f'Not copying the metadata of {source_file} onto {backup_file_path}: it is a symlink, and {backup_file_path} is not one')
			return False
		# copy the file metadata, the owner first: a chown clears S_ISUID and S_ISGID of a file, even for root (and its
		# security.capability), so copystat's mode and extended attributes come after it. a chown that fails (EPERM on a
		# filesystem that keeps no owners, say) still lets the mode, times and extended attributes be copied, as before
		# 0.44, and the whole is reported failed
		st = os.stat(source_file)
		owned = True
		if os.name == 'posix':
			try:
				os.chown(backup_file_path, st.st_uid, st.st_gid)
			except OSError as e:
				owned = False
				backuperTeeLogToTl(path=source_file,error=True,message=f'Failed to copy the owner of {source_file} onto {backup_file_path}: {e}')
		# before copystat's mode, which can make the entry read-only
		drop_xattrs_missing_from(source_file,backup_file_path)
		copystat(source_file,backup_file_path)
		# to the nanosecond, as copystat set them: times passed as floats come back up to a few hundred ns off
		os.utime(backup_file_path, ns=(st.st_atime_ns, st.st_mtime_ns))
		return owned
	except Exception as _:
		if failed is not None:
			failed.append(source_file)
		backuperTeeLogToTl(path=source_file,error=True,message=f'Failed to copy metadata {source_file} -> {backup_file_path}')
		import traceback
		backuperTeeLogToTl(path=source_file,error=True,message=traceback.format_exc())
		return False

def format_bytes(size, use_1024_bytes=None, to_int=False, to_str=False,str_format='.2f'):
	"""
	Format the size in bytes to a human-readable format or vice versa.
	From hpcp: https://github.com/yufei-pan/hpcp

	Args:
		size (int or str): The size in bytes or a string representation of the size.
		use_1024_bytes (bool, optional): Whether to use 1024 bytes as the base for conversion. If None, it will be determined automatically. Default is None.
		to_int (bool, optional): Whether to convert the size to an integer. Default is False.
		to_str (bool, optional): Whether to convert the size to a string representation. Default is False.
		str_format (str, optional): The format string to use when converting the size to a string. Default is '.2f'.

	Returns:
		int or str: The formatted size based on the provided arguments.

	Examples:
		>>> format_bytes(1500, use_1024_bytes=False)
		'1.50 K'
		>>> format_bytes('1.5 GiB', to_int=True)
		1610612736
		>>> format_bytes('1.5 GiB', to_str=True)
		'1.50 Gi'
		>>> format_bytes(1610612736, use_1024_bytes=True, to_str=True)
		'1.50 Gi'
		>>> format_bytes(1610612736, use_1024_bytes=False, to_str=True)
		'1.61 G'
		>>> format_bytes('500M', to_int=True)
		500000000
		>>> format_bytes('512Mi', to_int=True)
		536870912
		>>> format_bytes(0, to_str=True)
		'0.00 '
	"""
	if to_int or isinstance(size, str):
		if isinstance(size, int):
			return size
		elif isinstance(size, str):
			# Use regular expression to split the numeric part from the unit, handling optional whitespace
			match = re.match(r"(\d+(\.\d+)?)\s*([a-zA-Z]*)", size)
			if not match:
				if to_str:
					return size
				backuperTeeLogToTl(path='format_bytes',error=True,message="Invalid size format. Expected format: 'number [unit]', e.g., '1.5 GiB' or '1.5GiB'")
				backuperTeeLogToTl(path='format_bytes',message=f"Got: {size}")
				return 0
			number, _, unit = match.groups()
			number = float(number)
			unit = unit.strip().lower()
			unit = strip_suffix(unit, 'b')
			# Define the unit conversion dictionary
			if unit.endswith('i'):
				# this means we treat the unit as 1024 bytes if it ends with 'i'
				use_1024_bytes = True
			elif use_1024_bytes is None:
				use_1024_bytes = False
			unit = strip_suffix(unit, 'i')
			if use_1024_bytes:
				power = 2**10
			else:
				power = 10**3
			unit_labels = {'': 0, 'k': 1, 'm': 2, 'g': 3, 't': 4, 'p': 5}
			if unit not in unit_labels:
				if to_str:
					return size
				backuperTeeLogToTl(path='format_bytes',error=True,message=f"Invalid unit '{unit}'. Expected one of {list(unit_labels.keys())}")
				return 0
			if to_str:
				return format_bytes(size=int(number * (power ** unit_labels[unit])), use_1024_bytes=use_1024_bytes, to_str=True, str_format=str_format)
			# Calculate the bytes
			return int(number * (power ** unit_labels[unit]))
		else:
			try:
				return int(size)
			except Exception as _:
				return 0
	elif to_str or isinstance(size, int) or isinstance(size, float):
		if isinstance(size, str):
			try:
				size = strip_suffix(strip_suffix(size.lower().strip(), 'b'), 'B')
				size = float(size)
			except Exception as _:
				return size
		# size is in bytes
		if use_1024_bytes or use_1024_bytes is None:
			power = 2**10
			n = 0
			power_labels = {0 : '', 1: 'Ki', 2: 'Mi', 3: 'Gi', 4: 'Ti', 5: 'Pi'}
			while size >= power:
				size /= power
				n += 1
			return f"{size:{str_format}}{' '}{power_labels[n]}"
		else:
			power = 10**3
			n = 0
			power_labels = {0 : '', 1: 'K', 2: 'M', 3: 'G', 4: 'T', 5: 'P'}
			while size >= power:
				size /= power
				n += 1
			return f"{size:{str_format}}{' '}{power_labels[n]}"
	else:
		try:
			return format_bytes(float(size), use_1024_bytes)
		except Exception as e:
			import traceback
			backuperTeeLogToTl(path='format_bytes',error=True,message=f"Error: {e}")
			backuperTeeLogToTl(path='format_bytes',message=traceback.format_exc())
			backuperTeeLogToTl(path='format_bytes',error=True,message="Invalid size: {size}")
		return 0

# a name os.fsdecode() gives with a lone surrogate for each byte that is not UTF-8 cannot go into sqlite or TSVZ as it
# is: it is stored with each such byte as NAME_ESCAPE and one of U+10FF80..U+10FFFF, and NAME_ESCAPE itself doubled.
# all of them are at the very end of Unicode, where names hardly go, and every UTF-8 name without NAME_ESCAPE is
# stored as it is
NAME_ESCAPE = '\U0010fe00'
STORABLE_NAME_ESCAPES = re.compile(f'[{NAME_ESCAPE}\udc80-\udcff]')
STORED_NAME_ESCAPES = re.compile(f'{NAME_ESCAPE}([{NAME_ESCAPE}\U0010ff80-\U0010ffff])')

def storable_name(text:str) -> str:
	'''
	text, a name or path as os.fsdecode() gives it, as valid Unicode that stored_name() turns back into text exactly.
	Each character is escaped on its own, so a folder's stored path starts every stored path under it. The 128 bytes
	that are not UTF-8 encode to UTF-8 (which never raises) as 128 different stored forms.

	Examples:
		>>> storable_name('café'), storable_name('a/b/')
		('café', 'a/b/')
		>>> storable_name('bad\\udcff.txt') == 'bad' + NAME_ESCAPE + '\\U0010ffff' + '.txt'
		True
		>>> storable_name(NAME_ESCAPE) == NAME_ESCAPE * 2
		True
		>>> storable_name('d\\udcff/' + 'x\\udc80') == storable_name('d\\udcff/') + storable_name('x\\udc80')
		True
		>>> len({storable_name(os.fsdecode(bytes([byte]))).encode('utf-8') for byte in range(0x80, 0x100)})
		128
	'''
	if text.isascii():
		return text
	return STORABLE_NAME_ESCAPES.sub(storable_char, text)

def storable_char(match) -> str:
	'''What storable_name() stores for the one character STORABLE_NAME_ESCAPES matched.'''
	c = match.group(0)
	return NAME_ESCAPE + (NAME_ESCAPE if c == NAME_ESCAPE else chr(ord(c) - 0xdc00 + 0x10ff00))

def stored_name(text:str) -> str:
	'''
	The name storable_name() gave text for, exactly. NAME_ESCAPE followed by anything else, which storable_name() never
	writes, is kept as it is.

	Examples:
		>>> lookalike = 'x' + NAME_ESCAPE + '\\U0010ff80'
		>>> stored_name(storable_name(lookalike)) == lookalike, stored_name(lookalike) == 'x\\udc80'
		(True, True)
		>>> names = [os.fsdecode(bytes([byte])) for byte in range(0x80, 0x100)]
		>>> [stored_name(storable_name(name)) for name in names] == names
		True
		>>> stored_name('café'), stored_name(NAME_ESCAPE + 'a') == NAME_ESCAPE + 'a'
		('café', True)
	'''
	if NAME_ESCAPE not in text:
		return text
	return STORED_NAME_ESCAPES.sub(stored_char, text)

def stored_char(match) -> str:
	'''The character stored_name() reads back from the escape STORED_NAME_ESCAPES matched.'''
	c = match.group(1)
	return NAME_ESCAPE if c == NAME_ESCAPE else chr(ord(c) - 0x10ff00 + 0xdc00)

def folder_range_end(folder:str) -> str:
	'''
	Smallest path sorting after every path under folder (which ends with /), to select a folder's rows as a range.
	A folder's stored path (storable_name()) ends with / too, and bounds the stored paths under it.

	Examples:
		>>> folder_range_end('a/b/')
		'a/b0'
		>>> 'a/b/' < 'a/b/zz' < folder_range_end('a/b/') <= 'a/b0'
		True
		>>> folder = storable_name('d\\udcff/')
		>>> folder < storable_name('d\\udcff/' + NAME_ESCAPE) < folder_range_end(folder) <= storable_name('d\\udcff0')
		True
	'''
	return folder[:-1] + chr(ord(folder[-1]) + 1)

# every connection that writes the manifest runs this: the rollback journal is truncated to nothing after each commit
# rather than deleted, so the file stays between transactions and its name, flushed once at open (VaultManifest._open()),
# never needs a folder sync, which mergerfs ignores
MANIFEST_JOURNAL_MODE = 'PRAGMA journal_mode = TRUNCATE'

def parse_matched(value:str) -> tuple:
	'''
	The matched meta key's value (VaultManifest.matched) as (version folder name, wall clock ns), or None when it does
	not parse.

	Examples:
		>>> parse_matched('["V5--b", 7]'), parse_matched('["V5--b", true]'), parse_matched('[5]'), parse_matched('x')
		(('V5--b', 7), None, None, None)
	'''
	try:
		name, since = json.loads(value)
	except (TypeError, ValueError):
		return None
	if not isinstance(name, str) or not isinstance(since, int) or isinstance(since, bool):
		return None
	return name, since

# what a version's size counts a folder as, whatever it holds (spec section 6)
FOLDER_BYTES = 4096

class VaultManifest:
	'''
	The entries of a job's latest committed version and what the vault holds for each, kept in sqlite in the job vault.

	Paths are relative to the version folder, and folder paths end with /. Delta generation compares the monitored
	tree against the recorded size, mtime, mode, owner and tail hash, so it reads the vault only for unverified rows
	(no record yet), which it then records. Rows a backup writes are dirty until they are recorded from the new
	version, before its changes commit. kind is d (folder), f (regular file), o (other file type), l (symlink, its
	target in link) or r (a referenced backup's link to the monitored file itself). A folder row whose own metadata copy
	failed holds META_RETRY_MODE as its mode (mark_meta_retry()) until a comparison meets the folder and its metadata is
	copied again. A file copied by a backup is recorded checked at its commit, which flushed it first; a row an older release
	marked unchecked is read back by the next delta generation that walks it, and recorded checked.
	Paths and link targets are stored through storable_name() and read back through stored_name(), so a name that is
	not UTF-8 is tracked like any other; rows sort by stored path, in which a folder still comes right before the paths
	under it. The copy_version column, 0.54's, stays in the table unused until the release that drops the 0.54 reader.

	Examples:
		>>> import tempfile
		>>> with tempfile.TemporaryDirectory() as job_vault:
		...     manifest = VaultManifest(job_vault)
		...     manifest.begin()
		...     for rel in ('a/', 'a/x.txt', 'a/y.txt', 'b.txt', 'c.txt'):
		...         manifest.add(rel)
		...     manifest.move_tree('a/', 'd/')
		...     manifest.discard('b.txt')
		...     manifest.commit(os.path.join(job_vault, 'V1--2021-01-01_00-00-00_-0800'))
		...     manifest.close()
		...     reopened = VaultManifest(job_vault)
		...     print(reopened.describes(os.path.join(job_vault, 'V1--2021-01-01_00-00-00_-0800')), reopened.folders, reopened.files)
		...     reopened.close()
		True ['d/'] ['c.txt', 'd/x.txt', 'd/y.txt']
	'''
	# '3' adds meta keys only (layout, previous_list, migrated), so a schema '2' database needs only its value changed
	SCHEMA = '3'
	# the entries columns of schema '1', which schema '2' follows with copy_version
	SCHEMA_1_COLUMNS = ('path TEXT PRIMARY KEY, kind TEXT, size INTEGER, mtime_ns INTEGER, mode INTEGER, uid INTEGER, gid INTEGER, '
		'hash TEXT, link TEXT, unchecked INTEGER, dirty INTEGER NOT NULL DEFAULT 0')
	UNVERIFIED = 'kind = NULL, size = NULL, mtime_ns = NULL, mode = NULL, uid = NULL, gid = NULL, hash = NULL, link = NULL, unchecked = NULL, dirty = 0'

	def __init__(self, job_vault:str):
		self.path = os.path.join(job_vault, MANIFEST_FILE_NAME)
		# whether a copy placed in the version being written may not be on the disk yet: finish_copies() and a record made by a copy set it, and the
		# commit's flush (do_backup()) clears it. a batch commits only copies that are on the disk
		self.copies_unsynced = False
		try:
			self._open()
		except sqlite3.OperationalError as e:
			# a lock held past the timeout, a failing disk or no file handle left says nothing of the file, and it stays as it is: after a
			# cut batch it holds the only copy of version n's folder times. the attempt fails and the next one opens it again
			raise JobFailure(f'{e}: cannot open the vault database {self.path} (if it stays, remove that file: only a listing of the vault is lost, unless a backup was cut off, whose folder times it holds)') from e
		except sqlite3.DatabaseError as e:
			# a file that is no database says nothing the vault does not: start over, and delta generation reads the vault again
			backuperTeeLogToTl(path=self.path,error=True,message=f'Discarding unreadable manifest: {e}')
			for suffix in ('', '-journal'):
				try:
					os.remove(self.path + suffix)
				except FileNotFoundError:
					pass
			self._open()

	def _open(self):
		# transactions are explicit: a backup's changes commit together with the version they describe
		self.conn = sqlite3.connect(self.path, isolation_level=None)
		try:
			self.conn.execute(MANIFEST_JOURNAL_MODE)
			# the journal's name on every disk of the vault before any transaction, an upgrade's among them: sqlite's own sync of
			# the folder after it makes the journal reaches no disk of a mergerfs pool. a rollback or a kill leaves none, or one
			# not flushed, so it is made empty when missing (sqlite keeps and uses it), and flushed at every open, once per attempt
			with open(self.path + '-journal', 'ab'):
				pass
			fsync_vault_folder(os.path.dirname(self.path))
			self.conn.execute('CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT) WITHOUT ROWID')
			schema = self.conn.execute("SELECT value FROM meta WHERE key = 'schema'").fetchone()
			if schema is not None and schema[0] in ('1', '2'):
				self._upgrade(schema[0])
			elif schema is None or schema[0] != self.SCHEMA:
				self.conn.execute('DROP TABLE IF EXISTS entries')
				self.conn.execute('DELETE FROM meta')
				self.conn.execute("INSERT INTO meta VALUES ('schema', ?)", (self.SCHEMA,))
			# copy_version comes last, where upgrading a schema '1' database adds it
			self.conn.execute(f'CREATE TABLE IF NOT EXISTS entries({self.SCHEMA_1_COLUMNS}, copy_version INTEGER) WITHOUT ROWID')
			self.conn.execute('CREATE INDEX IF NOT EXISTS dirty_entries ON entries(path) WHERE dirty')
			self.conn.execute('CREATE TEMP TABLE IF NOT EXISTS seen(path TEXT PRIMARY KEY) WITHOUT ROWID')
		except BaseException:
			self.conn.close()
			raise

	def _upgrade(self, schema:str):
		'''
		Upgrade an older schema's database in place, in one transaction: every row and what meta holds (the version described,
		the skip list fingerprint, the inner mounts) stay, so no full comparison follows and nothing is read from the vault.
		'''
		try:
			self.begin()
			if schema == '1':
				self._upgrade_from_schema_1()
			self.conn.execute("UPDATE meta SET value = ? WHERE key = 'schema'", (self.SCHEMA,))
			self.commit()
		except sqlite3.OperationalError as e:
			# a locked, full or failing disk: closing the connection rolls the upgrade back, and the database stays at
			# its old schema for the job's next attempt instead of being discarded at the cost of a full comparison
			raise JobFailure(f'cannot upgrade the vault database {self.path}: {e}') from e

	def _upgrade_from_schema_1(self):
		'''The statements upgrading a schema '1' database, in the transaction _upgrade() holds.'''
		# 0.39 committed a new database's schema and its entries table one after the other: a crash between the two left
		# no table, which holds no rows either
		self.conn.execute(f'CREATE TABLE IF NOT EXISTS entries({self.SCHEMA_1_COLUMNS}) WITHOUT ROWID')
		self.conn.execute('ALTER TABLE entries ADD COLUMN copy_version INTEGER')
		# schema '1' stored names as they are: NAME_ESCAPE in one (rare, as it is a private use code point) is doubled to
		# read back the same. the rows holding it move out and back in, as sqlite checks the key row by row, and a name
		# doubled first can be another row's name until that one is doubled too
		self.conn.execute('CREATE TEMP TABLE escaped AS SELECT * FROM entries WHERE instr(path, ?)', (NAME_ESCAPE,))
		self.conn.execute('DELETE FROM entries WHERE path IN (SELECT path FROM temp.escaped)')
		self.conn.execute('UPDATE temp.escaped SET path = replace(path, ?, ?)', (NAME_ESCAPE, NAME_ESCAPE * 2))
		self.conn.execute('INSERT INTO entries SELECT * FROM temp.escaped')
		self.conn.execute('DROP TABLE temp.escaped')
		self.conn.execute('UPDATE entries SET link = replace(link, ?, ?) WHERE instr(link, ?)', (NAME_ESCAPE, NAME_ESCAPE * 2, NAME_ESCAPE))
		# json.dumps() wrote the inner mounts in ASCII, NAME_ESCAPE as the \u escapes of its UTF-16 pair
		escape = json.dumps(NAME_ESCAPE)[1:-1]
		self.conn.execute("UPDATE meta SET value = replace(value, ?, ?) WHERE key = 'inner_mounts'", (escape, escape * 2))

	def close(self):
		if self.conn is not None:
			# an open transaction rolls back
			self.conn.close()
			self.conn = None

	def begin(self):
		if not self.conn.in_transaction:
			self.conn.execute('BEGIN')

	def commit(self, version_path:str = None):
		'''
		Commit, recording that the rows now describe version_path when it is given. A transaction that wrote nothing to the
		database commits with no I/O (its header's change counter and its journal stay), so each meta value below is
		written only when it differs from the one recorded.
		'''
		if version_path is not None:
			self._set_version(version_path)
		if self.conn.in_transaction:
			self.conn.execute('COMMIT')

	def rollback(self):
		if self.conn.in_transaction:
			self.conn.execute('ROLLBACK')

	@property
	def in_transaction(self) -> bool:
		return self.conn.in_transaction

	def _set_version(self, version_path:str):
		self._set_meta('version', os.path.basename(os.path.normpath(version_path)))

	def _set_meta(self, key:str, value:str):
		'''Record value at key, unless it is recorded there already; the caller holds the transaction.'''
		row = self.conn.execute('SELECT value FROM meta WHERE key = ?', (key,)).fetchone()
		if row is None or row[0] != value:
			self.conn.execute('INSERT OR REPLACE INTO meta VALUES (?, ?)', (key, value))

	@property
	def skip_fingerprint(self):
		'''The skip list fingerprint recorded with the last committed state, or None when never recorded.'''
		row = self.conn.execute("SELECT value FROM meta WHERE key = 'skip_fingerprint'").fetchone()
		return None if row is None else row[0]

	def set_skip_fingerprint(self, fingerprint:str):
		'''Record fingerprint; the caller holds the transaction.'''
		self._set_meta('skip_fingerprint', fingerprint)

	@property
	def inner_mounts(self) -> 'list | None':
		'''
		The inner mount points (folder rels ending with /) recorded with the last committed state, None when never recorded:
		a database lost or removed, discarded or started over since, whose readers take the newest version's record
		instead (remembered_inner_mounts()).
		'''
		row = self.conn.execute("SELECT value FROM meta WHERE key = 'inner_mounts'").fetchone()
		return None if row is None else [stored_name(rel) for rel in json.loads(row[0])]

	def set_inner_mounts(self, rels:list):
		'''Record the inner mount points (folder rels ending with /); the caller holds the transaction.'''
		self._set_meta('inner_mounts', json.dumps([storable_name(rel) for rel in rels]))

	# matched, JSON [version folder name, wall clock ns]: from when the vault is known to match the whole tree, as that
	# version holds it ( full_comparison_since() ). written only by do_backup()'s commits, in their transaction, never by
	# the commit delta_generate_backup_entries() makes of what it read; the vault scan deletes it when it names a version
	# folder the scan removes ( get_vault_info() )
	@property
	def matched(self) -> tuple:
		'''(version folder name, wall clock ns) the matched key records, or None when it is absent or does not parse.'''
		row = self.conn.execute("SELECT value FROM meta WHERE key = 'matched'").fetchone()
		return None if row is None else parse_matched(row[0])

	def record_matched(self, version_path:str, since:int = None, base_path:str = None):
		'''
		Record that the vault matches the whole tree from since (wall clock ns) on, as version_path holds it. With no
		since, the time recorded for base_path, the version version_path builds on, is carried over to version_path;
		nothing is written when the key names another version or there is none, or when it holds that value already
		(carried over onto the version it names). The caller holds the transaction.
		'''
		if since is None:
			recorded = self.matched
			if base_path is None or recorded is None or recorded[0] != os.path.basename(os.path.normpath(base_path)):
				return
			since = recorded[1]
		self._set_meta('matched', json.dumps([os.path.basename(os.path.normpath(version_path)), since]))

	# rule_bytes, JSON [version number, bytes]: the number of the version the last version commit committed, and the length in bytes
	# of the path of the version after it as spelled ( next_version_bytes(), without a pool's surplus ), which the length rule counts
	# when the next batch writes ( length_rule_bytes() ). written only in the transaction of do_backup()'s version commits, a first
	# version's, a later one's and a roll-forward's; a comparison that finds nothing to back up writes none ( spec section 1 )
	def rule_bytes(self) -> 'tuple | None':
		'''
		(version number, bytes) the rule_bytes key records, or None when it is absent or not two whole numbers.

		Examples:
			>>> with tempfile.TemporaryDirectory() as job_vault:
			...     manifest = VaultManifest(job_vault)
			...     before = manifest.rule_bytes()
			...     manifest.begin()
			...     manifest.set_rule_bytes(9, 4040)
			...     manifest.commit()
			...     after = manifest.rule_bytes()
			...     broken = []
			...     for value in ('[9, true]', '[9, -1]', '[9, 4040.0]', '[9]', '9', 'x'):
			...         _ = manifest.conn.execute("UPDATE meta SET value = ? WHERE key = 'rule_bytes'", (value,))
			...         broken.append(manifest.rule_bytes())
			...     manifest.close()
			>>> before, after, broken
			(None, (9, 4040), [None, None, None, None, None, None])
		'''
		row = self.conn.execute("SELECT value FROM meta WHERE key = 'rule_bytes'").fetchone()
		if row is None:
			return None
		try:
			number, path_bytes = json.loads(row[0])
		except (TypeError, ValueError):
			return None
		if not all(isinstance(value, int) and not isinstance(value, bool) and value >= 0 for value in (number, path_bytes)):
			return None
		return number, path_bytes

	def set_rule_bytes(self, number:int, path_bytes:int):
		'''Record rule_bytes: number, the version committed, and path_bytes, the bytes of the next version's path as spelled; the caller holds the transaction.'''
		self._set_meta('rule_bytes', json.dumps([number, path_bytes]))

	# goes with the 0.54 reader
	@property
	def monitor_paths(self) -> list:
		'''
		The monitored paths the job's versions were written under, as [(first version number, path)], oldest first: each
		path holds from its version on, until the next. [] when never recorded, as before 0.44.
		'''
		row = self.conn.execute("SELECT value FROM meta WHERE key = 'monitor_paths'").fetchone()
		return [] if row is None else [(int(number), stored_name(path)) for number, path in json.loads(row[0])]

	# goes with the 0.54 reader
	def note_monitor_path(self, version_number:int, monitor_path:str):
		'''
		Record that the version numbered version_number is written under monitor_path, when the last path recorded is
		another one or none is; the caller holds the transaction. The rows of a version's change list are absolute
		monitored paths, read under this path (VersionMoves.of_committed()). Pairs from version_number on are dropped
		first: they are of versions gone, as when a vault is started over with its manifest kept.
		'''
		recorded = self.monitor_paths
		pairs = [(number, path) for number, path in recorded if number < version_number]
		monitor_path = os.path.abspath(monitor_path)
		if pairs == recorded and pairs and pairs[-1][1] == monitor_path:
			return
		if not pairs or pairs[-1][1] != monitor_path:
			pairs.append((version_number, monitor_path))
		self.conn.execute("INSERT OR REPLACE INTO meta VALUES ('monitor_paths', ?)", (json.dumps([[number, storable_name(path)] for number, path in pairs]),))

	def _meta_json(self, key:str):
		'''The JSON meta value at key, or None when there is none.'''
		row = self.conn.execute('SELECT value FROM meta WHERE key = ?', (key,)).fetchone()
		return None if row is None else json.loads(row[0])

	def _set_meta_json(self, key:str, value):
		# ASCII JSON, which brings back a name that is not UTF-8 as it was
		self.conn.execute('INSERT OR REPLACE INTO meta VALUES (?, ?)', (key, json.dumps(value)))

	def layout(self):
		'''The vault's recorded layout ('r' once it is design R), or None when none is recorded.'''
		row = self.conn.execute("SELECT value FROM meta WHERE key = 'layout'").fetchone()
		return None if row is None else row[0]

	def set_layout(self, value:str):
		self.conn.execute("INSERT OR REPLACE INTO meta VALUES ('layout', ?)", (value,))

	def previous_list(self):
		'''{'from': name, 'to': name}: the rename of the previous version's change list that the last commit calls for, or None.'''
		return self._meta_json('previous_list')

	def set_previous_list(self, old:str, new:str):
		'''Record the rename of the previous version's change list, in the transaction of the commit that calls for it.'''
		self._set_meta_json('previous_list', {'from': old, 'to': new})

	# goes with the 0.54 reader
	def migrated(self) -> set:
		'''The names of the version folders the migration from 0.54 has made plain trees.'''
		return set(self._meta_json('migrated') or ())

	# goes with the 0.54 reader
	def add_migrated(self, name:str):
		self._set_meta_json('migrated', sorted(self.migrated() | {name}))

	# goes with the 0.54 reader
	def version_times(self) -> dict:
		'''{version folder name: [atime_ns, mtime_ns]} of the version folders as a conversion from 0.54 found them.'''
		return self._meta_json('version_times') or {}

	# goes with the 0.54 reader
	def begin_migration(self, times:dict):
		'''
		Say a conversion from 0.54 has begun, keeping the versions it did, so no batch runs until it ends (conversion_unfinished()).
		times gives the version folders' version_times(); a time already kept stands, as a swap may have moved the folder's since.
		'''
		self._set_meta_json('migrated', sorted(self.migrated()))
		self._set_meta_json('version_times', {**times, **self.version_times()})

	def conversion_unfinished(self) -> bool:
		'''Whether a conversion from 0.54 began here and has not set the layout. Versions and change lists are then neither 0.54's nor design R's, and no batch may touch them.'''
		return self.layout() != 'r' and self._meta_json('migrated') is not None

	def recorded_version(self) -> 'str | None':
		'''The name of the version folder these rows describe, the last commit's; None when they describe none.'''
		row = self.conn.execute("SELECT value FROM meta WHERE key = 'version'").fetchone()
		return None if row is None else row[0]

	def forget_version(self):
		'''These rows describe no version: the next batch lists them anew (describes()).'''
		self.conn.execute("DELETE FROM meta WHERE key = 'version'")

	def describes(self, version_path:str) -> bool:
		return self.recorded_version() == os.path.basename(os.path.normpath(version_path))

	def reset(self, version_path:str):
		'''Drop every row: the manifest now describes an empty version_path.'''
		self.conn.execute('DELETE FROM entries')
		self._set_version(version_path)

	def rebuild(self, version_path:str, tree_path:str = None):
		'''Track everything under tree_path (version_path by default) as unverified, describing version_path.'''
		self.reset(version_path)
		batch = []
		for _, rel, _ in iter_tree_entries(tree_path or version_path):
			batch.append((storable_name(rel),))
			if len(batch) >= MANIFEST_BATCH_SIZE:
				self.conn.executemany('INSERT OR REPLACE INTO entries(path) VALUES (?)', batch)
				batch.clear()
		self.conn.executemany('INSERT OR REPLACE INTO entries(path) VALUES (?)', batch)

	def lookup(self, rel:str):
		'''The record for rel (all None when unverified), or None when rel is not tracked.'''
		row = self.conn.execute('SELECT kind, size, mtime_ns, mode, uid, gid, hash, link, unchecked FROM entries WHERE path = ?', (storable_name(rel),)).fetchone()
		if row is None:
			return None
		record = ManifestRecord(*row)
		return record if record.link is None else record._replace(link=stored_name(record.link))

	def dirty_rels(self) -> set:
		'''The rels of the rows this backup wrote and has not recorded yet.'''
		return {stored_name(rel) for (rel,) in self.conn.execute('SELECT path FROM entries WHERE dirty')}

	def add(self, rel:str, dirty:bool = False):
		'''
		Track rel without a record: dirty when this backup wrote it, so it is recorded before the backup commits. A rel that
		names no entry below the version (is_entry_rel(), such as './' for the version folder itself) is not tracked, with an
		error line.
		'''
		if not is_entry_rel(rel):
			backuperTeeLogToTl(path=self.path,error=True,message=f'Not tracking {rel!r}: it names no entry below the version')
			return
		self.conn.execute('INSERT OR REPLACE INTO entries(path, dirty) VALUES (?, ?)', (storable_name(rel), int(dirty)))

	def mark_vouched(self, rel:str):
		'''
		Mark the file row rel dirty and keep its record: the replay synced an attribute change onto the file, and the record
		vouches for what is there, so the commit takes its hash and unchecked flag from the record
		(take_dirty_records()) and reads only the new metadata. A dirty row that has a record is one the replay vouched
		for: a later add() for rel wipes the record by itself, and a move_file() or move_tree() of it leaves the row
		unverified, to be read back at its new path. An untracked rel is left alone.
		Only a file row the replay vouched for is passed: record_vouches() said so, or a moved file whose contents are the
		monitored file's took its attributes (a folder's row never is).
		'''
		self.conn.execute('UPDATE entries SET dirty = 1 WHERE path = ?', (storable_name(rel),))

	def discard(self, rel:str):
		self.conn.execute('DELETE FROM entries WHERE path = ?', (storable_name(rel),))

	def remove_tree(self, folder:str):
		'''Stop tracking folder and everything under it.'''
		folder = storable_name(folder)
		self.conn.execute('DELETE FROM entries WHERE path >= ? AND path < ?', (folder, folder_range_end(folder)))

	def tracks(self, rel:str) -> bool:
		'''Whether a row is at rel, at rel + '/' ( a folder ), or under rel + '/' ( rel has no trailing slash ).'''
		folder = storable_name(rel) + '/'
		return self.conn.execute('SELECT 1 FROM entries WHERE path = ? OR path >= ? AND path < ? LIMIT 1', (folder[:-1], folder, folder_range_end(folder))).fetchone() is not None

	def paths_longer_than(self, min_bytes:int) -> list:
		'''
		The rels of the rows whose stored path is more than min_bytes bytes long in UTF-8, sorted by stored path, so a folder comes
		right before what is under it: one scan of the table, for the growth scan's prefilter (growth_selection()). A stored path is
		never shorter than the bytes of the path it stands for, as storable_name() only lengthens a name, so every row whose path is
		longer than min_bytes is among them; a folder's counts its trailing /.
		'''
		return [stored_name(path) for (path,) in self.conn.execute('SELECT path FROM entries WHERE length(CAST(path AS BLOB)) > ? ORDER BY path', (min_bytes,))]

	def iter_under(self, folder:str):
		'''Tracked paths strictly under folder (which ends with /), sorted.'''
		folder = storable_name(folder)
		for (path,) in self.conn.execute('SELECT path FROM entries WHERE path > ? AND path < ? ORDER BY path', (folder, folder_range_end(folder))):
			yield stored_name(path)

	def move_tree(self, src_folder:str, dst_folder:str):
		'''
		Track src_folder and everything under it as dst_folder instead, replacing what dst_folder held. A row the version
		holds from before this backup keeps its record and unchecked flag, as a rename keeps the inode, its bytes and its
		metadata, so its record still describes the entry at its new path. A row this backup wrote (dirty) loses its record
		and mark and is read back at its new place, as the copy it recorded may hold the monitored file of its old place, and
		the verification trusts a dirty row for presence only. Called only once the version's rename is made: a fallback to
		a copy leaves the rows where they are.
		'''
		if src_folder.startswith(dst_folder) or dst_folder.startswith(src_folder):
			# a folder cannot move into itself or onto its parent
			return
		self.remove_tree(dst_folder)
		self.discard(dst_folder[:-1])
		# substr() counts characters, as len() does on the stored path
		src, dst = storable_name(src_folder), storable_name(dst_folder)
		self.conn.execute(f'UPDATE entries SET {self.UNVERIFIED} WHERE dirty AND path >= ? AND path < ?', (src, folder_range_end(src)))
		self.conn.execute('UPDATE entries SET path = ? || substr(path, ?) WHERE path >= ? AND path < ?',
			(dst, len(src) + 1, src, folder_range_end(src)))

	def move_file(self, src:str, dst:str):
		'''
		Track the file src as dst instead, replacing what dst held, as move_tree() does for a folder: a row the version holds
		keeps its record and unchecked flag, one this backup wrote is read back at dst. dst is tracked even when src is not.
		'''
		self.discard(dst)
		stored_src = storable_name(src)
		self.conn.execute(f'UPDATE entries SET {self.UNVERIFIED} WHERE dirty AND path = ?', (stored_src,))
		if not self.conn.execute('UPDATE entries SET path = ? WHERE path = ?', (storable_name(dst), stored_src)).rowcount:
			self.add(dst)

	def set_records(self, records):
		'''Store (rel, record) pairs, leaving rel unverified where the record is None, and clear their dirty marks.'''
		unverified = []
		recorded = []
		for rel, record in records:
			if record is None:
				unverified.append((storable_name(rel),))
			else:
				if record.link is not None:
					record = record._replace(link=storable_name(record.link))
				recorded.append((*record, storable_name(rel)))
		self.conn.executemany(f'UPDATE entries SET {self.UNVERIFIED} WHERE path = ?', unverified)
		self.conn.executemany('UPDATE entries SET kind = ?, size = ?, mtime_ns = ?, mode = ?, uid = ?, gid = ?, hash = ?, link = ?, '
			'unchecked = ?, dirty = 0 WHERE path = ?', recorded)

	def set_folder_mtimes(self, pairs):
		'''Record the mtime of each folder row of (mtime_ns, folder rel ending with /) pairs that holds a record; the caller holds the transaction.'''
		self.conn.executemany("UPDATE entries SET mtime_ns = ? WHERE path = ? AND kind = 'd'", ((mtime_ns, storable_name(rel)) for mtime_ns, rel in pairs))

	def mark_meta_retry(self, rels:list) -> None:
		'''
		Mark each folder row of rels (folder rels ending with /) that holds a record: its mode becomes META_RETRY_MODE, so the next
		comparison that meets the folder copies its metadata again. A rel with no row, or whose row has no record, is left alone. The
		caller holds the transaction.
		'''
		self.conn.executemany("UPDATE entries SET mode = ? WHERE path = ? AND kind = 'd'", ((META_RETRY_MODE, storable_name(rel)) for rel in rels))

	def take_dirty_records(self, limit:int) -> list:
		'''The rels of the dirty rows, each with its record, as (rel, record or None): the record is kept only for a row mark_vouched() marked.'''
		rows = []
		for rel, *fields in self.conn.execute('SELECT path, kind, size, mtime_ns, mode, uid, gid, hash, link, unchecked FROM entries WHERE dirty LIMIT ?', (limit,)):
			record = None if fields[0] is None else ManifestRecord(*fields)
			if record is not None and record.link is not None:
				record = record._replace(link=stored_name(record.link))
			rows.append((stored_name(rel), record))
		return rows

	def iter_folders(self):
		# sorted, so every folder comes before the folders inside it
		for (rel,) in self.conn.execute("SELECT path FROM entries WHERE substr(path, -1) = '/' ORDER BY path"):
			yield stored_name(rel)

	def iter_files(self):
		for (rel,) in self.conn.execute("SELECT path FROM entries WHERE substr(path, -1) != '/' ORDER BY path"):
			yield stored_name(rel)

	@property
	def folders(self) -> list:
		return list(self.iter_folders())

	@property
	def files(self) -> list:
		return list(self.iter_files())

	def counts(self) -> tuple:
		'''(files, folders) tracked.'''
		total, folders = self.conn.execute("SELECT count(*), total(substr(path, -1) = '/') FROM entries").fetchone()
		return total - int(folders), int(folders)

	# a row's own size is that of a file, none for a link and for a row with no record yet
	ROW_BYTES = f"coalesce(sum(CASE WHEN substr(path, -1) = '/' THEN {FOLDER_BYTES} ELSE size END), 0)"

	def totals(self) -> tuple:
		'''(bytes, inodes) of the rows: each file's size and 4 KiB per folder, each row an inode.'''
		return self.conn.execute(f'SELECT {self.ROW_BYTES}, count(*) FROM entries').fetchone()

	def size_under(self, folder:str) -> tuple:
		'''(bytes, inodes) as totals() counts them of the rows strictly under folder: its own row is left out.'''
		folder = storable_name(folder.rstrip('/') + '/')
		return self.conn.execute(f'SELECT {self.ROW_BYTES}, count(*) FROM entries WHERE path > ? AND path < ?', (folder, folder_range_end(folder))).fetchone()

	def unrecorded_files(self) -> list:
		'''The rels of the rows of entries with no record yet, which totals() counts no bytes for; a folder's costs what its row says whatever it holds.'''
		return [stored_name(rel) for (rel,) in self.conn.execute("SELECT path FROM entries WHERE kind IS NULL AND substr(path, -1) != '/'")]

	def has_unrecorded_under(self, folder:str) -> bool:
		'''Whether a row strictly under folder that is no folder's has no record yet, so size_under() would count it as no bytes.'''
		folder = storable_name(folder.rstrip('/') + '/')
		return self.conn.execute("SELECT 1 FROM entries WHERE path > ? AND path < ? AND kind IS NULL AND substr(path, -1) != '/' LIMIT 1", (folder, folder_range_end(folder))).fetchone() is not None

	def clear_seen(self):
		self.conn.execute('DELETE FROM temp.seen')

	def mark_seen(self, rels):
		self.conn.executemany('INSERT OR IGNORE INTO temp.seen VALUES (?)', ((storable_name(rel),) for rel in rels))

	def mark_seen_under(self, folder:str):
		'''Mark every tracked row strictly under folder (which ends with /) seen: a folder that could not be read keeps its entries.'''
		folder = storable_name(folder)
		self.conn.execute('INSERT OR IGNORE INTO temp.seen SELECT path FROM entries WHERE path > ? AND path < ?', (folder, folder_range_end(folder)))

	def unseen(self) -> list:
		'''Tracked paths not marked seen since clear_seen().'''
		return [stored_name(rel) for (rel,) in self.conn.execute('SELECT path FROM entries WHERE path NOT IN (SELECT path FROM temp.seen) ORDER BY path')]

	def unseen_under(self, folder:str) -> list:
		'''Tracked paths at or under folder (which ends with /) not marked seen since clear_seen().'''
		folder = storable_name(folder)
		return [stored_name(rel) for (rel,) in self.conn.execute('SELECT path FROM entries WHERE path >= ? AND path < ? AND path NOT IN (SELECT path FROM temp.seen) ORDER BY path',
			(folder, folder_range_end(folder)))]

	def prefetch(self):
		'''Read the database file in one pass, so the lookups that follow do not each seek the vault disks.'''
		buffer = bytearray(1 << 16)
		try:
			with open(self.path, 'rb', buffering=0) as f:
				while f.readinto(buffer):
					pass
		except OSError:
			pass

def entry_kind(mode:int) -> str:
	'''
	Manifest kind of an lstat mode.

	Examples:
		>>> [entry_kind(mode) for mode in (stat.S_IFDIR, stat.S_IFREG, stat.S_IFLNK, stat.S_IFIFO)]
		['d', 'f', 'l', 'o']
	'''
	if stat.S_ISDIR(mode):
		return 'd'
	if stat.S_ISREG(mode):
		return 'f'
	if stat.S_ISLNK(mode):
		return 'l'
	return 'o'

def vault_version_number(version_folder_name:str):
	'''
	Examples:
		>>> vault_version_number('V12--2021-01-01_00-00-00_-0800')
		12
		>>> vault_version_number('current_version') is None
		True
		>>> [vault_version_number(name) for name in ('V²--2021-01-01_00-00-00_-0800', 'V٣--2021-01-01_00-00-00_-0800')]
		[None, None]
	'''
	# ASCII digits only: \d and isdigit() take digits of other scripts (and ², which int() then refuses)
	match = re.match(r'V([0-9]+)--', version_folder_name)
	try:
		return int(match.group(1)) if match else None
	except ValueError:
		# more digits than int() reads from a string: a link's text, never a version folder
		return None

# chain links name few versions, so each name is parsed once for all the links naming it
@functools.lru_cache(maxsize=1024)
def is_version_folder_name(name:str) -> bool:
	'''
	Whether name is a whole version folder name: V<n>-- and the timestamp the version was made at.

	Examples:
		>>> [is_version_folder_name(name) for name in ('V3--2021-01-01_00-00-00_-0800', 'V3--2021', 'current_version',
		...     'V3--2021-01-01_00-00-00_-0800--1.00_KiB-1_ino.modified_contents.nsv')]
		[True, False, False, False]
	'''
	if vault_version_number(name) is None:
		return False
	try:
		datetime.datetime.strptime(name.partition('--')[2], VAULT_TIMESTAMP_FORMAT)
	except ValueError:
		return False
	return True

# (version folder, folder) pairs found real: the folder is a real folder reached from the version folder through real
# folders only. only those answers are kept, as the daemon alone writes a version's folders and never uses a version
# folder's name again, while a folder missing or refused now may be a version's real folder later. pruning a version
# drops its pairs ( forget_real_vault_folders() ), as a link naming it is no chain link from then on
# goes with the 0.54 reader
REAL_VAULT_FOLDERS = OrderedDict()
# goes with the 0.54 reader
REAL_VAULT_FOLDERS_LOCK = threading.Lock()

# goes with the 0.54 reader
def forget_real_vault_folders(version_path:str):
	'''
	Drop the pairs REAL_VAULT_FOLDERS holds for the version folder version_path (absolute and normalised), as pruning
	removed it: a link naming it is no chain link from then on.

	Examples:
		>>> REAL_VAULT_FOLDERS[('/v/V1', '/v/V1/a')] = REAL_VAULT_FOLDERS[('/v/V10', '/v/V10/a')] = None
		>>> forget_real_vault_folders('/v/V1')
		>>> [('/v/V1', '/v/V1/a') in REAL_VAULT_FOLDERS, ('/v/V10', '/v/V10/a') in REAL_VAULT_FOLDERS]
		[False, True]
		>>> forget_real_vault_folders('/v/V10')
	'''
	under = version_path + '/'
	with REAL_VAULT_FOLDERS_LOCK:
		for key in [key for key in REAL_VAULT_FOLDERS if key[1] == version_path or key[1].startswith(under)]:
			del REAL_VAULT_FOLDERS[key]

# goes with the 0.54 reader
class UncheckedVaultLink(Exception):
	'''
	Whether a vault link is a chain link cannot be told, as a folder on the way to its target, or the target itself,
	cannot be looked at (an I/O error, say). The link may be its version's only way to a file, so reading and pruning
	never take it for a user's symlink. UnexplainedChainLink, raised when the version's rows cannot tell, is one too.
	'''

# goes with the 0.54 reader
def is_real_folder_under(top:str, folder:str) -> bool:
	'''
	Whether a path through folder stays in top: top is a real folder, and folder is top or under it with no symlink
	from top down to folder. A missing folder on the way, or a file, is fine, as nothing goes through it; a name too
	long for any folder is not. Raises UncheckedVaultLink, and nothing else, when a folder on the way cannot be looked
	at, as that tells neither way. Both paths must be absolute and normalised (no '.', '..', '//' or trailing /), as
	the callers make them: folder is matched against top as text, so '/v/V3/../x' would count as under '/v/V3'.

	Examples:
		>>> import tempfile
		>>> top = tempfile.mkdtemp()
		>>> os.makedirs(os.path.join(top, 'a', 'b'))
		>>> os.symlink(os.path.join(top, 'a'), os.path.join(top, 'l'))
		>>> [is_real_folder_under(top, os.path.join(top, *rel)) for rel in ((), ('a',), ('a', 'b'), ('l',), ('l', 'b'), ('missing', 'b'))]
		[True, True, True, False, False, True]
		>>> [is_real_folder_under(os.path.join(top, *rel), top) for rel in (('a',), ('l',), ('missing',))]
		[False, False, False]
		>>> is_real_folder_under(top, os.path.join(top, 'a' * 300, 'b'))
		False
		>>> try:
		...     is_real_folder_under(top, os.path.join(top, 'a' + chr(0), 'b'))
		... except UncheckedVaultLink:
		...     print('cannot tell')
		cannot tell
		>>> import shutil; shutil.rmtree(top)
	'''
	if folder != top and not folder.startswith(top + '/'):
		return False
	if (top, folder) in REAL_VAULT_FOLDERS:
		return True
	parts = folder[len(top) + 1:].split('/') if folder != top else []
	path = top
	# walked down from top, so a crafted link thousands of folders deep stops at its first folder that is not real
	for depth in range(len(parts) + 1):
		if depth:
			path = f'{path}/{parts[depth - 1]}'
		if (top, path) in REAL_VAULT_FOLDERS:
			continue
		try:
			mode = os.lstat(path).st_mode
		except (FileNotFoundError, NotADirectoryError):
			# nothing goes through a missing folder, but the version folder must be there
			return depth > 0
		except OSError as e:
			if e.errno == errno.ENAMETOOLONG:
				# a name or path too long to use: the daemon reaches its copies by path, so none is behind it
				return False
			raise UncheckedVaultLink(e) from e
		except ValueError as e:
			raise UncheckedVaultLink(e) from e
		if not stat.S_ISDIR(mode):
			# a symlink could lead anywhere, nothing goes through anything else
			return depth > 0 and not stat.S_ISLNK(mode)
		with REAL_VAULT_FOLDERS_LOCK:
			REAL_VAULT_FOLDERS[(top, path)] = None
			if len(REAL_VAULT_FOLDERS) > REAL_VAULT_FOLDERS_KEPT:
				REAL_VAULT_FOLDERS.popitem(last=False)
	return True

# goes with the 0.54 reader
def parse_chain_text(job_vault:str, link_text:str, link_path:str):
	'''
	The version folder name and the parts of the path in it that the relative link at link_path with link_text names,
	and how many ../ the text starts with, as (version_name, rel_parts, ups), when the text has the form of a chain
	link; else None. The form is (../)+<name>/<rel>: <name> the whole name of the version folder numbered one below the
	one in job_vault holding link_path, and <rel> one or more parts, none of them '', '.' or '..', which could lead out
	of that version. Any count of ../ has the form, as daemons before 0.39 kept the text when a move took the link to
	another folder depth: vault_chain_hop() judges the count by the version's moves. Nothing on disk is looked at
	either: vault_chain_hop() checks the folders on the way, and the walk (walk_folder()) that the version is there.

	Examples:
		>>> link_path = '/v/job/V4--2021-01-02_00-00-00_-0800/deep/x'
		>>> parse_chain_text('/v/job', '../../V3--2021-01-01_00-00-00_-0800/a/x', link_path)
		('V3--2021-01-01_00-00-00_-0800', ['a', 'x'], 2)
		>>> parse_chain_text('/v/job/', '../V3--2021-01-01_00-00-00_-0800/x', link_path)
		('V3--2021-01-01_00-00-00_-0800', ['x'], 1)
		>>> [parse_chain_text('/v/job', text, link_path) for text in ('/v/job/V3--2021-01-01_00-00-00_-0800/x',
		...     'V3--2021-01-01_00-00-00_-0800/x', '../V3--2021-01-01_00-00-00_-0800', '../V3--2021-01-01_00-00-00_-0800/',
		...     '../V3--2021-01-01_00-00-00_-0800/a/../x', '../V3--2021-01-01_00-00-00_-0800/./x', '../V3--2021-01-01_00-00-00_-0800//x',
		...     '../V2--2021-01-01_00-00-00_-0800/x', '../V3--x/x', '../notaversion/x')]
		[None, None, None, None, None, None, None, None, None, None]
		>>> [parse_chain_text('/v/job', '../V3--2021-01-01_00-00-00_-0800/x', path) for path in (
		...     '/elsewhere/V4--2021-01-02_00-00-00_-0800/x', '/v/job/current_version/x')]
		[None, None]
	'''
	parts = link_text.split('/')
	ups = 0
	while ups < len(parts) and parts[ups] == '..':
		ups += 1
	rel = parts[ups + 1:]
	# a .. after the version folder could name a path outside the vault
	if not ups or not rel or any(part in ('', '.', '..') for part in rel):
		return None
	name = parts[ups]
	number = vault_version_number(name)
	vault = os.path.abspath(job_vault)
	link_path = os.path.abspath(link_path)
	if number is None or not link_path.startswith(vault + '/'):
		return None
	own_number = vault_version_number(link_path[len(vault) + 1:].partition('/')[0])
	if own_number is None or number != own_number - 1 or not is_version_folder_name(name):
		return None
	return name, rel, ups

# goes with the 0.54 reader
@functools.lru_cache(maxsize=1024)
def is_previous_version_name(name:str, version_name:str) -> bool:
	'''
	Whether name is the whole name of a version folder numbered one below the version folder named version_name, as
	parse_chain_text() asks it of a chain link's text. Few versions are named, so each pair is told once.

	Examples:
		>>> [is_previous_version_name(name, 'V4--2021-01-02_00-00-00_-0800') for name in ('V3--2021-01-01_00-00-00_-0800',
		...     'V2--2021-01-01_00-00-00_-0800', 'V3--x', '..', 'V03--2021-01-01_00-00-00_-0800')]
		[True, False, False, False, True]
		>>> is_previous_version_name('V3--2021-01-01_00-00-00_-0800', 'current_version')
		False
	'''
	number, own_number = vault_version_number(name), vault_version_number(version_name)
	return number is not None and own_number is not None and number == own_number - 1 and is_version_folder_name(name)

# the moves of committed versions, each read from its change list once: (version folder, the monitored path its rows
# are read under), both absolute, -> VersionMoves. rows once written never change (pruning renames a change list, rows
# and all), so an answer from a list that was read is kept; one that found no list, or could not read it, is not, as
# it may be there later. kept by how many rows they hold in all (a big list's rels cost tens of MB), the least
# recently used going first, though never the last one kept: a pass holds its own (VaultMoves). VERSION_MOVES_WARNED
# holds the versions a warning was logged for, as their rows cannot be used
# goes with the 0.54 reader
VERSION_MOVES = OrderedDict()
# goes with the 0.54 reader
VERSION_MOVES_WARNED = OrderedDict()
# goes with the 0.54 reader
VERSION_MOVES_ROWS_KEPT = 200000
# goes with the 0.54 reader
VERSION_MOVES_KEPT = 1024
# goes with the 0.54 reader
VERSION_MOVES_LOCK = threading.Lock()

# goes with the 0.54 reader
def remember_version_moves(table:OrderedDict, key:tuple, value) -> bool:
	'''
	Keep value for key in table, one of VERSION_MOVES (bounded by VERSION_MOVES_ROWS_KEPT rows in all) and
	VERSION_MOVES_WARNED (bounded by VERSION_MOVES_KEPT entries), dropping the least recently used past the bound.
	Returns whether key was not in table, told under the lock, so of threads keeping one key one alone is first.
	'''
	with VERSION_MOVES_LOCK:
		new = key not in table
		table[key] = value
		table.move_to_end(key)
		if table is VERSION_MOVES:
			held = sum(moves.rows for moves in table.values())
			while len(table) > 1 and held > VERSION_MOVES_ROWS_KEPT:
				held -= table.popitem(last=False)[1].rows
		while len(table) > VERSION_MOVES_KEPT:
			table.popitem(last=False)
	return new

# goes with the 0.54 reader
def forget_version_moves(version_path:str) -> None:
	'''Drop what VERSION_MOVES and VERSION_MOVES_WARNED hold for the version at version_path, as pruning removed it.'''
	version_path = os.path.abspath(version_path)
	with VERSION_MOVES_LOCK:
		for table in (VERSION_MOVES, VERSION_MOVES_WARNED):
			for key in [key for key in table if key[0] == version_path]:
				del table[key]

# goes with the 0.54 reader
def read_recorded_monitor_paths(job_vault:str, timeout:float = 1) -> tuple:
	'''
	(record, locked) for recorded_monitor_paths(), waiting up to timeout seconds for a lock on the manifest: locked
	says that record is None because a write holds the manifest, as a big backup's does, so a read later can succeed.
	'''
	path = os.path.join(job_vault, MANIFEST_FILE_NAME)
	if not os.path.exists(path):
		return [], False
	try:
		# quoted as bytes, so a vault path that is not UTF-8 is opened as it is
		conn = sqlite3.connect(f'file:{urllib.parse.quote(os.fsencode(path))}?mode=ro', uri=True, timeout=timeout)
		try:
			row = conn.execute("SELECT value FROM meta WHERE key = 'monitor_paths'").fetchone()
		finally:
			conn.close()
		return ([] if row is None else [(int(number), stored_name(monitor)) for number, monitor in json.loads(row[0])]), False
	except sqlite3.DatabaseError as e:
		if 'not a database' in str(e) or 'malformed' in str(e) or 'no such table' in str(e):
			# started over when next opened, with no record
			return [], False
		return None, isinstance(e, sqlite3.OperationalError) and ('locked' in str(e) or 'busy' in str(e))
	except (OSError, ValueError, TypeError):
		return None, False

# goes with the 0.54 reader
def recorded_monitor_paths(job_vault:str):
	'''
	The monitored paths the versions of job_vault were written under, as VaultManifest.monitor_paths records them,
	read without changing the manifest: [] when it records none (no manifest, versions written before 0.44, or one
	started over), None when it cannot be read now (locked for over a second, say).
	'''
	return read_recorded_monitor_paths(job_vault)[0]

# goes with the 0.54 reader
def read_command_layout(job_vault:str, timeout:float) -> tuple:
	'''
	(layout, state) as a command reads the manifest of job_vault, read-only and waiting up to timeout seconds for a lock.
	state is 'read', with layout the one recorded (None with no manifest, or one that is no database: it records nothing),
	'locked' while a write holds the manifest, so a read later can succeed, or 'unread' when it gave no answer.
	'''
	path = os.path.join(job_vault, MANIFEST_FILE_NAME)
	if not os.path.exists(path):
		return None, 'read'
	try:
		# quoted as bytes, so a vault path that is not UTF-8 is opened as it is
		conn = sqlite3.connect(f'file:{urllib.parse.quote(os.fsencode(path))}?mode=ro', uri=True, timeout=timeout)
		try:
			row = conn.execute("SELECT value FROM meta WHERE key = 'layout'").fetchone()
		finally:
			conn.close()
		return (None if row is None else row[0]), 'read'
	except sqlite3.DatabaseError as e:
		if 'not a database' in str(e) or 'malformed' in str(e) or 'no such table' in str(e):
			return None, 'read'
		return None, 'locked' if isinstance(e, sqlite3.OperationalError) and ('locked' in str(e) or 'busy' in str(e)) else 'unread'
	except OSError:
		return None, 'unread'

# goes with the 0.54 reader
def read_vault_layout_for_command(job_vault:str, stream = None) -> 'str | None':
	'''
	The layout the manifest of job_vault records, for the history and restore commands, None when it records none: a vault not
	yet migrated, or a manifest that is lost. Nothing in the vault is changed. While a write of the daemon holds the manifest it
	waits, saying so once on stream (sys.stderr as it is now when None); None, said once too,
	when it cannot be read for any other reason. Each try waits RESTORE_WAIT_SECONDS at most, so a stop signal a restore turned
	into RESTORE_STOP ends the wait soon after, as a KeyboardInterrupt.
	'''
	stream = sys.stderr if stream is None else stream
	layout, state = read_command_layout(job_vault, 0)
	if state == 'locked':
		print(f'Waiting for reverberator to finish writing the vault database of {job_vault}', file=stream, flush=True)
	while state == 'locked':
		if RESTORE_STOP.is_set():
			raise KeyboardInterrupt
		layout, state = read_command_layout(job_vault, RESTORE_WAIT_SECONDS)
	if state == 'unread':
		print("Note: the vault's layout cannot be read; links of either kind are followed by their text", file=stream, flush=True)
	return layout

# goes with the 0.54 reader
def written_under(monitor_paths:list, number:int, monitor_path:str) -> str:
	'''
	The monitored path the version numbered number was written under: the last of monitor_paths ([first version,
	path], oldest first) starting at or below it. A version below the first pair, written before 0.44 recorded any, is
	taken for the first pair's path, the one the job had when the record began, as the job's path now (monitor_path,
	used only when nothing is recorded, None when not known) may have changed since.

	Examples:
		>>> pairs = [(0, '/a'), (3, '/b')]
		>>> [written_under(pairs, n, '/now') for n in (0, 2, 3, 9)], written_under([(4, '/b')], 2, '/now'), written_under([], 2, '/now')
		(['/a', '/a', '/b', '/b'], '/b', '/now')
	'''
	found = monitor_paths[0][1] if monitor_paths else monitor_path
	for first, path in monitor_paths:
		if first <= number:
			found = path
	return found

# goes with the 0.54 reader
class VersionMoves:
	'''
	A version's move rows, applied in their order, and the rels its rows land on, which tell its chain links from
	users' symlinks of the same form (vault_chain_hop()). moves holds them as (source_rel, dest_rel, is_folder): rels
	of the monitored path the version was written under, with no leading /, a folder's ending with /, and source_rel
	None for a move row without a source. Rows whose event is move are the moves; an escalated create or modify
	carrying a source renamed nothing in the vault. The rels every row of any event lands on (the monitored root's
	own left out) are kept by their hash, which explains() asks, or not at all for the version being written, every
	entry of which its moves explain. usable is False when the rows cannot tell: the change list is missing,
	unreadable, cut short (its last line unended, as by a crash in the middle of an append, before 0.44 wrote change
	lists whole) or holds no rows (every version after the first has one), or a row lies outside the monitored path;
	why says which.
	of_committed() reads a committed version's change list, once, when first asked; applied() takes the moves the
	replay of the version being written has made, before its change list exists. takes(), touches() and
	lands_without_source() answer by indexes of the moves (_index()), visiting only the moves that apply to a path, so
	telling a link costs no scan of every move.

	Examples:
		>>> moves = VersionMoves.applied([('d/x', 'e/x', False), ('d/', 'f/', True), ('f/y', 'y', False), (None, 'n/', True)])
		>>> moves.usable, moves.takes('d/x', 'e/x'), moves.takes('d/z/w', 'f/z/w'), moves.takes('d/y', 'y'), moves.takes('d/x', 'f/x')
		(True, True, True, True, False)
		>>> moves.takes('a', 'a'), moves.takes('a', 'n/a'), moves.takes('a', 'n/b/c')
		(True, None, None)
		>>> moves.touches('d/x'), moves.touches('d/q'), moves.touches('e/x'), moves.touches('a')
		(True, True, False, False)
		>>> rows = VersionMoves(moves=[], landed={'a/', 'b/x'})
		>>> rows.explains('a/u/v'), rows.explains('b/x'), rows.explains('b/y'), moves.explains('anything')
		(True, True, False, True)
	'''
	def __init__(self, moves:list = None, usable:bool = True, why:str = '', key:tuple = None, change_list_folder:str = None,
			landed = None):
		self._moves = moves
		self._landed = None if landed is None else frozenset(hash(rel) for rel in landed)
		self._usable = usable
		self.why = why
		# (version folder, the monitored path its rows are read under) of a committed version; None for the version
		# being written
		self.key = key
		# the job vault to find a committed version's change list in, until it is read
		self._job_vault = change_list_folder
		self.rows = 0
		self._lock = threading.Lock()
		# the indexes of the moves (_index()), up to the first _indexed of them: a file move's source -> the positions of
		# the moves from it (an int for one, a list in order for more), a folder move's source (ending with /) -> the
		# same, and the dests of the move rows without a source, their / stripped
		self._index_lock = threading.Lock()
		self._indexed = 0
		self._file_sources = {}
		self._folder_sources = {}
		# the same for the dests of the moves with a source: a file move's dest, a folder move's dest (ending with /)
		self._file_dests = {}
		self._folder_dests = {}
		self._sourceless = set()

	@classmethod
	def of_committed(cls, job_vault:str, version_path:str, monitor_path:str, monitor_paths:list = None) -> 'VersionMoves':
		'''
		The moves of the committed version at version_path, as its change list records them under the monitored path
		the version was written under (written_under()): by monitor_paths (VaultManifest.monitor_paths; read from
		job_vault's manifest when None), or monitor_path, the job's path now, when they record none. When the record
		cannot be read (the manifest locked, say), or no path is known, the rows cannot be used: read under a path they
		were not written under, they could refuse a real chain link. Kept by the version and the path its rows are read
		under, so an answer read under one path is never given for another. The list is found by listing job_vault for
		the version folder's name, not by the sizes its name records, and is read when an answer first needs it: a
		version whose links all sit where the text says needs no rows.
		'''
		version_path = os.path.abspath(version_path)
		recorded = recorded_monitor_paths(job_vault) if monitor_paths is None else monitor_paths
		if recorded is None:
			return cls.unreadable_record(version_path)
		number = vault_version_number(os.path.basename(version_path))
		monitor = written_under(recorded, -1 if number is None else number, monitor_path)
		if monitor is None:
			return cls(moves=[], usable=False, why='the monitored path it was written under is not known', key=(version_path, ''))
		key = (version_path, os.path.abspath(monitor))
		with VERSION_MOVES_LOCK:
			known = VERSION_MOVES.get(key)
			if known is not None:
				VERSION_MOVES.move_to_end(key)
				return known
		return cls(moves=None, usable=False, key=key, change_list_folder=os.path.abspath(job_vault), landed=())

	@classmethod
	def unreadable_record(cls, version_path:str) -> 'VersionMoves':
		'''The moves of the committed version at version_path when the record of monitored paths cannot be read.'''
		return cls(moves=[], usable=False, why='the record of the monitored paths its versions were written under cannot be read', key=(os.path.abspath(version_path), ''))

	@classmethod
	def applied(cls, moves:list) -> 'VersionMoves':
		'''
		The moves the replay of the version being written has applied, as (source_rel, dest_rel, is_folder) in its
		order. The replay made every entry of the version, so a link they do not explain is not one of its chain links.
		moves is the replay's own list, not a copy: a move it applies later is seen too, as the replay appends each one
		before anything reads the links it renamed.
		'''
		return cls(moves=moves if isinstance(moves, list) else list(moves), usable=True)

	def _read(self) -> None:
		'''Read a committed version's moves, the first time they are asked for.'''
		with self._lock:
			if self._job_vault is None:
				return
			version_path, monitor = self.key
			moves, landed, why, lasting = read_version_moves(self._job_vault, version_path, monitor)
			self._moves, self._usable, self.why = moves or [], moves is not None, why
			self._landed = landed
			# what it holds: a rel for each row landing somewhere, and the moves among them
			self.rows = max(len(self._moves), len(landed))
			self._job_vault = None
		if lasting:
			remember_version_moves(VERSION_MOVES, self.key, self)

	@property
	def moves(self) -> list:
		self._read()
		return self._moves

	@property
	def usable(self) -> bool:
		self._read()
		return self._usable

	def _index(self) -> list:
		'''
		The moves, with the indexes brought up to them: the replay appends to the list of the version being written, so
		the moves added since the last call are indexed now (the list only grows). Returns the moves.
		'''
		moves = self.moves
		if self._indexed == len(moves):
			return moves
		with self._index_lock:
			assert self._indexed <= len(moves), 'the moves of a version only grow'
			for at in range(self._indexed, len(moves)):
				source, dest, is_folder = moves[at]
				if source is None:
					self._sourceless.add(dest.rstrip('/'))
					continue
				for table, key in ((self._folder_sources if is_folder else self._file_sources, source),
						(self._folder_dests if is_folder else self._file_dests, dest)):
					held = table.get(key)
					if held is None:
						table[key] = at
					elif isinstance(held, int):
						table[key] = [held, at]
					else:
						held.append(at)
			self._indexed = len(moves)
		return moves

	@staticmethod
	def _first_after(held, after:int):
		'''The first position in held (an int, a list in order, or None) above after; None when there is none.'''
		if held is None:
			return None
		if isinstance(held, int):
			return held if held > after else None
		at = bisect.bisect_right(held, after)
		return held[at] if at < len(held) else None

	def _next_move(self, path:str, after:int):
		'''
		The position of the first move after position after that applies to path: a file move from path itself, or a
		folder move from a folder above it (its source a prefix of path ending with /); None when none does.
		'''
		found = self._first_after(self._file_sources.get(path), after)
		if self._folder_sources:
			at = path.find('/')
			while at != -1:
				candidate = self._first_after(self._folder_sources.get(path[:at + 1]), after)
				if candidate is not None and (found is None or candidate < found):
					found = candidate
				at = path.find('/', at + 1)
		return found

	def _next_landing(self, path:str, after:int):
		'''
		The position of the first move after position after that lands on path: a file move whose dest is path, or a
		folder move whose dest is a folder above it (ending with /); None when none does.
		'''
		found = self._first_after(self._file_dests.get(path), after)
		if self._folder_dests:
			at = path.find('/')
			while at != -1:
				candidate = self._first_after(self._folder_dests.get(path[:at + 1]), after)
				if candidate is not None and (found is None or candidate < found):
					found = candidate
				at = path.find('/', at + 1)
		return found

	def lands_without_source(self, rel:str) -> bool:
		'''Whether a move row without a source lands on rel or on a folder above it.'''
		self._index()
		if not self._sourceless:
			return False
		if rel in self._sourceless:
			return True
		at = rel.find('/')
		while at != -1:
			if rel[:at] in self._sourceless:
				return True
			at = rel.find('/', at + 1)
		return False

	def takes(self, source_rel:str, dest_rel:str) -> 'bool | None':
		'''
		Whether the moves, applied in order to a file or to a folder and what is under it, take source_rel to dest_rel;
		None when that cannot be told, as a move row without a source lands on dest_rel or a folder above it. Only the
		moves that apply to the path, as it is at each, are visited, found by the indexes (_next_move()).
		'''
		if self.lands_without_source(dest_rel):
			return None
		moves = self._index()
		path = source_rel
		at = -1
		while True:
			at = self._next_move(path, at)
			if at is None:
				return path == dest_rel
			source, dest, is_folder = moves[at]
			path = dest + path[len(source):] if is_folder else dest

	def place(self, rel:str) -> tuple:
		'''
		(where the moves, applied in order, take rel, whether any did): rel itself and False when none applies. where is
		None when a move lands on the path rel has at that point, or on a folder above it, without taking it (a move
		over it, or a folder moved onto it): rel is gone from the version, whichever way the files are visited. A move
		row without a source moves nothing.

		Examples:
			>>> moves = VersionMoves.applied([('d/x', 'e/x', False), ('d/', 'f/', True), ('f/y', 'y', False)])
			>>> moves.place('d/x'), moves.place('d/y'), moves.place('d/z/w'), moves.place('a')
			(('e/x', True), ('y', True), ('f/z/w', True), ('a', False))
			>>> moves = VersionMoves.applied([('d/g', 'd/h', False), ('d/', 'e/', True), ('c', 'e/h', False)])
			>>> moves.place('d/g'), moves.place('d/h'), moves.place('d/k'), moves.place('c')
			((None, True), (None, True), ('e/k', True), ('e/h', True))
		'''
		moves = self._index()
		path, at = rel, -1
		touched = False
		while True:
			taking, landing = self._next_move(path, at), self._next_landing(path, at)
			if landing is not None and (taking is None or landing < taking):
				return None, True
			if taking is None:
				return path, touched
			source, dest, is_folder = moves[taking]
			path = dest + path[len(source):] if is_folder else dest
			touched, at = True, taking

	def touches(self, rel:str) -> bool:
		'''Whether any move applies to rel, itself or a folder above it: the first one to do so meets rel unmoved.'''
		self._index()
		return self._next_move(rel, -1) is not None

	def tells(self, named:str, rel:str, version_name:str) -> tuple:
		'''
		(verdict, why) for a link of the chain form at rel naming named in the version below, whose text is not the one
		the referenced copy writes at rel, by usable rows: True for a chain link, the moves taking named to rel (rel
		being named takes a move too, such as away and back); False for a user's symlink, a row landing on rel or a
		folder above it otherwise; None when that cannot be told, as no row lands there, or a move row without a
		source does (vault_chain_hop()). why says why for None, naming the version as version_name.
		'''
		taken = self.takes(named, rel)
		if taken is None:
			return None, f'a move without a source in {version_name} lands on {rel}'
		# a link at its own path with another depth's text is one only when a move took it away and back
		if taken and (named != rel or self.touches(named)):
			return True, ''
		if self.explains(rel):
			return False, ''
		return None, f'no row of {version_name} lands on {rel}, so its rows may be of another monitored path'

	def explains(self, rel:str) -> bool:
		'''
		Whether a row of the version, of any event, lands on rel or on a folder above it, so the rows account for what
		the version holds there. A user's symlink always has one: the create that copied it or a folder above it, a
		fix of the verification or a full comparison's create. A chain link under rows of another monitored path
		(shifted, when no record says which path the version was written under) has none, short of a collision.
		'''
		self._read()
		if self._landed is None:
			return True
		if hash(rel) in self._landed or hash(rel + '/') in self._landed:
			return True
		parts = rel.split('/')
		return any(hash('/'.join(parts[:depth]) + '/') in self._landed for depth in range(1, len(parts)))

# goes with the 0.54 reader
def change_list_rows_ended(change_list:str) -> tuple:
	'''
	(ended, complete_rows) of the change list at change_list: whether its last line ends with a line feed, and, when it
	does not, how many rows came whole before the cut (its header not counted). complete_rows is None when ended.
	'''
	with open(change_list, 'rb') as f:
		f.seek(0, os.SEEK_END)
		if not f.tell():
			return False, 0
		f.seek(-1, os.SEEK_END)
		if f.read(1) == b'\n':
			return True, None
		f.seek(0)
		lines = sum(chunk.count(b'\n') for chunk in iter(lambda: f.read(1 << 20), b''))
	return False, max(lines - 1, 0)

# goes with the 0.54 reader
def read_change_list_moves(change_list:str, monitor:str) -> tuple:
	'''
	(moves, landed, why, lasting, had_rows) for read_version_moves(), from the one change list at change_list, under
	the monitored path monitor (absolute and normalised). landed holds hashes of the rels.
	'''
	prefix = monitor if monitor.endswith('/') else monitor + '/'
	def rel_of(path:str):
		# the rule's monitored path as typed made the row, so './' or '//' in it are read as the path they name
		folder = path.endswith('/')
		path = os.path.normpath(path)
		if path == monitor:
			return ''
		return path[len(prefix):] + ('/' if folder else '') if path.startswith(prefix) else None
	moves = []
	landed = set()
	rows = 0
	try:
		ended, complete_rows = change_list_rows_ended(change_list)
		if not ended:
			# told before any row, as its last row may have lost its source, or more of its path
			return None, frozenset(), 'its change list was cut short in its last row', True, complete_rows > 0
		for row in iter_change_list(change_list):
			rows += 1
			dest = rel_of(row.path)
			source = None if row.source_path is None else rel_of(row.source_path)
			if dest is None or (row.source_path is not None and source is None):
				return None, frozenset(), f'a row outside {monitor} ({row.path if dest is None else row.source_path}), which it was backed up from', True, True
			if dest:
				landed.add(hash(dest))
			if row.event == 'move':
				is_folder = dest.endswith('/')
				# the daemon writes a folder move's source with its /, which a hand-edited list may lack: every folder source ends with /
				moves.append((source + '/' if is_folder and source is not None and not source.endswith('/') else source, dest, is_folder))
	except (OSError, ValueError) as e:
		return None, frozenset(), f'its change list cannot be read: {e}', False, False
	if not rows:
		return None, frozenset(), 'its change list has no rows', True, False
	return moves, frozenset(landed), '', True, True

# goes with the 0.54 reader
def rows_dropping(change_list:str, monitor:str) -> tuple:
	r"""
	(deleted, landed) of the change list at change_list, read under monitor, the monitored path its version was written
	under (absolute and normalised), as rels for the check of a prune cut off before its flush (decrement_stepper()):
	deleted, the paths of its deletes that its replay runs before its moves (every delete but one at or above the
	source of a move listed before it, which the replay runs after that move, and one under a folder such a move took
	away: listed after the move, it is taken for a row naming what was made at that place since (the verification's, which
	come after the moves), not the file of the version below; when it does name that file, as for a folder moved into
	the old path and a file deleted there, the repair brings the file back, an extra file and never a lost copy, which
	docs/limitations.md records), a folder's ending with /; landed, the
	files its create, modify, move and recopy rows land on. A file of the version below is gone from this version only
	through one of those: a delete of it or of a folder above it, or, when no move took it, a row landing on it. Raises
	ValueError for a row outside monitor, OSError when the list cannot be read.

	Examples:
		>>> folder = tempfile.mkdtemp(prefix='reverb_doctest_')
		>>> change_list = os.path.join(folder, 'list')
		>>> rows = [['/m/y', '', 'move', '/m/d/g'], ['/m/d/', '', 'delete', ''], ['/m/e', '', 'delete', ''], ['/m/f', '', 'modify', ''], ['/m/n/', '', 'create', ''],
		... ['/m/q/', '', 'move', '/m/p/'], ['/m/p/', '', 'create', ''], ['/m/p/x', '', 'delete', '']]
		>>> _ = open(change_list, 'w').write('header\n' + ''.join('\0'.join(row) + '\n' for row in rows))
		>>> deleted, landed = rows_dropping(change_list, '/m')
		>>> sorted(deleted), sorted(landed)
		(['e'], ['f', 'y'])
		>>> shutil.rmtree(folder)
	"""
	prefix = monitor if monitor.endswith('/') else monitor + '/'
	def rel_of(path:str) -> str:
		folder = path.endswith('/')
		path = os.path.normpath(path)
		if path == monitor:
			return ''
		if not path.startswith(prefix):
			raise ValueError(f'a row outside {monitor} ({path}), which it was backed up from')
		return path[len(prefix):] + ('/' if folder else '')
	def under_moved_folder(rel:str) -> bool:
		# whether rel lies strictly under a folder a move listed so far took away
		at = rel.find('/')
		while at != -1 and at + 1 < len(rel):
			if rel[:at + 1] in folder_sources:
				return True
			at = rel.find('/', at + 1)
		return False
	deleted, landed = set(), set()
	# the sources of the moves listed so far, and every folder at or above one of them, ending with /; the sources of the
	# folder moves
	sources, above_sources, folder_sources = set(), set(), set()
	for row in iter_change_list(change_list):
		rel = rel_of(row.path)
		if row.event == 'move' and row.source_path is not None:
			source = rel_of(row.source_path)
			sources.add(source)
			if rel.endswith('/'):
				folder_sources.add(source.rstrip('/') + '/')
			at = source.find('/')
			while at != -1:
				above_sources.add(source[:at + 1])
				at = source.find('/', at + 1)
		if row.event == 'delete':
			if rel and rel not in sources and rel.rstrip('/') + '/' not in above_sources and not under_moved_folder(rel):
				deleted.add(rel)
		elif row.event in ('create', 'modify', 'move', 'recopy') and rel and not rel.endswith('/'):
			landed.add(rel)
	return deleted, landed

# goes with the 0.54 reader
def read_version_moves(job_vault:str, version_path:str, monitor:str) -> tuple:
	'''
	(moves, landed, why, lasting) for VersionMoves.of_committed(): the move rows of the change list of the version at
	version_path, which job_vault is listed for, as (source_rel, dest_rel, is_folder) under monitor, the monitored path
	it was written under (absolute and normalised), and the hashes of the rels all its rows land on; moves is None, and
	why says why, when the rows cannot be used. lasting says whether every list was read in full, so the answer is the
	same every time. Of two lists for one version (a prune before 0.44 made a header-only one when the name it worked out
	from the recorded sizes was not there), the one with rows counts.
	'''
	name = os.path.basename(version_path)
	try:
		change_lists = sorted(entry for entry in os.listdir(job_vault) if (parse_change_list_name(entry) or (None, None))[1] == name)
	except (OSError, ValueError) as e:
		return None, frozenset(), f'the job vault cannot be listed: {e}', False
	if not change_lists:
		return None, frozenset(), 'it has no change list', False
	read = [read_change_list_moves(os.path.join(job_vault, entry), monitor) for entry in change_lists]
	moves, landed, why, _, _ = next((found for found in read if found[4]), read[0])
	return moves, landed, why, all(found[3] for found in read)

# goes with the 0.54 reader
class UnexplainedChainLink(UncheckedVaultLink):
	'''
	A link of the chain form whose version's rows neither take it there nor account for it otherwise: no row lands on
	it or a folder above it, or a move row without a source does. Such a link can be a chain link under rows that
	cannot reveal it, so pruning and reading follow target, the hop its text names, as for a chain link.
	'''
	def __init__(self, message:str, target:str):
		super().__init__(message)
		self.target = target

# goes with the 0.54 reader
def vault_chain_hop(job_vault:str, link_path:str, link_text:str, moves:VersionMoves) -> 'str | None':
	'''
	Where the link at link_path with link_text leads if it is a chain link of its version, whose moves are moves; else
	None, as for a user's symlink backed up as one. Raises UncheckedVaultLink, and nothing else, when that cannot be
	told: UnexplainedChainLink, carrying the hop, when the rows cannot tell. With R the link's path in its version, R'
	the path its text names in the version below and u its count of ../, a link the text rule takes (relative, of the
	form parse_chain_text() reads, naming the previous version's folder by its whole name, and real folders from it down
	to the target's parent, by is_real_folder_under(), so a backed-up folder symlink never leads out of it), whose target
	is not a real folder (the daemon links files only), is a chain link when:
	- R' is R and u is R's own depth + 1, the text the referenced copy writes: no rows are read;
	- else, when the moves take R' to R. Any u is then fine, as a retarget that failed, or a daemon before 0.39, keeps
	  the old text; R' being R takes a move too, such as away and back.
	It is not one when the moves do not take it there and a row of the version lands on R or a folder above it, as
	every user's symlink has one (VersionMoves.explains()). With no such row, or with a move row without a source
	landing there, that cannot be told: the rows of a version written under a monitored path that no record names
	may be shifted. A version whose rows cannot be used (usable is False) goes by the text alone, u not counted, as
	refusing a moved chain link would lose its copy; one warning is logged for each such version.

	Examples:
		>>> import tempfile
		>>> job_vault = tempfile.mkdtemp()
		>>> os.makedirs(os.path.join(job_vault, 'V3--2021-01-01_00-00-00_-0800', 'a', 'f'))
		>>> link_path = os.path.join(job_vault, 'V4--2021-01-02_00-00-00_-0800', 'a', 'u')
		>>> none, moved = VersionMoves.applied([]), VersionMoves.applied([('b/u', 'a/u', False)])
		>>> vault_chain_hop(job_vault, link_path, '../../V3--2021-01-01_00-00-00_-0800/a/u', none)[len(job_vault):]
		'/V3--2021-01-01_00-00-00_-0800/a/u'
		>>> [vault_chain_hop(job_vault, link_path, text, none) for text in ('../V3--2021-01-01_00-00-00_-0800/a/u',
		...     '../../V3--2021-01-01_00-00-00_-0800/b/u', '../../V3--2021-01-01_00-00-00_-0800/a/f',
		...     job_vault + '/V3--2021-01-01_00-00-00_-0800/a/u')]
		[None, None, None, None]
		>>> os.symlink(job_vault, os.path.join(job_vault, 'V3--2021-01-01_00-00-00_-0800', 'l'))
		>>> [vault_chain_hop(job_vault, link_path, text, BY_THE_TEXT) for text in ('../../V3--2021-01-01_00-00-00_-0800/l/u',
		...     '../../V3--2020-01-01_00-00-00_-0800/a/u', '../../V2--2021-01-01_00-00-00_-0800/a/u', 'u', '../../../etc/u')]
		[None, None, None, None, None]
		>>> vault_chain_hop(job_vault, link_path, '../V3--2021-01-01_00-00-00_-0800/missing/u', BY_THE_TEXT)[len(job_vault):]
		'/V3--2021-01-01_00-00-00_-0800/missing/u'
		>>> [vault_chain_hop(job_vault, link_path, text, moved)[len(job_vault):] for text in ('../../V3--2021-01-01_00-00-00_-0800/b/u',
		...     '../V3--2021-01-01_00-00-00_-0800/b/u')]
		['/V3--2021-01-01_00-00-00_-0800/b/u', '/V3--2021-01-01_00-00-00_-0800/b/u']
		>>> try:
		...     vault_chain_hop(job_vault, link_path, '../../V3--2021-01-01_00-00-00_-0800/b/u', VersionMoves(moves=[], landed={'c/'}))
		... except UnexplainedChainLink as e:
		...     print('cannot tell, by the text', e.target[len(job_vault):])
		cannot tell, by the text /V3--2021-01-01_00-00-00_-0800/b/u
		>>> import shutil; shutil.rmtree(job_vault)
	'''
	name = ''
	if link_text.startswith('../') and link_path.startswith('/') and job_vault.startswith('/'):
		# the text the referenced copy writes, told as text: the ../ of R's own depth + 1, the name of the version below,
		# then R itself, whose parts abspath() left none of '', '.' or '..'. parse_chain_text() reads it as just that
		vault, link_abs = os.path.abspath(job_vault), os.path.abspath(link_path)
		version_name, _, rel = link_abs[len(vault) + 1:].partition('/')
		ups = rel.count('/') + 1
		if rel and len(vault) > 1 and link_abs.startswith(vault + '/'):
			name = link_text[3 * ups:-len(rel) - 1]
		if name and '/' not in name and link_text.startswith('../' * ups) and link_text.endswith('/' + rel) and is_previous_version_name(name, version_name):
			named = rel
			top = f'{vault}/{name}'
			target = f'{top}/{rel}'
			folder = f'{top}/{rel.rpartition("/")[0]}' if ups > 1 else top
		else:
			name = ''
	if not name:
		# the text rule, keeping the parse: relative, the previous version's whole name, real folders on the way
		parsed = None if os.path.isabs(link_text) else parse_chain_text(job_vault, link_text, link_path)
		if parsed is None:
			return None
		name, named_parts, ups = parsed
		vault = os.path.abspath(job_vault)
		target = os.path.join(vault, name, *named_parts)
		version_name, _, rel = os.path.abspath(link_path)[len(vault) + 1:].partition('/')
		named = '/'.join(named_parts)
		top, folder = os.path.join(vault, name), os.path.dirname(target)
	if not is_real_folder_under(top, folder):
		return None
	# told before any row, so no row can make pruning rename a folder onto a link
	try:
		if stat.S_ISDIR(os.lstat(target).st_mode):
			# the daemon links files only, and makes every folder a real one
			return None
	except (FileNotFoundError, NotADirectoryError):
		# a chain link whose copy is gone is still one
		pass
	except OSError as e:
		if e.errno == errno.ENAMETOOLONG:
			# a name too long to use: the daemon reaches its copies by path, so none is behind it
			return None
		raise UncheckedVaultLink(e) from e
	except ValueError as e:
		raise UncheckedVaultLink(e) from e
	if named == rel and ups == rel.count('/') + 1:
		return target
	if not moves.usable:
		# a prune asks on several threads at once: one alone logs it
		if moves.key is not None and moves.key not in VERSION_MOVES_WARNED and remember_version_moves(VERSION_MOVES_WARNED, moves.key, None):
			backuperTeeLogToTl(path=moves.key[0],warning=True,message=f'Telling the moved links of {version_name} by their text alone, as its moves cannot be used: {moves.why}')
		return target
	verdict, why = moves.tells(named, rel, version_name)
	if verdict is None:
		raise UnexplainedChainLink(why, target)
	return target if verdict else None

# the moves of a version none are read for: its links go by the text alone, with no warning
# goes with the 0.54 reader
BY_THE_TEXT = VersionMoves(moves=[], usable=False, why='its links are followed by their text')

# goes with the 0.54 reader
class CommittedMoves:
	'''
	VersionMoves.of_committed() of a version of vault (a VaultMoves), made when an answer first needs it, so a link
	sitting where its text says, which needs no rows, never has the record of monitored paths read either.
	'''
	def __init__(self, vault:'VaultMoves', version_path:str):
		self._vault = vault
		self._version_path = version_path
		self._moves = None
		self._lock = threading.Lock()

	def _get(self) -> VersionMoves:
		with self._lock:
			if self._moves is None:
				recorded = self._vault.record()
				if recorded is None:
					self._moves = VersionMoves.unreadable_record(self._version_path)
				else:
					self._moves = VersionMoves.of_committed(self._vault.job_vault, self._version_path, self._vault.monitor_path, recorded)
			return self._moves

	def __getattr__(self, name):
		return getattr(self._get(), name)

# goes with the 0.54 reader
class VaultMoves:
	'''
	The VersionMoves of the versions of job_vault, each asked for once and held for a whole pass (a removal of the
	oldest version, a history, a restore, a backup's reads of the vault), so a pass reads each change list once,
	however few VERSION_MOVES keeps meanwhile; release() lets a pass that is done with a version drop it. monitor_paths
	is the record of the monitored paths the versions were written under (VaultManifest.monitor_paths: the daemon's
	own connection gives it, as a read of its own could find the manifest locked by the daemon's own write); when None
	it is read_record(job_vault) (recorded_monitor_paths() when None), once, the first time a link needs rows.
	monitor_path is the job's path now, None when not known. writing is the folder of the version a backup is writing,
	which has no change list yet: its links are told by applied, the moves its replay has applied
	(VersionMoves.applied()), or when None by their text alone, with no warning, as before 0.44.
	'''
	def __init__(self, job_vault:str, monitor_path:str = None, monitor_paths:list = None, writing:str = None, read_record = None,
			applied:VersionMoves = None):
		self.job_vault = os.path.abspath(job_vault)
		self.monitor_path = monitor_path
		self.monitor_paths = monitor_paths
		self.writing = None if writing is None else os.path.abspath(writing)
		self.applied = applied
		self._read_record = recorded_monitor_paths if read_record is None else read_record
		self._record_read = monitor_paths is not None
		self._held = {}
		self._lock = threading.Lock()
		self._record_lock = threading.Lock()

	def record(self):
		'''The record of monitored paths, read the first time it is asked for; None when it cannot be read.'''
		with self._record_lock:
			if not self._record_read:
				self.monitor_paths = self._read_record(self.job_vault)
				self._record_read = True
			return self.monitor_paths

	def of(self, version) -> VersionMoves:
		'''The moves of version: a version folder's path, or anything with one as its path, such as a KeptVersion.'''
		path = os.path.abspath(getattr(version, 'path', version))
		with self._lock:
			held = self._held.get(path)
		if held is not None:
			return held
		if path == self.writing:
			moves = VersionMoves(moves=[], usable=False, why='it is being written') if self.applied is None else self.applied
		else:
			moves = CommittedMoves(self, path)
		with self._lock:
			return self._held.setdefault(path, moves)

	def release(self, version) -> None:
		'''Drop what is held for version (as of() takes it), once the pass will not ask for it again.'''
		with self._lock:
			self._held.pop(os.path.abspath(getattr(version, 'path', version)), None)

def same_contents(source_path:str, path:str) -> bool:
	'''
	Whether path, in the tree, holds the contents of the monitored entry at source_path, as the comparison judges them
	(compare_monitor_entry(): the same link text, or the same size, mtime and tail). An entry with other contents, as a swap
	the collapse cannot replay leaves one, never takes source_path's metadata, which would be another file's there. One
	that cannot be looked at does not.
	'''
	try:
		source, end = os.lstat(source_path), os.lstat(path)
		if stat.S_IFMT(source.st_mode) != stat.S_IFMT(end.st_mode):
			return False
		if stat.S_ISLNK(source.st_mode):
			return os.readlink(source_path) == os.readlink(path)
		return (source.st_size, source.st_mtime_ns) == (end.st_size, end.st_mtime_ns) and hash_file(source_path,source.st_size) == hash_file(path,end.st_size)
	except OSError:
		return False

def record_vouches(record:'ManifestRecord', source_path:str, path:str = None) -> bool:
	'''
	Whether a row's record (checked or unchecked) says the copy at path holds the monitored file at source_path: the
	monitored file has the recorded size, mtime and tail, and the copy (not checked when path is None) still has the
	recorded size and mtime. A moved mtime never vouches, as a write through a mapping moves only the mtime and raises no
	event. A row moves with its inode, and only when the version's rename is made, so its record describes the inode at its
	place: an entry a swap left at another file's place vouches only when the monitored file matches that inode. One that
	cannot be looked at does not.
	'''
	if record is None or record.kind != 'f':
		return False
	try:
		source = os.lstat(source_path)
		if source.st_mtime_ns != record.mtime_ns:
			return False
		if path is not None:
			end = os.lstat(path)
			if (record.size, record.mtime_ns) != (end.st_size, end.st_mtime_ns):
				return False
		return stat.S_ISREG(source.st_mode) and source.st_size == record.size and hash_file(source_path,source.st_size) == record.hash
	except OSError:
		return False

def attribs_to_copy(backup_entries:dict, manifest:'VaultManifest', monitor_path:str, version_path:str) -> set:
	'''
	The paths of the file attrib entries of backup_entries that the replay copies under only_sync_attributes, read before
	it from version_path, the latest version: the entry holds other contents than the monitored file, and the row's record
	does not vouch for it (record_vouches()). An entry a move of the batch before it lands on or under is read where the
	latest version has it, with that row's record, as the row travels with the inode to where the attrib applies: back
	through each such move, the last first, as the replay makes the moves in their order in backup_entries before the
	changes after them (mv d x; mv x/m a reads a/big at d/m/big). The size limit counts these copies.
	'''
	# each move by where it lands, with its place among the entries
	moved_from = {path: (index, values.source_path) for index, (path, values) in enumerate(backup_entries.items())
		if values.event == 'move' and values.source_path}
	root = len(monitor_path.rstrip('/'))
	def moved_before(path, bound):
		# the last move before the entry at bound that landed on path or a folder above it, as (index, destination,
		# source), or None. path and each folder above it, so it costs the path's depth
		last = None
		while True:
			found = moved_from.get(path)
			if found is not None and found[0] < bound and (last is None or found[0] > last[0]):
				last = (found[0], path, found[1])
			parent = path.rstrip('/').rpartition('/')[0]
			if len(parent) <= root:
				return last
			path = parent + '/'
	def latest_place(path, bound):
		# where the latest version has the entry at path and bound
		while moved_from:
			hop = moved_before(path, bound)
			if hop is None:
				break
			bound, landed, source = hop
			path = source + path[len(landed):]
		return path
	copied = set()
	for index, (path, values) in enumerate(backup_entries.items()):
		if values.event != 'attrib' or path.endswith('/'):
			continue
		rel = os.path.relpath(latest_place(path, index), monitor_path)
		record = manifest.lookup(rel)
		if record_vouches(record, path):
			continue
		entry = os.path.join(version_path, rel)
		try:
			entry_mode = os.lstat(entry).st_mode
			live_is_link = stat.S_ISLNK(os.lstat(path).st_mode)
		except OSError:
			continue
		# the replay refuses a folder, and a link where the monitored entry is none is of a kind it refuses too
		if stat.S_ISDIR(entry_mode) or (stat.S_ISLNK(entry_mode) and not live_is_link):
			continue
		if not same_contents(path, entry):
			copied.add(path)
	return copied

def read_vault_record(version_path:str, rel:str, known:'ManifestRecord' = None):
	'''
	Record what the tree version_path holds at rel. It holds no daemon link, so a link there is a user's, recorded as the link.
	known, the row's record when the replay vouched for it, spares the read of the data: a file with known's size and mtime
	is recorded with known's hash and unchecked flag, and its new mode and owner. A file it hashes itself is recorded checked:
	every copy a version commits is flushed before its commit (do_backup()). Returns None when there is nothing readable there.
	'''
	entry = os.path.abspath(os.path.join(version_path, rel))
	try:
		st = os.lstat(entry)
		if rel.endswith('/'):
			if not stat.S_ISDIR(st.st_mode):
				return None
			# its mtime, which full comparisons compare ( compare_monitor_entry() )
			return ManifestRecord('d', None, st.st_mtime_ns, st.st_mode, st.st_uid, st.st_gid, None, None, 0)
		if stat.S_ISLNK(st.st_mode):
			return ManifestRecord('l', None, None, st.st_mode, st.st_uid, st.st_gid, None, os.readlink(entry), 0)
		kind = entry_kind(st.st_mode)
		if kind == 'f' and known is not None and known.kind == 'f' and (st.st_size, st.st_mtime_ns) == (known.size, known.mtime_ns):
			return ManifestRecord(kind, st.st_size, st.st_mtime_ns, st.st_mode, st.st_uid, st.st_gid, known.hash, None, known.unchecked)
		file_hash = hash_file(entry, st.st_size) if kind == 'f' else None
		return ManifestRecord(kind, st.st_size, st.st_mtime_ns, st.st_mode, st.st_uid, st.st_gid, file_hash, None, 0)
	except OSError:
		return None

def record_dirty_entries(manifest:VaultManifest, version_path:str):
	'''
	Record what version_path, the tree this backup is writing, holds for the rows it wrote, reading them on a compare pool
	(read_vault_record()), each checked: the commit flushes every copy before its commit point (do_backup()), through handles
	opened before the copy was written, so a read-back could find nothing that flush did not. A row the replay vouched for
	(VaultManifest.mark_vouched()) is recorded from its kept record without reading the copy's data, and keeps that record's
	unchecked flag (its new metadata is read from the file), but only while the file keeps the record's size and mtime:
	otherwise the row is hashed, as any other.
	'''
	with ThreadPoolExecutor(max_workers=COMPARE_THREADS) as pool:
		while GREEN_LIGHT.is_set():
			rows = manifest.take_dirty_records(MANIFEST_BATCH_SIZE)
			if not rows:
				return
			manifest.set_records(zip((rel for rel, _ in rows), pool.map(lambda row: read_vault_record(version_path, row[0], row[1]), rows)))

def compare_monitor_entry(monitor_entry:str, monitor_stat:os.stat_result, record:ManifestRecord, folder_times:bool = False):
	'''
	The event monitor_entry needs against record, what the vault holds for it, or None when it is unchanged. With
	folder_times, a folder whose mtime is not the record's is an attrib too (a record of a daemon before 0.54 holds
	none): a full comparison's, which finds the folder times its events missed. A batch's comparisons leave them out,
	as the folders the batch wrote into have moved times their records do not hold yet (WrittenFolders gives them).
	A row of a 0.54 referenced backup's link (kind 'r') is of no kind a monitored entry has, so it is a 'modify', and the file
	gets its copy: the tree holds what the versions lead to, and that link holds nothing.
	'''
	kind = entry_kind(monitor_stat.st_mode)
	if kind != record.kind:
		return 'modify'
	attrs_differ = (monitor_stat.st_mode, monitor_stat.st_uid, monitor_stat.st_gid) != (record.mode, record.uid, record.gid)
	if kind == 'd':
		return 'attrib' if attrs_differ or (folder_times and monitor_stat.st_mtime_ns != record.mtime_ns) else None
	if kind == 'l':
		if os.readlink(monitor_entry) != record.link:
			return 'modify'
		# a link has a mode of its own on no filesystem here, but an owner ( lchown )
		return 'attrib' if (monitor_stat.st_uid, monitor_stat.st_gid) != (record.uid, record.gid) else None
	if monitor_stat.st_size != record.size or monitor_stat.st_mtime_ns != record.mtime_ns:
		return 'modify'
	# the tail catches contents rewritten in place without moving the mtime
	if kind == 'f' and hash_file(monitor_entry, monitor_stat.st_size) != record.hash:
		return 'modify'
	return 'attrib' if attrs_differ else None

def compare_entry(monitor_entry:str, rel:str, record:ManifestRecord, version_path:str, xattrs_since:int = None, folder_times:bool = False):
	'''
	Compare one tracked entry for delta generation, on the compare pool. With xattrs_since (ns), an entry otherwise unchanged
	whose ctime is not before it has its extended attributes compared with the tree's (xattrs_differ()), and is an attrib when
	they differ: a change of them, or a rename, gives the inode a new ctime, so a batch's verification reads those of what the
	batch changed only, one for a moved folder rather than one per file. A user's symlink, which keeps none here, and a row of
	a 0.54 referenced backup's link are left out. folder_times compares folders' mtimes (compare_monitor_entry()). Returns
	(event or None, a record read from the vault to store or None).
	'''
	found = None
	if record.kind is None:
		found = read_vault_record(version_path, rel)
		if found is None:
			backuperTeeLogToTl(path=monitor_entry,error=True,message=f'Cannot read {os.path.join(version_path, rel)} from the vault, treating as create')
			return 'create', None
		record = found
	elif record.unchecked:
		# a row an older release marked unchecked, to have its copy read back once: a crash soon after a backup could leave a
		# copy at the right size and mtime over bytes that never reached the disk
		found = read_vault_record(version_path, rel)
		if found is None or (found.size, found.mtime_ns, found.hash) != (record.size, record.mtime_ns, record.hash):
			backuperTeeLogToTl(path=monitor_entry,error=True,message=f'Vault copy at {os.path.join(version_path, rel)} does not match its record, copying again')
			return 'modify', None
	try:
		monitor_stat = os.lstat(monitor_entry)
	except OSError:
		backuperTeeLogToTl(path=monitor_entry,error=True,message=f'Error getting stat for {monitor_entry}, treating as create')
		return 'create', found
	try:
		event = compare_monitor_entry(monitor_entry, monitor_stat, record, folder_times)
		if (event is None and xattrs_since is not None and monitor_stat.st_ctime_ns >= xattrs_since and record.kind not in ('l', 'r')
				and xattrs_differ(monitor_entry, os.path.join(version_path, rel))):
			event = 'attrib'
		return event, found
	except Exception as e:
		backuperTeeLogToTl(path=monitor_entry,error=True,message=f'Error comparing {monitor_entry}: {e}, treating as modify')
		return 'modify', found

def xattrs_differ(monitor_entry:str, vault_entry:str) -> bool:
	'''
	Whether the extended attributes of monitor_entry and those of vault_entry, neither followed, differ in a name or a
	value. One whose filesystem keeps none (ENOTSUP, ENOSYS) differs from nothing: copy_file_meta() could not make the two agree. A name
	listed whose value reads as ENODATA (gone since the listing, or mergerfs with security_capability=false, which lists
	security.capability and gives no value) is left out, as copystat() leaves it. Raises OSError.
	'''
	def attributes(path, follow):
		path = path.rstrip('/') or path
		try:
			names = os.listxattr(path, follow_symlinks=follow)
		except OSError as e:
			if e.errno in (errno.ENOTSUP, errno.ENOSYS):
				return None
			raise
		pairs = []
		for name in names:
			try:
				pairs.append((name, os.getxattr(path, name, follow_symlinks=follow)))
			except OSError as e:
				if e.errno != errno.ENODATA:
					raise
		return sorted(pairs)
	live = attributes(monitor_entry, False)
	if live is None:
		return False
	kept = attributes(vault_entry, False)
	return kept is not None and live != kept

def iter_scope_entries(monitor_path:str, scope_rel:str, skip = None, errors:list = None):
	'''
	Walk the folder scope_rel (ending with /) of monitor_path as iter_tree_entries walks the whole tree, the folder itself
	first, as the walk of its parent would list it. Nothing is yielded when it is gone; when it cannot be looked at,
	(scope_rel, error) is appended to errors like a folder that cannot be read. Its lstat found a folder, so the walk opens
	it as any folder below a root, without following a link that took its place since.
	'''
	path = os.path.join(monitor_path, scope_rel.rstrip('/'))
	try:
		mode = os.lstat(path).st_mode
	except (FileNotFoundError, NotADirectoryError):
		return
	except OSError as e:
		if errors is not None:
			errors.append((scope_rel, e))
		backuperTeeLogToTl(path=path,error=True,message=f'Error scanning {path}: {e}')
		return
	if not stat.S_ISDIR(mode):
		# no longer a folder: the entry in its place
		if skip is None or not skip(scope_rel[:-1]):
			yield path, scope_rel[:-1], False
		return
	yield path + '/', scope_rel, True
	yield from iter_tree_entries(path, scope_rel, skip=skip, errors=errors, follow_root=False)

# what a comparison covers: subtrees are folder rels ending with /, each compared with everything under it ('' for the
# whole tree), and paths are file rels or folder rels ending with /, each compared alone. changed_since, when not None,
# is the time on the monotonic clock from which a batch's changes date, and
# changed_since_wall, when not None, the time in ns on the wall clock: an entry whose ctime is not before the earlier,
# VERIFY_CTIME_MARGIN_SECONDS to spare, has its extended attributes compared too ( ctime_bound() ). folders are the
# rels ( no trailing / ) of the monitored folders the batch made, removed or renamed an entry in, at their places once its
# folder moves are made: their times moved, even where the collapse leaves nothing to replay there ( mv f d/g; rm d/g )
TouchedScopes = namedtuple('TouchedScopes', ['subtrees', 'paths', 'changed_since', 'changed_since_wall', 'folders'], defaults=(None, None, ()))

def scope_folders(rel:str) -> list:
	'''
	The subtree scopes that cover rel, outermost first: the whole tree, each folder above rel, and rel itself as a
	folder, whose walk finds rel whatever it now is.

	Examples:
		>>> scope_folders('a/b.txt')
		['', 'a/', 'a/b.txt/']
		>>> scope_folders('D/')
		['', 'D/']
	'''
	parts = rel.rstrip('/').split('/')
	return [''] + ['/'.join(parts[:depth]) + '/' for depth in range(1, len(parts) + 1)]

def scope_path_entry(monitor_path:str, rel:str, skip = None, errors:list = None):
	'''
	The entry at rel of monitor_path (a file rel, or a folder rel ending with /) as (entry path, rel, is_dir), the way
	the walk of its parent would yield it: under the rel of what it now is, which can be the other kind. None when it
	is gone or skip leaves it out; when it cannot be looked at, (rel, error) is appended to errors as for a folder that
	cannot be read.
	'''
	name = rel.rstrip('/')
	path = os.path.join(monitor_path, name)
	try:
		is_dir = stat.S_ISDIR(os.lstat(path).st_mode)
	except (FileNotFoundError, NotADirectoryError):
		return None
	except OSError as e:
		if errors is not None:
			errors.append((rel, e))
		backuperTeeLogToTl(path=path,error=True,message=f'Error scanning {path}: {e}')
		return None
	entry_rel = name + '/' if is_dir else name
	if skip is not None and skip(entry_rel):
		return None
	return (path + '/' if is_dir else path), entry_rel, is_dir

def compare_scopes(backup_entries:dict, manifest:VaultManifest, version_path:str, monitor_path:str, scopes:TouchedScopes, skip = None, paused:set = frozenset(), job_name:str = '', reported:set = None, trusted = frozenset(), attributes:bool = True,
		folder_times:bool = False) -> int:
	'''
	Add to backup_entries what differs between scopes of monitor_path and the manifest rows describing version_path,
	in the caller's transaction: nothing is begun, committed or rolled back here, so the rows can be the ones a backup
	is still writing, and version_path the version it is writing. Returns the number of tracked entries compared.

	The vault is read, at version_path only, for unverified rows and for copies an older release left unchecked, and what
	is read is recorded, as delta_generate_backup_entries() describes. The trusted rels are rows this backup wrote from the
	monitored tree and has not recorded yet: they are compared for presence, and for kind as far as their rel tells a folder
	from a file, and never read back, as the commit records them (record_dirty_entries()). A file read back is recorded
	checked with no sync of its own: every copy a version commits was flushed through its batch's handles before its commit
	(do_backup()), and a cut batch's tree holds version n's entries again before anything is compared (prepare_roll_forward()),
	its files trusted and copied again by its roll-forward (roll_forward_entries()).
	Without attributes, attribute-only differences are left out. With scopes.changed_since or changed_since_wall, the
	extended attributes of the entries changed since then, by their ctime (ctime_bound()), are compared too
	(compare_entry()), never those of a trusted row. With folder_times, folders' mtimes are compared too
	(compare_monitor_entry()).
	Each subtree is walked, and the rows at or under it the walk did not find are deleted (every such row for the whole
	tree); each path is looked up alone, a folder without its contents, and the root is never one. A scope nested in a
	subtree is compared once, with the subtree, and so is an entry two paths name. The scopes are taken in the order of
	their rels, so a folder comes before what lies under it.
	A folder that cannot be read keeps its tracked entries and is logged as UNREADABLE; when the monitored root itself
	cannot be read, before the pass or at its end, JobFailure is raised before anything is found deleted. skip (a skip list's skips) and the paused
	inner mounts leave entries out of the walks; the paused ones keep their tracked rows, and a scope that is skipped or
	in a paused folder compares nothing. version_path is the tree, which holds no daemon link.
	'''
	start_time = time.monotonic()
	xattrs_since = ctime_bound(scopes.changed_since, scopes.changed_since_wall)
	skip = skip_paused(skip, paused)
	subtrees = []
	covered = set()
	# outermost first, as a folder's rel is shorter than any rel under it
	for rel in sorted(set(scopes.subtrees), key=len):
		if rel and any(folder in covered for folder in scope_folders(rel)):
			continue
		if rel and skips_folder_or_parent(skip, rel):
			backuperTeeLogToTl(path=monitor_path,message=f'Not comparing {rel}: it is skipped or in an unmounted inner mount')
			continue
		covered.add(rel)
		subtrees.append(rel)
	subtrees.sort()
	paths = []
	for rel in sorted(set(scopes.paths)):
		if not rel.strip('/'):
			# the root is compared only as the whole tree
			continue
		if any(folder in covered for folder in scope_folders(rel)):
			continue
		parent = rel.rstrip('/').rpartition('/')[0]
		if (parent and skips_folder_or_parent(skip, parent + '/')) or (skip is not None and skip(rel)):
			continue
		paths.append(rel)
	if paths or any(subtrees):
		try:
			# a scope missing along with the monitored root is not a deleted scope
			os.stat(monitor_path)
		except OSError as e:
			raise JobFailure(f'cannot read {monitor_path}: {e}')
	manifest.clear_seen()
	pending = deque()
	seen = []
	compared = 0
	recorded = 0
	walk_errors = []
	path_errors = []
	def settle(limit):
		nonlocal recorded
		while len(pending) > limit:
			monitor_entry, rel, outcome = pending.popleft()
			event, found = outcome.result() if isinstance(outcome, Future) else outcome
			if found is not None:
				manifest.set_records(((rel, found),))
				recorded += 1
			if event and (attributes or event != 'attrib'):
				backup_entries[monitor_entry] = BackupEntryValues(datetime.datetime.now().isoformat(),event,None)
	def walk(rel):
		return iter_scope_entries(monitor_path,rel,skip=skip,errors=walk_errors) if rel else iter_tree_entries(monitor_path,skip=skip,errors=walk_errors)
	# a subtree as a file, before it became a folder: no row under the subtree, so not found deleted there
	stale_files = {rel[:-1] for rel in subtrees if rel and manifest.lookup(rel[:-1]) is not None}
	# the tracked paths gone from the tree, or now of the other kind
	gone = []
	# results are taken in walk order, so a new tree still lists each folder before its contents
	with ThreadPoolExecutor(max_workers=COMPARE_THREADS) as pool:
		def compare(monitor_entry, rel):
			nonlocal compared
			record = manifest.lookup(rel)
			if record is None:
				pending.append((monitor_entry, rel, ('create', None)))
			else:
				compared += 1
				seen.append(rel)
				if len(seen) >= MANIFEST_BATCH_SIZE:
					manifest.mark_seen(seen)
					seen.clear()
				if rel in trusted:
					# this backup just copied it from the tree, as the kind its rel tells
					pending.append((monitor_entry, rel, (None, None)))
				else:
					pending.append((monitor_entry, rel, pool.submit(compare_entry, monitor_entry, rel, record, version_path, xattrs_since, folder_times)))
			settle(COMPARE_THREADS * 4)
		# the entries the paths found, as X and X/ name the same one
		path_entries = set()
		# subtrees and paths in the order of their rels: a folder named only as a path comes before a subtree under it
		for rel, is_subtree in sorted([(rel, True) for rel in subtrees] + [(rel, False) for rel in paths]):
			if not GREEN_LIGHT.is_set():
				break
			if is_subtree:
				for monitor_entry, entry_rel, _ in walk(rel):
					if not GREEN_LIGHT.is_set():
						break
					stale_files.discard(entry_rel)
					compare(monitor_entry, entry_rel)
				continue
			errors = len(path_errors)
			entry = scope_path_entry(monitor_path, rel, skip=skip, errors=path_errors)
			if entry is not None and entry[1] not in path_entries:
				path_entries.add(entry[1])
				compare(entry[0], entry[1])
			if (entry is None or entry[1] != rel) and len(path_errors) == errors and manifest.lookup(rel) is not None:
				gone.append(rel)
		settle(0)
	manifest.mark_seen(seen)
	root_error = next((error for rel, error in walk_errors if not rel), None)
	if root_error is not None:
		raise JobFailure(f'cannot read {monitor_path}: {root_error}')
	if GREEN_LIGHT.is_set() and (paths or subtrees):
		try:
			# a root gone during the pass would leave every scope after that point looking deleted
			os.stat(monitor_path)
		except OSError as e:
			raise JobFailure(f'cannot read {monitor_path}: {e}')
	# a folder that could not be read keeps its entries, and so does a subtree when it could not be looked at
	manifest.mark_seen(rel for rel, _ in walk_errors)
	for rel, _ in walk_errors:
		manifest.mark_seen_under(rel)
	# an unmounted inner disk keeps its last backed-up contents
	paused_here = [rel for rel in paused if any(folder in covered for folder in scope_folders(rel))]
	manifest.mark_seen(paused_here)
	for rel in paused_here:
		manifest.mark_seen_under(rel)
	log_unreadable(job_name, monitor_path, walk_errors + path_errors, reported)
	if GREEN_LIGHT.is_set():
		# only a complete walk tells deleted entries from ones it did not reach
		deleted = []
		for rel in subtrees:
			if rel[:-1] in stale_files and not any(error_rel == rel for error_rel, _ in walk_errors):
				deleted.append(rel[:-1])
			deleted.extend(manifest.unseen_under(rel) if rel else manifest.unseen())
		deleted.extend(gone)
		for rel in deleted:
			backuperTeeLogToTl(path=monitor_path,message=f'Deleted file/folder {os.path.join(monitor_path,rel)}')
			backup_entries[os.path.join(monitor_path,rel)] = BackupEntryValues(datetime.datetime.now().isoformat(),'delete',None)
	if paths or len(subtrees) != 1:
		count = len(subtrees) + len(paths)
		compared_what = f' in {count} touched scope{"" if count == 1 else "s"}'
	else:
		compared_what = f' under {subtrees[0]}' if subtrees[0] else ''
	backuperTeeLogToTl(path=monitor_path,message=f'Compared {compared} tracked entries{compared_what} in {time.monotonic() - start_time:.1f}s, {recorded} read from the vault, {len(backup_entries)} differences')
	return compared

def sweep_version_folder(manifest:VaultManifest, version_path:str, scopes:TouchedScopes, writer:'TreeWriter' = None, before_removal = None) -> tuple:
	'''
	Make the folder of the version a backup is writing, version_path, agree with the manifest rows describing it under
	each subtree of scopes. Returns (removed, missing), as rels (a folder's ending with /):
	- removed: each entry there that no row tracks, as a failed rename's copy fallback can leave one, is removed. A link
	  is removed as a link, never followed, and a folder that holds tracked entries is looked into instead.
	- missing: the tracked rels at or under each subtree that have no entry of their kind there.
	A tracked rel whose place lies behind a link or a file of the version (a folder above it, or for a folder its own
	entry, is not a real folder) cannot be held there: its row is dropped and it is counted as removed, never as missing,
	as copying it would write through the link.
	Only what lies in version_path through real folders is looked at or removed, and never version_path itself.
	An entry that cannot be removed raises JobFailure, as the version would be committed holding what no row names.
	writer is the version's TreeWriter, by default one on version_path. before_removal, when given, is told the rels about to be removed,
	once the walk ended and before anything is: a pool records them all and flushes once (TreeWriter.pre_record()).
	'''
	if writer is None:
		writer = TreeWriter(version_path)
	removed = []
	missing = []
	subtrees = set(scopes.subtrees)
	if '' in subtrees:
		# the whole version
		subtrees = {''}
	# what each scope's walk found, for the look at its rows, which comes once the entries that go are gone
	walked = []
	# (path, rel) of what no row tracks
	doomed = []
	for scope in sorted(subtrees):
		if scope and inside_folders(scope, subtrees):
			continue
		# the entries found in the version, and the folders that could not be listed, whose rows are not missing
		found = set()
		unlisted = []
		folders = []
		if not scope:
			folders.append((version_path, ''))
		else:
			parent_real = True
			parts = scope.rstrip('/').split('/')
			for depth in range(1, len(parts)):
				try:
					parent_real = stat.S_ISDIR(os.lstat(os.path.join(version_path, *parts[:depth])).st_mode)
				except FileNotFoundError:
					parent_real = False
				except OSError as e:
					if e.errno != errno.ENAMETOOLONG:
						# a path past Linux's limit is one the length rule leaves out whole ( vault_path_too_long() ): nothing is there to look at
						backuperTeeLogToTl(path=version_path,error=True,message=f'Cannot look at {os.path.join(version_path, *parts[:depth])}: {e}')
					parent_real = False
					unlisted.append(scope)
				if not parent_real:
					break
			if parent_real:
				name = scope[:-1]
				try:
					is_dir = stat.S_ISDIR(os.lstat(os.path.join(version_path, name)).st_mode)
				except FileNotFoundError:
					is_dir = None
				except OSError as e:
					if e.errno != errno.ENAMETOOLONG:
						# as above: a touched folder the rule leaves out
						backuperTeeLogToTl(path=version_path,error=True,message=f'Cannot look at {os.path.join(version_path, name)}: {e}')
					is_dir = None
					unlisted.append(scope)
				if is_dir is not None:
					folders = sweep_entry(manifest, version_path, os.path.join(version_path, name), scope if is_dir else name, is_dir, found, doomed)
		while folders:
			folder_path, folder_rel = folders.pop()
			try:
				with os.scandir(folder_path) as listing:
					entries = [(entry.path, entry.name, entry.is_dir(follow_symlinks=False)) for entry in listing]
			except OSError as e:
				backuperTeeLogToTl(path=version_path,error=True,message=f'Cannot list {folder_path}: {e}')
				unlisted.append(folder_rel)
				continue
			for path, name, is_dir in sorted(entries, key=lambda entry: entry[1]):
				folders.extend(sweep_entry(manifest, version_path, path, folder_rel + name + ('/' if is_dir else ''), is_dir, found, doomed))
		walked.append((scope, found, unlisted))
	if doomed and before_removal is not None:
		before_removal([rel for _, rel in doomed])
	for path, rel in doomed:
		try:
			# a link is unlinked, never followed; a real folder goes with everything in it
			writer.remove_now(rel)
		except OSError as e:
			backuperTeeLogToTl(path=version_path,error=True,message=f'Cannot remove {path}, which the version does not track: {e}')
			# committed, the version would hold what no row names: the batch fails, rolls back and is retried
			raise JobFailure(f'removing {path} from the version failed: {e}')
		backuperTeeLogToTl(path=version_path,message=f'Removed {path}, which the version does not track')
		removed.append(rel)
	for scope, found, unlisted in walked:
		tracked = [rel for rel in (scope, scope[:-1]) if rel and manifest.lookup(rel) is not None]
		tracked += list(manifest.iter_under(scope)) if scope else list(manifest.iter_folders()) + list(manifest.iter_files())
		for rel in tracked:
			if rel in found or any(rel.startswith(folder) or rel + '/' == folder for folder in unlisted):
				continue
			entry = os.path.join(version_path, rel.rstrip('/'))
			if not real_folders_to(version_path, rel, missing_ok=True) or (rel.endswith('/') and os.path.lexists(entry) and (os.path.islink(entry) or not os.path.isdir(entry))):
				backuperTeeLogToTl(path=version_path,message=f'Not tracking {rel}: its place in the version is behind a link or a file')
				manifest.discard(rel)
				removed.append(rel)
			else:
				missing.append(rel)
	return removed, missing

def sweep_entry(manifest:VaultManifest, version_path:str, path:str, rel:str, is_dir:bool, found:set, doomed:list) -> list:
	'''
	sweep_version_folder() for the entry at path, rel in version_path: kept and added to found when it is tracked,
	appended to doomed as (path, rel), to be removed, when not. Returns [(path, rel)] for a folder to look into, else [].
	'''
	if manifest.lookup(rel) is not None:
		found.add(rel)
		return [(path, rel)] if is_dir else []
	if is_dir and next(manifest.iter_under(rel), None) is not None:
		# not tracked itself, yet holding tracked entries
		return [(path, rel)]
	if rel.strip('/') in ('', '.') or not os.path.normpath(path).startswith(os.path.normpath(version_path) + '/'):
		# never the version itself, nor anything outside it
		return []
	if not real_folders_to(version_path, rel):
		# a folder above it is not a real folder of the version ( the walk only goes through real ones ): removing it
		# would reach through a link
		backuperTeeLogToTl(path=version_path,error=True,message=f'Not removing {path}: a folder above it in the version is not a real folder')
		return []
	doomed.append((path, rel))
	return []

def full_comparison_since(vault_info_dict:OrderedDict, matched:tuple = None) -> int:
	'''
	The wall clock time, in ns, from which a full comparison with the newest of the committed versions vault_info_dict
	lists also compares an entry's extended attributes (by its ctime, VERIFY_CTIME_MARGIN_SECONDS to spare): an xattr-only
	change made while nothing watched (the daemon down or starting, events lost in an overflow) is then backed up. That
	is the time of matched (VaultManifest.matched: from when the vault matched the whole tree) when it names the newest
	version's folder. Else (no key, one from before 0.46, or one naming a version the scan rolled back) it is the time the
	version before the newest was made, when one is kept, as the newest one's batch was taken after that version was
	committed, and its folder is named only after its comparison and pruning; else the newest one's own. Entries whose
	ctime is older cost one comparison of numbers each. None with no version.

	Examples:
		>>> versions = OrderedDict([(4, VaultEntry(4, '/v/V4', 100.0, 0, 0)), (5, VaultEntry(5, '/v/V5', 200.0, 0, 0))])
		>>> full_comparison_since(versions)
		100000000000
		>>> full_comparison_since(versions, ('V5', 150 * 10 ** 9)), full_comparison_since(versions, ('V4', 150 * 10 ** 9))
		(150000000000, 100000000000)
		>>> full_comparison_since(OrderedDict([(0, VaultEntry(0, '/v/V0', '1970-01-01_00-00-05_+0000', 0, 0))]))
		5000000000
	'''
	versions = list(vault_info_dict.values())[-2:]
	if not versions:
		return None
	if matched is not None and matched[0] == os.path.basename(os.path.normpath(versions[-1].path)):
		return matched[1]
	timestamp = versions[0].timestamp
	if isinstance(timestamp, str):
		# a version this daemon committed keeps its folder's text
		timestamp = datetime.datetime.strptime(timestamp, VAULT_TIMESTAMP_FORMAT).timestamp()
	return int(timestamp * 10 ** 9)

def delta_generate_backup_entries(backupEntries:dict,latest_version_info:VaultEntry,monitor_path:str,manifest:VaultManifest = None,skip_list:'SkipList' = None,job_name:str = '',reported:set = None,scope_rel = '',*,paused:set,
		pool_guard:'PoolGuard' = None,changed_since_wall:int = None) -> VaultManifest:
	'''
	Add to backupEntries what changed in monitor_path since the latest version, comparing against its manifest
	(compare_scopes() over the whole tree, or scope_rel) in a transaction of its own, which it commits.

	Unchanged entries are recognised from the recorded size, mtime, mode, owner and tail hash, so only the monitored
	side is read. The vault is read for unverified rows, which then get recorded, and for copies an older release left
	unchecked, which a crash before it flushed them may have left without their bytes.
	A folder that cannot be read keeps its tracked entries and is logged as UNREADABLE; when the monitored root itself
	cannot be read, JobFailure is raised before anything is recorded as deleted.
	With scope_rel, a folder rel ending with /, only that folder is compared: it is looked up like any entry, and only
	tracked rows at or under it can be found deleted. scope_rel can also be a TouchedScopes, as touched_scopes() gives
	for a batch: only its scopes are compared, as compare_scopes() compares them.
	With changed_since_wall (ns, full_comparison_since()), the whole tree or scope_rel also has the extended attributes
	of the entries changed since then compared, by their ctime (ctime_bound()); a TouchedScopes keeps its own times.
	The whole tree, or scope_rel, has its folders' mtimes compared too, as their events may have been missed; a
	TouchedScopes, a batch's, does not (compare_monitor_entry()).
	The paused inner mounts (paused, as paused_inner_mounts() finds them: the caller's look at the remembered ones and the mount
	table) are not walked and keep their tracked rows; a scope that is skipped or inside a paused folder compares nothing.
	With pool_guard, nothing is recorded unless the pools it holds stayed whole: what was read of the vault while a
	disk of it was out, as a listing of the version that misses that disk's files, is rolled back, and PoolNotReady
	raised.
	Returns the manifest, opened in the job vault when none is given.
	'''
	if manifest is None:
		manifest = VaultManifest(os.path.dirname(os.path.abspath(latest_version_info.path)))
	skips = None if skip_list is None else skip_list.skips
	scopes = scope_rel if isinstance(scope_rel, TouchedScopes) else TouchedScopes([scope_rel], [], None, changed_since_wall)
	if scope_rel:
		# checked before the transaction, as a scope compared nothing in leaves the manifest as it is. compare_scopes()
		# passes over each touched scope that is skipped
		if not isinstance(scope_rel, TouchedScopes) and skips_folder_or_parent(skip_paused(skips, paused), scope_rel):
			backuperTeeLogToTl(path=monitor_path,message=f'Not comparing {scope_rel}: it is skipped or in an unmounted inner mount')
			return manifest
		try:
			# a scope missing along with the monitored root is not a deleted scope
			os.stat(monitor_path)
		except OSError as e:
			raise JobFailure(f'cannot read {monitor_path}: {e}')
	version_path = latest_version_info.path
	manifest.prefetch()
	manifest.begin()
	if not manifest.describes(version_path):
		backuperTeeLogToTl(path=monitor_path,message=f'Manifest does not describe {version_path}, listing it to read from the vault')
		manifest.rebuild(version_path)
	try:
		compare_scopes(backupEntries, manifest, version_path, monitor_path, scopes, skip=skips, paused=paused, job_name=job_name, reported=reported,
			folder_times=not isinstance(scope_rel, TouchedScopes))
		if pool_guard is not None:
			pool_guard.require()
	except JobFailure:
		manifest.rollback()
		raise
	# what was read from the vault holds whether or not a new version follows
	manifest.commit(version_path)
	return manifest

def hash_file(path,size:int,full_hash=False):
	'''
	Hash file contents with xxhash (last HASH_SIZE bytes unless full_hash is True): size is the file's size as its caller's
	lstat read it, which the tail read seeks back by (unread with full_hash). The open never blocks on what is not a regular
	file (OSError, "Not a regular file"), and waits for another process's write lease to break, as cp's open does, unless the
	daemon is stopping (GREEN_LIGHT clear): then the BlockingIOError of the open is raised at once.

	Examples:
		>>> digest = hash_file(__file__, 0, full_hash=True)
		>>> len(digest) == 16
		True
		>>> digest == hash_file(__file__, 0, full_hash=True)
		True
	'''
	#From hpcp: https://github.com/yufei-pan/hpcp
	global HASH_SIZE
	if HASH_SIZE <= 0:
		# Do not hash
		return ''
	hasher = xxhash.xxh64()
	def opener(file, flags):
		# a file swapped for a FIFO after its lstat would block a plain open forever with no writer, and one swapped for a link would
		# have the file it leads to read, wherever that is: the open takes no link (ELOOP), an OSError every caller takes as a file
		# not read
		try:
			return os.open(file, flags | os.O_NONBLOCK | os.O_NOCTTY | os.O_NOFOLLOW)
		except BlockingIOError:
			if not GREEN_LIGHT.is_set():
				# the daemon is stopping: no wait for a lease to break (up to the lease-break time, 45 s by default, and the server's
				# own period for a network filesystem), and no comparison still queued on the pool starts one. The caller takes it as
				# a file that cannot be read, as before this open waited
				raise
			# another process's write lease (an NFS write delegation, Samba's oplocks) answers that open so too: the file is
			# opened again through a handle that cannot block, and only a regular file is then opened blocking, through that
			# handle's inode, which waits for the lease to break as cp's open does
			handle = os.open(file, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
			try:
				if not stat.S_ISREG(os.fstat(handle).st_mode):
					raise OSError(errno.EINVAL, 'Not a regular file', file)
				return os.open(f'/proc/self/fd/{handle}', flags)
			finally:
				os.close(handle)
	with open(path, 'rb', opener=opener) as f:
		if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
			raise OSError(errno.EINVAL, 'Not a regular file', path)
		# regular files ignore O_NONBLOCK, but drop it in case a filesystem passes it on
		fcntl.fcntl(f.fileno(), fcntl.F_SETFL, fcntl.fcntl(f.fileno(), fcntl.F_GETFL) & ~os.O_NONBLOCK)
		if not full_hash:
			# Only hash the last hash_size bytes, in one read: the disk seeks once for them either way
			f.seek(-min(HASH_SIZE,size), os.SEEK_END)
			hasher.update(f.read(HASH_SIZE))
		else:
			for chunk in iter(lambda: f.read(1 << 20), b''):
				hasher.update(chunk)
	return hasher.hexdigest()

def inside_folders(path:str, folders:set, start:int = 0) -> bool:
	'''
	Whether path lies strictly inside one of folders (paths ending with /), checking its parent folders from index start.
	One set lookup per parent.

	>>> inside_folders('/m/a/b/c', {'/m/a/'}), inside_folders('/m/a/b/', {'/m/a/'})
	(True, True)
	>>> inside_folders('/m/a/', {'/m/a/'}), inside_folders('/m/a', {'/m/a/'}), inside_folders('/m/ab', {'/m/a/'})
	(False, False, False)
	'''
	end = len(path.rstrip('/'))
	i = path.find('/', start)
	while i != -1 and i < end:
		if path[:i + 1] in folders:
			return True
		i = path.find('/', i + 1)
	return False

def vault_charge(st:os.stat_result, block:int) -> int:
	'''
	The bytes an entry of lstat st takes once copied into a vault whose filesystem has blocks of block bytes: for a regular
	file the smaller of its blocks (holes stay holes in the copy) and its size rounded up to the vault's block, as XFS's
	speculative preallocation shows a file just appended to at about 2.6 times its size in blocks for minutes, and the copy
	gets none of that; for anything else its blocks.
	'''
	if stat.S_ISREG(st.st_mode):
		return min(st.st_blocks * 512, -(-st.st_size // block) * block)
	return st.st_blocks * 512

def get_unskipped_size_inodes(path:str, skip_list:'SkipList', block:int, monitor_path:str, version_bytes:int) -> tuple:
	'''
	What path takes once copied into a vault with blocks of block bytes (vault_charge()) and its inode count, and for a
	folder (ending with /) those of what the skip list (None: nothing is skipped) leaves below it, for a copy that leaves
	the skipped paths out. Skipped folders are not descended into, and entries that vanish are left out. Each name is
	counted, as the replay copies each name of a hard-linked file on its own. version_bytes is the length of the version
	folder's path (the length rule is asked of monitor_path's entries): what the replay leaves out (vault_path_too_long()) is
	left out too, nothing for an entry the rule leaves out, and a folder of them not descended into.
	'''
	if vault_path_too_long(version_bytes, os.path.relpath(path, monitor_path), not path.endswith('/')):
		return 0, 0
	try:
		# by its name, never through a link put at a folder's place since the batch was taken, which the trailing / would follow: it is
		# charged as itself (a fast link takes no block), about what the empty folder the replay makes there takes, not the folder it
		# leads to
		st = os.lstat(path.rstrip('/') or '/')
		# a folder's place that now holds a file, a FIFO, or a link that leads to no folder: the replay finds no folder there (copy_path():
		# the path with its / does not exist) and copies nothing, so nothing is charged, as when the lstat of the path with its / failed
		if path.endswith('/') and not (stat.S_ISDIR(st.st_mode) or (stat.S_ISLNK(st.st_mode) and os.path.isdir(path))):
			return 0, 0
	except OSError:
		return 0, 0
	size, inodes = vault_charge(st, block), 1
	if not path.endswith('/'):
		return size, inodes
	# a folder of the batch, which is not a configured path: one replaced by a link since the batch was taken is not walked through it,
	# as the copy walk does not copy it
	prefix = skip_list.folder_rel(path) if skip_list else ''
	skips = skip_list.skips if skip_list else None
	# the rule's rels are the monitored folder's: the walk's own when a skip list gave them their prefix, else this folder's before
	# them, as the walk (and what a test makes of one) yields them as it always did
	base = '' if skip_list or path.rstrip('/') == monitor_path.rstrip('/') else os.path.relpath(path, monitor_path) + '/'
	skip = lambda rel: (skips is not None and skips(rel)) or vault_path_too_long(version_bytes, base + rel, not rel.endswith('/'))
	for entry_path, _, _ in iter_tree_entries(path, prefix, skip=skip, follow_root=False):
		try:
			st = os.lstat(entry_path)
		except OSError:
			continue
		size += vault_charge(st, block)
		inodes += 1
	return size, inodes

def get_backup_size_inode(backup_entries:dict,only_sync_attributes:bool,last_vault_version_path:str,monitor_path:str,skip_list:'SkipList' = None,copied = frozenset(),*,version_bytes:int):
	'''
	What the vault grows by as the replay copies the backup entries, in bytes and in inodes: each regular file charged what
	its copy takes in the vault (vault_charge(), with the block size of the vault's filesystem, read once), by one walk of
	the copied entries (get_unskipped_size_inodes()). On design R a delete frees nothing (the entry goes into the previous
	version as its record, until that version is pruned), and every copy puts a new inode in the tree while the old one
	stays in the previous version, so each copy counts its inodes wherever it counts its bytes and a delete counts none. A
	move counts nothing: the replay renames it. One it copies (Only Sync Attributes off, its mode, owner or mtime changed) is
	left out too, as a version's own small blocks and links are ( docs/limitations.md ): its source row is looked up at the
	move's path in the batch, before the replay moves any row, so the row is missing when a folder above moved earlier
	( mv d x; mv x/m a ) and another file's when the batch refilled the path ( mv x y; mv d x; mv x/m a ), and a copy the
	replay never makes prunes versions for good, where an estimate too low only passes the limit until the next prune.

	Parameters:
		backup_entries (dict): The backup entries
		only_sync_attributes (bool): Whether to only sync the attributes
		last_vault_version_path (str): The path of the last vault version
		monitor_path (str): The path of the monitored path
		skip_list (SkipList): The job's skip list; with patterns, folders are measured without their skipped contents
		copied (set): The attrib entries the replay copies under only_sync_attributes ( attribs_to_copy() )
		version_bytes (int): The bytes of the path of the version after the new one ( length_rule_bytes(): one number on from a
			roll-forward's tree, two from the newest committed version ), plus a pool's surplus: what the replay leaves out because
			its path in that version passes the limit ( vault_path_too_long() ) is not counted, a folder with all under it

	Returns:
		tuple: The bytes and the inodes the batch adds to the vault
	'''
	# BACKUP_ENTRY_VALUES_HEADER = ['iso_time','event','source_path']
	# event can be create, modify, attrib, move, delete
	total_size = 0
	total_inodes = 0
	# the copies land in the vault's filesystem, whose block is what a file's last bytes take there
	block = os.statvfs(last_vault_version_path).f_frsize
	def copies(entry, event):
		# what the replay copies: a create or a modify, and a file's attrib unless Only Sync Attributes vouches for the vault's
		# copy. a folder's attrib copies nothing: the replay gives the folder its metadata alone
		return event in ('create', 'modify') or (event == 'attrib' and not entry.endswith('/') and (not only_sync_attributes or entry in copied))
	taken = {entry: values.event for entry, values in backup_entries.items() if copies(entry, values.event)}
	# a folder create holds what is below it in the walks: a full comparison queues an entry for every folder and file
	# of a new tree, so a create inside a created folder adds none of its own
	created_folders = {entry for entry, event in taken.items() if event == 'create' and entry.endswith('/')}
	# entries lie below the monitored folder, so only parents from it down can hold them
	parents_from = len(monitor_path.rstrip('/'))
	# a walk of a folder counts what is in it, so an entry inside a sized folder is not counted again
	sized_folders = created_folders | {entry for entry, event in taken.items() if event == 'modify' and entry.endswith('/')}
	for entry in taken:
		if not inside_folders(entry, sized_folders, parents_from):
			entry_size, entry_inodes = get_unskipped_size_inodes(entry, skip_list, block, monitor_path, version_bytes)
			total_size += entry_size
			total_inodes += entry_inodes
	# what a move lands on inside a created folder arrives by the move, and its create copies it not ( mkdir n; mv d n/d ),
	# unless the move's new place is inside its old one ( mv D x; mkdir D; mv x D/D ): the version cannot rename an entry into
	# itself, so the replay copies it whole
	carried_in = [entry for entry, values in backup_entries.items() if values.event == 'move' and created_folders and inside_folders(entry, created_folders)
		and not entry.rstrip('/').startswith(values.source_path.rstrip('/') + '/')]
	# one inside another is taken out with it ( mv d n/d; mv y n/d/y )
	carried_folders = {entry for entry in carried_in if entry.endswith('/')}
	carried_in = [entry for entry in carried_in if not inside_folders(entry, carried_folders)]
	for entry in carried_in:
		entry_size, entry_inodes = get_unskipped_size_inodes(entry, skip_list, block, monitor_path, version_bytes)
		total_size -= entry_size
		total_inodes -= entry_inodes
	# what the batch copies under a carried folder went out with the folder: the new folder's walk counted it, and so did the
	# folder just taken out. put back as the walks count: each entry not inside a folder of these that is walked. a batch
	# that carried no folder in looks at no entry
	written = [entry for entry in taken if inside_folders(entry, carried_folders)] if carried_folders else []
	written_folders = {entry for entry in written if entry.endswith('/')}
	for entry in written:
		if not inside_folders(entry, written_folders):
			entry_size, entry_inodes = get_unskipped_size_inodes(entry, skip_list, block, monitor_path, version_bytes)
			total_size += entry_size
			total_inodes += entry_inodes
	return total_size, total_inodes

def get_path_fs_info(path:str):
	# this function gets the filesystem usage information of a path
	# df --no-sync --output=size,itotal <path>
	# rtn = multiCMD.run_command(['df','--no-sync','--output=size,itotal',path],quiet=True)
	# if rtn and rtn[-1]:
	# 	try:
	# 		size, inodes = rtn[-1].split(maxsplit=1)
	# 		return int(size), int(inodes)
	# 	except:
	# 		pass
	# use os.statvfs instead
	try:
		result = os.statvfs(path)
		size = result.f_frsize * result.f_blocks
		inodes = result.f_files
		return size, inodes
	except Exception as e:
		backuperTeeLogToTl(path=path,error=True,message=f'Error getting filesystem info for {path}: {e}')
	return 0,0

def get_backup_limits_from_str(backup_size_limit:str,vault_fs_size:int,vault_fs_inode:int) -> tuple:
	'''
	This function gets the backup limits from a string.
	Use 0 for infinity, % numbers refer to disk usage %, use leading i to represent inodes, use comma to seperate multiple rules
	Stricter (smaller) limits take precedence

	Parameters:
		backup_size_limit (str): The backup size limit string

	Returns:
		tuple: The backup size and inode limits

	Examples:
		>>> get_backup_limits_from_str('0', 1000, 200)
		(0, 0)
		>>> get_backup_limits_from_str('', 1000, 200)
		(0, 0)
		>>> get_backup_limits_from_str('5%', 1000, 200)
		(50, 0)
		>>> get_backup_limits_from_str('i5%', 1000, 200)
		(0, 10)
		>>> get_backup_limits_from_str('5%,i5%', 1000, 200)
		(50, 10)
		>>> get_backup_limits_from_str('1G,500M', 1000, 200)
		(500000000, 0)
		>>> get_backup_limits_from_str('i1000,i500', 1000, 200)
		(0, 500)
	'''
	backup_size_limit = backup_size_limit.strip().lower()
	if not backup_size_limit or backup_size_limit == '0':
		return 0, 0
	backup_size_limits = backup_size_limit.split(',')
	rtn_size_limit = 0
	rtn_inode_limit = 0
	for limit in backup_size_limits:
		size_limit = -1
		inode_limit = -1
		if limit.endswith('%'):
			limit = strip_suffix(limit, '%')
			if limit.startswith('i'):
				try:
					inode_limit = int(float(strip_prefix(limit, 'i')) * vault_fs_inode // 100)
					if vault_fs_inode and inode_limit == 0:
						# if vault has inodes but we cannot use any, set inode limit to 1
						inode_limit = 1
				except Exception as _:
					pass
			else:
				try:
					size_limit = int(float(limit) * vault_fs_size // 100)
					if vault_fs_size and size_limit == 0:
						size_limit = 1
				except Exception as _:
					pass
		elif limit.startswith('i'):
			try:
				inode_limit = int(format_bytes(strip_prefix(limit, 'i'),to_int=True))
			except Exception as _:
				pass
		else:
			try:
				size_limit = int(format_bytes(limit,to_int=True))
			except Exception as _:
				pass
		if inode_limit > 0:
			if rtn_inode_limit == 0 or inode_limit < rtn_inode_limit:
				rtn_inode_limit = inode_limit
		if size_limit > 0:
			if rtn_size_limit == 0 or size_limit < rtn_size_limit:
				rtn_size_limit = size_limit
	return rtn_size_limit, rtn_inode_limit

def change_list_path(version_path:str, size:int, inodes:int) -> str:
	'''
	The change list of the version at version_path whose name records size bytes and inodes, rounded as format_bytes()
	writes them (parse_change_list_name() reads them back).

	Examples:
		>>> change_list_path('/v/job/V1--2021-01-01_00-00-00_-0800', 12288, 4)
		'/v/job/V1--2021-01-01_00-00-00_-0800--12.00_KiB-4.00_ino.modified_contents.nsv'
	'''
	size_str = format_bytes(size,use_1024_bytes=True,to_str=True).replace(' ','_')
	inode_str = format_bytes(inodes,use_1024_bytes=False,to_str=True).replace(' ','')
	return f'{version_path}--{size_str}B-{inode_str}_ino{CONTENT_FILE_EXTENSION_NAME}'

def job_lock_path(job_name:str, kind:str, state_dir:str = None) -> str:
	'''
	The lock file of job_name in the state folder, of kind 'backup', 'restore' or 'history':
	- restore: restores hold it shared while they copy; a batch, exclusive, from before it changes the vault to its end.
	- backup: a batch holds it exclusive from when it starts waiting for the restore lock to its end, and a restore,
	  shared, only for the moment it takes the restore lock: a restore starting while a batch waits waits for that batch,
	  so a stream of restores cannot hold its backup off for ever.
	- history: history and restores hold it shared all along, their pickers and prompts too; only the prune takes it,
	  exclusive and without waiting, so pruning is postponed while they read and nothing else waits for them.
	>>> job_lock_path('j', 'restore', '/x')
	'/x/job-j.restore.lock'
	'''
	return os.path.join(state_dir_path(state_dir), f'job-{job_name}.{kind}.lock')

def open_job_lock(path:str) -> int:
	'''The lock file at path opened (made 0600), never through a symlink, which could lead to a file elsewhere when the state folder can be written by others.'''
	return os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)

# the waiting line of a command blocked on a lock of each kind, by the daemon's exclusive hold of it
JOB_LOCK_WAITS = {'history': 'removing an old version', 'backup': 'a backup', 'restore': 'a backup'}

class JobLock:
	'''
	A command's shared hold on one of a job's locks (job_lock_path()), waiting, with one line on stream (sys.stderr as it
	is when the lock is taken when None), while the daemon holds it exclusive. A flock, so it goes with the process and
	a killed command never leaves it behind.
	'''
	def __init__(self, job_name:str, kind:str = 'history', state_dir:str = None, stream = None):
		self.job_name = job_name
		self.kind = kind
		self.state_dir = state_dir
		self.stream = stream
		self.fd = None

	def __enter__(self):
		os.makedirs(state_dir_path(self.state_dir), exist_ok=True)
		self.fd = open_job_lock(job_lock_path(self.job_name, self.kind, self.state_dir))
		try:
			try:
				fcntl.flock(self.fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
			except BlockingIOError:
				print(f'Waiting for reverberator to finish {JOB_LOCK_WAITS[self.kind]} of {self.job_name}', file=sys.stderr if self.stream is None else self.stream, flush=True)
				fcntl.flock(self.fd, fcntl.LOCK_SH)
		except BaseException:
			os.close(self.fd)
			self.fd = None
			raise
		return self

	def __exit__(self, *exc_info):
		if self.fd is not None:
			os.close(self.fd)
			self.fd = None
		return False

# lock path -> when the FAILED marker saying the daemon cannot check it is next due, by the clock its checker is given,
# while it cannot be. each job's backuper alone sets its own jobs' paths
JOB_LOCK_UNCHECKED = {}

def job_lock_unchecked(job_name:str, kind:str, path:str, error:OSError, postponed:str, clock = time.monotonic) -> None:
	'''
	The lock of kind at path of job_name could not be checked (opened or tried), so what it guards is postponed: past
	DISK_WAIT_GRACE_SECONDS of that, a FAILED marker saying so, repeated every DISK_WAIT_REPEAT_SECONDS while it lasts.
	job_lock_checked() starts the grace over.
	'''
	now = clock()
	if now >= JOB_LOCK_UNCHECKED.setdefault(path, now + DISK_WAIT_GRACE_SECONDS):
		job_log(job_name, f'FAILED: cannot check the {kind} lock {path}: {error}; {postponed}')
		JOB_LOCK_UNCHECKED[path] = now + DISK_WAIT_REPEAT_SECONDS

def job_lock_checked(path:str) -> None:
	'''The lock at path could be checked: a later failure starts a new grace (job_lock_unchecked()).'''
	JOB_LOCK_UNCHECKED.pop(path, None)

def backup_is_running(job_name:'str | None', state_dir:str = None) -> bool:
	'''
	Whether a batch of job_name holds its backup lock now: asked with a shared try that is let go at once, so a read never
	holds a batch off. No lock file means none ever ran here, and None, a job not known, is not asked. Any other failure to
	look is raised: it is no answer.
	'''
	if job_name is None:
		return False
	try:
		fd = os.open(job_lock_path(job_name, 'backup', state_dir), os.O_RDONLY | os.O_NOFOLLOW)
	except (FileNotFoundError, NotADirectoryError):
		return False
	try:
		fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
		return False
	except BlockingIOError:
		return True
	finally:
		os.close(fd)

class BackupLocks:
	'''
	A batch's exclusive hold on its job's backup and restore locks (job_lock_path()), so no restore reads the vault while
	the batch changes it. take() waits for them without ever blocking in flock, and release() lets them go; a missing
	state folder means no restore can hold one, so the batch goes on without it. With job (a JobControl), the wait is the
	job's own: it shows as waiting in status with its reason, and ends when the job stops running (should_run) as well as
	on a daemon stop.
	'''
	def __init__(self, job_name:str, clock = time.monotonic, job:JobControl = None):
		self.job_name = job_name
		self.clock = clock
		self.job = job
		# the open lock files while held, None while not
		self.fds = None

	def take(self, running = None) -> bool:
		'''
		Hold both locks, trying every POLL_WAIT_SECONDS while a restore holds one or one cannot be checked (an error line
		once, then job_lock_unchecked()'s marker), saying once that it waits. The backup lock, once held, is kept while it
		waits for the restore lock, so restores starting meanwhile wait for this batch. True once both are held (at once
		when held already), False when running() (the job's should_run, else GREEN_LIGHT.is_set, by default) turns false
		first, holding neither. The job's status shows it waiting, with the reason, from the first failed try to the return.
		'''
		if self.fds is not None:
			return True
		if running is None:
			running = GREEN_LIGHT.is_set if self.job is None else self.job.should_run
		token = None
		def waiting(reason):
			# the reason alone: the lock file's path is no disk the job waits for, and status shows the detail as it is
			nonlocal token
			if self.job is None:
				return
			if token is None:
				token = self.job.begin_wait(None, reason)
			else:
				self.job.update_wait(token, reason)
		# kind -> its open lock file once held, None for one no state folder holds
		held = {}
		said = set()
		try:
			while running():
				path = None
				try:
					for kind in ('backup', 'restore'):
						if kind in held:
							continue
						path = job_lock_path(self.job_name, kind)
						try:
							fd = open_job_lock(path)
						except (FileNotFoundError, NotADirectoryError):
							# no state folder, so no restore can be holding it
							fd = None
						if fd is not None:
							try:
								fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
							except BaseException:
								os.close(fd)
								raise
						held[kind] = fd
						job_lock_checked(path)
					self.fds = [fd for fd in held.values() if fd is not None]
					return True
				except BlockingIOError:
					waiting(f'a restore of {self.job_name} is copying')
					if 'waiting' not in said:
						said.add('waiting')
						backuperTeeLogToTl(self.job_name, f'Waiting for a restore of {self.job_name} to finish before backing up')
				except OSError as e:
					# the lock may be held right now: a check that failed is never taken as leave to change the vault
					why = f'cannot check the {kind} lock {path}: {e.strerror or e}'
					waiting(why)
					if path not in said:
						said.add(path)
						backuperTeeLogToTl(self.job_name, f'Backup postponed: {why}', error=True)
					job_lock_unchecked(self.job_name, kind, path, e, 'backup postponed', self.clock)
				time.sleep(POLL_WAIT_SECONDS)
			return False
		finally:
			if token is not None:
				self.job.end_wait(token)
			if self.fds is None:
				for fd in held.values():
					if fd is not None:
						os.close(fd)

	def release(self) -> None:
		if self.fds is not None:
			for fd in self.fds:
				os.close(fd)
			self.fds = None

# job name -> when the FAILED marker saying decrement_stepper() cannot remove its oldest version is next due, by the
# clock it is given, while it cannot. each job's backuper alone sets its own key
# goes with the 0.54 reader
PRUNE_ABORTED = {}
# the jobs decrement_stepper() has warned that it names its temps without the vault's secret
# goes with the 0.54 reader
PRUNE_SALT_MISSING = set()

def version_change_list(job_vault:str, entry:VaultEntry) -> 'str | None':
	'''The path of the change list of the version entry, found by listing, as a scan reads its size off the name and rounding need not give that name again; None when it has none. Raises OSError.'''
	folder_name = os.path.basename(os.path.normpath(entry.path))
	for name in sorted(os.listdir(job_vault)):
		if change_list_names(name, folder_name):
			return os.path.join(job_vault, name)
	return None

def prune_version(job_vault:str, entry:VaultEntry, guard:PoolGuard = None) -> None:
	'''
	Remove the oldest version on design R (spec section 2.7): nothing links into it, so its folder is renamed into staging, and
	it stops being a version in that one call. On a pool every disk is then flushed, as the rename can land on one disk at a time. The
	folder goes, and its change list last: a disk out during the rename can bring part of the folder back under the version's name, and
	a version folder with no list below the newest is an error for every scan, while one with its list is the oldest version, pruned again.
	A failed rename raises OSError with nothing changed. Past it, the version is gone whatever else fails: an error line
	says what is left, which the scan removes (staging, and a list whose folder is gone).

	guard holds the pools as the step began, by default the vault's now: PoolNotReady, with the list kept, when a disk is missing or was
	mounted again, before the rename or by the end of the removal. JobFailure, with the staged folder and the list kept, when a flush fails.
	'''
	if guard is None:
		guard = PoolGuard([job_vault])
	guard.require()
	staged = os.path.join(staging_path(job_vault), os.path.basename(os.path.normpath(entry.path)))
	os.makedirs(staging_path(job_vault), exist_ok=True)
	os.rename(entry.path, staged)
	# the guard has asked already, at the step's start
	if guard.covers(job_vault):
		flush_or_fail(job_vault, os.path.basename(job_vault), f'{entry.path} is not removed yet; the next scan does it')
	task = multiCMD.run_command(['rm', '-rf', staged], quiet=True, return_object=True)
	if task.returncode != 0:
		backuperTeeLogToTl(job_vault, f'Cannot remove {staged}, what is left of {entry.path}, for now: {rm_cause(task)}', error=True)
	guard.require()
	try:
		change_list = version_change_list(job_vault, entry)
		if change_list is not None:
			os.remove(change_list)
	except OSError as e:
		backuperTeeLogToTl(job_vault, f'Cannot remove the change list of {entry.path}, which is gone: {e}', error=True)

def prune_tree_version(vault_info_dict:OrderedDict, job_name:str, guard:PoolGuard = None) -> tuple:
	'''prune_version() of the oldest of vault_info_dict, with guard, taken out of it: (bytes, inodes) it freed. The last version is never pruned; one whose rename failed stays, with an error line. Either returns (0, 0). PoolNotReady and JobFailure go on up, to fail the attempt.'''
	if len(vault_info_dict) < 2:
		return 0, 0
	number = next(iter(vault_info_dict))
	entry = vault_info_dict[number]
	try:
		prune_version(os.path.dirname(os.path.normpath(entry.path)), entry, guard)
	except OSError as e:
		backuperTeeLogToTl(job_name, f'Cannot remove the oldest version {entry.path}: {e}', error=True)
		return 0, 0
	del vault_info_dict[number]
	return entry.size, entry.inode

def prune_oldest(vault_info_dict:OrderedDict, job_name:str, monitor_path:str, postponed:list = None, clock = time.monotonic, monitor_paths:list = None,
		prune_salt:bytes = None, threads:int = None, on_tree:bool = False, pool_guard:PoolGuard = None) -> tuple:
	'''
	decrement_stepper, or with on_tree prune_tree_version() (design R) with pool_guard, while no history or restore command holds the job's history lock; when one does, postpone and
	return (0, 0) so the retention loops stop. Its caller holds the backup and restore locks (BackupLocks). Without a
	state folder nothing can hold the lock, so it prunes; any other failure to lock postpones too, with
	job_lock_unchecked()'s marker, as no version is removed meanwhile and the vault keeps growing.
	postponed is a list a backup hands each of its calls: a call that postpones appends why, and only the first of them
	logs it, so a backup says it once. monitor_path, monitor_paths, clock, prune_salt and threads go to decrement_stepper.
	'''
	lock_path = job_lock_path(job_name, 'history')
	def remove() -> tuple:
		if on_tree:
			return prune_tree_version(vault_info_dict, job_name, pool_guard)
		return decrement_stepper(vault_info_dict, job_name, monitor_path, monitor_paths, clock, prune_salt, threads)
	def postpone(reason:str, cannot_check:OSError = None) -> tuple:
		if cannot_check is None:
			job_lock_checked(lock_path)
		else:
			job_lock_unchecked(job_name, 'history', lock_path, cannot_check, 'pruning postponed', clock)
		if not postponed:
			backuperTeeLogToTl(job_name,f'Postponing removal of the oldest version: {reason}',error=cannot_check is not None)
		if postponed is not None:
			postponed.append(reason)
		return 0, 0
	try:
		fd = open_job_lock(lock_path)
	except (FileNotFoundError, NotADirectoryError):
		# no state folder, so no command can be holding a lock
		job_lock_checked(lock_path)
		return remove()
	except OSError as e:
		# the lock may be held right now: a check that failed is never taken as permission to remove
		return postpone(f'cannot open the history lock: {e}', e)
	try:
		try:
			fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
		except BlockingIOError:
			return postpone('history or a restore is reading the vault')
		except OSError as e:
			return postpone(f'cannot take the history lock: {e}', e)
		job_lock_checked(lock_path)
		return remove()
	finally:
		os.close(fd)

# the errors of os.link() that say the filesystem (or this pair of folders on it) cannot hard link: pruning then moves
# that copy instead. ENOSYS is sshfs's without its hard link extension, and rclone's
NO_HARD_LINK_ERRNOS = frozenset({errno.EXDEV, errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.EMLINK, errno.ENOSYS})

# the file in a job vault that holds its secret for the names pruning links copies under (vault_prune_salt()): of the
# daemon's user alone, mode 0600, as the manifest is readable by every user who can read the vault
PRUNE_SALT_FILE_NAME = '.reverberator_prune_salt'
# what a temp the file is written in before it is linked into place has after PRUNE_SALT_FILE_NAME; the job's vault scan
# removes one a kill left (read_job_vault())
PRUNE_SALT_TEMP_INFIX = '.tmp-'

# the file in a job vault on a mergerfs pool that says which version a prune is replacing the links into, before its
# first flush of every disk: one line of JSON, {"walking": "<folder name>"} from before its walk until that flush, then
# {"walking": null}. made once (with a flush of the job vault folder) and kept, as a name made and removed per prune would
# need a folder flush each time; written in place and fsynced. A prune that finds it naming its oldest version, or
# cannot read it, was cut off before its flush, and checks the oldest version against the next (decrement_stepper())
# goes with the 0.54 reader
PRUNE_MARKER_FILE_NAME = '.reverberator_pruning'

# goes with the 0.54 reader
class UnreadablePruneMarker(Exception):
	"""The job vault's PRUNE_MARKER_FILE_NAME is there but cannot be read, or holds no {"walking": name or null} line."""

# goes with the 0.54 reader
def read_prune_marker(job_vault:str) -> 'str | None':
	"""
	The version folder name the job vault's PRUNE_MARKER_FILE_NAME says a prune is walking, None when it says none or is
	not there. Raises UnreadablePruneMarker, saying why, when it cannot be read or holds anything else, as a write cut
	off by a power loss can leave it.
	"""
	path = os.path.join(job_vault, PRUNE_MARKER_FILE_NAME)
	try:
		fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
	except FileNotFoundError:
		return None
	except OSError as e:
		raise UnreadablePruneMarker(f'{path} cannot be read: {e}')
	try:
		content = os.read(fd, 4096)
	except OSError as e:
		raise UnreadablePruneMarker(f'{path} cannot be read: {e}')
	finally:
		os.close(fd)
	try:
		walking = json.loads(content)['walking']
	except (ValueError, TypeError, KeyError) as e:
		raise UnreadablePruneMarker(f'{path} holds no prune marker ({type(e).__name__}: {e})')
	if walking is not None and not isinstance(walking, str):
		raise UnreadablePruneMarker(f'{path} holds no prune marker (walking is {walking!r})')
	return walking

# goes with the 0.54 reader
def write_prune_marker(job_vault:str, walking:'str | None') -> None:
	"""
	PRUNE_MARKER_FILE_NAME in the job vault written to say the prune walks the version folder walking (None: none), in
	place and fsynced, so it is on the disk when this returns. Made when it is not there, then the job vault folder
	flushed on every disk (fsync_vault_folder()), so its name lasts too; one that cannot be flushed is removed again, so
	the next prune makes it anew. Raises OSError.
	"""
	path = os.path.join(job_vault, PRUNE_MARKER_FILE_NAME)
	data = (json.dumps({'walking': walking}) + '\n').encode()
	try:
		fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)
		made = True
	except FileExistsError:
		fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
		made = False
	try:
		try:
			os.pwrite(fd, data, 0)
			os.ftruncate(fd, len(data))
			os.fsync(fd)
		finally:
			os.close(fd)
		if made:
			fsync_vault_folder(job_vault)
	except OSError:
		if made:
			with contextlib.suppress(OSError):
				os.remove(path)
		raise

# goes with the 0.54 reader
def vault_prune_salt(job_vault:str, job_name:str):
	'''
	The job vault's secret for the names pruning hard links copies under (prune_link_path()): PRUNE_SALT_BYTES random
	bytes in its file PRUNE_SALT_FILE_NAME, made the first time they are asked for, so a restart or a remount names a
	temp the same as the run that made it, and no user can work a name out.

	The 16 bytes are written to a temp beside it (PRUNE_SALT_FILE_NAME and PRUNE_SALT_TEMP_INFIX, then random hex) made
	with O_CREAT, O_EXCL and O_NOFOLLOW at mode 0600 (and fchmod to it, whatever the umask), synced, and hard linked to
	PRUNE_SALT_FILE_NAME, so no file with part of the secret is ever there; the temp is removed and the job vault synced.
	When another linked it first (EEXIST), the file that won is read. A file there is taken only when it is,
	opened with O_NOFOLLOW, a regular file of the daemon's own user (root) at mode 0600 holding exactly PRUNE_SALT_BYTES
	bytes, and it is never deleted or written over. None, with a warning, when there is no secret to be had: pruning
	then names its temps by the copy's inode alone, for this run.
	'''
	path = os.path.join(job_vault, PRUNE_SALT_FILE_NAME)
	def without(why:str):
		backuperTeeLogToTl(job_name, f"The vault's secret for the names pruning links copies under {why}: this run names them by the copy's inode alone", warning=True)
		return None
	def read_secret():
		# the secret the file holds, None when it is not there; ValueError says why one there is not taken
		try:
			# O_NONBLOCK: a FIFO put there must not hold the backup
			fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
		except FileNotFoundError:
			return None
		except OSError as e:
			raise ValueError(f'cannot be read from {path}: {e}')
		try:
			st = os.fstat(fd)
			if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o600:
				raise ValueError(f'is not taken from {path}: it is not a regular file of user {os.geteuid()} with mode 0600')
			secret = b''
			while len(secret) <= PRUNE_SALT_BYTES:
				read = os.read(fd, PRUNE_SALT_BYTES + 1 - len(secret))
				if not read:
					break
				secret += read
		except OSError as e:
			raise ValueError(f'cannot be read from {path}: {e}')
		finally:
			os.close(fd)
		if len(secret) != PRUNE_SALT_BYTES:
			raise ValueError(f'is not taken from {path}: it holds {"more than " if len(secret) > PRUNE_SALT_BYTES else ""}{len(secret)} bytes, not {PRUNE_SALT_BYTES}')
		return secret
	def make_secret(secret:bytes) -> bool:
		# the file made to hold secret whole, synced with the job vault: False when another was there first. raises OSError.
		# written to a temp of its own and linked into place, so no file with part of the secret (or none) is ever there
		temp = path + PRUNE_SALT_TEMP_INFIX + os.urandom(8).hex()
		fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
		try:
			try:
				os.fchmod(fd, 0o600)
				left = memoryview(secret)
				while left:
					left = left[os.write(fd, left):]
				os.fsync(fd)
			finally:
				os.close(fd)
			try:
				os.link(temp, path)
				won = True
			except FileExistsError:
				won = False
		finally:
			# the temp is this call's own, and never read as the secret: a kill before this leaves it to the job's vault scan
			try:
				os.remove(temp)
			except OSError:
				pass
		try:
			fsync_vault_folder(job_vault)
		except OSError as e:
			# the file holds the whole secret, synced: only its name may not outlast a crash, and one made again then names
			# a temp a cut off run left otherwise, which stays a stray
			backuperTeeLogToTl(job_name, f"The vault's secret for pruning's temp names was made in {path}, but {job_vault} cannot be synced: {e}", warning=True)
		return won
	try:
		secret = read_secret()
		if secret is None:
			made = os.urandom(PRUNE_SALT_BYTES)
			try:
				won = make_secret(made)
			except OSError as e:
				return without(f'cannot be made in {path}: {e}')
			secret = made if won else read_secret()
			if secret is None:
				return without(f'went from {path} as it was made')
	except ValueError as e:
		return without(str(e))
	return secret

# goes with the 0.54 reader
def prune_link_path(link_path:str, copy_st:os.stat_result, salt:bytes) -> str:
	'''
	The name beside the chain link at link_path that pruning hard links the copy copy_st was read from under, before
	renaming it over the link: of the partial copy form (PARTIAL_COPY_NAME), and the same every time for one link and
	one copy, so a run cut off between the two finds what it made. The monitored tree can hold a file of that form
	beside the link's, which is backed up as any other and which pruning never removes, as it cannot tell what it is:
	the name is a keyed hash (BLAKE2b) of the link's name and the copy's inode under salt, the vault's secret
	(vault_prune_salt()), so no monitored file can be given it to stop every prune; of those alone when salt is
	None. The device is left out: a FUSE mount gets its number when it is mounted, and a remount would rename a temp.

	Examples:
		>>> copy, other = (os.stat_result((stat.S_IFREG | 0o600, ino, 7, 1, 0, 0, 6, 0, 0, 0)) for ino in (11, 12))
		>>> path = prune_link_path('/vault/job/V1--x/d/a.txt', copy, bytes(16))
		>>> os.path.dirname(path), PARTIAL_COPY_NAME.fullmatch(os.path.basename(path)) is not None
		('/vault/job/V1--x/d', True)
		>>> path == prune_link_path('/vault/job/V1--x/d/a.txt', copy, bytes(16)), path == prune_link_path('/vault/job/V1--x/d/a.txt', other, bytes(16))
		(True, False)
		>>> path == prune_link_path('/vault/job/V1--x/d/a.txt', copy, bytes(15) + b'1'), path == prune_link_path('/vault/job/V1--x/d/a.txt', copy, None)
		(False, False)
	'''
	folder, name = os.path.split(link_path)
	digest = hashlib.blake2b(os.fsencode(name) + b'\0' + str(copy_st.st_ino).encode(), digest_size=16, key=salt or b'')
	return os.path.join(folder, '.' + digest.hexdigest() + PARTIAL_COPY_SUFFIX)

def same_inode(first:os.stat_result, second:os.stat_result) -> bool:
	return (first.st_dev, first.st_ino) == (second.st_dev, second.st_ino)

# goes with the 0.54 reader
class PathHashes:
	'''
	A set of keys (paths, or (st_dev, st_ino) pairs) kept by their 64-bit hash() alone, in one array with open
	addressing: 12 to 24 bytes a key, a fraction of what a set of ints takes, as pruning's walk notes every copy it
	books, and on a filesystem that cannot hard link every copy it moves, and a big job's next version links 500k+ of
	them. Two keys of one hash count as one, which at worst gives a dangling link a copy of the other's bytes, or leaves
	a copy out of the next version's record, in decrement_stepper(); it never loses a file.

	Examples:
		>>> held = PathHashes()
		>>> for i in range(1000):
		...     held.add(f'/v/V0/{i}')
		>>> '/v/V0/7' in held, '/v/V0/999' in held, '/v/V0/1000' in held, len(held)
		(True, True, False, 1000)
	'''
	def __init__(self):
		# 0 marks a free slot, so a hash of 0 is kept as 1
		self._slots = array.array('q', bytes(8 * 16))
		self._count = 0

	@staticmethod
	def _slot(slots:array.array, key:int) -> int:
		# where key is, or the free slot it would go in: probed in turn from its own
		mask = len(slots) - 1
		at = key & mask
		while slots[at] and slots[at] != key:
			at = (at + 1) & mask
		return at

	def add(self, key) -> None:
		key = hash(key) or 1
		at = self._slot(self._slots, key)
		if self._slots[at]:
			return
		self._slots[at] = key
		self._count += 1
		if self._count * 3 > len(self._slots) * 2:
			# two thirds full: twice the slots, each key put in again
			old, self._slots = self._slots, array.array('q', bytes(16 * len(self._slots)))
			for key in old:
				if key:
					self._slots[self._slot(self._slots, key)] = key

	def __contains__(self, key) -> bool:
		key = hash(key) or 1
		return self._slots[self._slot(self._slots, key)] == key

	def __len__(self) -> int:
		return self._count

# goes with the 0.54 reader
def decrement_stepper(vault_info_dict:OrderedDict, job_name:str, monitor_path:str, monitor_paths:list = None, clock = time.monotonic,
		prune_salt:bytes = None, threads:int = None) -> tuple:
	'''
	Remove the oldest vault version and materialize the next version's symlinks: each of the next version's chain
	links into the oldest one is replaced by a hard link to the copy it names (prune_link_path() with prune_salt, the
	vault's secret, or the copy's inode alone, with one warning a job, when it is None; then a rename over the link),
	so the oldest version stays whole until it is removed, and a run cut off anywhere loses nothing: the next run finds
	the links left. Where the filesystem cannot hard link (NO_HARD_LINK_ERRNOS), the copy is moved in
	the link's place, as before 0.44. The links are told by vault_chain_hop() with the next version's moves
	(VersionMoves.of_committed(), under monitor_path and monitor_paths, the record of the monitored paths the versions
	were written under, read from the manifest when None): a user's symlink is left as it is, whatever its text, and a
	link whose rows cannot tell (UnexplainedChainLink) is taken for a chain link, as refusing one would lose its copy.
	Two links naming one copy (one of them a user's link the rows could not tell) each get it. A version, change list,
	link or copy that cannot be looked at, linked or moved, or a removal that fails, keeps the oldest version: the
	removal is aborted, and job_name's FAILED marker logged, then again every DISK_WAIT_REPEAT_SECONDS by clock while it
	lasts, as no version is removed meanwhile and the vault keeps growing. A disk of the job vault's or monitor_path's
	mergerfs pool missing, or mounted again since the call began, keeps it the same way before it is taken for gone or
	removed, and again after rm -rf, then raises PoolNotReady to fail the attempt. Only a folder that is not there is gone: a
	kept oldest version whose folder is gone, as a removal cut short leaves it, is finished by removing what is left of
	its paths.
	Each version's record of what it holds, which its change list's name keeps and a restart sums, is kept in du's
	measure (st_blocks * 512, and an inode an entry), never by st_nlink, which mergerfs can show stale for a second
	after a link: a copy materialised moves from the oldest version's record to the next one's, once a run however many
	links name it (by its inode, in a PathHashes), and the link it replaces leaves the next one's. A link whose target
	is already missing is left as it is: a chain link reads as missing either way, and a user's link of that form
	stays. Both records are written, by renaming the change lists, before the removal, so a run cut off then, or a
	removal cut short, leaves them true, and when it is aborted. Returns how far the two records went down in all,
	(bytes, inodes), so the caller's sums of every version's record (vault_size, vault_inodes) stay theirs whether or
	not the oldest version went: the oldest version's record and what the next one lost, when it went; never less than
	nothing, so no prune raises the caller's sums, though a copy two links name that an aborted run booked for one and
	its rerun for the other is booked twice, and the next version's record then holds one copy more than it does.
	The links are looked at and hard linked on threads threads (REFERENCED_COPY_THREADS when None; 1 on the calling
	thread alone), as the referenced copy makes them, each
	entry's books, failures and lines handled on the calling thread in walk order; once a copy has to be moved, the rest
	of the walk is the calling thread's alone, and an entry a thread looked at before then is looked at again if the copy
	it found has been moved since, unless the thread hard linked it. The folders at the oldest version's top are removed
	each by an rm -rf of its own on as many threads (none when the oldest version's folder is not a real folder, a link
	for one: the whole rm -rf then removes only that link), then the whole by one more, which alone says whether it went.
	On a mergerfs pool, where one request can change two disks and each comes back from a power loss at its own last
	checkpoint, PRUNE_MARKER_FILE_NAME names the oldest version, fsynced, before the walk changes anything; after the walk
	and the records every disk of the job vault is flushed (flush_vault_disks(); a disk whose sync fails is alerted and keeps the
	oldest version, its marker naming it) and the pools required whole, then the marker names none, and the change lists go
	only after a second flush, once the folder is gone. A prune that finds the marker naming its oldest version, or
	cannot read it, follows one cut off before its first flush: after the walk it links back each file of the oldest
	version that the next one should hold but lacks (rows_dropping()'s rule, its place by VersionMoves.place(); at its own
	path, with an error line, when the next version's rows cannot be used), and a temp whose rename found the copy in
	place is removed. A single filesystem keeps its own order, and gets none of this.
	Each folder of the next version the walk or the link back writes into gets back the times it had before its first
	write there, one request a folder once they are done (its ctime moves, which nothing reads): a version's folders
	keep the monitored folders' times.
	One line says how long it took, the flushes too.

	Examples:
		>>> decrement_stepper(OrderedDict([(0, VaultEntry(0, '/tmp/x', 0, 0, 0))]), 'job', '/m')
		(0, 0)
		>>> decrement_stepper(OrderedDict(), 'job', '/m')
		(0, 0)
	'''
	global DEBUG
	global CONTENT_FILE_EXTENSION_NAME
	threads = threads or REFERENCED_COPY_THREADS
	# this function remove the oldest reverb from path
	if len(vault_info_dict) < 2:
		# we cannot step as there is less than 2 availble reverbs
		return 0 , 0
	backuperTeeLogToTl(path='decrement_stepper',message='Running stepper to remove oldest reverb',ok=True)
	referenceVersionNumber, referenceVaultEntry = vault_info_dict.popitem(last=False)
	referenceVaultPath = os.path.abspath(referenceVaultEntry.path)
	if referenceVaultPath == '/':
		backuperTeeLogToTl(path=referenceVaultPath,error=True,message='Attempting to remove root, skipping')
		backuperTeeLogToTl(path=referenceVaultPath,message=referenceVaultEntry)
		# still the oldest, so the caller sees nothing removed
		vault_info_dict[referenceVersionNumber] = referenceVaultEntry
		vault_info_dict.move_to_end(referenceVersionNumber, last=False)
		return 0 , 0
	backuperTeeLogToTl(path=referenceVaultPath,message=f'Recursively removing V{referenceVersionNumber}: {referenceVaultPath}')
	started = time.monotonic()
	# how long the walk, the removal and the flushes of the pool's disks took, None for one not run
	timing = {'walk': None, 'removal': None, 'flush': None}
	vaultInfoIter = iter(vault_info_dict)
	applyingVersionNumber = next(vaultInfoIter)
	applyingVaultEntry = vault_info_dict[applyingVersionNumber]
	job_vault = os.path.dirname(referenceVaultPath)
	# the books, each [bytes, inodes]: the copies the next version took from the reference vault, the entries it no
	# longer holds (the links replaced), and the copies made for it besides (for a second link naming a copy the walk
	# moved). a dangling link left as it is is in none
	transferred, unlinked, copied = [0, 0], [0, 0], [0, 0]
	def book(books:list, st:os.stat_result) -> None:
		books[0] += st.st_blocks * 512
		books[1] += 1
	# the copies hard linked into the next version this run, by inode, so two links naming one copy (one of them a user's
	# link the rows could not tell) book it once. one moved is not noted: another link naming it finds it gone, and gets
	# a copy of its own (copied). a copy a thread hard linked before an earlier entry moved it is booked once as well,
	# by whichever of the two is handled first: the move books the copy unless the link did, and the link, handled after
	# the move, books only the link it replaces
	booked = PathHashes()
	if prune_salt is None and job_name not in PRUNE_SALT_MISSING:
		PRUNE_SALT_MISSING.add(job_name)
		backuperTeeLogToTl(path=referenceVaultPath,warning=True,message="The vault's secret for the names pruning links copies under cannot be had: they go by the copy's inode alone")
	# the records as the change lists' names hold them, and those lists (None for a version without one)
	reference_record, applying_record = referenceVaultEntry, applyingVaultEntry
	reference_list = applying_list = None
	# whether the records were written, once a call: None until they are
	records_written = None
	def there(path:str):
		# True when path is there, False when it is not (ENOTDIR too: a name above it is no folder), None when that cannot
		# be told
		try:
			os.lstat(path)
		except (FileNotFoundError, NotADirectoryError):
			return False
		except OSError:
			return None
		return True
	def change_list_of(entry:VaultEntry):
		# the change list holding entry's record: by the name the record makes, else the version's own found by listing
		# the job vault (as a rename that reported an error can leave it); None when it has none. raises OSError when
		# that cannot be told
		expected = change_list_path(entry.path, entry.size, entry.inode)
		try:
			os.lstat(expected)
			return expected
		except (FileNotFoundError, NotADirectoryError):
			pass
		name = os.path.basename(os.path.abspath(entry.path))
		found = sorted(listed for listed in os.listdir(job_vault) if (parse_change_list_name(listed) or (None, None))[1] == name)
		return os.path.join(job_vault, found[0]) if found else None
	def record(change_list:str, entry:VaultEntry, size:int, inodes:int):
		# change_list renamed for entry to record size and inodes: entry as it now records, None when that failed. a
		# version without a list (only the reference vault can be one: the prune stops for a next version without its
		# list) has no other record
		written = entry._replace(size=size, inode=inodes)
		new_path = change_list_path(entry.path, size, inodes)
		if change_list == new_path:
			return written
		if change_list is None:
			return written
		backuperTeeLogToTl(path=referenceVaultPath,message=f'Renaming {change_list} to {new_path}')
		try:
			os.rename(change_list,new_path)
		except OSError as e:
			# a rename that moved the list and then reported an error is done
			if not (there(change_list) is False and there(new_path)):
				backuperTeeLogToTl(path=referenceVaultPath,error=True,message=f'Error renaming {change_list} to {new_path}: {e}')
				return None
		return written
	def write_records() -> bool:
		# both records written, the next version's first on purpose: whether its was. a run cut off between the two
		# leaves only the reference vault's record high, by the copies it gave, and that is the version this prune is
		# removing; one of its that cannot be written stays high the same way until the removal takes it. when the next
		# version's cannot be written, neither is, and the removal aborts: both stay as they were, high by the links
		# replaced, an overstatement, which over-prunes by those links' blocks. that holds only until the rerun: it finds
		# those links replaced already, so it books neither them nor the copies they became, and once the reference vault
		# goes, the next version's record is low by the copies the aborted run linked (less the links' blocks), which
		# under-prunes by them
		nonlocal reference_record, applying_record, records_written
		if records_written is None:
			records_written = True
			if transferred[1] or unlinked[1] or copied[1]:
				written = record(applying_list, applyingVaultEntry,
					max(0, applyingVaultEntry.size - unlinked[0] + transferred[0] + copied[0]),
					max(0, applyingVaultEntry.inode - unlinked[1] + transferred[1] + copied[1]))
				if written is None:
					records_written = False
				else:
					applying_record = vault_info_dict[applyingVersionNumber] = written
					reference_record = record(reference_list, referenceVaultEntry, max(0, referenceVaultEntry.size - transferred[0]),
						max(0, referenceVaultEntry.inode - transferred[1])) or reference_record
		return records_written
	def went_down(kept:bool) -> tuple:
		# how far the two records went down in all, the reference vault's with it when it went, but never less than
		# nothing: a prune raising the caller's sums would remove more versions than the limit asks for
		size = applying_record.size + (reference_record.size if kept else 0)
		inodes = applying_record.inode + (reference_record.inode if kept else 0)
		return (max(0, referenceVaultEntry.size + applyingVaultEntry.size - size),
			max(0, referenceVaultEntry.inode + applyingVaultEntry.inode - inodes))
	def keep_oldest(why:str) -> tuple:
		# the reference vault stays, back at the front of vault_info_dict, with the records written, and the job's FAILED
		# marker says so
		backuperTeeLogToTl(path=referenceVaultPath,error=True,message=f'Aborting removal of {referenceVaultPath} because {why}')
		now = clock()
		if now >= PRUNE_ABORTED.get(job_name, now):
			job_log(job_name, f'FAILED: cannot remove {referenceVaultPath}, as {why}; it is kept, and the vault keeps growing')
			PRUNE_ABORTED[job_name] = now + DISK_WAIT_REPEAT_SECONDS
		write_records()
		new_dict = OrderedDict()
		new_dict[referenceVersionNumber] = reference_record
		new_dict.update(vault_info_dict)
		vault_info_dict.clear()
		vault_info_dict.update(new_dict)
		log_time(True)
		return went_down(True)
	def log_time(kept:bool) -> None:
		# one line a prune: how long it took, and its walk and removal
		parts = [f'{unlinked[1]} links replaced' + ('' if timing['walk'] is None else f' in {timing["walk"]:.1f} s')]
		if relinked:
			parts.append(f'{relinked} copies linked back from it')
		if timing['flush'] is not None:
			parts.append(f'disks flushed in {timing["flush"]:.1f} s')
		if timing['removal'] is not None:
			parts.append(f'{"removal tried" if kept else "removed"} in {timing["removal"]:.1f} s')
		took = time.monotonic() - started
		backuperTeeLogToTl(path=referenceVaultPath,message=(f'Kept {referenceVaultPath}, as its prune stopped after {took:.1f} s: ' if kept else
			f'Pruned {referenceVaultPath} in {took:.1f} s: ') + ', '.join(parts) + f', {threads} thread{"s" if threads > 1 else ""}')
	def folder_gone() -> None:
		# the reference vault's folder went: nothing is kept of it in memory
		forget_real_vault_folders(referenceVaultPath)
		forget_version_moves(referenceVaultPath)
	def remove_lists(lists:list) -> 'str | None':
		# the reference vault's change lists, once its folder went: None when they went too, else why not. on a pool, every
		# disk is flushed first, so no disk can come back after a cut with a part of the folder and no list naming it
		if pooled and (why := flush_disks()) is not None:
			return why
		for path in lists:
			try:
				os.remove(path)
			except FileNotFoundError:
				pass
			except OSError as e:
				backuperTeeLogToTl(path=referenceVaultPath,error=True,message=f'Error removing {path}: {e}')
				return 'its change list cannot be removed'
		PRUNE_ABORTED.pop(job_name, None)
		return None
	# a disk of either pool missing, or mounted again since here, can hide the reference vault, a link of the next
	# version into it (during the walk), or what is left of it (during its removal): nothing is taken for gone then
	guard = PoolGuard([job_vault, monitor_path])
	def require_pools() -> None:
		# the reference vault kept, and the attempt failed: its retry scans the vault again, so the caller's sums need not
		# be right
		left = []
		problem = guard.problem(left)
		if problem:
			keep_oldest(problem)
			raise PoolNotReady(problem, left)
	# on a mergerfs pool one request can change two disks (a rename lands on one and unlinks on another), and each comes
	# back from a power loss at its own last checkpoint: the walk's links are flushed on every disk before the oldest
	# version goes, and its removal before its change lists go. a single filesystem keeps its own order
	pooled = guard.covers(job_vault)
	def flush_disks() -> 'str | None':
		# every disk of the job vault's pool written out (flush_vault_disks()), then the pools required whole: None, or why
		# the reference vault is kept (a disk whose sync failed now is alerted)
		flush_started = time.monotonic()
		try:
			failed_disks = flush_vault_disks(job_vault, job_name)
		except OSError as e:
			return f'the disks of {job_vault} cannot be flushed: {e}'
		finally:
			timing['flush'] = (timing['flush'] or 0) + time.monotonic() - flush_started
		if failed_disks:
			return f'{"disks" if len(failed_disks) > 1 else "disk"} {", ".join(failed_disks)} of {job_vault} failed a sync'
		require_pools()
		return None
	# how many of the reference vault's copies a check after a cut linked back into the next version, and whether this
	# prune follows one of it cut off before its first flush (the marker says so, before the walk)
	relinked = 0
	cut = False
	folder_name = os.path.basename(referenceVaultPath)
	own_folder = os.path.join(job_vault, folder_name)
	def own_paths() -> tuple:
		# (whether the job vault lists the reference vault's folder, its change lists): its name, --, and a record
		# change_list_record() reads, regular files only, and nothing else named like them, such as a user's
		# V0--<timestamp>.stray beside it. raises OSError when the job vault cannot be listed or a list looked at
		names = os.listdir(job_vault)
		lists = sorted(os.path.join(job_vault, name) for name in names
			if change_list_names(name, folder_name) and stat.S_ISREG(os.lstat(os.path.join(job_vault, name)).st_mode))
		return folder_name in names, lists
	# only a folder that is not there is gone: one that cannot be looked at may hold every copy the next version links
	try:
		os.lstat(referenceVaultPath)
	except FileNotFoundError:
		# a removal cut short took the folder, once its links were all materialised and the records written: what is left
		# goes, and its record with it
		try:
			listed, lists = own_paths()
		except OSError as e:
			return keep_oldest(f'the job vault cannot be listed for what is left of it: {e}')
		if listed:
			# one ENOENT is no proof while the job vault still lists it: its links may not be materialised
			return keep_oldest('it was not there when looked at, though the job vault lists it')
		# nor while a disk is out, whose folder of it may be all of it
		require_pools()
		backuperTeeLogToTl(path=referenceVaultPath,error=True,message=f'{referenceVaultPath} is already gone: removing what is left of it')
		folder_gone()
		if (why := remove_lists(lists)) is not None:
			return keep_oldest(f'what was left of it cannot be removed: {why}')
		log_time(False)
		return went_down(False)
	except OSError as e:
		return keep_oldest(f'it cannot be looked at: {e}')
	try:
		reference_list = change_list_of(referenceVaultEntry)
		applying_list = change_list_of(applyingVaultEntry)
	except OSError as e:
		return keep_oldest(f'its change list, or that of {applyingVaultEntry.path}, cannot be looked at: {e}')
	if applying_list is None:
		# its list may be only out of the listing (a mergerfs branch out): one made now would be a second when it is back
		return keep_oldest(f'the change list of {applyingVaultEntry.path} is not there')
	backuperTeeLogToTl(path=referenceVaultPath,message=f"Dealing with {applyingVersionNumber}: {applyingVaultEntry.path}")
	materialize_failed = False
	def failed(message:str) -> None:
		nonlocal materialize_failed
		materialize_failed = True
		backuperTeeLogToTl(path=referenceVaultPath,error=True,message=message)
	# the times of each folder of the next version the walk or the link back writes into, by path, as they were before
	# its first write there, and given back once they are done: a link, rename or unlink in a folder moves its times,
	# which are the monitored folder's as that version holds it. ( atime_ns, mtime_ns ), None for one that could not be
	# looked at. a thread takes them under the lock, so no other writes there first
	folder_times = {}
	folder_times_lock = threading.Lock()
	def writing_in(folder:str) -> None:
		if folder in folder_times:
			return
		with folder_times_lock:
			if folder not in folder_times:
				try:
					st = os.lstat(folder)
					folder_times[folder] = (st.st_atime_ns, st.st_mtime_ns)
				except OSError:
					folder_times[folder] = None
	def give_back_times() -> None:
		# one request a folder, on the walk's threads. one that fails is only an error line:
		# the folder keeps its entries, and only its times are the prune's
		def give_back(item:tuple):
			folder, times = item
			if times is None:
				return None
			try:
				os.utime(folder, ns=times, follow_symlinks=False)
			except OSError as e:
				return f'Cannot give {folder} back its times after linking its copies: {e}'
			return None
		if not folder_times:
			return
		items = list(folder_times.items())
		if threads > 1:
			with ThreadPoolExecutor(max_workers=threads) as pool:
				lines = list(pool.map(give_back, items))
		else:
			lines = [give_back(item) for item in items]
		for line in lines:
			if line is not None:
				backuperTeeLogToTl(path=referenceVaultPath,error=True,message=line)
		folder_times.clear()
	def remove_if_target(path:str, target_st:os.stat_result) -> None:
		# a name pruning linked to the copy, removed only while it is still the copy's
		with contextlib.suppress(OSError):
			if same_inode(os.lstat(path), target_st):
				writing_in(os.path.dirname(path))
				os.remove(path)
	def share_moved_copy(copy:str, link:str, link_st:os.stat_result):
		# a copy of copy, with its metadata, put in place of link by a rename, while link is still the walk's symlink: its
		# lstat(), None when it failed
		temp_path = partial_copy_path(link)
		writing_in(os.path.dirname(link))
		try:
			shutil.copyfile(copy,temp_path,follow_symlinks=False)
			if not copy_file_meta(copy,temp_path):
				return None
			made = os.lstat(temp_path)
			if not same_inode(os.lstat(link), link_st):
				backuperTeeLogToTl(path=referenceVaultPath,error=True,message=f'Not copying {copy} to {link}: it is no longer the link')
				return None
			os.replace(temp_path,link)
			return made
		except OSError as e:
			backuperTeeLogToTl(path=referenceVaultPath,error=True,message=f'Error copying {copy} to {link}: {e}')
			return None
		finally:
			with contextlib.suppress(OSError):
				os.remove(temp_path)
	# the copies a filesystem without hard links made this walk move out of the reference vault, so a second link
	# naming one gets its bytes too: one moved to the link at its own path by the hash of its path alone (PathHashes),
	# as every unchanged file of a big job is one, any other by target -> the link it now stands in place of
	moved_home = PathHashes()
	moved_away = {}
	def moved_to(target:str):
		# where this walk moved target, None when it did not
		if target in moved_away:
			return moved_away[target]
		if target in moved_home:
			return os.path.join(applyingVaultEntry.path, target[len(referenceVaultPath) + 1:])
		return None
	def note_moved(target:str, link:str):
		if link[len(applyingVaultEntry.path):] == target[len(referenceVaultPath):]:
			moved_home.add(target)
		else:
			moved_away[target] = link
	def meet_dangling(file:str, file_st:os.stat_result, linkTarget:str) -> None:
		# the target is gone: moved into this version by this walk for another link (one of the two a user's link the rows
		# could not tell), whose copy this one gets too; else the link was dangling before, and is left as it is. a chain
		# link whose copy is gone reads as missing either way, and a user's link of that form (the blind spot, as
		# a/U -> ../../<V0>/a/U with no a/U in V0) stays the user's in every kept version. nothing of it is transferred
		# or freed, so the books do not change
		taken = moved_to(linkTarget)
		if taken is not None:
			backuperTeeLogToTl(path=referenceVaultPath,error=True,message=f'{file} and {taken} both link to {linkTarget}: one is a user\'s link that cannot be told from a chain link, so both get its copy')
			made = share_moved_copy(taken, file, file_st)
			if made is None:
				failed(f'Error giving {file} the copy of {linkTarget} that {taken} took')
				return
			book(unlinked, file_st)
			book(copied, made)
			return
		backuperTeeLogToTl(path=referenceVaultPath,message=f'Leaving the dangling link {file} -> {linkTarget} as it is: its target is already missing')
	def move_copy(file:str, file_st:os.stat_result, linkTarget:str, target_st:os.stat_result) -> bool:
		# the copy moved in place of the link, for a filesystem that cannot hard link it: whether it is there now
		try:
			still_the_link = same_inode(os.lstat(file), file_st)
		except OSError as e:
			failed(f'Error looking at {file}: {e}')
			return False
		if not still_the_link:
			failed(f'Not moving {linkTarget} to {file}: it is no longer the link')
			return False
		try:
			os.rename(linkTarget,file)
		except Exception as e:
			try:
				landed = same_inode(os.lstat(file), target_st)
			except OSError:
				landed = False
			if not landed:
				# the copy may still be in the reference vault, which removing would destroy: kept, and tried again later
				failed(f'Error moving {linkTarget} to {file}: {e}')
				return False
			# the rename moved the copy and then reported an error: the copy is in place
			backuperTeeLogToTl(path=referenceVaultPath,message=f'Moving {linkTarget} to {file} reported {e}, but the copy is in place')
		note_moved(linkTarget, file)
		return True
	def link_copy(file:str, file_st:os.stat_result, linkTarget:str, target_st:os.stat_result, lines:list):
		# the copy hard linked in place of the link: True when it is there, False when it failed and the walk aborts, None
		# when the filesystem cannot hard link it. on a thread: its lines are appended to lines as (failed, message)
		temp_path = prune_link_path(file, target_st, prune_salt)
		# before anything is written there, by this link or by the move a filesystem without hard links takes instead
		writing_in(os.path.dirname(file))
		try:
			# the link itself when the copy is a user's symlink stored in the version
			os.link(linkTarget,temp_path,follow_symlinks=False)
		except FileExistsError:
			# its own link, from a run cut off before the rename; anything else is never removed: what it is cannot be told
			try:
				left_by_a_run = same_inode(os.lstat(temp_path), target_st)
			except OSError as e:
				lines.append((True, f'Error looking at {temp_path}: {e}'))
				return False
			if not left_by_a_run:
				lines.append((True, f'Not linking {linkTarget} to {file}: {temp_path} is there already, and is not its copy'))
				return False
			lines.append((False, f'Linking {linkTarget} to {file} again from {temp_path}, which an earlier run left'))
		except OSError as e:
			if e.errno in NO_HARD_LINK_ERRNOS:
				return None
			lines.append((True, f'Error linking {linkTarget} to {temp_path}: {e}'))
			return False
		try:
			if not same_inode(os.lstat(file), file_st):
				remove_if_target(temp_path, target_st)
				lines.append((True, f'Not linking {linkTarget} to {file}: it is no longer the link'))
				return False
			os.rename(temp_path,file)
		except Exception as e:
			try:
				landed = same_inode(os.lstat(file), target_st)
			except OSError:
				landed = False
			if not landed:
				remove_if_target(temp_path, target_st)
				lines.append((True, f'Error linking {linkTarget} to {file}: {e}'))
				return False
			lines.append((False, f'Linking {linkTarget} to {file} reported {e}, but the copy is in place'))
		return True
	def link_back() -> None:
		# after a cut before the first flush, each file of the reference vault that the next version should hold but lacks
		# (its place there by the next version's moves applied in order, rows_dropping()'s rule) is linked there again
		nonlocal relinked
		usable, why = moves.usable, moves.why
		deleted = landed = frozenset()
		if usable:
			try:
				deleted, landed = rows_dropping(applying_list, moves.key[1])
			except (OSError, ValueError) as e:
				usable, why = False, str(e)
		if not usable:
			backuperTeeLogToTl(path=referenceVaultPath,error=True,message=f'The rows of {applyingVaultEntry.path} cannot be used ({why}): each file of {referenceVaultPath} missing from it is linked back at its own path')
		def deleted_early(rel:str) -> bool:
			if rel in deleted:
				return True
			at = rel.find('/')
			while at != -1:
				if rel[:at + 1] in deleted:
					return True
				at = rel.find('/', at + 1)
			return False
		errors = []
		for path, rel, is_dir in iter_tree_entries(referenceVaultPath, errors=errors):
			if is_dir or PARTIAL_COPY_NAME.fullmatch(os.path.basename(rel)):
				continue
			place = rel
			if usable:
				if deleted_early(rel):
					continue
				place, touched = moves.place(rel)
				if place is None or (not touched and rel in landed):
					continue
			dest = os.path.join(applyingVaultEntry.path, place)
			try:
				copy_st = os.lstat(path)
				try:
					held = os.lstat(dest)
				except FileNotFoundError:
					held = None
				if held is None:
					# missing: linked only inside the next version, never through a link of the user's in a folder's place
					if not real_folders_to(applyingVaultEntry.path, place):
						continue
					writing_in(os.path.dirname(dest))
					os.link(path, dest, follow_symlinks=False)
				elif not same_inode(held, copy_st):
					continue
			except (FileExistsError, FileNotFoundError, NotADirectoryError):
				# held there already, or its folder is not in the next version
				continue
			except OSError as e:
				failed(f'Error linking {path} back to {dest}: {e}')
				continue
			# the copy is in place, linked now or by the walk's rename on one disk: its temp, which a cut left on another,
			# goes, as nothing renames it now and a folder restore would write it out
			remove_if_target(prune_link_path(dest, copy_st, prune_salt), copy_st)
			if held is not None:
				continue
			if DEBUG:
				backuperTeeLogToTl(path=referenceVaultPath,message=f'Linked {path} back to {dest}')
			relinked += 1
			if (copy_st.st_dev, copy_st.st_ino) not in booked:
				booked.add((copy_st.st_dev, copy_st.st_ino))
				book(transferred, copy_st)
		for rel, error in errors:
			failed(f'Error listing {unreadable_path(referenceVaultPath, rel)}: {error}')
		if relinked:
			backuperTeeLogToTl(path=referenceVaultPath,error=True,message=f'Linked {relinked} copies of {referenceVaultPath} back into {applyingVaultEntry.path}: a prune cut off before its flush had lost them')
	# the next version's rows, read once for the whole walk
	moves = VaultMoves(job_vault,monitor_path,monitor_paths).of(applyingVaultEntry.path)
	caller = threading.get_ident()
	def materialize(file:str) -> tuple:
		# what the walk does for the entry at file, on a thread or on this one: (its lines as (failed, message), what is
		# left to do on this thread: None, 'dangling', 'linked' or 'move', the stats and target for it, whether it was
		# worked on a thread)
		lines = []
		pooled = threading.get_ident() != caller
		def failing(message:str) -> tuple:
			lines.append((True, message))
			return lines, None, None, pooled
		try:
			file_st = os.lstat(file)
		except FileNotFoundError as e:
			if PARTIAL_COPY_NAME.fullmatch(os.path.basename(file)):
				# a name a cut off run linked a copy under, listed with its folder before this walk renamed it over its link
				return lines, None, None, pooled
			return failing(f'Error looking at {file}: {e}')
		except OSError as e:
			return failing(f'Error looking at {file}: {e}')
		if not stat.S_ISLNK(file_st.st_mode):
			return lines, None, None, pooled
		# a link an older daemon moved to another folder depth still names its version, though its text no longer reaches it.
		# a user's symlink is left as it is, however it is shaped, and so is a link naming a folder: the daemon links
		# files only, so no folder is ever put in place of a link
		try:
			linkTarget = vault_chain_hop(job_vault, file, os.readlink(file), moves)
		except UnexplainedChainLink as e:
			# the rows cannot tell: it may be this version's only way to its copy, which is kept as for a chain link
			linkTarget = e.target
		except (UncheckedVaultLink, OSError) as e:
			# it may be this version's only way to a file in the reference vault, so keep that
			return failing(f'Error checking whether {file} links into {referenceVaultPath}: {e}')
		if linkTarget is None or not linkTarget.startswith(referenceVaultPath + '/'):
			if DEBUG:
				lines.append((False, f'Not materialising {file}: not a chain link into {referenceVaultPath}'))
			return lines, None, None, pooled
		try:
			target_st = os.lstat(linkTarget)
		except (FileNotFoundError, NotADirectoryError):
			# ENOTDIR: a name on the way to it is a file in the reference vault, so it is not there either
			return lines, 'dangling', (file_st, linkTarget, None), pooled
		except OSError as e:
			return failing(f'Error looking at {linkTarget}: {e}')
		if stat.S_ISDIR(target_st.st_mode):
			# never so for a link vault_chain_hop() takes: no folder is put in place of a link
			return lines, None, None, pooled
		if DEBUG:
			lines.append((False, f'Materialising {linkTarget} at {file}'))
		linked = link_copy(file, file_st, linkTarget, target_st, lines)
		return lines, 'move' if linked is None else 'linked' if linked else None, (file_st, linkTarget, target_st), pooled
	# set once the filesystem could not hard link a copy: from then on each entry is materialised on this thread alone, as
	# a copy moved out of the reference vault is gone for the links after it that name it
	moving = False
	def materialized(file:str, outcome:tuple) -> None:
		# on this thread, in walk order: the books, the lines and what is left to do for the entry at file
		nonlocal moving
		lines, left, found, pooled = outcome
		if moving and pooled and left != 'linked' and found is not None and moved_to(found[1]) is not None:
			# worked on a thread before the walk went on alone, on a copy an earlier entry has moved since: looked at
			# again. a copy hard linked stays so, and anything else stands, as no move touched it
			lines, left, found, pooled = materialize(file)
		for is_failure, message in lines:
			if is_failure:
				failed(message)
			else:
				backuperTeeLogToTl(path=referenceVaultPath,message=message)
		if left is None:
			return
		file_st, linkTarget, target_st = found
		if left == 'dangling':
			meet_dangling(file, file_st, linkTarget)
			return
		moved = left == 'move'
		if moved:
			moving = True
			if not move_copy(file, file_st, linkTarget, target_st):
				return
		elif moving and moved_to(linkTarget) is not None:
			# a thread hard linked it before an earlier entry moved it: one copy, booked once by that move or by an
			# earlier link (whichever came first), so this entry books only the link it replaces
			book(unlinked, file_st)
			return
		# the copy is the next version's now, in place of the link
		if (target_st.st_dev, target_st.st_ino) not in booked:
			if not moved:
				booked.add((target_st.st_dev, target_st.st_ino))
			book(transferred, target_st)
		book(unlinked, file_st)
	# walked instead of listed up front, as the next version links every tracked file (500k+ for big jobs), its entries
	# materialised on its threads, as the referenced copy makes its links, and handled here in walk
	# order, so its lines, books and failures come as when one thread went through them.
	# each folder is read in full before its links are replaced, so a replaced link cannot make the walk skip another: its
	# entries are handed out only once it is read. an entry named as a temp (a cut off run's, renamed over its link by the
	# entry it was made for) is looked at once every entry before it is done, and before any after it: whole or gone,
	# never going while it is looked at
	# a folder that cannot be listed, or an entry that cannot be looked at, may hold this version's only way to a copy
	# in the reference vault, so the reference vault is kept
	if pooled:
		# the marker says which version this prune walks before the walk changes anything: one that names it (or cannot be
		# read) is a prune of it cut off before its first flush, whose links may have come back in any mix of states
		try:
			cut = read_prune_marker(job_vault) == folder_name
			if cut:
				backuperTeeLogToTl(path=referenceVaultPath,error=True,message=f'A prune of {referenceVaultPath} was cut off before its flush: {applyingVaultEntry.path} is checked against it')
		except UnreadablePruneMarker as e:
			cut = True
			backuperTeeLogToTl(path=referenceVaultPath,error=True,message=f'{e}: {applyingVaultEntry.path} is checked against {referenceVaultPath}, as after a prune cut off before its flush')
		try:
			write_prune_marker(job_vault, folder_name)
		except OSError as e:
			return keep_oldest(f'its prune marker {os.path.join(job_vault, PRUNE_MARKER_FILE_NAME)} cannot be written: {e}')
	walk_errors = []
	walk_started = time.monotonic()
	stop = threading.Event()
	pool = ThreadPoolExecutor(max_workers=threads) if threads > 1 else None
	try:
		try:
			in_row_order(pool, (file for file, _, is_dir in iter_tree_entries(applyingVaultEntry.path, list_folders_first=True, errors=walk_errors) if not is_dir),
				materialize, materialized, stop, alone=lambda file: moving or PARTIAL_COPY_NAME.fullmatch(os.path.basename(file)) is not None)
		finally:
			stop.set()
			if pool is not None:
				pool.shutdown(wait=True)
		timing['walk'] = time.monotonic() - walk_started
		for rel, error in walk_errors:
			failed(f'Error listing {unreadable_path(applyingVaultEntry.path, rel)}: {error}')
		walk_failed = materialize_failed
		if cut and not walk_failed:
			link_back()
	finally:
		# before the flush, which takes them to the disks with the links; and however the walk or the link back ends,
		# as a rerun finds the times they moved and would keep them
		give_back_times()
	if walk_failed:
		return keep_oldest(f'materializing the links of {applyingVaultEntry.path} into it failed')
	if materialize_failed:
		return keep_oldest(f'linking its copies back into {applyingVaultEntry.path} after a cut failed')
	# before the removal, so a run cut off from here on leaves records a restart reads true
	if not write_records():
		return keep_oldest(f'the change list of {applyingVaultEntry.path} cannot be renamed for what it now holds')
	if pooled:
		# the links and the records on every disk before anything of the reference vault goes; only then does the marker
		# stop naming it
		if (why := flush_disks()) is not None:
			return keep_oldest(why)
		try:
			write_prune_marker(job_vault, None)
		except OSError as e:
			return keep_oldest(f'its prune marker {os.path.join(job_vault, PRUNE_MARKER_FILE_NAME)} cannot be cleared: {e}')
	backuperTeeLogToTl(path=referenceVaultPath,message=f'Removing {referenceVaultPath}')
	try:
		listed, lists = own_paths()
	except OSError as e:
		return keep_oldest(f'the job vault cannot be listed: {e}')
	if not listed:
		return keep_oldest('its folder was not found listing the job vault')
	# the folder first, its change lists only once it is gone: a removal cut short leaves a list whose folder went (a
	# stale list below the oldest, which the scan deletes) or the version committed, never a folder without a list,
	# which the scan could not tell from a version whose list a listing left out
	require_pools()
	removal_started = time.monotonic()
	# its folders at the top first, each by an rm -rf of its own on its threads, as a mergerfs pool
	# removes many entries at once; then the rm -rf of the whole, which removes what is left and alone tells whether it
	# went. a top that cannot be listed leaves it all to that one
	try:
		# never through a link in its place, which scandir would follow out of the vault: the whole rm -rf removes the link
		if not stat.S_ISDIR(os.lstat(own_folder).st_mode):
			raise NotADirectoryError(own_folder)
		with os.scandir(own_folder) as entries:
			tops = [entry.path for entry in entries if entry.is_dir(follow_symlinks=False)]
	except OSError:
		tops = []
	if len(tops) > 1 and threads > 1:
		with ThreadPoolExecutor(max_workers=threads) as pool:
			for _ in pool.map(lambda top: multiCMD.run_command(['rm','-rf',top],quiet=True,return_code_only=True), tops):
				pass
	removed = not multiCMD.run_command(['rm','-rf',own_folder],quiet=True,return_code_only=True)
	timing['removal'] = time.monotonic() - removal_started
	# a disk that dropped while it ran hides what is left of the folder on it, which a list must still name when it is back
	require_pools()
	gone = there(referenceVaultPath) is False
	if gone:
		folder_gone()
		# what is left of the version holds nothing, and the next prune finishes it if this one does not
		reference_record = reference_record._replace(size=0, inode=0)
	if not removed:
		return keep_oldest('rm -rf of its folder failed')
	if not gone:
		return keep_oldest('its folder is still there after rm -rf')
	if (why := remove_lists(lists)) is not None:
		return keep_oldest(why)
	log_time(False)
	return went_down(False)

class WrittenFolders:
	'''
	The folders of the version a replay writes that end the backup with the monitored folder's metadata (settle()), by
	rel with no trailing /: all of it for one the replay made or synced the attributes of, else only its times, for one
	it made, removed or renamed an entry in, which moves a folder's mtime and ctime and nothing else of it. A rel
	follows each folder move the replay makes after it (moved()), so it names the folder's place as the batch leaves the
	version, the monitored folder's own. The version folder itself ('' or '.') is never one: it keeps the daemon's own,
	and the monitored root's metadata is kept on it by each commit (do_backup(), record_root_meta()).

	Examples:
		>>> folders = WrittenFolders()
		>>> folders.wrote_in('d/e/f'); folders.add('d/x/', whole=True); folders.wrote_in('top'); folders.wrote_in('dd/g'); folders.add('.')
		>>> folders.moved('d/', 'n/d')
		>>> sorted(folders.whole.items())
		[('dd', False), ('n/d/e', False), ('n/d/x', True)]
	'''
	def __init__(self):
		self.whole = {}
		# the rels, sorted, so a folder move finds those under it by bisect
		self.rels = []
		self.settled = []

	def add(self, rel:str, whole:bool = False):
		rel = rel.strip('/')
		if rel in ('', '.'):
			# the version folder, as os.path.relpath() names it
			return
		if rel in self.whole:
			self.whole[rel] = self.whole[rel] or whole
			return
		self.whole[rel] = whole
		bisect.insort(self.rels, rel)

	def wrote_in(self, rel:str):
		'''An entry at rel (a folder's with a trailing / or not) was made, removed or renamed in the version: its folder.'''
		self.add(rel.rstrip('/').rpartition('/')[0])

	def moved(self, source:str, dest:str):
		'''The version's folder at source is now at dest (rels, a trailing / or not): its rels and those under it follow.'''
		source, dest = source.strip('/'), dest.strip('/')
		# '0' is the character after '/'
		start, end = bisect.bisect_left(self.rels, source + '/'), bisect.bisect_left(self.rels, source + '0')
		under = self.rels[start:end]
		del self.rels[start:end]
		at = bisect.bisect_left(self.rels, source)
		if at < len(self.rels) and self.rels[at] == source:
			del self.rels[at]
			under.append(source)
		for rel, whole in [(rel, self.whole.pop(rel)) for rel in under]:
			self.add(dest + rel[len(source):], whole)

	def settle(self, version_path:str, monitor_path:str, unsynced:list, paused = frozenset(), poll = None, writer:'TreeWriter' = None) -> list:
		'''
		Give each folder the metadata of the monitored folder at its rel, from one lstat of it: its times by one request,
		or all of it (copy_new_folder_meta(), whose failure appends the monitored folder to unsynced). A rel the
		version holds no real folder at, through real folders (never through a link), or the tree no folder at (gone
		since), is left alone, and so is one at or under a paused inner mount (paused, folder rels ending with /), whose
		monitored folder is the bare mount point. poll, when given, is called before each folder (a pool guard's: a
		disk that drops stops it with PoolNotReady). Each folder given the monitored one's times is kept in settled, as
		( mtime_ns, its folder row ), for its row to record ( VaultManifest.set_folder_mtimes() ). Returns the rels whose
		whole copy failed. writer is the version's TreeWriter, by default one on version_path.
		'''
		if writer is None:
			writer = TreeWriter(version_path)
		real = {'': True}
		def is_real(rel:str) -> bool:
			# up the rel to the first folder known, then down from it, one lstat a folder not known yet, none below one that is not real
			unknown = []
			known = real.get(rel)
			while known is None:
				unknown.append(rel)
				rel = rel.rpartition('/')[0]
				known = real.get(rel)
			for rel in reversed(unknown):
				if known:
					try:
						known = stat.S_ISDIR(os.lstat(os.path.join(version_path, rel)).st_mode)
					except OSError:
						known = False
				real[rel] = known
			return known
		failed = []
		recorded = self.settled = []
		for rel in self.rels:
			if poll is not None:
				poll()
			if paused and any((rel + '/').startswith(folder) for folder in paused):
				continue
			if not is_real(rel):
				continue
			source = os.path.join(monitor_path, rel)
			dest = os.path.join(version_path, rel)
			try:
				st = os.lstat(source)
			except OSError:
				continue
			if not stat.S_ISDIR(st.st_mode):
				continue
			if self.whole[rel]:
				if writer.folder_meta(source, rel, st, unsynced):
					recorded.append((st.st_mtime_ns, rel + '/'))
				else:
					failed.append(rel)
				continue
			try:
				writer.folder_times(rel, st)
				recorded.append((st.st_mtime_ns, rel + '/'))
			except OSError as e:
				backuperTeeLogToTl(path=monitor_path,error=True,message=f'Failed to copy the times of {source} onto {dest}: {e}')
		return failed

# the monitored root's own metadata as of a version, on that version's folder ( record_root_meta() ): trusted.*, which only
# root can read or write, so no user's attribute can pass for it. no name under ROOT_META_PREFIX is restored to a whole job's
# top folder, which gets the record instead; any other folder keeps all its names ( restore_folder_meta() )
ROOT_META_XATTR = 'trusted.reverberator.root'
ROOT_META_PREFIX = 'trusted.reverberator.'

# what load_root_meta() gives: the root's owner, mode ( permission bits ), times and extended attributes ( name -> bytes ), and
# the inner mount points the version's commit remembered ( folder rels ending with /, inner_mounts_to_remember() ), None when the
# record has none ( one 0.55.5 wrote, or one made by no commit )
RootMeta = namedtuple('RootMeta', ['uid', 'gid', 'mode', 'atime_ns', 'mtime_ns', 'xattrs', 'inner_mounts'], defaults=(None,))

def encode_root_meta(meta:RootMeta) -> bytes:
	'''
	The value of ROOT_META_XATTR: one line of JSON, ASCII, {"v": 1, "uid", "gid", "mode", "atime_ns", "mtime_ns" (whole
	numbers), "xattrs": {name: base64 of the value}}, and "inner_mounts": [folder rel ending with /] when meta has them, each
	as the manifest stores it (storable_name()). A name that is not UTF-8 is written as Python's surrogateescape
	reads it (a \\udcXX escape). Fields may be added under "v": 1; "v" changes only when a reader of 1 would misread it.

	Examples:
		>>> meta = RootMeta(1, 2, 0o2750, 3, 4, {'user.a': b'\\x00b'})
		>>> encode_root_meta(meta)
		b'{"v":1,"uid":1,"gid":2,"mode":1512,"atime_ns":3,"mtime_ns":4,"xattrs":{"user.a":"AGI="}}'
		>>> decode_root_meta(encode_root_meta(meta)) == meta
		True
	'''
	record = {'v': 1, 'uid': meta.uid, 'gid': meta.gid, 'mode': meta.mode, 'atime_ns': meta.atime_ns, 'mtime_ns': meta.mtime_ns,
		'xattrs': {name: base64.b64encode(value).decode('ascii') for name, value in meta.xattrs.items()}}
	if meta.inner_mounts is not None:
		record['inner_mounts'] = [storable_name(rel) for rel in meta.inner_mounts]
	return json.dumps(record, separators=(',', ':')).encode('ascii')

def decode_root_meta(data:bytes) -> RootMeta:
	'''
	The RootMeta a ROOT_META_XATTR value holds (encode_root_meta()); ValueError when it is not one of version 1. Its inner
	mounts are None unless the field is a list of names: one that is damaged costs only itself, not the root's metadata.
	'''
	record = json.loads(data.decode('ascii'))
	if not isinstance(record, dict) or record.get('v') != 1:
		raise ValueError('not a version 1 record')
	numbers = [record.get(key) for key in ('uid', 'gid', 'mode', 'atime_ns', 'mtime_ns')]
	if not all(type(number) is int for number in numbers):
		raise ValueError('an owner, mode or time is not a whole number')
	# what chown(), chmod() and utime() take; a time before 1970 is negative
	bounds = ((0, 2 ** 32 - 2), (0, 2 ** 32 - 2), (0, 0o7777), (-2 ** 63, 2 ** 63 - 1), (-2 ** 63, 2 ** 63 - 1))
	if not all(low <= number <= high for number, (low, high) in zip(numbers, bounds)):
		raise ValueError('an owner, mode or time is out of range')
	xattrs = record.get('xattrs')
	if not isinstance(xattrs, dict) or not all(isinstance(value, str) for value in xattrs.values()):
		raise ValueError('its extended attributes are not names and values')
	mounts = record.get('inner_mounts')
	if isinstance(mounts, list) and all(isinstance(rel, str) for rel in mounts):
		mounts = [stored_name(rel) for rel in mounts]
	else:
		mounts = None
	return RootMeta(*numbers, {name: base64.b64decode(value, validate=True) for name, value in xattrs.items()}, mounts)

def load_root_meta(version_path:str) -> RootMeta:
	'''The monitored root's metadata version_path holds (record_root_meta()); OSError when it cannot be read, ValueError (or UnicodeDecodeError) when it is not a record.'''
	return decode_root_meta(os.getxattr(version_path, ROOT_META_XATTR, follow_symlinks=False))

# the jobs whose last record_root_meta() did not keep all: (monitored path, the job's vault folder) -> 'failed', 'trimmed' (the
# root's extended attributes left out) or 'trimmed mounts' (the inner mount points left out too), so batch after batch that cannot
# keep it logs the first and nothing more, a change between them logs the new one, and one line says when it works again. Two rows
# backing up one folder to two vaults are two jobs
ROOT_META_TROUBLE = {}

def record_root_meta(monitor_path:str, version_path:str, inner_mounts:list = None) -> bool:
	'''
	Keep on version_path, the folder of a version being written, the monitored root's owner, mode, times and extended attributes
	as of now (ROOT_META_XATTR, encode_root_meta()), read from the folder monitor_path names (a link to it is followed), so a whole
	job restored gets its top folder's own back (restore_folder_meta()); and inner_mounts, when given, the inner mount points the
	version's commit remembers, which a manifest that has none is read with (remembered_inner_mounts()). version_path itself keeps
	the daemon's owner, mode and times.

	A record too big for one attribute of a folder (the root's attributes take about 1.4 times their size in it) is written with
	less, saying so: without the root's attributes, which keeps its owner, mode, times and inner_mounts; and where that does not fit
	either, without inner_mounts too, which keeps its owner, mode and times. (The set could have an attribute of its own, so as not to
	trade with the root's attributes; it has none, as a record whose format a 0.55.5 reads as it always did, and one write, are worth
	more than the case: it takes about 2.9 KiB of the root's own attributes on ext4 or f2fs, less beside many inner mounts, to
	hit the first, and about 100 inner mounts to hit the second.)

	One that cannot be written at all logs an error line. The version then keeps the record it holds, the one the hand-over copied
	onto it from the version before, so a whole-job restore of it gives the top folder what that batch kept; a first version, with
	none, gives the version folder's own. Each trouble is logged on the first batch of a monitored path that has it, not again while
	it lasts, and an info line says when it works again. A record equal byte for byte to the one version_path holds is not written
	again (the root's atime moves at most once a day on relatime). Returns whether version_path holds a record, written now or equal
	already.
	'''
	job = (monitor_path, os.path.dirname(version_path))
	def tell(state:str, message:str, **kind):
		if ROOT_META_TROUBLE.get(job) != state:
			backuperTeeLogToTl(path=monitor_path,message=message,**kind)
	state = None
	try:
		real = os.path.realpath(monitor_path)
		st = os.lstat(real)
		xattrs = {}
		for name in xattr_names(real):
			if name.startswith(ROOT_META_PREFIX):
				continue
			try:
				xattrs[name] = os.getxattr(real, name, follow_symlinks=False)
			except OSError as e:
				# removed since it was listed
				if e.errno != errno.ENODATA:
					raise
		meta = RootMeta(st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode), st.st_atime_ns, st.st_mtime_ns, xattrs, inner_mounts)
		record = encode_root_meta(meta)
		try:
			# the tree keeps the last batch's record: one equal byte for byte, the full one, needs no write. A trimmed one never
			# equals it, so it is written, and said, as before
			kept = os.getxattr(version_path, ROOT_META_XATTR, follow_symlinks=False)
		except OSError:
			kept = None
		try:
			if kept != record:
				os.setxattr(version_path, ROOT_META_XATTR, record, follow_symlinks=False)
		except OSError as e:
			if e.errno not in (errno.ENOSPC, errno.E2BIG, errno.ERANGE):
				raise
			# with less, as much as there is room for: the root's attributes go first, then the inner mount points
			smaller = []
			if xattrs:
				smaller.append(meta._replace(xattrs={}))
			if inner_mounts is not None:
				smaller.append(meta._replace(xattrs={}, inner_mounts=None))
			for at, trimmed in enumerate(smaller):
				try:
					os.setxattr(version_path, ROOT_META_XATTR, encode_root_meta(trimmed), follow_symlinks=False)
					break
				except OSError as again:
					if at == len(smaller) - 1 or again.errno not in (errno.ENOSPC, errno.E2BIG, errno.ERANGE):
						raise
			else:
				# nothing to leave out: the owner, mode and times alone do not fit
				raise
			# said only now: a trimmed write that fails too is the 'failed' error below, not this. Each trim has its own state, so a
			# record that loses its inner mount points after one that lost the root's attributes alone says so
			if trimmed.inner_mounts is None and inner_mounts is not None:
				state = 'trimmed mounts'
				# what was left out: a root with no attributes of its own has only the set to lose
				gone, restore_says = ('The extended attributes and the inner mount points', 'a whole-job restore gives the top folder none of its extended attributes, and ') if xattrs else ('The inner mount points', '')
				tell(state, f'{gone} of {monitor_path} do not fit in one attribute of {version_path} ({e}): its record there has the owner, mode and times without them, so {restore_says}a vault database lost meanwhile does not say which inner disks were unmounted')
			else:
				state = 'trimmed'
				tell(state, f'The extended attributes of {monitor_path} do not fit in one attribute of {version_path} ({e}): its record there has the owner, mode and times without them, so a whole-job restore gives the top folder none of its extended attributes')
	except OSError as e:
		tell('failed', f'Cannot keep the metadata of {monitor_path} on {version_path}: {e}; the version keeps the record the version before had, or with none a whole-job restore of it gives the top folder the version folder\'s own', error=True)
		ROOT_META_TROUBLE[job] = 'failed'
		return False
	if state is not None:
		ROOT_META_TROUBLE[job] = state
	elif ROOT_META_TROUBLE.pop(job, None) is not None:
		backuperTeeLogToTl(path=monitor_path,message=f'The metadata of {monitor_path} is kept on {version_path} again')
	return True

class NotRenamed(Exception):
	'''TreeWriter.rename() left the move to a copy: its source or the folder it goes into is not in the version.'''

# the job vault's scratch folder, on the vault's filesystem: folders being built, links swapped out, link temps. kept between backups
STAGING_NAME = '.reverberator_staging'
# in staging, on two renames: a hand-over's skeleton, skel-<the version it will stand for>, and a conversion's tree and the tree it replaces
SKELETON_PREFIX = 'skel-'
# goes with the 0.54 reader
CONVERTED_NAME = 'm'
# goes with the 0.54 reader
REPLACED_NAME = 'old'
# the converted tree once the tree it replaces has left the version on every disk: its name says so to the scan
# goes with the 0.54 reader
READY_NAME = 'n'
# renameat2(2): the folder a relative path starts from, and the flag that swaps two names in one call
AT_FDCWD = -100
RENAME_EXCHANGE = 2
# what a filesystem with no RENAME_EXCHANGE answers it with
NO_EXCHANGE_ERRNOS = frozenset({errno.EINVAL, errno.ENOSYS, errno.ENOTSUP})
LIBC_RENAMEAT2 = ctypes.CDLL(None, use_errno=True).renameat2
LIBC_RENAMEAT2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
LIBC_RENAMEAT2.restype = ctypes.c_int

def link_or_copy(source:str, dest:str) -> bool:
	'''A hard link at dest of the entry at source, itself even if it is a link; a copy where hard links are refused (NO_HARD_LINK_ERRNOS: EMLINK, say). Whether it is a hard link.'''
	try:
		os.link(source, dest, follow_symlinks=False)
		return True
	except OSError as e:
		if e.errno not in NO_HARD_LINK_ERRNOS:
			raise
		if multiCMD.run_command(copy_command(source, dest),quiet=True,return_code_only=True,wait_for_return=True) != 0:
			raise JobFailure(f'keeping {source} by a copy, as it cannot be hard linked ({e}), failed')
		return False

def rename_exchange(a:str, b:str) -> None:
	'''
	Swap the entries at a and b in one call, so nothing can see either name empty. Both must exist. Raises OSError, EINVAL
	or ENOSYS on a filesystem that has no such call.

	Examples:
		>>> with tempfile.TemporaryDirectory() as folder:
		...     a, b = os.path.join(folder, 'a'), os.path.join(folder, 'b')
		...     os.mkdir(a); os.symlink('text', b); rename_exchange(a, b); os.readlink(a), os.path.isdir(b)
		('text', True)
	'''
	if LIBC_RENAMEAT2(AT_FDCWD, os.fsencode(a), AT_FDCWD, os.fsencode(b), RENAME_EXCHANGE) != 0:
		code = ctypes.get_errno()
		raise OSError(code, os.strerror(code), a, None, b)

def exchanged(a:str, b:str) -> bool:
	'''rename_exchange(a, b), True: or False, with nothing changed, on a filesystem that has no such call (NFS, older ZFS, exfat, a FUSE filesystem). Any other OSError is raised.'''
	try:
		rename_exchange(a, b)
		return True
	except OSError as e:
		if e.errno not in NO_EXCHANGE_ERRNOS:
			raise
		return False

def staging_path(job_vault:str) -> str:
	'''
	The job vault's staging folder.

	Examples:
		>>> staging_path('/v/job')
		'/v/job/.reverberator_staging'
	'''
	return os.path.join(job_vault, STAGING_NAME)

def forward_text(rel:str, next_name:str) -> str:
	'''
	The text of the forward link at rel of a version, which means the same as the version in the folder next_name at this
	path, for the whole subtree: up to the job vault, then down to rel there. Bytes that are no UTF-8 stay as they came
	(surrogateescape), as os.fsencode() gives them back.

	Examples:
		>>> forward_text('a', 'V2--x')
		'../V2--x/a'
		>>> forward_text('a/b/c', 'V2--x')
		'../../../V2--x/a/b/c'
	'''
	ups = rel.count('/') + 1
	return f"{'../' * ups}{next_name}/{rel}"

def forwards_to_version(path:str, rel:str, number:int) -> bool:
	'''
	Whether the entry at path, at rel of its version, is a forward link to the version numbered number, by its text alone: up
	to the job vault, then a version folder's name of that number, then rel. Raises OSError when it cannot be read.

	Examples:
		>>> with tempfile.TemporaryDirectory() as folder:
		...     os.symlink('../../V2--2021-01-01_00-00-00_-0800/a/b', os.path.join(folder, 'l'))
		...     [forwards_to_version(os.path.join(folder, 'l'), rel, number) for rel, number in (('a/b', 2), ('a/b', 3), ('b', 2))] + [forwards_to_version(folder, 'x', 2)]
		[True, False, False, False]
	'''
	try:
		text = os.readlink(path)
	except OSError as e:
		if e.errno == errno.EINVAL:
			return False
		raise
	prefix, suffix = '../' * (rel.count('/') + 1), f'/{rel}'
	if not (text.startswith(prefix) and text.endswith(suffix)):
		return False
	name = text[len(prefix):-len(suffix)]
	return is_version_folder_name(name) and vault_version_number(name) == number

def staged_forward_rel(text:str, tree_name:str) -> 'str | None':
	'''
	The rel a link's text names when it is forward_text() of that rel and the version folder tree_name: as many ../ as the rel has
	parts, then tree_name, then the rel, a normal one, with no empty, . or .. part. Else None. A link a cut between the two
	renames of TreeWriter.exchange_in() left in staging has that text, which says where it stood (put_back_staged_links()).

	Examples:
		>>> staged_forward_rel('../../V2--2021-01-01_00-00-00_-0800/a/b', 'V2--2021-01-01_00-00-00_-0800'), staged_forward_rel('../V2--x/a', 'V2--x')
		('a/b', 'a')
		>>> # a ../ too many, one too few, another version's folder, an absolute text
		>>> [staged_forward_rel(text, 'V2--x') for text in ('../../../V2--x/a/b', '../V2--x/a/b', '../../V1--x/a/b', '/v/job/V2--x/a/b')]
		[None, None, None, None]
		>>> [staged_forward_rel(text, 'V2--x') for text in ('../../../V2--x/a/../b', '../../../V2--x/a//b', '../../V2--x/./b', '../V2--x/', '../V2--x', '../V2--x/..')]
		[None, None, None, None, None, None]
	'''
	ups = 0
	while text.startswith('../', 3 * ups):
		ups += 1
	rel = text[3 * ups:].removeprefix(f'{tree_name}/')
	if forward_text(rel, tree_name) != text or any(part in ('', '.', '..') for part in rel.split('/')):
		return None
	return rel

def is_skeleton(path:str) -> bool:
	'''
	Whether the version folder at path holds nothing a kept version can need: it is empty, or holds only links naming their
	own place in it. A hand-over cut before its exchange leaves that, and so does a batch cut after a whole deleted tree
	was recorded: by the invariant no forward link leads to an entry the tree does not hold, so what went is whole in the
	previous version. A link with no text says nothing against that, and any real entry still makes the folder no skeleton.
	Raises OSError when it cannot be read.

	Examples:
		>>> with tempfile.TemporaryDirectory() as folder:
		...     path = os.path.join(folder, 'V1--x')
		...     os.mkdir(path)
		...     empty = is_skeleton(path)
		...     os.symlink(forward_text('a', 'V1--x'), os.path.join(path, 'a'))
		...     self_named = is_skeleton(path)
		...     os.symlink('elsewhere', os.path.join(path, 'b'))
		...     empty, self_named, is_skeleton(path)
		(True, True, False)
	'''
	name = os.path.basename(os.path.normpath(path))
	with os.scandir(path) as entries:
		for entry in entries:
			if not entry.is_symlink():
				return False
			try:
				text = os.readlink(entry.path)
			except FileNotFoundError:
				# f2fs can keep a link whose text missed the checkpoint, one falling inside symlink(2): lstat works, readlink says ENOENT
				continue
			if text != forward_text(entry.name, name):
				return False
	return True

def tree_usage(path:str) -> tuple:
	'''
	(bytes, inodes) of what the folder at path holds, as a version's size counts them (spec section 6): a file's size, 4 KiB
	for a folder, no bytes for a link, one inode each; path itself is left out.

	Examples:
		>>> with tempfile.TemporaryDirectory() as folder:
		...     os.mkdir(os.path.join(folder, 'd')); os.symlink('text', os.path.join(folder, 'd', 'l'))
		...     with open(os.path.join(folder, 'd', 'f'), 'w') as f: _ = f.write('12345')
		...     tree_usage(folder)
		(4101, 3)
	'''
	size = inodes = 0
	# a list, as a tree may be deeper than the interpreter's stack
	pending = [path]
	while pending:
		with os.scandir(pending.pop()) as entries:
			for entry in entries:
				inodes += 1
				if entry.is_dir(follow_symlinks=False):
					size += FOLDER_BYTES
					pending.append(entry.path)
				elif not entry.is_symlink():
					size += entry.stat(follow_symlinks=False).st_size
	return size, inodes

def tree_totals(manifest:'VaultManifest', tree:str) -> tuple:
	'''
	(bytes, inodes) the newest version holds, from its rows: a sum, with no look at each file. A row with no record, as a
	manifest listed again from the tree has until the next comparison, is looked at, as the version would count no
	bytes for it and the size limit would leave its file out.
	'''
	size, inodes = manifest.totals()
	for rel in manifest.unrecorded_files():
		try:
			st = os.lstat(os.path.join(tree, rel))
		except (FileNotFoundError, NotADirectoryError):
			continue
		if not stat.S_ISLNK(st.st_mode):
			size += st.st_size
	return size, inodes

class BatchSizes:
	'''
	What the previous version alone holds once the batch is over: the number its change list is named with (spec section
	6). Every inode counts in the newest version holding it, so an entry the tree still holds counts nothing here, and
	counts when the tree lets it go.

	It starts from the links of the hand-over, and the writer tells it each change to the previous version. A file recorded by
	a hard link (a move's source, a file about to be copied over) stays pending, with the link count that record left it
	at: however the tree lets it go, by a copy put in its place, a removal, or a removal of a folder above its new path, that
	count drops by one, and a failed copy leaves it. So one look at each one at the end tells them all, and no drop anywhere
	in the tree needs to know. Going by a path would be wrong: mv x y, then a new x, replaces nothing the previous version
	holds. Nothing but the record's own link and the tree's copy changes that count during a batch, as the prune runs before
	the hand-over and a version's entry is recorded once.

	A user's link kept by a hard link counts its inode in each version holding it, as measure_previous() and the oracle do.
	'''
	def __init__(self, previous:str, links:int = 0):
		self.previous = previous
		self.size = 0
		self.inodes = links
		self.shared = []

	def record_dropped(self, size:int, inodes:int) -> None:
		'''The previous version now holds size more bytes and inodes more inodes alone (a link that turned into a file holding its inode is 0 more).'''
		self.size += size
		self.inodes += inodes

	def pending(self, rel:str, size:int, links:int) -> None:
		'''The file at rel in the previous version, of size bytes, is a hard link of the tree's, leaving it links links in all.'''
		self.shared.append((rel, size, links))

	def folder_made(self, links:int) -> None:
		'''The previous version has a new real folder holding links links.'''
		self.size += FOLDER_BYTES
		self.inodes += 1 + links

	def result(self, two_renames:bool) -> tuple:
		'''
		(bytes, inodes) of the previous version, as of now: the files recorded by hard links the tree has let go count. Raises OSError.
		two_renames is the writer's: a count is read the way the record took it, links_now() where the attribute for a name can be a second old
		(a pool, a filesystem with no exchange), and an lstat, exact and less than half the cost, elsewhere.
		'''
		size, inodes = self.size, self.inodes
		for rel, bytes_, links in self.shared:
			if (links_now(os.path.join(self.previous, rel)) if two_renames else os.lstat(os.path.join(self.previous, rel)).st_nlink) < links:
				size += bytes_
				inodes += 1
		return size, inodes

class TreeWriter:
	'''
	The one door to the tree of a version being written: everything the replay makes, removes, renames or gives metadata
	there goes through a verb of this class, and tests/test_tree_writes.py fails on any write that goes round it. It
	runs on the replay's one thread and needs no lock, as copies and removals are outside processes.

	A rel is relative to tree, a folder's with a trailing / or not. Every verb does what its name says and nothing else:
	where a rel lies behind a link, or what an entry there means to the manifest, is the caller's to have looked at.

	With previous, the folder of the version before tree (design R, spec section 2.2), every verb first records in it what
	it is about to change. An entry of previous that is a forward link (forward_text()) means tree holds that whole
	subtree as previous's version had it, so a change at a path is preceded by moving the old state in there: its real
	part is the set of records, no other list is kept, and a record only acts where a forward link still stands, so running
	one again changes nothing. Without previous (V0, or a writer on a tree alone) nothing is recorded. An error of a record raises
	before the tree changes.

	two_renames (spec section 5, plan S11): the vault is on a mergerfs pool, or its filesystem has no RENAME_EXCHANGE, which the first
	exchange finds out. A folder goes into the previous version by two renames, and a record is always made by hard links, so the tree
	keeps every entry until its apply phase. Each disk of a pool comes back from a power cut at its own last checkpoint, so a record
	must be on every disk before the change it guards: pre_record() makes a phase's records and flushes once, and a record
	made inline, when the phase turned out other than foreseen, is flushed by flush_if_needed() in the verb, before its change.

	pooled, when given, is whether the vault is on a pool, asked once for the batch by do_backup(); a writer made alone asks. links is
	the number of forward links the hand-over made, the start of the sizes (BatchSizes).
	'''
	def __init__(self, tree:str, previous:str = None, job_vault:str = None, manifest:'VaultManifest' = None, links:int = 0, pooled:bool = None):
		self.tree = tree
		self.previous = previous
		self.job_vault = job_vault
		self.manifest = manifest
		self.sizes = None
		# the real folders of previous met so far, with the (atime, mtime) each keeps: a change in one bumps them, and they are given back at once
		self.saved = {}
		self.staging_made = False
		self.two_renames = False
		# a record was made that no flush has put on every disk yet
		self.needs_flush = False
		# the folders whose rm was queued, each recorded whole
		self.removing = set()
		if previous is not None:
			self.tree_name = os.path.basename(os.path.normpath(tree))
			self.job_vault = job_vault or os.path.dirname(os.path.normpath(tree))
			self.staging = staging_path(self.job_vault)
			# whether the vault is on a pool is the batch's to say, once (do_backup()); a writer made alone asks
			if pooled is None:
				pooled = pool_state(self.job_vault) is not None
			self.two_renames = pooled
			# what the previous version alone holds, told of each record below; links, those of the hand-over
			self.sizes = BatchSizes(previous, links)

	def path(self, rel:str) -> str:
		'''Where rel is, never with a trailing /, which makes the kernel follow a link there.'''
		return os.path.join(self.tree, rel.rstrip('/'))

	def kept_path(self, rel:str) -> str:
		'''Where rel is in the previous version; rel has no trailing / here.'''
		return os.path.join(self.previous, rel) if rel else self.previous

	def staged(self) -> str:
		'''A new name in staging, for something on its way into the previous version.'''
		if not self.staging_made:
			os.makedirs(self.staging, exist_ok=True)
			self.staging_made = True
		# 6 hex characters: a path built under this name (28 bytes with staging's own) must never be longer than the same path in a
		# version, whose folder name is at least 29. a full uuid is 32, and a path of 4073 bytes or more in a version would not fit here.
		# random, not a counter: a leftover that empty_staging() could not clear must not collide; and a name taken is passed over, as a link kept
		# there (a cut's, empty_staging()) would be replaced by the rename that comes to it (1 in 16.7 million a call, with one kept)
		while True:
			name = os.path.join(self.staging, uuid.uuid4().hex[:6])
			if not os.path.lexists(name):
				return name

	def forwards(self, rel:str) -> bool:
		'''Whether the previous version's entry at rel, whose folders are real, is a forward link: by its exact text, and nothing looser.'''
		try:
			return os.readlink(self.kept_path(rel)) == forward_text(rel, self.tree_name)
		except OSError as e:
			if e.errno in (errno.EINVAL, errno.ENOENT, errno.ENOTDIR):
				return False
			raise

	def give_back_times(self, folder:str) -> None:
		'''The real folder of the previous version, in which something just changed, as its version had it.'''
		os.utime(self.kept_path(folder), ns=self.saved[folder], follow_symlinks=False)
		self.needs_flush = self.two_renames

	def flush(self) -> None:
		'''
		Every disk of the vault written out. JobFailure when one cannot be: nothing after this step runs, and the next attempt goes on from the cut
		it leaves. Each real folder met gets its times back first: mergerfs makes the folders above a new entry on a disk without them, and
		each one made in the next moves that one's mtime there, up the path, past the parent the record gave back.
		'''
		self.needs_flush = False
		for folder, times in self.saved.items():
			os.utime(self.kept_path(folder), ns=times, follow_symlinks=False)
		flush_or_fail(self.job_vault, os.path.basename(self.job_vault), f'the batch writing {self.tree} stops here; the next attempt goes on with it')

	def flush_if_needed(self) -> None:
		'''Before a change of the tree: the records guarding it are on every disk. A record made by pre_record() has been; this is for one made since.'''
		if self.needs_flush:
			self.flush()

	def pre_record(self, ops:list, poll = None) -> None:
		'''
		Before a phase's changes on two renames (spec section 5): ops, as replay_ops() and settle_ops() give them, recorded by hard links with the
		tree left as it is, then every disk flushed, once, if anything was recorded. The same records made inline find nothing left to do.
		poll, when given, is called before each one (a pool guard's). A stop ends it early, leaving the flush to the first change that needs it.
		Off two renames each record is made inline, as it costs no flush. Raises JobFailure when a record fails.
		'''
		if not self.two_renames:
			return
		try:
			for kind, rel in ops:
				if poll is not None:
					poll()
				if not GREEN_LIGHT.is_set():
					return
				if kind == FOLDER_OP:
					self.ensure_real(rel)
				else:
					self.hl_record(rel)
		except OSError as e:
			raise JobFailure(f'recording in {self.previous} before the batch writes {self.tree} failed: {e}')
		self.flush_if_needed()

	def held_in_tree(self, rel:str) -> 'str | None':
		'''
		The kind of the entry at rel in the tree, which the previous version forwards to. None when it is gone: on one
		filesystem only a hand can have removed it, the version already reads as missing there, and the link is unlinked
		with a warning, or a later copy at rel would show through it in the older versions. On a mergerfs pool a missing
		disk may be hiding it: JobFailure, and the next attempt looks again.
		'''
		kind = kind_at(self.path(rel))
		if kind is None:
			if pool_state(self.job_vault) is not None:
				raise JobFailure(f'{self.kept_path(rel)} forwards to {self.path(rel)}, which is not there. If a disk is missing, it comes back at the next attempt; if the entry was removed by hand, removing that link lets backups go on')
			backuperTeeLogToTl(path=self.job_vault,warning=True,message=f'{self.kept_path(rel)} forwards to {self.path(rel)}, which is not there, as removed by hand: removing the link, so that version reads as holding nothing there')
			os.unlink(self.kept_path(rel))
			self.sizes.record_dropped(0, -1)
			self.give_back_times(os.path.dirname(rel))
		return kind

	def ensure_real(self, folder:str) -> bool:
		'''
		Make the previous version's entry at folder a real folder listing its entries, unfolded from the top down, so that
		something can change in the tree's. False when that version has no folder there, so nothing below it needs
		recording, or there is no previous version.
		'''
		if self.previous is None:
			return False
		folder = folder.rstrip('/')
		if '' not in self.saved:
			st = os.lstat(self.previous)
			self.saved[''] = (st.st_atime_ns, st.st_mtime_ns)
		# a real folder of the previous version stays one
		if folder in self.saved:
			return True
		here = ''
		for part in folder.split('/'):
			here = f'{here}/{part}' if here else part
			if here in self.saved:
				continue
			if self.forwards(here):
				if self.held_in_tree(here) != 'd':
					return False
				self.unfold(here)
			elif kind_at(self.kept_path(here)) == 'd':
				st = os.lstat(self.kept_path(here))
				self.saved[here] = (st.st_atime_ns, st.st_mtime_ns)
			else:
				return False
		return True

	def exchange_in(self, rel:str, st:os.stat_result, holder:str) -> None:
		'''
		Swap the folder at holder, which is version n's as st says, with the forward link at rel in the previous version,
		which so never holds anything between the two, then unlink the link. The times are set again in place, as f2fs bumps
		the mtime of a folder renamed into another parent, and the parent's are given back, before the link goes: a cut leaves
		the link in staging, or in the tree under a text naming its own place, and the scan knows both.

		On two renames the link is moved to staging first, then the folder in: the previous version holds nothing at rel between
		them, and a cut there has the scan put the link back, as the tree still holds what it led to: by the manifest's rows
		(put_back_forward_links()), or by the text of the link in staging when the manifest is lost (put_back_staged_links()).
		'''
		link = holder
		if self.two_renames or not exchanged(holder, self.kept_path(rel)):
			self.two_renames = True
			link = self.staged()
			os.rename(self.kept_path(rel), link)
			os.rename(holder, self.kept_path(rel))
		times = (st.st_atime_ns, st.st_mtime_ns)
		os.utime(self.kept_path(rel), ns=times, follow_symlinks=False)
		self.saved[rel] = times
		self.give_back_times(os.path.dirname(rel))
		os.unlink(link)

	def copy_folder_meta_onto(self, source:str, dest:str) -> None:
		'''All of source's metadata onto the folder at dest, which is on its way into the previous version and must say what source says.'''
		failed = []
		# an owner the filesystem cannot keep it keeps for no version: an error line says so, and the record stands
		copy_file_meta(source, dest, failed)
		if failed:
			raise JobFailure(f'copying the metadata of {source} onto {dest} failed')

	def keep_entry(self, source:str, dest:str, rel:str) -> None:
		'''The file or link at source of the tree, held at dest on its way to rel in the previous version (link_or_copy()), and counted. A file the tree shares counts when the tree lets it go.'''
		st = os.lstat(source)
		linked = link_or_copy(source, dest)
		if not linked and self.manifest is not None:
			# a copy where hard links are refused is written like any copy: the commit's flush puts it on the disk (spec section 2.6).
			# record(), hl_record(), unfold() and hard_link_tree() all come through here
			self.manifest.copies_unsynced = True
		if stat.S_ISLNK(st.st_mode):
			self.sizes.record_dropped(0, 1)
		elif linked:
			# the count the link left: an lstat is exact off a pool, and the link is one more than it saw
			self.sizes.pending(rel, st.st_size, links_now(dest) if self.two_renames else st.st_nlink + 1)
		else:
			self.sizes.record_dropped(st.st_size, 1)

	def unfold(self, rel:str) -> None:
		'''
		The forward link at rel in the previous version becomes a real folder listing what the tree's folder at rel lists,
		a forward link for each entry: nothing in that folder has changed, as the link still stood. It is built in staging, so
		the previous version holds the link or the whole folder and nothing between. An entry whose forward text is too long
		for a link (ENAMETOOLONG; about 800 levels down on f2fs, a fifth of that on xfs) is held real: a file or a link by a
		hard link, a folder made real and unfolded in turn.
		'''
		rel = rel.rstrip('/')
		st = os.lstat(self.path(rel))
		built = self.staged()
		folders = []
		# a list, as a tree may be deeper than the interpreter's stack
		pending = [(rel, built)]
		while pending:
			here, dest = pending.pop()
			os.mkdir(dest)
			folders.append((self.path(here), dest))
			links = 0
			with os.scandir(self.path(here)) as entries:
				for entry in entries:
					entry_rel, entry_dest = f'{here}/{entry.name}', os.path.join(dest, entry.name)
					try:
						os.symlink(forward_text(entry_rel, self.tree_name), entry_dest)
						links += 1
					except OSError as e:
						if e.errno != errno.ENAMETOOLONG:
							raise
						if entry.is_dir(follow_symlinks=False):
							pending.append((entry_rel, entry_dest))
						else:
							self.keep_entry(entry.path, entry_dest, entry_rel)
			self.sizes.folder_made(links)
		# the innermost first, as an entry made in a folder bumps its times
		for folder, dest in reversed(folders):
			self.copy_folder_meta_onto(folder, dest)
		self.exchange_in(rel, st, built)
		# the forward link that stood there
		self.sizes.record_dropped(0, -1)

	def hard_link_tree(self, source:str, dest:str, rel:str) -> None:
		'''A new folder at dest, on its way to rel in the previous version, holding what the folder at source holds, its folders made anew with their metadata, everything else hard linked.'''
		folders = []
		pending = [(source, dest, rel)]
		while pending:
			from_folder, to_folder, to_rel = pending.pop()
			os.mkdir(to_folder)
			folders.append((from_folder, to_folder))
			self.sizes.folder_made(0)
			with os.scandir(from_folder) as entries:
				for entry in entries:
					entry_rel = f'{to_rel}/{entry.name}'
					if entry.is_dir(follow_symlinks=False):
						pending.append((entry.path, os.path.join(to_folder, entry.name), entry_rel))
					else:
						self.keep_entry(entry.path, os.path.join(to_folder, entry.name), entry_rel)
		for from_folder, to_folder in reversed(folders):
			self.copy_folder_meta_onto(from_folder, to_folder)

	def folder_usage(self, rel:str) -> tuple:
		'''
		(bytes, inodes) of what the tree's folder at rel holds, which is version n's as the previous version forwards it. From
		its rows, one query, when they say. A folder with no row, as a move that fell back leaves its source, or a row with no
		record, is walked.
		'''
		if self.manifest is not None and self.manifest.lookup(as_folder_entry(rel)) is not None and not self.manifest.has_unrecorded_under(rel):
			return self.manifest.size_under(rel)
		return tree_usage(self.path(rel))

	def record(self, rel:str, keep:bool) -> None:
		'''
		Before the tree's entry at rel is replaced or removed: version n's entry there goes in the previous version.
		keep means the tree holds on to it until a new copy is in its place, which may never come when the copy fails, so a
		file or link is hard linked in, and a folder too, entry by entry, rather than left to the copy (a failed copy keeps the
		last copy in both versions). Without keep, a file is renamed in and a folder exchanged in, which costs one call. Where
		both versions already hold real folders, each entry is recorded the same way. Nothing else needs recording: the
		previous version holds nothing there, or holds its own. On two renames every record is a keep, and the caller removes
		what the tree holds. flush_if_needed() is the caller's, before it changes the tree.
		'''
		if self.previous is None:
			return
		keep = keep or self.two_renames
		pending = [rel.rstrip('/')]
		try:
			while pending:
				here = pending.pop()
				parent = os.path.dirname(here)
				# a walk from a folder above must not read it: through mergerfs a lstat of a folder an rm is removing can answer EBADF
				if here in self.removing or not self.ensure_real(parent):
					continue
				if self.forwards(here):
					kind, tree_path = self.held_in_tree(here), self.path(here)
					if kind is None:
						continue
					if kind != 'd':
						if keep:
							staged = self.staged()
							self.keep_entry(tree_path, staged, here)
							os.rename(staged, self.kept_path(here))
							# the forward link it took the place of
							self.sizes.record_dropped(0, -1)
						else:
							# its inode takes the forward link's place in the count
							self.sizes.record_dropped(0 if kind == 'l' else os.lstat(tree_path).st_size, 0)
							os.rename(tree_path, self.kept_path(here))
						self.give_back_times(parent)
					elif keep:
						staged = self.staged()
						st = os.lstat(tree_path)
						self.hard_link_tree(tree_path, staged, here)
						self.exchange_in(here, st, staged)
						self.sizes.record_dropped(0, -1)
					else:
						# the folder takes the forward link's place in the count, and all of it left the tree
						size, inodes = self.folder_usage(here)
						self.exchange_in(here, os.lstat(tree_path), tree_path)
						self.sizes.record_dropped(size + FOLDER_BYTES, inodes)
				elif kind_at(self.kept_path(here)) == 'd' and kind_at(self.path(here)) == 'd':
					try:
						pending.extend(f'{here}/{name}' for name in os.listdir(self.path(here)))
					except (FileNotFoundError, NotADirectoryError):
						# the rm of a removal queued before this one is at it (remove_queued()): its record ran, so nothing below needs one
						pass
		except OSError as e:
			# a full disk, say: nothing goes on as if the old state were kept, and the next attempt rolls forward
			raise JobFailure(f'recording {rel} in {self.previous} failed: {e}')

	def hl_record(self, rel:str) -> None:
		'''A move's source: version n's entry at rel in the previous version by hard links, as the tree keeps it to rename it.'''
		self.record(rel, True)

	def make_folders(self, rel:str, made:list = None) -> bool:
		'''real_folders_to( make=True ): the folders above rel are real folders, the missing ones made and appended to made.'''
		if self.previous is not None and is_entry_rel(rel) and not real_folders_to(self.tree, rel):
			# something will be made in the deepest folder there is
			there = ''
			for part in rel.strip('/').split('/')[:-1]:
				below = f'{there}/{part}' if there else part
				if kind_at(self.path(below)) != 'd':
					break
				there = below
			self.ensure_real(there)
			self.flush_if_needed()
		return real_folders_to(self.tree, rel, make=True, made=made)

	def make_folder(self, rel:str) -> bool:
		'''make_real_folder() at rel, whose parent is a real folder: False, with an error line, when that cannot be done. A folder already there stays, and its entries are recorded one by one as they are written.'''
		if self.previous is not None:
			if kind_at(self.path(rel)) == 'd':
				self.ensure_real(rel)
				self.flush_if_needed()
				return True
			self.record(rel, False)
			self.flush_if_needed()
			if not make_real_folder(self.path(rel)):
				# a version with a new tree's folder left out would read as if it went: the next attempt finishes it
				raise JobFailure(f'making the folder {self.path(rel)} in the version failed')
			return True
		return make_real_folder(self.path(rel))

	def _folders_for_copy(self, source:str, rel:str) -> None:
		# a copy of a source already gone makes nothing
		if not os.path.isdir(os.path.dirname(self.path(rel))) and os.path.lexists(source) and not self.make_folders(rel):
			raise NotARealFolder(f'the folders above {self.path(rel)} cannot be made in the version')

	def copy(self, source:str, rel:str, mcae:multiCMD.AsyncExecutor, pending:list):
		'''Queue a copy of source to rel on mcae (cp_af_copy_path()), which place() or discard_temp() ends: its task, or False when nothing is copied.'''
		self.record(rel, True)
		self.flush_if_needed()
		self._folders_for_copy(source, rel)
		return cp_af_copy_path(source_path=source,dest_path=self.path(rel),mcae=mcae,pending=pending)

	def place(self, temp:str, dest_rel:str) -> None:
		'''Put the finished copy at temp in the place of dest_rel (replace_entry()).'''
		replace_entry(temp, self.path(dest_rel))

	def discard_temp(self, temp:str) -> None:
		'''
		Remove the partial copy at temp, as a copy that will not be finished leaves it. One whose path the vault's filesystem
		refuses as too long (ENAMETOOLONG: in a folder whose path in the vault reaches 4,041 bytes, as the temporary name takes
		54 bytes after its slash) was never made, and its copy failed for it: nothing is there to remove, and the copy's own
		failure decides (finish_copies()).
		'''
		try:
			remove_entry(temp)
		except OSError as e:
			if e.errno != errno.ENAMETOOLONG:
				raise

	def remove_now(self, rel:str) -> None:
		'''Remove what is at rel, a folder with everything in it, now. A link is unlinked, never followed.'''
		self.record(rel, False)
		self.flush_if_needed()
		remove_entry(self.path(rel))

	def remove_queued(self, rel:str, is_dir:bool, mcae:multiCMD.AsyncExecutor, removals:list) -> None:
		'''Queue the rm of rel on mcae, its (task, path) appended to removals for failed_removal(): a real folder with all it holds, or else one entry. No rm runs for an entry its record took out of the tree.'''
		self.record(rel, False)
		self.flush_if_needed()
		path = self.path(rel)
		if self.previous is None or os.path.lexists(path):
			removals.append((mcae.run_command(['rm','-rf' if is_dir else '-f',path]),path))
			if is_dir:
				self.removing.add(rel.rstrip('/'))

	def rename(self, src:str, dst:str) -> bool:
		'''
		Move the entry at src to dst, in the place of what is there, a real folder with everything in it. False, and the
		entry stays, when its source or the folder it goes into is not in the version, or dst lies under src: delete &
		copy instead. Any other error is raised. What dst held is recorded and goes first, then src is recorded by hard
		links, as the old inodes must stay in the previous version when a later copy replaces them at dst.
		'''
		src, dst = src.rstrip('/'), dst.rstrip('/')
		if dst.startswith(src + '/'):
			return False
		source, target = self.path(src), self.path(dst)
		if self.previous is not None:
			# looked at first, so a move that will not happen records nothing
			if not os.path.lexists(source) or not real_folders_to(self.tree, dst):
				return False
			# dst's own rows, sized from: the move's rows go there only once the rename is made
			self.record(dst, False)
			self.flush_if_needed()
		if os.path.isdir(target) and not os.path.islink(target):
			remove_entry(target)
		elif os.path.lexists(target):
			os.remove(target)
		self.hl_record(src)
		self.flush_if_needed()
		try:
			os.rename(source, target)
		except FileNotFoundError as e:
			# only os.rename sets filename2
			if e.filename2 != target:
				raise
			return False
		return True

	def folder_times(self, rel:str, st:os.stat_result) -> None:
		'''Give the folder at rel st's times. Raises OSError.'''
		self.ensure_real(rel)
		self.flush_if_needed()
		os.utime(self.path(rel), ns=(st.st_atime_ns, st.st_mtime_ns), follow_symlinks=False)

	def folder_meta(self, source:str, rel:str, st, unsynced:list) -> bool:
		'''All of the monitored folder source's metadata onto the folder at rel (copy_new_folder_meta(), st its lstat or None).'''
		self.ensure_real(rel)
		self.flush_if_needed()
		return copy_new_folder_meta(source, self.path(rel), st, unsynced)

	def file_meta(self, source:str, rel:str, st, failed:list) -> None:
		'''
		source's metadata onto the entry at rel (copy_file_meta(), which reads it itself, so st goes unused and may be
		None). Nothing is
		recorded: under Only Sync Attributes a change of a file's attributes reaches every version sharing it (spec section 2.4).
		'''
		copy_file_meta(source, self.path(rel), failed)

def hand_over(job_vault:str, newest_path:str, new_path:str, manifest:'VaultManifest' = None, pooled:bool = None) -> TreeWriter:
	'''
	The tree in newest_path, the newest version, becomes new_path's, and newest_path becomes a folder of forward links,
	which reads the same, in one RENAME_EXCHANGE: at no moment does a link lead nowhere. Until then new_path holds only links
	that name their own folder, an orphan no reader follows and the scan removes. Returns the writer of the new version.

	On a pool, or a filesystem with no such call, it is spec section 5's six steps: the skeleton built in staging (where a pool's links
	go straight, and a filesystem that refused the exchange moves its folder), a flush, the tree renamed, a flush, the skeleton
	renamed in, a flush. Between the two renames newest_path is not there: a reader waits (read_walked()), and a cut leaves the scan to
	finish it (repair_pool_vault()). The rename from staging can move the folder's mtime, so its times are set again.

	new_path must not be there: FileExistsError otherwise, with nothing changed. Any other OSError also leaves the
	versions as they were, up to the first rename; from there it is a cut, and so is a JobFailure from a flush. Staging is made first, as a vault
	whose manifest is lost reads as design R by it (vault_layout()), and the 0.54 rules would remove a cut batch's tree as an orphan.
	manifest, the tree's rows, is what the writer sums a removed folder's size from. pooled, when given, is whether the vault is on a pool, which the batch has asked already.
	'''
	os.makedirs(staging_path(job_vault), exist_ok=True)
	if pooled is None:
		pooled = pool_state(job_vault) is not None
	skeleton = os.path.join(staging_path(job_vault), SKELETON_PREFIX + os.path.basename(os.path.normpath(newest_path)))
	if pooled and os.path.lexists(new_path):
		raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), new_path)
	built = skeleton if pooled else new_path
	os.mkdir(built)
	new_name = os.path.basename(os.path.normpath(new_path))
	# before the listing, which can bump the atime
	st = os.lstat(newest_path)
	links = 0
	with os.scandir(newest_path) as entries:
		for entry in entries:
			os.symlink(forward_text(entry.name, new_name), os.path.join(built, entry.name))
			links += 1
	try:
		os.setxattr(built, ROOT_META_XATTR, os.getxattr(newest_path, ROOT_META_XATTR, follow_symlinks=False), follow_symlinks=False)
	except OSError as e:
		# none to copy: an attribute that could not be written has none here either (record_root_meta())
		if e.errno not in (errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP):
			raise
	times = (st.st_atime_ns, st.st_mtime_ns)
	os.utime(built, ns=times, follow_symlinks=False)
	writer = TreeWriter(new_path, previous=newest_path, job_vault=job_vault, manifest=manifest, links=links, pooled=pooled)
	if pooled or not exchanged(new_path, newest_path):
		writer.two_renames = True
		if not pooled:
			os.rename(new_path, skeleton)
		writer.flush()
		os.rename(newest_path, new_path)
		writer.flush()
		os.rename(skeleton, newest_path)
		os.utime(newest_path, ns=times, follow_symlinks=False)
		writer.flush()
	return writer

# goes with the 0.54 reader
def is_chain_link(job_vault:str, path:str) -> bool:
	'''Whether the link at path of a version is a 0.54 chain link: by its text alone, as the walk has it (parse_chain_text()).'''
	return parse_chain_text(job_vault, os.readlink(path), path) is not None

# goes with the 0.54 reader
def needs_plain_tree(job_vault:str, name:str) -> bool:
	'''Whether the version in folder name holds what a plain tree does not: a 0.54 chain link, or a prune's temp. Raises OSError.'''
	version = os.path.join(job_vault, name)
	pending = [version]
	while pending:
		with os.scandir(pending.pop()) as entries:
			for entry in entries:
				if entry.is_dir(follow_symlinks=False):
					pending.append(entry.path)
				elif (entry.is_symlink() and is_chain_link(job_vault, entry.path)) or is_prune_temp(job_vault, version, entry.path[len(version) + 1:], ''):
					return True
	return False

# goes with the 0.54 reader
def plain_tree_entry(job_vault:str, name:str, rel:str, path:str, is_link:bool) -> str:
	'''
	The path of the entry that rel of the version in folder name is in a plain tree, path being rel there and is_link whether it
	is a link: the end of its chain by walk_folder(), the rule the commands read the version by, so conversion shows what they
	showed. A link that is no chain link, a forward link among them, is itself, and so is a chain that leads nowhere. Raises JobFailure when the walk cannot tell.
	'''
	if not is_link or not is_chain_link(job_vault, path):
		return path
	walked = walk_folder(job_vault, name, rel, True)
	if walked.kind in ('file', 'symlink'):
		return walked.path
	if walked.kind == 'dangling':
		# the last moment anything knows: after this the link reads as a user's link, and no restore says the copy is gone
		backuperTeeLogToTl(job_vault, f'{rel} of {name} is a chain that leads nowhere ({walked.detail}): its copy was lost before the conversion, so it stays the link', error=True)
		return path
	raise JobFailure(f'cannot read {rel} of {name} to convert it: {walked.kind} {walked.detail}')

# goes with the 0.54 reader
def materialize_version(job_vault:str, name:str, stop = None) -> bool:
	'''
	The version in folder name of job_vault becomes a plain tree (spec section 7): built in staging, real folders with the version's
	metadata and times, each other entry hard linked to what plain_tree_entry() says, or copied where it cannot be
	(link_or_copy()), a prune's temp left out; then swapped with the version folder in one call, so a reader sees one or the
	other, and the old tree goes with the rest of staging. The version's own folder keeps its metadata and root record the same way.
	A pool or a filesystem with no such call flushes the tree built, moves the version away, then the tree in, each flushed: the version is not there between them, and a cut leaves
	the scan to finish it (repair_pool_vault()). As each disk comes back from a cut at its own checkpoint, either rename may be on one disk and not on another, and
	the two halves of the folder under the version's name would look alike: so the tree is renamed in staging once the old one is out on every disk, which
	tells the scan which way to go. The first flush is what makes old mean something: with the tree built lost on a disk and the version's rename kept on another,
	old alone with the version showing would read as the tree being in, and the old tree would go with staging; with it, old on any disk means m or n shows somewhere
	until the tree is in. Its caller gives the folder back the times a rename from staging can move.

	stop, polled per entry, ends the build: False, with the version as it was and the unfinished tree left for the next scan
	(empty_staging()). Raises OSError or JobFailure with the version as it was, as nothing changes it before the swap. A tree
	an earlier attempt left in staging goes first. Run again it makes the same tree.
	'''
	version = os.path.join(job_vault, name)
	# one name for every version: the staging folder and 'm' are shorter than any version's name, so a path that fits in a version fits here
	built = os.path.join(staging_path(job_vault), CONVERTED_NAME)
	empty_staging(job_vault)
	os.mkdir(built)
	folders = [('', os.lstat(version))]
	pending = ['']
	while pending:
		folder = pending.pop()
		with os.scandir(os.path.join(version, folder)) as entries:
			for entry in entries:
				if stop is not None and stop():
					return False
				rel = os.path.join(folder, entry.name)
				if entry.is_dir(follow_symlinks=False):
					os.mkdir(os.path.join(built, rel))
					folders.append((rel, entry.stat(follow_symlinks=False)))
					pending.append(rel)
				elif not is_prune_temp(job_vault, version, rel, ''):
					link_or_copy(plain_tree_entry(job_vault, name, rel, entry.path, entry.is_symlink()), os.path.join(built, rel))
	# once every entry is in, as each moves its folder's times
	for rel, st in folders:
		failed = []
		copy_new_folder_meta(os.path.join(version, rel), os.path.join(built, rel), st, failed)
		if failed:
			raise JobFailure(f'cannot convert {name}: the metadata of {rel or "its folder"} cannot be kept')
	if pool_state(job_vault) is not None or not exchanged(built, version):
		stopped = f'the conversion of {name} stops here; the next attempt goes on with it'
		ready = os.path.join(staging_path(job_vault), READY_NAME)
		# the tree built is on every disk before the version moves, so old on a disk means m or n shows somewhere until the tree is in
		flush_or_fail(job_vault, os.path.basename(job_vault), stopped)
		os.rename(version, os.path.join(staging_path(job_vault), REPLACED_NAME))
		flush_or_fail(job_vault, os.path.basename(job_vault), stopped)
		os.rename(built, ready)
		flush_or_fail(job_vault, os.path.basename(job_vault), stopped)
		os.rename(ready, version)
		flush_or_fail(job_vault, os.path.basename(job_vault), stopped)
	empty_staging(job_vault)
	return True

# goes with the 0.54 reader
def sizes_pass(job_vault:str) -> None:
	'''
	Every change list of job_vault names what spec section 6 says its version holds: each inode counted once, in the newest version
	holding it, by a walk of every version folder, newest first. A cut batch's tree has no list, but it comes first, as the newest
	holder of what it holds. A list already right is not touched, so a cut pass is run again and a second one changes
	nothing. Raises OSError, or VaultScanError when the vault cannot be read.
	'''
	listing = read_job_vault(job_vault, judge_orphans=False)
	folders = {vault_version_number(os.path.basename(path)): path for path in listing.orphans}
	folders.update((number, entry.path) for number, entry in listing.versions.items())
	seen = set()
	for number in sorted(folders, reverse=True):
		size, inodes = measure_version(folders[number], seen)
		if number in listing.change_lists:
			held = change_list_path(folders[number], size, inodes)
			if listing.change_lists[number] != held:
				os.rename(listing.change_lists[number], held)
	# each time, as a cut pass may have left its renames unflushed, and the layout's commit must not outlive them
	fsync_vault_folder(job_vault)

# goes with the 0.54 reader
def remove_054_files(job_vault:str) -> None:
	'''Remove the files only the 0.54 prune had a use for. A failure is logged, and the next scan looks again: nothing reads them on design R.'''
	for name in (PRUNE_SALT_FILE_NAME, PRUNE_MARKER_FILE_NAME):
		try:
			os.remove(os.path.join(job_vault, name))
		except FileNotFoundError:
			pass
		except OSError as e:
			backuperTeeLogToTl(job_vault, f'Cannot remove {name} for now: {e}', error=True)

# goes with the 0.54 reader: a lost manifest then needs its layout set another way, and vault_layout(), layout_known(),
# recorded_layout(), scan_gets_r_rules(), conversion_unfinished() and do_backup()'s two guards change with it
def migrate_job_vault(job_vault:str, manifest:'VaultManifest', job_name:str, stop = None) -> bool:
	'''
	Convert job_vault from 0.54 (spec section 7), the 0.54 rules or the R scan having run, under the job's locks. Each version
	not yet done, newest first, becomes a plain tree when it needs to (materialize_version()), its log line said either
	way, and gets back the times of its folder, kept in the manifest before anything changes; then the sizes pass; only then
	the layout is set, and the prune's files go after it. A version counts as done only once flushed: the manifest's word must not outlive its swap
	in a power cut. A cut anywhere is resumed by a scan and another call, every step being idempotent, and the rows stand,
	as every file keeps its inode, unless they name a version past the newest: a commit the 0.54 rules undid, which they are told to forget.
	Until the layout is set no batch runs (VaultManifest.conversion_unfinished()).

	On a vault of forward links whose manifest was lost this changes no version, and the sizes pass is right there too.

	Whether it ended: False when stop(), polled per entry, asked it to go, with the rest left for the next start. Raises
	OSError, JobFailure or VaultScanError when a step fails, the versions reading as they did.
	'''
	stopped = stop if stop is not None else (lambda: False)
	versions = read_job_vault(job_vault, judge_orphans=False).versions
	found = {}
	for entry in versions.values():
		st = os.lstat(entry.path)
		found[os.path.basename(entry.path)] = [st.st_atime_ns, st.st_mtime_ns]
	manifest.begin()
	manifest.begin_migration(found)
	# a commit the 0.54 rules undid leaves its name here, which they read past, as current_version outranks it. the R scan reads the
	# manifest first, and would wait for that version's list for ever: its rows are listed anew by the next batch either way
	named = manifest.recorded_version()
	number = None if named is None else vault_version_number(named)
	if number is not None and number > max(versions, default=-1):
		manifest.forget_version()
	manifest.commit()
	times = manifest.version_times()
	# on the disk before any version changes: with it there the 0.54 rules never run again (vault_layout())
	os.makedirs(staging_path(job_vault), exist_ok=True)
	fsync_vault_folder(job_vault)
	done = manifest.migrated()
	todo = [number for number in sorted(versions, reverse=True) if os.path.basename(versions[number].path) not in done]
	for index, number in enumerate(todo, 1):
		if stopped():
			return False
		name = os.path.basename(versions[number].path)
		backuperTeeLogToTl(job_name, f'Converting {job_name} vault: V{number} ({index} of {len(todo)})', ok=True)
		changed = needs_plain_tree(job_vault, name)
		if changed and not materialize_version(job_vault, name, stop):
			return False
		# a swap across folders can move the folder's own mtime, as f2fs does, and one cut after its swap changes nothing more here
		os.utime(versions[number].path, ns=tuple(times[name]), follow_symlinks=False)
		# always: a version a repair finished, or one that needs no tree, still has this time to keep, and the manifest's word must not outlive it
		failed_disks = flush_vault_disks(job_vault, job_name)
		if failed_disks:
			raise JobFailure(f'the conversion of {job_vault} stops: {", ".join(failed_disks)} failed a sync')
		manifest.begin()
		manifest.add_migrated(name)
		manifest.commit()
	if stopped():
		return False
	sizes_pass(job_vault)
	manifest.begin()
	manifest.set_layout('r')
	manifest.commit()
	remove_054_files(job_vault)
	return True

# goes with the 0.54 reader
def finish_cut_prune(job_vault:str, versions:OrderedDict, job_name:str, monitor_path:str) -> None:
	'''
	One of the 0.54 rules (spec section 3.1), on a vault on a mergerfs pool: a prune of the oldest of versions cut off before its first
	flush, which left the next version's links in any mix of states, is finished by decrement_stepper(), the one prune that repairs that, as
	the conversion would make the mix the version's plain tree and take the marker away. A marker that cannot be read removes no
	version: it is flushed before the walk and cleared after the flush, so a write of it cut off leaves no link to repair. Raises
	JobFailure while the oldest version stays, so nothing is converted: the next attempt tries again.
	'''
	if len(versions) < 2 or not PoolGuard([job_vault]).covers(job_vault):
		return
	oldest = next(iter(versions))
	path = versions[oldest].path
	try:
		if read_prune_marker(job_vault) != os.path.basename(path):
			return
	except UnreadablePruneMarker as e:
		backuperTeeLogToTl(job_name, f'{e}: no version is removed for it', error=True)
		return
	backuperTeeLogToTl(job_name, f'Finishing the prune of {path}, which was cut off before its flush, before converting the vault')
	prune_oldest(versions, job_name, monitor_path, [], prune_salt=vault_prune_salt(job_vault, job_name))
	if oldest in versions:
		raise JobFailure(f'the prune of {path} cut off before its flush has not finished, so {job_vault} is not converted from 0.54 yet')

# goes with the 0.54 reader
def convert_at_start(job_vault:str, info:VaultInfo, job_name:str, monitor_path:str, running, job:JobControl = None) -> 'VaultInfo | None':
	'''
	The scan of a job's start once its vault is on design R, the job's locks held, and the 0.54 rules or the R scan having given info,
	which holds versions: info itself on a vault that is already, else a new scan after the conversion, as the sizes in info
	are 0.54's. A pool's cut prune is the last of the 0.54 rules, so it never runs once staging is there. The job's status shows
	the conversion as a wait. None when running() turned false and the conversion stopped, the rest left for the next start. Raises
	JobFailure, with the versions reading as they did: the next attempt goes on, and no other job is touched.
	'''
	manifest = VaultManifest(job_vault)
	wait = None
	unit = None
	try:
		if manifest.layout() == 'r':
			return info
		# every vault sync of the conversion, and of its cut prune and its scan, goes through the handles opened here, before
		# its first write (VaultUnit)
		unit = VaultUnit(job_vault, PoolGuard([job_vault]))
		if job is not None:
			wait = job.begin_wait(None, 'converting the vault from 0.54')
		if vault_layout(job_vault, manifest) == '0.54':
			finish_cut_prune(job_vault, info.vault_info_dict, job_name, monitor_path)
		if not migrate_job_vault(job_vault, manifest, job_name, lambda: not running()):
			return None
		return get_vault_info(job_vault, manifest=manifest)
	except (OSError, sqlite3.Error) as e:
		# the error first, as status cuts a reason short
		raise JobFailure(f'{e}: the conversion of {job_vault} from 0.54 stopped, and the next attempt goes on with it') from e
	finally:
		if wait is not None:
			job.end_wait(wait)
		if unit is not None:
			unit.close()
		manifest.close()

# what TreeWriter.pre_record() does with a rel: makes the previous version's folder there real, or records the entry there
FOLDER_OP, ENTRY_OP = 'folder', 'entry'

def replay_ops(entries:dict, monitor_path:str, only_sync_attributes:bool, version_bytes:int = None, kept_bytes:int = None) -> list:
	'''
	What a replay of entries, or the verification's fixes, records first (spec section 2.2's table), for TreeWriter.pre_record(), as a list of
	(FOLDER_OP or ENTRY_OP, rel). A create, a modify or a delete records its entry, a folder copied over a folder with all it holds, as each file
	below it may be replaced. A move records its source and its target. A folder's attributes want its folder real. A file's attributes
	under Only Sync Attributes record nothing, and without it they are a copy. Paths the version did not hold find nothing there.
	With version_bytes, the length the replay's rule counts (length_rule_bytes(), in the version after the one written), what the replay's
	length rule leaves out (vault_path_too_long(), as do_reverb_backup() asks it for what it writes) is never written, so it records nothing: a
	move that cannot be renamed is the delete of its source and the copy to its target, each under the rule. A delete, a move's source among
	them, is measured at kept_bytes (version_bytes when not given), the length of the version written, where the replay's delete and rename
	reach the entry now ( do_reverb_backup()'s kept_bytes ).

	Examples:
		>>> entries = OrderedDict([('/m/d/', BackupEntryValues('t', 'attrib', None)), ('/m/f', BackupEntryValues('t', 'attrib', None)),
		...     ('/m/g', BackupEntryValues('t', 'move', '/m/e')), ('/m/h', BackupEntryValues('t', 'delete', None))])
		>>> replay_ops(entries, '/m', True)
		[('folder', 'd'), ('entry', 'g'), ('entry', 'e'), ('entry', 'h')]
		>>> replay_ops({'/m/f': BackupEntryValues('t', 'attrib', None)}, '/m', False)
		[('entry', 'f')]
		>>> # in a version folder of 4,000 bytes: a create at 4,096, and a move from 4,096 to a place that fits
		>>> replay_ops(OrderedDict([('/m/' + 'f' * 95, BackupEntryValues('t', 'create', None)), ('/m/g', BackupEntryValues('t', 'move', '/m/' + 'e' * 95))]), '/m', True, 4000)
		[('entry', 'g')]
		>>> # the next version's folder of 4,000 bytes, the one written of 3,999: a move whose source and a delete at 4,095 there are reached
		>>> replay_ops(OrderedDict([('/m/g', BackupEntryValues('t', 'move', '/m/' + 'e' * 95)), ('/m/' + 'h' * 95, BackupEntryValues('t', 'delete', None))]), '/m', True, 4000, 3999)
		[('entry', 'g'), ('entry', 'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee'), ('entry', 'hhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhhh')]
	'''
	if kept_bytes is None:
		kept_bytes = version_bytes
	def left_out(rel, copied, kept=False):
		return version_bytes is not None and vault_path_too_long(kept_bytes if kept else version_bytes, rel, copied)
	ops = []
	for path, values in entries.items():
		rel = os.path.relpath(path, monitor_path)
		if rel == '.':
			# the version's own folder is real, and keeps its own
			continue
		is_dir = path.endswith('/')
		if values.event == 'move':
			source_rel = os.path.relpath(values.source_path, monitor_path)
			# renamed when neither path passes the limit by itself, as a rename writes no temporary name: its source where the rename
			# reaches it now, its target where the next hand-over moves it ( do_reverb_backup()'s renamed_in_place() )
			renamed = not (left_out(source_rel, False, kept=True) or left_out(rel, False))
			if renamed or not left_out(rel, not is_dir):
				ops.append((ENTRY_OP, rel))
			if renamed or not left_out(source_rel, False, kept=True):
				ops.append((ENTRY_OP, source_rel))
			continue
		# a folder and an attrib under Only Sync Attributes by their own paths, as the replay measures them (the attrib may be synced in
		# place; a copy it then makes is measured by the replay itself, and records nothing here either way), and a delete by its own path in
		# the version written, as the replay's delete measures it
		if left_out(rel, values.event != 'delete' and not is_dir and not (values.event == 'attrib' and only_sync_attributes), kept=values.event == 'delete'):
			continue
		if values.event == 'attrib' and is_dir:
			ops.append((FOLDER_OP, rel))
		elif values.event != 'attrib' or not only_sync_attributes:
			ops.append((ENTRY_OP, rel))
	return ops

def settle_ops(folders, sweep = (), version_bytes:int = None) -> list:
	'''
	What the end of a batch records first, for TreeWriter.pre_record(): each of folders, rels that get the monitored folders' metadata, made real;
	each rel of sweep, what the sweep removes, recorded. With version_bytes, the length the replay's rule counts (length_rule_bytes(), in the
	version after the one written), a folder whose path there Linux would refuse (vault_path_too_long()) is left out, so it records nothing: the
	new version writes nothing at that path, whether or not the version before holds an entry there.

	Examples:
		>>> settle_ops(['a/b/', '.', ''], ['c/', 'd'])
		[('folder', 'a/b'), ('entry', 'c'), ('entry', 'd')]
		>>> settle_ops(['a/', 'b' * 4000 + '/c/'], ['d'], 100)
		[('folder', 'a'), ('entry', 'd')]
	'''
	return [(FOLDER_OP, rel.strip('/')) for rel in folders if rel.strip('/') not in ('', '.') and not (version_bytes is not None and vault_path_too_long(version_bytes, rel, False))] + [(ENTRY_OP, rel.rstrip('/')) for rel in sweep]

def do_reverb_backup(backup_entries:dict,backup_folder:str,only_sync_attributes:bool,manifest:VaultManifest,monitor_path:str,writer:TreeWriter,
					 skip_list:'SkipList' = None,job_name:str = None,reported:set = None,touched:TouchedScopes = None,paused:set = frozenset(),verified:list = None,
					 recheck_mounts = None,pool_guard:'PoolGuard' = None,unsynced:list = None,unmarked:set = None) -> VaultManifest:
	'''
	Replay backup_entries onto backup_folder, which already holds the tree, the rows describing it, through writer, the one of
	the batch (hand_over()): each change records first.

	An entry whose path Linux would refuse, or its copy's temporary path (vault_path_too_long()), in the version after backup_folder's,
	where the next hand-over moves the tree, is left out before anything is recorded or written for it, with its NOT BACKED UP line
	once per batch through reported, and the rest goes on: a create, a modify or an attrib leaves the version as the tree holds it
	there, with its row; a folder takes all under it; a file's attrib under Only Sync Attributes, which may be synced in place, is
	measured by its copy's temporary path only once the replay copies it;
	a delete whose path in backup_folder itself Linux would refuse leaves the entry and its row in the version, as its removal by path
	would fail; and a move with a path past the limit, its source's in backup_folder, its target's in the version after it, is the
	delete of its source and the copy to its target, each under the rule (spec section 5).
	When the version's path grows (growth_due(): the next number gains a digit, the vault is moved or spelled longer, or no count or an
	older release's is recorded), the growth scan runs first, in the manifest's transaction (growth_selection()): each topmost row the
	version after backup_folder's could not hold is left out of backup_folder as a delete removes it, its record joining the replay's
	first ones, with its NOT BACKED UP line (left out of this version), unless the batch deletes it or moves it away; each topmost row
	backup_folder already holds past the limit stays, with its own line (this version keeps it, past the limit), and so does all of a
	subtree holding one (spec section 1).

	With touched (touched_scopes() of the batch's raw events), the replay is verified once its copies are in place: the
	touched scopes are compared with the monitored tree (compare_scopes(), its paused inner mounts keeping their
	entries), what differs is replayed the same way, then entries no row tracks are removed from backup_folder under
	the touched subtrees and tracked ones missing there are copied (sweep_version_folder()). Each fix is appended to
	verified as a (monitored path, BackupEntryValues) pair, a folder's path ending with /: the comparison's entries,
	then a delete for each entry removed, then a create for each one missing; one the replay could not apply is left
	out. recheck_mounts(fixes), when given, runs once the comparison walked the tree: it drops the fixes under inner
	mounts unmounted meanwhile, and raises JobFailure when the monitored root's filesystem changed.
	pool_guard, when given, is polled while copies are queued and waited for: a disk of its pools that drops stops them
	with PoolNotReady, so nothing more is written into the version.
	Each entry whose metadata could not be copied, which may lack its extended attributes, is appended to unsynced
	( copy_file_meta()'s failed ), and so is each folder whose attributes the replay does not copy as the version holds no real folder
	at its place, or above it. unmarked, when given, gets the rel ( ending with / ) of those folders, whose copy was never tried, and of
	each folder whose attrib the replay takes while its row holds META_RETRY_MODE, the mark of a copy that failed before: the commit
	marks none of them ( do_backup() ), only a folder whose own metadata copy was tried and failed.
	Once nothing more is written into backup_folder, each folder of it the replay or the verification made, removed or
	renamed an entry in, and each one touched.folders names, gets the monitored folder's times, and each one they made or
	synced the attributes of all of the monitored folder's metadata (WrittenFolders), and the rows of those given its times
	record its mtime; every other folder keeps what it has, which its batch left right. A folder whose whole copy fails is recorded from
	what the version holds. backup_folder itself keeps its own; the commit gives it the monitored root's (do_backup(),
	record_root_meta()).
	manifest is updated to describe backup_folder inside a transaction the caller commits once the version is complete.
	'''
	global BACKUP_SEMAPHORE
	global GREEN_LIGHT
	if reported is None:
		reported = set()
	if unsynced is None:
		unsynced = []
	# a clock compare between checks, so it runs per entry
	poll_pools = (lambda: None) if pool_guard is None else pool_guard.poll
	backup_entries = prepare_backup_entries_for_replay(backup_entries)
	# the rels the batch's moves land on ( a folder's ending with / ): a folder create copies its tree without them, as
	# they arrive by their moves ( mkdir n; mv d n/d )
	move_targets = {os.path.relpath(path,monitor_path) + ('/' if path.endswith('/') else '') for path, values in backup_entries.items() if values.event == 'move'}
	walk_skip = None if skip_list is None else skip_list.skips
	if move_targets:
		walk_skip = (lambda rel: rel in move_targets) if skip_list is None else (lambda rel: rel in move_targets or skip_list.skips(rel))
	backuperTeeLogToTl(path=monitor_path,message=f'Running reverb backup with {len(backup_entries)} entires to {backup_folder}',ok=True)
	# the length rule ( vault_path_too_long() ) adds each entry's path to the version folder's, in bytes, and on a pool the longest
	# branch's surplus over the mount point ( pool_surplus() ). what is written is measured in the version after this one, which the
	# next hand-over moves the tree to ( V9's 4,095 bytes are V10's 4,096 ), so no version holds an entry past the limit; a delete in
	# this one, where its removal reaches the entry now ( kept_bytes )
	version_bytes = length_rule_bytes(backup_folder,pool_guard,os.path.dirname(backup_folder),after=1)
	kept_bytes = length_rule_bytes(backup_folder,pool_guard,os.path.dirname(backup_folder),after=0)
	def left_out(rel,in_place,kept=False):
		# whether the length rule leaves the entry at rel out, before anything is written for it, with its line once per batch. one the
		# version keeps ( a delete: its removal by path would fail ) is measured by its own path in this version, as nothing is copied
		# to it, and so is one written in place ( in_place: a folder, made where it stands, or a file whose attributes may be synced onto
		# the version's own entry ); any other by its copy's temporary path too. a delete says the version keeps what it holds only when
		# it holds something there: a move's source the version never held has nothing to keep
		if not vault_path_too_long(kept_bytes if kept else version_bytes,rel,not (in_place or kept)):
			return False
		if not (kept and not manifest.tracks(rel)):
			report_path_too_long(monitor_path if job_name is None else job_name,os.path.join(monitor_path,rel.rstrip('/')),reported,kept)
		return True
	def renamed_in_place(source_rel,target_rel):
		# whether a move can be renamed in the version: a rename writes no temporary name, so its own two paths are all the rule
		# measures, its source in this version, where the rename reaches it now ( kept_bytes ), its target in the next. one of them past
		# the limit is replayed as the delete of its source and the copy to its target, each under the rule
		return not (vault_path_too_long(kept_bytes,source_rel,False) or vault_path_too_long(version_bytes,target_rel,False))
	# the folders a file now stands in place of, each logged once
	replaced_folders = set()
	# the version's folders the replay writes into or gives metadata, which get the monitored folders' once it is done
	written = WrittenFolders()
	def make_folders_to(rel):
		# real_folders_to( make=True ) in the version: each folder it makes gets all of the monitored one's metadata at the
		# end, and its row is read again
		made = []
		real = writer.make_folders(rel,made)
		for folder in made:
			written.wrote_in(folder)
			written.add(folder,whole=True)
			if manifest.lookup(as_folder_entry(folder)) is not None:
				manifest.add(as_folder_entry(folder),dirty=True)
		return real
	def not_through_link(rel,isDir,doing):
		# a folder above rel in the new version is a link (or a file): what is done there would reach through it, out of
		# the version. the version cannot hold rel there, so its rows go
		backuperTeeLogToTl(path=monitor_path,error=True,message=f'Not {doing} {os.path.join(backup_folder,rel)}: a folder above it in the version is not a real folder; not tracking it')
		if isDir:
			manifest.remove_tree(as_folder_entry(rel))
		else:
			manifest.discard(rel)
	def untracked_folder_above(rel):
		# the topmost folder above rel ( ending with / ) that no row tracks, or None. its parent's row says, in one lookup,
		# that there is none, as rows are made from the top down
		parts = rel.rstrip('/').split('/')[:-1]
		if not parts or manifest.lookup('/'.join(parts) + '/') is not None:
			return None
		for depth in range(1, len(parts) + 1):
			folder = '/'.join(parts[:depth]) + '/'
			if manifest.lookup(folder) is None:
				return folder
	def copy_untracked_folder(folder_rel,mcae):
		# a folder with no row in the version ( a folder's copy walk that cannot list a subfolder, EIO say, leaves that subfolder's own
		# folders out of the version, with no rows ): making it bare for an entry below it would
		# leave its other entries out of every version. its create is replayed instead, tracking and copying all of it
		backuperTeeLogToTl(path=monitor_path,message=f'Copying {os.path.join(monitor_path,folder_rel)} whole: no row tracks it in the version')
		return copy_path(isDir=True,monitor_path=monitor_path,source_real_path=os.path.join(monitor_path,folder_rel),source_relative_path=folder_rel,mcae=mcae)
	def copy_path(isDir,monitor_path,source_real_path,source_relative_path,mcae):
		# returns whether the entry is tracked and copied ( or queued ), as every write into the version goes through real
		# folders of it only
		if not os.path.lexists(source_real_path):
			# recording a path we cannot copy makes the tracked list lie about this version: skip it instead.
			backuperTeeLogToTl(path=monitor_path,warning=True,message=f'Not tracking {source_relative_path}: source no longer exists')
			return False
		if left_out(source_relative_path,isDir):
			# nothing recorded or copied: the version keeps what the tree holds there, and its row
			return False
		source_relative_path = source_relative_path.rstrip('/')
		untracked = untracked_folder_above(source_relative_path)
		if untracked is not None:
			return copy_untracked_folder(untracked,mcae)
		if not make_folders_to(source_relative_path):
			not_through_link(source_relative_path,isDir,'copying to')
			return False
		if isDir:
			if not writer.make_folder(source_relative_path):
				manifest.remove_tree(as_folder_entry(source_relative_path))
				return False
			# whatever stood at its place is gone
			manifest.discard(source_relative_path)
			manifest.add(as_folder_entry(source_relative_path),dirty=True)
			written.wrote_in(source_relative_path)
			written.add(source_relative_path,whole=True)
			walk_errors = []
			rel_base = as_folder_entry(source_relative_path)
			# a folder that could not be made: nothing is copied under it
			unmade = None
			# from a folder made in the tree, not a configured path: a link that took its place since is not followed
			for subRealPath, subRelativePath, subIsDir in iter_tree_entries(source_real_path,rel_base,skip=walk_skip,errors=walk_errors,follow_root=False):
				# a folder's create queues a copy of everything below it
				poll_pools()
				if unmade is not None and subRelativePath.startswith(unmade):
					continue
				if left_out(subRelativePath,subIsDir):
					if subIsDir:
						# all under it is left out, as under a folder that could not be made, with no line of its own
						unmade = subRelativePath
					continue
				if subIsDir:
					# the walk lists each folder before its contents, so its parent was made a real folder just before
					if not writer.make_folder(subRelativePath):
						unmade = subRelativePath
						continue
					manifest.discard(subRelativePath[:-1])
					manifest.add(subRelativePath,dirty=True)
					written.add(subRelativePath,whole=True)
					continue
				if not os.path.lexists(subRealPath):
					backuperTeeLogToTl(path=monitor_path,warning=True,message=f'Not tracking {subRelativePath}: source no longer exists')
					continue
				manifest.add(subRelativePath,dirty=True)
				writer.copy(subRealPath,subRelativePath,mcae,pending)
			log_unreadable(monitor_path if job_name is None else job_name,monitor_path,walk_errors,reported)
		else:
			manifest.add(source_relative_path,dirty=True)
			written.wrote_in(source_relative_path)
		# we just copy the entire folder / file ( for recursive create purposes )
			writer.copy(source_real_path,source_relative_path,mcae,pending)
		return True
	def replaced_folder(folder_rel):
		# one line for each folder of the version a file now stands in place of, however many of its rows go
		if folder_rel not in replaced_folders:
			replaced_folders.add(folder_rel)
			backuperTeeLogToTl(path=monitor_path,message=f'Dropping the rows under {os.path.join(backup_folder,folder_rel)}: a file is in its place in the version')
	def delete_path(isDir,vault_real_path,relative_path,mcae):
		# never with a trailing /, which makes rm follow a link in the entry's place
		vault_real_path = vault_real_path.rstrip('/')
		relative_path = relative_path.rstrip('/')
		if relative_path in ('', '.'):
			backuperTeeLogToTl(path=vault_real_path,error=True,message='Attempting to remove the version itself, skipping')
			return
		if left_out(relative_path,isDir,kept=True):
			# its removal by path would fail: the tree keeps the entry, and its row
			return
		if not real_folders_to(backup_folder,relative_path,missing_ok=True):
			in_place = file_in_place_of_folder(backup_folder,relative_path)
			if in_place is not None:
				# a file made where a folder above it was ( rm -rf L; echo > L ): nothing of it is in the version, its rows go
				replaced_folder(in_place)
			# else a link is where a folder above it was: the version holds nothing of it but through that link, so only its rows go. Nothing
			# is wrong, and there is no line, as a folder replaced by a link has one of these for each of its rows
			if isDir:
				manifest.remove_tree(as_folder_entry(relative_path))
			else:
				manifest.discard(relative_path)
			return
		written.wrote_in(relative_path)
		if isDir:
			# we just remove the folder
			if os.path.abspath(vault_real_path) == '/':
				# we cannot remove root
				backuperTeeLogToTl(path=vault_real_path,error=True,message='Attempting to remove root, skipping')
			elif not os.path.islink(vault_real_path) and os.path.isdir(vault_real_path):
				# an entry of another kind in its place is another row's ( a link that replaced the folder ), and stays
				writer.remove_queued(relative_path,True,mcae,removals)
			elif os.path.lexists(vault_real_path) and not os.path.islink(vault_real_path):
				replaced_folder(as_folder_entry(relative_path))
			# also stops tracking all the files and subfolders in the folder
			manifest.remove_tree(as_folder_entry(relative_path))
		else:
			if not os.path.islink(vault_real_path) and os.path.isdir(vault_real_path):
				# a folder in its place is another row's entry, which rm -f would refuse: only this row goes ( a link is
				# one lstat, never followed down its chain )
				backuperTeeLogToTl(path=monitor_path,message=f'Leaving {vault_real_path}: a folder, another row\'s entry, is in its place in the version')
			else:
				# we just remove the file
				writer.remove_queued(relative_path,False,mcae,removals)
			manifest.discard(relative_path)
	def delete_and_copy(isDir,source_real_path,relative_path,vault_real_path,moved_from_vault_path,moved_from_relative_path,mcae):
		# a move that cannot be renamed in the version: what its source holds there goes, then the monitored entry is
		# copied to its place. the delete is waited for first, as the place can lie under the source ( mv P x/Q; mv x/Q
		# x/Q/s/f in one batch: the version's x/Q is P by then, to be moved into itself ), and a delete running beside
		# the copy would remove it under its feet. whether the entry is tracked and copied, as copy_path() says
		delete_path(isDir=isDir,vault_real_path=moved_from_vault_path,relative_path=moved_from_relative_path,mcae=mcae)
		wait_for_async_commands(mcae)
		copied = copy_path(isDir=isDir,monitor_path=monitor_path,source_real_path=source_real_path,source_relative_path=relative_path,mcae=mcae)
		wait_for_async_commands(mcae)
		return copied
	def copy_instead_of_move(isDir,source_real_path,relative_path,vault_real_path,moved_from_vault_path,moved_from_relative_path,mcae):
		# a move not renamed in the version, its monitored entry copied to its place: with delete_and_copy(), or, when the
		# entry moved on again in the batch ( mv d/a d/b; mv d e ), only what its source holds goes, and a later entry or the
		# verification copies it where it ends. whether the entry was copied ( not when it went before its copy ran )
		move_targets.discard(relative_path + ('/' if isDir else ''))
		if os.path.lexists(source_real_path):
			return delete_and_copy(isDir,source_real_path,relative_path,vault_real_path,moved_from_vault_path,moved_from_relative_path,mcae)
		delete_path(isDir=isDir,vault_real_path=moved_from_vault_path,relative_path=moved_from_relative_path,mcae=mcae)
		# waited for, as delete_and_copy() does: a folder made again at the source in this batch is copied into the place,
		# and a removal running beside it would remove it under its feet
		wait_for_async_commands(mcae)
		return False
	def only_attributes_differ(source_path,path):
		# same_contents(), with other metadata ( entry_metadata() ): the moved entry takes it. one with other contents
		# takes nothing, and the verification copies it
		try:
			if entry_metadata(source_path) == entry_metadata(path):
				return False
		except OSError:
			# one that cannot be looked at is taken to differ
			pass
		return same_contents(source_path,path)
	def only_times_differ(source_path,folder_path):
		# whether the folder folder_path of the version has the owner, mode and extended attributes of the monitored folder
		# source_path, so only its times can differ. one that cannot be looked at is taken to differ in more
		try:
			source_st = os.lstat(source_path.rstrip('/'))
			folder_st = os.lstat(folder_path.rstrip('/'))
			if not stat.S_ISDIR(folder_st.st_mode) or (source_st.st_mode, source_st.st_uid, source_st.st_gid) != (folder_st.st_mode, folder_st.st_uid, folder_st.st_gid):
				return False
			return not xattrs_differ(source_path.rstrip('/'),folder_path.rstrip('/'))
		except OSError:
			return False
	def wait_for_async_commands(mcae):
		# returns the rels of the copies put in place
		while GREEN_LIGHT.is_set() and mcae.runningThreads:
			poll_pools()
			mcae.wait(timeout=POLL_WAIT_SECONDS)
		if not GREEN_LIGHT.is_set():
			return []
		reason = failed_removal(removals)
		# what was copied takes its place before anything renames, removes or records it
		copied = finish_copies(pending,manifest,backup_folder,monitor_path if job_name is None else job_name,reported,unsynced,writer=writer)
		if reason is not None:
			raise JobFailure(reason)
		return copied
	def recheck_moved_folder(folder_rel,mcae):
		# a location-dependent pattern may judge the moved contents differently at the new place
		under = list(manifest.iter_under(folder_rel))
		newly_skipped = []
		for rel in under:
			if newly_skipped and rel.startswith(newly_skipped[-1]) and newly_skipped[-1].endswith('/'):
				# inside a folder already collected, removing that folder removes this too
				continue
			if skip_list.skips(rel):
				newly_skipped.append(rel)
		for rel in newly_skipped:
			delete_path(isDir=rel.endswith('/'),vault_real_path=os.path.join(backup_folder,rel),relative_path=rel.rstrip('/'),mcae=mcae)
		wait_for_async_commands(mcae)
		copied = None
		walk_errors = []
		for sub_real_path,sub_rel,sub_is_dir in iter_tree_entries(os.path.join(monitor_path,folder_rel),folder_rel,skip=skip_list.skips,errors=walk_errors,follow_root=False):
			if copied is not None and sub_rel.startswith(copied):
				continue
			if manifest.lookup(sub_rel) is None:
				copy_path(isDir=sub_is_dir,monitor_path=monitor_path,source_real_path=sub_real_path,
				  source_relative_path=sub_rel.rstrip('/'),mcae=mcae)
				# a copied folder took everything below it along; a copied file has nothing below it
				copied = sub_rel if sub_is_dir else None
		log_unreadable(monitor_path if job_name is None else job_name,monitor_path,walk_errors,reported)
	def replay(entries):
		# entries as prepare_backup_entries_for_replay() orders them. returns {path: whether it was applied}: a create or
		# modify whose source is gone, or whose place in the version lies behind a link, is not
		applied = {}
		need_delete_barrier = False
		for event_source_real_path, event_values in entries.items():
			# a big batch queues its copies long before its first wait for them
			poll_pools()
			applied[event_source_real_path] = True
			backuperTeeLogToTl(path=monitor_path,message=f'Processing {event_source_real_path} {event_values}')
			event_relative_path = os.path.relpath(path=event_source_real_path,start=monitor_path)
			file_vault_target_path = os.path.join(backup_folder,event_relative_path)
			isDir = event_source_real_path.endswith('/')
			# create, modify, attrib, move, delete
			if event_values.event == 'delete':
				delete_path(isDir=isDir,vault_real_path=file_vault_target_path,relative_path=event_relative_path,mcae=mcae)
				need_delete_barrier = True
				continue
			if need_delete_barrier:
				# finish async rms before creates/moves recreate overlapping paths
				wait_for_async_commands(mcae)
				need_delete_barrier = False
			if event_values.event in {'create','modify'}:
				# we just over write the vault file with the source file
				applied[event_source_real_path] = copy_path(isDir=isDir,monitor_path=monitor_path,source_real_path=event_source_real_path,
				 source_relative_path=event_relative_path,mcae=mcae)
			elif event_values.event == 'attrib':
				# under Only Sync Attributes a file's attributes may be synced onto the version's own entry, which writes no temporary
				# name: it is measured by its own path here, and by its copy's temporary path only where a copy is written ( below )
				if left_out(event_relative_path,isDir or only_sync_attributes):
					# nothing synced or copied: the version keeps what the tree holds there, and its row
					applied[event_source_real_path] = False
					continue
				untracked = untracked_folder_above(event_relative_path)
				if untracked is not None:
					applied[event_source_real_path] = copy_untracked_folder(untracked,mcae)
					continue
				# the parents a prior version lacked are made, as real folders
				if not make_folders_to(event_relative_path):
					not_through_link(event_relative_path,isDir,'syncing attributes onto')
					# the version does not match the monitored tree there (the matched time holds), and nothing was tried to mark
					unsynced.append(event_source_real_path)
					if isDir and unmarked is not None:
						unmarked.add(as_folder_entry(event_relative_path))
					applied[event_source_real_path] = False
					continue
				if isDir:
					if os.path.lexists(file_vault_target_path) and (os.path.islink(file_vault_target_path) or not os.path.isdir(file_vault_target_path)):
						# the folder's metadata would go through the link, or onto another row's entry. Nothing is copied, so its row is not
						# marked: a mark would bring the attrib back at every comparison, refused again each time, each a version that changes
						# nothing; the matched time holds, as the version does not match the monitored folder
						backuperTeeLogToTl(path=monitor_path,error=True,message=f'Not syncing the attributes of {event_source_real_path} onto {file_vault_target_path}, which is not a real folder in the version')
						unsynced.append(event_source_real_path)
						if unmarked is not None:
							unmarked.add(as_folder_entry(event_relative_path))
						applied[event_source_real_path] = False
						continue
					# the folder's metadata once the batch has written into it: its times alone when nothing else of it
					# differs from the version's ( a full comparison finds a folder whose mtime alone moved )
					if not only_times_differ(event_source_real_path,file_vault_target_path):
						if not writer.make_folder(event_relative_path):
							raise JobFailure(f'making the folder {file_vault_target_path} in the version failed')
						written.add(event_relative_path,whole=True)
					else:
						written.add(event_relative_path)
					folder_rel = as_folder_entry(event_relative_path)
					if unmarked is not None:
						# the retry its mark asked for: its row is recorded from the version from here on, as any folder's
						record = manifest.lookup(folder_rel)
						if record is not None and record.mode == META_RETRY_MODE:
							unmarked.add(folder_rel)
					manifest.add(folder_rel,dirty=True)
				else:
					# the row's record first, which reads the monitored file only: the replay reads the copy's tail, on the
					# vault's disks, only for a record that does not vouch ( a file whose mtime moved from the recorded one
					# never does: an mmap write moves only the mtime, so the file is copied and not synced ). a row the vault
					# held that moved earlier in the batch carries the record of the inode it moved with, one this batch
					# wrote has none ( VaultManifest.move_tree() )
					vouched = only_sync_attributes and record_vouches(manifest.lookup(event_relative_path),event_source_real_path,file_vault_target_path)
					if vouched or (only_sync_attributes and same_contents(event_source_real_path,file_vault_target_path)):
						# we just copy the file metadata
						writer.file_meta(event_source_real_path,event_relative_path,None,unsynced)
					else:
						# with other contents in the tree ( a swap the collapse could not replay left them there ), the metadata
						# would be another file's: the file is copied as it is, as without only_sync_attributes, unless its copy's
						# temporary path passes the limit: then nothing is written, and the version keeps what the tree holds there
						if left_out(event_relative_path,False):
							applied[event_source_real_path] = False
							continue
						written.wrote_in(event_relative_path)
						writer.copy(event_source_real_path,event_relative_path,mcae,pending)
					if vouched:
						# the commit records it from the record's hash, reading no data from the vault
						manifest.mark_vouched(event_relative_path)
					else:
						manifest.add(event_relative_path,dirty=True)
			elif event_values.event == 'move':
				link_source_relative_path = os.path.relpath(event_values.source_path,monitor_path)
				link_target_relative_path = event_relative_path
				if isDir and os.path.abspath(file_vault_target_path) == '/':
					# we cannot remove root
					backuperTeeLogToTl(path=file_vault_target_path,error=True,message='Attempting to move root, skipping')
					continue
				# we need to wait for copy threads to finish to allow rename, and the copies they made are recorded under
				# the names they were made for before those rows move
				wait_for_async_commands(mcae)
				# the rows move only once the version's rename is made. a row the version already held keeps its record, as the
				# inode keeps its bytes, and a row this batch wrote is read back at its new place. a way out before TreeWriter.rename()
				# removed the target leaves the rows as the version holds them. after it, an os.rename error other than ENOENT leaves the
				# target's rows, which the version no longer holds: the copy fallback replaces them when it copies, and otherwise the
				# batch's touched-scope verification compares them with the monitored tree
				link_source_backup_real_path = os.path.join(backup_folder,link_source_relative_path)
				link_target_backup_real_path = os.path.join(backup_folder,link_target_relative_path)
				if not renamed_in_place(link_source_relative_path,link_target_relative_path):
					# a path the kernel refuses: nothing is tried there, and the delete and the copy each take the length rule
					copy_instead_of_move(isDir,event_source_real_path,event_relative_path,file_vault_target_path,link_source_backup_real_path,link_source_relative_path,mcae)
					continue
				if link_target_relative_path.startswith(link_source_relative_path.rstrip('/') + '/'):
					# a new place inside the old one ( mv D x; mkdir D; mv x D/D ): the version can never rename an entry
					# into itself, so it is not tried, and no rows move
					backuperTeeLogToTl(path=monitor_path,warning=True,message=f'Not renaming {link_source_backup_real_path} to {link_target_backup_real_path}: '
						'its new place is inside its old one in the version; copying it instead')
					copy_instead_of_move(isDir,event_source_real_path,event_relative_path,file_vault_target_path,link_source_backup_real_path,link_source_relative_path,mcae)
					continue
				try:
					if not real_folders_to(backup_folder,link_source_relative_path,missing_ok=True) or not real_folders_to(backup_folder,link_target_relative_path,missing_ok=True):
						# renaming would reach through the link, out of the version
						raise NotARealFolder(f'a folder above {link_source_backup_real_path} or {link_target_backup_real_path} in the version is not a real folder')
					if os.path.lexists(link_source_backup_real_path) and (os.path.isdir(link_source_backup_real_path.rstrip('/')) and not os.path.islink(link_source_backup_real_path.rstrip('/'))) != isDir:
						# an earlier move of the batch left the other kind there ( a file and a folder swapped, which the
						# collapse cannot order ): renamed, a link would stand where the rows say a folder is
						raise NotARealFolder(f'{link_source_backup_real_path} is {"not " if isDir else ""}a folder in the version, as an earlier move of the batch left it')
					# the live rename found nothing there, or an empty folder ( rm -rf e; mv d e ): what the version still holds
					# there goes with the rename, and its rows after it
					replaces_folder = os.path.isdir(link_target_backup_real_path.rstrip('/')) and not os.path.islink(link_target_backup_real_path.rstrip('/'))
					if replaces_folder:
						backuperTeeLogToTl(path=monitor_path,message=f'Removing {link_target_backup_real_path}, which the move of {link_source_backup_real_path} replaces')
					if not writer.rename(link_source_relative_path,link_target_relative_path):
						raise NotRenamed()
					if isDir:
						# also moves all the files and subfolders in the folder, replacing the target's rows
						manifest.move_tree(as_folder_entry(link_source_relative_path),as_folder_entry(link_target_relative_path))
						manifest.add(as_folder_entry(link_target_relative_path))
					else:
						if replaces_folder:
							manifest.remove_tree(as_folder_entry(link_target_relative_path))
						manifest.move_file(link_source_relative_path,link_target_relative_path)
					written.wrote_in(link_source_relative_path)
					written.wrote_in(link_target_relative_path)
					if isDir:
						written.moved(link_source_relative_path,link_target_relative_path)
						# f2fs bumps the mtime of a folder renamed into another parent (ext4 does not), and the attribute sync
						# below is skipped when the batch moves it on again: its times, at its final place
						written.add(link_target_relative_path)
					backuperTeeLogToTl(path=monitor_path,message=f'Moved {link_source_backup_real_path} to {link_target_backup_real_path}')
					# sync the current attrs from the source onto the moved vault entry, but never through a symlink: a user's
					# symlink gets its own owner and times only ( copy_file_meta() )
					if not os.path.lexists(event_source_real_path):
						# moved on again in the batch ( mv d/a d/b; mv d e ): the later move, or the verification, takes it
						pass
					elif isDir:
						writer.folder_meta(event_source_real_path,link_target_relative_path,None,unsynced)
					elif only_attributes_differ(event_source_real_path,link_target_backup_real_path):
						# the moved entry shares its inode with the previous version's record (TreeWriter.rename()), so a change in
						# place reaches that version: under Only Sync Attributes that is the rule (spec section 2.4), without it a
						# new copy takes the new attributes and the old inode stays as it was. nothing is written when none differ
						if only_sync_attributes:
							writer.file_meta(event_source_real_path,link_target_relative_path,None,unsynced)
							# its contents are the monitored file's: the commit reads the new metadata and keeps the hash
							manifest.mark_vouched(link_target_relative_path)
						elif not left_out(link_target_relative_path,False):
							# ( a copy left out keeps the moved entry and its row, as the version holds it )
							writer.copy(event_source_real_path,link_target_relative_path,mcae,pending)
							manifest.add(link_target_relative_path,dirty=True)
				except NotARealFolder as e:
					backuperTeeLogToTl(path=monitor_path,error=True,message=f'Not renaming {link_source_backup_real_path} to {link_target_backup_real_path}: {e}; doing delete & copy instead')
					# its own target is copied now, by a folder above it too ( copy_untracked_folder() )
					move_targets.discard(event_relative_path + ('/' if isDir else ''))
					delete_and_copy(isDir,event_source_real_path,event_relative_path,file_vault_target_path,link_source_backup_real_path,link_source_relative_path,mcae)
				except JobFailure:
					# a record that failed, or a disk that dropped: no copy instead, as the next attempt finishes it
					raise
				except NotRenamed:
					# its source or the folder it goes into is not in the version, as the batch's collapse cannot tell ( a copy
					# a live move outran, or a folder the version holds elsewhere ). nothing is wrong, so no traceback
					backuperTeeLogToTl(path=monitor_path,warning=True,message=f'Not renaming {link_source_backup_real_path} to {link_target_backup_real_path}: '
						'its source or the folder it goes into is not in the version; copying it instead')
					copy_instead_of_move(isDir,event_source_real_path,event_relative_path,file_vault_target_path,link_source_backup_real_path,link_source_relative_path,mcae)
				except Exception:
					backuperTeeLogToTl(path=monitor_path,error=True,message=f'Failed to move {link_source_backup_real_path} to {link_target_backup_real_path}')
					import traceback
					backuperTeeLogToTl(path=monitor_path,error=True,message=traceback.format_exc())
					backuperTeeLogToTl(path=monitor_path,message='Doing delete & copy instead')
					move_targets.discard(event_relative_path + ('/' if isDir else ''))
					# if we fail to move, we just copy the file
					delete_and_copy(isDir,event_source_real_path,event_relative_path,file_vault_target_path,link_source_backup_real_path,link_source_relative_path,mcae)
				# the copy fallback's rows are its own copies' too, so both ways need the re-check
				if isDir and skip_list is not None and skip_list.location_dependent:
					recheck_moved_folder(as_folder_entry(link_target_relative_path),mcae)
		if need_delete_barrier:
			wait_for_async_commands(mcae)
		return applied
	def pre_record(make_ops):
		# the phase's ops are made only on two renames, where they are recorded first; elsewhere each record is made inline
		if writer.two_renames:
			writer.pre_record(make_ops(),poll_pools)
	def record_settled(sweep = ()):
		# what the sweep removes and the folders settle() gives metadata: one phase, so one flush
		pre_record(lambda: settle_ops([*written.rels, *(() if touched is None else touched.folders)],sweep,version_bytes))
	def verify():
		# what the batch's events touched is compared with the monitored tree, and the version fixed where they differ:
		# the collapse into one entry per path cannot replay every order of moves, re-creations and deletes. the rows this
		# replay copied are compared for presence only, as the commit records them. a mode or owner that differs
		# ( compare_monitor_entry(), from the lstat it makes anyway ), or the extended attributes of an entry whose ctime
		# says the batch changed it ( ctime_bound() ), are synced as an attrib's replay syncs them, onto the
		# latest copy, wherever it lives: what the replay missed of an attribute change
		fixes = OrderedDict()
		compare_scopes(fixes, manifest, backup_folder, monitor_path, touched, None if skip_list is None else skip_list.skips, paused,
			monitor_path if job_name is None else job_name, reported, trusted=manifest.dirty_rels())
		if not GREEN_LIGHT.is_set():
			return
		if recheck_mounts is not None:
			# a disk unmounted while the comparison walked looks emptied
			recheck_mounts(fixes)
		def applied_fixes(entries, results):
			# a fix is recorded once the version holds it: one the replay passed over ( its source gone, or its place behind
			# a link ), or whose copy failed, is not. an entry the replay left to a folder create above it is in that folder
			for path, values in entries.items():
				rel = os.path.relpath(path, monitor_path) + ('/' if path.endswith('/') else '')
				tracked = manifest.lookup(rel) is not None
				if results.get(path, True) and tracked != (values.event == 'delete'):
					yield path, values
		applied = {}
		if fixes:
			backuperTeeLogToTl(path=monitor_path,message=f'Fixing {len(fixes)} differences between {backup_folder} and the touched places of the monitored tree')
			pre_record(lambda: replay_ops(fixes,monitor_path,only_sync_attributes,version_bytes,kept_bytes))
			applied = replay(prepare_backup_entries_for_replay(fixes))
			wait_for_async_commands(mcae)
			if not GREEN_LIGHT.is_set():
				return
		# a copy fallback of a failed rename can leave entries in the version that no row tracks
		removed, missing = sweep_version_folder(manifest, backup_folder, touched, writer=writer, before_removal=record_settled)
		for rel in removed:
			written.wrote_in(rel)
		fix_time = datetime.datetime.now().isoformat()
		missing_entries = OrderedDict((os.path.join(monitor_path, rel), BackupEntryValues(fix_time, 'create', None)) for rel in missing)
		copied = {}
		if missing_entries:
			backuperTeeLogToTl(path=monitor_path,message=f'Copying {len(missing_entries)} tracked entries missing from {backup_folder}')
			copied = replay(prepare_backup_entries_for_replay(missing_entries))
			wait_for_async_commands(mcae)
		if verified is not None:
			verified.extend(applied_fixes(fixes, applied))
			verified.extend((os.path.join(monitor_path, rel), BackupEntryValues(fix_time, 'delete', None)) for rel in removed)
			verified.extend(applied_fixes(missing_entries, copied))
	def growth_scan():
		# the rows the growth of the version's path puts past the limit: what this version can still reach is left out before the replay,
		# what it already holds past it is named and stays ( growth_selection() ). the rows the batch deletes or moves away are its own
		# entries' to take out
		if not growth_due(manifest,backup_folder):
			return []
		gone = {os.path.relpath(path,monitor_path) for path, values in backup_entries.items() if values.event == 'delete'}
		moved = {os.path.relpath(values.source_path,monitor_path) for values in backup_entries.values() if values.event == 'move'}
		leave, past = growth_selection(manifest,version_bytes,kept_bytes,gone,moved)
		for rel in past:
			report_path_too_long(monitor_path if job_name is None else job_name,os.path.join(monitor_path,rel.rstrip('/')),reported,True,past=True)
		return leave
	def leave_out_grown(leave,mcae):
		# each left out as the replay's delete removes it ( delete_path() ), recorded first with the replay's own records, and waited
		# for before the replay, which may write at its place. the rels go to growth_left
		for rel in leave:
			is_dir = rel.endswith('/')
			written.wrote_in(rel)
			writer.remove_queued(rel.rstrip('/'),is_dir,mcae,removals)
			if is_dir:
				manifest.remove_tree(rel)
			else:
				manifest.discard(rel)
			report_path_too_long(monitor_path if job_name is None else job_name,os.path.join(monitor_path,rel.rstrip('/')),reported,False)
			growth_left.append(rel)
		if leave:
			wait_for_async_commands(mcae)
	mcae = None
	# copies queued on mcae, put in place by each wait for it
	pending = []
	# the removals ( task, path ) queued on mcae, checked by each wait for it
	removals = []
	# the rels the growth scan left out of the version, a folder's ending with /
	growth_left = []
	try:
		manifest.begin()
		backuperTeeLogToTl(path=monitor_path,message='Tracking {} files and {} folders'.format(*manifest.counts()))
		mcae = multiCMD.AsyncExecutor(semaphore=BACKUP_SEMAPHORE,quiet=True)
		leave = growth_scan()
		pre_record(lambda: [(ENTRY_OP,rel.rstrip('/')) for rel in leave] + replay_ops(backup_entries,monitor_path,only_sync_attributes,version_bytes,kept_bytes))
		leave_out_grown(leave,mcae)
		replay(backup_entries)
		wait_for_async_commands(mcae)
		# the moves are made: whatever they left out, the verification's copies take whole
		move_targets.clear()
		if touched is not None and GREEN_LIGHT.is_set():
			verify()
	finally:
		# however the backup ends, no copy is left writing into this version, nor a partial file in it
		if mcae is not None:
			stop_copies(mcae,pending,backup_folder)
	if mcae.runningThreads or not GREEN_LIGHT.is_set():
		backuperTeeLogToTl(path=monitor_path,error=True,message='Reverb backup interrupted before copy threads finished')
		return manifest
	# nothing more is written into the version: its folders the batch wrote into or changed take the monitored ones'
	# metadata, the times among it, and so do those whose times the batch's events moved, at their places now. one whose
	# copy failed is recorded from what the version holds, so a comparison of it tells it apart from the tree and copies
	# it again
	if touched is not None:
		for rel in touched.folders:
			written.add(rel)
	if writer.two_renames:
		# mergerfs makes the folders above a new entry on a disk without them, and each one made in the next moves that one's mtime there
		for rel in list(written.rels):
			while '/' in rel:
				rel = rel.rpartition('/')[0]
				written.add(rel)
	record_settled()
	for rel in written.settle(backup_folder,monitor_path,unsynced,paused,poll_pools,writer=writer):
		if manifest.lookup(as_folder_entry(rel)) is not None:
			manifest.add(as_folder_entry(rel),dirty=True)
	record_dirty_entries(manifest,backup_folder)
	# the rows of the folders given the monitored ones' times record the monitored mtime, read from the vault or not, for
	# full comparisons ( compare_monitor_entry() ): a vault whose filesystem keeps coarser times holds another
	manifest.set_folder_mtimes(written.settled)
	return manifest

# --- the status, history and restore commands read the vault through these, and write nothing ---

class CommandError(Exception):
	'''A command cannot do what was asked: message is for the user, code the exit status (a usage error unless said).'''
	def __init__(self, message:str, code:int = EXIT_USAGE):
		super().__init__(message)
		self.message = message
		self.code = code

class RuleFileError(Exception):
	'''The rule file is missing or holds no rule, as parse_rules(read_only=True) finds it.'''

def job_vault_path(rule:ReverbRule) -> str:
	'''The folder a job keeps its versions in.'''
	return os.path.join(rule.vault_path, rule.job_name)

def find_job(rules:list, path:str, job_name:str = None) -> tuple:
	'''
	The rule monitoring path, and path relative to its monitored path: (rule, rel), rel '' for the monitored path
	itself, with no leading or trailing slash. A relative path is relative to the working folder, or to the job's
	monitored path when job_name names the job. Of the jobs whose monitored path holds the path (on a folder
	boundary), the one with the longest monitored path is taken. Raises CommandError, naming what there is, when no
	job fits.

	Examples:
		>>> rules = [ReverbRule('top', '/m', *['']*10), ReverbRule('sub', '/m/sub', *['']*10)]
		>>> [(rule.job_name, rel) for rule, rel in (find_job(rules, p) for p in ('/m/sub/x', '/m/subway/x', '/m/sub/', '/m'))]
		[('sub', 'x'), ('top', 'subway/x'), ('sub', ''), ('top', '')]
		>>> find_job(rules, 'a/b', job_name='top')[1]
		'a/b'
		>>> try:
		...     find_job(rules, '/elsewhere')
		... except CommandError as e:
		...     print(e.message)
		/elsewhere is not under any job's monitored path (/m, /m/sub)
	'''
	if job_name is not None:
		candidates = [rule for rule in rules if rule.job_name == job_name and job_name]
		if not candidates:
			raise CommandError(f'No job named {job_name}; the jobs are {", ".join(rule.job_name for rule in rules if rule.job_name)}')
		path = os.path.join(candidates[0].mon_path, path)
	else:
		candidates = [rule for rule in rules if rule.job_name]
	path = os.path.abspath(path)
	def holder(path:str):
		best = None
		for rule in candidates:
			mon_path = rule.mon_path.rstrip('/')
			if (path == mon_path or path.startswith(mon_path + '/')) and (best is None or len(mon_path) > len(best[1])):
				best = (rule, mon_path)
		return best
	best = holder(path)
	if best is None and path != '/':
		# typed through a symlink above a monitored path: the path with the longest folder of it that exists resolved
		# (the name itself is kept, as a monitored symlink is backed up as one)
		resolved = os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path))
		best = holder(resolved)
		if best is not None:
			path = resolved
	if best is None:
		where = f"job {job_name}'s monitored path ({candidates[0].mon_path})" if job_name is not None else f"any job's monitored path ({', '.join(rule.mon_path for rule in rules if rule.job_name)})"
		raise CommandError(f'{path} is not under {where}')
	return best[0], path[len(best[1]) + 1:]

KeptVersion = namedtuple('KeptVersion', ['number', 'path', 'name', 'timestamp', 'size', 'inodes', 'change_list'])

def parse_change_list_name(name:str):
	'''
	The version a change list file name stands for: (number, folder name, timestamp, size, inodes), None when name is not
	one. The name is the version folder's, then -- and the record change_list_record() reads (its size, inodes and the
	change list extension), the rule every reader of the vault tells a version's change list by (change_list_names()).

	Examples:
		>>> parse_change_list_name('V3--2021-01-01_00-00-00_-0800--1.50_KiB-12_ino.modified_contents.nsv')[:2]
		(3, 'V3--2021-01-01_00-00-00_-0800')
		>>> parse_change_list_name('V3--2021-01-01_00-00-00_-0800') is None
		True
		>>> parse_change_list_name('V3--x--1_KiB-1_ino.modified_contents.nsv') is None
		True
		>>> [parse_change_list_name('V3--2021-01-01_00-00-00_-0800--' + rest) for rest in ('junk.modified_contents.nsv', '1.00_KB-1_ino.modified_contents.nsv')]
		[None, None]
	'''
	folder_name, _, record = name.rpartition('--')
	number = vault_version_number(folder_name)
	if number is None or not is_version_folder_name(folder_name):
		return None
	sizes = change_list_record(record)
	if sizes is None:
		return None
	try:
		timestamp = datetime.datetime.strptime(folder_name.partition('--')[2], VAULT_TIMESTAMP_FORMAT).timestamp()
	except ValueError:
		return None
	return number, folder_name, timestamp, *sizes

def list_versions(job_vault:str) -> list:
	'''
	The versions job_vault keeps, oldest first, as KeptVersion. A version is kept when its folder and its change list are
	both there; one without the other, such as an unfinished backup, is left out and left alone.
	'''
	try:
		names = os.listdir(job_vault)
	except (FileNotFoundError, NotADirectoryError):
		return []
	versions = []
	for name in names:
		parsed = parse_change_list_name(name)
		if parsed is None:
			continue
		number, folder_name, timestamp, size, inodes = parsed
		path = os.path.join(job_vault, folder_name)
		if os.path.isdir(path):
			versions.append(KeptVersion(number, path, folder_name, timestamp, size, inodes, os.path.join(job_vault, name)))
	return sorted(versions, key=lambda version: version.number)

ResolvedEntry = namedtuple('ResolvedEntry', ['kind', 'path', 'detail'])

# where a walk through a version ended. kind: 'file' (anything that is neither folder nor link), 'folder', 'symlink' (a user's;
# detail is its text), 'missing', 'dangling' (a 0.54 chain link leading nowhere) or 'unreadable' (detail says why). path: the
# entry, in the version holding it. st: its lstat, None when there is none. followed: [(link path, text)], every link the walk went through
Walked = namedtuple('Walked', ['kind', 'path', 'st', 'followed', 'detail'], defaults=[''])

def forward_name(text:str, rel:str, number:int) -> 'str | None':
	'''
	The folder name of the version after the one numbered number, when text is exactly the forward link at rel of that version;
	else None, as for a user's link. The name comes from the text, so a walk needs no list of versions and goes through the tree
	of a cut batch, which has no change list.

	Examples:
		>>> name = 'V4--2021-01-02_00-00-00_-0800'
		>>> forward_name(f'../../{name}/a/b', 'a/b', 3), forward_name(f'../{name}/a', 'a', 3)
		('V4--2021-01-02_00-00-00_-0800', 'V4--2021-01-02_00-00-00_-0800')
		>>> [forward_name(text, 'a/b', 3) for text in (f'../{name}/a/b', f'../../../{name}/a/b', f'../../{name}/a/c', f'/v/{name}/a/b',
		...     f'../../{name}/x/a/b', '../../V4--x/a/b', '../..//a/b', '../../a/b')]
		[None, None, None, None, None, None, None, None]
		>>> [forward_name(f'../../{name}/a/b', 'a/b', number) for number in (2, 4, None)]
		[None, None, None]
	'''
	head, tail = '../' * (rel.count('/') + 1), '/' + rel
	if number is None or len(text) <= len(head) + len(tail) or not text.startswith(head) or not text.endswith(tail):
		return None
	name = text[len(head):-len(tail)]
	return name if name.startswith(f'V{number + 1}--') and is_version_folder_name(name) else None

def walk_folder(job_vault:str, folder_name:str, rel:str, backward:bool) -> Walked:
	'''
	Where rel of the version in folder_name is (walk_version()). Each hop moves one version on, and a walk that went forward
	never goes back, so it ends by itself at any number of versions: a link of chain form met after a forward link can only be a
	user's, as a vault whose manifest was lost shows them beside forward links.
	'''
	vault = os.path.abspath(job_vault)
	rel = os.path.normpath(rel) if rel else '.'
	parts = [] if rel == '.' else rel.split('/')
	if parts[:1] == ['..'] or rel.startswith('/'):
		return Walked('missing', os.path.join(vault, folder_name, rel), None, [], f'{rel} is not in {folder_name}')
	name, followed = folder_name, []
	forward = False
	# the last backward hop: (link path, its lstat, its text, whether the text is the one for its own path). The link is a user's
	# if what it names cannot be a chain link's target
	came_by = None
	def users_link() -> Walked:
		return Walked('symlink', came_by[0], came_by[1], followed[:-1], came_by[2])
	def nowhere(detail:str = None) -> Walked:
		path = os.path.join(vault, name, *parts)
		if came_by is None:
			return Walked('missing', path, None, followed, detail or f'{"/".join(parts)} is not in {name}')
		if not came_by[3]:
			# nothing is lost by showing any other text as the symlink it may be, while calling it dangling would refuse its restore
			return users_link()
		if not os.path.lexists(os.path.join(vault, name)):
			return Walked('dangling', path, None, followed, f'{name} is missing')
		return Walked('dangling', path, None, followed, f'{"/".join(parts)} is missing from {name}')
	while True:
		number = vault_version_number(name)
		path = os.path.join(vault, name)
		prefix = ''
		hop = False
		try:
			st = os.lstat(path)
			if not stat.S_ISDIR(st.st_mode):
				return nowhere()
			for index, part in enumerate(parts):
				last = index == len(parts) - 1
				path = f'{path}/{part}'
				prefix = f'{prefix}/{part}' if prefix else part
				st = os.lstat(path)
				if stat.S_ISLNK(st.st_mode):
					try:
						text = os.readlink(path)
					except OSError as e:
						if e.errno != errno.EINVAL:
							raise
						# no link any more: a record turned it real after the lstat, so this version is walked again
						hop = True
						break
					following = forward_name(text, prefix, number)
					if following is not None:
						followed.append((path, text))
						name, forward, hop, came_by = following, True, True, None
						break
					# the daemon linked files only, so a 0.54 chain link is only ever the last part
					# goes with the 0.54 reader (the backward walk)
					chain = parse_chain_text(vault, text, path) if backward and last and not forward else None
					if chain is not None:
						followed.append((path, text))
						came_by = (path, st, text, chain[1] == parts and chain[2] == len(parts))
						name, parts, hop = chain[0], chain[1], True
						break
					if last:
						# a record can put a user's link in a forward link's place after the lstat: st must be of the link read
						if not same_inode(st, os.lstat(path)):
							hop = True
							break
						return Walked('symlink', path, st, followed, text)
					if came_by is not None:
						return users_link()
					return nowhere(f'{part} is a symlink in {name}')
				if not last and not stat.S_ISDIR(st.st_mode):
					return nowhere()
		except (FileNotFoundError, NotADirectoryError):
			return nowhere()
		except OSError as e:
			if e.errno == errno.ENAMETOOLONG:
				# a name or path too long to use: the daemon reaches its copies by path, so none is behind it
				return nowhere()
			return Walked('unreadable', path, None, followed, str(e))
		except ValueError as e:
			return Walked('unreadable', path, None, followed, str(e))
		if hop:
			continue
		if not stat.S_ISDIR(st.st_mode):
			return Walked('file', path, st, followed)
		if came_by is not None:
			# the daemon linked files only, so what names a folder is a user's link
			return users_link()
		return Walked('folder', path, st, followed)

def walk_version(job_vault:str, number:int, rel:str, backward:bool) -> Walked:
	'''
	Where rel of the version numbered number is, every path part looked at with lstat, from the version's root, so the kernel
	follows nothing and its limit of 40 links does not apply:
	- a real folder: on to the next part;
	- a link whose text is exactly the forward link of the path so far (forward_name()): the whole path again from the root of
	  the next version, as that may forward a folder above it. So on any layout, as a vault whose manifest was lost has them;
	- with backward, as for a vault whose layout is not 'r', a last part that is a 0.54 chain link by its text alone (parse_chain_text()):
	  the path it names from the root of the version below. A text naming a folder or a path through a link is a user's link, and
	  so is one leading nowhere, unless its text names its own path: that one is 'dangling';
	- any other link: the entry if it is the last part, else the path is missing, as nothing of a version lies behind a user's link.
	A forward link leading nowhere reads as missing, as a version removed by hand leaves it.
	'''
	try:
		with os.scandir(job_vault) as entries:
			for entry in entries:
				if vault_version_number(entry.name) == number and is_version_folder_name(entry.name):
					return walk_folder(job_vault, entry.name, rel, backward)
	except (FileNotFoundError, NotADirectoryError):
		pass
	except OSError as e:
		return Walked('unreadable', job_vault, None, [], str(e))
	return Walked('missing', os.path.join(job_vault, f'V{number}', rel), None, [], f'V{number} is not in {job_vault}')

def followed_unchanged(followed:list) -> bool:
	'''Whether each link of followed, [(path, text)], still reads text. A record only ever turns a link into a real entry.'''
	for path, text in followed:
		try:
			if os.readlink(path) != text:
				return False
		except OSError:
			return False
	return True

def wait_for_backup(job_name:'str | None', state_dir:str = None) -> bool:
	'''Wait while a batch of job_name runs, saying so once, and return whether there was one. A stop signal a command turned into RESTORE_STOP ends the wait as a KeyboardInterrupt.'''
	if not backup_is_running(job_name, state_dir):
		return False
	print(f'Waiting for reverberator to finish {JOB_LOCK_WAITS["backup"]} of {job_name}', file=sys.stderr, flush=True)
	while backup_is_running(job_name, state_dir):
		if RESTORE_STOP.wait(RESTORE_WAIT_SECONDS):
			raise KeyboardInterrupt
	return True

def versions_of_a_batch(job_vault:str, job:'str | None', state_dir:str = None) -> list:
	'''
	list_versions(), for a command holding no lock a batch needs: while job's batch runs, a version above the oldest with its list and no
	folder is a hand-over between its two renames (spec section 5), which would be left out, so it waits for the batch to end, and lists again. A
	list below the oldest is a prune's, and a version that went. Raises OSError.
	'''
	versions = list_versions(job_vault)
	while backup_is_running(job, state_dir):
		wanting = version_without_folder(job_vault)
		if wanting is None or (versions and vault_version_number(wanting) < versions[0].number):
			break
		wait_for_backup(job, state_dir)
		versions = list_versions(job_vault)
	return versions

def newest_folder_number(job_vault:str) -> 'int | None':
	'''The highest number of a version folder in job_vault, one with no change list yet included; None with none, or when it cannot be listed.'''
	try:
		with os.scandir(job_vault) as entries:
			return max((vault_version_number(entry.name) for entry in entries if is_version_folder_name(entry.name)), default=None)
	except OSError:
		return None

# how a command that holds no lock a batch needs reads a vault. backward: as walk_version() has it. job, state_dir: read_walked()'s,
# so a read waits for that job's batch when it has to
# goes with the 0.54 reader (its backward field)
VaultReading = namedtuple('VaultReading', ['backward', 'job', 'state_dir'])

def vault_reading(job_vault:str, job:str = None, state_dir:str = None) -> VaultReading:
	'''The VaultReading of a pass over job_vault: its layout is read once.'''
	return VaultReading(read_vault_layout_for_command(job_vault) != 'r', job, state_dir)

def read_walked(job_vault:str, number:int, rel:str, reading:VaultReading) -> Walked:
	'''
	walk_version() of rel in the version numbered number, right while a batch records under the walk, as the reader holds no lock
	a batch needs. It is returned once the links followed still read as they did: a batch only turns a link into a real entry, so
	what the links led to was the version's all along. Else it walks again. An entry missing or a link leading nowhere while
	reading.job's batch runs (backup_is_running()) can be a pool's two renames: it waits for the batch to end, whatever the wait
	finds (the batch may end just before it), then walks again. Not on a vault of layout 'r' when the walk ended in a version
	numbered at least two below a version folder there, as a batch touches only the two newest, and most paths are missing from
	some old version; a vault not yet migrated waits at any version, as a migration changes them all. The Walked holds the
	entry's lstat, and nothing opens the entry: no caller reads inside it. A reader holding the restore lock passes no job: no
	batch changes the vault then, and one waiting for that lock holds the backup lock.
	'''
	backward, job, state_dir = reading
	while True:
		# listed before the walk: one that is stale by then can only make the read wait more
		newest = None if backward or job is None else newest_folder_number(job_vault)
		walked = walk_version(job_vault, number, rel, backward)
		if walked.kind in ('missing', 'dangling') and backup_is_running(job, state_dir):
			ended = vault_version_number(os.path.relpath(walked.path, job_vault).partition('/')[0])
			if newest is None or ended is None or ended + 2 > newest:
				wait_for_backup(job, state_dir)
				continue
		if followed_unchanged(walked.followed):
			return walked

def iter_folder_entries(job_vault:str, folder:Walked, rel:str, backward:bool, refused, errors:list):
	'''
	iter_version_entries() below rel, the folder walked as folder: each entry is walked from the version folder landed in, as the
	links on the way there are behind it. The folders it is in are kept on a stack, not a call a level, so Python's limit of
	1,000 frames sets no depth; a walk the caller stops early closes every listing it holds.
	'''
	# the folders the walk is in, the deepest last, each [its rel, the version folder its walk landed in, its path there, its
	# listing, the entries left of it]: the listing is None until the folder is opened, which is when the caller asks for what
	# comes after its yield
	stack = [[rel, os.path.relpath(folder.path, job_vault).partition('/')[0], folder.path, None, None]]
	try:
		while stack:
			frame = stack[-1]
			folder_rel, name, path, listing, entries = frame
			try:
				if listing is None:
					listing = frame[3] = os.scandir(path)
					entries = frame[4] = iter(listing)
				for entry in entries:
					entry_rel = os.path.join(folder_rel, entry.name)
					walked = walk_folder(job_vault, name, entry_rel, backward)
					yield entry_rel, walked
					if walked.kind == 'folder' and entry_rel not in refused:
						stack.append([entry_rel, os.path.relpath(walked.path, job_vault).partition('/')[0], walked.path, None, None])
						break
				else:
					listing.close()
					stack.pop()
			except Exception as e:
				stack.pop()
				if listing is not None:
					listing.close()
				if errors is not None:
					errors.append((folder_rel, e))
	finally:
		for frame in stack:
			if frame[3] is not None:
				frame[3].close()

def iter_version_entries(job_vault:str, number:int, rel:str, backward:bool, refused = (), errors:list = None):
	'''
	Yield (rel, Walked) of rel in the version numbered number and, when it is a folder, of all below it, each folder right before
	what is in it, walking forward into the version a folder forwards to: what a folder holds is listed where the walk landed.
	A link is an entry of its own, by walk_version()'s rules, so a forwarded folder comes as a folder and a forward link leading
	nowhere as 'missing'. Nothing is listed up front. A folder whose rel is in refused by the time the caller asks for the next
	entry is not gone into. A folder that cannot be listed adds (its rel, the error) to errors when given; what is in it is left
	out. For a reader holding the restore lock: nothing here is read again under a running batch.
	'''
	vault = os.path.abspath(job_vault)
	walked = walk_version(vault, number, rel, backward)
	yield rel, walked
	if walked.kind == 'folder' and rel not in refused:
		yield from iter_folder_entries(vault, walked, rel, backward, refused, errors)

def resolved_entry(job_vault:str, walked:Walked, monitor_path:str) -> ResolvedEntry:
	'''
	The ResolvedEntry of a walk of job_vault: its kind and path, but for a user's link to the monitored file itself ('referenced':
	a 0.54 referenced backup's). detail says what the link holds, or what and where for 'dangling' and 'unreadable'.
	'''
	if walked.kind == 'symlink':
		entry_rel = walked.path[len(os.path.abspath(job_vault)) + 1:].partition('/')[2]
		# a rule keeps a monitored path that is missing as typed, so it is normalised as the link's text is
		if os.path.isabs(walked.detail) and os.path.normpath(walked.detail) == os.path.abspath(os.path.join(monitor_path, entry_rel)):
			return ResolvedEntry('referenced', walked.path, walked.detail)
	return ResolvedEntry(walked.kind, walked.path, walked.detail)

def resolve_version_entry(job_vault:str, version_path:str, rel:str, monitor_path:str, backward:bool = None) -> ResolvedEntry:
	'''
	Where the content of rel in the version at version_path really is, by walk_folder(), backward being the vault's layout when None.
	The kind is 'file' or 'folder' (path is the real copy), 'symlink' (a user's symlink backed up as one; path is the
	link), 'referenced' (a link to the monitored file itself; path is the link), 'missing' (the version has no such
	entry, or a forward link leads nowhere), 'dangling' (a 0.54 chain leads to nothing) or 'unreadable' (a link or folder
	could not be looked at); detail says what and where for the last two.
	'''
	vault = os.path.abspath(job_vault)
	if backward is None:
		backward = read_vault_layout_for_command(vault) != 'r'
	return resolved_entry(vault, walk_folder(vault, os.path.basename(os.path.abspath(version_path)), rel, backward), monitor_path)

ChangeRow = namedtuple('ChangeRow', ['path', 'iso_time', 'event', 'source_path'])

CHANGE_LIST_ESCAPES = {'</sep/>':'<sep>', '</LF/>':'<LF>', '<sep>':'\0', '<LF>':'\n'}
CHANGE_LIST_ESCAPE_PATTERN = re.compile('|'.join(re.escape(token) for token in CHANGE_LIST_ESCAPES))

def unescape_change_list_field(text:str) -> str:
	'''
	The field as it was before TSVZ wrote it into a change list: its <sep> and <LF> stand for a delimiter and a line feed,
	and </sep/> and </LF/> for the text <sep> and <LF>. Read in one pass, so no replacement is read again, and
	trailing spaces are kept.

	Examples:
		>>> unescape_change_list_field('a</sep/>b</LF/>c<LF>d<sep>e ')
		'a<sep>b<LF>c\\nd\\x00e '
		>>> unescape_change_list_field('</LF/>')
		'<LF>'
	'''
	if '<' not in text:
		return text
	return CHANGE_LIST_ESCAPE_PATTERN.sub(lambda match: CHANGE_LIST_ESCAPES[match.group(0)], text)

def iter_change_list(path:str):
	'''Yield each ChangeRow of the change list at path (a header, then NUL separated fields to a line), reading line by line.'''
	with open(path, 'r', encoding='utf-8', errors='surrogateescape', newline='\n') as f:
		next(f, None)
		for line in f:
			line = line.rstrip('\n')
			if not line:
				continue
			fields = [unescape_change_list_field(field) for field in line.split('\0')]
			fields += [''] * (4 - len(fields))
			source = fields[3]
			# the paths as entry_row() wrote them; a list written before 0.40 holds no NAME_ESCAPE, so reads as it is
			yield ChangeRow(stored_name(fields[0]), fields[1], fields[2], None if source in ('', 'None') else stored_name(source))

# --- the commands: status here, history and restore behind the same front door ---

def get_command_args(argv:list) -> argparse.Namespace:
	'''
	Parse a command's arguments: argv[0] is the command.

	Examples:
		>>> get_command_args(['status', '--rule', 'r.tsv']).rule
		'r.tsv'
		>>> get_command_args(['status', '--json']).json, get_command_args(['status']).json
		(True, False)
		>>> get_command_args(['history', '/a/b', '--files']).files
		True
		>>> get_command_args(['restore', '/a/b', '--version', '3', '--yes']).version
		3
	'''
	common = argparse.ArgumentParser(add_help=False)
	common.add_argument('--rule', metavar='PATH', default=None, help='The rule file; by default the one the running (or last run) daemon recorded')
	common.add_argument('--state_dir', metavar='DIR', default=None, help=f'The daemon status folder, default $REVERB_STATE_DIR or {DEFAULT_STATE_DIR}')
	where = argparse.ArgumentParser(add_help=False)
	where.add_argument('path', help='A file or folder under a monitored path')
	where.add_argument('--job', metavar='NAME', default=None, help='The job, when the path is relative to its monitored path')
	parser = argparse.ArgumentParser(prog='reverberator.py', description='Look at what the daemon backs up, and restore it')
	commands = parser.add_subparsers(dest='command', required=True)
	status = commands.add_parser('status', parents=[common], help='Show the daemon and each job')
	status.add_argument('--json', action='store_true', help='Print it as one JSON object, made from the same data as the text')
	history = commands.add_parser('history', parents=[common, where], help='Show the versions that changed a path')
	history.add_argument('--files', action='store_true', help='For a folder, list each changed file')
	restore = commands.add_parser('restore', parents=[common, where], help='Copy a path back from a version')
	restore.add_argument('dest', nargs='?', default=None, help='Where to restore to')
	restore.add_argument('--version', type=int, default=None, help='The version number to restore from')
	restore.add_argument('--at', default=None, help='Restore the newest version at or before this time')
	restore.add_argument('--in-place', dest='in_place', action='store_true', help='Restore at the original path, moving what is there aside first')
	restore.add_argument('--threads', type=int, default=DEFAULT_RESTORE_THREADS, help=f'Copies to run at once (default {DEFAULT_RESTORE_THREADS})')
	restore.add_argument('--yes', action='store_true', help='Do not ask for confirmation')
	restore.add_argument('--accept', action='store_true', help='Keep the result of a folder restore that did not complete as it is: copy nothing, give its folders their metadata and end it')
	return parser.parse_args(argv)

DaemonStatus = namedtuple('DaemonStatus', ['record', 'alive', 'jobs'])

def read_json_record(path:str):
	'''The JSON object in the file at path, or None when it is unreadable or not an object.'''
	try:
		with open(path, 'r', encoding='utf-8') as f:
			record = json.load(f)
	except (OSError, ValueError):
		return None
	return record if isinstance(record, dict) else None

def read_status(state_dir:str) -> DaemonStatus:
	'''
	What the daemon published in state_dir: its record (None when missing), whether that daemon is alive (its pid runs
	with the recorded start time, so a pid another process took does not count) and each job's record by job name.
	Unreadable or malformed files read as missing. Nothing is written.
	'''
	record = read_json_record(os.path.join(state_dir, 'daemon.json'))
	if record is not None and not (isinstance(record.get('pid'), int) and isinstance(record.get('start_ticks'), int)
			and isinstance(record.get('started_at'), (int, float)) and not isinstance(record.get('pid'), bool)):
		record = None
	alive = record is not None and process_start_ticks(record['pid']) == record['start_ticks']
	jobs = {}
	try:
		names = sorted(os.listdir(state_dir))
	except OSError:
		names = []
	for name in names:
		if name.startswith('job-') and name.endswith('.json'):
			job_record = read_json_record(os.path.join(state_dir, name))
			if job_record is not None and isinstance(job_record.get('job'), str) and job_record.get('state') in JOB_STATES:
				jobs[job_record['job']] = job_record
	return DaemonStatus(record, alive, jobs)

JOB_STATES = ('starting', 'running', 'waiting', 'retrying', 'stopped')

def command_rule_path(args, status:DaemonStatus) -> str:
	'''The rule file a command reads: --rule, else the one the daemon recorded (running or not), else a CommandError.'''
	if args.rule:
		return args.rule
	if status.record is not None and status.record.get('rule_path'):
		return status.record['rule_path']
	raise CommandError('No running daemon recorded a rule file here: give the rule file with --rule PATH')

def load_command_rules(rule_path:str) -> list:
	'''The rules in the rule file for a command, read without changing anything and without printing anything.'''
	try:
		# TSVZ prints a header mismatch dump for a rule file whose header was never upgraded
		with open(os.devnull, 'w') as quiet, contextlib.redirect_stdout(quiet), contextlib.redirect_stderr(quiet):
			rules = parse_rules(rule_path, read_only=True)
	except RuleFileError as e:
		raise CommandError(str(e))
	except (OSError, ValueError) as e:
		raise CommandError(f'Cannot read rule file {rule_path}: {e}')
	if not rules:
		raise CommandError(f'Rule file {rule_path} has no jobs')
	return rules

VaultNumbers = namedtuple('VaultNumbers', ['present', 'versions', 'size', 'inodes', 'size_limit', 'inode_limit', 'keep_n'])

def rule_keep_n(rule:ReverbRule) -> int:
	'''
	How many versions a rule keeps, 0 for no limit (and for a value that is not a number).
	>>> rule_keep_n(ReverbRule('j', '/m', '/v', *[''] * 5, '5', *[''] * 3)), rule_keep_n(ReverbRule('j', '/m', '/v', *[''] * 9))
	(5, 0)
	'''
	try:
		return int(rule.keep_n_versions)
	except (TypeError, ValueError):
		return 0

def vault_numbers(rule:ReverbRule, versions:list = None) -> VaultNumbers:
	'''What a job's vault holds and what limits it: sizes summed from its versions (list_versions() unless given), limits as the backuper works them out.'''
	if versions is None:
		versions = list_versions(job_vault_path(rule))
	size_limit, inode_limit = get_backup_limits_from_str(rule.backup_size_limit, *get_path_fs_info(rule.vault_path))
	return VaultNumbers(os.path.isdir(job_vault_path(rule)), len(versions), sum(v.size for v in versions),
		sum(v.inodes for v in versions), size_limit, inode_limit, rule_keep_n(rule))

def show_size(size:int, limit:int = None) -> str:
	'''
	A byte count for people, or 'no limit' when limit is 0; below 1 KiB as a whole number.
	>>> show_size(1536), show_size(0, 0), show_size(0), show_size(512)
	('1.50 KiB', 'no limit', '0 B', '512 B')
	'''
	if limit == 0:
		return 'no limit'
	if size < 1024:
		return f'{size} B'
	return format_bytes(size, use_1024_bytes=True, to_str=True).rstrip() + 'B'

def show_count(count:int, limit:int = None) -> str:
	'''
	A count for people, or 'no limit' when limit is 0; below 1000 as a whole number.
	>>> show_count(126750), show_count(5, 0), show_count(4)
	('126.75 K', 'no limit', '4')
	'''
	if limit == 0:
		return 'no limit'
	if count < 1000:
		return str(count)
	return format_bytes(count, use_1024_bytes=False, to_str=True).strip()

def show_time(epoch:float, clock_only:bool = False) -> str:
	'''A local time for people: date and minute, or only the minute of the day.'''
	return time.strftime('%H:%M' if clock_only else '%Y-%m-%d %H:%M', time.localtime(epoch))

def log_text(text) -> str:
	'''
	text as it is safe to put in a log line, as file names and exception messages are anyone's to choose and a name with
	a line break could forge a marker line that log alerts act on: shown(), except that a line break stays one, with
	four spaces after it so that no continuation line can start with a marker.
	>>> print(log_text('a\\nreverberator job x FAILED: y\\x1b'))
	a
	    reverberator job x FAILED: y\\x1b
	>>> log_text('caf\\u00e9 \\udcff')
	'café \\\\xff'
	'''
	# each line is cut with its indent, so that a second cut of the text finds nothing to cut
	return '\n'.join(cut_line(('    ' if number else '') + shown(piece)) for number, piece in enumerate(str(text).split('\n')))

# journald splits a line longer than its LineMax (48K bytes) into records of their own, and the second could start
# with a marker: no line this program logs holds more than this many bytes, its cut notice included (16384
# four-byte characters are 64K)
LOG_LINE_LIMIT = 16384

def cut_line(line:str) -> str:
	'''
	line, or a start of whole characters that leaves room for a notice of how many bytes were left out (room for as many
	digits as the line's own byte count has), so that the result is at most LOG_LINE_LIMIT bytes of UTF-8 (a lone
	surrogate counts three) and cutting it again changes nothing.
	>>> cut_line('plain')
	'plain'
	>>> cut_line('x' * (LOG_LINE_LIMIT + 3))[-17:]
	' \u2026(25 more bytes)'
	>>> len(cut_line('x' * LOG_LINE_LIMIT))
	16384
	>>> cut_line('\u65e5' * 6000)[-20:]
	'\u65e5 \u2026(1638 more bytes)'
	>>> len(cut_line('\U0001f600' * 5000).encode())
	16381
	>>> cut_line(cut_line('x' * 20000)) == cut_line('x' * 20000)
	True
	'''
	if len(line) * 4 <= LOG_LINE_LIMIT:
		return line
	data = line.encode('utf-8', 'surrogatepass')
	if len(data) <= LOG_LINE_LIMIT:
		return line
	# the notice is at most as long as the one for all the bytes
	end = LOG_LINE_LIMIT - len(f' \u2026({len(data)} more bytes)'.encode())
	# a continuation byte at the cut belongs to a character that starts before it
	while data[end] & 0xC0 == 0x80:
		end -= 1
	return f"{data[:end].decode('utf-8', 'surrogatepass')} \u2026({len(data) - end} more bytes)"

def shown(text) -> str:
	'''
	text as it is safe to print on a terminal, as monitored names are anyone's to choose and the commands run as root:
	each control or format character (a newline, an escape...) and each line or paragraph separator as a visible
	escape, and a byte of a name that is not UTF-8 (a lone surrogate, as os.fsdecode() gives it) as that byte.
	>>> print(shown('café \\x1b[31mred\\tnext\\nline \\udcff\\u202e'), shown('plain'))
	café \\x1b[31mred\\x09next\\x0aline \\xff\\u202e plain
	'''
	text = str(text)
	if text.isprintable():
		return text
	pieces = []
	for c in text:
		category = unicodedata.category(c)
		if category[0] != 'C' and category not in ('Zl', 'Zp'):
			pieces.append(c)
			continue
		code = ord(c)
		if 0xdc80 <= code <= 0xdcff:
			# the byte os.fsdecode() could not decode
			code -= 0xdc00
		pieces.append(f'\\x{code:02x}' if code < 0x100 else f'\\u{code:04x}' if code < 0x10000 else f'\\U{code:08x}')
	return ''.join(pieces)

def record_number(record, key:str):
	'''
	The number a status record holds at key, or None when it has no record or no number there.
	>>> record_number({'a': 3, 'b': 'x'}, 'a'), record_number({'a': 3, 'b': 'x'}, 'b'), record_number(None, 'a')
	(3, None, None)
	'''
	value = record.get(key) if record is not None else None
	return value if isinstance(value, (int, float)) else None

def job_record_last_known(record, daemon_alive:bool, daemon_started) -> bool:
	'''
	Whether a job's status record (None when it has none) gives only its last known state: the daemon is not alive, or
	the record is older than this daemon run. A job with no record is unknown, not last known.
	>>> job_record_last_known({'updated': 5}, True, 4), job_record_last_known({'updated': 5}, True, 6), job_record_last_known(None, False, None)
	(False, True, False)
	'''
	if record is None:
		return False
	return not daemon_alive or (daemon_started is not None and (record_number(record, 'updated') or 0) < daemon_started)

def job_state_phrase(record, daemon_alive:bool, daemon_started) -> str:
	'''
	How a job is doing, from its status record (None when it has none): last known when the daemon is not alive or the
	record is older than this daemon run.
	>>> job_state_phrase(None, True, 0)
	'unknown'
	>>> job_state_phrase({'state': 'stopped', 'detail': 'why', 'updated': 5}, False, 0)
	'last known: stopped: why'
	'''
	if record is None:
		return 'unknown'
	state, detail = record['state'], record.get('detail') or ''
	number = lambda key: record_number(record, key) or 0
	if state == 'waiting':
		phrase = f'waiting since {show_time(number("since"), True)}: {detail}'
	elif state == 'retrying':
		phrase = f'retrying at {show_time(number("retry_at"), True)} after {int(number("failures"))} failed attempts: {detail}'
	elif state == 'stopped':
		phrase = f'stopped: {detail}'
	else:
		phrase = state
	return f'last known: {phrase}' if job_record_last_known(record, daemon_alive, daemon_started) else phrase

def daemon_view(status:DaemonStatus, rule_path:str) -> dict:
	'''
	The daemon as the status command shows it: whether it is alive, and the pid, version and start time it recorded
	(None when it left no record; a daemon that is not alive keeps those of its last run), and the rule file read.
	'''
	record = status.record or {}
	version = record.get('version')
	return {'alive': status.alive, 'pid': record.get('pid'), 'version': shown(version) if isinstance(version, str) else version,
		'started_at': record.get('started_at'), 'rule_path': shown(rule_path)}

def job_view(rule:ReverbRule, record, status:DaemonStatus, rule_path:str) -> dict:
	'''
	One job as the status command shows it, from its status record (None when it has none) and its vault: its state
	(unknown with no record), the phrase status prints for it (job_state_phrase()) and whether that is only the last
	known state, the record's detail, failures, retry_at and since; the number and time of the newest kept version
	(last_backup, the time the version folder is named with) and of the oldest one, None when there is none; how many
	versions are kept and the limit (keep, 0 for none); and the vault: its path, whether it is mounted, its size and
	inodes with their limits (0 for none, None where status prints no vault line), or the error that kept it from
	being read (mounted and versions are then None). A job whose name cleans up to nothing is stopped from the rule
	file alone, whether or not the daemon runs, and has no vault folder (vault None). Texts are escaped as shown()
	prints them, as they can quote monitored names.
	'''
	view = {'job': shown(raw_job_name(rule)), 'state': 'unknown', 'phrase': '', 'last_known': False, 'detail': '', 'failures': 0,
		'retry_at': None, 'since': None, 'last_backup': None, 'last_version': None, 'oldest_backup': None, 'oldest_version': None,
		'versions': 0, 'keep': rule_keep_n(rule), 'vault': None}
	if not rule.job_name:
		reason = nameless_reason(rule_path)
		view.update(state='stopped', phrase=shown(f'stopped: {reason}'), detail=shown(reason))
		return view
	started = status.record['started_at'] if status.record is not None else None
	view.update(phrase=shown(job_state_phrase(record, status.alive, started)), last_known=job_record_last_known(record, status.alive, started))
	if record is not None:
		view.update(state=record['state'], detail=shown(record.get('detail') or ''), failures=int(record_number(record, 'failures') or 0),
			retry_at=record_number(record, 'retry_at'), since=record_number(record, 'since'))
	vault = view['vault'] = {'path': shown(rule.vault_path), 'mounted': None, 'error': None, 'size': None, 'size_limit': None,
		'inodes': None, 'inode_limit': None}
	try:
		versions = list_versions(job_vault_path(rule))
		numbers = vault_numbers(rule, versions)
		mounted = os.path.isdir(rule.vault_path) and bool(os.listdir(rule.vault_path))
	except OSError as e:
		# a stale mount or a permission error on one vault must not stop the others showing
		vault['error'] = shown(e)
		view['versions'] = None
		return view
	vault['mounted'] = mounted
	view['versions'] = len(versions)
	if versions:
		newest, oldest = versions[-1], versions[0]
		view.update(last_backup=newest.timestamp, last_version=newest.number, oldest_backup=oldest.timestamp, oldest_version=oldest.number)
	if mounted and numbers.present:
		vault.update(size=numbers.size, size_limit=numbers.size_limit, inodes=numbers.inodes, inode_limit=numbers.inode_limit)
	return view

def status_view(status:DaemonStatus, rules:list, rule_path:str) -> dict:
	'''
	What the status command shows, which its text (status_text()) and --json are both made from: the daemon
	(daemon_view()) and each job in the rule file's order (job_view()).
	'''
	return {'daemon': daemon_view(status, rule_path),
		'jobs': [job_view(rule, status.jobs.get(rule.job_name) if rule.job_name else None, status, rule_path) for rule in rules]}

def format_job_status(view:dict, width:int) -> list:
	'''The lines for one job of status_view(), the name first and the rest indented under it.'''
	indent = ' ' * (width + 2)
	lines = [f'{view["job"]:<{width}}  {view["phrase"]}']
	vault = view['vault']
	if vault is None:
		return lines
	if vault['error'] is not None:
		return lines + [f'{indent}vault not readable: {vault["path"]}: {vault["error"]}']
	if view['last_version'] is not None:
		keep = f'limit {view["keep"]}' if view['keep'] else 'no limit'
		lines.append(f'{indent}last backup {show_time(view["last_backup"])} (V{view["last_version"]})')
		lines.append(f'{indent}{view["versions"]} versions ({keep}), oldest V{view["oldest_version"]} {show_time(view["oldest_backup"])}')
	else:
		lines.append(f'{indent}no versions yet')
	if not vault['mounted']:
		lines.append(f'{indent}vault not mounted: {vault["path"]}')
	elif vault['size'] is not None:
		size_limit = 'no limit' if vault['size_limit'] == 0 else f'limit {show_size(vault["size_limit"])}'
		inode_limit = 'no limit' if vault['inode_limit'] == 0 else f'limit {show_count(vault["inode_limit"])}'
		lines.append(f'{indent}vault {show_size(vault["size"])} / {size_limit}, {show_count(vault["inodes"])} inodes / {inode_limit}')
	return lines

def status_text(view:dict) -> str:
	'''The status command's text for a status_view(): the daemon, then each job in the rule file.'''
	daemon = view['daemon']
	if daemon['started_at'] is None:
		header = 'reverberator is not running'
	elif daemon['alive']:
		version = '?' if daemon['version'] is None else daemon['version']
		header = f'reverberator {version}, running since {show_time(daemon["started_at"])} (pid {daemon["pid"]}), rules {daemon["rule_path"]}'
	else:
		header = f'reverberator is not running (last started {show_time(daemon["started_at"])})'
	width = max(len(job['job']) for job in view['jobs'])
	lines = [header, '']
	for job in view['jobs']:
		lines += format_job_status(job, width)
	# the view's texts are escaped already; this keeps any line that is not
	return '\n'.join(shown(line) for line in lines)

def status_command(args) -> int:
	'''
	Print the daemon's and each job's state: as text, or with --json as one JSON object on one line, both made from
	status_view() so that they cannot disagree. Exits 0 whatever it finds.
	'''
	status = read_status(state_dir_path(args.state_dir))
	rule_path = command_rule_path(args, status)
	view = status_view(status, load_command_rules(rule_path), rule_path)
	print(json.dumps(view) if args.json else status_text(view))
	return 0

HistoryRow = namedtuple('HistoryRow', ['version', 'event', 'size', 'source', 'counts', 'files'])

# what a change list row can record, as a folder's history counts them
CHANGE_EVENTS = ('create', 'modify', 'attrib', 'move', 'delete')

PathChanges = namedtuple('PathChanges', ['row', 'moved_from', 'moved_to', 'counts', 'files', 'recopied'])

def follow_moves(name:str, moves:list) -> 'str | None':
	'''
	Where name goes by moves, a list of (from, to): the first row whose from is name itself takes it to its to, then each later row
	whose from is where it is now, or a folder (ending with '/') holding it, takes it on. None when it ends where it began.
	A batch's collapse keeps a chain of moves as one row, standing at its last move's place with the source its first move left,
	so name's own row is taken first wherever it stands. A row whose from is the place the last row left the entry is not a step
	of it: the collapse would have merged such a pair, so it is the other half of a swap or rotation, and is passed over.

	Examples:
		>>> follow_moves('/m/b/f/x', [('/m/b/f/', '/m/h/'), ('/m/h/x', '/m/b/b')])
		'/m/b/b'
		>>> follow_moves('/m/q', [('/m/q', '/m/p'), ('/m/p', '/m/q')])
		'/m/p'
		>>> follow_moves('/m/q', [('/m/z', '/m/p')]) is None
		True
		>>> follow_moves('/m/a', [('/m/c', '/m/a'), ('/m/b', '/m/c'), ('/m/a', '/m/b')])
		'/m/b'
		>>> follow_moves('/m/d/x', [('/m/d/', '/m/e/'), ('/m/d/x', '/m/e/y')])
		'/m/e/y'
	'''
	current, last, start = name, None, 0
	for index, (source, destination) in enumerate(moves):
		if source.rstrip('/') == name:
			current = last = destination.rstrip('/')
			start = index + 1
			break
	for source, destination in moves[start:]:
		plain = source.rstrip('/')
		if plain == last:
			continue
		if plain == current:
			current = last = destination.rstrip('/')
		elif source.endswith('/') and current.startswith(source):
			current = destination.rstrip('/') + '/' + current[len(source):]
			last = destination.rstrip('/')
	return None if current == name else current

def path_changes(change_list:str, path:str, folder:bool = False, list_files:bool = True) -> PathChanges:
	'''
	What the change list at change_list says about path, an absolute monitored path, read once as it streams in: the
	path's own row (None when it has none); where a move of it, or of a folder above it, took it from (moved_from) or
	to (moved_to), else None; and for a folder, how many rows lie below it by event (counts) and each one's
	(event, path below the folder) in the list's order, folders keeping their trailing '/' (files; None unless
	list_files). The folder's own row is not counted below it; a move out of the folder counts as a delete, listed as
	('moved_away', the path it left). A file the version copied again from the vault is no change: its recopy row is
	neither the path's row nor counted, and only sets recopied.

	The move rows are kept in the list's order. The batch's collapse writes a chain of moves as one row, at its last move's
	place and with the source its first move left, so the order is not that of the moves, and the name a row gives is not
	always one a version held. follow_moves() reads them: moved_from undoes the rows newest first and moved_to applies them
	oldest first, each taking the path's own row before the others. A move back to the same name reads none, and a delete of
	the path ends what moved_to follows, as does a delete of a folder above it unless a row moved the path, or a folder holding it,
	out of that folder: a folder moved after that does not take the path along.
	'''
	own = path.rstrip('/')
	prefix = own + '/'
	row_found = None
	# (where it went to, where it came from) of each move row
	move_rows = []
	deleted_at = above_at = above = None
	counts = dict.fromkeys(CHANGE_EVENTS, 0) if folder else None
	files = [] if folder and list_files else None
	recopied = False
	for row in iter_change_list(change_list):
		its_own = row.path.rstrip('/') == own
		if row.event == 'recopy':
			recopied = recopied or its_own
			continue
		if row.event == 'delete' and deleted_at is None and its_own:
			deleted_at = len(move_rows)
		elif row.event == 'delete' and above_at is None and row.path.endswith('/') and prefix.startswith(row.path):
			# a folder above the path is gone, and one row stands for it: a file in it has no row of its own
			above_at = len(move_rows)
			above = row.path
		if its_own:
			row_found = row
		elif folder and row.path.startswith(prefix) and row.event in counts:
			counts[row.event] += 1
			if files is not None:
				files.append((row.event, row.path[len(prefix):]))
		elif folder and row.event == 'move' and row.source_path and row.source_path.startswith(prefix) and row.source_path != prefix:
			# moved out of the folder: gone from it
			counts['delete'] += 1
			if files is not None:
				files.append(('moved_away', row.source_path[len(prefix):]))
		if row.event == 'move' and row.source_path:
			move_rows.append((row.path, row.source_path))
	# the folder's delete ends what moved_to follows only when no row moved the path out of it first: a row whose source is the path, or
	# a folder holding it inside the deleted folder, has the path gone from there before the delete, and a later move of its destination
	# takes it along
	if deleted_at is None and above_at is not None and not any(source.startswith(above) and prefix.startswith(source.rstrip('/') + '/') for _, source in move_rows):
		deleted_at = above_at
	moved_from = follow_moves(own, move_rows[::-1])
	moved_to = follow_moves(own, [(source, path) for path, source in move_rows[:deleted_at]])
	return PathChanges(row_found, moved_from, moved_to, counts, files, recopied)

def listed_path_changes(job_vault:str, version:KeptVersion, path:str, folder:bool, list_files:bool, reading:VaultReading) -> PathChanges:
	'''
	path_changes() of version's change list. A commit renames the list of the version before it, so a list gone is looked for
	again by its version's name; gone with a batch running, it is looked for once that ended. Gone for good raises FileNotFoundError.
	'''
	while True:
		try:
			return path_changes(version.change_list, path, folder, list_files)
		except FileNotFoundError:
			fresh = next((kept for kept in list_versions(job_vault) if kept.name == version.name), None)
			if fresh is not None and fresh.change_list != version.change_list:
				version = fresh
			elif not wait_for_backup(reading.job, reading.state_dir):
				raise

def same_landing(first:Walked, second:Walked) -> bool:
	'''
	Whether two versions hold one entry at a path, as their walks say (plan S8): the walks land on one inode. A forward link lands
	there by construction, and a migrated version, a record by hard link or a 0.54 chain link by sharing the inode.
	'''
	return first.st is not None and second.st is not None and same_inode(first.st, second.st)

def held_event(changes:PathChanges, walked:Walked, held_before:bool) -> tuple:
	'''
	(event, source) for a version that holds a path and changed it: its change list row's event when that fits a path
	the version holds; else a move when a move took the entry there; else a creation when the version below lacked it, or
	'changed'. A link that leads nowhere or cannot be read is 'changed' unless its row says more.
	'''
	row = changes.row
	if row is not None and row.event in ('create', 'modify', 'attrib', 'move'):
		return row.event, changes.moved_from if row.event == 'move' else None
	if walked.kind in ('dangling', 'unreadable'):
		return 'changed', None
	if changes.moved_from is not None:
		return 'move', changes.moved_from
	return ('changed' if held_before else 'create'), None

def path_history(job_vault:str, versions:list, monitor_path:str, rel:str, folder:bool, list_files:bool = True, reading:VaultReading = None):
	'''
	Yield the HistoryRows of file_history() or folder_history(), newest first, each as it is found: the walks tell when the
	path changed, the change lists what. Each version is walked once, checked against a running batch (read_walked()), as
	reading says (the vault's layout and no job when None), and a version's change list is read only when that version or
	the one below it holds the path. A folder's list is read even when its walk lands where the one below does: an attribute
	change under Only Sync Attributes is recorded nowhere else.
	'''
	path = os.path.join(monitor_path, rel) if rel else monitor_path
	if not versions:
		return
	if reading is None:
		reading = vault_reading(job_vault)
	below = read_walked(job_vault, versions[-1].number, rel, reading)
	for index in range(len(versions) - 1, -1, -1):
		version = versions[index]
		# walking down, the entry of the version below is the next one's own
		walked = below
		held = walked.kind != 'missing'
		size = walked.st.st_size if walked.kind == 'file' and not folder else None
		if not index:
			# not a change: what it changed from is no longer kept, so its change list is not read
			if held:
				yield HistoryRow(version, 'oldest', size, None, dict.fromkeys(CHANGE_EVENTS, 0) if folder else None,
					[] if folder and list_files else None)
			continue
		below = read_walked(job_vault, versions[index - 1].number, rel, reading)
		held_before = below.kind != 'missing'
		if not held and not held_before:
			continue
		changes = listed_path_changes(job_vault, version, path, folder, list_files, reading)
		if held:
			# a file is unchanged when it is the entry the version below holds, or a copy of it made again from the vault
			changed = (not held_before or changes.row is not None or (folder and any(changes.counts.values()))
				or (not folder and not same_landing(walked, below) and not changes.recopied))
			if changed:
				event, source = held_event(changes, walked, held_before)
				yield HistoryRow(version, event, size, source, changes.counts, changes.files)
		else:
			event = 'delete' if changes.moved_to is None else 'moved_away'
			yield HistoryRow(version, event, None, changes.moved_to, changes.counts, changes.files)

def path_kind(job_vault:str, versions:list, rel:str, reading:VaultReading = None) -> str:
	'''
	Whether rel is a 'folder' or a 'file' (anything else held for it too, such as a symlink) in the newest version that
	holds it, None when no kept version does. The monitored path itself is a folder. reading: as path_history() has it.
	'''
	if not rel:
		return 'folder'
	if reading is None:
		reading = vault_reading(job_vault)
	found = None
	for version in reversed(versions):
		kind = read_walked(job_vault, version.number, rel, reading).kind
		if kind == 'folder':
			return 'folder'
		if kind == 'unreadable':
			# held, but an older version may still tell what it is
			found = 'file'
		elif kind != 'missing':
			return 'file'
	return found

def file_history(job_vault:str, versions:list, monitor_path:str, rel:str, reading:VaultReading = None) -> list:
	'''
	The HistoryRows of a file (or symlink) at rel, newest first, from the kept versions (oldest first, as list_versions()
	gives them). A version is listed when it holds another entry than the version below (same_landing(); a change list's move
	says it came from another path), when it lacks the entry the version below held (delete, or moved_away when
	its change list moved the path, or a folder above it, elsewhere), or when its change list has a row for the path
	(such as an attribute change, which the walks do not show); the row gives the event when it has one.
	The oldest kept version is listed as 'oldest' when it holds the entry. A change list is read once, streamed, and only when the version or the one below holds the entry.
	'''
	return list(path_history(job_vault, versions, monitor_path, rel, folder=False, reading=reading))

def folder_history(job_vault:str, versions:list, monitor_path:str, rel:str, list_files:bool = True, reading:VaultReading = None) -> list:
	'''
	The HistoryRows of the folder at rel ('' for the monitored path), newest first: a version is listed when its change
	list has rows below the folder (counted by event, and each with its path below the folder in files unless
	list_files is False), or a row for the folder itself, or when the folder appears or goes in it (as its own row or a
	move of a folder above it says, else create or delete); the oldest kept version holding it is listed as 'oldest'.
	'''
	return list(path_history(job_vault, versions, monitor_path, rel, folder=True, list_files=list_files, reading=reading))

HISTORY_LABELS = {'create': 'created', 'modify': 'modified', 'attrib': 'attributes changed', 'delete': 'deleted',
	'changed': 'changed', 'oldest': 'oldest kept copy'}

def history_label(row:HistoryRow) -> str:
	'''
	What happened to the path in a row's version, for people.
	>>> version = KeptVersion(1, '/v/V1', 'V1', 0.0, 0, 0, '/v/V1.nsv')
	>>> [history_label(HistoryRow(version, event, None, source, None, None)) for event, source in (
	...     ('modify', None), ('move', '/m/a'), ('moved_away', '/m/b'), ('oldest', None))]
	['modified', 'moved from /m/a', 'moved to /m/b', 'oldest kept copy']
	'''
	if row.event == 'move':
		return f'moved from {row.source}' if row.source else 'moved'
	if row.event == 'moved_away':
		return f'moved to {row.source}'
	return HISTORY_LABELS.get(row.event, row.event)

def counts_phrase(counts:dict) -> str:
	'''
	What changed under a folder in a version, for people.
	>>> counts_phrase({'create': 2, 'modify': 0, 'attrib': 1, 'move': 0, 'delete': 3})
	'2 created, 0 modified, 3 deleted, 1 attributes changed'
	'''
	phrase = f'{counts["create"]} created, {counts["modify"]} modified, {counts["delete"]} deleted'
	if counts['move']:
		phrase += f', {counts["move"]} moved'
	if counts['attrib']:
		phrase += f', {counts["attrib"]} attributes changed'
	return phrase

def format_history_row(row:HistoryRow, kind:str) -> str:
	'''
	A version's line in a history: its number and time, then for a file what happened and the size of the copy, for a
	folder the counts of what changed under it, after what happened to the folder itself if anything did.
	'''
	line = f'V{row.version.number}  {show_time(row.version.timestamp)}  '
	if kind != 'folder':
		line += history_label(row) + ('' if row.size is None else f'  {show_size(row.size)}')
	elif row.event == 'changed':
		line += counts_phrase(row.counts)
	else:
		line += history_label(row) + (f'; {counts_phrase(row.counts)}' if any(row.counts.values()) else '')
	# a moved-from or moved-to path is a monitored name
	return shown(line)

def history_lines(rule:ReverbRule, job_vault:str, rows, kind:str, show_files:bool):
	'''Yield the history command's lines: the job and its vault, then a line per row (any iterable), a folder's changed paths under each when show_files.'''
	yield shown(f'job {rule.job_name}, vault {job_vault}')
	for row in rows:
		yield format_history_row(row, kind)
		if show_files and row.files:
			for event, rel in row.files:
				yield shown(f'    {event} {rel}')

def format_history(rule:ReverbRule, job_vault:str, rows:list, kind:str, show_files:bool) -> str:
	'''The history command's text: history_lines() joined.'''
	return '\n'.join(history_lines(rule, job_vault, rows, kind, show_files))

def never_backed_up(rule:ReverbRule, rule_path:str, rel:str, typed_folder:bool = False) -> str:
	'''
	Say the path at rel was never backed up, naming the pattern that skips it when the job's skip list reads and has one.
	A folder is what the live tree says, or what the path was typed as (typed_folder: it ended with a slash), as a
	folder skipped and since removed has no live tree; no kept version holds the path, so none can tell.
	'''
	path = os.path.join(rule.mon_path, rel) if rel else rule.mon_path
	skip_list_path = resolve_skip_list_path(rule.skip_list_file, rule_path)
	pattern = None
	if skip_list_path is not None:
		try:
			skip_list = SkipList.load(rule.mon_path, skip_list_path)
		except (OSError, ValueError):
			skip_list = None
		if skip_list is not None:
			pattern = skip_list.deciding_pattern(rel, typed_folder or (os.path.isdir(path) and not os.path.islink(path)))
	message = f'{path} was never backed up'
	return shown(message if pattern is None else f'{message}; it matches the skip pattern {pattern}')

# what each lock does, for the error of a command that cannot take it
COMMAND_LOCK_PURPOSE = {'backup': 'lets a backup that waits for a restore go first', 'history': 'keeps its versions from being pruned while they are read',
	'restore': 'keeps the vault unchanged while a restore copies'}

@contextlib.contextmanager
def command_lock(job_name:str, kind:str, state_dir:str = None):
	'''Hold job_name's lock of kind (JobLock) for a command; a lock it cannot take is a CommandError, not a traceback.'''
	lock = JobLock(job_name, kind, state_dir)
	try:
		lock.__enter__()
	except OSError as e:
		raise CommandError(f'Cannot take the {kind} lock of job {job_name}, which {COMMAND_LOCK_PURPOSE[kind]}: {e}', EXIT_COMMAND_FAILED)
	try:
		yield lock
	finally:
		lock.__exit__(None, None, None)

@contextlib.contextmanager
def command_restore_locks(job_name:str, state_dir:str = None):
	'''
	Hold job_name's restore lock for a restore's copy, so the daemon backs the job up only once it ends: taken once a
	running backup has ended, through the backup lock, which a waiting backup holds, so a restore starting while one waits
	waits for it too. The backup lock is let go once the restore lock is held.
	'''
	with contextlib.ExitStack() as held:
		with command_lock(job_name, 'backup', state_dir):
			held.enter_context(command_lock(job_name, 'restore', state_dir))
		yield

def require_job_vault(job_vault:str):
	'''
	A CommandError unless job_vault is a folder: a disk not mounted leaves an empty mount point, which is no reason to say
	nothing was backed up. Any other error looking at it is raised as it is.
	'''
	try:
		there = stat.S_ISDIR(os.stat(job_vault).st_mode)
	except (FileNotFoundError, NotADirectoryError):
		there = False
	if not there:
		raise CommandError(f'The vault {job_vault} is not there (is its disk mounted?)', EXIT_COMMAND_FAILED)

def vault_pool_warning(job_vault:str) -> bool:
	'''
	Warn on stderr when a disk of the mergerfs pool job_vault is on is missing (or the pool cannot be read, or FSTAB_PATH, which
	can name a disk under a branch, cannot), as what is
	shown of the vault may be incomplete, and say whether it did. Nothing is printed for a vault off any pool, or on a
	whole one.
	'''
	problem = pool_problem(job_vault)
	if problem is None:
		return False
	print(shown(f'Warning: {problem}: {job_vault} may be incomplete'), file=sys.stderr)
	return True

def history_command(args) -> int:
	'''Print the versions in which a file or folder changed, newest first. Exits 0 once shown, a path never backed up too, 1 when a disk of the vault's pool is missing, or when FSTAB_PATH cannot be read, as a disk it names under a branch cannot then be told (warned on stderr).'''
	rule_path = command_rule_path(args, read_status(state_dir_path(args.state_dir)))
	rule, rel = find_job(load_command_rules(rule_path), args.path, args.job)
	job_vault = job_vault_path(rule)
	# taken before the versions are listed, so the list is the one left by a removal of the oldest version under way. it
	# only postpones pruning: backups go on
	output_closed = False
	with command_lock(rule.job_name, 'history', args.state_dir):
		warned = vault_pool_warning(job_vault)
		try:
			require_job_vault(job_vault)
			versions = versions_of_a_batch(job_vault, rule.job_name, args.state_dir)
			# the layout, read once for the whole command, waiting while the daemon writes the manifest
			reading = vault_reading(job_vault, rule.job_name, args.state_dir)
			kind = path_kind(job_vault, versions, rel, reading) if versions else None
			if kind is not None:
				# each row is printed as it is found, so a job's whole history is never held; the lock is held all the while,
				# so pruning waits for the output to be read (in a pager, say)
				rows = path_history(job_vault, versions, rule.mon_path, rel, folder=kind == 'folder', list_files=args.files and kind == 'folder', reading=reading)
				lines = history_lines(rule, job_vault, rows, kind, args.files)
				# an OSError from the next line is the vault's; one from writing it is the reader's going away
				for line in lines:
					try:
						print(line)
					except OSError:
						output_closed = True
						break
				try:
					sys.stdout.flush()
				except OSError:
					output_closed = True
		except OSError as e:
			raise CommandError(f'The vault {job_vault} cannot be read: {e}', EXIT_COMMAND_FAILED)
	if output_closed:
		# nobody is reading: stop without a message, and without Python's error for the buffered text at exit
		try:
			os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
		except (OSError, ValueError, AttributeError):
			pass
		return EXIT_COMMAND_FAILED
	if kind is None:
		# the header alone, then why there is nothing to show
		print(format_history(rule, job_vault, [], 'file', False) + '\n' + never_backed_up(rule, rule_path, rel, args.path.endswith('/')))
	return EXIT_COMMAND_FAILED if warned else 0

# --- restore: a file, a folder or a whole job copied out of a kept version ---

# the times --at reads besides a version folder's own, all in local time
AT_TIME_FORMATS = ('%Y-%m-%d', '%Y-%m-%d %H:%M', '%Y-%m-%d %H:%M:%S', '%Y-%m-%dT%H:%M', '%Y-%m-%dT%H:%M:%S')
# a folder restore marks its target as its own unfinished output with this file at the top of it, until it is complete
RESTORE_MARKER_NAME = '.reverberator-restore'
# the names partial_copy_path() gives, which a restore killed outright leaves behind
PARTIAL_COPY_NAME = re.compile(r'\.[0-9a-f]{32}' + re.escape(PARTIAL_COPY_SUFFIX))

def parse_at_time(text:str) -> float:
	'''
	The time --at names, as an epoch: YYYY-MM-DD, YYYY-MM-DD HH:MM or YYYY-MM-DD HH:MM:SS (a T in place of the space too)
	in local time, or a version folder's time with its offset. Anything else is a CommandError.
	>>> parse_at_time('2021-01-01_00-00-00_-0800')
	1609488000.0
	'''
	text = text.strip()
	for time_format in (VAULT_TIMESTAMP_FORMAT,) + AT_TIME_FORMATS:
		try:
			# a time without an offset is a naive one, which timestamp() takes as local
			return datetime.datetime.strptime(text, time_format).timestamp()
		except ValueError:
			continue
	raise CommandError(f"Cannot read the time {text}: give YYYY-MM-DD, YYYY-MM-DD HH:MM or YYYY-MM-DD HH:MM:SS in local time, or a version folder's time such as 2021-01-01_00-00-00_-0800")

def version_ranges(numbers) -> str:
	'''
	Version numbers for people, each run of them as a range.
	>>> version_ranges([0, 1, 2, 5, 7, 8]), version_ranges([])
	('V0-V2, V5, V7-V8', 'none')
	'''
	runs = []
	for number in numbers:
		if runs and number == runs[-1][1] + 1:
			runs[-1][1] = number
		else:
			runs.append([number, number])
	return ', '.join(f'V{first}' if first == last else f'V{first}-V{last}' for first, last in runs) or 'none'

def restore_candidates(job_vault:str, versions:list, monitor_path:str, rel:str, kind:str, reading:VaultReading = None) -> list:
	'''The HistoryRows of the versions that hold rel, a 'file' or a 'folder' as kind says, and differ: newest first, as history lists them.'''
	if kind == 'folder':
		# the picker shows no paths, and a whole job's would all be held at once
		rows = folder_history(job_vault, versions, monitor_path, rel, list_files=False, reading=reading)
	else:
		rows = file_history(job_vault, versions, monitor_path, rel, reading)
	return [row for row in rows if row.event not in ('delete', 'moved_away')]

def choose_version(candidates:list, versions:list, holds, version:int = None, at:str = None, stdin = None, stderr = None) -> KeptVersion:
	'''
	The kept version (of versions, oldest first) to restore from, holds(KeptVersion) saying whether a version holds the
	path: number version; else the newest from at or before the time at; else the only one of candidates (as
	restore_candidates() gives them), named on stderr; else the one the user picks from a numbered list of them, asked
	on stdin, which must be a terminal. The list and the question go to stderr, which stays on the terminal when the
	restore's own output is redirected. A version not kept or not holding the path, no version at or before at and no
	terminal to ask on are CommandErrors; a pick cancelled with q (or the end of stdin) is one with EXIT_COMMAND_FAILED.
	stdin and stderr are sys.stdin and sys.stderr unless given.
	'''
	stdin = sys.stdin if stdin is None else stdin
	stderr = sys.stderr if stderr is None else stderr
	holding = lambda: version_ranges(kept.number for kept in versions if holds(kept))
	if version is not None and at is not None:
		raise CommandError('Give --version or --at, not both')
	if version is not None:
		chosen = next((kept for kept in versions if kept.number == version), None)
		if chosen is None:
			raise CommandError(f'V{version} is not kept; the kept versions are {version_ranges(kept.number for kept in versions)}')
		if not holds(chosen):
			raise CommandError(f'V{version} does not hold that path; the kept versions holding it are {holding()}')
		return chosen
	if at is not None:
		limit = parse_at_time(at)
		for kept in reversed(versions):
			if kept.timestamp <= limit and holds(kept):
				return kept
		raise CommandError(f'No kept version holding that path is from {at} or before; the kept versions holding it are {holding()}')
	if stdin is None or not stdin.isatty():
		raise CommandError('Choose the version to restore with --version N or --at TIME (the history command lists them): there is no terminal to ask on')
	if not candidates:
		raise CommandError('No kept version holds that path')
	# a folder's rows count what changed under it
	kind = 'file' if candidates[0].counts is None else 'folder'
	if len(candidates) == 1:
		print(f'Restoring the one version that differs: {format_history_row(candidates[0], kind)}', file=stderr)
		return candidates[0].version
	width = len(str(len(candidates)))
	print('The versions that differ, newest first:', file=stderr)
	for number, row in enumerate(candidates, 1):
		print(f'  {number:>{width}}  {format_history_row(row, kind)}', file=stderr)
	while True:
		print(f'Restore which version? [1-{len(candidates)}, q to cancel] ', end='', file=stderr, flush=True)
		answer = stdin.readline()
		# nothing at all is the end of stdin, unlike an empty line
		if not answer or answer.strip().lower() == 'q':
			raise CommandError('Cancelled', EXIT_COMMAND_FAILED)
		try:
			number = int(answer.strip())
		except ValueError:
			number = 0
		if 1 <= number <= len(candidates):
			return candidates[number - 1].version
		print(f'Enter a number from 1 to {len(candidates)}, or q to cancel', file=stderr)

def unfinished_note(target:str) -> str:
	'''What a folder restore that did not complete leaves at target until it is run again, with or without --accept.'''
	owner = 'root' if os.geteuid() == 0 else f'uid {os.geteuid()}'
	return f'Until then {target} stays private (mode 0700) and its folders stay owned by {owner}, without their own modes and times'

def recopy_way_out(target:str, made:bool) -> str:
	'''
	The way out of a recopy that keeps failing, as a failure a run again may fix can never finish while its cause stays:
	fix the cause and run again, or start afresh. Only a target a restore made (made, as its marker records) is told to be
	removed; one it did not make (restoring into an existing folder, a job's root) is never to be, and a new folder is the
	way instead.
	'''
	fresh = f'remove {target} and restore it fresh' if made else 'restore into a new folder instead'
	return f'If that keeps failing, fix the cause and run it again, or {fresh}.'

class RestoreReport:
	'''
	What a restore did: the entries it restored and their bytes, the entries it kept as an earlier run had restored them,
	and failures and warnings as (path below the monitored path, reason). Each is written to stderr by fail() and warn()
	as it happens, and counted; only the first RESTORE_SUMMARY_LINES of each are kept, for the summary, as a restore of
	a damaged vault can have hundreds of thousands. restore_entry() fills in the version, the path and the target it
	restores, the marker of a folder target while it is there, and whether it left a folder target private as not
	everything was restored.
	'''
	def __init__(self, vault_incomplete:bool = False):
		# whether a disk of the vault's pool is missing, or FSTAB_PATH cannot be read (vault_pool_warning()), so the walk of the vault may not
		# meet what it holds
		self.vault_incomplete = vault_incomplete
		self.version = None
		self.rel = ''
		self.target = None
		# whether a restore made the target (this run, or the run whose marker this picked up), which a recopy that keeps failing
		# may be started afresh from by removing it
		self.made = False
		self.marker = None
		self.restored = 0
		self.kept = 0
		self.bytes = 0
		self.failures = []
		self.failed = 0
		# of those, the ones no run again can fix, which hold no folder target private for one
		self.final = 0
		self.warnings = []
		self.warned = 0
		# the entries (rels, in the order they came) kept or restored without all of their metadata, as far as a marker records
		self.unset = {}
		self.left_private = False
		# the "unsynced" and the "recopy" of the marker this run leaves now (restore_entry(), accept_restore())
		self.record = (False, None)
		# set when a recopy was kept because a disk of the vault's pool was missing (restore_entry())
		self.held_for_vault = False
		# a pool's branches, and the folders on them, the user could not open to sync them, each warned of once
		self.unsynced_folders = set()
		# set once the folders began to be given their owners, which a stop leaves half done
		self.handing_over = False
		# set once the target itself began to be given its owner: nothing is written by its path after that
		self.target_handing_over = False
		# set once a sync found the target's folder on another filesystem than the claim's (sync_restore()): the marker is the claim's alone from
		# then on, as a write by the folder's path would put one on the filesystem now at that path
		self.moved = False
		# with --accept: kept as it was, and how many folders it handed to their owners
		self.accepted = False
		self.handed_over = 0
		# the first line comes a period after the start, so a quick restore writes none
		self.progress_at = time.monotonic()
		self.progress_width = 0
		# set once a write of the progress fails (a closed pipe, a hung-up terminal): it is not tried again
		self.progress_failed = False

	@property
	def recopy(self) -> 'str | None':
		'''Why the marker this run leaves says a run again copies everything again (RESTORE_RECOPY_REASONS: 'cut' while its copies are not known to be on disk), or None.'''
		unsynced, recopy = self.record
		return recopy or ('cut' if unsynced else None)

	def note(self, word:str, rel:str, reason:str) -> None:
		'''Write the line "word rel: reason" on stderr now (say()).'''
		self.say(f'{word} {rel or "."}: {reason}')

	def say(self, line:str) -> None:
		'''Write line on stderr now, starting a line of its own where a progress line is being rewritten.'''
		try:
			if self.progress_width and sys.stderr.isatty():
				sys.stderr.write('\r' + ' ' * self.progress_width + '\r')
			sys.stderr.write(shown(line) + '\n')
			sys.stderr.flush()
		except (OSError, ValueError):
			# nowhere to write it: the summary has the first of the failures and warnings
			pass

	def fail(self, rel:str, reason:str, rerun:bool = True, error:OSError = None) -> None:
		'''
		Record that rel was not restored, and say so now. rerun False: a run again cannot fix it. error, the OSError that
		failed a step of restoring rel when one did, says so too when it is ENAMETOOLONG, the target's filesystem refusing a
		path as too long (its folder, the rename of its copy into place, a look at it): the same path is refused again.
		(cp's own refusal comes as a line, copy_path_too_long().)
		'''
		if error is not None and error.errno == errno.ENAMETOOLONG:
			rerun = False
		self.failed += 1
		if not rerun:
			self.final += 1
		if len(self.failures) < RESTORE_SUMMARY_LINES:
			self.failures.append((rel, reason))
		self.note('FAILED', rel, reason)

	def warn(self, rel:str, reason:str) -> None:
		'''Record a warning about rel, and say so now.'''
		self.warned += 1
		if len(self.warnings) < RESTORE_SUMMARY_LINES:
			self.warnings.append((rel, reason))
		self.note('WARNING', rel, reason)

	def cannot_sync(self, rel:str, folder:str, error:OSError) -> None:
		'''Warn, once per restore, that folder, a pool's branch or the restore's folder on one, could not be opened to sync it.'''
		if folder not in self.unsynced_folders:
			self.unsynced_folders.add(folder)
			self.warn(rel, f'could not sync {folder}: {error}; what was restored there is not known to be on disk')

	def note_unset(self, rel:str) -> None:
		'''Remember rel as an entry without all of its metadata, for the marker, up to RESTORE_MARKER_UNSET_LIMIT of them.'''
		if len(self.unset) < RESTORE_MARKER_UNSET_LIMIT:
			self.unset[rel] = None

	def entry_rel(self, path:str) -> str:
		'''The path below the monitored path that path, in the target, restores.'''
		below = os.path.relpath(path, self.target)
		if below == '.':
			return self.rel
		return os.path.join(self.rel, below) if self.rel else below

	def progress(self, stream, done:bool = False):
		'''
		Write the progress line on stream: rewritten in place on a terminal, at most every RESTORE_PROGRESS_TERMINAL_SECONDS,
		and a line every RESTORE_PROGRESS_LINE_SECONDS anywhere else. done ends a terminal's line once the restore is over.
		'''
		if self.progress_failed:
			return
		terminal = stream.isatty()
		if done and not (terminal and self.progress_width):
			return
		now = time.monotonic()
		if not done and now - self.progress_at < (RESTORE_PROGRESS_TERMINAL_SECONDS if terminal else RESTORE_PROGRESS_LINE_SECONDS):
			return
		self.progress_at = now
		line = f'restored {self.restored} entries, {show_size(self.bytes)}'
		try:
			if terminal:
				# padded over what a longer line before it left
				stream.write('\r' + line.ljust(self.progress_width) + ('\n' if done else ''))
				self.progress_width = max(self.progress_width, len(line))
			else:
				stream.write(line + '\n')
			stream.flush()
		except (OSError, ValueError):
			# a broken pipe, or EIO once the terminal hung up: the restore carries on without progress lines
			self.progress_failed = True

	def summary(self) -> str:
		'''What was restored, from which version to where, then each entry restored without all of its metadata and each one not restored.'''
		if self.accepted and not self.handing_over:
			# its sync before the hand-over failed: nothing was handed over, and the marker stays
			head = f'Did not keep {self.target} as it is, restored from V{self.version.number}: gave no folder its own metadata, copied nothing'
		elif self.accepted:
			head = f'Kept {self.target} as it is, restored from V{self.version.number}: gave {self.handed_over} folders their own metadata, copied nothing'
			if self.failed:
				# the sync after the hand-over failed
				head += ', but not all of it is known to be on disk'
		else:
			head = f'Restored {self.restored} entries ({show_size(self.bytes)})'
			if self.version is not None:
				head += f' from V{self.version.number} to {self.target}'
			if self.kept:
				head += f', keeping {self.kept} already there'
		lines = [head]
		lines += [f'WARNING {rel or "."}: {reason}' for rel, reason in self.warnings]
		if self.warned > len(self.warnings):
			lines.append(f'{self.warned - len(self.warnings)} more warnings: shown above as they happened')
		lines += [f'FAILED {rel or "."}: {reason}' for rel, reason in self.failures]
		if self.failed > len(self.failures):
			lines.append(f'{self.failed - len(self.failures)} more failed: shown above as they happened')
		if self.recopy and self.marker is not None:
			if self.held_for_vault:
				lines.append(f"What {self.target} holds is not known to be on disk, and the vault may be incomplete (a disk of its pool is missing, or {FSTAB_PATH} cannot be read), so entries this run did not meet may be missing: run the same restore again once all the vault's disks are there and {FSTAB_PATH} can be read, which copies everything again. {unfinished_note(self.target)}")
			else:
				# a failed sync, or a recopy not done, keeps its own line; a disk of the pool missing is another cause that stands too
				missing = f" The vault may be incomplete (a disk of its pool is missing, or {FSTAB_PATH} cannot be read), so entries this run did not meet may be missing: run it again once all the vault's disks are there and {FSTAB_PATH} can be read." if self.vault_incomplete else ''
				lines.append(f'What {self.target} holds is not known to be on disk: run the same restore again, which copies everything again. {recopy_way_out(self.target, self.made)}{missing} {unfinished_note(self.target)}')
		elif self.failed > self.final and self.marker is not None:
			lines.append(f'{self.failed - self.final} failed: run the same restore again to retry them, or again with --accept to keep the result as it is. {unfinished_note(self.target)}')
		elif self.left_private:
			lines.append(f'Left {self.target} private (mode 0700), as not everything was restored')
		# the paths, details and cp's messages can quote monitored names
		return '\n'.join(shown(line) for line in lines)

def place_new_entry(temp_path:str, dest_path:str):
	'''
	Put temp_path at dest_path only while nothing is there, never replacing what is: as a hard link of temp_path itself
	(a symlink too), which leaves temp_path for the caller to remove, or where the filesystem has no hard links by a
	rename once dest_path is found free. FileExistsError when something is there.
	'''
	try:
		os.link(temp_path, dest_path, follow_symlinks=False)
	except FileExistsError:
		raise
	except OSError as e:
		if e.errno not in (errno.EPERM, errno.EXDEV, errno.ENOTSUP, errno.EOPNOTSUPP):
			raise
		# the name could still be taken between the look and the rename, which only a link rules out
		if os.path.lexists(dest_path):
			raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), dest_path)
		os.rename(temp_path, dest_path)

def finish_restore_copies(pending:list, report:RestoreReport) -> None:
	'''
	Put the copies of pending in place once the executor has finished them, as finish_copies() does for a backup, and
	empty pending. A copy that succeeded takes its destination's place and counts as restored, as does one for which cp
	only reported metadata it could not keep (a warning says so); one that failed leaves no partial file and is a
	failure saying what cp said, or for a symlink the target's filesystem refuses as too long (link_too_long()) a
	failure saying so that no run again fixes; a regular file whose path it refuses (cp's line, or the rename into place failing with ENAMETOOLONG) is one too, with what it said. The report's target itself, a restored file or symlink in a folder anyone may write
	in, never replaces what appeared there meanwhile (place_new_entry()); what is inside a folder target, which only
	this restore can write in, takes its destination's place.
	'''
	done = 0
	try:
		for copy in pending:
			rel = report.entry_rel(copy.dest_path)
			lines = [line.strip() for line in copy.task.stderr if line.strip()]
			error = '; '.join(lines)
			succeeded = copy.task.returncode == 0
			# the OSError that put the finished copy in place and failed, when one did
			raised = None
			temp_name = os.path.basename(copy.temp_path)
			if not succeeded and lines and all(copy_metadata_failure(line, temp_name) for line in lines) and os.path.lexists(copy.temp_path):
				report.warn(rel, f'copied without all of its metadata: {error}')
				report.note_unset(rel)
				succeeded = True
			if succeeded:
				try:
					if copy.dest_path == report.target:
						place_new_entry(copy.temp_path, copy.dest_path)
						# the hard link left it, a rename did not
						discard_copies([copy])
					else:
						replace_entry(copy.temp_path, copy.dest_path)
				except FileExistsError:
					succeeded, error = False, f'{copy.dest_path} appeared while restoring; left untouched'
				except OSError as e:
					succeeded, error, raised = False, str(e), e
			if succeeded:
				report.restored += 1
				try:
					st = os.lstat(copy.dest_path)
				except OSError:
					st = None
				if st is not None and stat.S_ISREG(st.st_mode):
					# the contents restored: a symlink's text is no file's
					report.bytes += st.st_size
			elif copy.task.returncode != 0 and link_too_long(copy.source_path, copy.temp_path, lines):
				discard_copies([copy])
				# no run again can put it there: the restore goes on to its end without it
				report.fail(rel, "not restored: the target's filesystem cannot hold a link that long (its text or its path)", rerun=False)
			else:
				# a regular file's path the target's filesystem refuses as too long is refused again by a run again
				report.fail(rel, error or f'cp exited with {copy.task.returncode}', rerun=not (copy.task.returncode != 0 and copy_path_too_long(copy.temp_path, lines)), error=raised)
				discard_copies([copy])
			done += 1
	finally:
		# an error above leaves no partial file of the copies it did not reach
		rest = pending[done:]
		pending.clear()
		discard_copies(rest)

# the kinds of entry (restore_failure()) no run again can restore: a chain that leads nowhere, and a link to the live file
# of a referenced backup. a run again reads the same vault, so they fail again and hold nothing back for it. but while a
# disk of the vault's pool is missing a chain may lead to what it holds: a dangling one is then a failure a run again may
# fix (RestoreReport.vault_incomplete)
RESTORE_FINAL_KINDS = ('dangling', 'referenced')

def restore_failure(resolved:ResolvedEntry, version:KeptVersion):
	'''Why the entry version holds, as resolved_entry() gives it, cannot be copied out: None for a file, a user's symlink or a folder.'''
	if resolved.kind == 'dangling':
		return f'dangling vault link: {resolved.detail}'
	if resolved.kind == 'referenced':
		# the link leads to the live file, which is not that version's
		return 'not held in the vault (referenced backup)'
	if resolved.kind == 'unreadable':
		return f'unreadable in the vault: {resolved.detail}'
	if resolved.kind == 'missing':
		return f'not in V{version.number}: {resolved.detail}'
	return None

def restore_folder_meta(source:str, dest:str, top:bool = False, warn = None):
	'''
	Give dest, a folder a restore made, the vault folder source's extended attributes, mode and times, then its owner
	as the very last step: its own, all of them as it holds them. With top, dest is a whole job's top folder and source
	its version folder, which holds the monitored root's metadata (load_root_meta()): that is given instead, and none of
	the daemon's trusted.reverberator.* names; source's own when it holds no record. A record that is listed and cannot be
	read or decoded is told to warn(why), once, before that fallback. Any other folder of a restore is a monitored
	folder's own and gets all its names, a copy of a vault inside the monitored tree included. All of it is done on dest as
	opened, not followed if it is a symlink: once another user owns the folder they could rename it and put a symlink in
	its place, and nothing may reach through that. None once all of it is done, else the error that stopped it, for the
	warning. (copy_file_meta() works by path, as the daemon's vault is no other user's to change.)
	'''
	try:
		held = os.lstat(source)
		fd = os.open(dest, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
	except OSError as e:
		return str(e)
	try:
		try:
			names = os.listxattr(source, follow_symlinks=False)
		except OSError as e:
			if e.errno not in (errno.ENOTSUP, errno.ENODATA, errno.EINVAL):
				raise
			names = []
		meta = None
		# only root lists trusted.* names
		if top and ROOT_META_XATTR in names:
			try:
				meta = load_root_meta(source)
			except (OSError, ValueError) as e:
				if warn is not None:
					warn(f"its version folder's record of the monitored root cannot be read: {e}; it gets the version folder's own")
		if meta is None:
			meta = RootMeta(held.st_uid, held.st_gid, stat.S_IMODE(held.st_mode), held.st_atime_ns, held.st_mtime_ns, None)
		for name in names if meta.xattrs is None else meta.xattrs:
			if top and name.startswith(ROOT_META_PREFIX):
				continue
			try:
				os.setxattr(fd, name, os.getxattr(source, name, follow_symlinks=False) if meta.xattrs is None else meta.xattrs[name])
			except OSError as e:
				# what copystat() lets go too: an attribute this filesystem or user cannot set
				if e.errno not in (errno.EPERM, errno.ENOTSUP, errno.ENODATA, errno.EINVAL):
					raise
		os.chmod(fd, meta.mode)
		os.utime(fd, ns=(meta.atime_ns, meta.mtime_ns))
		os.chown(fd, meta.uid, meta.gid)
		return None
	except OSError as e:
		return str(e)
	finally:
		os.close(fd)

def read_restore_marker(target:str):
	'''
	What the marker of an unfinished folder restore at the top of target holds, {"job", "path", "version"}, "unset" when
	it names any: the rels of the entries kept without all of their metadata, "unsynced" (True) when its copies are not
	known to be on disk, whatever value the marker holds, and
	"recopy" when everything has to be copied again: 'sync failed' or 'cut' (write_restore_marker(); a marker of 0.55.1
	has neither, and reads as before), and "made" (True) when a restore made the target folder, which a marker of 0.55.1
	never says (so it is never told to be removed, recopy_way_out()); None when
	target is not a folder (a symlink to one is not) or holds no marker. Picking a marker up lets a restore write into
	the folder, so only one this user wrote counts: a marker in a folder another user owns or can write to, one that is
	not a regular file of this user's, or one that cannot be read is a CommandError saying what was found.
	'''
	try:
		st = os.lstat(target)
	except (FileNotFoundError, NotADirectoryError):
		return None
	if not stat.S_ISDIR(st.st_mode):
		return None
	marker = os.path.join(target, RESTORE_MARKER_NAME)
	unreadable = lambda reason: CommandError(f'{marker} cannot be read as a restore marker: {reason}; restore somewhere else, or move {target} out of the way')
	try:
		held = os.lstat(marker)
	except (FileNotFoundError, NotADirectoryError):
		return None
	except OSError as e:
		raise unreadable(e)
	if st.st_uid != os.geteuid():
		found = f'{target} holds a restore marker, but the folder belongs to uid {st.st_uid}'
	elif st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
		found = f'{target} holds a restore marker, but other users can write to the folder'
	elif not stat.S_ISREG(held.st_mode):
		found = f'{marker} is not a regular file'
	elif held.st_uid != os.geteuid():
		found = f'{marker} belongs to uid {held.st_uid}'
	else:
		found = None
	if found is not None:
		# whoever planted it could swap what is in the folder for a symlink while the restore writes there
		raise CommandError(f'{found}: not picking up a restore from it; restore somewhere else, or move {target} out of the way')
	try:
		fd = os.open(marker, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
		try:
			opened = os.fstat(fd)
			if (opened.st_dev, opened.st_ino) != (held.st_dev, held.st_ino):
				raise ValueError('it was replaced while being read')
			# a marker is a short line, and a long list of rels: more than this is no marker
			data = os.read(fd, RESTORE_MARKER_UNSET_BYTES + (1 << 16))
		finally:
			os.close(fd)
		record = json.loads(data.decode('utf-8'))
	except (OSError, ValueError) as e:
		raise unreadable(e)
	if not isinstance(record, dict) or not all(isinstance(record.get(key), str) for key in ('job', 'path', 'version')):
		raise unreadable('it does not name a job, a path and a version')
	found = {key: record[key] for key in ('job', 'path', 'version')}
	if 'unset' in record:
		if not isinstance(record['unset'], list) or not all(isinstance(rel, str) for rel in record['unset']):
			raise unreadable('its list of entries without all of their metadata is not a list of paths')
		found['unset'] = record['unset']
	if 'unsynced' in record:
		# its value says nothing more
		found['unsynced'] = True
	if 'recopy' in record:
		found['recopy'] = record['recopy'] if record['recopy'] in RESTORE_RECOPY_REASONS else 'cut'
	if record.get('made') is True:
		found['made'] = True
	return found

# why a marker says a run again copies everything again: a sync of the target's disks failed, or the run that made the
# copies was killed or cut before any sync of them succeeded (restore_entry())
RESTORE_RECOPY_REASONS = ('sync failed', 'cut')

def write_restore_marker(target:str, job_name:str, rel:str, version:KeptVersion, unset:list = (), unsynced:bool = False, recopy:str = None, made:bool = False, new:bool = False, denied:list = None) -> str:
	'''
	Mark target, the folder a restore of rel of job_name from version writes into, as its own unfinished output, and
	return the marker's path. It is written under a partial name, readable by this user alone, and renamed into place,
	so the marker is there whole or not at all. unset, the rels of the entries kept without all of their metadata, is
	written as far as RESTORE_MARKER_UNSET_LIMIT of them and RESTORE_MARKER_UNSET_BYTES go; written again, the marker
	replaces the one before. unsynced records that its copies are not known to be on disk yet ("unsynced": true);
	recopy, one of RESTORE_RECOPY_REASONS, that a run again copies everything again and --accept is refused
	(restore_entry() says when each is written and dropped). made, that a restore made target (this run, or the one whose
	marker this carries on), is recorded ("made": true). The marker's name is made durable with it: target is fsynced after
	the rename, and with new (the first marker of the run that made target) target's parent too, so a crash after the first
	copy finds the marker; on a pool a branch the user cannot open is passed over for denied (fsync_vault_folder()).
	'''
	marker = os.path.join(target, RESTORE_MARKER_NAME)
	temp = partial_copy_path(marker)
	# ASCII, a name that is not UTF-8 included
	record = {'job': job_name, 'path': rel, 'version': version.name}
	listed, size = [], 0
	for entry in unset:
		size += len(json.dumps(entry)) + 2
		if len(listed) >= RESTORE_MARKER_UNSET_LIMIT or size > RESTORE_MARKER_UNSET_BYTES:
			break
		listed.append(entry)
	if listed:
		record['unset'] = listed
	if unsynced:
		record['unsynced'] = True
	if recopy is not None:
		record['recopy'] = recopy
	if made:
		record['made'] = True
	data = json.dumps(record).encode('ascii')
	fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
	try:
		with os.fdopen(fd, 'wb') as f:
			f.write(data)
			f.flush()
			# a restore stopped by a crash is picked up from it
			os.fsync(f.fileno())
		os.rename(temp, marker)
	except BaseException:
		with contextlib.suppress(OSError):
			os.unlink(temp)
		raise
	fsync_vault_folder(target, denied)
	if new:
		fsync_vault_folder(os.path.dirname(target), denied)
	return marker

def move_aside(path:str) -> str:
	'''
	Rename path out of the way of a restore in place, to <path>.before-restore-<YYYY-MM-DD_HH-MM-SS> next to it (-1, -2
	... added while that is taken), and return the new path. It is only renamed, never copied: a symlink is moved as it is.
	>>> top = tempfile.mkdtemp()
	>>> os.symlink('nowhere', os.path.join(top, 'a'))
	>>> aside = move_aside(os.path.join(top, 'a'))
	>>> os.listdir(top) == [os.path.basename(aside)], os.readlink(aside), re.fullmatch(r'a\\.before-restore-[0-9_-]{19}', os.path.basename(aside)) is not None
	(True, 'nowhere', True)
	>>> shutil.rmtree(top)
	'''
	stamp = time.strftime('%Y-%m-%d_%H-%M-%S')
	aside = f'{path}.before-restore-{stamp}'
	number = 0
	# the restored path's folder is one only root or this user can write in (unsafe_folder_on_path()), or a sticky one
	# where another user could only take this name for an entry of their own, which the rename would replace
	while os.path.lexists(aside):
		number += 1
		aside = f'{path}.before-restore-{stamp}-{number}'
	os.rename(path, aside)
	return aside

def make_restore_folder(dest:str):
	'''
	Make the folder dest for a restore to fill, or take the one already there when it is a real folder of this user's,
	as an earlier run of the restore leaves it: None when dest can be restored into, else why not. What is in the way is
	left as it is: a symlink is never followed, and a folder another user owns is not used, as they could swap what is
	in it for a symlink while the restore writes there.
	'''
	try:
		os.mkdir(dest)
		return None
	except FileExistsError:
		pass
	return folder_refusal(os.lstat(dest))

def folder_refusal(st:os.stat_result):
	'''Why what lstat() found as st is not a folder a restore writes into, a real folder of this user's; None when it is one.'''
	if stat.S_ISLNK(st.st_mode):
		return 'a symlink is in its place, which is not followed'
	if not stat.S_ISDIR(st.st_mode):
		return 'something other than a folder is in its place'
	if st.st_uid != os.geteuid():
		return f'the folder in its place belongs to uid {st.st_uid}'
	return None

def extended_attributes(path:str) -> dict:
	'''The extended attributes of path itself (a symlink is not followed) as name -> value, without the SELinux label, which the policy gives a new file whatever the copy says.'''
	try:
		names = os.listxattr(path, follow_symlinks=False)
	except OSError as e:
		if e.errno not in (errno.ENOTSUP, errno.ENODATA, errno.EINVAL):
			raise
		return {}
	return {name: os.getxattr(path, name, follow_symlinks=False) for name in names if name != 'security.selinux'}

def already_restored(source:str, dest:str) -> bool:
	'''
	Whether dest is what restoring source, a vault file or a user's symlink, leaves: a regular file, or a symlink with
	source's text, of source's type and mode, size, mtime, owner and extended attributes. Neither is followed.
	'''
	try:
		held, there = os.lstat(source), os.lstat(dest)
		if (there.st_mode, there.st_size, there.st_mtime_ns, there.st_uid, there.st_gid) != (held.st_mode, held.st_size, held.st_mtime_ns, held.st_uid, held.st_gid):
			return False
		if extended_attributes(source) != extended_attributes(dest):
			return False
		if stat.S_ISLNK(held.st_mode):
			return os.readlink(source) == os.readlink(dest)
	except OSError:
		return False
	return stat.S_ISREG(held.st_mode)

def remove_stale_partials(folder:str, held:str) -> None:
	'''
	Remove from folder, one of a restore's output folders, the partial files an earlier run killed while copying left:
	the names partial_copy_path() gives, that are not folders and that held, the vault folder it restores, does not
	hold too. Nothing is followed.
	'''
	with os.scandir(folder) as entries:
		for entry in entries:
			if PARTIAL_COPY_NAME.fullmatch(entry.name) and not entry.is_dir(follow_symlinks=False) and not os.path.lexists(os.path.join(held, entry.name)):
				os.unlink(entry.path)

# goes with the 0.54 reader
def is_prune_temp(job_vault:str, version_path:str, rel:str, monitor_path:str) -> bool:
	'''
	Whether rel in the version at version_path is the temporary a prune cut off between its hard link and its rename left
	(prune_link_path()): its name is of the partial copy form, and it is the same file as the entry some symlink beside
	it in the version leads to, which pruning was about to replace by it, or as a regular file beside it, the copy a cut
	on a mergerfs pool put in the link's place while the temp stayed on another disk. A user's file of that name shares no
	inode with a copy beside it. No salt is read, and any OSError gives False, so the entry is restored as any other. Only a
	vault not yet migrated has them.
	'''
	name = os.path.basename(rel)
	if not PARTIAL_COPY_NAME.fullmatch(name):
		return False
	folder_rel = os.path.dirname(rel)
	try:
		temp_st = os.lstat(os.path.join(version_path, rel))
		with os.scandir(os.path.join(version_path, folder_rel)) as entries:
			for entry in entries:
				if entry.name == name:
					continue
				if entry.is_file(follow_symlinks=False):
					if same_inode(temp_st, entry.stat(follow_symlinks=False)):
						return True
					continue
				if not entry.is_symlink():
					continue
				found = resolve_version_entry(job_vault, version_path, os.path.join(folder_rel, entry.name), monitor_path, True)
				# a referenced first version's link into the monitored path is pruned as a copy is ( kind 'referenced' )
				if found.kind in ('file', 'symlink', 'referenced') and same_inode(temp_st, os.lstat(found.path)):
					return True
	except OSError:
		return False
	return False

def lock_restore_target(fd:int, target:str):
	'''
	Take the lock a run of a restore holds on its target folder target, open as fd, for as long as it writes there:
	exclusive, so a CommandError when another run holds it, and released when fd is closed (or the run is killed). A
	filesystem that cannot lock a folder, as NFS cannot, leaves runs there not kept apart.
	'''
	try:
		fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
	except BlockingIOError:
		raise CommandError(f'{target}: another run of this restore, or another program, holds a lock on it; let that finish first')
	except OSError:
		pass

def claim_restore_target(target:str, check = None) -> int:
	'''
	Take target, a folder a restore writes into, for this run alone (lock_restore_target()) and make it private while it
	does, on the folder as opened: returns the fd holding the lock, for the caller to close once done. A CommandError
	unless it is a real folder (not a symlink) of this user's, or while another run holds it. check, when given, is
	called once the lock is held and before anything about the folder is changed, and may raise to refuse it.
	'''
	try:
		fd = os.open(target, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
	except OSError as e:
		raise CommandError(f'{target} is not a folder to restore into: {e}')
	try:
		lock_restore_target(fd, target)
		if check is not None:
			check()
		owner = os.fstat(fd).st_uid
		if owner != os.geteuid():
			raise CommandError(f'{target} belongs to uid {owner}: not restoring into it')
		os.fchmod(fd, 0o700)
	except BaseException:
		os.close(fd)
		raise
	return fd

# what a restore's syncs go through, as open_restore_disks() makes them: handles, [(disk, fd or OSError)], one per filesystem
# (or the OSError of listing the disks); devs, the st_dev of each filesystem a handle is of (None off a pool); passed, the
# folder's place on each branch left out at the claim, which sync_restore()'s look for a joined disk passes over; dev, the
# st_dev of the restore's folder as the run opened it, the filesystem each sync checks it is still on; held, (the branch as the
# pool listed it, the folder's place on it) of each branch the pool listed at the claim, whether the folder was there or not, for
# sync_restore() to look at each one the pool no longer lists; empty off a pool; denied, {place: the st_dev of the nearest existing
# folder at it as the claim found it, None when it could not be looked at} of the places in passed that were left out because the
# restoring user could not open them (warned of, unless a handle is of the filesystem they are on), not because their handle failed (a
# sync fails with that), which the looks for a disk the pool no longer lists, and for one unmounted or replaced since, do not pass over
# (the latter by that filesystem)
RestoreDisks = namedtuple('RestoreDisks', ['handles', 'devs', 'passed', 'dev', 'held', 'denied'])

def open_restore_disks(folder:str, fd:int, report:RestoreReport, rel:str) -> RestoreDisks:
	'''
	The handles every sync of a restore goes through (sync_restore()), opened once, before its first copy: a sync through
	an fd opened after a writeback error hears of it only while no other sync of that disk has (any syncfs marks it seen,
	the daemon's own vault flush included), while one through an fd opened before it always does. folder is the restore's
	folder (the folder target, or the folder holding a file target) and fd that folder as this run opened it.
	.handles is [(disk, fd or OSError)]: off a mergerfs pool [(the disk holding folder, fd)]. On a pool, whose own sync
	does not reach the disks, an fd of folder's place on each branch the pool lists, or of its nearest existing parent,
	never above the branch (nearest_existing_folder(), as the daemon's VaultUnit opens its own): so a folder on a
	filesystem of its own on a branch (a mount nested under it) is synced through a handle of that filesystem, and a copy
	that lands on a branch where folder was not yet is covered as well, as its folder is made on the filesystem of the
	nearest parent that was there. Branches whose handles are of one filesystem keep one, by fstat().st_dev, as the
	kernel keeps a writeback error once per filesystem, each named by the disk holding its place (vault_disks()), so a
	disk whose branches lead to two filesystems has two. A branch not there is passed over. A place the user can go through
	but not read (mode 0711) is opened as the branch itself, as 0.55.4 did, while the place is on its filesystem. One the
	restoring user cannot open is left out: a warning naming it, once per restore (report.cannot_sync()), unless its
	place is on a filesystem another branch's handle is of, which syncs it. One that fails to open otherwise keeps that
	OSError, for its syncs to fail with. .handles
	is the OSError when the disks cannot be listed, for the syncs to fail with too. .devs is the filesystems the handles
	are of, which sync_restore() checks the pool against later: a filesystem that holds folder on a branch then and no
	handle is of (a disk that joined, or one mounted at a folder on the way) has no handle, and one opened now would miss
	an error another sync of it has seen. .passed is the folder's place on each branch left out (that check passes them
	over, as they are failed or warned of already). .denied is {place: the st_dev of the nearest existing folder at it as
	the claim found it, or None when it could not be looked at} of the places among them that the user could not open,
	not failed: those warned of, and those whose filesystem another branch's handle is of, which syncs them, so they are
	not warned of; sync_restore() compares each with the filesystem now. .dev is fd's st_dev, on a pool and off one:
	sync_restore() checks that folder is still on that filesystem, which a lazy unmount, or another filesystem mounted over
	it, ends. .held is (the branch as the pool lists it, the folder's place on it) of every branch the pool lists now, with no look at the place: a
	copy may land on a branch where the folder is not yet (mergerfs's create policies that keep no paths put it where the
	copy goes), so which branches hold it is known only at a sync, which checks the pool still lists each one;
	empty off a pool. close_restore_disks() closes what this opened.
	'''
	folder_dev = os.fstat(fd).st_dev
	try:
		pooled, disks = vault_disks(folder, roots=True)
	except OSError as e:
		return RestoreDisks(e, None, frozenset(), folder_dev, frozenset(), {})
	if not pooled:
		return RestoreDisks([(disks[0][0], fd)], None, frozenset(), folder_dev, frozenset(), {})
	handles, devs, passed, denied, there = [], set(), set(), [], set()
	for disk, held, branch in disks:
		there.add((branch, held))
		place = nearest_existing_folder(branch, os.path.relpath(held, branch))
		opened = None
		try:
			try:
				opened = os.open(place, os.O_RDONLY | os.O_DIRECTORY)
			except PermissionError:
				# a place the user can go through but not read (mode 0711): the branch itself, as 0.55.4 opened, serves while the
				# place is on its filesystem, as a mount shut to the user at the place is not
				opened = os.open(branch, os.O_RDONLY | os.O_DIRECTORY)
				if os.fstat(opened).st_dev != os.stat(place).st_dev:
					raise
			dev = os.fstat(opened).st_dev
		except OSError as e:
			if opened is not None:
				os.close(opened)
			if isinstance(e, PermissionError):
				denied.append((held, place, e))
			elif not isinstance(e, (FileNotFoundError, NotADirectoryError)):
				handles.append((disk, e))
				passed.add(held)
			continue
		if dev in devs:
			os.close(opened)
		else:
			devs.add(dev)
			handles.append((disk, opened))
	denied_devs = {}
	for held, place, error in denied:
		passed.add(held)
		try:
			denied_devs[held] = os.stat(place).st_dev
		except OSError:
			denied_devs[held] = None
		if denied_devs[held] in devs:
			continue
		report.cannot_sync(rel, place, error)
	return RestoreDisks(handles, frozenset(devs), frozenset(passed), folder_dev, frozenset(there), denied_devs)

def close_restore_disks(disks, fd:int) -> None:
	'''Close the fds open_restore_disks() opened for disks (None when it never ran): every one but fd, the folder it was given.'''
	for _, handle in disks.handles if disks is not None and isinstance(disks.handles, list) else ():
		if isinstance(handle, int) and handle != fd:
			os.close(handle)

def sync_restore(disks, folder:str, report:RestoreReport, rel:str, after_hand_over:bool = False) -> bool:
	'''
	Write out everything dirty on the disks holding the restore's folder (the folder target, or the folder holding a file
	target), so what the restore reports done is on disk: syncfs_fd() of each of disks.handles, the handles
	open_restore_disks() opened before the first copy, one per filesystem, and never of a path opened now, so each reports
	every writeback error its filesystem met since, even one another process's sync met first. A pool's handles are
	synced side by side (sync_each_disk(), keyed by their place in the list, as a disk's name can come twice), each
	failure naming its disk. The daemon needs no word of an error a restore's sync took: each of its batches syncs through
	handles opened before its own writes (VaultUnit), which hear it whoever saw it first. On a pool the pool is listed
	again, as a disk may have joined it since the claim (a branch added, or a disk mounted where a branch's folder was or
	at a folder on the way to it): each branch whose folder is there now (os.stat()) on a filesystem no handle is of has
	no handle, and one opened now would miss an error another sync of it already saw, so it fails the restore, naming
	its disk (a branch of the claim's whose own disk went: its branch, see below), as a copy may have landed there; one without the folder
	is passed over, as nothing can have landed there, and so is a branch left out at the claim (disks.passed). A branch the
	pool listed at the claim (disks.held) and lists no more, taken out through mergerfs's control file, fails it too, naming
	the branch, when the folder is on it now (os.stat() finds it, or cannot tell): a copy may have landed there, even where
	the folder was not at the claim, and is in the pool's view no more. So does a branch of the claim's, listed or not, whose disk was unmounted since (a lazy unmount leaves its
	mount point, with no such folder, on the filesystem under it) or replaced by another, found by the filesystem of the nearest
	existing folder at its place not being one a handle is of (a place that cannot be looked at counts), where a plain ENOENT
	at the folder passes a branch over. A branch left out at the claim because the user could not open its place is not passed
	over by that look (disks.denied), as it was not failed (warned of, or synced by another branch's handle of its filesystem):
	it is found unmounted or replaced by the nearest existing folder at its place being on another filesystem than the claim
	found it on, and one whose place the claim could not look at cannot be told so, and stays the warning it was. An unmounted or replaced branch (one the
	claim listed whose place is on a filesystem no handle is of now, the folder there or not, and that the disk holding the
	folder does not hold by a mount of its own at the branch or below it) is named by the branch as the pool listed it at the
	claim (the folder at its place is on the filesystem under its mount point now, whose name says nothing), a disk that joined
	(a branch the pool added since, or a disk mounted at the branch or at the folder) by the disk holding the folder on it; each once. Before the syncs, and
	again once they ran, on a pool and off one, folder must still be on the
	filesystem the run opened it on (disks.dev): a filesystem unmounted under it (a lazy unmount), or another mounted over
	it or above it, puts what was restored since on a filesystem none of the handles is of, which fails it, the syncs
	still run, and report.moved is set: no marker is written by the folder's path after that, as it would be written onto
	that other filesystem (the claim's marker, on the filesystem it was made on, already says a run again copies everything
	again; for --accept see accept_restore()). A handle whose sync failed, or that could not be opened, a disk that joined or left, a folder on another
	filesystem, or disks that could not be listed, is a failure of rel that no run again fixes as it is, as a run again
	opens that disk at its own claim; False then, once every handle was tried. after_hand_over is the sync once the files
	were synced and the folders handed over, so what it failed to write is their folders' owners, modes and times and the
	marker's removal, which its failure says.
	'''
	synced = True
	def moved_now():
		try:
			return os.stat(folder).st_dev != disks.dev
		except OSError:
			# not there, or not to be looked at: not known to be the filesystem the restore began on
			return True
	def say_moved():
		report.fail(rel, f'the filesystem holding {folder} changed while the restore ran (unmounted, or another mounted over it): what was restored since is not on the disk it began on', rerun=False)
		report.moved = True
	moved = moved_now()
	if moved:
		say_moved()
		synced = False
	if isinstance(disks.handles, OSError):
		report.fail(rel, f'the disks holding {folder} could not be listed to write the restore out to them: {disks.handles}', rerun=False)
		return False

	def sync(index:int, handles:list):
		# None, or why the disk is not known to hold what was restored: handles is the one (disk, fd or OSError) of a filesystem
		disk, handle = handles[0]
		if isinstance(handle, OSError):
			return f'the disk {disk} could not be opened to write the restore out to it ({handle}): what was restored may not be on it'
		try:
			syncfs_fd(handle, folder)
		except OSError as e:
			if after_hand_over:
				return f"the disk {disk} reported a write error as the restore's last changes were written out to it ({e}): the files restored are on disk, but their folders' owners, modes and times and the marker's removal may not be"
			return f'the disk {disk} reported a write error as the restore was written out to it ({e}): what was restored may not be on it'
		return None
	for message in sync_each_disk(list(enumerate(disks.handles)), sync).values():
		if message is not None:
			report.fail(rel, message, rerun=False)
			synced = False
	# the folder looked at again: a filesystem mounted over it while the syncs ran puts the marker, its removal and the folder's metadata,
	# written by its path, onto that one
	if not moved and moved_now():
		say_moved()
		synced = False
	if disks.devs is not None:
		try:
			pooled, now = vault_disks(folder)
		except OSError as e:
			# the handles were synced: what could not be done is the look for a disk that joined
			report.fail(rel, f'the disks holding {folder} could not be listed again to check for a disk that joined the pool while the restore ran: {e}', rerun=False)
			return False
		# the branch each place the claim listed was the folder's place on
		claimed = {held: branch for branch, held in disks.held}
		def replaced(held):
			# whether the filesystem at the place of a branch the pool listed at the claim is no longer one a handle is of (for a branch
			# the user could not open, no longer the one the claim found there): its disk was unmounted (lazily, so that its mount point
			# shows the folder under it) or another mounted in its place, and the copies that landed on it are out of reach. A place that
			# cannot be looked at counts too, now or at the claim
			try:
				dev = os.stat(nearest_existing_folder(claimed[held], os.path.relpath(held, claimed[held]))).st_dev
			except OSError:
				return True
			return dev != disks.denied[held] if held in disks.denied else dev not in disks.devs
		# the names already failed: a disk that joined (a branch the pool added, or a disk mounted at a branch or at its folder) by the
		# disk holding the folder on it (two branches of it are one line), a branch of the claim's unmounted or replaced by the branch
		# itself, the folder at its place there or not
		joined = set()
		for disk, held in now if pooled else ():
			unmounted = False
			if held in disks.denied:
				# warned of at the claim, with no handle of its own: only a disk unmounted or replaced at its place since counts, which
				# a place the claim could not look at cannot tell
				if disks.denied[held] is None or not replaced(held):
					continue
				unmounted = True
			elif held in disks.passed:
				continue
			else:
				try:
					if os.stat(held).st_dev in disks.devs:
						continue
					# a filesystem no handle is of: for a branch of the claim's whose disk was unmounted (lazily, the pool still lists it, and
					# its mount point shows the folder made under it, as a create policy such as pfrd makes it) the disk holding the folder is
					# a mount above the branch, which says nothing of the branch: it is named by the branch, as the folder-absent case is. A
					# disk mounted at the branch or at its folder, and a branch the pool added, is a disk that joined, named by its own mount
					unmounted = held in claimed and is_subpath(claimed[held], disk) and os.path.realpath(claimed[held]) != os.path.realpath(disk)
				except (FileNotFoundError, NotADirectoryError):
					# nothing can have landed there, unless it is a disk of the claim's that was replaced
					if held not in claimed or not replaced(held):
						continue
					unmounted = True
				except OSError:
					# whether it holds the folder cannot be told: counted as holding it
					pass
			name = claimed[held] if unmounted else disk
			if name in joined:
				continue
			joined.add(name)
			if unmounted:
				report.fail(rel, f'the disk {name} was unmounted, or another mounted in its place, while the restore ran: what was restored onto it is not known to be on disk', rerun=False)
			else:
				report.fail(rel, f'the disk {name} joined the pool while the restore ran: what was restored onto it is not known to be on disk', rerun=False)
			synced = False
		# a folder on no pool now is on another filesystem than the pool's, failed above: its disks are not called gone as well
		if pooled:
			listed = {held for _, held in now}
			for branch, held in sorted(disks.held):
				if held in listed or (held in disks.passed and held not in disks.denied):
					continue
				try:
					os.stat(held)
				except (FileNotFoundError, NotADirectoryError):
					# nothing of the restore can be there, unless the disk was replaced since the claim (a lazy unmount leaves its mount
					# point, with no such folder, on the filesystem under it)
					if not replaced(held):
						continue
				except OSError:
					# whether it holds the folder cannot be told: counted as holding it
					pass
				report.fail(rel, f'the disk {branch} left the pool while the restore ran: what was restored onto it is no longer in the pool', rerun=False)
				synced = False
	return synced

def restore_entry(job_vault:str, version:KeptVersion, monitor_path:str, rel:str, target:str, threads:int, report:RestoreReport, resume:bool = False, aside:str = None, marked:bool = False) -> None:
	'''
	Copy what version holds at rel ('' for the monitored path) to target, filling report in. Nothing in the vault is
	written: it is only read from.

	A file or a user's symlink is one checked copy of the entry the walk reaches through its forward links (and, on a vault not yet
	converted, its 0.54 chain links; cp -a copies a symlink as a symlink), put at target only while nothing is there. A folder target is made by this restore alone (anything there
	is a CommandError, naming aside, where a restore in place moved what was there) with mode 0700, or with resume is
	the folder already there, made 0700: the unfinished output of an earlier run of this same restore, or for the whole
	job in place the empty monitored path (the caller checks which). It is marked as this restore's own
	(write_restore_marker()) before anything is copied, and the folder is walked in the version (iter_version_entries(), so
	what a folder forwards to is restored as a real tree): its folders are made as they are met and its files copied, threads at a time, each copy put in place every RESTORE_COPY_BATCH of them. Once
	all are, and nothing failed, the target's disks are synced (sync_restore()), the marker goes and each folder gets the
	vault folder's metadata, the ones inside it first and the target last, so nothing copied into it changes its times
	afterwards, and the disks are synced again; a file target's folder is synced once the file is in place. While
	anything failed that a run again may fix, or a sync failed before the hand-over, or when the restore stops, the marker
	stays and every folder is left as this restore made it, the target 0700, for a run of the same restore to pick up.
	A file of the walk that is a prune's temporary (is_prune_temp()) is passed over: not restored, counted or warned of.
	A dangling chain, a link to the live file of a referenced backup, an entry that cannot be read, a failed copy or an
	OSError is a failure of that entry alone; so is a folder whose place holds a symlink, something else or another
	user's folder, which is left as it is and never written through: nothing in it is restored. A dangling chain and a
	link to the live file of a referenced backup (RESTORE_FINAL_KINDS), and an entry whose path the target's filesystem
	refuses as too long (ENAMETOOLONG, at any step: its folder made, its copy by cp, the rename of it into place, a look
	at it on resume, see RestoreReport.fail()), are failures no run again can fix: they hold nothing back, and the
	restore goes on to its end without them, naming them. With resume, an entry
	already there as restoring it leaves it (already_restored()) is kept, anything else in its place is replaced by a
	copy, and partial files a killed run left are removed. With marked, the folder target was found holding this
	restore's marker: it is read again once the target is locked, and a CommandError when it has gone meanwhile; the
	entries it names as kept without all of their metadata come back as warnings when they are kept again, and the
	marker a run leaves names those it knows of (RESTORE_MARKER_UNSET_LIMIT at most).
	Every sync of the run goes through the handles open_restore_disks() opened once, before the first copy, and closed
	when the run ends: off a mergerfs pool the target as claimed, or a file target's folder, opened before the copy; on a
	pool an fd of each filesystem holding the target's place on a branch, or its nearest existing parent, opened at the
	claim (or before a file target's copy). A sync through an
	fd opened after a writeback error may not hear of it, as another sync of the disk (the daemon's own vault flush) may
	have met it first; one opened before always does. The marker's record of what is on disk lives as follows. Written at
	the claim, before any copy, it holds "unsynced". Once a sync of the target succeeds after the copies, the marker is
	rewritten without it, before anything is handed over. A run stopped by a signal before that sync first says so on
	stderr and syncs through the same handles, which waits for the disk, as no signal cuts a sync short: once that
	succeeds the marker is rewritten without it, so a run again keeps what is there; a failure records recopy 'sync
	failed'. A sync that fails at any point writes "recopy": 'sync failed' in its place, or where that cannot be written
	leaves the record the claim wrote, which a run again copies everything again over all the same. "unsynced", whatever
	its value, is left only by a run killed, crashed or cut before its sync, which
	may have lost bytes of what was copied, and no run can tell afterwards: it reads as recopy 'cut'. A run that finds a
	recopy keeps nothing already there, copies everything again, and keeps the recopy in the marker until every entry
	was copied again and a sync of them succeeded: a stop, which then needs no sync, any failure a run again may fix, or a
	vault whose pool is missing a disk (report.vault_incomplete: the walk never met what that disk holds, which the killed
	run's leftovers of it would be handed over as done), leaves it for the next run, which names the way out when it
	keeps failing (recopy_way_out()). --accept is refused while either stands (refuse_accept_unsynced()). A marker of
	0.55.1, with neither, is picked up as before. The marker also says "made" when a restore made the target, for that.
	However the restore ends, no partial file is left in target:
	a RESTORE_STOP_SIGNALS signal stops it, as a KeyboardInterrupt, once its copies can be stopped.
	The caller holds the restore lock: no batch changes the vault, so nothing is read twice.
	'''
	report.version, report.rel, report.target = version, rel, target
	RESTORE_STOP.clear()
	handlers = {}
	mcae = multiCMD.AsyncExecutor(semaphore=threading.Semaphore(max(1, threads)), quiet=True)
	pending = []
	# (vault folder, restored folder, rel) in walk order: each folder before what is in it
	folders = []
	# the folder target's fd, holding the lock that keeps another run of this restore out until this one is done
	lock = None
	# what an earlier run's marker names as kept without all of its metadata, less what this run has met again
	earlier = {}
	written = []
	# why this run copies everything again, keeping nothing already there (marker_recopy()), or None
	recopy = None
	# whether a restore made the target folder: this run does, unless it picks up a marker, which says
	report.made = not resume
	# a file target's folder, opened before the copy, for its sync to report every writeback error since (or why it could not be)
	folder_fd = None
	# the handles every sync goes through (open_restore_disks()), once opened
	disks = None
	# set once a signal stopped the run
	stopped = False

	def mark(unsynced:bool = False, recopy:str = None, new:bool = False):
		# the marker as this run leaves it now: what it knows of, what it did not get to meet again, and what is on disk.
		# new: the first, by the run that made the target
		nonlocal written
		if report.moved:
			# the target's path leads to another filesystem now: nothing is written there, and the claim's marker stays as it is
			return
		unset = list(report.unset) + [entry for entry in earlier if entry not in report.unset]
		denied = []
		try:
			report.marker = write_restore_marker(target, os.path.basename(job_vault), rel, version, unset, unsynced=unsynced, recopy=recopy, made=report.made, new=new, denied=denied)
		finally:
			for folder, error in denied:
				report.cannot_sync(rel, folder, error)
		written = unset
		# copies not known to be on disk are copied again by a run again
		report.record = (unsynced, recopy)

	def write_error():
		# a sync failed: what is there may not be on disk. unrecorded, the marker still holds the "unsynced" or the recopy of
		# the claim, so a run again copies everything again all the same
		with contextlib.suppress(OSError):
			mark(recopy='sync failed')

	def check_stop():
		if RESTORE_STOP.is_set():
			raise KeyboardInterrupt

	def finish_batch():
		while mcae.runningThreads:
			# the executor may give each thread that long, so one check never waits much more than RESTORE_WAIT_SECONDS
			mcae.wait(timeout=RESTORE_WAIT_SECONDS / max(1, len(mcae.runningThreads)))
			check_stop()
			report.progress(sys.stderr)
		finish_restore_copies(pending, report)
		# the executor keeps every task it ran, which for a whole job would add up
		mcae.cleanup(timeout=0)

	def restore_one(resolved:ResolvedEntry, entry_rel:str, dest:str):
		reason = restore_failure(resolved, version)
		if reason is None and cp_af_copy_path(resolved.path, dest, mcae, pending) is False:
			reason = f'{resolved.path} is gone from the vault'
		if reason is not None:
			# on a vault missing a disk (a 0.54 vault's chain to a file on it reads dangling) a run again may find it
			report.fail(entry_rel, reason, rerun=resolved.kind not in RESTORE_FINAL_KINDS or (resolved.kind == 'dangling' and report.vault_incomplete))

	def clear_partials(folder:str, held:str, entry_rel:str):
		try:
			remove_stale_partials(folder, held)
		except OSError as e:
			report.warn(entry_rel, f'partial files an earlier run left could not be removed: {e}')

	try:
		if threading.current_thread() is threading.main_thread():
			# only the main thread can set them, and only it gets them. one ignored at the start stays ignored, as nohup
			# leaves SIGHUP for a restore that goes on after its terminal is gone
			for sig in RESTORE_STOP_SIGNALS:
				if signal.getsignal(sig) != signal.SIG_IGN:
					handlers[sig] = signal.signal(sig, lambda signum, frame: RESTORE_STOP.set())
		backward = read_vault_layout_for_command(job_vault) != 'r'
		# the rels of the folders not restored, whose contents are not either
		refused = set()
		errors = []
		walk = iter_version_entries(job_vault, version.number, rel, backward, refused, errors)
		_, top = next(walk)
		resolved = resolved_entry(job_vault, top, monitor_path)
		if resolved.kind != 'folder':
			try:
				folder_fd = os.open(os.path.dirname(target), os.O_RDONLY | os.O_DIRECTORY)
			except OSError as e:
				folder_fd = e
			else:
				disks = open_restore_disks(os.path.dirname(target), folder_fd, report, rel)
			try:
				restore_one(resolved, rel, target)
			except OSError as e:
				report.fail(rel, str(e), error=e)
		else:
			# private until it is complete: nobody else can look in, nor put anything in for the copies to write through;
			# and this run's alone
			try:
				if not resume:
					# made by this restore alone
					try:
						os.mkdir(target, 0o700)
					except FileExistsError:
						if aside is not None:
							raise CommandError(f'{target} was taken meanwhile, right after what was there was moved aside to {aside}: nothing was restored; run the restore again to move that aside too', EXIT_COMMAND_FAILED)
						raise target_exists(target)
				def look_again():
					# the run whose output this was may have finished while this one waited for the lock
					nonlocal earlier, written, recopy
					marker = held_marker(target, os.path.basename(job_vault), rel, version)
					earlier = dict.fromkeys(marker.get('unset', ()))
					written = list(earlier)
					recopy = marker_recopy(marker)
					report.made = marker.get('made', False)
				lock = claim_restore_target(target, look_again if marked else None)
			except OSError as e:
				report.fail(rel, str(e), error=e)
				return
			disks = open_restore_disks(target, lock, report, rel)
			report.restored += 1
			folders.append((resolved.path, target, rel))
			try:
				# not known to be on disk until this run's sync succeeds: killed before then, it leaves a run again that copies
				# everything again. a recopy stays recorded as it is until it is done
				mark(unsynced=not recopy, recopy=recopy, new=not resume)
			except OSError as e:
				report.fail(rel, f'cannot write its marker and make it durable: {e}')
				report.left_private = True
				return
			if resume:
				clear_partials(target, resolved.path, rel)
			for entry_rel, walked in walk:
				below = entry_rel[len(rel):].lstrip('/')
				dest = os.path.join(target, below)
				try:
					if os.path.basename(below) == RESTORE_MARKER_NAME:
						# backed up while a restore into the monitored path was under way: this restore's own stays in its
						# place, and one deeper down marks an unfinished restore that is none of this one's
						report.warn(entry_rel, 'not restored: it is the marker of a restore under way when this version was taken')
						refused.add(entry_rel)
					elif walked.kind == 'folder':
						raised = None
						try:
							reason = make_restore_folder(dest)
						except OSError as e:
							reason, raised = str(e), e
						if reason is not None:
							report.fail(entry_rel, f'{reason}: nothing in it was restored', error=raised)
							refused.add(entry_rel)
						else:
							if resume:
								clear_partials(dest, walked.path, entry_rel)
							report.restored += 1
							folders.append((walked.path, dest, entry_rel))
					elif backward and is_prune_temp(job_vault, version.path, entry_rel, monitor_path):
						# a prune's leftover beside a link of the version, not the user's: passed over, not counted
						pass
					else:
						entry = resolved_entry(job_vault, walked, monitor_path)
						there = None
						if resume:
							try:
								there = os.lstat(dest)
							except FileNotFoundError:
								pass
						if there is not None and stat.S_ISDIR(there.st_mode):
							# a copy put in its place would remove the folder with all in it
							report.fail(entry_rel, 'a folder is in its place, which is left as it is')
						elif there is not None and not recopy and restore_failure(entry, version) is None and already_restored(entry.path, dest):
							report.kept += 1
							if entry_rel in earlier:
								del earlier[entry_rel]
								report.warn(entry_rel, 'kept as an earlier run restored it, which could not set all of its metadata')
								report.note_unset(entry_rel)
						else:
							earlier.pop(entry_rel, None)
							restore_one(entry, entry_rel, dest)
				except OSError as e:
					report.fail(entry_rel, str(e), error=e)
				check_stop()
				if len(pending) >= RESTORE_COPY_BATCH:
					finish_batch()
				report.progress(sys.stderr)
			for entry_rel, error in errors:
				report.fail(entry_rel, f'unreadable in the vault: {error}')
		finish_batch()
		if not folders:
			# a file target, in place with its metadata
			if report.restored:
				folder = os.path.dirname(target)
				if isinstance(folder_fd, OSError):
					report.warn(rel, f'could not open {folder} to sync it: {folder_fd}; {target} is not known to be on disk')
				else:
					sync_restore(disks, folder, report, rel)
			return
		# the copies on disk before the marker goes: a crash after must not leave a finished-looking target with empty files.
		# synced, the marker says so before anything is handed over, so a run stopped among the hand-over can be finished;
		# a recopy is done only once every entry was copied again
		if not sync_restore(disks, target, report, rel):
			write_error()
			report.left_private = True
			return
		if recopy and report.vault_incomplete:
			# a disk of the vault's pool is missing (or FSTAB_PATH cannot be read): the walk never met what it holds, so "every entry copied again" is not
			# known, and what the killed run left of those entries would be handed over as done. the recopy stays, for a run
			# again once the vault's disks are all there
			report.held_for_vault = True
			report.left_private = True
			return
		if not recopy or report.failed == report.final:
			try:
				mark()
			except OSError as e:
				report.fail(rel, f'its marker could not be rewritten after the sync: {e}', rerun=False)
				report.left_private = True
				return
		if report.failed > report.final:
			# a folder handed to its owner now could be swapped for a symlink before a re-run writes into it
			report.left_private = True
			return
		hand_over_folders(folders, report, check_stop)
		# and the folders' metadata and the marker's removal, before the restore says it is done: the files are on disk by now
		sync_restore(disks, target, report, rel, after_hand_over=True)
	except KeyboardInterrupt:
		stopped = True
		raise
	finally:
		try:
			# however the restore ends, no copy is left writing into target, nor a partial file in it
			stop_copies(mcae, pending, target)
		finally:
			if report.marker is not None and not report.target_handing_over:
				if stopped and report.record[0]:
					# stopped before its own sync, and no recopy: what it copied is written out through the handles opened before
					# its first copy, so a run again keeps it. no signal cuts the wait for the disk short, a second Ctrl-C included
					report.say(f'Stopping: writing what was restored into {target} out to disk first, which takes as long as the disk needs')
					if sync_restore(disks, target, report, rel):
						with contextlib.suppress(OSError):
							mark()
					else:
						write_error()
				unset = list(report.unset) + [entry for entry in earlier if entry not in report.unset]
				if unset != written:
					with contextlib.suppress(OSError):
						mark(*report.record)
			for sig, handler in handlers.items():
				# None: a handler set from outside Python, which cannot be set back
				signal.signal(sig, signal.SIG_DFL if handler is None else handler)
			close_restore_disks(disks, folder_fd if lock is None else lock)
			if lock is not None:
				os.close(lock)
			if isinstance(folder_fd, int):
				os.close(folder_fd)

def hand_over_folders(folders:list, report:RestoreReport, check_stop = None) -> None:
	'''
	Give each of folders, (vault folder, restored folder, rel) in walk order with the target first, the vault folder's
	metadata (restore_folder_meta()), counting in report.handed_over those given all of it: backwards, so every folder
	comes after the folders inside it and the target last. Its marker goes just before the target's own metadata: a run
	stopped among the folders before still leaves a restore to pick up, and removing it later would change the
	target's times. check_stop, when given, is called before each folder (so before the marker goes), and may raise to
	stop the run.
	'''
	for source, dest, entry_rel in reversed(folders):
		if check_stop is not None:
			check_stop()
		if dest == report.target and report.marker is not None:
			try:
				os.unlink(report.marker)
				report.marker = None
			except OSError as e:
				report.warn(entry_rel, f'{RESTORE_MARKER_NAME} could not be removed: {e}')
		report.handing_over = True
		if dest == report.target:
			report.target_handing_over = True
		# only the top folder of a whole job holds the monitored root's record: any other folder is a monitored folder's own
		error = restore_folder_meta(source, dest, top=entry_rel == '', warn=lambda why, entry_rel=entry_rel: report.warn(entry_rel, why))
		if error is None:
			report.handed_over += 1
		else:
			report.warn(entry_rel, f'restored without all of its metadata: {error}')

def accept_restore(job_vault:str, version:KeptVersion, monitor_path:str, rel:str, target:str, report:RestoreReport) -> None:
	'''
	Keep the unfinished output of a folder restore of rel from version at target as it is (--accept), filling report
	in: copy nothing, but give its folders the metadata the version's folders have and end the restore, its marker
	removed (hand_over_folders()), with the target's disks synced before and after (sync_restore()), as a folder restore
	has them. The caller checks the marker. Only the real folders of this user's a restore leaves
	are handed over; anything else in a folder's place is left as it is with all under it, a warning saying so, as is
	a folder already its vault folder's owner's, which a run stopped while handing them over left with all under it
	handed over too. Partial files a killed run left are removed. A marker whose copies are not known to be on disk, or
	must be copied again, is refused (refuse_accept_unsynced()); a sync that fails records recopy 'sync failed' in it.
	Both syncs go through the handles open_restore_disks() opened at the claim. A folder found on another filesystem than the
	claim's (sync_restore(): a lazy unmount, or another filesystem mounted over it) ends it with that failure and changes nothing:
	nothing is written onto that filesystem, and the marker, on the claim's, stays as it was, with no record of the failed sync, which
	cannot be written there (a restore's own claim marker says "unsynced", this run has none of its own): a later --accept, once
	the folder is that filesystem's again, syncs before it hands over as this one did, and what was restored before holds, as its own
	sync was seen to succeed before the marker lost its record.
	'''
	report.version, report.rel, report.target, report.accepted = version, rel, target, True
	report.marker = os.path.join(target, RESTORE_MARKER_NAME)
	unset = []
	def look_again():
		# the run whose output this was may have finished while this one waited for the lock
		marker = held_marker(target, os.path.basename(job_vault), rel, version, accept=True)
		refuse_accept_unsynced(target, marker)
		unset.extend(marker.get('unset', ()))
		report.made = marker.get('made', False)
	lock = claim_restore_target(target, look_again)
	disks = None
	try:
		disks = open_restore_disks(target, lock, report, rel)
		for entry_rel in unset:
			report.warn(entry_rel, 'kept without all of its metadata: an earlier run could not set it')
		refused = set()
		errors = []
		walk = iter_version_entries(job_vault, version.number, rel, read_vault_layout_for_command(job_vault) != 'r', refused, errors)
		_, top = next(walk)
		resolved = resolved_entry(job_vault, top, monitor_path)
		if resolved.kind != 'folder':
			raise CommandError(f'Cannot keep {target} as it is: V{version.number} holds no folder there now ({restore_failure(resolved, version) or resolved.kind})', EXIT_COMMAND_FAILED)
		folders = [(resolved.path, target, rel)]

		def clear_partials(folder:str, held:str, entry_rel:str):
			try:
				remove_stale_partials(folder, held)
			except OSError as e:
				report.warn(entry_rel, f'partial files an earlier run left could not be removed: {e}')
		clear_partials(target, resolved.path, rel)
		for entry_rel, walked in walk:
			if walked.kind != 'folder':
				continue
			below = entry_rel[len(rel):].lstrip('/')
			dest = os.path.join(target, below)
			try:
				st = os.lstat(dest)
			except FileNotFoundError:
				# never made, so nothing under it was restored either
				refused.add(entry_rel)
				continue
			except OSError as e:
				refused.add(entry_rel)
				report.warn(entry_rel, f'{e}: left as it is')
				continue
			reason = folder_refusal(st)
			if reason is None and os.path.basename(below) != RESTORE_MARKER_NAME:
				clear_partials(dest, walked.path, entry_rel)
				folders.append((walked.path, dest, entry_rel))
				continue
			refused.add(entry_rel)
			if stat.S_ISDIR(st.st_mode) and (st.st_uid, st.st_gid) == (walked.st.st_uid, walked.st.st_gid):
				# handed over already, deepest first, so all under it was too
				continue
			report.warn(entry_rel, f'{reason or "not one this restore made"}: left as it is')
		for entry_rel, error in errors:
			report.warn(entry_rel, f'unreadable in the vault: {error}; the folders under it keep what the restore gave them')
		# a 0.55.1 run's copies may still be dirty, and the metadata of folders a run stopped in its hand-over gave them: on
		# disk before the marker goes
		if not sync_restore(disks, target, report, rel):
			if report.moved:
				# its folder is on another filesystem than the claim's: nothing is written there, and the claim's marker stays as it is
				return
			# what it holds may not be on disk: a run again copies everything again, and a later --accept is refused
			denied = []
			try:
				write_restore_marker(target, os.path.basename(job_vault), rel, version, unset, recopy='sync failed', made=report.made, denied=denied)
				report.record = (False, 'sync failed')
			except OSError as e:
				report.fail(rel, f'the failed sync could not be recorded in its marker ({e}): move {target} out of the way and restore again', rerun=False)
				# --accept only runs over a marker with no record (refuse_accept_unsynced()), so a run again would take the
				# marker for one with none and keep what is there: it goes, and a run again refuses the target as its name
				# is taken. one that cannot be removed either stays
				with contextlib.suppress(OSError):
					os.unlink(os.path.join(target, RESTORE_MARKER_NAME))
					report.marker = None
			for folder, error in denied:
				report.cannot_sync(rel, folder, error)
			return
		hand_over_folders(folders, report)
		sync_restore(disks, target, report, rel, after_hand_over=True)
	finally:
		close_restore_disks(disks, lock)
		os.close(lock)

def unsafe_folder_on_path(path:str):
	'''
	The first folder from / down to path (itself a folder, its symlinks resolved) that a user other than root and this
	process's could change: owned by someone else, or writable by its group or others without the sticky bit, so that
	whoever writes there could rename what lies below it and put a symlink in its place. None when there is none; a
	folder that cannot be looked at counts as one.
	>>> top = tempfile.mkdtemp()
	>>> os.makedirs(os.path.join(top, 'open', 'mine'))
	>>> os.chmod(os.path.join(top, 'open'), 0o777)
	>>> unsafe_folder_on_path(os.path.join(top, 'open', 'mine')) == os.path.join(os.path.realpath(top), 'open')
	True
	>>> os.chmod(os.path.join(top, 'open'), 0o1777)
	>>> unsafe_folder_on_path(os.path.join(top, 'open', 'mine')) is None
	True
	>>> shutil.rmtree(top)
	'''
	parts = [part for part in os.path.realpath(path).split('/') if part]
	for depth in range(len(parts) + 1):
		folder = '/' + '/'.join(parts[:depth])
		try:
			st = os.lstat(folder)
		except OSError:
			return folder
		if st.st_uid not in (0, os.geteuid()):
			return folder
		if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH) and not st.st_mode & stat.S_ISVTX:
			return folder
	return None

def unsafe_folder_reason(folder:str) -> str:
	'''Why unsafe_folder_on_path() named folder: it cannot be looked at (and why), or another user can change it.'''
	try:
		os.lstat(folder)
	except OSError as e:
		return f'{folder} cannot be looked at: {e}'
	return f'another user can change {folder}'

def target_exists(target:str) -> CommandError:
	'''The refusal of a restore whose target is already there.'''
	return CommandError(f'{target} already exists: restore into another folder, or move it out of the way first')

def restore_target(rules:list, dest:str, rel:str, monitor_path:str, typed:str = None) -> str:
	'''
	Where restoring rel puts it: into the folder dest, dest/<its name> (the monitored path's own name for the whole
	job); with dest None, in place, its own path in the monitored path. It is built on the folder it goes in with its
	symlinks resolved, the folder every check is made on (for the whole job in place, the monitored path itself is
	resolved). A CommandError when that folder is not one, when another user could change a folder on the way to it
	(unsafe_folder_on_path()), when in place a symlink on the way leads somewhere else now, when the target lies inside
	any job's vault, or in place holds one. typed is the destination as it was typed, which a message shows beside the
	folder it resolved to when they differ. What is at the target is check_target()'s to look at.
	'''
	if dest is not None:
		# a symlink on the way could be pointed elsewhere after the checks: only the folder found now is used
		folder = os.path.realpath(dest)
		target = os.path.join(folder, os.path.basename(rel) or os.path.basename(monitor_path.rstrip('/')))
	elif rel:
		place = os.path.join(monitor_path, rel)
		folder = os.path.realpath(os.path.dirname(place))
		target = os.path.join(folder, os.path.basename(rel))
		if folder != os.path.normpath(os.path.join(os.path.realpath(monitor_path), os.path.dirname(rel))):
			raise CommandError(f'Not restoring in place: {os.path.dirname(place)} leads to {folder} now, not to the folder it was; restore into a folder instead')
	else:
		# the monitored path is restored into, not replaced
		target = os.path.realpath(monitor_path)
		folder = os.path.dirname(target)
	# the destination as typed, and where it leads
	named = folder if typed is None or typed == folder else f'{typed} (resolved to {folder})'
	if not os.path.isdir(folder):
		if dest is not None:
			raise CommandError(f'{named} is not a folder: give an existing folder to restore into')
		raise CommandError(f'Not restoring in place: {folder} is not a folder now; restore the folder it was in place first, or restore into a folder')
	unsafe = unsafe_folder_on_path(folder)
	if unsafe is not None:
		# the copies are written by path: one who can rename a folder on the way could send them anywhere
		if dest is None:
			raise CommandError(f'Not restoring in place: {unsafe_folder_reason(unsafe)}; restore into a folder only you (or root) can write to instead')
		raise CommandError(f'Not restoring into {named}: {unsafe_folder_reason(unsafe)}; pick a destination only you (or root) can write to')
	for rule in rules:
		if is_subpath(target, rule.vault_path):
			raise CommandError(f'{target} is inside the vault {rule.vault_path}: restore somewhere else')
		if dest is None and is_subpath(rule.vault_path, target):
			# moved aside, the vault would go with it
			raise CommandError(f'Not restoring in place: {target} holds the vault {rule.vault_path}; restore into a folder instead')
	return target

def require_empty_root(root:str):
	'''
	A CommandError unless root, a job's monitored path, is a folder of this user's holding nothing but maybe an empty
	lost+found: the whole job is restored in place only into such a folder, as a disk replacing the one lost holds, for
	the monitored path cannot be moved aside (it is often a mount point).
	'''
	instead = 'restore the whole job into a folder instead'
	try:
		st = os.lstat(root)
		if not stat.S_ISDIR(st.st_mode):
			raise CommandError(f'{root} is not a folder: {instead}')
		if st.st_uid != os.geteuid():
			raise CommandError(f'{root} belongs to uid {st.st_uid}: not restoring into it; {instead}')
		names = os.listdir(root)
		found = os.path.join(root, 'lost+found')
		empty = not names or (names == ['lost+found'] and stat.S_ISDIR(os.lstat(found).st_mode) and not os.listdir(found))
	except OSError as e:
		raise CommandError(f'{root} cannot be looked at: {e}; {instead}')
	if not empty:
		raise CommandError(f'{root} is not empty: the whole job is restored in place only into an empty folder (an empty lost+found is fine); restore it into a folder instead')

def nothing_to_accept(target:str) -> CommandError:
	'''The refusal of --accept where no unfinished restore of the same path and version is.'''
	return CommandError(f'{target} holds no unfinished restore to keep: --accept keeps the result of a folder restore that did not complete, given the same path and version')

def marker_recopy(marker:dict) -> 'str | None':
	'''
	Why a run of the restore whose marker read_restore_marker() read must copy everything again, one of
	RESTORE_RECOPY_REASONS, or None when what is there may be kept: a recopy the marker records, or 'cut' for copies not
	known to be on disk ("unsynced"), which only a run killed, crashed or cut before its sync leaves (restore_entry()):
	they may have lost their bytes, and no sync now can tell, as a writeback error is reported to a newly opened fd only
	while no other sync of the disk has met it.
	'''
	if 'recopy' in marker:
		return marker['recopy']
	if 'unsynced' in marker:
		return 'cut'
	return None

def refuse_accept_unsynced(target:str, marker:dict) -> None:
	'''
	The refusal of --accept over the marker of a restore whose copies must be copied again (marker_recopy()): kept as it
	is, they may not be on disk. It names the way out of a run again that keeps failing (recopy_way_out()).
	'''
	reason = marker_recopy(marker)
	way_out = recopy_way_out(target, marker.get('made', False))
	if reason == 'sync failed':
		raise CommandError(f"{target}: a sync of what it holds failed when a run of this restore wrote it out (that run's FAILED line says why), so it may not be on disk, and --accept would keep it as it is: run the same restore again without --accept, which copies everything again. {way_out}")
	if reason is not None:
		raise CommandError(f"{target}: no sync of what it holds is known to have succeeded since the run of this restore that copied it, and --accept would keep it as it is: run the same restore again without --accept, which copies everything again. {way_out}")

def check_marker_matches(target:str, marker:dict, job_name:str, rel:str, version:KeptVersion = None) -> None:
	'''A CommandError unless marker, which read_restore_marker() read at target, is the one of a restore of rel of job_name (from version, once it is picked).'''
	if (marker['job'], marker['path']) != (job_name, rel) or (version is not None and marker['version'] != version.name):
		raise CommandError(f'{target} holds the unfinished restore of job {marker["job"]}, path {marker["path"] or "."}, version {marker["version"]}: run that restore again to finish it, or move it out of the way')

def held_marker(target:str, job_name:str, rel:str, version:KeptVersion, accept:bool = False) -> dict:
	'''
	The marker of the restore at target, read again once this run holds the lock on it: the run whose output it was may
	have finished, or been replaced, since check_target() looked. A CommandError when there is none (with accept, the
	refusal of an --accept with nothing to accept) or it is another restore's.
	'''
	marker = read_restore_marker(target)
	if marker is None:
		if accept:
			raise nothing_to_accept(target)
		raise CommandError(f'{target} no longer holds an unfinished restore: another run finished it, or moved it away, meanwhile; run the restore again')
	check_marker_matches(target, marker, job_name, rel, version)
	return marker

def move_target_aside(target:str):
	'''
	Move what is at target, the path a restore in place goes to, aside (move_aside()), say where and return it. A
	folder another run of the restore is filling, just made and not marked yet, is not: a CommandError says so.
	'''
	lock = None
	try:
		if stat.S_ISDIR(os.lstat(target).st_mode):
			lock = os.open(target, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
			lock_restore_target(lock, target)
		aside = move_aside(target)
	except OSError as e:
		raise CommandError(f'Cannot move {target} aside: {e}', EXIT_COMMAND_FAILED)
	finally:
		if lock is not None:
			os.close(lock)
	print(shown(f'Moved {target} aside to {aside}'), flush=True)
	return aside

def check_target(target:str, job_name:str, rel:str, in_place:bool, version:KeptVersion = None, accept:bool = False) -> str:
	'''
	What restoring rel of job_name (from version, once it is picked) to target does with what is there: 'new' when
	nothing is, 'resume' when an earlier run of this same restore left its unfinished output there (as
	read_restore_marker() reads its marker), in place 'move aside' when anything else is, and 'into root' for the whole
	job, restored into its empty monitored path (require_empty_root()). A CommandError otherwise: the marker of another
	restore, or a destination's name already taken. With accept, whatever is there but a marker is nothing to accept
	(nothing_to_accept()): the marker is read once, here, and 'resume' is the only answer that goes on.
	'''
	marker = read_restore_marker(target)
	if marker is not None:
		check_marker_matches(target, marker, job_name, rel, version)
		if accept:
			refuse_accept_unsynced(target, marker)
		return 'resume'
	if accept:
		raise nothing_to_accept(target)
	if not os.path.lexists(target):
		return 'new'
	if not in_place:
		raise target_exists(target)
	if rel:
		return 'move aside'
	require_empty_root(target)
	return 'into root'

def confirm_whole_job_in_place(job_name:str, version:KeptVersion, versions:list, root:str, status:DaemonStatus, yes:bool, resuming:bool, stdin = None, stderr = None, backward:bool = False):
	'''
	Before the whole job is restored in place into root from version, one of versions (the kept ones, oldest first): say
	which filesystem that writes to (the mount holding root as the mount table has it, so an empty mount point whose
	disk is not mounted shows the disk under it) with its free space and what the versions holding its files took in the
	vault, and while status shows the daemon alive and job_name not stopped, that the job will back the restore up as
	one large change; then, unless yes, ask whether to go on. The newest version's recorded size is the whole tree, and each
	version below it holds only what the next one changed, so a file of version is in version or one above it: less free space
	than the newest is a CommandError when starting afresh (a restore picked up has some of it in place), and less than all of
	them together from version up is said to be a restore that may not fit. With backward, a vault not yet migrated, it is the
	other way round: the oldest version's size is the whole tree it was made from, and a file of version is in it or one below.
	No terminal on stdin to ask on is a CommandError, as is any answer but yes
	(with EXIT_COMMAND_FAILED). stdin and stderr are sys.stdin and sys.stderr unless given (what it says is a prompt, which stays on the terminal when the output is redirected).
	'''
	stdin = sys.stdin if stdin is None else stdin
	stderr = sys.stderr if stderr is None else stderr
	# the folder it would be made in, when it is not there yet
	there = root if os.path.lexists(root) else os.path.dirname(root)
	mount = mount_holding(current_mount_table(), there)
	where = f'the filesystem mounted at {mount[0]} ({mount[1]})' if mount is not None else 'a filesystem the mount table does not show'
	try:
		st = os.statvfs(there)
	except OSError as e:
		raise CommandError(f'Cannot tell how much space {there} has: {e}', EXIT_COMMAND_FAILED)
	free = st.f_bavail * st.f_frsize
	whole, end = (versions[0], 'oldest') if backward else (versions[-1], 'newest')
	# each file of version is a copy one of these made: at most all of them together
	holders = [kept for kept in versions if (kept.number <= version.number if backward else kept.number >= version.number)]
	most = sum(kept.size for kept in holders)
	if not resuming and free < whole.size:
		raise CommandError(f'Not restoring the whole job into {root}: {where} has {show_size(free)} free, less than the {show_size(whole.size)} the {end} kept version, V{whole.number}, took in the vault; is the right disk mounted there? Restore into a folder instead')
	took = f'V{holders[0].number}' if len(holders) == 1 else f'V{holders[0].number} to V{holders[-1].number}'
	lines = [f'Restoring the whole job into {root}, on {where}: {show_size(free)} free, {took} took {show_size(most)} in the vault']
	if not resuming and free < most:
		lines.append(f'V{version.number} may not fit: its files can come from any of {took}, more than the free space')
	record = status.jobs.get(job_name)
	if status.alive and (record is None or record['state'] != 'stopped'):
		lines.append(f'reverberator is running job {job_name}, which will back the restore up as one large change')
	if not yes and (stdin is None or not stdin.isatty()):
		raise CommandError(f'{"; ".join(lines)}: give --yes to go on, as there is no terminal to ask on')
	for line in lines:
		# the paths, the mount's source and the job's name are anyone's to choose
		print(shown(line), file=stderr)
	if yes:
		return
	print('Continue? [y/N] ', end='', file=stderr, flush=True)
	if stdin.readline().strip().lower() not in ('y', 'yes'):
		raise CommandError('Cancelled', EXIT_COMMAND_FAILED)

def restore_command(args) -> int:
	'''
	Copy a file, a folder or a whole job out of a kept version into a destination folder, or with --in-place back to its
	own path, moving what is there aside first (the whole job only into its empty monitored path, once asked). A folder
	restore that stopped or failed part way is picked up by running it again, or kept as it is by running it again
	with --accept. One run of a restore into a target at a time. Exits 0 once everything was restored (or kept),
	EXIT_COMMAND_FAILED when anything was not (each named) or a disk of the vault's pool is missing (warned), EXIT_USAGE when it cannot start.
	'''
	# a folder's restore walks the version, a listing open a level of it
	raise_open_file_limit()
	if args.in_place and args.dest is not None:
		raise CommandError('Give a destination folder or --in-place, not both')
	if not args.in_place and args.dest is None:
		raise CommandError('Give the folder to restore into, or --in-place')
	if args.threads is None or args.threads < 1:
		raise CommandError('--threads must be at least 1')
	# resolved once: the typed path is not looked at again, whatever its symlinks point to later
	dest = None if args.in_place else os.path.realpath(args.dest)
	rule_path = command_rule_path(args, read_status(state_dir_path(args.state_dir)))
	rules = load_command_rules(rule_path)
	rule, rel = find_job(rules, args.path, args.job)
	job_vault = job_vault_path(rule)
	# taken before the versions are listed and held to the last copy, so the daemon removes none of them meanwhile; the
	# picker and the prompt hold only this, so a restore left at its prompt never holds a backup off
	with command_lock(rule.job_name, 'history', args.state_dir):
		warned = vault_pool_warning(job_vault)
		try:
			require_job_vault(job_vault)
			versions = versions_of_a_batch(job_vault, rule.job_name, args.state_dir)
			# the layout, read once for the picking, waiting while the daemon writes the manifest. no restore lock is held yet,
			# so these reads are checked against a running batch, and may wait for it
			reading = vault_reading(job_vault, rule.job_name, args.state_dir)
			kind = path_kind(job_vault, versions, rel, reading) if versions else None
			if kind is None:
				raise CommandError(never_backed_up(rule, rule_path, rel, args.path.endswith('/')))
			# refused before a version is picked, and again once one is, as picking can take a while
			target = restore_target(rules, dest, rel, rule.mon_path, args.dest)
			first = check_target(target, rule.job_name, rel, args.in_place, accept=args.accept)
			holds = lambda version: read_walked(job_vault, version.number, rel, reading).kind != 'missing'
			# only the picker shows them, and for a whole job they come from every change list
			picking = args.version is None and args.at is None and sys.stdin is not None and sys.stdin.isatty()
			candidates = restore_candidates(job_vault, versions, rule.mon_path, rel, kind, reading) if picking else []
			version = choose_version(candidates, versions, holds, args.version, args.at, sys.stdin, sys.stderr)
		except OSError as e:
			raise CommandError(f'The vault {job_vault} cannot be read: {e}', EXIT_COMMAND_FAILED)
		target = restore_target(rules, dest, rel, rule.mon_path, args.dest)
		if args.in_place and not rel and not args.accept:
			# the daemon as it is now, not before the picking; asked before the monitored path is looked at for the last
			# time, as an answer can take a while
			confirm_whole_job_in_place(rule.job_name, version, versions, target, read_status(state_dir_path(args.state_dir)), args.yes, first == 'resume', sys.stdin, sys.stderr, reading.backward)
		# the daemon backs the job up only once the copy ends. what the picking read is read again: a backup may have
		# committed since
		with command_restore_locks(rule.job_name, args.state_dir):
			# no batch changes the vault from here on, and one waiting for this lock holds the backup lock: nothing here waits for it
			try:
				versions = list_versions(job_vault)
			except OSError as e:
				raise CommandError(f'The vault {job_vault} cannot be read: {e}', EXIT_COMMAND_FAILED)
			picked = version
			version = next((kept for kept in versions if kept.name == picked.name), None)
			if version is None:
				raise CommandError(f'V{picked.number} ({picked.name}) is no longer kept in the vault {job_vault}: run the restore again to pick another version', EXIT_COMMAND_FAILED)
			# with --accept, a marker there is one of this restore's or a CommandError
			found = check_target(target, rule.job_name, rel, args.in_place, version, accept=args.accept)
			aside = None
			if found == 'move aside':
				# the live entry is moved only for a version that can put something in its place
				try:
					entry = resolve_version_entry(job_vault, version.path, rel, rule.mon_path)
				except OSError:
					entry = None
				if entry is None or restore_failure(entry, version) is None:
					aside = move_target_aside(target)
			report = RestoreReport(vault_incomplete=warned)
			try:
				if args.accept:
					accept_restore(job_vault, version, rule.mon_path, rel, target, report)
				else:
					restore_entry(job_vault, version, rule.mon_path, rel, target, args.threads, report, resume=found in ('resume', 'into root'), aside=aside, marked=found == 'resume')
			except KeyboardInterrupt:
				if report.marker is None:
					raise
				if report.recopy:
					# a recopy not done, a sync on the way out that failed, or a marker that still says its copies are not known
					# to be on disk: a run again copies everything again
					raise CommandError(f'Interrupted: what {target} holds is not known to be on disk: run the same restore again, which copies everything again. {unfinished_note(target)}', EXIT_COMMAND_FAILED)
				if report.handing_over:
					# the folders handed over are another user's now, which a run again refuses to write into
					raise CommandError(f'Interrupted: the restore was stopped while giving its folders their owners; finish it by running the same restore again with --accept. {unfinished_note(target)}', EXIT_COMMAND_FAILED)
				# synced on its way out, or stopped after its own sync
				raise CommandError(f'Interrupted: run the same restore again to pick it up, or again with --accept to keep what it restored as it is. {unfinished_note(target)}', EXIT_COMMAND_FAILED)
			finally:
				report.progress(sys.stderr, done=True)
	print(report.summary())
	return EXIT_COMMAND_FAILED if report.failed or warned else 0

def run_command(argv:list) -> int:
	'''Run the command argv names and return its exit status; a CommandError prints its message on stderr.'''
	global tl
	args = get_command_args(argv)
	old_tl = tl
	# library logging stays off the output
	tl = LockedLogger(Tee_Logger.teeLogger(systemLogFileDir='/dev/null', programName='reverberator', compressLogAfterMonths=0, deleteLogAfterYears=0, suppressPrintout=True, noLog=True))
	try:
		return COMMAND_FUNCTIONS[args.command](args)
	except CommandError as e:
		# it can quote a typed or a monitored path
		print(shown(e.message), file=sys.stderr)
		return e.code
	except KeyboardInterrupt:
		print('Interrupted', file=sys.stderr)
		return EXIT_COMMAND_FAILED
	finally:
		tl = old_tl

COMMAND_FUNCTIONS = {'status': status_command, 'history': history_command, 'restore': restore_command}

if __name__ == "__main__":
	main()
# %%
