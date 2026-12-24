'''
A stand-in for a vault whose filesystem takes names that differ in case alone for one: a Samba share, an ext4 or f2fs folder with casefold. Every call of os.* on a path
below the vault, rename_exchange() and the cp and rm a backup runs find an entry whatever the case its name is given in, and what is made keeps the name it was first made
under, as those filesystems do. What each does was run on real ones (a Samba share, ext4 and f2fs with casefold, 2026-12-24); two things differ among them, the modes:
- what a rename of an entry onto its own name in other letters does: renames it (Samba), or answers done and does nothing (the kernel's vfs_rename(), where both names are
  one inode: ext4, f2fs);
- whether there is a RENAME_EXCHANGE (ext4, f2fs) or not (a share), where a record is made by hard links before a phase and a folder goes in by two renames.
'''
import errno
import os
import stat
import unicodedata

import reverberator as rv

# the name of a mode: (a rename onto the entry's own name does something, there is a RENAME_EXCHANGE). The middle one is no filesystem run: each difference alone
MODES = {'casefold': (False, True), 'renames': (True, True), 'share': (True, False)}

BY_PATH = ('lstat', 'stat', 'readlink', 'scandir', 'listdir', 'mkdir', 'rmdir', 'unlink', 'remove', 'open', 'utime', 'chmod', 'chown', 'lchown', 'getxattr', 'setxattr', 'listxattr',
	'removexattr', 'truncate', 'access', 'statvfs', 'pathconf')
BY_TWO_PATHS = ('rename', 'replace', 'link', 'symlink')


def by_case(name: str) -> str:
	'''What two names must share to be one, by casefold(), under which ß and ss are one name too.'''
	return name.casefold()


def by_lower_case(name: str) -> str:
	'''A Samba server's rule: letters lowered one to one, so narrower than casefold(), and ß and ss are two names.'''
	return name.lower()


def by_case_and_accents(name: str) -> str:
	'''ext4's and f2fs's rule: an accent written as one character or as two is one name too, and a character that shows nothing (U+FE0F, which asks for an emoji's picture) counts for nothing.'''
	return unicodedata.normalize('NFD', name).casefold().replace('\ufe0f', '')


class Folding:
	'''The stand-in, from its making to the end of the test (monkeypatch), for everything below root, which must be a real path. reached holds each name found under another spelling than it was given.'''

	def __init__(self, monkeypatch, root: str, mode: str, one_name=by_case):
		self.root, self.one_name, self.reached = root, one_name, set()
		self.real = {name: getattr(os, name) for name in BY_PATH + BY_TWO_PATHS}
		renames, exchanges = MODES[mode]
		for name in BY_PATH:
			monkeypatch.setattr(os, name, self.by_path(self.real[name]))
		for name in BY_TWO_PATHS:
			monkeypatch.setattr(os, name, self.by_two_paths(self.real[name], renames))
		# what a function can do is asked of the function itself (shutil.copystat())
		for able in ('supports_dir_fd', 'supports_fd', 'supports_follow_symlinks', 'supports_effective_ids'):
			held = getattr(os, able)
			monkeypatch.setattr(os, able, held | {getattr(os, name) for name, call in self.real.items() if call in held})
		exchange, run_command = rv.rename_exchange, rv.multiCMD.AsyncExecutor.run_command
		def rename_exchange(a, b, *args):
			if not exchanges:
				raise OSError(errno.EINVAL, os.strerror(errno.EINVAL), a, None, b)
			exchange(self.spelled(a), self.spelled(b), *args)
		monkeypatch.setattr(rv, 'rename_exchange', rename_exchange)
		monkeypatch.setattr(rv.multiCMD.AsyncExecutor, 'run_command', lambda executor, command, *args, **kwargs: run_command(executor,
			[command[0], *(self.spelled(word) if word.startswith('/') else word for word in command[1:])], *args, **kwargs))
		# there_now() and links_now() ask by os.lstat() then
		monkeypatch.setattr(rv, 'LIBC_STATX', None)

	def spelled(self, path):
		'''path with each part below root as its folder lists it; from the first part that is not there on, as given.'''
		if isinstance(path, int) or not (os.fsdecode(path) + '/').startswith(self.root + '/'):
			return path
		here = self.root
		parts = [part for part in os.fsdecode(path)[len(self.root):].split('/') if part]
		for at, part in enumerate(parts):
			try:
				self.real['lstat'](os.path.join(here, part))
			except OSError:
				try:
					held = self.real['listdir'](here)
				except OSError:
					held = ()
				found = next((name for name in held if self.one_name(name) == self.one_name(part)), None)
				if found is None:
					here = os.path.join(here, *parts[at:])
					break
				self.reached.add(part)
				part = found
			here = os.path.join(here, part)
		return os.fsencode(here) if isinstance(path, bytes) else here

	def by_path(self, call):
		return lambda path='.', *args, **kwargs: call(path if kwargs.get('dir_fd') is not None else self.spelled(path), *args, **kwargs)

	def by_two_paths(self, call, renames: bool):
		def of_two(source, target, *args, **kwargs):
			if call is self.real['symlink']:
				# its first word is a text, not a path
				return call(source, self.spelled(target), *args, **kwargs)
			held, place = self.spelled(source), self.spelled(target)
			if call is not self.real['link'] and held == place and os.fsdecode(source) != os.fsdecode(target):
				if not renames:
					return None
				place = os.path.join(os.path.dirname(place), os.path.basename(target))
			return call(held, place, *args, **kwargs)
		return of_two

	def followed(self, path: str):
		'''Where path leads with every link on its way followed by whatever spelling its text has, as the kernel does on such a filesystem; None where that is nowhere.'''
		# the kernel gives up after 40
		for _ in range(41):
			here = '/'
			parts = [part for part in os.path.normpath(path).split('/') if part]
			for at, part in enumerate(parts, 1):
				here = self.spelled(os.path.join(here, part))
				try:
					is_link = stat.S_ISLNK(self.real['lstat'](here).st_mode)
				except OSError:
					return None
				if is_link:
					path = os.path.join(os.path.dirname(here), self.real['readlink'](here), *parts[at:])
					break
			else:
				return here
		return None
