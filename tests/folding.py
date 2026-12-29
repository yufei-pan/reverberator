'''
A stand-in for a vault whose filesystem takes names that differ in case alone for one: a Samba share, an ext4 or f2fs folder with casefold. Every call of os.* on a path
below the vault, rename_exchange() and the cp and rm a backup queues find an entry whatever the case its name is given in (queued on multiCMD.AsyncExecutor: a command run by
multiCMD.run_command() gets its paths as given), and what is made keeps the name it was first made under, as those filesystems do. What each does was run on real ones (a Samba share, ext4 and f2fs with casefold, 2026-12-24); four things differ among them, the modes:
- what a rename of an entry onto its own name in other letters does: renames it (Samba), or answers done and does nothing (the kernel's vfs_rename(), where both names are
  one inode: ext4, f2fs);
- whether there is a RENAME_EXCHANGE (ext4, f2fs) or not (a share), where a record is made by hard links before a phase and a folder goes in by two renames; a share's client takes
  RENAME_NOREPLACE alone (read in the kernel's source, 7.0);
- whether an answer outlives its entry (a share; run on one, kernel 7.0, 2026-12-24): the kernel's SMB client keeps what a look found under each spelling it was asked for, for a second (its
  actimeo). So under other letters than the entry that went had it is still there to a look, and to a mkdir, which answers that it exists, while the server knows of nothing below it. The same
  answer refuses an exclusive create, and a rename onto that name where one of the two is a folder and the other is none (read in the kernel's source, not run on a share). A listing
  is the server's own, and so is a look that is forced past what the client keeps (there_now()), which mends the answer too. Here an answer is kept until later() is called, and goes along where a folder above it is renamed. And from kernel 6.18 on (read in the source of 7.0; a real share answered so) it goes on saying that nothing is at a name, once a
  look found nothing by it or the client removed what was there (by its own call, or by the rm that a backup queues), for as long as it holds the listing of the folder, whatever stands there by another spelling since and however the look is made: a file or
  a folder that the client makes, moves or removes in the folder ends that listing, and the next one begins it anew (unseen());
- whether an entry keeps its one inode number under every name it is asked for. A share's default mount takes the server's numbers, and so it does (the 'serverino' mode); mounted noserverino the client
  numbers an entry anew by each name (the 'share' mode). A client can give the server's numbers up on a default mount too, after a look at a folder under another spelling (seen on a real share): that change is not stood in for.
'''
import contextlib
import errno
import os
import stat
import types
import unicodedata
import zlib

import reverberator as rv

# the name of a mode: (a rename onto the entry's own name does something, there is a RENAME_EXCHANGE, an answer outlives its entry, an entry has another number under another name). 'renames' is no filesystem run:
# the first difference alone
MODES = {'casefold': (False, True, False, False), 'renames': (True, True, False, False), 'share': (True, False, True, True), 'serverino': (True, False, True, False)}
# what a test that speaks of a share runs on
SHARES = ('share', 'serverino')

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


def by_accents(name: str) -> str:
	'''The rule of ZFS with normalization (read in its manual, not run): the ways to write an accent are one name, and the cases are told apart.'''
	return unicodedata.normalize('NFD', name)


class Folding:
	'''
	The stand-in, from its making to the end of the test (monkeypatch), for everything below root, which must be a real path. reached holds each name found under another spelling than it was given;
	answers, where a client keeps them, {a path as it was asked for: the lstat of what was there}; gone, the paths by which such a client knows of nothing, listings, the folders whose listing it holds,
	and denied, the paths where it said so of an entry that the folder lists by another spelling, each as it was asked for.
	'''
	# (a class of this name that lets a real filesystem answer makes none of them)
	answers, gone, listings, denied, renumbers = None, frozenset(), frozenset(), frozenset(), False

	def __init__(self, monkeypatch, root: str, mode: str, one_name=by_case):
		self.root, self.one_name, self.reached = root, one_name, set()
		self.real = {name: getattr(os, name) for name in BY_PATH + BY_TWO_PATHS}
		renames, exchanges, keeps, self.renumbers = MODES[mode]
		self.answers = {} if keeps else None
		self.gone, self.listings, self.denied = set(), set(), set()
		# {a handle: (the number of its entry, the path it was opened by)}
		self.handles, self.fstat = {}, os.fstat
		def fstat(handle):
			st = self.fstat(handle)
			number, asked = self.handles.get(handle, (None, None))
			return self.numbered(asked, st) if number == st.st_ino else st
		monkeypatch.setattr(os, 'fstat', fstat)
		for name in BY_PATH:
			monkeypatch.setattr(os, name, self.by_path(name))
		for name in BY_TWO_PATHS:
			monkeypatch.setattr(os, name, self.by_two_paths(name, renames))
		# what a function can do is asked of the function itself (shutil.copystat())
		for able in ('supports_dir_fd', 'supports_fd', 'supports_follow_symlinks', 'supports_effective_ids'):
			held = getattr(os, able)
			monkeypatch.setattr(os, able, held | {getattr(os, name) for name, call in self.real.items() if call in held})
		exchange, run_command = rv.rename_exchange, rv.multiCMD.AsyncExecutor.run_command
		def rename_exchange(a, b, flag=rv.RENAME_EXCHANGE):
			if exchanges:
				return exchange(self.spelled(a), self.spelled(b), flag)
			if flag != rv.RENAME_NOREPLACE:
				raise OSError(errno.EINVAL, os.strerror(errno.EINVAL), a, None, b)
			# the kernel's SMB client takes this one flag (cifs_rename2()), and the kernel refuses by it a name that the client finds, or keeps an answer for
			if os.path.lexists(b):
				raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), a, None, b)
			os.rename(a, b)
		monkeypatch.setattr(rv, 'rename_exchange', rename_exchange)
		def queued(executor, command, *args, **kwargs):
			for word in command[1:]:
				self.changed(os.path.dirname(word))
				# what rm removes the client removed, as by a call of its own: it says from then on that nothing is at that name (unseen())
				if command[0] == 'rm' and self.answers is not None and word.startswith(self.root + '/'):
					self.gone.add(os.path.normpath(word))
			return run_command(executor, [command[0], *(self.spelled(word) if word.startswith('/') else word for word in command[1:])], *args, **kwargs)
		monkeypatch.setattr(rv.multiCMD.AsyncExecutor, 'run_command', queued)
		# a count of links is the filesystem's at this moment, by the look links_now() makes, at the name the folder lists: below this stand-in can lie a mergerfs pool, where an lstat has the count of a second ago,
		# so that a version would be counted by other sizes than it has. What a client knows nothing of has none
		counted = types.FunctionType(rv.links_now.__code__, dict(vars(rv)))
		def links_now(path):
			os.lstat(path)
			return counted(self.spelled(path))
		monkeypatch.setattr(rv, 'links_now', links_now)
		# there_now() asks by os.lstat() then
		monkeypatch.setattr(rv, 'LIBC_STATX', None)
		there_now = rv.there_now
		def forced(path, *args, **kwargs):
			if self.answers:
				self.answers.pop(os.path.normpath(path), None)
			return there_now(path, *args, **kwargs)
		monkeypatch.setattr(rv, 'there_now', forced)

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

	def later(self) -> None:
		'''The time is over for which a client keeps an answer, or a listing.'''
		if self.answers:
			self.answers.clear()
		self.listings.clear()

	@contextlib.contextmanager
	def afterwards(self):
		'''What is asked in the block is asked once that time is over; after it the client goes on with what it kept until then, as the next batch can come at once.'''
		kept = self.answers, self.gone, self.listings
		self.answers, self.gone, self.listings = None if self.answers is None else {}, set(), set()
		try:
			yield
		finally:
			self.answers, self.gone, self.listings = kept

	def unseen(self, path: str) -> bool:
		'''
		Whether a client says, and asks nobody, that nothing is at path, as it is given: it knows of nothing by that name, or by one on the way there, in a folder whose listing it holds. Never where
		something stands by the very name: what made it there, the database's own library say, went by this client.
		'''
		while path.startswith(self.root + '/'):
			above = os.path.dirname(path)
			if path in self.gone and above in self.listings:
				try:
					self.real['lstat'](path)
				except OSError:
					if self.spelled(path) != path:
						self.denied.add(path)
					return True
			path = above
		return False

	def changed(self, folder: str) -> None:
		'''Something was made, moved or removed in folder: the client lets go of its listing, whatever name it was listed by.'''
		if self.listings and (folder + '/').startswith(self.root + '/'):
			there = self.spelled(folder)
			self.listings -= {name for name in list(self.listings) if self.spelled(name) == there}

	def outlived(self, path: str) -> 'os.stat_result | None':
		'''What a client still answers for path, asked for as it is given, whose entry went; None where it knows no better than the server.'''
		kept = None if self.answers is None else self.answers.get(os.path.normpath(path))
		try:
			return None if kept is None or self.real['lstat'](self.spelled(path)).st_ino == kept.st_ino else kept
		except OSError:
			return kept

	def answered(self, path: str, gone: bool = False) -> None:
		'''A client had an answer for path, asked for as it is given, and keeps it where the entry has another name: what goes by its own is gone for the client too. gone: what was there before is known to be gone, and all below it.'''
		if self.answers is None or not (path + '/').startswith(self.root + '/'):
			return
		path = os.path.normpath(path)
		# (a comparison looks from several threads)
		for name in [name for name in list(self.answers) if (name + '/').startswith(path + '/')] if gone else ():
			self.answers.pop(name, None)
		there = self.spelled(path)
		if there != path:
			with contextlib.suppress(OSError):
				self.answers[path] = self.real['lstat'](there)

	def knows(self, path: str, there: bool) -> None:
		'''What a client learned by a call at path, as it is given: that something is there, or nothing.'''
		if self.answers is not None and path.startswith(self.root + '/'):
			(self.gone.discard if there else self.gone.add)(path)

	def numbered(self, path: str, st: os.stat_result) -> os.stat_result:
		'''st, as a client gives it for path: where it numbers entries itself (renumbers), another inode number under another name than its own, one for each.'''
		if not self.renumbers or os.path.normpath(path) == self.spelled(os.path.normpath(path)):
			return st
		made, (fields, more) = st.__reduce__()
		return made((fields[0], zlib.crc32(os.fsencode(path)) << 32 | fields[1] & 0xffffffff, *fields[2:]), more)

	def by_path(self, name: str):
		call = self.real[name]
		def of_one(path='.', *args, **kwargs):
			if isinstance(path, int):
				return call(path, *args, **kwargs)
			if kwargs.get('dir_fd') is not None:
				# a name in an open folder, as the copies open every entry: asked as the folder's path and that name, as a client is asked (an empty name is the handle's own entry)
				folder = self.real['readlink'](f'/proc/self/fd/{kwargs["dir_fd"]}')
				if not path or not (folder + '/').startswith(self.root + '/'):
					return call(path, *args, **kwargs)
				kwargs = {key: value for key, value in kwargs.items() if key != 'dir_fd'}
				path = os.path.join(folder, os.fsdecode(path))
			asked = os.fsdecode(path)
			makes = name == 'open' and args and args[0] & os.O_CREAT
			exclusive = makes and args[0] & os.O_EXCL
			# (a name to be made is the server's to judge)
			place = os.path.normpath(asked)
			if self.unseen(os.path.dirname(place) if makes or name == 'mkdir' else place):
				raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), path)
			kept = self.outlived(asked) if name in ('lstat', 'stat', 'mkdir') or exclusive else None
			if kept is not None:
				if name == 'mkdir' or exclusive:
					raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), path)
				return self.numbered(asked, kept)
			gone = name in ('mkdir', 'rmdir', 'unlink', 'remove')
			try:
				answer = call(self.spelled(path), *args, **kwargs)
			except FileExistsError:
				# a mkdir that the server refuses has the client let go of what it knew of the name (cifs_mkdir())
				if name == 'mkdir':
					self.gone.discard(place)
				raise
			except (FileNotFoundError, NotADirectoryError):
				self.knows(place, False)
				raise
			finally:
				self.answered(asked, gone)
			self.knows(place, name not in ('rmdir', 'unlink', 'remove'))
			if gone or makes:
				self.changed(os.path.dirname(place))
			if name in ('scandir', 'listdir') and self.answers is not None:
				self.listings.add(place)
			if name == 'open' and self.answers is not None:
				self.handles[answer] = self.fstat(answer).st_ino, asked
			return self.numbered(asked, answer) if name in ('lstat', 'stat') else answer
		return of_one

	def by_two_paths(self, name: str, renames: bool):
		call = self.real[name]
		def of_two(source, target, *args, **kwargs):
			asked = os.fsdecode(target)
			came, went = os.path.normpath(asked), None if name == 'symlink' else os.path.normpath(os.fsdecode(source))
			if self.unseen(os.path.dirname(came)) or went is not None and self.unseen(went):
				raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), source, None, target)
			if name in ('rename', 'replace') and self.unseen(came) and self.spelled(source) != self.spelled(target) and self.outlived(asked) is None:
				# the client sends every rename with its flag to replace (read in the kernel's source, smb2inode.c), so the server puts a file over a file that the client knows of nothing by; where one of the two is a folder it refuses
				with contextlib.suppress(FileNotFoundError):
					if any(stat.S_ISDIR(self.real['lstat'](self.spelled(path)).st_mode) for path in (target, source)):
						raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), source, None, target)
			kept = self.outlived(asked)
			if kept is not None:
				if name in ('link', 'symlink'):
					raise FileExistsError(errno.EEXIST, os.strerror(errno.EEXIST), source, None, target)
				# a rename onto what the client keeps as there is refused where one of the two is a folder and the other is none (may_delete() in the kernel)
				folder = stat.S_ISDIR(self.real['lstat'](self.spelled(source)).st_mode)
				if folder != stat.S_ISDIR(kept.st_mode):
					code = errno.ENOTDIR if folder else errno.EISDIR
					raise OSError(code, os.strerror(code), source, None, target)
			if name == 'symlink':
				# its first word is a text, not a path
				call(source, self.spelled(target), *args, **kwargs)
				self.knows(came, True)
				self.changed(os.path.dirname(came))
				return self.answered(asked, True)
			held, place = self.spelled(source), self.spelled(target)
			if name != 'link' and held == place and os.fsdecode(source) != asked:
				if not renames:
					return None
				place = os.path.join(os.path.dirname(place), os.path.basename(target))
			call(held, place, *args, **kwargs)
			top = went + '/'
			if name != 'link':
				# and what is known to be gone below it, but not its listings
				self.gone = {came + path[len(went):] if path.startswith(top) else path for path in list(self.gone)}
				self.listings -= {path for path in list(self.listings) if (path + '/').startswith((top, came + '/'))}
			self.knows(came, True)
			for path in {came, went}:
				self.changed(os.path.dirname(path))
			# what is known below a folder goes with it
			along = {os.path.join(os.path.normpath(asked), below[len(top):]): st for below, st in list((self.answers or {}).items()) if name != 'link' and below.startswith(top)}
			for path in (os.fsdecode(source), asked) if name != 'link' else (asked,):
				self.answered(path, True)
			if along:
				self.answers.update(along)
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
