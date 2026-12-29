# Copyright (c) 2026 Adham Momen
# Licensed under the Volatility Software License 1.0:
# https://www.volatilityfoundation.org/license/vsl-v1.0
"""Finding terminals and their buffers in a Linux memory image."""

import dataclasses
import logging
from typing import Dict, Iterator, List, Optional, Tuple

from volatility3.framework import constants, exceptions, interfaces, renderers
from volatility3.framework.objects import utility
from volatility3.plugins.linux import pslist

vollog = logging.getLogger(__name__)

#: drivers/tty/pty.c: the names of the two halves of a pseudo-terminal. The type
#: numbers would do as well, but they changed somewhere after Linux 6.8.
_MASTER, _SLAVE = "pty_master", "pty_slave"
#: linux/tty.h: N_TTY, the line discipline that keeps the buffers read here
_N_TTY = 0
#: asm-generic/termbits.h
_ICANON, _ECHO = 0x2, 0x8
#: More open files than this in one process means a corrupted structure
_MAX_FDS = 1 << 20
_MAX_DRIVER_LINES = 1024


@dataclasses.dataclass(frozen=True)
class Process:
    """The parts of a task that the plugins print."""

    pid: int
    name: str

    def __str__(self) -> str:
        return f"{self.name}({self.pid})"


@dataclasses.dataclass
class Buffer:
    """The input side of one terminal end: what was written to it."""

    data: bytes
    head: int
    unread: int

    @property
    def kept(self) -> int:
        return min(self.head, len(self.data))


@dataclasses.dataclass
class Terminal:
    """A terminal, as seen by the programs that run in it.

    For a pseudo-terminal this is the pair of both ends. ``typed`` comes from
    the end the shell uses, ``shown`` from the end that sshd, tmux or a terminal
    window holds. A console or serial line has no second end.
    """

    name: str
    offset: int
    columns: int = 0
    rows: int = 0
    typed: Optional[Buffer] = None
    shown: Optional[Buffer] = None
    mode: str = ""
    session: int = 0
    foreground: int = 0
    members: List[Process] = dataclasses.field(default_factory=list)
    holders: List[Process] = dataclasses.field(default_factory=list)
    opened: interfaces.renderers.BaseTypes = dataclasses.field(
        default_factory=renderers.NotAvailableValue
    )
    last_input: interfaces.renderers.BaseTypes = dataclasses.field(
        default_factory=renderers.NotAvailableValue
    )
    last_output: interfaces.renderers.BaseTypes = dataclasses.field(
        default_factory=renderers.NotAvailableValue
    )

    @property
    def is_pseudo(self) -> bool:
        return self.name.startswith("pts/")


class TerminalFinder:
    """Collects the terminals of an image. Create one per plugin run."""

    def __init__(
        self, context: interfaces.context.ContextInterface, kernel_name: str
    ) -> None:
        self._context = context
        self._kernel_name = kernel_name
        self._kernel = context.modules[kernel_name]
        self._layer = context.layers[self._kernel.layer_name]
        self._terminals: Dict[int, Terminal] = {}
        self._tasks: Dict[int, interfaces.objects.ObjectInterface] = {}
        #: Virtual addresses of the buffers that are in use
        self.live_buffers: List[int] = []

    def _is_supported(self) -> bool:
        """Checks that the kernel keeps its buffers where this module looks."""
        try:
            structure = self._kernel.get_type("n_tty_data")
        except exceptions.SymbolError:
            missing = ["n_tty_data"]
        else:
            members = ("read_head", "read_tail", "read_buf")
            missing = [name for name in members if not structure.has_member(name)]
        if missing:
            vollog.error(
                "This kernel is not supported: %s not found in the symbol table",
                ", ".join(missing),
            )
        return not missing

    def find(self) -> List[Terminal]:
        """Returns all terminals that belong to a process, a file or a driver."""
        if not self._is_supported():
            return []
        operations = self._tty_file_operations()
        for task in pslist.PsList.list_tasks(self._context, self._kernel_name):
            try:
                process = Process(int(task.tgid), utility.array_to_string(task.comm))
            except exceptions.InvalidAddressException:
                continue
            self._tasks[process.pid] = task
            terminal = self._controlling_terminal(task)
            if terminal:
                terminal.members.append(process)
            for tty in self._open_ttys(task, operations):
                self._note_holder(tty, process)
        for tty in self._driver_ttys():
            self._add(tty)
        if not self._terminals:
            vollog.warning(
                "No terminal could be read, %d processes were seen. If the image is "
                "damaged, this does not mean that nobody used the machine",
                len(self._tasks),
            )
        return sorted(self._terminals.values(), key=lambda item: _sort_key(item.name))

    def task(self, pid: int) -> Optional[interfaces.objects.ObjectInterface]:
        return self._tasks.get(pid)

    # Discovery

    def _symbol_address(self, name: str) -> Optional[int]:
        try:
            return self._kernel.get_absolute_symbol_address(name)
        except exceptions.SymbolError:
            vollog.debug("Kernel symbol %s is not in the symbol table", name)
            return None

    def _tty_file_operations(self) -> Dict[int, str]:
        found = {}
        for name in ("tty_fops", "ptmx_fops", "console_fops"):
            address = self._symbol_address(name)
            if address is not None:
                found[self._layer.canonicalize(address)] = name
        return found

    def _controlling_terminal(
        self, task: interfaces.objects.ObjectInterface
    ) -> Optional[Terminal]:
        try:
            pointer = task.signal.tty
            if not (pointer and pointer.is_readable()):
                return None
            return self._add(pointer.dereference())
        except exceptions.InvalidAddressException:
            return None

    def _open_ttys(
        self, task: interfaces.objects.ObjectInterface, operations: Dict[int, str]
    ) -> Iterator[interfaces.objects.ObjectInterface]:
        """Yields the tty behind every open terminal file of a process."""
        try:
            if not (task.files and task.files.is_readable()):
                return
            table, count = task.files.get_fds(), int(task.files.get_max_fds())
        except (exceptions.InvalidAddressException, AttributeError):
            return
        if not table or not 0 < count <= _MAX_FDS:
            return
        file_type = self._kernel.symbol_table_name + constants.BANG + "file"
        descriptors = utility.array_of_pointers(
            table, count=count, subtype=file_type, context=self._context
        )
        seen = set()
        for index in range(count):
            try:
                pointer = descriptors[index]
                if not (pointer and pointer.is_readable()) or int(pointer) in seen:
                    continue
                seen.add(int(pointer))
                operation = self._layer.canonicalize(int(pointer.f_op))
                if operation not in operations or not pointer.private_data:
                    continue
                private = self._kernel.object(
                    "tty_file_private", int(pointer.private_data), absolute=True
                )
                if private.tty and private.tty.is_readable():
                    yield private.tty.dereference()
            except exceptions.InvalidAddressException:
                continue

    def _driver_ttys(self) -> Iterator[interfaces.objects.ObjectInterface]:
        """Yields consoles and serial lines, also those without a process."""
        address = self._symbol_address("tty_drivers")
        if address is None:
            return
        head = self._kernel.object("list_head", address, absolute=True)
        driver_type = self._kernel.symbol_table_name + constants.BANG + "tty_driver"
        tty_type = self._kernel.symbol_table_name + constants.BANG + "tty_struct"
        for driver in head.to_list(driver_type, "tty_drivers"):
            try:
                count = int(driver.num)
                if not driver.ttys or not 0 < count <= _MAX_DRIVER_LINES:
                    continue
                pointers = utility.array_of_pointers(
                    driver.ttys.dereference(),
                    count=count,
                    subtype=tty_type,
                    context=self._context,
                )
                for pointer in pointers:
                    if pointer and pointer.is_readable():
                        yield pointer.dereference()
            except exceptions.InvalidAddressException:
                continue

    # Reading one terminal

    def _driver_name(self, tty: interfaces.objects.ObjectInterface) -> str:
        pointer = tty.driver.driver_name
        if not (pointer and pointer.is_readable()):
            return ""
        return utility.pointer_to_string(pointer, count=32)

    def _note_holder(
        self, tty: interfaces.objects.ObjectInterface, process: Process
    ) -> None:
        try:
            if self._driver_name(tty) == _MASTER:
                if not tty.link or not tty.link.is_readable():
                    return
                terminal = self._add(tty.link.dereference())
                if terminal and process not in terminal.holders:
                    terminal.holders.append(process)
            else:
                self._add(tty)
        except exceptions.InvalidAddressException:
            return

    def _add(self, tty: interfaces.objects.ObjectInterface) -> Optional[Terminal]:
        offset = int(tty.vol.offset)
        if offset in self._terminals:
            return self._terminals[offset]
        try:
            terminal = self._read(tty)
        except exceptions.InvalidAddressException:
            vollog.debug("Skipping the unreadable terminal at %#x", offset)
            return None
        self._terminals[offset] = terminal
        return terminal

    def _read(self, tty: interfaces.objects.ObjectInterface) -> Terminal:
        name = utility.array_to_string(tty.name)
        is_pseudo = self._driver_name(tty) == _SLAVE
        if is_pseudo:
            name = f"pts/{int(tty.index)}"
        terminal = Terminal(name=name or "unnamed", offset=int(tty.vol.offset))
        terminal.columns, terminal.rows = (
            int(tty.winsize.ws_col),
            int(tty.winsize.ws_row),
        )
        flags = int(tty.termios.c_lflag)
        terminal.mode = ("line" if flags & _ICANON else "raw") + (
            "" if flags & _ECHO else ", no echo"
        )
        terminal.typed = self._read_buffer(tty)
        if is_pseudo and tty.link and tty.link.is_readable():
            terminal.shown = self._read_buffer(tty.link.dereference())
        control = tty.member("ctrl") if tty.has_member("ctrl") else tty
        terminal.session = self._pid_number(control.session)
        terminal.foreground = self._pid_number(control.pgrp)
        self._read_times(tty, terminal)
        return terminal

    def _read_buffer(self, tty: interfaces.objects.ObjectInterface) -> Optional[Buffer]:
        """Reads the n_tty_data behind one end of a terminal."""
        try:
            discipline = tty.ldisc.ops
            number = (
                discipline.num if discipline.has_member("num") else tty.termios.c_line
            )
            if int(number) != _N_TTY or not tty.disc_data:
                return None
            data = self._kernel.object("n_tty_data", int(tty.disc_data), absolute=True)
            self.live_buffers.append(int(data.vol.offset))
            head, tail = int(data.read_head), int(data.read_tail)
            size = int(data.read_buf.vol.count)
            raw = self._layer.read(int(data.read_buf.vol.offset), size, pad=True)
        except exceptions.InvalidAddressException:
            return None
        return Buffer(raw, head, max(0, min(head - tail, size)))

    def _pid_number(self, pointer: interfaces.objects.ObjectInterface) -> int:
        """Returns the process number of a struct pid in the first namespace."""
        try:
            if not (pointer and pointer.is_readable()):
                return 0
            offset = self._kernel.get_type("pid").relative_child_offset("numbers")
            number = self._kernel.object("upid", int(pointer) + offset, absolute=True)
            return int(number.nr)
        except exceptions.InvalidAddressException:
            return 0

    def _read_times(
        self, tty: interfaces.objects.ObjectInterface, terminal: Terminal
    ) -> None:
        """Takes the times from the device file, as the ``w`` command does."""
        private_type = (
            self._kernel.symbol_table_name + constants.BANG + "tty_file_private"
        )
        for private in tty.tty_files.to_list(private_type, "list"):
            try:
                inode = private.file.get_inode()
                # /dev/tty and /dev/console also lead here; their times are shared
                if not inode or int(inode.i_rdev) != _device_number(tty):
                    continue
                terminal.opened = inode.get_change_time()
                terminal.last_input = inode.get_access_time()
                terminal.last_output = inode.get_modification_time()
                return
            except exceptions.InvalidAddressException:
                continue


def _device_number(tty: interfaces.objects.ObjectInterface) -> int:
    major = int(tty.driver.major)
    minor = int(tty.driver.minor_start) + int(tty.index)
    # The kernel's internal dev_t: 12 bits of major, 20 bits of minor
    return (major << 20) | minor


def _sort_key(name: str) -> Tuple[str, int]:
    letters = name.rstrip("0123456789")
    return letters, int(name[len(letters) :] or 0)
