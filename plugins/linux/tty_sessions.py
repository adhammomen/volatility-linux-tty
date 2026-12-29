# Copyright (c) 2026 Adham Momen
# Licensed under the Volatility Software License 1.0:
# https://www.volatilityfoundation.org/license/vsl-v1.0
"""Lists the terminals of a Linux system and who was using them."""

import datetime
from typing import Iterator, List, Optional, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.framework.renderers import format_hints
from volatility3.plugins import timeliner
from volatility3.plugins.linux import envars, pslist
from volatility3.plugins.linux.ttylib import kernel


class TtySessions(interfaces.plugins.PluginInterface, timeliner.TimeLinerInterface):
    """Lists terminals with their users, remote address, times and buffer sizes."""

    _required_framework_version = (2, 26, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel",
                description="Linux kernel",
                architectures=["Intel32", "Intel64"],
            ),
            requirements.VersionRequirement(
                name="pslist", component=pslist.PsList, version=(4, 0, 0)
            ),
            requirements.VersionRequirement(
                name="timeliner",
                component=timeliner.TimeLinerInterface,
                version=(1, 0, 0),
            ),
            requirements.BooleanRequirement(
                name="dump",
                description="Write the raw buffers to files, passwords included",
                default=False,
                optional=True,
            ),
        ]

    def _remote_address(
        self, finder: kernel.TerminalFinder, terminal: kernel.Terminal
    ) -> str:
        """Returns the client from SSH_CONNECTION of the first process that has it."""
        for process in terminal.members:
            task = finder.task(process.pid)
            if task is None:
                continue
            try:
                for name, value in envars.Envars.get_task_env_variables(
                    self.context, task
                ):
                    fields = value.split()
                    if name == "SSH_CONNECTION" and len(fields) == 4:
                        return f"{fields[0]}:{fields[1]}"
            except exceptions.InvalidAddressException:
                continue
        return ""

    def _user(self, finder: kernel.TerminalFinder, terminal: kernel.Terminal) -> int:
        """Returns the user ID of the session leader, or -1."""
        task = finder.task(terminal.session)
        try:
            return int(task.cred.uid) if task is not None else -1
        except exceptions.InvalidAddressException:
            return -1

    def _dump(self, terminal: kernel.Terminal) -> None:
        """Writes both buffers as they are in memory, not put in order."""
        for direction in ("typed", "shown"):
            buffer = getattr(terminal, direction)
            if buffer is None or not buffer.data.strip(b"\0"):
                continue
            name = f"{terminal.name.replace('/', '')}.{terminal.offset:#x}.{direction}"
            with self.open(f"{name}.{buffer.head}.bin") as output:
                output.write(buffer.data)

    def _generator(self) -> Iterator[Tuple[int, Tuple]]:
        finder = kernel.TerminalFinder(self.context, self.config["kernel"])
        for terminal in finder.find():
            if self.config.get("dump"):
                self._dump(terminal)
            names = {process.pid: str(process) for process in terminal.members}
            user = self._user(finder, terminal)
            remote = self._remote_address(finder, terminal)
            yield (
                0,
                (
                    format_hints.Hex(terminal.offset),
                    terminal.name,
                    user if user >= 0 else renderers.NotAvailableValue(),
                    remote or renderers.NotApplicableValue(),
                    ", ".join(map(str, terminal.holders))
                    or renderers.NotApplicableValue(),
                    names.get(terminal.session, renderers.NotAvailableValue()),
                    names.get(terminal.foreground, renderers.NotAvailableValue()),
                    ", ".join(names.values()) or renderers.NotAvailableValue(),
                    terminal.mode,
                    _amount(terminal.typed),
                    _amount(terminal.shown),
                    terminal.opened,
                    terminal.last_input,
                    terminal.last_output,
                ),
            )

    def generate_timeline(
        self,
    ) -> Iterator[Tuple[str, timeliner.TimeLinerType, datetime.datetime]]:
        """Yields the opening (changed), last input (accessed) and last output
        (modified) of every terminal."""
        finder = kernel.TerminalFinder(self.context, self.config["kernel"])
        for terminal in finder.find():
            leader = finder.task(terminal.session)
            who = (
                f"{utility.array_to_string(leader.comm)}({terminal.session})"
                if leader is not None
                else "no process"
            )
            events = (
                (timeliner.TimeLinerType.CHANGED, terminal.opened),
                (timeliner.TimeLinerType.ACCESSED, terminal.last_input),
                (timeliner.TimeLinerType.MODIFIED, terminal.last_output),
            )
            for kind, moment in events:
                if isinstance(moment, datetime.datetime):
                    yield f"Terminal {terminal.name} of {who}", kind, moment

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(
            [
                ("Offset", format_hints.Hex),
                ("Terminal", str),
                ("UID", int),
                ("Remote", str),
                ("Held by", str),
                ("Leader", str),
                ("Foreground", str),
                ("Processes", str),
                ("Mode", str),
                ("Typed", str),
                ("Shown", str),
                ("Opened", datetime.datetime),
                ("Last input", datetime.datetime),
                ("Last output", datetime.datetime),
            ],
            self._generator(),
        )


def _amount(buffer: Optional[kernel.Buffer]) -> interfaces.renderers.BaseTypes:
    if buffer is None:
        return renderers.NotApplicableValue()
    text = f"{buffer.kept} of {buffer.head}"
    return f"{text}, {buffer.unread} unread" if buffer.unread else text
