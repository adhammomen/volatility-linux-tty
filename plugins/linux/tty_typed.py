# Copyright (c) 2026 Adham Momen
# Licensed under the Volatility Software License 1.0:
# https://www.volatilityfoundation.org/license/vsl-v1.0
"""Recovers what was typed on the terminals of a Linux system."""

from typing import Iterator, List, Tuple

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.plugins.linux import pslist
from volatility3.plugins.linux.ttylib import evidence, kernel, masking


class TtyTyped(interfaces.plugins.PluginInterface):
    """Recovers the last 4096 bytes typed on every open terminal."""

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
            requirements.ListRequirement(
                name="terminal",
                description="Show only these terminals, for example pts/0",
                element_type=str,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="show-secrets",
                description="Do not mask passwords and keys",
                default=False,
                optional=True,
            ),
        ]

    def _generator(self) -> Iterator[Tuple[int, Tuple]]:
        wanted = self.config.get("terminal") or []
        show_secrets = bool(self.config.get("show-secrets"))
        finder = kernel.TerminalFinder(self.context, self.config["kernel"])
        for terminal in finder.find():
            if wanted and terminal.name not in wanted:
                continue
            found = evidence.examine(terminal)
            for number, line in enumerate(found.typed, 1):
                text, keys = line.text, line.keys
                if not show_secrets:
                    text, keys = found.masked(number - 1)
                notes = list(line.notes)
                if line.start_lost:
                    notes.append("start may be lost")
                if not line.finished:
                    notes.append("no Enter")
                if number <= found.before_flush:
                    notes.append("before an input flush")
                if text == masking.MASK:
                    notes.append("possible password")
                yield (0, (terminal.name, number, text, keys, ", ".join(notes)))

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(
            [
                ("Terminal", str),
                ("Line", int),
                ("Typed", str),
                ("Keys", str),
                ("Notes", str),
            ],
            self._generator(),
        )
