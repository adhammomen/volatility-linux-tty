# Copyright (c) 2026 Adham Momen
# Licensed under the Volatility Software License 1.0:
# https://www.volatilityfoundation.org/license/vsl-v1.0
"""Recovers what was on the screens of a Linux system."""

import logging
import struct
from typing import Iterator, List, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.plugins.linux import pslist
from volatility3.plugins.linux.ttylib import evidence, kernel, masking

vollog = logging.getLogger(__name__)

_MAX_CONSOLES = 63
_MAX_CELLS = 1 << 18


class TtyScreen(interfaces.plugins.PluginInterface):
    """Recovers the last output of every open terminal and virtual console."""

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
                description="Show only these terminals, for example pts/0 or tty1",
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

    @classmethod
    def console_screens(
        cls, context: interfaces.context.ContextInterface, kernel_name: str
    ) -> Iterator[Tuple[str, List[str]]]:
        """Reads the character cells of the virtual consoles, tty1 and up.

        Yields:
            The name of the console and its lines
        """
        module = context.modules[kernel_name]
        layer = context.layers[module.layer_name]
        try:
            address = module.get_absolute_symbol_address("vc_cons")
            consoles = module.object(
                "array",
                address,
                absolute=True,
                count=_MAX_CONSOLES,
                subtype=module.get_type("vc"),
            )
        except exceptions.SymbolError:
            return
        for index, console in enumerate(consoles):
            try:
                if not (console.d and console.d.is_readable()):
                    continue
                columns, rows = int(console.d.vc_cols), int(console.d.vc_rows)
                if not 0 < columns * rows <= _MAX_CELLS:
                    continue
                start, size = int(console.d.vc_screenbuf), columns * rows * 2
                # Volatility cuts the upper bits off a pointer, but not off a number
                mask = layer.address_mask
                origin = int(console.d.vc_origin) & mask
                if not 0 <= origin - (start & mask) < size:
                    # The old VGA text mode: this buffer holds what was there earlier
                    vollog.warning(
                        "The text of tty%d is in video memory, which this plugin "
                        "does not read",
                        index + 1,
                    )
                    continue
                cells = layer.read(start, size)
            except exceptions.InvalidAddressException:
                continue
            yield f"tty{index + 1}", console_lines(cells, columns)

    def _generator(self) -> Iterator[Tuple[int, Tuple]]:
        wanted = self.config.get("terminal") or []
        show_secrets = bool(self.config.get("show-secrets"))
        kernel_name = self.config["kernel"]
        finder = kernel.TerminalFinder(self.context, kernel_name)
        console_secrets = {}
        for terminal in finder.find():
            found = evidence.examine(terminal)
            console_secrets[terminal.name] = found.secrets
            if wanted and terminal.name not in wanted:
                continue
            if found.shown_mixed:
                vollog.warning(
                    "The output buffer of %s was flushed. Its first lines are older "
                    "than the rest, and may be from several times",
                    terminal.name,
                )
            lines = found.shown if show_secrets else found.masked_shown()
            for number, line in enumerate(lines, 1):
                if line:  # the numbers still show where empty lines were
                    yield (0, (terminal.name, number, line))
        for name, lines in self.console_screens(self.context, kernel_name):
            if wanted and name not in wanted:
                continue
            for number, line in enumerate(lines, 1):
                if not show_secrets:
                    line = masking.mask_text(line, console_secrets.get(name, ()))
                if line:
                    yield (0, (name, number, line))

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(
            [("Terminal", str), ("Line", int), ("Shown", str)], self._generator()
        )


def console_lines(cells: bytes, columns: int) -> List[str]:
    """Converts console cells (glyph and colour, two bytes each) to text."""
    values = struct.unpack(f"<{len(cells) // 2}H", cells)
    glyphs = bytes(value & 0xFF or 0x20 for value in values)
    # The default console font follows code page 437
    text = glyphs.decode("cp437")
    lines = [
        "".join(char if char.isprintable() else "." for char in line).rstrip()
        for line in (text[i : i + columns] for i in range(0, len(text), columns))
    ]
    while lines and not lines[-1]:
        lines.pop()
    return lines
