# Copyright (c) 2026 Adham Momen
# Licensed under the Volatility Software License 1.0:
# https://www.volatilityfoundation.org/license/vsl-v1.0
"""Recovers text from terminals that were closed before the image was taken."""

import dataclasses
import datetime
import logging
from typing import Iterator, List, Optional, Set, Tuple

from volatility3.framework import constants, exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.plugins.linux import pslist
from volatility3.plugins.linux.ttylib import closed, kernel, keys, masking, screen

vollog = logging.getLogger(__name__)

_PAGE = 0x1000
_BLOCK = 0x400000


@dataclasses.dataclass
class _Found:
    offset: int
    content: closed.Closed
    typed: List[keys.TypedLine]
    shown: List[str]


class TtyClosed(interfaces.plugins.PluginInterface):
    """Searches physical memory for the buffers of terminals that were closed."""

    _required_framework_version = (2, 26, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel",
                description="Linux kernel",
                architectures=["Intel64"],
            ),
            requirements.VersionRequirement(
                name="pslist", component=pslist.PsList, version=(4, 0, 0)
            ),
            requirements.BooleanRequirement(
                name="show-secrets",
                description="Do not mask passwords and keys",
                default=False,
                optional=True,
            ),
        ]

    @classmethod
    def _live_pages(
        cls, context: interfaces.context.ContextInterface, kernel_name: str
    ) -> Set[int]:
        """Returns the physical pages of buffers that belong to open terminals.

        An open terminal that can not be reached, because the image is damaged or
        its process is hidden, is not in the result and will look like a closed one.
        """
        layer = context.layers[context.modules[kernel_name].layer_name]
        finder = kernel.TerminalFinder(context, kernel_name)
        finder.find()
        pages = set()
        for address in finder.live_buffers:
            try:
                pages.add(layer.translate(address)[0])
            except exceptions.InvalidAddressException:
                continue
        return pages

    @classmethod
    def closed_terminals(
        cls,
        context: interfaces.context.ContextInterface,
        kernel_name: str,
        progress_callback: constants.ProgressCallback = None,
    ) -> Iterator[Tuple[int, closed.Closed]]:
        """Searches physical memory page by page.

        Args:
            context: The context to retrieve required elements from
            kernel_name: The name of the kernel module on which to operate
            progress_callback: Called with a percentage and a description

        Yields:
            The physical offset of the page and what was found there
        """
        module = context.modules[kernel_name]
        physical = context.layers[
            context.layers[module.layer_name].config["memory_layer"]
        ]
        try:
            structure = module.get_type("n_tty_data")
            offsets = {
                name: structure.relative_child_offset(name) for name in closed.MEMBERS
            }
        except (exceptions.SymbolError, IndexError) as error:
            vollog.error("This kernel is not supported: %s", error)
            return
        buffer_size = structure.child_template("read_buf").count
        live = cls._live_pages(context, kernel_name)
        if not live:
            vollog.warning(
                "No open terminal could be read, so some of these may still be open"
            )

        end = physical.maximum_address + 1
        for start, length, _, _, _ in physical.mapping(0, end, ignore_errors=True):
            first = (start + _PAGE - 1) // _PAGE * _PAGE
            for block in range(first, start + length - _PAGE + 1, _BLOCK):
                if progress_callback:
                    progress_callback(block * 100 / end, "Searching closed terminals")
                size = min(_BLOCK, start + length - block)
                try:
                    data = physical.read(block, size, pad=True)
                except exceptions.InvalidAddressException:
                    # The file ends before the memory that its header promises
                    vollog.warning("Nothing to read at %#x, %#x bytes", block, size)
                    continue
                for position in range(0, size - _PAGE + 1, _PAGE):
                    # A counter this large rules out most pages at once
                    if data[position + 5 : position + 8] != b"\0\0\0":
                        continue
                    if block + position in live:
                        continue
                    page = data[position : position + _PAGE]
                    found = closed.parse_page(page, offsets, buffer_size)
                    if found:
                        yield block + position, found

    @classmethod
    def clock(
        cls, context: interfaces.context.ContextInterface, kernel_name: str
    ) -> Optional[closed.Clock]:
        """Returns a way to turn tick counts into times, if there is one.

        Symbol tables made from BTF data have no type for tk_core, so the
        position of the timekeeper in it is worked out here.
        """
        module = context.modules[kernel_name]
        # Renamed in Linux 6.17, where the first element is the system clock
        name = "tk_core" if module.has_symbol("tk_core") else "timekeeper_data"
        try:
            offset = 8  # behind a sequence counter
            if module.has_type("tk_data"):
                offset = module.get_type("tk_data").relative_child_offset("timekeeper")
            address = module.get_absolute_symbol_address(name) + offset
            keeper = module.object("timekeeper", address, absolute=True)
            unit = 1e9 * (1 << int(keeper.tkr_mono.shift))
            now = int(keeper.xtime_sec) + int(keeper.tkr_mono.xtime_nsec) / unit
            tick_length = int(keeper.xtime_interval) / unit
            to_uptime = keeper.wall_to_monotonic
            uptime = now + int(to_uptime.tv_sec) + int(to_uptime.tv_nsec) / 1e9
            tick = int(module.object_from_symbol("jiffies_64"))
        except (exceptions.SymbolError, exceptions.InvalidAddressException) as error:
            vollog.debug("Opening times are not available: %s", error)
            return None
        return closed.clock_from(tick, now, uptime, tick_length)

    def _decode(self) -> List[_Found]:
        results = []
        for offset, content in self.closed_terminals(
            self.context, self.config["kernel"], self._progress_callback
        ):
            typed: List[keys.TypedLine] = []
            shown: List[str] = []
            for fragment in content.fragments:
                if content.is_output:
                    # The window size is gone; a wide screen avoids false wraps
                    shown.extend(
                        screen.render(fragment.data, 500, 50, fragment.start_lost)
                    )
                else:
                    typed.extend(keys.typed_lines(fragment.data, fragment.start_lost))
            results.append(_Found(offset, content, typed, shown))
        # Both ends of a pseudo-terminal are opened in the same tick, so this
        # puts what was typed next to what was shown
        results.sort(key=lambda found: (found.content.opened_tick, not found.shown))
        return results

    def _generator(self) -> Iterator[Tuple[int, Tuple]]:
        show_secrets = bool(self.config.get("show-secrets"))
        results = self._decode()
        clock = self.clock(self.context, self.config["kernel"]) if results else None
        everything = [line for result in results for line in result.shown]
        hidden = [masking.hidden_inputs(item.typed, everything) for item in results]
        secrets: Set[str] = set()
        for result, indexes in zip(results, hidden):
            secrets |= masking.secrets_in(result.typed, indexes)

        for result, indexes in zip(results, hidden):
            opened = renderers.NotAvailableValue()
            if clock:
                opened = datetime.datetime.fromtimestamp(
                    clock.time_of(result.content.opened_tick), datetime.timezone.utc
                )
            rows = [(line, "") for line in result.shown]
            for index, line in enumerate(result.typed):
                notes = line.notes + (["start may be lost"] if line.start_lost else [])
                text = line.text
                if index in indexes and not show_secrets:
                    text = masking.MASK
                    notes = notes + ["possible password"]
                rows.append((text, ", ".join(notes)))
            for number, (text, note) in enumerate(rows, 1):
                if not text and not note:
                    continue
                if not show_secrets:
                    text = masking.mask_text(text, secrets)
                yield (
                    0,
                    (
                        format_hints.Hex(result.offset),
                        "shown" if result.content.is_output else "typed",
                        opened,
                        result.content.head,
                        number,
                        text,
                        note,
                    ),
                )

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(
            [
                ("Physical", format_hints.Hex),
                ("Direction", str),
                ("Opened", datetime.datetime),
                ("Bytes", int),
                ("Line", int),
                ("Text", str),
                ("Notes", str),
            ],
            self._generator(),
        )
