# Copyright (c) 2026 Adham Momen
# Licensed under the Volatility Software License 1.0:
# https://www.volatilityfoundation.org/license/vsl-v1.0
"""Everything known about the text of one terminal, with secrets marked."""

import dataclasses
from typing import List, Set, Tuple

from volatility3.plugins.linux.ttylib import kernel, keys, masking, ring, screen


@dataclasses.dataclass
class Evidence:
    typed: List[keys.TypedLine]
    #: How many of the typed lines are older than the last input flush
    before_flush: int
    shown: List[str]
    #: Whether the output holds text from before a flush
    shown_mixed: bool
    hidden: Set[int]
    secrets: Set[str]

    def masked(self, index: int) -> Tuple[str, str]:
        """Returns the text and keys of a typed line without secrets."""
        line = self.typed[index]
        if index in self.hidden:
            return masking.MASK, masking.MASK
        text = masking.mask_text(line.text, self.secrets)
        # Editing keys can split a secret, so its raw form is never shown in part
        if text != line.text:
            return text, masking.MASK
        return text, masking.mask_text(line.keys, self.secrets)

    def masked_shown(self) -> List[str]:
        text = masking.mask_text("\n".join(self.shown), self.secrets)
        return text.split("\n") if text else []


def examine(terminal: kernel.Terminal) -> Evidence:
    """Decodes both directions of a terminal."""
    typed: List[keys.TypedLine] = []
    before_flush = 0
    if terminal.typed:
        for fragment in ring.split_ring(terminal.typed.data, terminal.typed.head):
            typed.extend(keys.typed_lines(fragment.data, fragment.start_lost))
            if fragment.before_flush:
                before_flush = len(typed)
    shown: List[str] = []
    shown_mixed = False
    if terminal.shown:
        for fragment in ring.split_ring(terminal.shown.data, terminal.shown.head):
            shown.extend(
                screen.render(
                    fragment.data, terminal.columns, terminal.rows, fragment.start_lost
                )
            )
            if fragment.before_flush:
                shown_mixed = True
                shown.append("--- end of older output, left behind by a flush ---")
    hidden = masking.hidden_inputs(typed, shown)
    return Evidence(
        typed,
        before_flush,
        shown,
        shown_mixed,
        hidden,
        masking.secrets_in(typed, hidden),
    )
