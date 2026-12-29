#!/usr/bin/env python3
"""Compares what the plugins read from an image with what was really typed.

    check.py --plugins ../plugins --symbols DIR --image FILE --truth DIR

It reads the raw buffers through the same code as the plugins and compares them
byte by byte with the record of each session. Passwords are part of the record,
so the check also proves that none of them appears in the default output.
"""

import argparse
import io
import json
import pathlib
import sys

import volatility3.plugins
import volatility3.symbols
from volatility3 import framework
from volatility3.framework import automagic, constants, contexts, plugins

SECRETS = ("Harbour-Lamp-42", "Quiet-Otter-77")


def load(plugin_directory: pathlib.Path, symbol_directory: pathlib.Path) -> None:
    constants.PLUGINS_PATH.insert(0, str(plugin_directory.resolve()))
    volatility3.symbols.__path__.insert(0, str(symbol_directory.resolve()))
    volatility3.plugins.__path__ = constants.PLUGINS_PATH
    framework.import_files(volatility3.plugins, True)


def construct(image: pathlib.Path, name: str):
    context = contexts.Context()
    context.config["automagic.LayerStacker.single_location"] = image.resolve().as_uri()
    plugin = framework.list_plugins()[name]
    chosen = automagic.choose_automagic(automagic.available(context), plugin)
    return context, plugins.construct_plugin(
        context, chosen, plugin, "plugins", None, None
    )


def rows(image: pathlib.Path, name: str) -> list:
    _, plugin = construct(image, name)
    found = []
    plugin.run().populate(lambda node, _: found.append([str(v) for v in node.values]))
    return found


def common_suffix(left: bytes, right: bytes) -> int:
    count = 0
    while count < min(len(left), len(right)) and left[-1 - count] == right[-1 - count]:
        count += 1
    return count


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("plugins", "symbols", "image", "truth"):
        parser.add_argument(f"--{name}", type=pathlib.Path, required=True)
    arguments = parser.parse_args()
    load(arguments.plugins, arguments.symbols)
    from volatility3.plugins.linux.ttylib import kernel, ring

    context, plugin = construct(arguments.image, "linux.tty_sessions.TtySessions")
    terminals = kernel.TerminalFinder(context, plugin.config["kernel"]).find()

    failed = False
    for name in ("admin", "intruder"):
        sent = (arguments.truth / f"{name}.sent").read_bytes()
        received = (arguments.truth / f"{name}.received").read_bytes()
        best = {"typed": (0, 0, ""), "shown": (0, 0, "")}
        for terminal in terminals:
            for side, truth in (("typed", sent), ("shown", received)):
                buffer = getattr(terminal, side)
                if not buffer:
                    continue
                data = b"".join(
                    part.data
                    for part in ring.split_ring(buffer.data, buffer.head)
                    if not part.before_flush
                )
                # The recording can go on for a moment after the image was taken
                whole = bool(data) and data in truth
                match = len(data) if whole else common_suffix(data, truth)
                best[side] = max(best[side], (match, len(data), terminal.name))
        for side, (match, kept, terminal_name) in best.items():
            truth = sent if side == "typed" else received
            print(
                f"{name:9} {side}: {match} of {kept} kept bytes identical "
                f"({terminal_name}, {len(truth)} bytes in the whole session)"
            )
            failed |= match == 0 or match != kept

    output = io.StringIO()
    for name in ("tty_sessions.TtySessions", "tty_typed.TtyTyped",
                 "tty_screen.TtyScreen", "tty_closed.TtyClosed"):  # fmt: skip
        for row in rows(arguments.image, f"linux.{name}"):
            output.write("\t".join(row) + "\n")
    text = output.getvalue()
    for secret in SECRETS:
        shown = secret in text
        answer = "YES" if shown else "no"
        print(f"password {secret[:2]}... in the default output: {answer}")
        failed |= shown
    for marker in (
        "lab-marker-callback",
        "lab-marker-other-shell",
        "lab-marker-closed-session",
    ):
        print(f"{marker}: {'found' if marker in text else 'not found'}")
    state = json.loads((arguments.truth / "state.json").read_text())
    print("kernel", state["kernel"])
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
