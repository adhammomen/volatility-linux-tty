#!/usr/bin/env python3
"""Shows which plugin finds which typed command, including the core linux.bash.

compare.py --plugins ../plugins --symbols DIR --image FILE --truth DIR
"""

import argparse
import json
import pathlib
import re

import check


def take(pool: list, command: str) -> bool:
    """Looks for a line that is the command, alone or behind a shell prompt.

    Every line counts once, so a command typed in two places needs two lines.
    """
    for index, line in enumerate(pool):
        behind_prompt = re.search(r"(?:^|[$#>]\s)" + re.escape(command), line)
        if behind_prompt and len(line) - behind_prompt.end() <= len("ounts.csv"):
            del pool[index]
            return True
    return False


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("plugins", "symbols", "image", "truth"):
        parser.add_argument(f"--{name}", type=pathlib.Path, required=True)
    arguments = parser.parse_args()
    check.load(arguments.plugins, arguments.symbols)
    # The plugin and its column with the text
    names = {
        "linux.bash": ("linux.bash.Bash", 3),
        "typed": ("linux.tty_typed.TtyTyped", 2),
        "screen": ("linux.tty_screen.TtyScreen", 2),
        "closed": ("linux.tty_closed.TtyClosed", 5),
    }
    pools = {
        label: [row[column] for row in check.rows(arguments.image, name)]
        for label, (name, column) in names.items()
    }
    commands = json.loads((arguments.truth / "commands.json").read_text())
    totals: dict = {}
    print(f"{'session':10}" + "".join(f"{label:12}" for label in names) + "command")
    for session, command in commands:
        found = [take(pools[label], command) for label in names]
        total = totals.setdefault(session, [0] * (len(names) + 2))
        for index, value in enumerate(found + [any(found[1:]), True]):
            total[index] += value
        marks = "".join(f"{'yes' if value else '-':12}" for value in found)
        print(f"{session:10}{marks}{command}")
    print()
    everything = [sum(column) for column in zip(*totals.values())]
    totals["all"] = everything
    for session, total in totals.items():
        parts = ", ".join(f"{label} {n}" for label, n in zip(names, total))
        print(f"{session}: {total[-1]} commands; {parts}; any of ours {total[-2]}")


if __name__ == "__main__":
    main()
