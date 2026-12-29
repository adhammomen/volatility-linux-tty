#!/usr/bin/env python3
"""How long does the text of a closed terminal survive?

Opens ten SSH sessions, types a different marker in each, closes all of them and
takes an image after each of the given delays. The machine is otherwise idle.
"""

import argparse
import pathlib
import subprocess
import time

from scenario import Lab, Session

SESSIONS = 10


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--machine", required=True)
    parser.add_argument("--port", type=int, default=22501)
    parser.add_argument("--key", type=pathlib.Path, required=True)
    parser.add_argument("--truth", type=pathlib.Path, required=True)
    parser.add_argument("--delays", type=int, nargs="+", default=[2, 60, 300, 900])
    parser.add_argument("--images", required=True, help="directory for the images")
    arguments = parser.parse_args()
    lab = Lab(arguments)
    sessions = [Session(lab, f"trial{i}", "svc-deploy") for i in range(SESSIONS)]
    for index, session in enumerate(sessions):
        session.type(f"echo trial-marker-{index}-$((40+2))", settle=0.2)
        session.type("ls -l /srv/ledger", settle=0.2)
    for session in sessions:
        session.type("exit", settle=0.2)
        session.child.close()
    start = time.time()
    script = pathlib.Path(__file__).with_name("vm.sh")
    for delay in arguments.delays:
        time.sleep(max(0.0, start + delay - time.time()))
        image = pathlib.Path(arguments.images) / f"{arguments.machine}-{delay}s.elf"
        subprocess.run(
            ["bash", str(script), "dump", arguments.machine, str(image)], check=True
        )


if __name__ == "__main__":
    main()
