"""Lab stand-in for a remote operator. Runs inside the guest, on 127.0.0.1 only.

It waits for one connection, types a few harmless commands into the shell at the
other end, and stays connected until the machine is switched off.
"""

import socket
import time

COMMANDS = (
    "id -un",
    "uname -r",
    "head -2 /srv/ledger/accounts.csv",
    "echo lab-marker-callback",
)


def main() -> None:
    with socket.create_server(("127.0.0.1", 4444)) as server:
        connection, _ = server.accept()
        for command in COMMANDS:
            time.sleep(1.5)
            connection.sendall(command.encode() + b"\r")
        while connection.recv(4096):
            pass


if __name__ == "__main__":
    main()
