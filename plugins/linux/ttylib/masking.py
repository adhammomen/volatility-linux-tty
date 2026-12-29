# Copyright (c) 2026 Adham Momen
# Licensed under the Volatility Software License 1.0:
# https://www.volatilityfoundation.org/license/vsl-v1.0
"""Hiding passwords and keys, which end up in terminal buffers all the time."""

import re
from typing import Iterable, List, Set

from . import keys

MASK = "[masked]"

#: Programs that commonly ask for a password or passphrase
_ASKS = frozenset(
    "sudo su doas ssh scp sftp rsync sshpass ssh-keygen ssh-add ssh-copy-id passwd "
    "chpasswd login mysql mysqldump mariadb psql pg_dump mongosh redis-cli kinit "
    "ldapsearch smbclient mount mount.cifs rpcclient cryptsetup gpg gpg2 openssl "
    "docker podman helm az vault ansible ansible-playbook ansible-vault git curl "
    "wget ftp telnet 7z 7za zip unzip htpasswd adduser virsh pkexec bw op pass "
    "keepassxc-cli age restic borg".split()
)
#: Enough ordinary commands to tell "whoami" from a password after a cached sudo
_COMMANDS = _ASKS | frozenset(
    "alias apt apt-get awk base64 bash bg bunzip2 bzip2 cat cd chattr chmod chown "
    "clear cmp command cp crontab cut date dd df diff dig disown dmesg dnf dpkg du "
    "echo emacs env exec exit export fdisk fg file find findmnt free gcc getent go "
    "grep groups gunzip gzip head hexdump history host hostname hostnamectl id "
    "ifconfig insmod ip iptables jobs journalctl kill killall kubectl last lastlog "
    "ldd less ln locate logout ls lsattr lsblk lsmod lsof make man md5sum mkdir "
    "mkfifo modprobe more mv nano nc ncat netstat nft nmap node nohup npm nslookup "
    "od perl pgrep php pidof ping pip pip3 pkill popd printenv printf ps pushd pwd "
    "python python3 readlink reboot rm rmdir rmmod rpm ruby screen sed seq service "
    "set sh sha256sum shred shutdown sleep socat sort source ss stat strace strings "
    "sync sysctl systemctl tail tar tee test tcpdump time timeout tmux top touch tr "
    "traceroute tree true type ulimit umask umount uname uniq unset uptime useradd "
    "userdel usermod vi vim w watch wc whereis which who whoami xargs xxd xz yes yum "
    "zcat zsh".split()
)

_SECRETS = re.compile(
    r"""
    -----BEGIN[ ][A-Z ]*PRIVATE[ ]KEY-----.*?(?:-----END[ ][A-Z ]*PRIVATE[ ]KEY-----|\Z)
    | \b(?:AKIA|ASIA)[A-Z0-9]{16}\b
    | \bgh[pousr]_[A-Za-z0-9]{20,}
    | \bgithub_pat_[A-Za-z0-9_]{20,}
    | \bglpat-[A-Za-z0-9_-]{16,}
    | \bxox[abeprs]-[A-Za-z0-9-]{10,}
    | \bsk-[A-Za-z0-9_-]{16,}
    | \bAIza[A-Za-z0-9_-]{30,}
    | \beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?
    | \$(?:1|2[abxy]|5|6|7|y|gy|argon2id?|argon2i)\$[^\s:]{8,}
    """,
    re.VERBOSE | re.DOTALL,
)
# The value after these is replaced and the name in front of it is kept
_VALUES = (
    re.compile(
        r"""(?i)((?:pass(?:word|wd|phrase|code)?|secret|token|api[_-]?key|credentials?
        |access[_-]?key|private[_-]?key|pwd)["']?[ \t]*[=:][ \t]*["']?)
        ([^\s"';&|]{3,})""",
        re.VERBOSE,
    ),
    re.compile(r"(?i)(--?(?:password|passphrase|token|secret|pass)[ \t]+)(\S{3,})"),
    re.compile(r"(?i)(\b(?:bearer|basic)[ \t]+)([A-Za-z0-9._~+/=-]{8,})"),
    re.compile(r"(\b[a-z][a-z0-9+.-]*://[^\s/:@]+:)([^\s/@]+)(?=@)"),
    re.compile(r"(\b(?:mysql|mysqldump|mariadb)\b[^|;&\n]*?[ \t]-p)([^\s-]\S*)"),
    re.compile(r"(\bsshpass[ \t]+-p[ \t]*)(\S+)"),
    re.compile(r"(\bcurl\b[^|;&\n]*?[ \t](?:-u|--user)[ \t]*[^\s:]+:)(\S+)"),
    re.compile(
        r"(\b(?:echo|printf)[ \t]+)((?:[\"'][^\"']*[\"']|\S+))(?=[ \t]*\|[ \t]*sudo\b)"
    ),
)
_PASSWORD_PROMPT = re.compile(
    r"(?i)(?:pass(?:word|phrase|code)|\bpin\b|secret|token|verification code)"
    r"[^\n]{0,80}[:>?]\s*$"
)
_SHELL_PROMPT = re.compile(r"^(?:.{0,120}?[$#%>])\s+(?P<command>\S.*)$")


def mask_text(text: str, known: Iterable[str] = ()) -> str:
    """Replaces key-like strings, and every string in ``known``."""
    for secret in sorted(known, key=len, reverse=True):
        text = text.replace(secret, MASK)
    text = _SECRETS.sub(MASK, text)
    for pattern in _VALUES:
        text = pattern.sub(lambda match: match.group(1) + MASK, text)
    return text


def _words(text: str) -> List[str]:
    return [word.rsplit("/", 1)[-1] for word in re.split(r"[\s|;&()`]+", text) if word]


def _echoed_commands(shown: List[str]) -> Set[str]:
    """Commands that are visible behind a shell prompt, so were not hidden input."""
    found = set()
    for line in shown:
        match = _SHELL_PROMPT.match(line)
        if match:
            found.add(match.group("command").strip())
    return found


def _commands_that_asked(shown: List[str]) -> Set[str]:
    """Commands that are followed by a password prompt on the screen."""
    found: Set[str] = set()
    command = ""
    for line in shown:
        match = _SHELL_PROMPT.match(line)
        if _PASSWORD_PROMPT.search(line):
            if command:
                found.add(command)
        elif match:
            command = match.group("command").strip()
    return found


def _is_command(text: str) -> bool:
    words = text.split()
    if not words:
        return False
    first = words[0]
    if re.match(r"^[A-Za-z_]\w*=", first):
        return len(words) > 1
    return first in _COMMANDS or first.startswith(("./", "/", "~/"))


def _password_shaped(text: str) -> bool:
    if len(text) < 6 or re.search(r"[\s/<>|]", text):
        return False
    classes = ("[a-z]", "[A-Z]", "[0-9]", "[^A-Za-z0-9]")
    return sum(bool(re.search(pattern, text)) for pattern in classes) >= 3


def hidden_inputs(lines: List[keys.TypedLine], shown: Iterable[str] = ()) -> Set[int]:
    """Finds typed lines that look like an answer to a password prompt.

    The rule prefers hiding a harmless word over showing a password.

    Args:
        lines: typed lines of one terminal, in order
        shown: lines from the screen of the same terminal, if there are any

    Returns:
        The indexes of the lines to hide
    """
    screen = list(shown)
    echoed, asked = _echoed_commands(screen), _commands_that_asked(screen)
    hidden = set()
    pending = 0
    certain = False
    for index, line in enumerate(lines):
        text = line.text.strip()
        if not text:
            continue
        if text in echoed:
            is_hidden = False
        elif pending:
            is_hidden = certain or not _is_command(text)
        elif line.start_lost and " " not in text:
            is_hidden = "/" not in text and not _is_command(text)
        else:
            is_hidden = _password_shaped(text)
        if is_hidden:
            hidden.add(index)
            pending = max(0, pending - 1)
            certain = False
            continue
        certain = text in asked
        # passwd asks for the old password and twice for the new one
        pending = 3 if certain or _ASKS & set(_words(text)) else 0
    return hidden


def secrets_in(lines: List[keys.TypedLine], hidden: Set[int]) -> Set[str]:
    """The hidden strings, so that they can be masked elsewhere as well."""
    found = {lines[index].text.strip() for index in hidden}
    return {text for text in found if len(text) >= 5}
