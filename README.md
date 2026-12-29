# Linux terminal plugins for Volatility 3

Four plugins that read back what was typed and what was shown on the terminals of a Linux machine, from a memory image.

| Plugin | What it gives you |
| --- | --- |
| `linux.tty_sessions` | Every open terminal: user, SSH client address, processes, who holds the other end, when it was opened and last used, how much text is still there |
| `linux.tty_typed` | The lines that were typed, with editing keys applied, in any program |
| `linux.tty_screen` | The output that was on the screen, including text that scrolled off or was cleared, and the machine's own consoles |
| `linux.tty_closed` | Text of terminals that were already closed when the image was taken, if their memory wasn't reused yet |

The text comes from the kernel. Every terminal has two 4096-byte ring buffers in `struct n_tty_data`, one for each direction. It doesn't matter which program ran in the terminal, or whether it kept a history.

Passwords and keys are masked in the output unless you ask for them.

## Five-minute start

You need Python 3.8 or newer and Volatility 3, version 2.26.0 or newer. There are no other dependencies.

The sample `ledger01.elf.xz` (185 MB) is attached to the [first release](https://github.com/adhammomen/volatility-linux-tty/releases/tag/v1.0).

```
pip install volatility3
xz -d ledger01.elf.xz
vol -p plugins -s symbols -f ledger01.elf linux.tty_sessions
vol -p plugins -s symbols -f ledger01.elf linux.tty_typed
vol -p plugins -s symbols -f ledger01.elf linux.tty_screen --terminal pts/2
vol -p plugins -s symbols -f ledger01.elf linux.tty_closed
```

`plugins` is the folder in this package. `symbols` holds the symbol table for the kernel of the sample. For your own images you need a symbol table for that kernel, as for every Linux plugin of Volatility 3.

What you should see is in [docs/expected](docs/expected).

Two cuts from the sample, with some columns left out. An intruder switched the history off, pasted a command, tried other shells and moved on with a stolen password:

```
Terminal  Line  Typed                                             Notes
pts/2     2     dash                                              before an input flush
pts/2     3     echo lab-marker-other-shell; cat /etc/hostname    before an input flush
pts/2     5     python3 -q                                        before an input flush
pts/2     6     import os; os.listdir('/srv/ledger')              before an input flush
pts/2     8     ssh -o StrictHostKeyChecking=no mira@127.0.0.1    before an input flush
pts/2     9     sudo wc -l /etc/shadow
pts/2     10    [masked]                                          possible password
```

And a session that had already been closed when the image was taken:

```
Direction  Opened                          Line  Text
shown      2026-12-27 05:07:17.871000 UTC  39    svc-deploy@ledger01:~$ cp /srv/ledger/accounts.csv /tmp/.a1.csv
shown      2026-12-27 05:07:17.871000 UTC  40    svc-deploy@ledger01:~$ gzip /tmp/.a1.csv
shown      2026-12-27 05:07:17.871000 UTC  41    svc-deploy@ledger01:~$ ls -la /tmp/.a1.csv.gz
shown      2026-12-27 05:07:17.871000 UTC  42    -rw-r--r-- 1 svc-deploy svc-deploy 98 Dec 27 05:07 /tmp/.a1.csv.gz
```

## Options

| Option | Plugins | Meaning |
| --- | --- | --- |
| `--terminal pts/0 tty1` | typed, screen | Only these terminals |
| `--show-secrets` | typed, screen, closed | Don't mask anything |
| `--dump` | sessions | Write the raw buffers to files (use `-o` for the folder). They aren't masked |

`linux.tty_sessions` also feeds `timeliner`: opened is *changed*, last input is *accessed*, last output is *modified*. Take these times from the body file (`--create-bodyfile`). The table that `timeliner` prints in 2.28.2 and 2.29.0 puts the times in the wrong rows, for every plugin.

## Reading the output

**Typed.** `Typed` is the line after backspaces, cursor keys, Ctrl-W and so on were applied. `Keys` is what was really pressed. Some text never came from the keyboard, so the plugin marks it and doesn't guess: `<Tab>` for a completion, `<recalled line>` for an entry from the history. `linux.tty_screen` usually shows the full line in these cases.

**Notes.**

- *start may be lost*: the first line in a buffer that had already been overwritten.
- *before an input flush*: Ctrl-C and password prompts reset the buffer without clearing it. This is older text that survived behind the new text. Something may be missing between it and the newer lines. After more than one reset the old lines can also be out of order: what was typed before the last reset comes first, and behind it a rest from before the reset before that. The buffer doesn't say where one ends and the other begins.
- *possible password*: the line looked like an answer to a password prompt.
- *hidden input, erased by the kernel*: something was typed at a prompt that doesn't echo, and the kernel wiped it.

**Typed / Shown in `tty_sessions`.** "4096 of 12939" means that 12939 bytes were written since the last flush and the last 4096 are still there. Zero bytes on a login prompt means that nobody used it.

**Older output in `tty_screen`.** Ctrl-C doesn't reset the output buffer, but the program at the other end can do it. The old text then ends with the line `--- end of older output, left behind by a flush ---`, and the same rule about its order applies.

**Bytes in `tty_closed`.** The same counter: bytes since the last flush. Bash flushes its input when it exits, so 0 is normal there.

**Closed or hidden?** `tty_closed` leaves out the terminals that `tty_sessions` lists and shows every other buffer it finds. If the process list is damaged, or a process is hidden, an open terminal turns up here too. The plugin warns when it couldn't read a single open terminal.

**UID.** The user of the session leader. On a console that is the `login` program, so it says 0 there and not the person who logged in.

**Held by.** The process at the other end: `sshd` for a remote login, `tmux` for a pane, `python3` for the well-known `pty.spawn` trick.

## What I measured

The lab in `sample/` logs in over SSH, types, and records every byte in both directions. `sample/check.py` compares the recording with what the plugins find in the image.

| Machine | Kernel | Kept bytes equal to the recording | Commands found, of 29 | `linux.bash`, of the same 29 |
| --- | --- | --- | --- | --- |
| Ubuntu 24.04 (the sample) | 6.8.0-155 | 8154 of 8154 | 29 | 10 |
| AlmaLinux 9 | 5.14.0-741 | 3048 of 3048 | 29 | 15 |
| Ubuntu 26.04 | 7.0.0-48 | 8383 of 8383 | 19 | 10 |

"Kept bytes" covers the two longest sessions, typed and shown together, without the text from before an input flush. The 29 commands were written for this lab, several of them because bash doesn't record them, so read the last column as "this is the kind of thing that's missing" and not as a score. On AlmaLinux `sh` is bash, which is why `linux.bash` finds more there. On Ubuntu 26.04 the closed session was gone, and long output had pushed four commands out of the buffer. The published sample is a run in which the closed session survived. When it doesn't, the same scene on Ubuntu 24.04 gives 23 of 29. The 10 commands that `linux.bash` finds in the sample are all of the ones that bash was allowed to record and whose shell was still running.

- **Machines nobody used.** On a fresh boot of each of the three systems, with only the login prompts running, `tty_typed` and `tty_closed` printed nothing.
- **Closed terminals.** I ran the lab scenario ten times (Ubuntu 24.04 seven times, 26.04 twice, AlmaLinux once). The closed session, which logged out about 20 seconds before the image was taken, came back in six of them. In a separate test on Ubuntu 24.04 I closed ten sessions at once and then left the machine alone. After 2 seconds the typed text of 8 and the output of 4 were still there, after 60 seconds the same, after 4 minutes 7 and 4, after 10 minutes 6 and 4.
- **Times.** For all six terminals in the sample, the three times are the same as those `stat` showed on the running machine.
- **Versions.** Volatility 3 2.26.0, 2.28.2 and the development version (2.29.0) give the same output. So do symbol tables made from BTF and from DWARF (compared on AlmaLinux).
- **Speed.** 7 to 14 seconds per plugin for the 1 GB sample.

## Limits

- 4096 bytes per direction and terminal. A long session leaves only its end.
- No time for a single line. There is the time the terminal was opened, its last input and its last output. The last two are kept by the kernel in steps of about 8 seconds.
- Closed terminals are luck. Their buffers go back to the kernel and are overwritten sooner or later. The numbers above are from an idle machine and will be worse on a busy one.
- A password typed at a prompt is wiped by the kernel in that terminal. The terminal around it (the one in which `ssh`, `tmux` or `script` runs) keeps it. That is why the output is masked.
- Masking is a set of rules. It can hide a harmless word, and it can miss a password. Treat the output as sensitive anyway.
- Terminals are found through processes, open files and drivers. A process that a rootkit removed from the task list is not searched, unless another process holds the terminal's other end.
- Consoles in the old VGA text mode keep their text in video memory, which isn't read. The plugin prints a warning. UEFI machines and framebuffer consoles work.
- Tested on x86-64 only. Pages that were swapped out are missing.
- Volatility 3 doesn't translate five-level page tables yet, so the sample machine ran with them switched off.
- Anybody who can write to a terminal can put false text into these buffers. Text on a screen is evidence of what was shown, not of what is true. `tty_closed` goes by the look of a memory page, so a program can also fake a closed terminal.

## Related work

- `linux.tty_check` in Volatility 3 looks at terminals too, but for a different thing: function pointers that a rootkit has replaced. It doesn't read text.
- `linux.bash` reads the history list inside bash processes. It has a time for each command, which these plugins don't. It has no output, nothing from other programs, and nothing that was typed after `set +o history`. Use both.
- `linux.graphics.fbdev` in Volatility 3 saves the machine's framebuffer as a picture. On the sample it shows the same tty1 screen that `linux.tty_screen` prints as text. It covers the console that is on the monitor, not SSH, tmux or other pseudo-terminals.
- `linux_zsh` by Frank Block (Volatility 2 and Rekall, 2017 contest) reads the history of zsh.
- `windows.consoles` and `windows.cmdscan` do for Windows consoles roughly what this does for Linux terminals. I found no plugin that reads the terminal buffers on Linux.
- That typed text stays behind in the kernel's tty buffers is not new. Chow and others followed passwords through them in [Understanding Data Lifetime via Whole System Simulation](https://www.usenix.org/legacy/event/sec04/tech/chow/chow_html/index.html) (USENIX Security 2004).
- [btf2json](https://github.com/vobst/btf2json) made the symbol tables of my test machines.

## Files

```
plugins/linux/tty_*.py      the four plugins
plugins/linux/ttylib/       shared code; most of it doesn't need Volatility
tests/                      unit tests: pip install pytest, then pytest
sample/                     everything needed to rebuild the sample
docs/WRITEUP.md             why I made this
docs/SAMPLE.md              what is in the memory sample and how to rebuild it
docs/expected/              output of the four plugins on the sample
```

## Licence

Copyright (c) 2026 Adham Momen. Volatility Software License 1.0, see [LICENSE.txt](LICENSE.txt). No code was copied from other plugins.
