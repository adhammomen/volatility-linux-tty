# Why I made these plugins

*Entry for the 2026 Volatility Plugin Contest, Adham Momen*

## The gap

One of the first questions about a Linux memory image is what somebody did on the machine. Volatility 3 has `linux.bash` for that. It reads the history list inside the bash process, and it's good at it. But it only sees bash, only commands, and only what bash was allowed to remember. One line, `set +o history`, is enough to end it. A shell that came in through Python's `pty.spawn` runs `sh`, which on Debian and Ubuntu is dash and keeps no such list. And there is never any output: I can see that a file was read, but not what was in it.

On Windows this is different. `windows.consoles` gives back the screen. The nearest thing on Linux is `linux.graphics.fbdev`, which saves the picture on the machine's own monitor. It can't help with SSH, tmux or a shell that connected back, because those never reach the monitor. I looked for a plugin that reads those terminals in Volatility 2 and 3, in the community repositories, on GitHub and on the web, and found none.

## The idea

All of this text passes through the kernel. Each end of a terminal has a line discipline with a ring buffer of 4096 bytes, `n_tty_data.read_buf`. The kernel puts what you type into the buffer on the shell's side. What the shell prints goes into the buffer on the other side, where sshd or tmux picks it up. Reading doesn't clear the buffer. The bytes stay until newer ones take their place.

So the last 4096 bytes in both directions are lying in kernel memory for every open terminal, whatever program is running. The counters next to the buffer never wrap, so I also know how much has been lost since the last time the buffer was reset.

## What came out of it

There are four plugins. `linux.tty_sessions` shows who sat at which terminal, from which address, and which process holds the other end. `linux.tty_typed` gives the typed lines. `linux.tty_screen` gives the output and the text on the machine's own consoles. `linux.tty_closed` looks for terminals that are already gone.

Getting the bytes is the short part. Most of the code is there to make them readable and to not say more than they prove:

- **Typed text is keys, not lines.** The plugin replays backspaces, cursor movement and Ctrl-W the way readline does. When text came from the history or from a completion it was never typed, so the plugin prints `<recalled line>` or `<Tab>` and doesn't make something up.
- **Output is instructions for a terminal.** A small terminal emulator turns it into lines. Unlike a real one it keeps what scrolled off, and it keeps the screen when somebody types `clear`.
- **Ctrl-C and password prompts reset the buffer but don't wipe it.** The older text behind the new text is still there. The plugin shows it and says so in a note.
- **Passwords.** The kernel wipes hidden input in the terminal where it was typed. It doesn't wipe it in the terminal around it, the one where `ssh` or `tmux` runs. So passwords do turn up, and the output masks them by default. The rules prefer hiding a harmless word to printing a password into a report.
- **Closed terminals.** The buffer goes back to the free pages without being cleared. Each one holds the tick at which the terminal was opened, and that makes a good signature. It also gives the opening time, and it pairs what was typed with what was shown.

## Does it work?

I built a small lab for this. A script logs in over SSH and types like a person, with typing errors, and records every byte in both directions. Then it takes the image, and a second script compares the image with the recording. The people, passwords and files in it are invented. I ran it on Ubuntu 24.04, AlmaLinux 9 and Ubuntu 26.04, with kernels 5.14, 6.8 and 7.0.

I compared the two longest sessions of each run byte by byte. Everything still in their buffers was the same as in the recording, on all three systems. The older text behind a reset is not part of that comparison, only of the command count below. After several resets its order can't be known, and the output says which lines are affected. On machines that nobody had logged in to, the plugins found no typed text and no closed terminals.

The sample is a small break-in with 29 commands in five sessions. My plugins find all 29 of them. `linux.bash` finds 10. That isn't a fair race. Those 10 are all the commands that bash was allowed to record and whose shell was still running, so `linux.bash` missed nothing it could have had. The other 19 are things I picked because bash doesn't have them: a session after `set +o history`, a dash shell, Python, a shell that connects back, a session that was already closed. In a long bash session it would be the other way round: `linux.bash` can have hundreds of commands with their times, and my plugins only what fits into 4096 bytes. On Ubuntu 26.04 it was 19 of 29, because long output had pushed some commands out and the closed session was already overwritten.

A session that logged out about 20 seconds before the image came back in six of ten runs. The sample is one of the runs where it came back; without it the count on Ubuntu 24.04 is 23 of 29. When I closed ten sessions at once and waited, the typed text of eight was still there after a minute, and of six after ten minutes. That was an idle machine. A busy one will be worse.

## Where it stops

4096 bytes is not much. A program that prints a lot pushes everything else out, and in tmux a good part of the buffer is redrawing. There is no time for a single line; `linux.bash` has that, so run both. Closed terminals are luck. On consoles in the old VGA text mode the text isn't in this buffer, and the plugin says so and doesn't print stale text. The README has the full list.

## Why I think it should win

It answers a basic question that Volatility couldn't answer on Linux before, as far as I could find: what was typed and shown in a remote session, whatever program was running. It works on every program in a terminal, needs no profile for bash or any other program, and adds no dependencies. The kernel structure has hardly changed between Linux 4.18 and 7.0 (the same counters and the same buffer in both sources), so it should keep working. And you don't have to believe me: the lab that made the sample is in the package, and so is the script that checks the result byte by byte.
