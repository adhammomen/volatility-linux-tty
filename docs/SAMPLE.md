# The memory sample

| | |
| --- | --- |
| File | `ledger01.elf.xz`, 185,169,296 bytes; 1,094,650,147 bytes unpacked |
| SHA-256, packed | `f7a8a682d661d9dadb5e85255ffb8239aedd878d1ba24dac989ad85f842d5834` |
| SHA-256, unpacked | `db26766bf2188e86dac7f34a9c219c1f76a6125d44e80df9c8b9dc01f2a301ca` |
| Machine | QEMU/KVM, 1 GB of memory, Ubuntu 24.04, kernel 6.8.0-155-generic |
| Format | ELF core from QEMU's `dump-guest-memory` |
| Symbol table | `symbols/linux/ubuntu-6.8.0-155.json.xz` |

This is a staged scene and not a real case. I made it on a throwaway virtual machine without a way out to the network. The users, passwords, accounts and files are invented. A script did the typing.

## What happens in it

The machine is called ledger01. All times are UTC on 27 December 2026.

1. **pts/0 and pts/1, from 05:05:51.** mira, the administrator, logs in over SSH, starts tmux, looks around and uses sudo.
2. **pts/2 and pts/3, from 05:06:05.** An intruder comes in with the account svc-deploy. They switch the shell history off, read the ledger, paste a `find` for setuid files, use dash and Python, and then log in as mira with a stolen password.
3. **pts/4, from 05:06:52.** A Python process connects out and starts `sh` in a terminal of its own. The other side of the connection is a harmless script on the same machine (`sample/callback.py`).
4. **tty1, 05:07.** Somebody logs in as mira on the machine's own keyboard.
5. **A closed session, 05:07:17.** svc-deploy logs in again, copies and packs the ledger, deletes the copy and logs out. The image is taken about 20 seconds after that.

Questions to try on it: What did the intruder read? Which account did they move to? What did the closed session do? `linux.bash` answers only some of this.

## Rebuild it

You need a Linux host with KVM and these packages: `qemu-system-x86`, `ovmf`, `cloud-image-utils`, `python3-pexpect`. Then:

```
# Ubuntu's server cloud image for 24.04 (noble), from cloud-images.ubuntu.com
# btf2json 0.1.0, from github.com/vobst/btf2json/releases
export WORK=$PWD/work
bash sample/vm.sh start lab noble-server-cloudimg-amd64.img 22501
# wait about a minute until this answers:
ssh -i work/key -p 22501 mira@127.0.0.1 cloud-init status --wait
mkdir -p symbols/linux
bash sample/symbols.sh 22501 ./btf2json symbols/linux/lab.json.xz work/key Harbour-Lamp-42
python3 sample/scenario.py --machine lab --port 22501 --key work/key --truth work/truth --image work/lab.elf
bash sample/vm.sh stop lab
```

Compare the image with the recording, and with `linux.bash` (these two need Volatility 3 in the same Python):

```
python3 sample/check.py   --plugins plugins --symbols symbols --image work/lab.elf --truth work/truth
python3 sample/compare.py --plugins plugins --symbols symbols --image work/lab.elf --truth work/truth
```

A new image won't be the same byte for byte, and the closed session may be missing from it. That part is luck, as the README says. The script types at fixed speeds. On a busy host it can stop with a pexpect timeout; then stop the machine and start again. `sample/closed_trial.py` is the script behind the numbers on closed terminals.

Two settings matter. The machine boots with UEFI, because with the old VGA text mode the console text isn't in the image. And `la57=off` switches five-level page tables off, which Volatility 3 can't translate yet.

## Images I used

| Image | SHA-256 |
| --- | --- |
| Ubuntu 24.04 | `8b30889c4dd7210ebb9a875fb57ea0a678064afcbeea2c73fc921352dacf8757` |
| Ubuntu 26.04 | `3deac6366b7ab3a2f0c60e96292362ec707ea245c8a5d3cbdff02f5afaa6f1c0` |
| AlmaLinux 9 | `8d1aefbea25472d141055c2aa0a9da383fae2a948d676de8a689b47f74c1ee5b` |
| btf2json 0.1.0 | `a16561995108d17109aedd2b01230c2a8d4dbbe0868c1562d5574fc500bd6d7b` |
