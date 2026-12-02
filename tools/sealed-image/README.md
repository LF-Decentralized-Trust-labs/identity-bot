# Reproducing a sealed image, and checking a measurement yourself

An Identity Agent can run on hardware somebody else owns, inside a confidential
VM whose memory that owner cannot read. It proves what it is by publishing an
attestation report, and a client checks that report before trusting the machine.

Most of that chain you can verify on your own. The report's signature checks
against the certificate the processor's manufacturer issued for that exact part,
and that certificate against the manufacturer's root. Either it verifies or it
does not, and no part of that requires trusting whoever runs the hardware.

One step is different. The report contains a **launch measurement** — a digest
over the firmware, kernel, initial filesystem and launch arguments the machine
started with. A client compares it against a measurement it expects. That
comparison is only as good as knowing which measurement is the right one, and
until you can build the image yourself, that is a fact you are being told rather
than one you have checked.

**This directory exists so you can check it.**

## What is here

`build-sealed-image.sh` produces the image a sealed instance runs. Given the same
inputs it produces the same bytes, so it produces the same measurement.

## Reproducing a measurement

You need a Linux host and root, plus `debootstrap`, `e2fsprogs`,
`cryptsetup-bin`, `file`, `cpio` and `gzip`. (`libguestfs-tools` is needed only
for the unverified path below.) The script checks all of these before it starts
rather than failing ten minutes in.

```sh
VERITY=1 \
AGENT_BINARY=./identity-agent-core \
OUT=./image.img \
  ./build-sealed-image.sh
```

**`VERITY=1` is what makes the measurement worth checking, and it is not the
default.** Without it the measurement covers only the kernel, the initramfs and
the command line — so two images differing entirely in their root filesystem,
agent binary included, produce the same measurement. That was demonstrated
rather than assumed. A build without it succeeds, boots and attests, and proves
nothing about the software inside. Always pass it.

The image serves no browser front end: no Identity Agent app is reached through
a browser, and instances are reached through an installed application that holds
its own keys.

To reproduce a specific published image you need the same values for all of the
above — the agent binary built from the stated commit, the
same pinned runtime digest — and the same values for the parameters that have
defaults: `SIZE` (default `2G`), `SUITE` (default `bookworm`) and
`SOURCE_DATE_EPOCH` (default `1700000000`). All three change the output bytes.
The per-image values are published alongside the measurement rather than here,
because they change per image and this script does not.

**One input is not a parameter: the Debian archive.** `debootstrap` fetches
packages from your host's configured mirror at build time, unpinned, so a build
today and a build in three months produce different bytes from identical
arguments. To reproduce an older image, point the host at the matching
`snapshot.debian.org` date first. This is the most likely cause of a first
mismatch.

### Outputs

With `VERITY=1` and `OUT=./image.img` the build writes:

| File | What it is |
|---|---|
| `image.img` | the raw system image, with its hash tree appended past the data |
| `image.roothash` | the root hash covering every block of it |
| `image.hashoffset` | where the data ends and the hash tree begins |
| `image-vmlinuz` | the kernel it boots |
| `image-initrd.img` | the initial filesystem, normalised to be reproducible |

The **root hash** goes on the kernel command line, and the command line is
inside the measurement — so the measurement covers the entire system image, the
agent binary included, and not merely the kernel.

### Every instance needs a second disk

Whether or not `VERITY=1` is set, an instance must be booted with a second block
device (`/dev/vdb`) to hold its data. The image encrypts it on first boot
(`seal-volume`), mounts it at `/var/lib/identity-agent`, and the agent starts
only once that mount is there; it also refuses to store a root seed unless its
data directory is on an encrypted device. **An image booted without a second
disk comes up but does not start the agent.** This applies to the default
(`VERITY=0`) image too, which used to boot from its own writable root.

### No swap, and no other partition is mounted

The image masks `swap.target` and systemd's GPT partition discovery
(`systemd-gpt-auto-generator`), mounts the data volume `nodev,nosuid`, and
`seal-volume` refuses to open the volume while any swap area is active. The
command line an instance is booted with should also carry `systemd.swap=0
systemd.gpt_auto=0`.

### The command line is part of the measurement

Because the measurement covers the kernel command line, reproducing the image
is necessary but not sufficient: you also need the exact command line the
instance was booted with, including the `verity.roothash=` and
`verity.hashoffset=` values above. Whoever publishes a measurement publishes
that command line with it. This script does not construct one — it produces the
image and the values that go into it, and what boots them is outside it.

### What the data volume's key is bound to

The key that opens the second disk is asked of the processor at every boot and
never stored. It is bound to the launch measurement and the guest policy, on
the processor's own chip key (`identity-agent-core/secureenclave/snp_guest_messages.go`
states each input and why, and ADR-043 Amendment 2 its limits). So the same
image opens its volume only when it is launched the same way on the same
processor: with the same command line, the same policy, the same host data and
the same ID block, or none. The key can also change with the platform's firmware
level. The data device is checked before it is used: its volume header must
have exactly the shape this software formats, or the device is neither opened
nor formatted. A launch whose key differs is refused at `seal-volume` with its
data untouched; the identity on it is then reached by restoring it onto a new machine
from its backup, and the volume also carries its owners' recovery slot where one
was added.

To see what the processor derives on a given machine, a probe is built as a
test binary and run inside a guest. It prints digests of the keys under several
selections and never a key:

```sh
cd identity-agent-core
GOOS=linux GOARCH=amd64 go test -c -tags snphardware -o snp-key-probe ./secureenclave
# copy snp-key-probe into the guest, then:
sudo ./snp-key-probe -test.run TestFirmwareKeySelectionsOnThisProcessor -test.v
```

Its header (`secureenclave/snp_key_hardware_probe_test.go`) says which launches
to compare. It is not part of any image this script builds.

## Getting the launch measurement itself

The root hash is not the launch measurement. The measurement covers the guest's
initial memory and launch configuration, and **only the processor can compute
it**. Reproducing the image gives you identical bytes; obtaining the measurement
means booting the image on SEV-SNP hardware and reading it out of a report:

```sh
curl -s http://<instance>/api/attestation \
  | python3 -c 'import sys,json,base64; print(base64.b64decode(json.load(sys.stdin)["report"])[0x90:0xC0].hex())'
```

That endpoint also returns the same value in a `measurement` field. The slice
above reads it out of the signed report instead, because the `measurement` field
is the instance's own account of itself while the report is the part the
processor signed — and it is the signed part a verifier should be comparing.

If that value matches the one published for the image you just built, then the
published measurement describes the source you can read, and a client accepting
it is accepting something you have verified rather than something you were told.

## What is deliberately not here

**How any particular operator runs this.** Their hardware, hosting, network and
provisioning are not needed to reproduce an image, and would not help you check
one. What you need to verify the claim is here; what describes somebody's
operation is not, and its absence takes nothing away from the check.

**Two builds in one environment produce byte-identical output — demonstrated,
not assumed.** Two runs of this script from identical inputs produced two
2,164,400,128-byte images that `cmp` reports as identical, with the same root
hash `bdbe4a2af751a064f9dc0728c35e2987df80aa9ab338b6732c34a7f18b31f87c`. Getting
there took three rounds of building twice and comparing; each round found
something the build had left to vary, and each is fixed.

**Across different build environments: the contents reproduce exactly, the
filesystem container does not — quite.** Measured on 2026-08-08 by building the
same image on Ubuntu 26.04 and on Debian bookworm, with different `debootstrap`,
`mke2fs` and `veritysetup` versions:

| | Result |
|---|---|
| The 4,494 files in the image | **byte-identical** |
| Filesystem features and timestamps | identical, once pinned |
| Free-block count in the superblock | differs by **one block** in 524,288 |

That last one is block accounting inside `mke2fs`, with identical contents and
identical features. It changes the root hash, so **the measurement is only
comparable between builders running the same major version of e2fsprogs**.

Which means there are two levels of check, and the weaker-sounding one is
arguably the more useful:

- **Same toolchain** — rebuild and compare the root hash. Exact, and what an
  operator pinning a measurement should do.
- **Any toolchain** — rebuild, mount both images, and compare the files. This
  answers the question that actually matters, *is the software the same*, and it
  does not require matching our build machine.

Getting even this far took four rounds of building twice and diffing. Every
difference found was the build recording something about the machine that ran
it: log files, an ldconfig cache, a random machine-id, a verity salt, a verity
UUID, an apt URL scheme, and two `mke2fs` defaults. None was about the software.

**The remaining gap is worth stating plainly rather than smoothing over.** The
build fixes the inputs known to vary between runs: every timestamp comes from
`SOURCE_DATE_EPOCH`, the initramfs is repacked with sorted entries and no
embedded name or time, and the filesystem is built with a fixed UUID and a fixed
directory hash seed rather than the random ones the tools generate per run.

Across build environments the gap is narrower than untested and wider than
solved, and the measurement above is what it rests on: the contents reproduce
exactly, and the filesystem container does not, because `mke2fs` accounts free
blocks differently between major versions. So a measurement is comparable
between builders running the same major version of e2fsprogs and is not
otherwise. A mismatch across versions is more likely to be that accounting
difference than a problem with the image — but only more likely, which is why
the version is worth recording alongside any measurement that gets published.

## The honest summary

You can verify, with no trust in the operator: that a report came from a genuine
processor, that it describes a machine running an image with a particular
measurement, that the report belongs to the connection you are using, and that
the guest was not started in a debuggable state.

With this directory you can additionally verify that the published measurement
corresponds to source you can read.

What remains is knowing which measurement *should* be accepted for a given
service — a statement about whom you trust to publish it. That is a smaller
thing to trust than the whole chain, and naming it is better than leaving it to
be discovered.

## An image never updates itself

A sealed image is measured, so it never changes in place: an update is a new image with a new measurement.
`check-no-self-update.sh` runs inside the build and fails it if the root holds unattended-upgrades or needrestart,
their programs, any enabled apt timer (in /etc, or shipped enabled in /usr/lib), or apt's periodic settings turned on.
It looks for these by name. Debian's apt package enables its own daily timers, so the build removes those first. `test-check-no-self-update.sh` runs the check against small fake roots.
