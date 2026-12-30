# zte-full-images

ZTE's update server hands out no complete firmware, only packages that turn one version into the next. This tool makes the complete images of the newest version from them (`boot.img`, `system.img` and all the others), on your computer, and compares each one with ZTE's checksum.

## What you need

- A ZTE, nubia or REDMAGIC phone that isn't on the newest version yet, or a dump of one (a copy of its partitions as files). With a dump you need no phone.
- The **base**: all images of exactly the version that is on this phone. The table shows where they come from.
- A computer with Linux (x86-64), Python 3.10 or newer, about 45 GB of free space, and for a phone `adb` (on Ubuntu: `sudo apt install adb`).

| Your base | What to do |
|---|---|
| **A rooted phone** | Allow root for "Shell" in the app of Magisk or KernelSU, and don't install the update before `build` is done: it reads the base from the phone. Not tried on a real phone yet |
| **ZTE's complete package** of this version, which ZTE's support pages often have for REDMAGIC phones | Put the file into the folder `packages` before you run `build` |
| **A dump** of a phone with this version, your own or from somebody you trust | Put all its image files into a folder `base`, their names don't matter |

## Three commands

Put [zte-full-images.py](https://github.com/suddenBook/zte-full-images/releases/latest/download/zte-full-images.py) into a new folder. Connect the phone with [USB debugging](docs/help.md#connecting-the-phone) switched on, or put the folder `base` beside the tool. Then run there:

```bash
python3 zte-full-images.py check       # what does ZTE offer for this version?
python3 zte-full-images.py download    # load these packages
python3 zte-full-images.py build       # make the images, in images/<build>/
```

**With a dump**, write `--images base` behind each of them, such as `python3 zte-full-images.py check --images base`.

The first `build` also loads Android's own program for such packages, 20 MB, from LineageOS. If something stops, look into the [help](docs/help.md#if-it-stops).

## Questions

- **Do I need root?** Only to read the base from the phone.
- **Do I need a phone at all?** No, with a dump.
- **Why is there no complete firmware?** ZTE's server gives only the differences between two versions. Should it ever have a complete package for your phone, `download` loads that one.
- **I only want the boot image, to root my phone.** [That works](docs/help.md#only-the-boot-image) if you have ZTE's complete package of the version on your phone.

**The tool never flashes anything**, because one wrong image can ruin a phone for good, and which ones are safe differs from phone to phone. [Read this before you do it yourself.](docs/help.md#it-doesnt-flash)

## What was tested

| | |
|---|---|
| nubia Neo 5 Max (Z2572N) | All three commands with nothing but a dump, over two packages: 33 of 33 images right. The phone runs MyOS 16.0.3 from these images |
| REDMAGIC 9 Pro (NX769J) | `build` from a complete package and the three packages after it: 38 of 38 images right. `check` finds nothing for this phone, [what then?](docs/help.md#if-it-stops) |
| Nobody has tested | reading the base from a real rooted phone, any other phone, and flashing the images on any phone but the nubia Neo 5 Max |

The tool is under the [Apache License 2.0](LICENSE), the images are ZTE's software. This project has nothing to do with ZTE.
