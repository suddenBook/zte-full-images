# zte-full-images

Makes complete stock images of a newer version for ZTE, nubia and REDMAGIC phones, on your computer.

ZTE's update server gives only incremental packages. They turn one version into the next, but nobody can take a `boot.img` or a `system.img` out of them. This tool puts them onto the images of the version that you have and gets the complete images of the newer one, each with exactly the checksum that ZTE's signed package names.

## What you need

- **A phone with A/B slots**: `adb shell getprop ro.boot.slot_suffix` prints `_a` or `_b`. There has to be an update that it hasn't installed yet.
- **The images of the version that it runs**, from one of these three: the phone itself if it is rooted, ZTE's complete package of this version, or a dump of the phone. With none of them the tool can't help you.
- **A computer with Linux** (x86-64), Python 3.10 or newer, `adb`, and about 45 GB of free space. It doesn't work on Windows and macOS.

## Three commands

Put `zte-full-images.py` into a new folder, a separate one for each phone. Switch USB debugging on, connect the phone, and run in this folder:

```bash
python3 zte-full-images.py check       # what does ZTE offer for the version on the phone?
python3 zte-full-images.py download    # load these packages into packages/
python3 zte-full-images.py build       # make the images, in images/<build>/
```

Only `build` needs root, to read. Allow it for "Shell" in Magisk or KernelSU. Reading takes some minutes. If the packages lead over several versions, `build` goes all the way, and it stops at the first image that isn't right. Two stops are common: `check` finds nothing, or `build` asks for your original boot image. "If it stops" helps with both.

## It doesn't flash

Don't write these images to a phone one after the other. Some of them start the phone, such as `xbl` and `abl` on Qualcomm chips or `preloader_raw`, `lk` and `tee` on MediaTek chips: one wrong or half-written image there, and the phone may never start again. Others, such as `system` and `vendor`, lie together in `super`. Which ones have to be written, and in which order, differs from chip to chip, so the tool leaves that to you. Before you use an image, run `sha256sum -c SHA256SUMS` in its folder. If you only want the new version on your phone, let the phone update itself.

## Without root

- **With ZTE's complete package.** For REDMAGIC phones there are often some on ZTE's support pages. Take the one of the version that your phone runs, for the same region, and put the file into `packages/` or load it with `download '<address>'`. If you want the boot image for your first root, stop here: `build packages/<file>` makes the images of exactly this version. For the newest version run `download` for the packages that follow, and then `build`.
- **With a dump** of the phone: `build --images <folder>`. The names of the files don't matter, because the tool knows them by their checksums. Only `super` has to be unpacked first, with `lpunpack`.

## If it stops

- **`check` names no update, though the phone itself finds one.** Then the server wants to know something about your phone that this tool doesn't send. Let the phone ask. Some updates load by themselves as soon as the phone has found them, and that already writes into its second slot. So switch mobile data off and mark the Wi-Fi as metered first. Then open the update page in the settings, let it search, and switch to flight mode as soon as the update is shown. Take the address from the phone's log right away, and paste it as it is:

  ```bash
  adb logcat -d | grep -o 'https*://[^]" <]*download.do[^]" <]*' | sort -u
  python3 zte-full-images.py download '<address>'
  ```

  This leads one version further. Whether another one follows, you only see on the phone after its update.
- **`build` says that `boot` or `init_boot` is not ZTE's original.** Root has changed it, and the copy that Magisk or KernelSU keep wasn't found. Take the original file that you once patched, of exactly the version that the phone runs now: `build --images <file>`. The same helps with `recovery` or `vbmeta` if you have replaced them.
- **You don't have the original any more.** You still get everything else, if you name it: `build --only system,vendor,product`.

## What it checks, sends and leaves alone

- As long as the phone is connected, every package has to be signed with a key that it trusts, be made for it, and not be older than what it runs. Every old image has to have the checksum that the package names, before anything is made. Every new image is compared with ZTE's checksum afterwards.
- The server learns maker, model and version of the phone. IMEI, serial number and your accounts are never sent.
- The phone is only read. Partitions that belong to one single phone (IMEI, calibration, keys) are known by their usual names. They are never read or made, even if you ask for them.
- It is no backup. What `build` reads from the phone (`.cut` files) can end shortly before the image does, because ZTE's checksums do. The tool deletes it when all images are made, or tells you what an earlier run has left.

## What was tested

| | |
|---|---|
| nubia Neo 5 Max (Z2572N, MediaTek) | `check` and `download` with ZTE's server, `build` over two packages from a folder with images: 33 of 33 images right |
| REDMAGIC 9 Pro (NX769J, Qualcomm), its public packages only | `build` from a complete package over three incremental ones, from Android 15 to 16: 38 of 38 images right. ZTE's server knows the model but named no update |
| Nobody has tested | reading the images from a real rooted phone (only from a pretend one), any other phone, and flashing the images |

`python3 tests/test_zte_full_images.py` runs the tests, without network and without a phone.

## How it works

ZTE's updater app `com.zte.zdm` speaks the device management protocol of the Open Mobile Alliance. The tool asks the same questions, with the name and password that are built into the app on your phone and are the same everywhere. The packages are put onto the images by Android's own `ota_extractor`. `build` loads this program once from [LineageOS](https://github.com/LineageOS/android_prebuilts_extract-tools) and compares its checksum. You can build your own from Android's source (`m ota_extractor`) and name it with `--extractor`.

## Licence

[Apache 2.0](LICENSE) for the tool. The images are ZTE's software. This project has nothing to do with ZTE.
