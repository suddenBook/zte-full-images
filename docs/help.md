# Help

- [Connecting the phone](#connecting-the-phone)
- [The base, in more detail](#the-base-in-more-detail)
- [Only the boot image](#only-the-boot-image)
- [Without a phone: a complete example](#without-a-phone-a-complete-example)
- [If it stops](#if-it-stops)
- [It doesn't flash](#it-doesnt-flash)
- [What it checks, sends and leaves alone](#what-it-checks-sends-and-leaves-alone)
- [All options](#all-options)
- [How it works](#how-it-works)

## Connecting the phone

1. Open the settings of the phone, find the build number (mostly under "About phone") and tap it seven times. This makes the developer options appear.
2. Switch on "USB debugging" there.
3. Connect the phone by cable and run `adb devices`. The phone asks whether it may trust this computer: allow it. The phone is ready when the list shows its number with the word `device` behind it.

The tool only knows phones with A/B slots, which keep the system twice. `adb shell getprop ro.boot.slot_suffix` prints `_a` or `_b` on them, and nothing on others. It works on Linux, not on Windows and macOS. Take a separate folder for each phone.

## The base, in more detail

An update package doesn't hold the new version, only what has changed since the last one. So the tool needs every image of the old version, exactly as ZTE has made it. It knows each image by the checksum that the package names. The names of the files don't matter, and a wrong image is never used.

**From a rooted phone.** Only `build` needs root, and only to read. Allow it for "Shell" in the app of Magisk or KernelSU. It reads for some minutes. The phone has to run the old version until `build` is done, so don't install the update before. If root has changed `boot` or `init_boot`, the tool looks for the original that Magisk or KernelSU has kept.

**From ZTE's complete package.** For REDMAGIC phones there are often some on ZTE's support pages. Take the one of the version that your phone runs, for the same region, and put the file into the folder `packages` or load it with `download '<address>'`. Then connect the phone, which needs no root for this: `download` asks for the version on it and loads the packages that follow, and `build` begins with the complete one. Without a phone, `build --unsigned` still makes the images of the packages that you have, but nobody checks who has signed them.

**From a dump.** That is a copy of the phone's partitions, one file for each. It has to hold every partition that ZTE's packages change, about 30 to 40 files. If one is missing, `build` names it. The large ones, such as `system` and `vendor`, mostly lie together in `super.img`: the tool reads it as it is, nothing has to be unpacked. Files of their own (`system.img`, `vendor.img`) are fine too, and so is a folder that this tool has made earlier. As soon as `system` and `vendor` are among the images, no phone is asked or read, even if one is connected.

Only take a dump from somebody you trust. It also says who may sign the packages, so a forged dump could bring forged packages along, and no phone is there to notice.

## Only the boot image

To root a phone you need the original boot image of exactly the version that is on it. If ZTE has a complete package of this version, load it, connect the phone, and name the file, so that nothing newer is made:

```bash
python3 zte-full-images.py build packages/<file>
```

Afterwards there are all images of this version in `images/<build>/`. Magisk and KernelSU patch `init_boot.img`, or `boot.img` if there is no `init_boot.img`. Without a complete package of your version this tool can't give you the image, because it needs root itself to read the phone.

## Without a phone: a complete example

The folder `base` holds the dump of a nubia Neo 5 Max with build 20260914.010435: `boot_a.img`, `super.img`, `vbmeta_a.img` and so on. Then these three commands are all, and nothing has to be unpacked:

```bash
python3 zte-full-images.py check --images base
python3 zte-full-images.py download --images base
python3 zte-full-images.py build --images base
```

`check` answers:

```
Asking dms.ztems.com for ZTE Z2572N. These images serve 24 sales variants, for countries or network operators, and don't say which one the phone was. So the server is asked for one after the other, until it has an update. Any of them will do, because the images are the same. This takes up to 6 minutes.

  nothing for MyOS16.0.2_Z2572N_AS_GEN_AS_P658F01V1.0.0B24_GEN_AS
  nothing for MyOS16.0.2_Z2572N_AS1_GEN_AS_P658F01V1.0.0B24_GEN_B1_AS
  nothing for MyOS16.0.2_Z2572N_CLA_PE_GEN_AS_P658F01V1.0.0B24_CLA_PE
  nothing for MyOS16.0.2_Z2572N_LA1_GEN_AS_P658F01V1.0.0B24_GEN_PE
  found for MyOS16.0.2_Z2572N_GEN_MY_V_GEN_AS_P658F01V1.0.0B24_GEN_VDMS_MY

MyOS16.0.3_Z2572N_GEN_MY_V, GEN_AS_P658F01V1.0.0B26 (20261023.222030)
  incremental, for build 20260914.010435
  33 partitions, 1,899,536,214 bytes, security patch level 2026-10-05
```

After it comes the second package, from this version to the newest one, and the next command to copy. It holds the version that was found, so that `download` doesn't have to search again. Between two questions to the server the tool waits five seconds.

One version can have several names: ZTE calls it `GEN_AS_P658F01V1.0.0B27` or build 20261028.120547, and the settings of a phone show `MyOS16.0.3_Z2572N_AS`, `MyOS16.0.3_Z2572N_GEN_MY_V` and so on, a different one for each sales variant. The images are the same.

You don't have a dump, but somebody else has the phone? Then `check` and `download` need three small files from it, without root. `props.txt` holds the phone's serial number, so don't publish it.

```bash
adb shell getprop > props.txt
adb pull "$(adb shell pm path com.zte.zdm | head -n 1 | cut -d : -f 2)" updater.apk
adb pull /system/etc/security/otacerts.zip
python3 zte-full-images.py download --props props.txt --updater updater.apk --certificates otacerts.zip
```

## If it stops

- **`check` names no update, though the phone itself finds one.** Then the server wants to know something about your phone that this tool doesn't send. Let the phone ask. Some updates load by themselves as soon as the phone has found them, and that already writes into its second slot. So switch mobile data off and mark the Wi-Fi as metered first. Then open the update page in the settings, let it search, and switch to flight mode as soon as the update is shown. Take the address from the phone's log right away, and paste it as it is:

  ```bash
  adb logcat -d | grep -o 'https*://[^]" <]*download.do[^]" <]*' | sort -u
  python3 zte-full-images.py download '<address>'
  ```

  This leads one version further. Whether another one follows, you only see on the phone after its update.
- **`build` says that `boot` or `init_boot` is not ZTE's original.** Root has changed it, and the copy that Magisk or KernelSU keep wasn't found. Take the original file that you once patched, of exactly the version that the phone runs now: `build --images <file>`. The same helps with `recovery` or `vbmeta` if you have replaced them.
- **You don't have the original any more.** You still get everything else, if you name it: `build --only system,vendor,product`.
- **`build` finds no image of a partition in your dump.** Then the dump is from another version, was changed by root, lacks this partition, or was made while an update was waiting for the phone's next start, and so holds parts of two versions. `--only` makes the others.
- **A file is a sparse image.** Such files come from tools for flashing. `simg2img <file> <new file>` turns one into a plain image.
- **`download` was interrupted.** Start the same command again, it goes on where it stopped.

## It doesn't flash

Don't write these images to a phone one after the other. Without some of them a phone can't even begin to start, such as `xbl` and `abl` on Qualcomm chips or `preloader_raw`, `lk` and `tee` on MediaTek chips: one wrong or half-written image there, and the phone may never start again. Others, such as `system` and `vendor`, lie together in `super` and can't be written like the rest. Which ones have to be written, and in which order, differs from chip to chip, so the tool leaves that to you. Before you use an image, run `sha256sum -c SHA256SUMS` in its folder. If you only want the new version on your phone, let the phone update itself. The one image that people often write alone is a patched `init_boot` or `boot`, for root: it has to be made from exactly the version that is on the phone.

## What it checks, sends and leaves alone

- Every package has to be signed with a key that the phone trusts, be made for this phone, and not be older than what it runs. With a dump, the dump takes the place of the phone. Without both, the tool can't know which phone you have, and says so. Every old image has to have the checksum that the package names, before anything is made. Every new image is compared with ZTE's checksum afterwards. If the packages lead over several versions, `build` goes all the way, and it stops at the first image that isn't right.
- The server learns maker, model and version of the phone. IMEI, serial number and your accounts are never sent.
- The phone is only read. Partitions that belong to one single phone (IMEI, calibration, keys) are known by their usual names. They are never read or made, not in a dump either, not even if you ask for them.
- It makes no backup. `build` reads from the phone, or takes out of `super.img`, only as much of a partition as ZTE's checksum covers. The partition itself can be a little longer, so these files end in `.cut` and are no replacement for it. The tool deletes them when all images are made, or tells you what an earlier run has left.

## All options

`python3 zte-full-images.py build --help` lists the options of a command. Most people need none but `--images`.

| Option | For | What it does |
|---|---|---|
| `--images PLACE` | all | a folder with a dump, or one image file, can be given several times. If `system` and `vendor` are among them, no phone is asked or read. Otherwise `build` reads from the phone what isn't there |
| `--serial` | all | which phone, if several are connected |
| `--props FILE`, `--updater FILE` | `check`, `download` | saved properties and updater app of a phone that isn't here |
| `--model`, `--maker`, `--software` | `check`, `download` | ask for another model, maker (ZTE or NUBIA) or version. `--software` is the whole text that the updater sends, such as `MyOS16.0.2_Z2572N_GEN_MY_V_GEN_AS_P658F01V1.0.0B24_GEN_VDMS_MY`. With `--images` it saves the search through the sales variants |
| `--server ADDRESS` | `check`, `download` | another server than the one that the updater asks |
| `ADDRESS` | `download` | load a package from this address instead of asking the server |
| `PACKAGE` | `build` | packages or folders with packages, instead of the folder `packages` |
| `--into FOLDER` | `download`, `build` | another folder for the packages or the images |
| `--only NAMES` | `build` | only these partitions, such as `init_boot,boot` |
| `--keep` | `build` | keep the versions in between, and what was read from the phone |
| `--certificates FILE` | `download`, `build` | the file `/system/etc/security/otacerts.zip` of a phone, which says who may sign its packages |
| `--unsigned` | `download`, `build` | don't check who has signed the packages |
| `--extractor FILE` | `build` | your own `ota_extractor` |

## How it works

ZTE's updater app `com.zte.zdm` speaks the device management protocol of the Open Mobile Alliance. The tool asks the same questions, with the name and password that are built into the app on your phone and are the same everywhere. From a dump it reads the same app, the version and the certificates out of the system image, with a small reader for the filesystems EROFS and ext4.

The packages are put onto the images by Android's own `ota_extractor`. `build` loads this program once from [LineageOS](https://github.com/LineageOS/android_prebuilts_extract-tools) and compares its checksum. You can build your own from Android's source (`m ota_extractor`) and name it with `--extractor`.

In the repository, `python3 tests/test_zte_full_images.py` runs the tests, without network and without a phone. Some of them make small images with `mke2fs` and `mkfs.erofs` (packages e2fsprogs and erofs-utils) and are skipped without these.
