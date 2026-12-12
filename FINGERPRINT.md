# Fingerprint readers: drivers and the one setting that breaks them

AppLocker never talks to the sensor. It asks **PAM**, PAM asks **fprintd**,
fprintd uses **libfprint**. So if `fprintd-verify` does not work on its own,
AppLocker cannot work either — fix it here first.

```bash
lsusb                       # is the reader on the bus? note its id, e.g. 2541:0236
fprintd-list "$USER"        # does fprintd see it, and your enrolled prints?
fprintd-verify "$USER"      # one press: should print verify-match
```

## 1. Your reader needs a newer libfprint than the distro ships

Many cheap USB readers are supported by libfprint **upstream** long before the
distro packages that version. Example: the *Chipsailing CS9711* (`2541:0236`)
uses libfprint's `cs9711` driver, which Ubuntu's `libfprint-2-2` 1.95.1 does
not contain. Symptom: `fprintd-list` says **No devices available**.

Check the [libfprint supported devices list](https://fprint.freedesktop.org/supported-devices.html)
for your id. If it is there but your distro does not see it, build libfprint
from source. It installs into `/usr/local`, which the dynamic linker searches
before `/usr/lib`, so fprintd picks it up with nothing else to configure:

```bash
sudo apt install build-essential meson ninja-build pkg-config libglib2.0-dev \
     libgusb-dev libnss3-dev libgudev-1.0-dev libcairo2-dev libsystemd-dev
git clone https://gitlab.freedesktop.org/libfprint/libfprint.git
cd libfprint && meson setup build --prefix=/usr/local -Ddrivers=all
sudo ninja -C build install && sudo ldconfig
sudo systemctl restart fprintd
```

Confirm which library fprintd actually loads:

```bash
ldd $(command -v fprintd 2>/dev/null || echo /usr/libexec/fprintd) | grep fprint
```

Before you rely on it:

- The `/usr/local` build **shadows** the packaged one. `apt upgrade` will not
  touch it and it will not get distro security fixes — rebuild it yourself.
- To go back to the distro library: delete `/usr/local/lib/*/libfprint-2.so*`,
  run `sudo ldconfig`, restart fprintd.

## 2. It works, then starts refusing your real finger: USB autosuspend

This is the one that cost the most time. The reader enrolled fine and matched
fine, then after a while **every** press returned `verify-no-match` — your
enrolled finger, as if it were a stranger's.

The cause was not the driver, not a loose cable, and not AppLocker. It was the
kernel's USB **runtime autosuspend**: the reader went to sleep after 2 seconds
idle, failed to wake cleanly when fprintd next claimed it, re-enumerated, and
its on-chip print store fell out of step with the host. Measured on the CS9711,
same finger, ten minutes apart, nothing else changed:

| `power/control` | right finger × 5 |
|---|---|
| `auto` (autosuspend on) | **0 / 5** |
| `on` (autosuspend off) | **5 / 5** |

Check your reader (replace the id with yours from `lsusb`):

```bash
for d in /sys/bus/usb/devices/*; do
  [ "$(cat $d/idVendor 2>/dev/null)" = 2541 ] && echo "$d  $(cat $d/power/control)"
done
```

`auto` means it can sleep. Keep it awake with a udev rule matched by
**vendor/product id** — never by the port path (`3-1`, `1-2`…), which moves
between boots and even between replugs:

```bash
echo 'ACTION=="add", SUBSYSTEM=="usb", ATTR{idVendor}=="2541", ATTR{idProduct}=="0236", TEST=="power/control", ATTR{power/control}="on"' \
  | sudo tee /etc/udev/rules.d/99-fingerprint-nosuspend.rules
sudo udevadm control --reload && sudo udevadm trigger --subsystem-match=usb
```

Run the check again: it should now say `on`. Undo: delete the rule file.
Cost: the reader draws a little power all the time instead of sleeping — on a
laptop that is negligible.

If your prints were enrolled while the reader was misbehaving, re-enroll once
after the fix (**Settings → Fingerprint → Remove all**, then **Add a pass…**).

## 3. Is it actually secure? Test it, don't guess

`tools/fp-truth-test.sh` runs five checks and prints a verdict for each:

| Case | What it proves |
|---|---|
| 0 | environment: reader on the bus, enrolled prints, PAM lines |
| 1 👻 | untouched sensor × 5 — must match **0** times |
| 2 👯 | one press, two verifies — one press must authenticate **once** |
| 3 🦹 | a finger you never enrolled — must be **refused** |
| 4 👮 | your enrolled finger × 5 — reliability (this is where autosuspend shows) |

```bash
tools/fp-truth-test.sh       # all cases; or pass 0..4 for one
```

It writes `~/fp-report.txt` (and the raw fprintd output next to it).

## Log lines that look scary and are not

- *"Driver reported a match providing a scanned print that is not matching
  any in the gallery"* — normal for readers that match **on the chip**: the
  sensor decides, and libfprint cannot map the answer onto its own record.
  It appears on ordinary, correct authentications. AppLocker accepts what PAM
  reports; set `APPLOCKER_FP_VETO=1` to refuse these again on hardware where
  that line really does mean trouble.
- `fprintd-list` briefly reporting **no enrolled prints** means the device
  dropped off the bus for a moment — usually autosuspend (section 2) before it
  is ever a cable. `journalctl -k | grep "usb .*disconnect"` shows how often.
