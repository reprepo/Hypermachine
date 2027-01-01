# Hypermachine (IsoVM)

**IsoVM** on täysin Windowsista ja isännästä eristetty, siirrettävä (portable) 64-bittinen RISC-V (`RV64GC`) -järjestelmävirtuaalikone Rustilla, joka toimii **100 % user-spacessa ilman järjestelmänvalvojan (Admin) oikeuksia**.

- **0 Admin-oikeutta Windows 10/11:ssä:** Ei ytimen ajureita, ei UAC-kehotteita, ei palveluita, ei ulkoisia DLL-riippuvuuksia (`isovm.exe` on yksi itsenäinen binääri).
- **Aito RISC-V 64-bit Linux:** Oma `RV64IMAFDC` + `Zicsr`/`Zifencei` + `Sstc` CPU + `Sv39` MMU + Softa-TLB + Block Cache + **Cranelift JIT** käynnistää muokkaamattoman OpenSBI:n ja Alpine Linux -ytimen.
- **Täysi laitteistotuki:** Boot ROM, dynaaminen FDT, CLINT, PLIC, UART 16550 sekä VirtIO-MMIO v2 (`virtio-blk`, `virtio-net`, `virtio-gpu` 2D, `virtio-input` näppäimistö & absoluuttihiiri, `virtio-rng`).
- **Eristetty tallennus & Live-snapshotit:** Sparse Copy-on-Write `.isodisk` (64 KiB blokit, delta-ketjutus) + pure-Rust Zstd -pakatut nollasivut ohittavat `.isosnap` live-snapshotit.
- **User-Mode NAT-verkko + palomuuri:** `smoltcp`-pohjainen NAT/DHCP/DNS ilman admin-ajureita, lennossa toimiva air-gap on/off -kytkin sekä oletuksena `localhost`- ja LAN-yhteydet estävä egress-palomuuri.
- **Windows & Linux -hiekkalaatikko:** Windows Job Object (muistikatto = `RAM + 128 MiB`, `ActiveProcessLimit = 1`, `KILL_ON_JOB_CLOSE`, UI-rajoitukset), Restricted Token + Low Integrity Level, Mitigation Policies (DEP/ASLR/ChildProcess/DynamicCode) sekä Linux `setrlimit` + `PR_SET_NO_NEW_PRIVS` + `seccomp-bpf` kaksiprosessieristyksellä.
- **Plan B -tuki:** Yhteinen `VmBackend`-rajapinta tukee myös portable `QemuTcgBackend`-moottoria (`--backend qemu-tcg`).

---

## Helppo asennus Windowsille ja Linuxille (0 Admin-oikeutta, ei Rustia)

### Windows 10/11 — Inno Setup -asennusohjelma (`IsoVM-Setup-x86_64.exe`) + `isovm.bat`
Lataa valmis **`IsoVM-Setup-x86_64.exe`** [Releases-sivulta](https://github.com/reprepo/Hypermachine/releases/latest) ja suorita ohjattu asennus:

- **Oletuksena 0 Admin-oikeutta (käyttäjäkohtainen asennus):** Asentuu kansioon `%LOCALAPPDATA%\IsoVM` ilman järjestelmänvalvojaoikeuksia tai UAC-kehotteita. Halutessasi voit valita ohjatussa asennuksessa myös kaikille käyttäjille yhteisen asennuksen kansioon `Program Files\IsoVM`.
- **Valinnainen natiivi `isovm.exe` (`bin\isovm.exe`):** Natiivi Rust-komponentti on oletuksena päällä, mutta voit poistaa sen valinnasta asennusvelhossa — tällöin saat täysin puhtaan `isovm.bat` + selain/Python-asennuksen ilman yhtäkään `isovm.exe`-tiedostoa.
- **Automaattinen käyttöönotto:** Lisää asennuskansion PATH-ympäristömuuttujaan (ja poistaa sen siististi asennuksen poistossa), luo Käynnistä-valikon ja työpöydän pikakuvakkeet `isovm.bat`-käynnistimelle sekä alustaa automaattisesti 16 GiB sparse `vms\default\disk.isodisk` -virtuaalilevyn (myös silloin, kun natiivi `isovm.exe`-komponentti on jätetty pois).
- **Käynnistys `isovm.bat`-käynnistimellä:**
  - Ilman parametreja (`isovm` tai pikakuvakkeen / `isovm.bat` / `Run-IsoVM.bat` tuplaklikkaus) avautuu interaktiivinen valikko: **Web / Multi-OS**, **GUI**, **Headless**, **Offline HTML** ja **Asetukset**.
  - Komentoriviltä toimivat suoraan käynnistys- ja CLI-komennot:
    ```powershell
    isovm              # Avaa interaktiivisen valikon
    isovm --web        # Käynnistä selainpohjainen Multi-OS-käyttöliittymä (isovm.py)
    isovm --gui        # Käynnistä natiivi graafinen 2D-ikkuna (bin\isovm.exe)
    isovm --headless   # Käynnistä natiivi sarjakonsoli (bin\isovm.exe)
    isovm info         # Näytä asennuksen tila, RAM ja hiekkalaatikon tiedot
    ```

> **100 % siirrettävä USB-tikkuasennus:** Lataa valmis `isovm-windows-x86_64.zip` suoraan [Releases-sivulta](https://github.com/reprepo/Hypermachine/releases/latest), pura USB-tikulle ja tuplaklikkaa `isovm.bat` tai `Run-IsoVM.bat` (sisältää `isovm.bat`, `Run-IsoVM.bat`, `isovm.html`, `isovm.py`, `bin\isovm.exe`, Linux-kuvat ja oletusprofiilin).

### Linux (ei `sudo`-oikeuksia — yhtenäinen `isovm.sh`-käynnistin)
```bash
curl -fsSL https://raw.githubusercontent.com/reprepo/Hypermachine/main/scripts/install.sh | bash
```
Skripti asentaa yhtenäisen `isovm.sh`-käynnistimen, `isovm.html`- ja `isovm.py`-tiedostot, Linux-kuvat ja natiivin `bin/isovm`-binäärin kansioon `~/.local/share/isovm`, alustaa 16 GiB sparse `vms/default/disk.isodisk` -levyn sekä linkittää `~/.local/bin/isovm` → `isovm.sh`.

- **Asennus ilman natiivia Rust-binääriä (`--no-native`):** Jos haluat asentaa IsoVM:n pelkällä selain/Python-moottorilla ilman natiivia `bin/isovm`-binääriä (vastaa Windows-asennusohjelman valinnaista komponenttia):
  ```bash
  curl -fsSL https://raw.githubusercontent.com/reprepo/Hypermachine/main/scripts/install.sh | bash -s -- --no-native
  ```
- **Käynnistys:** Komento `isovm` ilman parametreja avaa saman interaktiivisen valikon kuin Windowsissa (`Web / Multi-OS`, `GUI`, `Headless`, `Offline HTML`, `Asetukset`). Argumenteilla (`isovm --web`, `isovm --gui`, `isovm --headless`, `isovm info`, `isovm run ...`) komentorivikutsut välittyvät suoraan eteenpäin.

---

## Ajaminen ilman `.exe`-tiedostoja (100 % ilmainen, Windows 11 & Linux)

Jos haluat ajaa IsoVM:n **kokonaan ilman `.exe`-tiedostoja** (ei SmartScreen-varoituksia, ei asennusta, 0 järjestelmänvalvojaoikeutta), käytettävissä on kaksi valmista vaihtoehtoa suoraan [Releases-sivulta](https://github.com/reprepo/Hypermachine/releases/latest) tai lähdekoodista käännettynä:

### Vaihtoehto 1 — Yksi HTML-tiedosto selaimessa (`portable/isovm.html`)
- Lataa `isovm.html` ja **tuplaklikkaa** sitä Windows 11:ssä tai Linuxissa (Chrome, Edge, Firefox).
- Sisältää koko WebAssembly-virtuaalikoneen, OpenSBI-firmwaren, Alpine RISC-V Linux -ytimen ja `initramfs`:n yhdessä tiedostossa — toimii **100 % offline** ilman palvelinta.
- Tukee pysyvää `.isodisk`-levytallennusta ja `.isosnap`-live-snapshoteja suoraan selaimessa.

### Vaihtoehto 2 — Python-käynnistin + Moni-OS-selain (Alpine / Ubuntu / Windows + Internet)
- Toimii **Windows 11:ssä ja Linuxissa pelkällä Python 3.8+ -standardikirjastolla (0 `pip`-pakettia!)**.
- **`dist/isovm-standalone.py`** sisältää kaikki tiedostot valmiiksi sisällään, kun taas **`portable/isovm.py`** lukee automaattisesti viereisen `isovm.html`-tiedoston (tai irralliset `--wasm` / `--images-dir` -tiedostot).
- **Käyttöjärjestelmän vaihto suoraan selaimesta (Alpine ↔ Ubuntu ↔ Windows):**
  - Yläpalkin OS-valitsimella voit vaihtaa lennossa **Alpine Linuxin (RV64 Wasm)**, **Ubuntun (x86_64)** ja **Windows 11 / 10 / ReactOS:n (x86_64)** välillä.
  - Jokaisella käyttöjärjestelmällä on oma erillinen virtuaalilevynsä (`QCOW2` / `.isodisk`), omat laitteistoasetuksensa (RAM, vCPU, UEFI/BIOS, TPM 2.0) ja mahdollisuus valita oma `.iso`-asennusmedia suoraan koneelta tai lataamalla.
  - **Internet-yhteys päällä oletuksena (0 Admin-oikeutta):** Ubuntu ja Windows käyttävät QEMU user-mode NAT -verkkoa suoraan selaimen 2D-näyttöön (sisäänrakennettu WebSocket-VNC-silta), ja internetin voi kytkeä päälle/pois lennossa (`F7` Air-gap).

```bash
# Oletustila (0 pip-pakettia): käynnistää 127.0.0.1-palvelimen, avaa selaimen
# ja tallentaa .isodisk-levyn sekä .isosnap-snapshotit automaattisesti paikalliselle levylle.
# (Windows 11:ssä riittää myös isovm.py:n tuplaklikkaus!)
python portable/isovm.py
# tai täysin itsenäinen yksi Python-tiedosto:
python dist/isovm-standalone.py

# Tarkista käytettävissä olevat moottorit, payload-lähde ja tallennuskansio
python portable/isovm.py info

# Pura upotettu wasm + OpenSBI + Linux-ydin + initramfs kansioon
python portable/isovm.py extract --out ./extracted

# Valinnainen: natiivi sarjakonsoli ilman selainta (vaatii ilmaisen: pip install wasmtime)
python portable/isovm.py --mode headless --ram 256 --disk ./disk.isodisk

# Valinnainen: natiivi 2D Tkinter-ikkuna VirtIO-GPU:lla (vaatii: pip install wasmtime)
python portable/isovm.py --mode tk --ram 512 --disk ./disk.isodisk
```

### Non-`.exe`-pakettien kääntäminen lähdekoodista
```bash
# Kääntää isovm-wasm (wasm32-unknown-unknown) ja paketoi:
#   portable/isovm.html, dist/isovm-web.html ja dist/isovm-standalone.py
./scripts/build-non-exe.sh
```

---

## Julkaisujen eheyden ja alkuperän varmistaminen (100 % ilmainen kryptografinen todennus)

Kaikki GitHub Releases -julkaisut (mukaan lukien `IsoVM-Setup-x86_64.exe`, siirrettävät ZIP/TAR.GZ-paketit sekä `isovm.html` / Python-tiedostot) julkaistaan SHA-256-tarkistussummien (`SHA256SUMS.txt`), **Sigstore Cosign** -avaimettoman allekirjoituksen (`SHA256SUMS.txt.bundle`) ja **GitHub SLSA Build Provenance** -attesoinnin kanssa. Linuxin `install.sh`-asennusskripti tarkistaa SHA-256-tiivisteen automaattisesti `SHA256SUMS.txt`-tiedostoa vasten.

- **SHA-256-tarkistus (Linux / macOS):**
  ```bash
  sha256sum -c SHA256SUMS.txt --ignore-missing
  ```
- **SHA-256-tarkistus (Windows 10/11 PowerShell):**
  ```powershell
  Get-FileHash .\IsoVM-Setup-x86_64.exe -Algorithm SHA256
  Get-FileHash .\isovm-windows-x86_64.zip -Algorithm SHA256
  # Vertaa tulosta tiedoston SHA256SUMS.txt vastaavaan riviin
  ```
- **GitHub SLSA Build Provenance -todennus (`gh` CLI):**
  ```bash
  gh attestation verify IsoVM-Setup-x86_64.exe --owner reprepo
  gh attestation verify isovm-windows-x86_64.zip --owner reprepo
  gh attestation verify isovm.html --owner reprepo
  ```
- **Sigstore Cosign -allekirjoituksen todennus (`SHA256SUMS.txt`):**
  ```bash
  cosign verify-blob \
    --bundle SHA256SUMS.txt.bundle \
    --certificate-identity-regexp "^https://github\.com/reprepo/Hypermachine/\.github/workflows/release\.yml@refs/tags/v.*$" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    SHA256SUMS.txt
  ```

---

## Käyttöesimerkkejä

```bash
# Näytä konfiguraatio, RAM ja hiekkalaatikon muistikatto
isovm info --ram 1G

# Luo uusi portable VM-profiili ja 16 GiB sparse CoW -levy
isovm init vms/default --ram 512M

# Käynnistä Linux sarjakonsoliin (headless, Cranelift JIT päällä)
isovm run --headless --ram 256M --cpu-mode jit \
  --firmware images/fw_jump.bin \
  --kernel images/linux-rv64-Image \
  --initrd images/initramfs.cpio.gz \
  --disk vms/default/disk.isodisk

# Käynnistä graafisessa 2D-ikkunassa (winit + softbuffer + VirtIO-GPU)
isovm run --ram 512M \
  --firmware images/fw_jump.bin \
  --kernel images/linux-rv64-Image \
  --initrd images/initramfs.cpio.gz \
  --disk vms/default/disk.isodisk

# Levy- ja snapshottityökalut
isovm disk create vms/default/disk.isodisk --size-gb 16
isovm disk delta vms/default/snapshots/snap1.delta --backing vms/default/disk.isodisk
isovm snapshot inspect vms/default/snapshots/live.isosnap
```

### Pikanäppäimet ajon aikana
- **Selain (Web UI) & Graafinen ikkuna (`winit` / Tkinter):**
  - `F11` — Koko näytön tila (puhdas virtuaalinäyttö + hiirellä yläreunasta esiin liukuva HUD-pikapalkki; käynnistys suoraan koko näytölle valitsimella `--fullscreen` tai `vm.toml`:n `[display] fullscreen = true`)
  - `F5` — Tallenna live-snapshot, `F6` — Palauta snapshot, `F7` — Verkko On/Off, `F8` — Reset, `F12` — Kuvakaappaus (PNG)
  - `Ctrl+Shift+G` (selain / natiivi) tai `Right Ctrl` (natiivi / Tk) — Näppäimistökaappaus (kun päällä, `F11` ja funktiopainikkeet välittyvät suoraan vieraskoneelle)
  - `Ctrl+Shift+H` — Suorituskyky-HUD (FPS / MIPS / resoluutio / skaalaustila)
  - **Lisätoiminnot selaimessa:** Skaalaustilat (`Sovita` / `Täytä` / `1:1`) & terävä/pehmeä renderöinti, hiirilukko (Pointer Lock), pikanäppäinvalikko (`Ctrl+Alt+Del`, `Win`, `Alt+Tab`, `Alt+F4`, `F11`), leikepöydän synkronointi, älykäs Drag & Drop + kaksisuuntainen live-jakokansio (`http://10.0.2.2:<port>/shared/`), dynaaminen VNC-resoluutio (`VirtIO-VGA`) ja Intel HDA -äänituki (selaimen WebAudio-striimi tai isännän kaiuttimet).
- **Headless-sarjakonsoli:** `Ctrl+A` ja sen jälkeen `x` (Lopeta), `s` (Tallenna snapshot), `r` (Palauta snapshot), `n` (Verkko On/Off), `a` (Välitä `Ctrl+A` vieraalle).

---

## Windows 10 / 11 ja x86_64 -käyttöjärjestelmien ajaminen (Plan B)

IsoVM tukee myös aitojen **x86_64-käyttöjärjestelmien** (Windows 11, Windows 10, ReactOS, x86_64 Linux) ajamista Plan B (`qemu-x86_64`) -taustamoottorilla. Se käyttää automaattisesti laitteistokiihdytystä (**KVM** Linuxissa, **WHPX** Windowsissa) ja putoaa saumattomasti **QEMU TCG** -emulointiin ilman admin-oikeuksia, jos kiihdytystä ei ole käytettävissä.

### 1. Ympäristön valmistelu (Linux & Windows)

- **Linux:**
  ```bash
  # Tarkista QEMU, KVM, OVMF UEFI ja swtpm (TPM 2.0)
  ./scripts/setup-x86.sh

  # Asenna tarvittavat paketit (apt / dnf / pacman) TAI 0-sudo portable-asennus:
  ./scripts/setup-x86.sh --install-apt
  ./scripts/setup-x86.sh --portable

  # Valinnainen: lataa ilmainen avoimen lähdekoodin ReactOS LiveCD pikakokeiluun
  ./scripts/setup-x86.sh --fetch-reactos
  ```
- **Windows 10/11 (PowerShell — 0 Admin-oikeutta):**
  ```powershell
  irm https://raw.githubusercontent.com/reprepo/Hypermachine/main/scripts/setup-x86.ps1 | iex
  ```
  (Tarkistaa `qemu-system-x86_64.exe`:n ja WHPX-tilan sekä ohjeistaa `scoop install qemu` / `%LOCALAPPDATA%\IsoVM\qemu\` -asennuksen ilman admin-oikeuksia.)

### 2. Windows 11, Windows 10 ja ReactOS -komennot

```bash
# Tarkista QEMU, KVM/WHPX, OVMF UEFI ja TPM 2.0 (swtpm)
isovm windows check

# Alusta Windows 11 -virtuaalikone (UEFI + TPM 2.0, 4 GiB RAM, 4 vCPU, 64 GiB levy)
isovm windows init vms/win11 --profile win11 --iso ~/Downloads/Win11.iso --ram 4G --cpus 4 --disk-gb 64

# Alusta Windows 10 -virtuaalikone
isovm windows init vms/win10 --profile win10 --iso ~/Downloads/Win10.iso --ram 2G --cpus 2

# Alusta ilmainen ReactOS LiveCD (ei lisenssiä, pikakokeilu)
isovm windows init vms/reactos --profile legacy --iso images/reactos-live.iso

# Käynnistä natiivissa ikkunassa (USB-tablet-hiiri, automaattinen KVM/WHPX-kiihdytys ja TCG-fallback)
isovm run --config vms/win11/vm.toml

# Käynnistä VNC-tilassa portissa 5900 (yhdistä VNC-ohjelmalla osoitteeseen 127.0.0.1:5900)
isovm run --config vms/win11/vm.toml --vnc 127.0.0.1:0
```

> **Suorituskykyvinkki — VirtIO-ajurit Windowsille (`--drivers-iso virtio-win.iso`):**
> Nopeampaa levy- ja verkkosuorituskykyä varten lataa virallinen [virtio-win.iso](https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win.iso) (tai suorita `./scripts/setup-x86.sh --fetch-virtio`) ja liitä se alustuksessa valitsimella `--drivers-iso virtio-win.iso`:
> ```bash
> isovm windows init vms/win11 --profile win11 --iso ~/Downloads/Win11.iso --drivers-iso virtio-win.iso --ram 4G --cpus 4 --disk-gb 64
> ```
> Viralliset Windows-asennusmediat saa Microsoftin sivuilta ([Windows 11 ISO](https://www.microsoft.com/software-download/windows11), [Windows 10 ISO](https://www.microsoft.com/software-download/windows10ISO)).

---

## Kääntäminen lähdekoodista & Windows-asennusohjelman rakentaminen

```bash
# Testaa koko workspace (69 testiä, 8 cratea)
cargo test --workspace

# Ristiinkäännä itsenäinen Windows isovm.exe Linuxista
cargo build --target x86_64-pc-windows-gnullvm --release -p isovm-cli

# Paketoi valmis siirrettävä Windows-kansio (dist/IsoVM-windows-x86_64/)
./scripts/build-portable.sh
```

### Windows Inno Setup -asennusohjelman (`IsoVM-Setup-x86_64.exe`) rakentaminen

- **Linux / macOS (Wine + Inno Setup `ISCC` + Authenticode-allekirjoitus `scripts/sign-windows.sh`):**
  ```bash
  # Rakentaa dist/IsoVM-Setup-x86_64.exe -asennusohjelman installer/isovm.iss -skriptistä
  # Winen ja ISCC:n avulla sekä allekirjoittaa binäärit Authenticode-allekirjoituksella
  # (scripts/sign-windows.sh)
  ./scripts/build-installer.sh
  ```
- **Windows (PowerShell + natiivi Inno Setup `ISCC.exe`):**
  ```powershell
  # Kääntää isovm.exe:n ja rakentaa dist\IsoVM-Setup-x86_64.exe -asennusohjelman
  .\scripts\build-installer.ps1

  # Käytä jo valmiiksi käännettyä binääriä (ohita cargo build)
  .\scripts\build-installer.ps1 -SkipBuild
  ```

Tarkempi arkkitehtuurikuvaus löytyy tiedostosta [ARCHITECTURE.md](ARCHITECTURE.md).
