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

## Helppo 1 komennon asennus mille tahansa koneelle (0 Admin-oikeutta, ei Rustia)

### Windows 10/11 (PowerShell — ei järjestelmänvalvojaoikeuksia)
Avaa tavallinen PowerShell ja suorita:
```powershell
irm https://raw.githubusercontent.com/reprepo/Hypermachine/main/scripts/install.ps1 | iex
```
Skripti lataa valmiin `isovm.exe`:n, OpenSBI-firmwaren ja Alpine RISC-V Linux -ytimen kansioon `%LOCALAPPDATA%\IsoVM`, luo 16 GiB sparse CoW -levyn, lisää `isovm`:n käyttäjän omaan PATH:iin ja luo työpöydälle **IsoVM Linux** -pikakuvakkeen!

> **100 % siirrettävä USB-tikkuasennus:** Lataa valmis `isovm-windows-x86_64.zip` suoraan [Releases-sivulta](https://github.com/reprepo/Hypermachine/releases/latest), pura USB-tikulle ja tuplaklikkaa `Run-IsoVM.bat` (graafinen ikkuna) tai `Run-IsoVM-Headless.bat` (sarjakonsoli).

### Linux (ei `sudo`-oikeuksia)
```bash
curl -fsSL https://raw.githubusercontent.com/reprepo/Hypermachine/main/scripts/install.sh | bash
```
Skripti asentaa valmiin `isovm`-binäärin ja Linux-kuvat kansioon `~/.local/share/isovm`, linkittää `~/.local/bin/isovm`:n ja luo käynnistysskriptin `~/.local/share/isovm/run-isovm.sh`.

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
- **Graafinen ikkuna:** `F5` Tallenna live-snapshot, `F6` Palauta snapshot, `F7` Verkko On/Off, `F8` Reset (myös klikattavat painikkeet yläpalkissa).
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

## Kääntäminen lähdekoodista & Windows-ristiinkäännös

```bash
# Testaa koko workspace (69 testiä, 8 cratea)
cargo test --workspace

# Ristiinkäännä itsenäinen Windows isovm.exe Linuxista
cargo build --target x86_64-pc-windows-gnullvm --release -p isovm-cli

# Paketoi valmis siirrettävä Windows-kansio (dist/IsoVM-windows-x86_64/)
./scripts/build-portable.sh
```

Tarkempi arkkitehtuurikuvaus löytyy tiedostosta [ARCHITECTURE.md](ARCHITECTURE.md).
