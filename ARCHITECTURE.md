# IsoVM — Arkkitehtuurisuunnitelma ja tiekartta

> **Työnimi:** `IsoVM` (vaihdettavissa)
> **Tavoite:** Täysin Windowsista eristetty, siirrettävä (portable) 64-bittinen järjestelmävirtuaalikone Rustilla, joka toimii **100 % user-spacessa ilman järjestelmänvalvojan (Admin) oikeuksia**.

---

## 1. Ydintavoitteet ja reunaehdot

| Vaatimus | Ratkaisu |
| :--- | :--- |
| **0 Admin-oikeutta Windowsissa** | Toimii suoraan **Windows 10/11 (x86_64)** -koneilla normaalilla käyttäjätilillä. Ei ytimen ajureita (ei VirtualBox/TAP/WinTUN-ajureita), ei UAC-kehotteita, ei palveluiden asennusta, ei `HKLM`-rekisterimuutoksia eikä ylimääräisiä DLL-riippuvuuksia. |
| **Täysi eristys isännästä** | Vieras ei näe Windowsin tiedostojärjestelmää eikä rekisteriä. Levy on yksittäinen eristetty levykuva. Isäntäprosessi rajataan Windowsin user-space-hiekkalaatikolla (Job Object, Restricted Token, Mitigation Policies). |
| **Täysi siirrettävyys (Portable)** | Yksi kansio (esim. USB-tikulla tai käyttäjän kotikansiossa), jossa on yksi itsenäinen `isovm.exe` + virtuaalikoneen tiedostot. Ei asennusta. |
| **Säädettävä RAM-määrä** | Käyttäjä voi määrittää haluamansa RAM-määrän (esim. `64 MiB – 8 GiB`, oletus `512 MiB`) joko `vm.toml`-asetustiedostossa tai komentorivillä (`--ram 1G`). Asetus päivittyy automaattisesti vieraan Device Treehen sekä Windowsin Job Object -muistikattoon. |
| **Git-versionhallinta** | Koko projekti hallitaan omassa Git-repositoriossa (`/home/reino/dev/projekti1`), jossa on `.gitignore` käännösartefakteille ja isoille levy-/snapshot-kuville sekä selkeä vaiheittainen commit-historia. |
| **Vierasarkkitehtuuri (Plan A)** | **RISC-V 64-bit (`RV64GC`)**, joka käynnistää aidon, muokkaamattoman Linux-ytimen (esim. Alpine / Buildroot). |
| **Varasuunnitelma (Plan B)** | Yhteinen `VmBackend`-rajapinta mahdollistaa portable **QEMU TCG** -moottorin kytkemisen saman eristys-, tallennus- ja käyttöliittymäkerroksen alle, jos myöhemmin tarvitaan esim. x86_64-yhteensopivuutta. |
| **Ominaisuudet** | Eristetty virtuaalilevy, user-mode NAT-verkko (kytkettävissä on/off), graafinen 2D-näyttö (`virtio-gpu`), live-snapshotit ja myöhemmin JIT-kiihdytys. |

---

## 2. Kokonaisarkkitehtuuri

```mermaid
flowchart TD
    subgraph Host["Windows / Linux User-Space (Ei Admin-oikeuksia)"]
        CLI["isovm.exe (Launcher & UI-prosessi)"]
        UI["vm-ui (winit + softbuffer ikkuna & sarjakonsoli)"]
        SB["vm-sandbox (Job Object, Restricted Token, Mitigation Policies)"]

        subgraph Worker["Eristetty VM-Worker-prosessi"]
            BE["VmBackend-rajapinta"]
            subgraph Core["Plan A: rv64-core (Oma Rust-emulaattori)"]
                CPU["RV64GC CPU (Tulkki -> Block Cache -> Cranelift JIT)"]
                MMU["Sv39 MMU + Softa-TLB"]
                IRQ["CLINT + PLIC"]
            end
            subgraph Dev["vm-devices (VirtIO-MMIO v2 + UART)"]
                UART["UART 16550"]
                VBLK["virtio-blk"]
                VNET["virtio-net"]
                VGPU["virtio-gpu (2D)"]
                VINP["virtio-input (Näppäimistö/Hiiri)"]
                VRNG["virtio-rng"]
            end
            STOR["vm-storage (Sparse CoW -levy & Zstd-snapshotit)"]
            NET["vm-net (smoltcp user-mode NAT/DHCP/DNS + LAN-esto)"]
        end
    end

    CLI --> UI
    CLI --> SB
    SB -->|Käynnistää rajoitettuna| Worker
    BE --> Core
    CPU <--> MMU
    MMU <--> Dev
    IRQ <--> CPU
    VBLK <--> STOR
    VNET <--> NET
    VGPU --> UI
    UI --> VINP
    UART <--> UI
```

### Miksi kaksiprosessimalli (Launcher + VM-Worker)?

Vaikka Rustin muistiturvallisuus vähentää emulaattoribugien riskiä dramaattisesti, **puolustus syvyyssuunnassa (Defense in Depth)** saadaan eriyttämällä:
1. **Launcher / UI-prosessi:** Piirtää Windows-ikkunan, avaa käyttäjän valitseman levykuvan tiedostokahvan ja hallinnoi snapshot-tiedostoja.
2. **VM-Worker-prosessi:** Suorittaa itse vieras-CPU:n ja laite-emuloinnin mahdollisimman matalilla oikeuksilla (**Windows Restricted Token + Low Integrity Level + Job Object**), jolloin se ei kykene lukemaan käyttäjän muita tiedostoja (`Documents`, `Desktop`, selainprofiilit) eikä käynnistämään lapsiprosesseja.

> Vaiheessa 1 (MVP) aloitetaan yksiprosessimallilla nopean kehityksen vuoksi, ja kaksiprosessieristys kytketään päälle vaiheessa 3 osana Windows-hiekkalaatikkoa.

---

## 3. Virtuaalilaitteisto ja muistikartta (QEMU `virt` -yhteensopiva)

Käyttämällä RISC-V:n de facto -standardin (`qemu-virt`) mukaista muistikarttaa ja Device Tree -kuvausta (FDT), **täysin vakio Linux-ydin (`arch/riscv/configs/defconfig`) ja OpenSBI käynnistyvät ilman yhtään mukautettua ydinpaikkausta.**

### Fyysinen osoiteavaruus

| Alkuosoite | Koko | Laite / Alue | Kuvaus |
| :--- | :--- | :--- | :--- |
| `0x0000_1000` | `4 KiB` | **Boot ROM & FDT** | Reset-vektori, joka hyppää `0x8000_0000`:aan ja välittää DTB-osoitteen rekisterissä `a1`. |
| `0x0200_0000` | `64 KiB` | **CLINT** | Core-Local Interruptor (`msip`, `mtimecmp`, `mtime` — ajastinkeskeytykset). |
| `0x0C00_0000` | `64 MiB` | **PLIC** | Platform-Level Interrupt Controller (ulkoiset keskeytykset S/M-tilalle). |
| `0x1000_0000` | `4 KiB` | **UART 16550** | Sarjakonsoli (IRQ 10) boot-logeille ja komentoriville. |
| `0x1000_1000` | `4 KiB` | **VirtIO Slot 0** | `virtio-blk` — eristetty virtuaalilevy (IRQ 1). |
| `0x1000_2000` | `4 KiB` | **VirtIO Slot 1** | `virtio-net` — user-mode virtuaaliverkko (IRQ 2). |
| `0x1000_3000` | `4 KiB` | **VirtIO Slot 2** | `virtio-gpu` — 2D framebuffer-näyttö (IRQ 3). |
| `0x1000_4000` | `4 KiB` | **VirtIO Slot 3** | `virtio-input` — näppäimistö (IRQ 4). |
| `0x1000_5000` | `4 KiB` | **VirtIO Slot 4** | `virtio-input` — absoluuttinen hiiri/osoitin (IRQ 5). |
| `0x1000_6000` | `4 KiB` | **VirtIO Slot 5** | `virtio-rng` — turvallinen entropia isännältä (IRQ 6, estää Linuxin boottiviiveet). |
| `0x8000_0000` | Konfiguroitava (`64 MiB – 8 GiB`, oletus `512 MiB`) | **DRAM** | Vieraan keskusmuisti (`--ram` / `vm.toml`). `0x8000_0000`: OpenSBI (`fw_jump.bin`), `0x8020_0000`: Linux `Image`, lopussa `initramfs` ja dynaaminen DTB. |

---

## 4. Osajärjestelmien yksityiskohtainen suunnittelu

### 4.1 CPU-moottori (`rv64-core`)
- **Käskykanta (`RV64GC`):**
  - `RV64I`: Perus-kokonaislukukäskyt
  - `M`: Kerto- ja jakolaskut
  - `A`: Atomiset operaatiot (`LR.W/D`, `SC.W/D`, `AMO*`) — pakollinen Linuxille
  - `F` / `D`: 32- ja 64-bittiset IEEE-754 liukuluvut
  - `C`: 16-bittiset tiivistetyt käskyt (Compressed — Linuxin user-space ja ydin käyttävät oletuksena)
  - `Zicsr` & `Zifencei`: CSR-rekisterit ja käskyvälimuistin synkronointi
- **Etuoikeustasot:** Machine (`M`), Supervisor (`S`) ja User (`U`), sekä keskeytysten ja poikkeusten delegointi (`medeleg`, `mideleg`).
- **MMU (`Sv39`) & Softa-TLB:**
  - 3-tasoinen sivutaulukäännös (`satp`-rekisteri), 4 KiB / 2 MiB / 1 GiB sivut, `A`/`D`-bittien päivitys ja `SUM`/`MXR`-oikeustarkistukset.
  - Suoraan kuvattu **Softa-TLB** (esim. 2048 merkintää erikseen käskynhaulle, luvulle ja kirjoitukselle), joka tyhjennetään `SFENCE.VMA`-käskyllä. Pelkkä softa-TLB nopeuttaa tulkkia tyypillisesti 5–10×.
- **Suorituskykyportaat:**
  1. **Taso 1 (MVP):** Puhdas tulkki + Softa-TLB (~30–80 MIPS — Linux käynnistyy muutamassa sekunnissa, terminaali toimii ripeästi).
  2. **Taso 2 (Optimointi):** Dekoodattujen peruslohkojen välimuisti (Basic Block IR + `pc`-lohkokeiju, ~100–250 MIPS).
  3. **Taso 3 (JIT):** **Cranelift JIT** kääntää kuumat RV64-lohkot natiiviksi isännän konekoodiksi (~500–2000+ MIPS — sulava graafinen työpöytä).

### 4.2 Eristetty tallennus & Snapshotit (`vm-storage`)
- **Virtuaalilevyformaatti (`.isodisk`):**
  - Sparse Copy-on-Write (CoW) -blokkilevy (64 KiB blokkikoko, L1/L2-osoitustaulukko, otsikon tarkistussumma).
  - Esim. 16 GiB virtuaalilevy vie alussa levyllä vain muutaman kymmenen megatavua.
  - **Snapshot-ketjutus:** Snapshot luo lukitun pohjalevyn (base) päälle kevyen delta-tiedoston millisekunneissa ilman koko levyn kopiointia.
- **Täydelliset Live-snapshotit (`.isosnap`):**
  - Tallentaa pysäytetyn koneen deterministisen tilan (`postcard`/`bincode` + `zstd`-pakkaus):
    - CPU: `x0..x31`, `f0..f31`, `pc`, `privilege`, kaikki CSR:t, `reservation_set`.
    - Järjestelmälaitteet: `CLINT`, `PLIC`, `UART`-puskurit.
    - VirtIO-laitteet: kaikkien jonojen indeksit, feature-bitit, `virtio-gpu`-resurssit.
    - RAM: nollasivut ohitetaan automaattisesti, ei-tyhjät sivut pakataan `zstd`:llä (myöhemmin dirty-page bitmap inkrementaalisia snapshotteja varten).
    - Viittaus vastaavaan CoW-levyversioon.

### 4.3 User-Mode Virtuaaliverkko (`vm-net`) — Ilman Admin-ajureita
- Vieras-Linux saa täysin tavallisen Ethernet-kortin (`virtio-net`), jossa on virtuaalinen aliverkko:
  - Vieraan IP: `10.0.2.15/24` (jaetaan sisäisellä DHCP:llä)
  - Virtuaalireititin (Gateway): `10.0.2.2`
  - DNS-välityspalvelin: `10.0.2.3` (välittää DNS-kyselyt isännän kautta tai konfiguroituun palvelimeen)
- **Toteutus:** Puhtaasti Rustilla **`smoltcp`**-verkkopinon päälle:
  - `virtio-net` syöttää L2 Ethernet -kehykset `smoltcp`:lle.
  - `smoltcp` purkaa TCP/UDP-yhteydet, ja NAT-silta avaa vastaavan tavallisen user-space socketin (`std::net::TcpStream` / `UdpSocket`) Windowsissa.
- **Verkkoeristys ja palomuuri:**
  - Kytkettävissä lennossa päälle/pois (**Air-gap / Offline -tila** oletusoptio).
  - **Sisäinen egress-suodatin:** Estää oletuksena kaiken liikenteen isännän `localhost`- ja lähiverkko-osoitteisiin (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, IPv6 `::1`/`fc00::/7`), jotta vieras ei voi koskea Windowsin paikallisiin palveluihin tai lähiverkon laitteisiin.

### 4.4 Graafinen näyttö ja syöte (`vm-ui`)
- **Vieraspuoli:** `virtio-gpu` (2D-tila, ei vaadi 3D/VirGL-ajuria) + kaksi `virtio-input`-laitetta (näppäimistö + absoluuttikoordinaattihiiri). Linuxin vakiot `virtio_gpu`- ja `virtio_input`-ajurit toimivat suoraan framebufferissa, X11:ssä ja Waylandissa.
- **Isäntäpuoli (Windows & Linux):**
  - `winit` (ikkunointi, näppäimistö- ja hiiritapahtumat) + `softbuffer` (suora 2D-pikselipuskuri ilman DirectX/Vulkan-riippuvuuksia -> maksimaalinen toimintavarmuus kaikilla Windows-koneilla).
  - Lisäksi `--headless`-tila pelkälle sarjakonsolille (CI-testaus, skriptit, palvelinkäyttö).

### 4.5 Windows User-Space -hiekkalaatikko (`vm-sandbox`)
Kaikki seuraavat suojaukset toimivat **ilman järjestelmänvalvojan oikeuksia**:
1. **Job Object** (`CreateJobObjectW` + `SetInformationJobObject`):
   - Kova muistiraja (`JOB_OBJECT_LIMIT_JOB_MEMORY`) estää RAM-vuodon isäntään.
   - `ActiveProcessLimit = 1` estää worker-prosessia käynnistämästä muita prosesseja.
   - `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` takaa, ettei VM jää koskaan kummittelemaan taustalle sulkemisen jälkeen.
   - UI-rajoitukset (`JOB_OBJECT_UILIMIT_READCLIPBOARD`, `WRITECLIPBOARD`, `SYSTEMPARAMETERS`, `EXITWINDOWS`) estävät leikepöydän lukemisen ja Windowsin UI-viestien lähettämisen.
2. **Restricted Token + Low Integrity Level** (`CreateRestrictedToken` + `S-1-16-4096`):
   - Poistaa ylimääräiset oikeudet worker-prosessilta ja rajoittaa pääsyn käyttäjän henkilökohtaisiin kansioihin.
3. **Process Mitigation Policies** (`SetProcessMitigationPolicy`):
   - DEP, ASLR, `ProcessChildProcessPolicy` (ei lapsiprosesseja).
   - `ProcessDynamicCodePolicy` voidaan pitää päällä tulkkitilassa (estää ajonaikaisen koodigeneroinnin/shellcoden kokonaan); kytketään pois vain, kun käyttäjä ottaa JIT-tilan käyttöön.
4. **Linux-kehitysvastine:** `setrlimit` + `seccomp-bpf` + `PR_SET_NO_NEW_PRIVS`, jotta hiekkalaatikon arkkitehtuuri pysyy yhdenmukaisena molemmilla alustoilla.

### 4.6 Asetukset ja säädettävä RAM-määrä (`vm.toml` & CLI)
Käyttäjä voi vapaasti valita, kuinka paljon keskusmuistia virtuaalikoneelle annetaan — joko pysyvästi profiilin `vm.toml`-tiedostossa tai käynnistyskohtaisesti komentorivilipulla (CLI ohittaa `vm.toml`:n arvon):

- **Komentorivi:** `isovm.exe run --ram 512M` (tukee yksiköitä `M` / `MiB` ja `G` / `GiB`, esim. `256M`, `1G`, `4G`).
- **Asetustiedosto (`vm.toml`):**
  ```toml
  [vm]
  name = "default"
  ram_mb = 512           # Sallittu esim. 64..8192 MiB (tarkistetaan käynnistyksessä)
  cpu_mode = "interpreter" # Myöhemmin myös "jit"

  [network]
  enabled = false        # Oletuksena offline; kytkettävissä päälle/pois
  block_lan = true       # Estää pääsyn localhostiin ja lähiverkkoon

  [display]
  headless = false
  width = 1024
  height = 768
  ```
- **Automaattinen synkronointi kolmeen paikkaan:**
  1. **Guest DRAM:** Allokoidaan täsmälleen käyttäjän pyytämä muistikoko (`0x8000_0000 .. 0x8000_0000 + ram_bytes`, tasattu 4 KiB -sivurajaan).
  2. **Dynaaminen Device Tree (FDT):** `/memory@80000000`-solmun koko generoidaan käynnistyksen yhteydessä vastaamaan asetusta, jotta Linux näkee täsmälleen valitun RAM-määrän.
  3. **Windows Job Object -muistikatto:** Hiekkalaatikon kova muistiraja asetetaan automaattisesti kaavalla `ram_bytes + kiinteä overhead` (esim. `+ 128 MiB` emulaattorille, framebufferille ja välimuisteille), jotta VM ei koskaan kuluta enempää muistia kuin käyttäjä on sallinut.
- **Snapshot-yhteensopivuus:** `.isosnap`-tiedoston otsikko tallentaa RAM-koon, joten snapshotin palautus tarkistaa ja sovittaa RAM-puskurin koon automaattisesti.

---

## 5. Windows-tuki, portable-jakelu ja kansiorakenne

### 5.1 Windows-yhteensopivuus ja kääntäminen
- **Tuettu kohdealusta:** **Windows 10 ja Windows 11 (64-bit, `x86_64`)** normaalilla käyttäjätilillä ilman Admin-oikeuksia.
- **Ristiinkääntö Linux-kehityskoneelta:** Varmistettu työkaluketju kääntää projektin suoraan yhdellä komennolla natiiviksi Windows-binääriksi:
  ```bash
  cargo build --target x86_64-pc-windows-gnullvm --release
  ```
- **Nolla ulkoista DLL-riippuvuutta:** Linkitys Zigin kautta käyttää vain Windowsin omia sisäänrakennettuja järjestelmä-DLL:iä (`KERNEL32.dll`, `ntdll.dll`, `api-ms-win-crt-*`, `api-ms-win-core-synch-l1-2-0.dll`) — käyttäjän ei tarvitse asentaa Visual C++ Redistributablea tai MinGW-kirjastoja.
- **Paikallinen savutestaus:** Windows-binääriä voidaan savutestata kehityksen aikana myös Linuxissa Winen avulla ennen oikealla Windows-koneella testaamista.

### 5.2 Portable-kansiorakenne Windowsissa
Windowsissa käyttäjä purkaa yhden ZIP-kansion (tai siirtää kansion USB-tikulle) ja ajaa `isovm.exe`:n. Mitään ei kirjoiteta kansion ulkopuolelle eikä Windowsin rekisteriin.

```text
IsoVM/
├── isovm.exe                 # Yksi staattisesti linkitetty binääri
├── images/
│   ├── fw_jump.bin           # OpenSBI-firmware (RV64)
│   └── linux-rv64-Image      # Kevyt RISC-V Linux-ydin
└── vms/
    └── default/
        ├── vm.toml           # RAM, CPU-tila, verkko on/off, resoluutio
        ├── disk.isodisk      # Eristetty CoW-virtuaalilevy
        └── snapshots/
            ├── clean-boot.isosnap
            └── clean-boot.delta
```

---

## 6. Rust Workspace -rakenne

Projektihakemisto `/home/reino/dev/projekti1` organisoidaan alusta alkaen modulaariseksi Cargo-workspaceksi:

```text
projekti1/
├── .git/                     # Oma Git-repositorio
├── .gitignore                # Jättää pois target/, levykuvat, snapshotit ja isot kernel-imaget
├── Cargo.toml                # Workspace-määrittely
├── ARCHITECTURE.md           # Tämä dokumentti
├── crates/
│   ├── rv64-core/            # RV64GC CPU, dekooderi, CSR, Sv39 MMU, TLB, CLINT, PLIC, Bus
│   ├── vm-devices/           # UART 16550, VirtIO-MMIO, blk, net, gpu, input, rng, FDT-generaattori
│   ├── vm-storage/           # Sparse CoW -levyformaatti + Zstd-pakatut live-snapshotit
│   ├── vm-net/               # smoltcp user-mode NAT/DHCP/DNS + localhost/LAN-palomuuri
│   ├── vm-sandbox/           # Windows Job Object / Restricted Token (+ Linux seccomp/rlimit)
│   ├── vm-ui/                # winit + softbuffer 2D-ikkuna & sarjakonsoli
│   ├── vm-backend/           # Yhteinen VmBackend-trait (Plan A: rv64-core, Plan B: QEMU TCG)
│   └── isovm-cli/            # Pääsovellus (isovm.exe), asetukset (--ram / vm.toml), CLI & laukaisin
└── tests/                    # Integraatiotestit (riscv-tests, Linux-boot-savutesti)
```

### 6.1 Git-repositorio ja versionhallintakäytäntö
- Alustetaan paikallinen Git-repositorio heti Vaiheessa 0 (`git init -b main` kansiossa `/home/reino/dev/projekti1`).
- `.gitignore` pitää repositorion puhtaana ja kevyenä jättämällä ulkopuolelle:
  - Rustin käännöshakemiston (`/target/`)
  - Virtuaalilevyt ja snapshotit (`*.isodisk`, `*.isosnap`, `*.delta`, `vms/`)
  - Ladatut guest-imaget (`images/*.bin`, `images/*Image*`) ja väliaikaistiedostot.
- Jokainen tiekartan vaihe ja toimiva ominaisuuskokonaisuus commitoidaan siisteinä, testattuina kokonaisuuksina (ja halutessa työnnetään myöhemmin etärepositorioon esim. GitHubiin).

---

## 7. Vaiheistettu tiekartta (Roadmap)

### Vaihe 0: Kehitysympäristö, Git-repo ja projektirunko
- ✅ **Valmis:** Rust `1.101.0` (`clippy`, `rustfmt`, `llvm-tools`), Zig `0.17.1` ja ristiinkääntökohteet (`x86_64-pc-windows-gnullvm`, `riscv64gc-unknown-none-elf`) asennettu ja varmistettu.
- Alustetaan **Git-repositorio** (`git init -b main`) ja kattava `.gitignore`.
- Alustetaan Cargo workspace (`crates/*`), `vm.toml`-asetusten luku ja CLI-liput (ml. `--ram`) sekä varmistetaan, että `cargo build` tuottaa sekä Linux-binäärin että yksittäisen Windows `isovm.exe`:n.
- **Valmiuskriteeri (DoD):** Git-repo alustettu alkulohkolla (initial commit), ja `isovm.exe` kääntyy siististi Windowsille ilman varoituksia, lukee `--ram` / `vm.toml` -asetukset ja tulostaa konfiguraation.

### Vaihe 1: MVP — RV64GC-tulkki ja aito Linux-bootti sarjakonsoliin
- `rv64-core`: `RV64IMAFDC` + `Zicsr` + `Zifencei`, M/S/U-tilat, CSR-rekisterit, `Sv39` MMU + Softa-TLB.
- Peruslaitteet: Boot ROM + dynaaminen FDT-generaattori, `CLINT`, `PLIC`, `UART 16550`.
- Validointi virallisella **`riscv-tests`** -testipaketilla (`rv64ui`, `rv64um`, `rv64ua`, `rv64uf`, `rv64ud`, `rv64uc`, `rv64mi`, `rv64si`).
- **Valmiuskriteeri (DoD):** Oikea OpenSBI + Linux-ydin (`Image` + `initramfs`) käynnistyy interaktiiviseen `/bin/sh`-komentokehotteeseen!

### Vaihe 2: Eristetty levy & Live-snapshotit
- VirtIO-MMIO v2 -väylä + `virtio-blk` + `virtio-rng`.
- `vm-storage`: Sparse CoW `.isodisk` -formaatti + deterministinen koko koneen tilan tallennus ja palautus (`.isosnap`).
- Linux boottaa pysyvältä Alpine/Buildroot-juuriosiolta (`root=/dev/vda`).
- **Valmiuskriteeri (DoD):** Linux kirjoittaa tiedoston levylle, koneesta otetaan live-snapshot, muutos kumotaan palauttamalla snapshot ja suoritus jatkuu täsmälleen samasta tilasta.

### Vaihe 3: Graafinen näyttö, syöte & Windows-hiekkalaatikko
- `virtio-gpu` (2D framebuffer) + `virtio-input` (näppäimistö ja hiiri).
- `vm-ui`: `winit` + `softbuffer` -ikkuna + hallintanapit (Snapshot, Palauta, Verkko On/Off, Reset).
- `vm-sandbox`: Windows Job Object, Restricted Token, Mitigation Policies ja kaksiprosessieristys.
- **Valmiuskriteeri (DoD):** Portable `isovm.exe` käynnistyy Windowsissa ilman Admin-oikeuksia, avaa graafisen Linux-ikkunan (esim. kevyt WM/framebuffer-sovellus) ja toimii rajoitetussa hiekkalaatikossa.

### Vaihe 4: User-Mode Virtuaaliverkko (SLIRP/NAT)
- `virtio-net` + `vm-net` (`smoltcp` L2/L3/L4-pino, DHCP, DNS-välitys, TCP/UDP-NAT isännän sockettien yli).
- Egress-palomuuri (estää oletuksena `localhost`- ja LAN-yhteydet) sekä lennossa toimiva on/off-kytkin.
- **Valmiuskriteeri (DoD):** Vieras-Linux saa IP:n DHCP:llä, pystyy ajamaan `apk update` / `curl https://...` ilman admin-oikeuksia Windowsissa, ja yhteys `127.0.0.1`/LAN-osoitteisiin estetään.

### Vaihe 5: Suorituskyky — Block Cache & Cranelift JIT
- Dekoodattujen peruslohkojen välimuisti + suoritusprofiilit.
- **Cranelift JIT** (`cranelift-jit` / `cranelift-codegen`) kuumille RV64-lohkoille, turvallisella fallbackilla tulkkiin poikkeus- ja MMIO-tilanteissa.
- **Valmiuskriteeri (DoD):** Selvä (5–15×) nopeutus CPU-intensiivisissä kuormissa ja sujuva graafinen käyttö, samalla kun kaikki `riscv-tests`- ja snapshot-testit menevät yhä läpi.

---

## 8. Riskit ja Plan B -siirtymäkriteeri

| Riski | Vaikutus | Hallintakeino |
| :--- | :--- | :--- |
| **Linuxin boottaus takkuaa MMU/CSR-yksityiskohdissa** | Hidastaa Vaihetta 1 | Ajetaan viralliset `riscv-tests`-testit ennen Linuxia; käytetään pientä vertailulokia QEMU:n `virt`-koneen kanssa. |
| **Tulkin nopeus ei riitä graafiseen työpöytään** | Tahmea UI Vaiheessa 3 | Softa-TLB + Block Cache heti käyttöön; kevyt framebuffer/X11-ympäristö (esim. Fluxbox/JWM) ennen Vaiheen 5 JIT:iä. |
| **Windows Defender / SmartScreen (allekirjoittamaton `.exe`)** | Varoitus ajettaessa muilla koneilla | Käyttäjä voi ajaa omalla koneellaan ilman adminia; julkaisuun koodiallekirjoitus (myöhemmin). |
| **Tarve ajaa x86_64-ohjelmia tai raskasta työpöytää** | RV64-emulaattori ei riitä | **Plan B:** Toteutetaan `vm-backend`-rajapinnan alle `QemuTcgBackend`, joka pakkaa portable QEMU:n saman `vm-sandbox`-, `vm-storage`- ja `vm-ui`-kerroksen sisään. |

---

## 9. Seuraava askel

Kun tämä suunnitelma näyttää hyvältä, voidaan aloittaa **Vaihe 0 + Vaihe 1**:
1. Alustetaan Git-repositorio (`git init -b main`, `.gitignore`) ja luodaan Cargo workspace (`isovm-cli` + `--ram`/`vm.toml`-asetukset + toimiva Windows `isovm.exe` -käännös).
2. Rakennetaan `rv64-core`:n ensimmäinen ajettava runko (CPU + konfiguroitava RAM-muistiväylä + UART + yksikkötestit).
