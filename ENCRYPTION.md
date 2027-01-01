# IsoVM — Salaus, haihtuva tila ja muistisuojaus (Suunnitelma)

> **Tavoite:** Lisätä IsoVM:ään (Hypermachine) valinnainen (**opt-in**) päästä päähän yhteensopiva salaus virtuaalilevyille (`.isodisk`), live-snapshoteille (`.isosnap`) ja lukitulle RAM-muistille, sekä **haihtuva (ephemeral) RAM-only -tila** ja automaattinen **RAM-nollaus (`zeroize`)** kaikissa käyttötiloissa: natiivissa Rust-sovelluksessa (`isovm`), WebAssembly-selaimessa (`isovm.html`) ja Python-käynnistimessä (`isovm.py`).

---

## 1. Valitut suunnittelupäätökset

| Osa-alue | Päätös |
| :--- | :--- |
| **Kattavuus** | Kaikki käyttötilat: natiivi `isovm` (CLI / GUI / Headless), Wasm-selain (`isovm.html`), `isovm.py` (web + `wasmtime` headless/tk), **QEMU x86_64 -profiilit** (Ubuntu/Windows) sekä **`isovm.dll` + PowerShell-käynnistin** Windowsille ilman `.exe`-tiedostoa. |
| **Levy- ja snapshottisalaus** | **Valinnainen (opt-in):** otetaan käyttöön vivulla (`--encrypt` / `vm.toml` / UI-kytkin). Vanhat salaamattomat `.isodisk`-, `.isosnap`- ja `QCOW2`-kuvat toimivat edelleen sellaisenaan. |
| **Muistin (RAM) suojaus** | **Lukitussalaus + swap-esto + `zeroize`:** RAM toimii normaalilla täydellä nopeudella ajon aikana, voidaan lukita/salata muistissa (**Lock-tila**, AES-256-GCM), lukitaan swapilta (`mlock`/`VirtualLock` + `MADV_DONTDUMP`) missä sallittu, ja ylikirjoitetaan nollilla (`zeroize`) aina lukittaessa, resetissä ja suljettaessa. |
| **Salasanan hallinta istunnossa** | Salasana pidetään vain haihtuvassa istuntomuistissa (ei koskaan levyllä, `localStorage`:ssa tai IndexedDB:ssä) ja **nollataan heti lukittaessa tai suljettaessa** — lukituksen avaus kysyy salasanan aina uudelleen. |
| **GUI-lukituksen avaus (`vm-ui`)** | Salasana kirjoitetaan suoraan natiivin GUI-ikkunan lukitusruutuun (näkyy tähtinä `•••••`, vahvistus `Enter`-näppäimellä). |
| **Haihtuva tila (`--ephemeral`)** | **RAM-only + valinnainen read-only pohjalevy:** RV64:ssä kirjoitukset vain RAM-CoW-kerrokseen (ei kirjoituksia levylle/IndexedDB:hen) + automaattinen RAM-nollaus; QEMU x86_64:ssä `-snapshot`-tila (ei kirjoituksia `QCOW2`-pohjalevylle). |
| **HTTP-salaus (`isovm.py --tls`)** | **Valinnainen HTTPS + WSS** Pythonin sisäänrakennetulla `ssl`-moduulilla (0 `pip`-pakettia): automaattisesti luotu paikallinen `127.0.0.1`/`localhost`-sertifikaatti tai käyttäjän oma `--tls-cert` / `--tls-key`. |

---

## 2. Uhkamalli ja rehelliset rajat

### Mitä tämä suojaa
- **Levyn tai USB-tikun varastaminen / jälkikäteinen tutkiminen (data-at-rest):** Salatut `.isodisk`-levyt ja `.isosnap`-snapshotit ovat lukukelvottomia ilman salasanaa (AEAD suojaa myös peukaloinnilta).
- **Jäljet isännän levylle ja swap-tiedostoon:** Haihtuva tila estää pysyvät kirjoitukset (levy, snapshotit, IndexedDB), `mlock`/`VirtualLock` + `MADV_DONTDUMP` vähentävät RAM:n vuotamista swap-tiedostoon ja core dumpeihin, ja `zeroize` poistaa selkokielisen RAM:n ja avaimet muistista lopetettaessa.
- **Tauolla/lukittuna olevan VM:n muistidumpit:** Lock-tilassa vieraan DRAM, CPU-rekisterit ja ruudun pikselit ovat salattuina AES-256-GCM:llä ja selkokieliset puskurit on nollattu.

### Mitä mikään käyttäjätason ohjelma EI voi estää
- **Saastunut isäntä-OS tai aktiivinen keylogger/ruudunkaappaaja ajon aikana:** Kun VM on käynnissä ja auki, isäntäkoneen käyttöjärjestelmä (admin/kernel) tai samaan selaimeen liitetty DevTools voi aina lukea prosessin aktiivista muistia, näyttöä ja näppäinpainalluksia.
- Jos isäntä-OS:ään ei voi luottaa lainkaan, tarvitaan laitteistotasoinen eristys ohi isännän (esim. Live-USB kuten Tails tai Type-1 -hypervisori kuten Qubes OS).

---

## 3. Kryptografinen perusta (`crates/vm-storage/src/crypto.rs`)

Kaikki kryptografia toteutetaan puhtaalla Rustilla ilman C-riippuvuuksia, jotta sama koodi kääntyy identtisesti Linuxille, Windowsille ja `wasm32-unknown-unknown`-kohteelle:

- **Symmetrinen AEAD-salaus:** `aes-gcm` (**AES-256-GCM**, 256-bittinen avain, 96-bittinen nonce, 128-bittinen autentikointitagi).
- **Avaimen johtaminen (KDF):** `argon2` (**Argon2id v19**).
  - Oletusparametrit (OWASP-suositus, toimii nopeasti sekä natiivina ~25 ms että Wasm-selaimessa ~200 ms):
    - `m_cost = 19456` KiB (19 MiB)
    - `t_cost = 2`
    - `p_cost = 1`
    - `salt = 16 tavua` (CSPRNG)
  - KDF-parametrit tallennetaan aina tiedosto-otsikkoon, jotta niitä voidaan myöhemmin kiristää rikkomatta vanhoja tiedostoja.
- **Muistin varma nollaus:** `zeroize` (`Zeroize` + `ZeroizeOnDrop`, volatiilit kirjoitukset + compiler fence, jota kääntäjä ei optimoi pois).
  - `SecretKey([u8; 32])` ja `Zeroizing<String>` salasanalle; custom `Debug`, joka tulostaa vain `"[REDACTED]"`.
- **Entropialähde (CSPRNG) säilyttäen zero-import Wasm C-ABI:n:**
  - **Natiivi (Linux/Windows/macOS):** `getrandom::getrandom()` (OS CSPRNG).
  - **WebAssembly (`wasm32-unknown-unknown`):** `isovm-wasm` säilyttää zero-import C-ABI:n (toimii sekä selaimessa että Python `wasmtime`:ssa). Isäntä syöttää CSPRNG-entropiaa funktiolla `isovm_feed_entropy(ptr, len)` (`crypto.getRandomValues` selaimessa, `secrets.token_bytes` Pythonissa), josta laajennetaan avain- ja nonce-materiaali AES-256-CTR DRBG:llä. **Jos host-entropiaa ei ole syötetty, salaus palauttaa virheen eikä koskaan putoa heikkoon siemeneen.**

---

## 4. Tiedostoformaatit (100 % ristiinyhteensopivat)

Sama binääriformaatti toimii identtisesti natiivissa `isovm`:ssä, selaimen `isovm.html`:ssä ja `isovm.py`:ssä.

### 4.1 Salattu `.isodisk` (Per-blokki AEAD, taaksepäin yhteensopiva)

Hyödynnetään olemassa olevan 4 KiB `.isodisk`-otsikon `flags`-kenttää (`36..40`) ja varattua aluetta (`2092..4092`):

- **`flags` (`36..40`):** `FLAG_ENCRYPTED = 1 << 0` (`0x0000_0001`). Jos bitti on `0`, levy on tavallinen salaamaton `.isodisk`.
- **Otsikon kryptografiametadata (`2092..2184`, 92 tavua, katettu headerin CRC32:lla):**
  - `2092..2096`: `kdf_id: u32 LE` (`1` = Argon2id)
  - `2096..2100`: `m_cost: u32 LE`
  - `2100..2104`: `t_cost: u32 LE`
  - `2104..2108`: `p_cost: u32 LE`
  - `2108..2124`: `salt: [u8; 16]`
  - `2124..2136`: `wrap_nonce: [u8; 12]`
  - `2136..2184`: `wrapped_dek: [u8; 48]` = `AES-256-GCM(KEK, wrap_nonce, DEK[32], aad = header[0..2136])`
- **Datablokit (per-blokki salaus):**
  - Jokainen allokoitu 64 KiB datablokki tallennetaan muodossa `[nonce: 12 B][ciphertext: 65536 B][tag: 16 B]` (`65564` tavua).
  - `AAD = b"ISODISK-BLK\0" || block_idx.to_le_bytes()` (sitoo jokaisen blokin sijaintiinsa — estää blokkien vaihtamisen tai siirtämisen levyllä).
  - Satunnainen I/O pysyy nopeana: vain luettava/kirjoitettava 64 KiB blokki puretaan tai salataan.
  - Salasanan vaihtaminen on myöhemmin nopeaa (riittää kääriä DEK uudelleen otsikossa).
- **Tunnistus:** `CowDisk::is_encrypted_file(path)` ja `CowDisk::is_encrypted_bytes(bytes)` tarkistavat otsikon lipun ennen avaamista.

### 4.2 Salattu `.isosnap` (`ISOENC\0\0` AEAD-kuori)

Koko `.isosnap`-virta (sekä otsikko että Zstd-pakattu tila & RAM) kääritään yhtenäiseen `ISOENC\0\0`-kuoreen, jolloin myös metatiedot (aikaleima, RAM-koko, levyviittaus, ei-nollasivujen määrä) pysyvät piilossa:

| Offset | Koko | Kenttä |
| :--- | :--- | :--- |
| `0..8` | 8 B | `magic` = `*b"ISOENC\0\0"` |
| `8..12` | 4 B | `version` = `1u32` (LE) |
| `12..16` | 4 B | `kdf_id` = `1u32` (Argon2id) |
| `16..20` | 4 B | `m_cost` (`u32` LE) |
| `20..24` | 4 B | `t_cost` (`u32` LE) |
| `24..28` | 4 B | `p_cost` (`u32` LE) |
| `28..44` | 16 B | `salt` |
| `44..56` | 12 B | `nonce` |
| `56..EOF` | N + 16 B | `AES-256-GCM(key, nonce, isosnap_bytes, aad = header[0..56])` |

- Välimuistipuskurit (`isosnap_bytes`, purettu RAM) nollataan `zeroize`:lla välittömästi salauksen/purun jälkeen.
- Magic-tavuista nähdään heti, onko tiedosto salaamaton (`ISOSNAP\0`) vai salattu (`ISOENC\0\0`).

---

## 5. Muistisuojaus, Lukitustila (Lock) ja RAM-nollaus

### 5.1 Swap-lukitus ja core-dump-esto (`crates/rv64-core/src/mem_protect.rs`)
- **Linux / Unix:** `libc::mlock(ptr, len)` (ja `munlock` Dropissa) + Linuxissa `libc::madvise(ptr, len, libc::MADV_DONTDUMP)` estää vieraan RAM:n päätymisen core dumpeihin.
- **Windows:** `VirtualLock(ptr, len)` (ja `VirtualUnlock` Dropissa).
- **Wasm:** turvallinen no-op (palauttaa `false`).
- **Best-effort:** jos käyttöjärjestelmän `RLIMIT_MEMLOCK` tai working-set-raja ei salli koko DRAM:n lukitsemista, VM käynnistyy silti siististi ja kirjaa selkeän ilmoituksen (`is_dram_mlocked()`).

### 5.2 Lukitustila — Lock-mode RAM Encryption (`Rv64Backend`)
Kun käyttäjä lukitsee VM:n (pikanäppäin `Ctrl+Shift+L` GUI:ssa/selaimessa tai `Ctrl+A l` sarjakonsolissa):
1. VM:n suoritus pysähtyy (`step_batch` ei suorita käskyjä lukittuna).
2. Kerätään vieraan DRAM, koko koneen tila (`MachineStateSnapshot`: CPU-rekisterit, CSR:t, laitetilat) sekä framebuffer-pikselit, pakataan/salataan ne muistissa `ISOENC\0\0` AES-256-GCM:llä (`LockedVmState`).
3. **Välittömästi salauksen jälkeen nollataan (`zeroize`)**:
   - koko vieraan DRAM (`bus.dram`),
   - CPU-rekisterit (`x0..x31`, `f0..f31`, `pc`, CSR:t, TLB, block cache),
   - UART-puskurit ja VirtIO-GPU-framebuffer (ruutu tyhjenee lukitusnäkymäksi).
4. **Avaus (`unlock_ram(passphrase)`):**
   - Purkaa ja autentikoi `LockedVmState`:n AES-256-GCM-tagilla.
   - Väärä salasana palauttaa virheen ja pitää VM:n turvallisesti lukittuna.
   - Oikea salasana palauttaa DRAM:n, CPU:n ja näytön, nollaa välipuskurit ja jatkaa suoritusta saumattomasti samasta käskystä.

### 5.3 Automaattinen RAM-nollaus (`Drop` / `zeroize`)
- `SystemBus::drop` nollaa `dram`- ja `boot_rom`-puskurit sekä avaa mahdollisen `mlock`/`VirtualLock`-lukituksen.
- `Cpu::drop` nollaa yleisrekisterit (`x`), liukulukurekisterit (`f`), `pc`:n, CSR:t ja välimuistit.
- `CowDisk::drop` nollaa `dek`-avaimen ja kaikki muistissa olevat blokit (`StorageBackend::Memory`).
- `isovm-wasm`: `isovm_destroy()` ja uusi `isovm_zeroize()` nollaavat backendin lisäksi kaikki staging-, sarja-, framebuffer-, snapshot- ja levypuskurit.

---

## 6. Haihtuva tila (`--ephemeral`)

- **`CowDisk::ephemeral_overlay(backing: CowDisk)`:**
  - Jos käyttäjä antaa olemassa olevan levyn (`--disk` / selaimen levy), pohjalevy avataan **vain luku -tilassa (`read_only = true`)** (tukee sekä salaamattomia että salattuja pohjalevyjä).
  - Kaikki vieraan levynkirjoitukset ohjautuvat pelkästään muistissa olevaan `StorageBackend::Memory`-kerrokseen. Pohjalevyyn ei kosketa lainkaan.
  - Jos pohjalevyä ei ole, luodaan puhdas muistilevy (`CowDisk::in_memory`).
- **Suojakaiteet haihtuvassa tilassa:**
  - Estää levyn automaattisen takaisinkirjoituksen isännän levylle ja selaimen IndexedDB:hen.
  - Estää salaamattoman snapshotin tallennuksen isännän levylle (tai sallii vain muistissa/salattuna eksporttina käyttäjän valinnalla).
  - `isovm.py --ephemeral`: paikallinen palvelin hylkää kaikki levy-/snapshot-kirjoitukset isännän tiedostojärjestelmään ja kytkee selaimen UI:n automaattisesti haihtuvaan tilaan (`window.__ISOVM_EPHEMERAL__ = true`).
  - Suljettaessa, resetissä tai selaimen välilehden sulkeutuessa (`beforeunload`) ajetaan `zeroize` kaikelle vieraan RAM:lle, muistilevylle ja avaimille.

---

## 7. Käyttöliittymät, asetukset ja rajapinnat

### 7.1 `vm.toml` (`[security]`-osio)
```toml
[security]
encrypt = false          # Salaa uudet snapshotit ja levyt (AES-256-GCM + Argon2id)
ephemeral = false        # Haihtuva RAM-only -tila (ei kirjoituksia isännän levylle)
lock_memory = true       # Yritä estää RAM:n swappaus (mlock/VirtualLock + MADV_DONTDUMP)
zeroize_on_exit = true   # Nollaa RAM ja avaimet lopetettaessa (aina päällä Dropissa)
```

### 7.2 Natiivi CLI (`crates/isovm-cli`)
- **`isovm run` -liput:**
  - `--encrypt` — ota salaus käyttöön istunnossa (kysyy salasanan tai lukee `--passphrase-env` / `--passphrase-file`).
  - `--ephemeral` — käynnistä haihtuvassa RAM-only -tilassa (valinnainen `--disk` avataan read-only-pohjalevynä).
  - `--lock-memory` / `--no-lock-memory` — hallitse `mlock`/`VirtualLock`-lukitusta.
  - `--passphrase-env <VAR>` ja `--passphrase-file <PATH>` — salasanan syöttö skripteissä ilman komentoriviparametreja (ei vuoda `ps`-listaukseen).
  - Kaiuton interaktiivinen salasanakysely terminaalissa (Unix `termios` `ECHO` pois / Windows `ENABLE_ECHO_INPUT` pois).
- **Levy- ja snapshottityökalut:**
  - `isovm disk create <polku> --size-gb N --encrypt`
  - `isovm disk encrypt <lähde> <kohde>` / `isovm disk decrypt <lähde> <kohde>` / `isovm disk inspect <polku>`
  - `isovm snapshot inspect <polku>` (tunnistaa salatun `.isosnap`:n ja purkaa salasanalla)
  - `isovm snapshot encrypt <lähde> <kohde>` / `isovm snapshot decrypt <lähde> <kohde>`
- **Pikanäppäimet ajon aikana:**
  - **Natiivi GUI (`vm-ui`) & Selain:** `Ctrl+Shift+L` (tai työkalupalkin **Lock**-nappi) lukitsee/salaa RAM:n, nollaa istuntosalasanan muistista ja näyttää lukitusnäkymän. GUI-ikkunassa salasana kirjoitetaan suoraan lukitusruutuun (`•••••` + `Enter`).
  - **Headless-sarjakonsoli:** `Ctrl+A l` lukitsee/salaa RAM:n, nollaa istuntosalasanan ja avaa kaiuttoman salasanakehotteen lukituksen avaamiseksi.

### 7.2b QEMU x86_64 -profiilit (Ubuntu / Windows `QCOW2`)
- **Haihtuva tila (`--ephemeral`):**
  - Välitetään QEMU:lle `-snapshot`-lippu (`qemu_backend.rs` ja `portable/isovm.py`), jolloin pohjalevyyn (`QCOW2` / `raw`) ei tehdä yhtään kirjoitusta; kaikki levymuutokset menevät väliaikaiseen overlayhin ja häviävät suljettaessa.
  - Kun `ovmf_vars` on käytössä haihtuvassa tilassa, kopioidaan NVRAM väliaikaistiedostoon joka poistetaan suljettaessa, jotta UEFI-muuttujatkaan eivät jää levylle.
- **Valinnainen `QCOW2` LUKS -salaus (`--encrypt`):**
  - Levyn luonti (`qemu-img create -f qcow2 --object secret,id=sec0,file=... -o encrypt.format=luks,encrypt.key-secret=sec0 ...`), jossa salasana välitetään turvallisesti väliaikaisen vain-omistajan-luettavan tiedoston (tai fd:n) kautta eikä koskaan komentoriviparametrina (`ps`-näkyvyyttä estäen), ja väliaikainen avaintiedosto ylikirjoitetaan nollilla + poistetaan heti käynnistyksen jälkeen.
  - Käynnistys QEMU:lla: `-object secret,id=sec0,file=...` + `-drive ...,encrypt.key-secret=sec0`.
  - Automaattinen tunnistus: `qemu-img info --output=json` / QCOW2-otsikon `encrypted`-tarkistus tunnistaa LUKS-salatun `QCOW2`-levyn ja pyytää salasanan tarvittaessa.

### 7.3 WebAssembly C-ABI (`crates/isovm-wasm`)
Uudet zero-import FFI-viennit:
- `isovm_feed_entropy(ptr, len) -> i32`
- `isovm_is_encrypted(ptr, len) -> i32` (`0` = salaamaton, `1` = salattu `.isodisk`, `2` = salattu `.isosnap`)
- `isovm_set_ephemeral(enabled: u32)`
- `isovm_stage_disk_encrypted(ptr, len, pass_ptr, pass_len) -> i32`
- `isovm_stage_disk_ephemeral(ptr, len, pass_ptr, pass_len) -> i32`
- `isovm_export_disk_encrypted(pass_ptr, pass_len) -> i32`
- `isovm_save_snapshot_encrypted(ts_lo, ts_hi, pass_ptr, pass_len) -> i32`
- `isovm_load_snapshot_encrypted(ptr, len, pass_ptr, pass_len) -> i32`
- `isovm_lock_ram(pass_ptr, pass_len) -> i32`
- `isovm_unlock_ram(pass_ptr, pass_len) -> i32`
- `isovm_is_ram_locked() -> u32`
- `isovm_zeroize() -> i32`

### 7.4 Selain (`web/isovm-template.html`) ja Python (`portable/isovm.py`)
- **Selain-UI:**
  - **Salaus (AES-256-GCM)** -kytkin + salasanamodaali (salasanaa ei koskaan tallenneta `localStorage`:en tai IndexedDB:hen).
  - **Haihtuva tila** -kytkin & tilamerkki: ei kirjoita IndexedDB:hen eikä Python-palvelimelle; tyhjentää Wasm- ja JS-puskurit `beforeunload`-tapahtumassa ja resetissä.
  - **Lukitse RAM (`Ctrl+Shift+L`)** -painike: tyhjentää `<canvas>`:n ja terminaalin, salaa RAM:n Wasm-moduulissa ja vaatii salasanan avaamiseen.
  - Automaattinen salatun `.isodisk`/`.isosnap`-tiedoston tunnistus vedä & pudota / lataus -tilanteissa.
- **Python (`portable/isovm.py`):**
  - `--ephemeral`, `--encrypt`, `--passphrase-env`, `--passphrase-file`.
  - **HTTPS + WSS -salaus (`--tls`, `--tls-cert <polku>`, `--tls-key <polku>`):**
    - Käyttää pelkkää Pythonin standardikirjaston `ssl`-moduulia (`ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)`, TLS 1.2+, 0 `pip`-pakettia) ja käärii `ThreadingHTTPServer`-socketin TLS:ään, jolloin kaikki API-, jakokansio-, VNC- ja audio-WebSocket-yhteydet kulkevat salattuina (`https://` ja `wss://`).
    - Jos `--tls` annetaan ilman omia tiedostoja, luo automaattisesti paikallisen itseallekirjoitetun `127.0.0.1` / `localhost` -sertifikaatin (SAN: `IP:127.0.0.1, DNS:localhost`, yksityinen avain `0600`-oikeuksilla) käyttäjän datakansioon (`tls/cert.pem`, `tls/key.pem`) `openssl`:llä tai Windowsin PowerShellillä.
    - Päivittää `Origin`-tarkistuksen sallimaan `https://127.0.0.1:<port>` / `https://localhost:<port>` ja lisää `Secure`-lipun `isovm_token`-evästeeseen TLS-tilassa.
    - Selain (`web/isovm-template.html`) käyttää jo valmiiksi `wss://`-protokollaa aina kun sivu avataan `https://`-osoitteesta.
  - Syöttää `secrets.token_bytes(64)` `wasmtime`-instanssille (`--mode headless` / `--mode tk`) ja kutsuu `isovm_zeroize()` lopetettaessa.

---

## 8. Windows-ajo ilman `.exe`-tiedostoa (`isovm.dll` + PowerShell & `wasmtime`)

Windows vaatii aina jonkin isäntäprosessin, mutta oman `isovm.exe`-tiedoston voi välttää kahdella tavalla — ja molemmat tuetaan:

1. **Python + `wasmtime` (toimii jo nyt):**
   - `python portable/isovm.py --mode tk` (natiivi 2D-ikkuna) tai `--mode headless` (konsoli) ajaa `isovm_wasm.wasm`:n natiivina JIT-konekoodina ilman selainta ja ilman `isovm.exe`:ä — sisältäen kaikki salaus-, haihtuva tila- ja RAM-nollausominaisuudet.
2. **Natiivi `isovm.dll` + PowerShell-käynnistin (`crates/isovm-dll` + `portable/Run-IsoVM.ps1`):**
   - Uusi `cdylib`-crate `crates/isovm-dll`, joka kääntyy Windowsille `isovm.dll`-kirjastoksi (`cargo build --target x86_64-pc-windows-gnullvm --release -p isovm-dll`) ja Linuxille `libisovm.so`:ksi.
   - Vie yksinkertaisen C-ABI -käynnistysfunktion `isovm_run_argv(argc: i32, argv: *const *const u8) -> i32` (ja UTF-8-komentoriviwrapperin `isovm_run_cmdline(cmdline_utf8: *const u8) -> i32`), joka kutsuu suoraan samaa natiivia `isovm-cli`-logiikkaa (Cranelift JIT, `winit`-ikkuna, salaus, haihtuva tila, RAM-lukitus, QEMU-tuki).
   - **PowerShell-käynnistin (`portable/Run-IsoVM.ps1`):** lataa `isovm.dll`:n suoraan Windowsin sisäänrakennetulla PowerShellillä (`Add-Type` P/Invoke, 0 Admin-oikeutta, 0 `.exe`-tiedostoa, 0 Pythonia) ja välittää komentoriviargumentit suoraan eteenpäin (`.\Run-IsoVM.ps1 run --encrypt --ephemeral ...`).
   - *Huom.* Tämä välttää `.exe`-tiedostopäätteen, mutta Windows Defender / yrityksen AppLocker voi silti skannata tai rajoittaa allekirjoittamattomia `.dll`-tiedostoja.

---

## 9. Vaiheistettu toteutus- ja testaussuunnitelma

1. **Vaihe 1 — Kryptografia & tallennus (`crates/vm-storage`):**
   - Lisätään `aes-gcm`, `argon2`, `zeroize` workspaceen.
   - Toteutetaan `crypto.rs` (AES-256-GCM, Argon2id, `ISOENC\0\0`, zero-import Wasm entropy pool).
   - Laajennetaan `CowDisk` (per-blokki salattu `.isodisk`, `ephemeral_overlay`, `Drop`-nollaus) ja `snapshot.rs` (salattu `.isosnap`).
   - **Testit:** roundtrip-salaus/purku, väärä salasana, bittivirheen/peukaloinnin havaitseminen, blokkien vaihdon esto, taaksepäin yhteensopivuus salaamattomien kuvien kanssa, ephemeral overlay ei koske pohjalevyyn.
2. **Vaihe 2 — Muistisuojaus, Lock-tila & QEMU x86_64 (`crates/rv64-core` & `crates/vm-backend`):**
   - Toteutetaan `mem_protect.rs` (`mlock`/`VirtualLock` + `MADV_DONTDUMP`) sekä `Drop`-`zeroize` `SystemBus`:lle ja `Cpu`:lle.
   - Toteutetaan `Rv64Backend::lock_ram` / `unlock_ram` / `is_ram_locked` ja `Rv64Config` (`ephemeral`, `disk_passphrase`, `lock_ram_swap`).
   - Lisätään QEMU x86_64:ään `--ephemeral` (`-snapshot` + haihtuva OVMF NVRAM) ja valinnainen `QCOW2` LUKS -salaus (`qemu-img` + QEMU `secret` -objekti turvallisella ylikirjoitettavalla avaintiedostolla).
   - **Testit:** RAM on täysin nollattu lukituksen aikana, väärä salasana ei avaa, oikea salasana jatkaa RV64-ohjelman suoritusta saumattomasti, `ephemeral` ei muuta pohjalevyä, QEMU-argumenttigenerointi `-snapshot` ja LUKS `secret` -objekteille.
3. **Vaihe 3 — Natiivi CLI & GUI (`crates/isovm-cli` & `crates/vm-ui`):**
   - Refaktoroidaan `isovm-cli`:n päälogiikka kirjastofunktioksi (`lib.rs` + ohut `main.rs`), jotta sekä `isovm`-binääri että `isovm-dll` käyttävät täsmälleen samaa koodia.
   - `[security]`-osio `vm.toml`:iin, uudet CLI-liput ja `disk`/`snapshot` encrypt/decrypt/inspect -alikomennot, kaiuton salasanakysely.
   - `ControlAction::LockRam` + `Ctrl+Shift+L` / Lock-painike + interaktiivinen salasanasyöttö (`•••••` + `Enter`) suoraan `vm-ui`-lukitusruudussa sekä `Ctrl+A l` headless-konsolissa. Istuntosalasana nollataan aina lukittaessa ja suljettaessa.
   - **Testit:** CLI-integraatiotestit, `vm.toml`-parsintatestit, GUI-lukitusruudun yksikkötestit, `cargo test --workspace`.
4. **Vaihe 4 — WebAssembly C-ABI (`crates/isovm-wasm`):**
   - Lisätään uudet zero-import FFI-funktiot, `isovm_feed_entropy`, `isovm_lock_ram`/`unlock_ram`, `isovm_zeroize` ja salattu disk/snapshot roundtrip.
   - **Testit:** Wasm FFI -yksikkötestit + `cargo build --target wasm32-unknown-unknown --release -p isovm-wasm`.
5. **Vaihe 5 — Selain-UI & Python-käynnistin (`web/isovm-template.html`, `portable/isovm.py`):**
   - Lisätään Salaus-, Haihtuva tila- ja Lukitse RAM -toiminnot selaimeen (salasana vain haihtuvassa istuntomuistissa, nollataan lukittaessa/suljettaessa) sekä `--ephemeral`/`--encrypt` Python-palvelimeen (mukaan lukien QEMU x86_64 `-snapshot` / LUKS) ja `wasmtime`-tiloihin.
   - Toteutetaan `--tls` / `--tls-cert` / `--tls-key` (`HTTPS` + `WSS` + automaattinen paikallinen `127.0.0.1`/`localhost`-sertifikaatti + `Secure`-eväste ja `https://` Origin-tuki) `portable/isovm.py`:ssä.
   - Uudelleenpaketoidaan `./scripts/build-non-exe.sh` (`portable/isovm.html`, `dist/isovm-web.html`, `dist/isovm-standalone.py`) ja ajetaan testit (ml. HTTPS/WSS-savutesti).
6. **Vaihe 6 — Windows-ajo ilman `.exe`:ä (`crates/isovm-dll` + `portable/Run-IsoVM.ps1`):**
   - Luodaan `crates/isovm-dll` (`cdylib`), PowerShell-käynnistin `portable/Run-IsoVM.ps1` ja kääntötuki (`x86_64-pc-windows-gnullvm` → `isovm.dll`).
   - **Testit:** Rust-testit C-ABI-kutsulle, ristiinkäännös `isovm.dll`:lle ja `Run-IsoVM.ps1`:n syntaksitarkistus.
