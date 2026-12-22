# rd: vzdálená plocha po LAN (Windows host → Mac viewer)

## Build (nativně, doporučeno)
Windows 11: rustup (MSVC toolchain) + Visual Studio Build Tools „Desktop development with C++“.

    cargo build --release -p host-win
    .\target\release\host-win.exe

macOS: `xcode-select --install` + rustup.

    cargo build --release -p viewer-mac
    ./target/release/viewer-mac 192.168.137.1 --token <TOKEN_Z_HOSTA>

Ve workspace vždy používej `-p`; druhá binárka se na cizím OS přeloží jen jako stub.
`cargo test -p proto` běží všude.

## Cross-compile
- Mac → Windows: `cargo install cargo-xwin`, `rustup target add x86_64-pc-windows-msvc`,
  `brew install llvm`, pak `cargo xwin build --release -p host-win --target x86_64-pc-windows-msvc`.
- Windows/Linux → Mac: potřebuje Apple SDK (osxcross / cargo-zigbuild + SDKROOT) a podpis. Nedělej to.

## Volby hosta
`--token T` (nebo env RD_TOKEN, min. 16 znaků), `--port 47800`, `--fps 30`, `--quality 75`,
`--max-width 1920` (0 = nativní), `--monitor 0`, `--sharp` (4:4:4), `--gdi`, `--no-firewall`.

## Firewall (ADMIN terminál)
    netsh advfirewall firewall add rule name=rd-host-47800 dir=in action=allow protocol=TCP localport=47800 remoteip=localsubnet profile=any
Pokud jsi někdy v dialogu Windows Firewallu klikl na Zrušit, smaž vzniklé blokovací pravidlo
pro host-win.exe (wf.msc). Blokování má přednost před povolením.

## Oprávnění na Macu
Viewer potřebuje jen **Místní síť** (macOS 15+, u CLI se přiděluje Terminalu).
Screen Recording, Accessibility a Input Monitoring nepotřebuje, proto na nich neblokuje.
Stav vypíše při startu, `--permissions` vyvolá dialogy (připraveno pro mac host).

## Ladění
- **FPS:** host tiskne každé 2 s FPS, Mbit/s, kvalitu a latenci. Na statické ploše je FPS skoro 0, to je správně.
- **Nízké FPS:** jen `--release`; sniž `--max-width 1600`; CPU enkodér je úzké hrdlo u 1440p/4K.
- **Bitrate / lag na hotspotu:** `--quality 55 --fps 24 --max-width 1280`. Preferuj 5 GHz.
- **RTT** je v titulku okna. Vysoké i bez obrazu = problém Wi-Fi (úsporný režim, izolace klientů).
- **Rozmazaný text:** `--max-width 0 --sharp --quality 85` a větší okno.
- **DPI:** host je per-monitor aware, souřadnice jsou fyzické pixely. Klik mimo = zkontroluj `--monitor`.
- **Černý obraz / capture selhává:** zamčená plocha, UAC, RDP, session 0. Na hybridní grafice zkus
  v Nastavení > Grafika přepnout GPU pro host-win.exe, případně `--gdi`.
- **Vypnutý monitor / headless:** bez aktivního displeje není co snímat. Použij HDMI dummy plug nebo
  virtuální display driver (IDD). Host drží displej vzhůru, jen dokud je někdo připojen.
  Zavřené víko: Ovládací panely > napájení > zavření víka = nic nedělat.

## Známá omezení
- Kurzor hosta není ve snímku, vidíš lokální kurzor Macu (bez tvarů typu I-beam).
- UAC a zamykací obrazovku (secure desktop) nelze vidět ani ovládat; chtělo by to službu.
- Cmd+Tab, Spotlight a další globální zkratky si nechá macOS. Cmd se mapuje na Ctrl (`--cmd-as-win` vypne).
  Pravý Option = AltGr.
- Žádná schránka, zvuk ani přenos souborů.
- TCP: při ztrátách se obraz krátce zasekne. Další krok je QUIC datagramy a H.264 přes Media Foundation.
- Šifrování: ChaCha20-Poly1305, klíče z tokenu. Nemá forward secrecy, slabý token jde lámat z odposlechu.
  Jen pro LAN, port nevystavuj do internetu.
