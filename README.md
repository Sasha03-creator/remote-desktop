# RemoteView — Sdílení obrazovky, zvuku a dálkové ovládání

Jednoduchá webová aplikace pro sdílení obrazovky (včetně zvuku např. z YouTube) a volitelné dálkové ovládání přes WebRTC (PeerJS).

## 1. Použití v prohlížeči
1. Otevři `index.html` (nebo odkaz na GitHub Pages).
2. Na sdíleném počítači klikni na **Sdílet obrazovku** a případně nech zaškrtnuté **Přenášet zvuk**.
   - *Tip pro YouTube:* v dialogu vyber konkrétní **záložku prohlížeče** (Chrome/Edge) a nech zapnuté **Sdílet zvuk karty**.
3. Pošli vygenerovaný 10znakový kód divákovi.
4. Divák zadá kód a klikne na **Připojit**.

## 2. Skutečné ovládání myši a klávesnice (volitelné)
Samotný prohlížeč nesmí hýbat kurzorem mimo své okno. Pokud chceš, aby divák ovládal celý operační systém:

1. Nainstaluj závislosti:
   ```bash
   pip install -r requirements.txt