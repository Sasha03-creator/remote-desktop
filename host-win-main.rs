#[cfg(not(windows))]
fn main() { eprintln!("host-win běží jen na Windows."); std::process::exit(1); }

#[cfg(windows)]
fn main() { if let Err(e) = win::run() { eprintln!("CHYBA: {e}"); std::process::exit(1); } }

#[cfg(windows)]
mod win {
    use jpeg_encoder::{ColorType, Encoder, SamplingFactor};
    use proto::{Msg, Receiver, Sender};
    use std::collections::HashSet;
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering::SeqCst};
    use std::sync::{Arc, Condvar, Mutex, MutexGuard};
    use std::time::{Duration, Instant};
    use windows::core::Interface;
    use windows::Win32::Foundation::*;
    use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_UNKNOWN;
    use windows::Win32::Graphics::Direct3D11::*;
    use windows::Win32::Graphics::Dxgi::Common::*;
    use windows::Win32::Graphics::Dxgi::*;
    use windows::Win32::Graphics::Gdi::*;
    use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
    use windows::Win32::System::Power::*;
    use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows::Win32::System::StationsAndDesktops::*;
    use windows::Win32::System::Threading::*;
    use windows::Win32::UI::HiDpi::*;
    use windows::Win32::UI::Input::KeyboardAndMouse::*;
    use windows::Win32::UI::WindowsAndMessaging::*;

    type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

    /// Mutex, který přežije paniku jiného vlákna.
    fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> { m.lock().unwrap_or_else(|p| p.into_inner()) }

    #[derive(Clone)]
    struct Cfg { port: u16, token: String, fps: u32, quality: u8, max_w: u32, monitor: usize, gdi: bool, sharp: bool, firewall: bool }

    fn parse() -> Res<Cfg> {
        let mut c = Cfg { port: proto::DEFAULT_PORT, token: std::env::var("RD_TOKEN").unwrap_or_default(),
            fps: 30, quality: 75, max_w: 1920, monitor: 0, gdi: false, sharp: false, firewall: true };
        let mut a = std::env::args().skip(1);
        while let Some(k) = a.next() {
            let mut val = || a.next().ok_or_else(|| format!("chybí hodnota pro {k}"));
            match k.as_str() {
                "--port" => c.port = val()?.parse()?,
                "--token" => c.token = val()?,
                "--fps" => c.fps = val()?.parse::<u32>()?.clamp(1, 120),
                "--quality" => c.quality = val()?.parse::<u8>()?.clamp(20, 95),
                "--max-width" => c.max_w = val()?.parse()?,
                "--monitor" => c.monitor = val()?.parse()?,
                "--gdi" => c.gdi = true,
                "--sharp" => c.sharp = true,
                "--no-firewall" => c.firewall = false,
                _ => return Err(format!("neznámý argument {k}\npoužití: host-win [--token T] [--port N] [--fps N] [--quality 20-95] [--max-width PX|0] [--monitor N] [--sharp] [--gdi] [--no-firewall]").into()),
            }
        }
        if c.token.is_empty() {
            c.token = proto::random_token()?;
            println!("Vygenerovaný token (zadej ho do vieweru): {}", c.token);
        }
        if c.token.len() < proto::MIN_TOKEN { return Err("token musí mít alespoň 16 znaků".into()); }
        Ok(c)
    }

    fn is_elevated() -> bool {
        unsafe {
            let mut t = HANDLE::default();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut t).is_err() { return false; }
            let mut e = TOKEN_ELEVATION::default();
            let mut len = 0;
            let ok = GetTokenInformation(t, TokenElevation, Some(&mut e as *mut _ as *mut _),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32, &mut len).is_ok();
            let _ = CloseHandle(t);
            ok && e.TokenIsElevated != 0
        }
    }

    fn input_desktop_ok() -> bool {
        unsafe {
            match OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_READOBJECTS) {
                Ok(d) => { let _ = CloseDesktop(d); true }
                Err(_) => false,
            }
        }
    }

    fn system_checks() -> Res<()> {
        unsafe {
            // Musí být před jakýmkoli dotazem na rozměry, jinak DPI virtualizace.
            if SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2).is_err() {
                eprintln!("VAROVÁNÍ: nelze zapnout per-monitor DPI awareness.");
            }
            let mut sid = 0;
            ProcessIdToSessionId(GetCurrentProcessId(), &mut sid)?;
            if sid == 0 {
                return Err("běžíš v session 0 (služba/SYSTEM). Ta nemá interaktivní plochu, capture ani SendInput nefungují. Spusť host v přihlášené uživatelské session.".into());
            }
            if GetSystemMetrics(SM_REMOTESESSION) != 0 {
                eprintln!("VAROVÁNÍ: RDP session. DXGI obvykle selže a po minimalizaci RDP okna je obraz černý.");
            }
        }
        if !input_desktop_ok() {
            eprintln!("VAROVÁNÍ: vstupní desktop není dostupný (zamčeno / UAC). Odemkni počítač.");
        }
        if !is_elevated() {
            eprintln!("INFO: bez admin práv. Do oken spuštěných jako správce nepůjde posílat vstup (UIPI).");
        }
        Ok(())
    }

    fn firewall(port: u16) {
        let name = format!("name=rd-host-{port}");
        let netsh = |args: &[&str]| std::process::Command::new("netsh").args(args).output()
            .map(|o| o.status.success()).unwrap_or(false);
        if netsh(&["advfirewall", "firewall", "show", "rule", &name]) {
            println!("Firewall: pravidlo pro port {port} existuje.");
            return;
        }
        let lp = format!("localport={port}");
        // profile=any: hotspot bývá veden jako Public. Rozsah omezuje localsubnet.
        let add = ["advfirewall", "firewall", "add", "rule", &name, "dir=in", "action=allow",
            "protocol=TCP", &lp, "remoteip=localsubnet", "profile=any"];
        if is_elevated() && netsh(&add) {
            println!("Firewall: pravidlo přidáno (jen lokální podsíť).");
        } else {
            eprintln!("Firewall: pravidlo chybí. Spusť v ADMIN terminálu:\n  netsh {}", add.join(" "));
        }
    }

    // ---------- capture ----------

    struct Image { w: u32, h: u32, bgra: Vec<u8> }

    #[derive(Clone, Copy)]
    struct Rect { x: i32, y: i32, w: i32, h: i32 }

    struct Dxgi { ctx: ID3D11DeviceContext, dup: IDXGIOutputDuplication, staging: ID3D11Texture2D, w: u32, h: u32, first: bool }

    fn outputs() -> Res<Vec<(IDXGIAdapter1, IDXGIOutput, DXGI_OUTPUT_DESC)>> {
        let mut v = Vec::new();
        unsafe {
            let f: IDXGIFactory1 = CreateDXGIFactory1()?;
            let mut a = 0;
            while let Ok(ad) = f.EnumAdapters1(a) {
                let mut o = 0;
                while let Ok(out) = ad.EnumOutputs(o) {
                    let d = out.GetDesc()?;
                    if d.AttachedToDesktop.as_bool() { v.push((ad.clone(), out, d)); }
                    o += 1;
                }
                a += 1;
            }
        }
        Ok(v)
    }

    fn monitor_rect(index: usize) -> Res<Rect> {
        if let Some((_, _, d)) = outputs()?.get(index) {
            let r = d.DesktopCoordinates;
            return Ok(Rect { x: r.left, y: r.top, w: r.right - r.left, h: r.bottom - r.top });
        }
        if index != 0 { return Err(format!("monitor {index} neexistuje").into()); }
        let (w, h) = unsafe { (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) };
        if w <= 0 || h <= 0 { return Err("žádný aktivní displej (headless?)".into()); }
        Ok(Rect { x: 0, y: 0, w, h })
    }

    impl Dxgi {
        fn new(index: usize) -> Res<Self> {
            let (adapter, output, desc) = outputs()?.into_iter().nth(index).ok_or("žádný DXGI výstup")?;
            if desc.Rotation.0 > DXGI_MODE_ROTATION_IDENTITY.0 {
                return Err("otočený monitor, použiju GDI".into());
            }
            unsafe {
                let (mut dev, mut ctx) = (None, None);
                D3D11CreateDevice(&adapter, D3D_DRIVER_TYPE_UNKNOWN, HMODULE::default(),
                    D3D11_CREATE_DEVICE_BGRA_SUPPORT, None, D3D11_SDK_VERSION,
                    Some(&mut dev), None, Some(&mut ctx))?;
                let dev: ID3D11Device = dev.ok_or("D3D11 device")?;
                let ctx = ctx.ok_or("D3D11 context")?;
                let dup = output.cast::<IDXGIOutput1>()?.DuplicateOutput(&dev)?;
                let r = desc.DesktopCoordinates;
                let (w, h) = ((r.right - r.left) as u32, (r.bottom - r.top) as u32);
                let td = D3D11_TEXTURE2D_DESC {
                    Width: w, Height: h, MipLevels: 1, ArraySize: 1,
                    Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                    SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
                    Usage: D3D11_USAGE_STAGING, BindFlags: 0,
                    CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32, MiscFlags: 0,
                };
                let mut staging = None;
                dev.CreateTexture2D(&td, None, Some(&mut staging))?;
                Ok(Dxgi { ctx, dup, staging: staging.ok_or("staging")?, w, h, first: true })
            }
        }

        /// Ok(None) = na ploše se nic nezměnilo.
        fn grab(&mut self) -> windows::core::Result<Option<Image>> {
            unsafe {
                let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
                let mut res = None;
                if let Err(e) = self.dup.AcquireNextFrame(100, &mut info, &mut res) {
                    return if e.code() == DXGI_ERROR_WAIT_TIMEOUT { Ok(None) } else { Err(e) };
                }
                let out = (|| {
                    // LastPresentTime == 0: pohnul se jen kurzor.
                    if !self.first && info.LastPresentTime == 0 { return Ok(None); }
                    let Some(res) = res else { return Ok(None) };
                    let tex: ID3D11Texture2D = res.cast()?;
                    let mut d = D3D11_TEXTURE2D_DESC::default();
                    tex.GetDesc(&mut d);
                    if d.Width != self.w || d.Height != self.h || d.Format != DXGI_FORMAT_B8G8R8A8_UNORM {
                        return Err(windows::core::Error::from(DXGI_ERROR_ACCESS_LOST));
                    }
                    self.ctx.CopyResource(&self.staging, &tex);
                    let mut m = D3D11_MAPPED_SUBRESOURCE::default();
                    self.ctx.Map(&self.staging, 0, D3D11_MAP_READ, 0, Some(&mut m))?;
                    let row = self.w as usize * 4;
                    let mut bgra = vec![0u8; row * self.h as usize];
                    for (y, dst) in bgra.chunks_exact_mut(row).enumerate() {
                        let src = (m.pData as *const u8).add(y * m.RowPitch as usize);
                        dst.copy_from_slice(std::slice::from_raw_parts(src, row));
                    }
                    self.ctx.Unmap(&self.staging, 0);
                    self.first = false;
                    Ok(Some(Image { w: self.w, h: self.h, bgra }))
                })();
                let _ = self.dup.ReleaseFrame();
                out
            }
        }
    }

    fn gdi_grab(r: Rect) -> Res<Image> {
        unsafe {
            let screen = GetDC(HWND::default());
            if screen.is_invalid() { return Err("GetDC selhalo".into()); }
            let mem = CreateCompatibleDC(screen);
            let mut bi = BITMAPINFO::default();
            bi.bmiHeader = BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: r.w, biHeight: -r.h, biPlanes: 1, biBitCount: 32, ..Default::default()
            };
            let mut bits = std::ptr::null_mut();
            let out: Res<Image> = match CreateDIBSection(screen, &bi, DIB_RGB_COLORS, &mut bits, HANDLE::default(), 0) {
                Ok(bmp) => {
                    let old = SelectObject(mem, bmp);
                    let blt = BitBlt(mem, 0, 0, r.w, r.h, screen, r.x, r.y, SRCCOPY | CAPTUREBLT);
                    let _ = GdiFlush();
                    let img = blt.map(|_| Image {
                        w: r.w as u32, h: r.h as u32,
                        bgra: std::slice::from_raw_parts(bits as *const u8, r.w as usize * r.h as usize * 4).to_vec(),
                    });
                    SelectObject(mem, old);
                    let _ = DeleteObject(bmp);
                    img.map_err(Into::into)
                }
                Err(e) => Err(e.into()),
            };
            let _ = DeleteDC(mem);
            ReleaseDC(HWND::default(), screen);
            out
        }
    }

    /// Jednoslotová fronta: nový snímek přepíše neodeslaný starý.
    #[derive(Default)]
    struct Slot { img: Mutex<Option<Image>>, cv: Condvar }

    fn capture_loop(cfg: Cfg, slot: Arc<Slot>, stop: Arc<AtomicBool>) {
        let period = Duration::from_secs_f64(1.0 / cfg.fps as f64);
        let mut dxgi: Option<Dxgi> = None;
        let mut retry = Instant::now();
        let mut sent_any = false;
        let started = Instant::now();
        let mut last_hash = 0u64;
        let mut warned = Instant::now() - Duration::from_secs(10);
        while !stop.load(SeqCst) {
            let t = Instant::now();
            if !cfg.gdi && dxgi.is_none() && t >= retry {
                match Dxgi::new(cfg.monitor) {
                    Ok(d) => { println!("Capture: DXGI"); dxgi = Some(d); }
                    Err(e) => { eprintln!("DXGI nedostupné ({e}), GDI fallback"); retry = t + Duration::from_secs(3); }
                }
            }
            let mut img = None;
            let mut use_gdi = dxgi.is_none();
            if let Some(d) = dxgi.as_mut() {
                match d.grab() {
                    Ok(i) => img = i,
                    // ACCESS_LOST: UAC, zámek, změna rozlišení, spánek monitoru.
                    Err(e) => { eprintln!("DXGI: {e}; obnovuji"); dxgi = None; retry = t + Duration::from_millis(500); }
                }
                use_gdi = !sent_any && img.is_none() && started.elapsed() > Duration::from_millis(500);
            }
            if use_gdi {
                match monitor_rect(cfg.monitor).and_then(gdi_grab) {
                    Ok(i) => {
                        // GDI neumí hlásit změny; porovnáváme hash celého obrazu.
                        let h = i.bgra.chunks_exact(4).fold(0xcbf29ce484222325u64, |h, p| {
                            (h ^ u32::from_le_bytes([p[0], p[1], p[2], p[3]]) as u64).wrapping_mul(0x100000001b3)
                        });
                        if h != last_hash || !sent_any { last_hash = h; img = Some(i); }
                    }
                    Err(e) if warned.elapsed() > Duration::from_secs(5) => {
                        eprintln!("Capture selhal: {e} (zamčená plocha / session bez displeje?)");
                        warned = Instant::now();
                    }
                    Err(_) => {}
                }
            }
            if let Some(i) = img {
                *lock(&slot.img) = Some(i);
                slot.cv.notify_one();
                sent_any = true;
            }
            std::thread::sleep(period.saturating_sub(t.elapsed()));
        }
    }

    // ---------- encode + send ----------

    /// Area-average zmenšení (čitelnější text než nearest).
    fn downscale(img: Image, max_w: u32) -> Image {
        if max_w == 0 || img.w <= max_w { return img; }
        let (dw, dh) = (max_w, (img.h as u64 * max_w as u64 / img.w as u64).max(1) as u32);
        let mut out = vec![255u8; (dw * dh * 4) as usize];
        let xs: Vec<usize> = (0..=dw).map(|x| (x as u64 * img.w as u64 / dw as u64) as usize).collect();
        for y in 0..dh {
            let y0 = (y as u64 * img.h as u64 / dh as u64) as usize;
            let y1 = (((y + 1) as u64 * img.h as u64 / dh as u64) as usize).max(y0 + 1);
            for x in 0..dw as usize {
                let (x0, x1) = (xs[x], xs[x + 1].max(xs[x] + 1));
                let mut s = [0u32; 3];
                for yy in y0..y1 {
                    let row = yy * img.w as usize * 4;
                    for p in img.bgra[row + x0 * 4..row + x1 * 4].chunks_exact(4) {
                        for c in 0..3 { s[c] += p[c] as u32; }
                    }
                }
                let n = ((y1 - y0) * (x1 - x0)) as u32;
                let o = (y as usize * dw as usize + x) * 4;
                for c in 0..3 { out[o + c] = (s[c] / n) as u8; }
            }
        }
        Image { w: dw, h: dh, bgra: out }
    }

    /// Řízení toku: poslední potvrzený snímek, časy odeslání a vyhlazená latence.
    #[derive(Default)]
    struct Flow { acked: AtomicU32, sent_us: [AtomicU64; 4], lat_ms: AtomicU32 }

    impl Flow {
        fn ack(&self, id: u32) {
            let t = self.sent_us[id as usize % 4].load(SeqCst);
            let ms = (proto::now_us().saturating_sub(t) / 1000).min(1000) as u32;
            self.lat_ms.store((self.lat_ms.load(SeqCst) * 4 + ms) / 5, SeqCst);
            self.acked.store(id, SeqCst);
        }
    }

    fn send_loop(cfg: Cfg, slot: Arc<Slot>, tx: Arc<Mutex<Sender>>, flow: Arc<Flow>, stop: Arc<AtomicBool>) {
        let (mut id, mut q) = (0u32, cfg.quality);
        let (mut frames, mut bytes, mut stat) = (0u32, 0usize, Instant::now());
        while !stop.load(SeqCst) {
            // Max 2 snímky "na cestě": TCP buffery nemůžou nabobtnat a latence neroste.
            if id.wrapping_sub(flow.acked.load(SeqCst)) >= 2 {
                std::thread::sleep(Duration::from_millis(2));
                continue;
            }
            let img = {
                let g = lock(&slot.img);
                let (mut g, _) = slot.cv.wait_timeout(g, Duration::from_millis(100))
                    .unwrap_or_else(|p| p.into_inner());
                g.take()
            };
            let Some(img) = img else { continue };
            let (native_w, native_h) = (img.w, img.h);
            let img = downscale(img, cfg.max_w);
            let (Ok(w), Ok(h)) = (u16::try_from(img.w), u16::try_from(img.h)) else { continue };
            let mut jpeg = Vec::with_capacity(256 * 1024);
            let mut enc = Encoder::new(&mut jpeg, q);
            enc.set_sampling_factor(if cfg.sharp { SamplingFactor::F_1_1 } else { SamplingFactor::F_2_2 });
            if let Err(e) = enc.encode(&img.bgra, w, h, ColorType::Bgra) { eprintln!("JPEG: {e}"); continue; }
            id = id.wrapping_add(1);
            bytes += jpeg.len();
            frames += 1;
            flow.sent_us[id as usize % 4].store(proto::now_us(), SeqCst);
            let r = lock(&tx).send(id, &Msg::Frame { native_w, native_h, jpeg });
            if r.is_err() { break; }
            // Adaptivní kvalita podle latence capture->ack.
            let lat_ms = flow.lat_ms.load(SeqCst);
            if lat_ms > 120 { q = q.saturating_sub(3).max(30.min(cfg.quality)); }
            else if lat_ms < 60 { q = (q + 1).min(cfg.quality); }
            if stat.elapsed() >= Duration::from_secs(2) {
                let s = stat.elapsed().as_secs_f32();
                println!("{:.1} FPS | {:.1} Mbit/s | q={q} | ~{lat_ms} ms", frames as f32 / s, bytes as f32 * 8.0 / s / 1e6);
                (frames, bytes, stat) = (0, 0, Instant::now());
            }
        }
        stop.store(true, SeqCst);
        lock(&tx).shutdown();
    }

    // ---------- vstup ----------

    #[derive(Default)]
    struct Injector { keys: HashSet<(u16, bool)>, buttons: HashSet<u8>, warned: bool }

    impl Injector {
        fn send(&mut self, i: INPUT) {
            let n = unsafe { SendInput(&[i], std::mem::size_of::<INPUT>() as i32) };
            if n == 0 && !self.warned {
                eprintln!("SendInput zablokován: cílové okno má vyšší práva (UIPI) nebo je aktivní UAC/zámek. Zkus host spustit jako správce.");
                self.warned = true;
            }
        }
        fn mouse(&mut self, dx: i32, dy: i32, data: i32, flags: MOUSE_EVENT_FLAGS) {
            self.send(INPUT { r#type: INPUT_MOUSE, Anonymous: INPUT_0 { mi: MOUSEINPUT {
                dx, dy, mouseData: data as u32, dwFlags: flags, time: 0, dwExtraInfo: 0 } } });
        }
        fn key(&mut self, scan: u16, extended: bool, down: bool) {
            let mut f = KEYEVENTF_SCANCODE;
            if extended { f |= KEYEVENTF_EXTENDEDKEY; }
            if !down { f |= KEYEVENTF_KEYUP; }
            if down { self.keys.insert((scan, extended)); } else { self.keys.remove(&(scan, extended)); }
            self.send(INPUT { r#type: INPUT_KEYBOARD, Anonymous: INPUT_0 { ki: KEYBDINPUT {
                wVk: VIRTUAL_KEY(0), wScan: scan, dwFlags: f, time: 0, dwExtraInfo: 0 } } });
        }
        fn button(&mut self, b: u8, down: bool) {
            let f = match (b, down) {
                (0, true) => MOUSEEVENTF_LEFTDOWN, (0, false) => MOUSEEVENTF_LEFTUP,
                (1, true) => MOUSEEVENTF_RIGHTDOWN, (1, false) => MOUSEEVENTF_RIGHTUP,
                (2, true) => MOUSEEVENTF_MIDDLEDOWN, (2, false) => MOUSEEVENTF_MIDDLEUP,
                _ => return,
            };
            if down { self.buttons.insert(b); } else { self.buttons.remove(&b); }
            self.mouse(0, 0, 0, f);
        }
        fn apply(&mut self, m: Msg, r: Rect) {
            match m {
                Msg::MouseMove { x, y } => unsafe {
                    let (vx, vy) = (GetSystemMetrics(SM_XVIRTUALSCREEN), GetSystemMetrics(SM_YVIRTUALSCREEN));
                    let (vw, vh) = (GetSystemMetrics(SM_CXVIRTUALSCREEN), GetSystemMetrics(SM_CYVIRTUALSCREEN));
                    let norm = |p: i32, len: i32| ((p as i64 * 65535 + (len as i64 - 1) / 2) / (len as i64 - 1).max(1)) as i32;
                    let px = r.x + x.clamp(0, r.w - 1) - vx;
                    let py = r.y + y.clamp(0, r.h - 1) - vy;
                    self.mouse(norm(px, vw), norm(py, vh), 0,
                        MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK);
                },
                Msg::MouseButton { button, down } => self.button(button, down),
                Msg::Wheel { dx, dy } => {
                    if dy != 0 { self.mouse(0, 0, dy.clamp(-1200, 1200), MOUSEEVENTF_WHEEL); }
                    if dx != 0 { self.mouse(0, 0, dx.clamp(-1200, 1200), MOUSEEVENTF_HWHEEL); }
                }
                Msg::Key { scan, extended, down } => self.key(scan, extended, down),
                Msg::ReleaseAll => self.release(),
                _ => {}
            }
        }
        fn release(&mut self) {
            for (s, e) in self.keys.clone() { self.key(s, e, false); }
            for b in self.buttons.clone() { self.button(b, false); }
        }
    }

    impl Drop for Injector { fn drop(&mut self) { self.release(); } }

    fn session(cfg: &Cfg, tx: Sender, mut rx: Receiver) -> Res<()> {
        let mut rect = monitor_rect(cfg.monitor)?;
        unsafe { SetThreadExecutionState(ES_CONTINUOUS | ES_DISPLAY_REQUIRED | ES_SYSTEM_REQUIRED) };
        let tx = Arc::new(Mutex::new(tx));
        let slot = Arc::new(Slot::default());
        let stop = Arc::new(AtomicBool::new(false));
        let flow = Arc::new(Flow::default());
        let cap = { let (c, s, st) = (cfg.clone(), slot.clone(), stop.clone()); std::thread::spawn(move || capture_loop(c, s, st)) };
        let snd = { let (c, s, t, a, st) = (cfg.clone(), slot.clone(), tx.clone(), flow.clone(), stop.clone());
            std::thread::spawn(move || send_loop(c, s, t, a, st)) };
        let mut inj = Injector::default();
        let mut refreshed = Instant::now();
        let result = loop {
            if stop.load(SeqCst) { break Ok(()); }
            match rx.recv() {
                Ok((meta, Msg::Ack)) => flow.ack(meta.frame_id),
                Ok((_, Msg::Ping { sent_us })) => {
                    if let Err(e) = lock(&tx).send(0, &Msg::Pong { sent_us }) { break Err(e.into()); }
                }
                Ok((_, m)) => {
                    if refreshed.elapsed() > Duration::from_secs(1) {
                        if let Ok(r) = monitor_rect(cfg.monitor) { rect = r; }
                        refreshed = Instant::now();
                    }
                    inj.apply(m, rect);
                }
                Err(e) => break Err(e.into()),
            }
        };
        stop.store(true, SeqCst);
        lock(&tx).shutdown();
        let _ = cap.join();
        let _ = snd.join();
        unsafe { SetThreadExecutionState(ES_CONTINUOUS) };
        result
    }

    pub fn run() -> Res<()> {
        let cfg = parse()?;
        system_checks()?;
        if cfg.firewall { firewall(cfg.port); }
        let listener = TcpListener::bind(("0.0.0.0", cfg.port))?;
        println!("Naslouchám na portu {}. IP adresu zjistíš přes `ipconfig`.", cfg.port);
        let current: Arc<Mutex<Option<TcpStream>>> = Arc::default();
        let gate = Arc::new(Mutex::new(()));
        let pending = Arc::new(AtomicUsize::new(0));
        for conn in listener.incoming() {
            let s = match conn {
                Ok(s) => s,
                Err(e) => { eprintln!("accept: {e}"); std::thread::sleep(Duration::from_millis(500)); continue; }
            };
            if pending.load(SeqCst) >= 4 { continue; }
            pending.fetch_add(1, SeqCst);
            let (cfg, current, gate, pending) = (cfg.clone(), current.clone(), gate.clone(), pending.clone());
            std::thread::spawn(move || {
                let peer = s.peer_addr().map(|a| a.to_string()).unwrap_or_default();
                let done = Arc::new(AtomicBool::new(false));
                if let (Ok(w), done) = (s.try_clone(), done.clone()) {
                    std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_secs(6));
                        if !done.load(SeqCst) { let _ = w.shutdown(std::net::Shutdown::Both); }
                    });
                }
                let handle = s.try_clone();
                let hs = proto::accept_handshake(s, &cfg.token);
                done.store(true, SeqCst);
                pending.fetch_sub(1, SeqCst);
                match (hs, handle) {
                    (Ok((tx, rx)), Ok(handle)) => {
                        // Nový ověřený klient vytlačí starý (typicky mrtvé spojení po přepnutí Wi-Fi).
                        if let Some(old) = lock(&current).replace(handle) { let _ = old.shutdown(std::net::Shutdown::Both); }
                        let _g = lock(&gate);
                        println!("Připojen {peer}");
                        if let Err(e) = session(&cfg, tx, rx) { println!("Odpojen {peer}: {e}"); }
                    }
                    (Err(e), _) | (_, Err(e)) => {
                        eprintln!("Handshake {peer}: {e}");
                        std::thread::sleep(Duration::from_secs(1));
                    }
                }
            });
        }
        Ok(())
    }
}
