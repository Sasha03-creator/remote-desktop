#[cfg(not(target_os = "macos"))]
fn main() { eprintln!("viewer-mac běží jen na macOS."); std::process::exit(1); }

#[cfg(target_os = "macos")]
fn main() { if let Err(e) = mac::run() { eprintln!("CHYBA: {e}"); std::process::exit(1); } }

#[cfg(target_os = "macos")]
mod mac {
    use proto::{now_us, Msg};
    use rayon::prelude::*;
    use std::io;
    use std::net::{TcpStream, ToSocketAddrs};
    use std::num::NonZeroU32;
    use std::rc::Rc;
    use std::sync::mpsc::{sync_channel, SyncSender};
    use std::sync::{Arc, Condvar, Mutex, MutexGuard};
    use std::time::{Duration, Instant};
    use winit::application::ApplicationHandler;
    use winit::dpi::{LogicalSize, PhysicalPosition};
    use winit::event::{ElementState, MouseButton, MouseScrollDelta, WindowEvent};
    use winit::event_loop::{ActiveEventLoop, EventLoop, EventLoopProxy};
    use winit::keyboard::{KeyCode, PhysicalKey};
    use winit::platform::macos::EventLoopBuilderExtMacOS;
    use winit::window::{Window, WindowId};

    fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> { m.lock().unwrap_or_else(|p| p.into_inner()) }

    // ---------- oprávnění ----------

    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGPreflightScreenCaptureAccess() -> bool;
        fn CGRequestScreenCaptureAccess() -> bool;
        fn CGPreflightListenEventAccess() -> bool;
        fn CGRequestListenEventAccess() -> bool;
    }
    #[link(name = "ApplicationServices", kind = "framework")]
    extern "C" { fn AXIsProcessTrusted() -> u8; }

    fn open_settings(pane: &str) {
        let url = format!("x-apple.systempreferences:com.apple.preference.security?{pane}");
        let _ = std::process::Command::new("open").arg(url).status();
    }

    /// Viewer tato oprávnění NEPOTŘEBUJE (nesnímá ani neinjektuje na Macu).
    /// Kontroly slouží pro budoucí mac host; `--permissions` vyvolá dialogy.
    fn permissions(request: bool) {
        // SAFETY: funkce bez argumentů ze systémových frameworků (macOS 10.15+).
        let (screen, listen, ax) = unsafe {
            (CGPreflightScreenCaptureAccess(), CGPreflightListenEventAccess(), AXIsProcessTrusted() != 0)
        };
        let s = |b: bool| if b { "povoleno" } else { "NEPOVOLENO" };
        println!("Screen Recording: {} | Input Monitoring: {} | Accessibility: {}", s(screen), s(listen), s(ax));
        if !request { return; }
        if !screen {
            println!("Screen Recording je nutné pro snímání obrazovky (jen mac host).");
            if !unsafe { CGRequestScreenCaptureAccess() } { open_settings("Privacy_ScreenCapture"); }
        }
        if !listen {
            println!("Input Monitoring je nutné pro globální odposlech kláves (event tap).");
            if !unsafe { CGRequestListenEventAccess() } { open_settings("Privacy_ListenEvent"); }
        }
        if !ax {
            println!("Accessibility je nutné pro injekci vstupu (jen mac host).");
            open_settings("Privacy_Accessibility");
        }
        println!("Po povolení restartuj Terminal i aplikaci.");
    }

    fn explain(e: &io::Error) {
        eprintln!("Spojení selhalo: {e}");
        match e.raw_os_error() {
            Some(65) => eprintln!("  'No route to host': na macOS 15+ nejspíš chybí oprávnění Local Network.\n  Nastavení > Soukromí a zabezpečení > Místní síť > povol Terminal (nebo tuto aplikaci).\n  Jinak: jste na stejné síti? Nemá hotspot izolaci klientů?"),
            Some(61) => eprintln!("  Port je zavřený: běží host-win? Sedí --port?"),
            _ if e.kind() == io::ErrorKind::TimedOut => eprintln!("  Timeout: typicky Windows Firewall nebo izolace klientů na Wi-Fi."),
            _ => {}
        }
    }

    // ---------- síť ----------

    struct Picture { w: usize, h: usize, native_w: u32, native_h: u32, px: Vec<u32> }

    #[derive(Default)]
    struct Shared {
        picture: Mutex<Option<Picture>>,
        out: Mutex<Option<(SyncSender<(u32, Msg)>, TcpStream)>>,
        status: Mutex<String>,
    }

    impl Shared {
        fn send(&self, m: Msg) {
            let mut g = lock(&self.out);
            // Plná fronta = mrtvá linka. Shodit socket; host po odpojení uvolní klávesy.
            if let Some((tx, sock)) = g.as_ref() {
                if tx.try_send((0, m)).is_err() {
                    let _ = sock.shutdown(std::net::Shutdown::Both);
                    *g = None;
                }
            }
        }
    }

    /// Jednoslot pro dekodér: zpožděné snímky se přeskočí.
    type Latest = Arc<(Mutex<(Option<(u32, u32, u32, Vec<u8>)>, bool)>, Condvar)>;

    fn decode(jpeg: &[u8]) -> Option<(usize, usize, Vec<u32>)> {
        use zune_jpeg::zune_core::{colorspace::ColorSpace, options::DecoderOptions};
        let opts = DecoderOptions::default().jpeg_set_out_colorspace(ColorSpace::BGRA);
        let mut d = zune_jpeg::JpegDecoder::new_with_options(jpeg, opts);
        let raw = d.decode().ok()?;
        let (w, h) = d.dimensions()?;
        let px = raw.chunks_exact(4).map(|p| u32::from_le_bytes([p[0], p[1], p[2], 0])).collect();
        Some((w, h, px))
    }

    fn connection(addr: &str, token: &str, sh: &Arc<Shared>, ui: &EventLoopProxy<()>) -> io::Result<()> {
        let sa = addr.to_socket_addrs()?.next().ok_or_else(|| io::Error::other("neplatná adresa"))?;
        let stream = TcpStream::connect_timeout(&sa, Duration::from_secs(3))?;
        let sock = stream.try_clone()?;
        let (mut tx, mut rx) = proto::connect_handshake(stream, token)?;
        let (out, queue) = sync_channel::<(u32, Msg)>(512);
        *lock(&sh.out) = Some((out.clone(), sock));

        let writer = std::thread::spawn(move || {
            let mut pending = None;
            let mut pinged = Instant::now();
            loop {
                if pinged.elapsed() >= Duration::from_secs(1) {
                    pinged = Instant::now();
                    if tx.send(0, &Msg::Ping { sent_us: now_us() }).is_err() { break; }
                }
                let item = match pending.take() {
                    Some(i) => i,
                    None => match queue.recv_timeout(Duration::from_millis(200)) {
                        Ok(i) => i,
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(_) => break,
                    },
                };
                let (mut id, mut msg) = item;
                // Sloučit po sobě jdoucí pohyby myši.
                while matches!(msg, Msg::MouseMove { .. }) {
                    match queue.try_recv() {
                        Ok((i, m @ Msg::MouseMove { .. })) => (id, msg) = (i, m),
                        Ok(other) => { pending = Some(other); break; }
                        Err(_) => break,
                    }
                }
                if tx.send(id, &msg).is_err() { break; }
            }
            tx.shutdown();
        });

        let latest: Latest = Arc::default();
        let decoder = {
            let (latest, sh, ui, out) = (latest.clone(), sh.clone(), ui.clone(), out.clone());
            std::thread::spawn(move || loop {
                let (id, native_w, native_h, jpeg) = {
                    let mut g = lock(&latest.0);
                    while g.0.is_none() && !g.1 { g = latest.1.wait(g).unwrap_or_else(|p| p.into_inner()); }
                    match g.0.take() { Some(f) => f, None => break }
                };
                if let Some((w, h, px)) = decode(&jpeg) {
                    *lock(&sh.picture) = Some(Picture { w, h, native_w, native_h, px });
                    let _ = ui.send_event(());
                }
                // Kumulativní ACK až po dekódování = zpětný tlak na hosta.
                let _ = out.try_send((id, Msg::Ack));
            })
        };

        let mut last_id = 0u32;
        let result = loop {
            match rx.recv() {
                Ok((meta, Msg::Frame { native_w, native_h, jpeg })) => {
                    if meta.frame_id <= last_id { continue; }
                    last_id = meta.frame_id;
                    lock(&latest.0).0 = Some((meta.frame_id, native_w, native_h, jpeg));
                    latest.1.notify_one();
                }
                Ok((_, Msg::Pong { sent_us })) => {
                    *lock(&sh.status) = format!("RTT {} ms", now_us().saturating_sub(sent_us) / 1000);
                    let _ = ui.send_event(());
                }
                Ok(_) => {}
                Err(e) => break Err(e),
            }
        };
        *lock(&sh.out) = None;
        lock(&latest.0).1 = true;
        latest.1.notify_one();
        drop(out);
        let _ = decoder.join();
        let _ = writer.join();
        result
    }

    fn network(addr: String, token: String, sh: Arc<Shared>, ui: EventLoopProxy<()>) {
        let mut backoff = Duration::from_millis(250);
        loop {
            *lock(&sh.status) = "připojuji…".into();
            let _ = ui.send_event(());
            let t = Instant::now();
            if let Err(e) = connection(&addr, &token, &sh, &ui) { explain(&e); }
            *lock(&sh.out) = None;
            if t.elapsed() > Duration::from_secs(10) { backoff = Duration::from_millis(250); }
            *lock(&sh.status) = "odpojeno, zkouším znovu".into();
            let _ = ui.send_event(());
            std::thread::sleep(backoff);
            backoff = (backoff * 2).min(Duration::from_secs(3));
        }
    }

    // ---------- klávesnice ----------

    fn scancode(k: KeyCode, cmd_as_ctrl: bool) -> Option<(u16, bool)> {
        use KeyCode::*;
        let n = |s| Some((s, false));
        let e = |s| Some((s, true));
        match k {
            Escape => n(0x01), Digit1 => n(0x02), Digit2 => n(0x03), Digit3 => n(0x04), Digit4 => n(0x05),
            Digit5 => n(0x06), Digit6 => n(0x07), Digit7 => n(0x08), Digit8 => n(0x09), Digit9 => n(0x0A),
            Digit0 => n(0x0B), Minus => n(0x0C), Equal => n(0x0D), Backspace => n(0x0E), Tab => n(0x0F),
            KeyQ => n(0x10), KeyW => n(0x11), KeyE => n(0x12), KeyR => n(0x13), KeyT => n(0x14),
            KeyY => n(0x15), KeyU => n(0x16), KeyI => n(0x17), KeyO => n(0x18), KeyP => n(0x19),
            BracketLeft => n(0x1A), BracketRight => n(0x1B), Enter => n(0x1C), ControlLeft => n(0x1D),
            KeyA => n(0x1E), KeyS => n(0x1F), KeyD => n(0x20), KeyF => n(0x21), KeyG => n(0x22),
            KeyH => n(0x23), KeyJ => n(0x24), KeyK => n(0x25), KeyL => n(0x26), Semicolon => n(0x27),
            Quote => n(0x28), Backquote => n(0x29), ShiftLeft => n(0x2A), Backslash => n(0x2B),
            KeyZ => n(0x2C), KeyX => n(0x2D), KeyC => n(0x2E), KeyV => n(0x2F), KeyB => n(0x30),
            KeyN => n(0x31), KeyM => n(0x32), Comma => n(0x33), Period => n(0x34), Slash => n(0x35),
            ShiftRight => n(0x36), NumpadMultiply => n(0x37), AltLeft => n(0x38), Space => n(0x39),
            CapsLock => n(0x3A), F1 => n(0x3B), F2 => n(0x3C), F3 => n(0x3D), F4 => n(0x3E),
            F5 => n(0x3F), F6 => n(0x40), F7 => n(0x41), F8 => n(0x42), F9 => n(0x43), F10 => n(0x44),
            F11 => n(0x57), F12 => n(0x58), IntlBackslash => n(0x56),
            Numpad7 => n(0x47), Numpad8 => n(0x48), Numpad9 => n(0x49), NumpadSubtract => n(0x4A),
            Numpad4 => n(0x4B), Numpad5 => n(0x4C), Numpad6 => n(0x4D), NumpadAdd => n(0x4E),
            Numpad1 => n(0x4F), Numpad2 => n(0x50), Numpad3 => n(0x51), Numpad0 => n(0x52),
            NumpadDecimal => n(0x53), NumpadEnter => e(0x1C), NumpadDivide => e(0x35),
            ControlRight => e(0x1D), AltRight => e(0x38), // AltGr
            SuperLeft => if cmd_as_ctrl { n(0x1D) } else { e(0x5B) },
            SuperRight => if cmd_as_ctrl { e(0x1D) } else { e(0x5C) },
            Home => e(0x47), ArrowUp => e(0x48), PageUp => e(0x49), ArrowLeft => e(0x4B),
            ArrowRight => e(0x4D), End => e(0x4F), ArrowDown => e(0x50), PageDown => e(0x51),
            Insert => e(0x52), Delete => e(0x53),
            _ => None,
        }
    }

    // ---------- okno ----------

    /// Letterbox: (offset_x, offset_y, šířka, výška) obrazu ve fyzických pixelech okna.
    fn fit(win: (usize, usize), img: (usize, usize)) -> (usize, usize, usize, usize) {
        let s = (win.0 as f64 / img.0 as f64).min(win.1 as f64 / img.1 as f64);
        let (w, h) = (((img.0 as f64 * s) as usize).max(1), ((img.1 as f64 * s) as usize).max(1));
        (win.0.saturating_sub(w) / 2, win.1.saturating_sub(h) / 2, w.min(win.0), h.min(win.1))
    }

    fn mix(a: u32, b: u32, f: u32) -> u32 {
        let rb = ((a & 0xff00ff) * (256 - f) + (b & 0xff00ff) * f) >> 8;
        let g = ((a & 0x00ff00) * (256 - f) + (b & 0x00ff00) * f) >> 8;
        (rb & 0xff00ff) | (g & 0x00ff00)
    }

    fn blit(dst: &mut [u32], win_w: usize, win_h: usize, p: &Picture) {
        let (ox, oy, dw, dh) = fit((win_w, win_h), (p.w, p.h));
        // 8bit zlomkové souřadnice, středy pixelů.
        let coord = |i: usize, out: usize, src: usize| {
            let c = (((2 * i + 1) * src * 128 / out).saturating_sub(128)).min((src - 1) * 256);
            (c >> 8, ((c >> 8) + 1).min(src - 1), (c & 255) as u32)
        };
        let xs: Vec<_> = (0..dw).map(|x| coord(x, dw, p.w)).collect();
        dst.par_chunks_mut(win_w).enumerate().for_each(|(y, row)| {
            row.fill(0);
            if y < oy || y >= oy + dh { return; }
            let (y0, y1, fy) = coord(y - oy, dh, p.h);
            let (a, b) = (&p.px[y0 * p.w..][..p.w], &p.px[y1 * p.w..][..p.w]);
            for (d, &(x0, x1, fx)) in row[ox..ox + dw].iter_mut().zip(&xs) {
                *d = mix(mix(a[x0], a[x1], fx), mix(b[x0], b[x1], fx), fy);
            }
        });
    }

    struct App {
        sh: Arc<Shared>,
        cmd_as_ctrl: bool,
        window: Option<Rc<Window>>,
        surface: Option<softbuffer::Surface<Rc<Window>, Rc<Window>>>,
        picture: Option<Picture>,
        cursor: PhysicalPosition<f64>,
        buttons: u8,
        wheel: (f64, f64),
    }

    impl App {
        /// Viewport -> nativní pixely hosta. Mimo obraz: při tažení ořízne, jinak None.
        fn map(&self) -> Option<(i32, i32)> {
            let (w, p) = (self.window.as_ref()?, self.picture.as_ref()?);
            let size = w.inner_size();
            if size.width == 0 || size.height == 0 { return None; }
            let (ox, oy, dw, dh) = fit((size.width as usize, size.height as usize), (p.w, p.h));
            let nx = (self.cursor.x - ox as f64) / dw as f64;
            let ny = (self.cursor.y - oy as f64) / dh as f64;
            if self.buttons == 0 && (!(0.0..1.0).contains(&nx) || !(0.0..1.0).contains(&ny)) { return None; }
            let px = |n: f64, len: u32| ((n * len as f64) as i32).clamp(0, len as i32 - 1);
            Some((px(nx, p.native_w), px(ny, p.native_h)))
        }

        fn draw(&mut self) {
            let (Some(w), Some(s)) = (&self.window, &mut self.surface) else { return };
            let size = w.inner_size();
            let (Some(nw), Some(nh)) = (NonZeroU32::new(size.width), NonZeroU32::new(size.height)) else { return };
            if s.resize(nw, nh).is_err() { return; }
            let Ok(mut buf) = s.buffer_mut() else { return };
            match &self.picture {
                Some(p) => blit(&mut buf, size.width as usize, size.height as usize, p),
                None => buf.fill(0x202020),
            }
            if let Err(e) = buf.present() { eprintln!("present: {e}"); }
        }
    }

    impl ApplicationHandler<()> for App {
        fn resumed(&mut self, el: &ActiveEventLoop) {
            if self.window.is_some() { return; }
            let attrs = Window::default_attributes().with_title("rd viewer").with_inner_size(LogicalSize::new(1280.0, 720.0));
            let make = || -> Result<_, Box<dyn std::error::Error>> {
                let w = Rc::new(el.create_window(attrs)?);
                let ctx = softbuffer::Context::new(w.clone())?;
                let s = softbuffer::Surface::new(&ctx, w.clone())?;
                Ok((w, s))
            };
            match make() {
                Ok((w, s)) => { self.window = Some(w); self.surface = Some(s); }
                Err(e) => { eprintln!("okno: {e}"); el.exit(); }
            }
        }

        fn user_event(&mut self, _: &ActiveEventLoop, _: ()) {
            if let Some(p) = lock(&self.sh.picture).take() { self.picture = Some(p); }
            if let Some(w) = &self.window {
                w.set_title(&format!("rd viewer | {}", lock(&self.sh.status)));
                w.request_redraw();
            }
        }

        fn window_event(&mut self, el: &ActiveEventLoop, _: WindowId, ev: WindowEvent) {
            match ev {
                WindowEvent::CloseRequested => { self.sh.send(Msg::ReleaseAll); el.exit(); }
                WindowEvent::RedrawRequested => self.draw(),
                WindowEvent::Resized(_) => { if let Some(w) = &self.window { w.request_redraw(); } }
                WindowEvent::Focused(false) => { self.buttons = 0; self.sh.send(Msg::ReleaseAll); }
                WindowEvent::CursorMoved { position, .. } => {
                    self.cursor = position;
                    if let Some((x, y)) = self.map() { self.sh.send(Msg::MouseMove { x, y }); }
                }
                WindowEvent::MouseInput { state, button, .. } => {
                    let b: u8 = match button { MouseButton::Left => 0, MouseButton::Right => 1, MouseButton::Middle => 2, _ => return };
                    let down = state == ElementState::Pressed;
                    let pos = self.map();
                    if down {
                        let Some((x, y)) = pos else { return };
                        self.buttons |= 1 << b;
                        self.sh.send(Msg::MouseMove { x, y });
                    } else {
                        self.buttons &= !(1 << b);
                    }
                    self.sh.send(Msg::MouseButton { button: b, down });
                }
                WindowEvent::MouseWheel { delta, .. } => {
                    let (dx, dy) = match delta {
                        MouseScrollDelta::LineDelta(x, y) => (x as f64 * 120.0, y as f64 * 120.0),
                        MouseScrollDelta::PixelDelta(p) => (p.x * 1.5, p.y * 1.5),
                    };
                    // Trackpad posílá drobné delty: akumulovat zlomky. Horizontální osa je ve Windows opačně.
                    self.wheel.0 -= dx;
                    self.wheel.1 += dy;
                    let (ix, iy) = (self.wheel.0.trunc() as i32, self.wheel.1.trunc() as i32);
                    if ix != 0 || iy != 0 {
                        self.wheel.0 -= ix as f64;
                        self.wheel.1 -= iy as f64;
                        self.sh.send(Msg::Wheel { dx: ix, dy: iy });
                    }
                }
                WindowEvent::KeyboardInput { event, is_synthetic, .. } => {
                    let down = event.state == ElementState::Pressed;
                    if is_synthetic && down { return; }
                    let PhysicalKey::Code(k) = event.physical_key else { return };
                    // macOS hlásí CapsLock jako stav (down = zapnuto), ne jako stisk.
                    if k == KeyCode::CapsLock {
                        self.sh.send(Msg::Key { scan: 0x3A, extended: false, down: true });
                        self.sh.send(Msg::Key { scan: 0x3A, extended: false, down: false });
                    } else if let Some((scan, extended)) = scancode(k, self.cmd_as_ctrl) {
                        self.sh.send(Msg::Key { scan, extended, down });
                    }
                }
                _ => {}
            }
        }
    }

    pub fn run() -> Result<(), Box<dyn std::error::Error>> {
        let (mut addr, mut token) = (String::new(), std::env::var("RD_TOKEN").unwrap_or_default());
        let mut cmd_as_ctrl = true;
        let mut args = std::env::args().skip(1);
        while let Some(a) = args.next() {
            match a.as_str() {
                "--token" => token = args.next().ok_or("chybí token")?,
                "--cmd-as-win" => cmd_as_ctrl = false,
                "--permissions" => { permissions(true); return Ok(()); }
                _ if !a.starts_with('-') => addr = a,
                _ => return Err(format!("neznámý argument {a}").into()),
            }
        }
        if addr.is_empty() || token.len() < proto::MIN_TOKEN {
            return Err("použití: viewer-mac IP[:port] --token TOKEN [--cmd-as-win]\n         viewer-mac --permissions\n(token má min. 16 znaků, lze i přes RD_TOKEN)".into());
        }
        if !addr.contains(':') { addr = format!("{addr}:{}", proto::DEFAULT_PORT); }
        permissions(false);

        // Bez výchozího menu jde Cmd+Q/W/H na hosta. Viewer se zavírá červeným tlačítkem.
        let el = EventLoop::<()>::with_user_event().with_default_menu(false).build()?;
        let sh = Arc::new(Shared::default());
        let (s, ui) = (sh.clone(), el.create_proxy());
        std::thread::spawn(move || network(addr, token, s, ui));
        el.run_app(&mut App { sh, cmd_as_ctrl, window: None, surface: None, picture: None,
            cursor: PhysicalPosition::new(0.0, 0.0), buttons: 0, wheel: (0.0, 0.0) })?;
        Ok(())
    }
}
