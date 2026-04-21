/// Zero-dependency interactive terminal picker.
///
/// Renders an arrow-key-navigable menu to /dev/tty so it works even when
/// stdout is piped (e.g. memplane undo | less).
///
/// Keys:
///   ↑ / k   — move up
///   ↓ / j   — move down
///   1-9     — jump to item N
///   Enter   — confirm
///   q / Esc / Ctrl-C — cancel
use std::io::{self, BufWriter, Read, Write};
use std::os::unix::io::AsRawFd;

// ─── Termios shim (no libc dep) ──────────────────────────────────────────────

const TCGETS: u64 = 0x5401;
const TCSETS: u64 = 0x5402;

// Linux/aarch64 struct termios layout (POSIX c_cc[NCCS] where NCCS=19)
#[repr(C)]
#[derive(Clone, Copy)]
struct Termios {
    c_iflag: u32,
    c_oflag: u32,
    c_cflag: u32,
    c_lflag: u32,
    c_line:  u8,
    c_cc:    [u8; 19],
    c_ispeed: u32,
    c_ospeed: u32,
}

// POSIX flags we care about
const ICANON: u32 = 0o0000002;
const ECHO:   u32 = 0o0000010;
const ISIG:   u32 = 0o0000001;

extern "C" {
    fn ioctl(fd: i32, request: u64, ...) -> i32;
}

fn tcgetattr(fd: i32) -> io::Result<Termios> {
    let mut t = Termios {
        c_iflag: 0, c_oflag: 0, c_cflag: 0, c_lflag: 0,
        c_line: 0, c_cc: [0; 19], c_ispeed: 0, c_ospeed: 0,
    };
    let rc = unsafe { ioctl(fd, TCGETS, &mut t as *mut Termios) };
    if rc == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(t)
    }
}

fn tcsetattr(fd: i32, t: &Termios) -> io::Result<()> {
    let rc = unsafe { ioctl(fd, TCSETS, t as *const Termios) };
    if rc == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

// ─── Key enum ────────────────────────────────────────────────────────────────

enum Key {
    Up,
    Down,
    Enter,
    Digit(usize),
    Cancel,
    Unknown,
}

fn read_key(tty: &mut std::fs::File) -> io::Result<Key> {
    let mut buf = [0u8; 4];
    let n = tty.read(&mut buf[..1])?;
    if n == 0 {
        return Ok(Key::Cancel);
    }
    Ok(match buf[0] {
        b'\r' | b'\n' => Key::Enter,
        b'q' | 0x1b => {
            // Could be Esc alone or escape sequence (arrows)
            // Try non-blocking read for sequence bytes
            let n2 = {
                // Try to read the escape sequence bytes ([A / [B).
                // If nothing follows within VTIME, it's a plain Esc → cancel.
                tty.read(&mut buf[1..3]).unwrap_or(0)
            };
            if n2 >= 2 && buf[1] == b'[' {
                match buf[2] {
                    b'A' => Key::Up,
                    b'B' => Key::Down,
                    _ => Key::Unknown,
                }
            } else {
                Key::Cancel
            }
        }
        b'k' => Key::Up,
        b'j' => Key::Down,
        0x03 => Key::Cancel, // Ctrl-C
        b'1'..=b'9' => Key::Digit((buf[0] - b'1') as usize),
        _ => Key::Unknown,
    })
}

// ─── Public API ──────────────────────────────────────────────────────────────

/// Show an interactive picker.  Returns the index of the chosen item,
/// or `None` if the user cancelled.
///
/// `items` — display lines (one per option)
/// `header` — printed above the list
pub fn pick(header: &str, items: &[String]) -> io::Result<Option<usize>> {
    if items.is_empty() {
        return Ok(None);
    }
    if items.len() == 1 {
        return Ok(Some(0));
    }

    // Open /dev/tty directly so it works even when stdout is piped
    let mut tty_w = BufWriter::new(
        std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/tty")?,
    );
    let mut tty_r = std::fs::OpenOptions::new()
        .read(true)
        .open("/dev/tty")?;

    let fd = tty_r.as_raw_fd();

    // Save terminal state and enter raw mode
    let original = match tcgetattr(fd) {
        Ok(t) => t,
        Err(_) => {
            // Not a real tty (e.g. in tests) — fall back to no picker
            return Ok(None);
        }
    };

    let mut raw = original;
    raw.c_lflag &= !(ICANON | ECHO | ISIG);
    raw.c_cc[6] = 1;  // VMIN = 1 — block until 1 byte arrives
    raw.c_cc[5] = 1;  // VTIME = 0.1s

    if tcsetattr(fd, &raw).is_err() {
        return Ok(None);
    }

    let mut selected: usize = 0;

    let result = (|| -> io::Result<Option<usize>> {
        // Hide cursor
        write!(tty_w, "\x1b[?25l")?;

        let draw = |tty: &mut BufWriter<std::fs::File>, sel: usize| -> io::Result<()> {
            // Move to start of our block if we've already drawn
            write!(tty, "\x1b[{}A", items.len() + 1)?;

            write!(tty, "\x1b[2K{}\r\n", header)?;
            for (i, item) in items.iter().enumerate() {
                if i == sel {
                    write!(tty, "\x1b[2K\x1b[1;36m  ❯ {}\x1b[0m\r\n", item)?;
                } else {
                    write!(tty, "\x1b[2K    {}\r\n", item)?;
                }
            }
            tty.flush()
        };

        // First draw — just print (no cursor-up yet)
        write!(tty_w, "{}\r\n", header)?;
        for (i, item) in items.iter().enumerate() {
            if i == selected {
                write!(tty_w, "\x1b[1;36m  ❯ {}\x1b[0m\r\n", item)?;
            } else {
                write!(tty_w, "    {}\r\n", item)?;
            }
        }
        tty_w.flush()?;

        loop {
            match read_key(&mut tty_r)? {
                Key::Up => {
                    if selected > 0 {
                        selected -= 1;
                    } else {
                        selected = items.len() - 1;
                    }
                    draw(&mut tty_w, selected)?;
                }
                Key::Down => {
                    selected = (selected + 1) % items.len();
                    draw(&mut tty_w, selected)?;
                }
                Key::Digit(n) if n < items.len() => {
                    selected = n;
                    draw(&mut tty_w, selected)?;
                }
                Key::Enter => break,
                Key::Cancel => {
                    // Restore cursor and return None
                    write!(tty_w, "\x1b[?25h")?;
                    tty_w.flush()?;
                    tcsetattr(fd, &original).ok();
                    return Ok(None);
                }
                Key::Unknown | Key::Digit(_) => {}
            }
        }

        // Show cursor, print a newline
        write!(tty_w, "\x1b[?25h\r\n")?;
        tty_w.flush()?;

        Ok(Some(selected))
    })();

    // Always restore terminal state
    tcsetattr(fd, &original).ok();

    result
}
