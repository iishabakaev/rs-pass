use std::fmt::Write as _;
use std::io;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::Error;

const TIMEOUT: Duration = Duration::from_secs(45);
const RESPONSE_LEN: usize = 20;

pub(super) fn respond(
    slot: u8,
    challenge: &[u8; 16],
) -> Result<Zeroizing<[u8; RESPONSE_LEN]>, Error> {
    let mut hex = String::with_capacity(challenge.len() * 2);
    for byte in challenge {
        write!(&mut hex, "{byte:02x}").map_err(|_| Error::Device)?;
    }
    let slot = if slot == 1 { "1" } else { "2" };
    let mut child = spawn(slot, &hex)?;
    if let Err(error) = wait(&mut child) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    let stdout = child.stdout.take().ok_or(Error::Device)?;
    read_response(stdout)
}

fn spawn(slot: &str, challenge: &str) -> Result<Child, Error> {
    let start = |program: &str| {
        let mut command = Command::new(program);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt as _;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        command
            .args(["otp", "calculate", slot, challenge])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
    };
    let candidates = if cfg!(target_os = "macos") {
        ["ykman", "/opt/homebrew/bin/ykman", "/usr/local/bin/ykman"].as_slice()
    } else {
        ["ykman"].as_slice()
    };
    for program in candidates {
        match start(program) {
            Ok(child) => return Ok(child),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(Error::Device),
        }
    }
    Err(Error::ManagerMissing)
}

fn wait(child: &mut Child) -> Result<(), Error> {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if let Some(status) = child.try_wait().map_err(|_| Error::Device)? {
            return if status.success() {
                Ok(())
            } else {
                Err(Error::Device)
            };
        }
        if Instant::now() >= deadline {
            return Err(Error::Device);
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn read_response(mut stdout: impl io::Read) -> Result<Zeroizing<[u8; RESPONSE_LEN]>, Error> {
    let mut hex = Zeroizing::new([0u8; RESPONSE_LEN * 2]);
    stdout.read_exact(&mut *hex).map_err(|_| Error::Device)?;
    let mut ending = Zeroizing::new([0; 3]);
    let mut len = 0;
    while len < ending.len() {
        let read = stdout.read(&mut ending[len..]).map_err(|_| Error::Device)?;
        if read == 0 {
            break;
        }
        len += read;
    }
    if !matches!(&ending[..len], b"\n" | b"\r\n") {
        return Err(Error::Device);
    }
    let mut response = Zeroizing::new([0u8; RESPONSE_LEN]);
    let (pairs, _) = hex.as_chunks::<2>();
    let nibble = |byte: u8| {
        char::from(byte)
            .to_digit(16)
            .and_then(|n| u8::try_from(n).ok())
            .ok_or(Error::Device)
    };
    for (out, &[high, low]) in response.iter_mut().zip(pairs) {
        *out = (nibble(high)? << 4) | nibble(low)?;
    }
    Ok(response)
}
