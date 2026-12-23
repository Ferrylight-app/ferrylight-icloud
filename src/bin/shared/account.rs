use super::*;
use ferrylight_icloud::client::account::{Edit, Factor};
#[cfg(target_os = "linux")]
fn prompt(factor: Factor) -> Result<String, Error> {
    use std::io::IsTerminal;
    struct Echo(libc::termios);
    impl Drop for Echo {
        fn drop(&mut self) {
            // SAFETY: restore the settings read from this process's stdin.
            unsafe {
                libc::tcsetattr(0, libc::TCSAFLUSH, &self.0);
            }
        }
    }
    let _guard = if std::io::stdin().is_terminal() {
        let mut state = std::mem::MaybeUninit::uninit();
        // SAFETY: tcgetattr initializes state on success, stdin remains open.
        if unsafe { libc::tcgetattr(0, state.as_mut_ptr()) } != 0 {
            return Err(Error::Denied);
        }
        // SAFETY: the previous call succeeded.
        let original = unsafe { state.assume_init() };
        let mut quiet = original;
        quiet.c_lflag &= !(libc::ECHO | libc::ECHONL);
        // SAFETY: quiet contains initialized termios settings for this fd.
        if unsafe { libc::tcsetattr(0, libc::TCSAFLUSH, &quiet) } != 0 {
            return Err(Error::Denied);
        }
        Some(Echo(original))
    } else {
        None
    };
    eprintln!(
        "{}",
        match factor {
            Factor::Password => "Gateway password (never Apple credentials)",
            Factor::OneTimeCode => "Gateway verification code",
        }
    );
    let started = std::time::Instant::now();
    let mut line = Vec::new();
    let mut fd = libc::pollfd {
        fd: 0,
        events: libc::POLLIN,
        revents: 0,
    };
    while !STOP.load(Ordering::Acquire) && started.elapsed() < Duration::from_secs(90) {
        // SAFETY: one writable pollfd and a one-byte buffer, neither retained.
        let ready = unsafe { libc::poll(&mut fd, 1, 100) };
        if ready == 0 {
            continue;
        }
        let mut byte = 0u8;
        if ready < 0 || unsafe { libc::read(0, (&mut byte as *mut u8).cast(), 1) } != 1 {
            break;
        }
        if byte == b'\n' {
            return String::from_utf8(line).map_err(|_| Error::Invalid);
        }
        if line.len() >= 1024 {
            return Err(Error::Limit);
        }
        line.push(byte);
    }
    Err(Error::Cancelled)
}

#[cfg(not(target_os = "linux"))]
fn prompt(_: Factor) -> Result<String, Error> {
    Err(Error::Denied)
}

pub(super) fn account(args: &[String]) -> Result<(), Error> {
    let Some((owner, args)) = args.split_first() else {
        return Err(Error::Invalid);
    };
    let (ca, args) = match args {
        [flag, path, rest @ ..] if flag == "--local-ca" => (Some(PathBuf::from(path)), rest),
        _ => (None, args),
    };
    if let [op, origin, address] = args {
        if op == "login" {
            Client::sign_in(
                owner,
                origin,
                address.parse().map_err(|_| Error::Invalid)?,
                ca,
                Cancellation::observing(&STOP),
                prompt,
            )?;
            return Ok(());
        }
    }
    let mut client = Client::restore(owner, ca, Cancellation::observing(&STOP))?;
    match args {
        [op] if op == "renew" => client.renew()?,
        [op] if op == "quota" => println!("{}", client.quota()?),
        [op, zone] if op == "people" => println!("{}", client.people(zone)?),
        [op] if op == "logout" => client.revoke()?,
        [op] if op == "status" => println!("{}", serde_json::json!(client.libraries()?)),
        [op, zone] if op == "albums" => {
            let catalog = client.read(zone)?;
            let albums = catalog.albums().collect::<Vec<_>>();
            println!("{}", serde_json::json!(albums))
        }
        [op, zone] if op == "snapshot" => {
            let catalog = client.read(zone)?;
            println!(
                "{}",
                serde_json::json!({"token":catalog.token(),"ids":catalog.ids().collect::<Vec<_>>(),"albums":catalog.albums().collect::<Vec<_>>() })
            )
        }
        [op, zone, base, asset, flag] if op == "favorite" => {
            let value = flag.parse::<bool>().map_err(|_| Error::Invalid)?;
            println!("{}", client.favorite(zone, base, asset, value)?)
        }
        [op, zone, base, title] if op == "create" => {
            println!("{}", client.edit_album(zone, base, Edit::Create(title))?)
        }
        [op, zone, base, album, asset] if op == "add" => println!(
            "{}",
            client.edit_album(zone, base, Edit::Add(album, asset))?
        ),
        [op, zone, root, names @ ..] if op == "upload" && (1..=2).contains(&names.len()) => {
            let dir = Directory::open(Path::new(root))?;
            let data = names
                .iter()
                .map(|name| dir.read(name, 16 * 1024 * 1024)?.ok_or(Error::Missing))
                .collect::<Result<Vec<_>, Error>>()?;
            println!(
                "{:?}",
                client.upload(zone, &data.iter().map(Vec::as_slice).collect::<Vec<_>>())?
            );
        }
        _ => return Err(Error::Invalid),
    }
    Ok(())
}
