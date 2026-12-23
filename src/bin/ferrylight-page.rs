//! Bounded stdin consumer. No path, URL, account or credential options.
use ferrylight_icloud::{read_page, MAX_PAGE};
use std::io::{self, Read};
use std::process::ExitCode;

fn main() -> ExitCode {
    if std::env::args_os().len() != 1 {
        eprintln!("Expected one JSON page on stdin");
        return ExitCode::from(2);
    }
    let mut input = String::new();
    if io::stdin()
        .take(MAX_PAGE as u64 + 1)
        .read_to_string(&mut input)
        .is_err()
    {
        input.clear();
    }
    let output = read_page(input);
    println!("{output}");
    if output.starts_with(r#"{"error":"#) {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
