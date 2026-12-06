//! Bundle the already-built Linux overlay helper with its CEF runtime.

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::path::Path;

    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() != 2 {
        return Err("usage: guardian-overlay-bundler <output-dir> <helper-binary>".into());
    }

    let output_dir = Path::new(&args[0]);
    let target_dir = Path::new(&args[1]);
    std::fs::create_dir_all(output_dir)?;
    let bundled = cef::build_util::linux::bundle(
        output_dir,
        target_dir,
        "guardian-overlay-helper",
    )?;
    println!("Bundled overlay helper at {}", bundled.display());
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("guardian-overlay-bundler is supported on Linux only");
    std::process::exit(1);
}
