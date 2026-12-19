use guardian_agent_linux::ipc;

fn init_sentry() -> Option<sentry::ClientInitGuard> {
    let version = option_env!("GUARDIAN_AGENT_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"));
    if let Some(dsn) = option_env!("SENTRY_DSN") {
        if !dsn.is_empty() {
            let options = sentry::ClientOptions {
                release: Some(version.into()),
                auto_session_tracking: true,
                ..Default::default()
            };
            let guard = sentry::init((dsn, options));
            if guard.is_enabled() {
                return Some(guard);
            }
        }
    }
    None
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--xdg-browser-helper") {
        if let Err(error) =
            guardian_agent_linux::browser_default::run_cli_helper(&args[2..])
        {
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }
    let _sentry_guard = init_sentry();
    if args.get(1).map(String::as_str) == Some("--screenshot-helper") {
        guardian_agent_linux::screenshots::run_capture_helper(args.get(2).map(String::as_str));
        return;
    }
    if args.get(1).map(String::as_str) == Some("--managed-browser") {
        #[cfg(target_os = "linux")]
        {
            ipc::run_managed_browser_launcher(&args[2..]).await;
            return;
        }
        #[cfg(not(target_os = "linux"))]
        {
            eprintln!("--managed-browser is only supported on Linux");
            std::process::exit(1);
        }
    }
    if args.len() >= 2
        && args
            .iter()
            .any(|arg| arg.starts_with("chrome-extension://"))
    {
        ipc::run_native_messaging_proxy().await;
        return;
    }
    if args.iter().any(|arg| arg == "--active-window-helper") {
        #[cfg(target_os = "linux")]
        {
            match kdotool::get_active_window_info() {
                Ok(info) => {
                    print!("{}", info.title);
                }
                Err(error) => {
                    eprintln!("Error: {error}");
                    std::process::exit(1);
                }
            }
            return;
        }
        #[cfg(not(target_os = "linux"))]
        {
            eprintln!("--active-window-helper is only supported on Linux");
            std::process::exit(1);
        }
    }
    guardian_agent_linux::run_agent().await;
}
