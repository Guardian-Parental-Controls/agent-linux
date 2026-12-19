//! Bounded desktop-tool execution inside the disposable screenshot helper.

use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

fn nonblocking(pipe: &impl AsRawFd) -> io::Result<()> {
    // SAFETY: the pipe is owned and remains open for both fcntl calls.
    unsafe {
        let flags = libc::fcntl(pipe.as_raw_fd(), libc::F_GETFL);
        if flags == -1
            || libc::fcntl(pipe.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) == -1
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn drain(pipe: &mut impl Read, bytes: &mut Vec<u8>) -> io::Result<()> {
    let mut buffer = [0; 8192];
    // Bound work per poll so a noisy command cannot defeat the deadline.
    for _ in 0..16 {
        match pipe.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => bytes.extend_from_slice(&buffer[..count]),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

pub(super) fn output(command: &mut Command, limit: Duration) -> io::Result<Output> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");
    let mut out = Vec::new();
    let mut err = Vec::new();
    let result = (|| {
        nonblocking(&stdout)?;
        nonblocking(&stderr)?;
        let deadline = Instant::now() + limit;
        loop {
            drain(&mut stdout, &mut out)?;
            drain(&mut stderr, &mut err)?;
            if let Some(status) = child.try_wait()? {
                // No blocking read_to_end: a descendant may still hold a pipe.
                drain(&mut stdout, &mut out)?;
                drain(&mut stderr, &mut err)?;
                return Ok(Output {
                    status,
                    stdout: out,
                    stderr: err,
                });
            }
            if Instant::now() >= deadline {
                // runuser forwards SIGTERM to its command. Any remaining
                // descendants are also killed with the capture process group.
                // SAFETY: the child has not been reaped, so its PID is still
                // reserved and identifies the command we spawned.
                unsafe {
                    libc::kill(child.id() as i32, libc::SIGTERM);
                }
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Screenshot tool timed out",
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    })();
    if result.is_err() {
        // Give runuser time to forward termination, then always reap it.
        let until = Instant::now() + Duration::from_millis(100);
        while matches!(child.try_wait(), Ok(None)) && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hung_tool_times_out_and_next_tool_still_runs() {
        let start = Instant::now();
        let result = output(
            Command::new("sh").args(["-c", "exec sleep 30"]),
            Duration::from_millis(50),
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(2));
        let next = output(
            Command::new("sh").args(["-c", "printf next"]),
            Duration::from_secs(1),
        )
        .unwrap();
        assert!(next.status.success());
        assert_eq!(next.stdout, b"next");
    }

    #[test]
    fn drains_both_pipes_beyond_pipe_capacity() {
        let result = output(
            Command::new("sh").args([
                "-c",
                "i=0; while [ $i -lt 20000 ]; do printf 12345678; printf abcdefgh >&2; i=$((i+1)); done",
            ]),
            Duration::from_secs(5),
        )
        .unwrap();
        assert!(result.status.success());
        assert_eq!(result.stdout.len(), 160000);
        assert_eq!(result.stderr.len(), 160000);
    }
}
