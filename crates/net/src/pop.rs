// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! POP3 (RFC 1939 and RFC 2449) client: just enough to sign in, list the unique IDs of the
//! messages the server holds, download them whole and optionally delete them.
//!
//! Only plain `USER`/`PASS` sign-in is used, over TLS (port 995) or after `STLS` (port 110).
//! `UIDL` is required: without stable message IDs a second run can't tell new mail from mail it
//! already brought down. Everything sent to the server goes through [`transport::Stream`], so
//! cancellation, timeouts, certificate checks and password scrubbing work as they do for IMAP.

use std::io::{Read, Write};
use std::sync::atomic::AtomicBool;

use mailcraft_i18n::{Text, said};
use mailcraft_model::{Account, Security};
use mailcraft_proto::ProtoError;

use crate::transport::{self, Patience, Service, Stream};
use crate::NetError;

/// A signed-in POP3 session.
pub(crate) struct PopClient<'a> {
    stream: Stream<'a>,
    /// Bytes the last socket read brought that a line reader hasn't used yet.
    buf: Vec<u8>,
    pos: usize,
    /// Upper-case capability names from the last `CAPA`.
    caps: Vec<String>,
    commands: u32,
}

impl<'a> PopClient<'a> {
    /// Open a connection to the account's POP3 server and sign in with `secret`.
    pub(crate) fn connect(
        account: &Account,
        secret: &str,
        patience: &Patience,
        cancel: Option<&'a AtomicBool>,
    ) -> Result<Self, NetError> {
        let Some(server) = account.incoming.as_ref() else {
            return Err(NetError::Config(said!("the account has no incoming server")));
        };
        let (stream, _) = transport::open_reaching(server, Service::Pop, patience, None, transport::Reach::Any, cancel, true)
            .map_err(|e| e.without(secret))?;
        let mut client = PopClient { stream, buf: Vec::new(), pos: 0, caps: Vec::new(), commands: 0 };
        client.stream.watch(cancel);
        let _greeting = client.status(false).map_err(|e| e.without(secret))?;
        client.read_capa();

        if server.security == Security::StartTls {
            if !client.has("STLS") {
                return Err(NetError::Config(said!("the POP3 server doesn't offer STARTTLS")));
            }
            // Plaintext bytes the server may have sent with the greeting are discarded with the
            // unencrypted stream: nothing is carried over into the TLS session.
            client.buf.clear();
            client.pos = 0;
            client.line("STLS", false).map_err(|e| e.without(secret))?;
            let stream = transport::upgrade(client.stream, &transport::checked_host(server, true)?).map_err(|e| e.without(secret))?;
            client.stream = stream;
            client.stream.watch(cancel);
            client.caps.clear();
            client.read_capa();
        }

        let username = account.username.trim();
        let username = if username.is_empty() { account.email.as_str() } else { username };
        client.line(&format!("USER {username}"), false).map_err(|e| e.without(secret))?;
        client.line(&format!("PASS {secret}"), true).map_err(|e| e.without(secret))?;
        Ok(client)
    }

    /// Whether the server advertised `capability` (case-insensitive).
    pub(crate) fn has(&self, capability: &str) -> bool {
        self.caps.iter().any(|c| c.eq_ignore_ascii_case(capability))
    }

    /// How many commands this session has sent, for the run's timings.
    pub(crate) fn commands(&self) -> u32 {
        self.commands
    }

    /// The server's `UIDL` listing, as `(message number, unique id)` pairs.
    pub(crate) fn uidl(&mut self) -> Result<Vec<(u32, String)>, NetError> {
        if !self.has("UIDL") {
            return Err(NetError::Proto(ProtoError::Protocol(Text::verbatim("the POP3 server doesn't support UIDL"))));
        }
        let lines = self.multiline_lines("UIDL")?;
        let mut out = Vec::with_capacity(lines.len());
        for line in lines {
            let mut parts = line.splitn(3, ' ');
            let num = parts.next().unwrap_or_default().trim();
            let uid = parts.next().unwrap_or_default().trim();
            let num = num.parse::<u32>().map_err(|_| ProtoError::Protocol(Text::verbatim("unexpected UIDL answer")))?;
            if uid.is_empty() || uid.len() > 128 || uid.chars().any(char::is_control) {
                return Err(NetError::Proto(ProtoError::Protocol(Text::verbatim("unexpected UIDL answer"))));
            }
            out.push((num, uid.to_string()));
        }
        Ok(out)
    }

    /// Download message `num` whole (RFC 1939 `RETR`), with dot-unstuffing.
    pub(crate) fn retr(&mut self, num: u32) -> Result<Vec<u8>, NetError> {
        self.multiline(&format!("RETR {num}"))
    }

    /// Mark message `num` for deletion on the server (takes effect at `QUIT`).
    pub(crate) fn dele(&mut self, num: u32) -> Result<(), NetError> {
        self.line(&format!("DELE {num}"), false).map(|_| ())
    }

    /// Say goodbye. Errors are ignored: `QUIT` only commits deletions the server already agreed
    /// to, and nothing is waited for when the run is ending anyway.
    pub(crate) fn quit(&mut self) {
        self.stream.leave();
        let _ = self.line("QUIT", false);
    }

    fn read_capa(&mut self) {
        if let Ok(lines) = self.multiline_lines("CAPA") {
            self.caps = lines
                .into_iter()
                .flat_map(|line| line.split_whitespace().map(|token| token.to_ascii_uppercase()).collect::<Vec<_>>())
                .collect();
        }
    }

    /// One command whose answer is a single status line.
    fn line(&mut self, command: &str, auth: bool) -> Result<String, NetError> {
        self.write_line(command)?;
        self.status(auth)
    }

    /// One command whose answer is a status line followed by dot-terminated lines, unfolded into
    /// the raw bytes the server sent (message data for `RETR`).
    fn multiline(&mut self, command: &str) -> Result<Vec<u8>, NetError> {
        self.write_line(command)?;
        self.status(false)?;
        let mut out = Vec::new();
        loop {
            let line = self.read_line()?;
            if line == "." {
                return Ok(out);
            }
            // RFC 1939 §3: a line beginning with a period has one added by the server.
            let line = line.strip_prefix('.').unwrap_or(&line);
            out.extend_from_slice(line.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
    }

    /// [`PopClient::multiline`] for a listing whose lines are text (`CAPA`, `UIDL`).
    fn multiline_lines(&mut self, command: &str) -> Result<Vec<String>, NetError> {
        let raw = self.multiline(command)?;
        let text = String::from_utf8(raw).map_err(|_| NetError::Proto(ProtoError::Protocol(Text::verbatim("non-UTF-8 POP3 answer"))))?;
        Ok(text.lines().map(str::to_string).collect())
    }

    fn write_line(&mut self, command: &str) -> Result<(), NetError> {
        self.commands = self.commands.saturating_add(1);
        self.stream.write_all(command.as_bytes()).and_then(|()| self.stream.write_all(b"\r\n")).and_then(|()| self.stream.flush())
            .map_err(|e| NetError::Proto(ProtoError::Io(Text::verbatim(e.to_string()))))
    }

    /// Read the single `+OK` / `-ERR` line, turning an authentication refusal into
    /// [`ProtoError::Auth`] so the window knows the password was turned down.
    fn status(&mut self, auth: bool) -> Result<String, NetError> {
        let line = self.read_line()?;
        if let Some(rest) = line.strip_prefix("+OK") {
            return Ok(rest.trim_start().to_string());
        }
        let reason = line.strip_prefix("-ERR").map(str::trim_start).unwrap_or(&line);
        let reason = Text::verbatim(reason.chars().take(300).collect::<String>());
        Err(NetError::Proto(if auth { ProtoError::Auth(reason) } else { ProtoError::Rejected(reason) }))
    }

    /// Read one CRLF-terminated line from the buffered stream.
    fn read_line(&mut self) -> Result<String, NetError> {
        loop {
            if let Some(end) = self.buf[self.pos..].iter().position(|&b| b == b'\n') {
                let end = self.pos + end;
                let mut line = self.buf[self.pos..end].to_vec();
                self.pos = end + 1;
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return String::from_utf8(line).map_err(|_| NetError::Proto(ProtoError::Protocol(Text::verbatim("non-UTF-8 POP3 answer"))));
            }
            // No whole line yet: drop what was used and read more.
            if self.pos > 0 {
                self.buf.drain(..self.pos);
                self.pos = 0;
            }
            let mut chunk = [0u8; 8192];
            let n = self.stream.read(&mut chunk).map_err(|e| {
                if e.to_string() == transport::STOPPED {
                    NetError::Proto(ProtoError::Io(Text::verbatim(transport::STOPPED.to_string())))
                } else {
                    NetError::Proto(ProtoError::Io(Text::verbatim(e.to_string())))
                }
            })?;
            if n == 0 {
                return Err(NetError::Proto(ProtoError::Io(Text::verbatim("the POP3 server closed the connection"))));
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }
}
