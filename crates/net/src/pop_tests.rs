// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! End-to-end POP3 protocol checks against a tiny loopback server.
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;

use mailcraft_model::{Account, AccountKind, Security, Server};

use crate::pop::PopClient;
use crate::transport::Patience;

fn account(port: u16) -> Account {
    Account {
        kind: AccountKind::Pop,
        username: "ada@example.org".into(),
        incoming: Some(Server { host: "127.0.0.1".into(), port, security: Security::None }),
        ..Default::default()
    }
}

/// A POP3 server on loopback that answers one session; returns its port and a handle to the thread.
fn stand_in(bad_password: bool) -> (u16, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        writeln!(writer, "+OK POP3 ready").unwrap();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap() == 0 {
                break;
            }
            let cmd = line.trim();
            if cmd.eq_ignore_ascii_case("CAPA") {
                write!(writer, "+OK\r\nUIDL\r\nUSER\r\n.\r\n").unwrap();
            } else if cmd.starts_with("USER ") {
                write!(writer, "+OK\r\n").unwrap();
            } else if cmd.starts_with("PASS ") {
                if bad_password {
                    write!(writer, "-ERR [AUTH] bad password\r\n").unwrap();
                } else {
                    write!(writer, "+OK signed in\r\n").unwrap();
                }
            } else if cmd.eq_ignore_ascii_case("UIDL") {
                write!(writer, "+OK\r\n1 uid-one\r\n2 uid-two\r\n.\r\n").unwrap();
            } else if cmd.eq_ignore_ascii_case("RETR 1") {
                write!(writer, "+OK 42 octets\r\nFrom: a@example.org\r\nSubject: Hi\r\n\r\n..dot\r\n.\r\n").unwrap();
            } else if cmd.eq_ignore_ascii_case("DELE 1") {
                write!(writer, "+OK marked\r\n").unwrap();
            } else if cmd.eq_ignore_ascii_case("QUIT") {
                write!(writer, "+OK bye\r\n").unwrap();
                break;
            } else {
                write!(writer, "-ERR unknown command\r\n").unwrap();
            }
        }
    });
    (port, handle)
}

#[test]
fn downloads_messages_by_uidl_and_unstuffs_dots() {
    let (port, server) = stand_in(false);
    let mut client = PopClient::connect(&account(port), "secret", &Patience::default(), None).unwrap();
    assert!(client.has("UIDL"));
    assert_eq!(client.uidl().unwrap(), vec![(1, "uid-one".into()), (2, "uid-two".into())]);
    let raw = String::from_utf8(client.retr(1).unwrap()).unwrap();
    assert!(raw.contains("Subject: Hi\r\n\r\n.dot\r\n"), "{raw:?}");
    client.dele(1).unwrap();
    client.quit();
    server.join().unwrap();
}

#[test]
fn a_refused_password_is_reported_as_an_auth_error() {
    let (port, server) = stand_in(true);
    let err = PopClient::connect(&account(port), "wrong", &Patience::default(), None).err().expect("a refusal");
    assert!(err.is_refused_sign_in(), "{err:?}");
    server.join().unwrap();
}
