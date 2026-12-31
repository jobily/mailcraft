// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! POP3 accounts are accepted and get their own kind (#437).
use super::*;

fn with_incoming(host: &str, port: &str) -> AccountSetup {
    let mut w = AccountSetup::blank(Page::Password);
    w.email = "ada@example.org".into();
    w.incoming = ServerFields { host: host.into(), port: port.into(), ..Default::default() };
    w
}

#[test]
fn a_pop_server_is_allowed_without_a_problem() {
    for (host, port) in [("pop.example.org", "995"), ("POP3.example.org", ""), ("mail.example.org", "110")] {
        let w = with_incoming(host, port);
        assert_eq!(w.settings_problem(true), None, "{host}:{port}");
        assert!(w.account().is_some(), "{host}:{port}");
    }
}

#[test]
fn imap_servers_are_left_alone() {
    for (host, port) in [("imap.example.org", "993"), ("popcorn.example.org", "993"), ("mail.example.org", "143")] {
        assert_eq!(with_incoming(host, port).settings_problem(true), None, "{host}:{port}");
    }
}

#[test]
fn pop3_accounts_get_kind_pop() {
    let mut w = with_incoming("pop.example.org", "995");
    w.outgoing = ServerFields { host: "smtp.example.org".into(), port: "587".into(), security: Security::StartTls };
    w.pop = true;
    let account = w.account().expect("a POP3 account");
    assert_eq!(account.kind, AccountKind::Pop);
    assert!(account.kind.has_server());
    assert!(account.kind.sends_mail());
}

#[test]
fn a_pop_account_may_choose_no_encryption() {
    let mut w = with_incoming("mail.chinasoftinc.com", "110");
    w.incoming.security = Security::None;
    w.outgoing = ServerFields { host: "smtp.chinasoftinc.com".into(), port: "25".into(), security: Security::None };
    w.pop = true;
    assert_eq!(w.settings_problem(true), None);
    let account = w.account().expect("a POP3 account");
    assert_eq!(account.incoming.as_ref().map(|s| s.security), Some(Security::None));
    assert_eq!(account.outgoing.as_ref().map(|s| s.security), Some(Security::None));
}

#[test]
fn a_pop_account_is_added_as_one() {
    let mut w = with_incoming("mail.chinasoftinc.com", "110");
    w.incoming.security = Security::None;
    w.outgoing = ServerFields { host: "smtp.chinasoftinc.com".into(), port: "25".into(), security: Security::None };
    w.pop = true;
    let (command, params) = w.add_command("").expect("a command");
    assert_eq!(command, "account.add");
    assert_eq!(params["kind"], json!("pop3"), "{params}");
    assert_eq!(params["incoming"]["security"], json!("none"), "{params}");
}

#[test]
fn an_imap_account_whose_server_is_pop_becomes_one_when_saved() {
    // An account added before POP3 was known: stored as an IMAP one, with a POP3 server.
    let account = Account {
        email: "huboo01@chinasoftinc.com".into(),
        name: "huboo01@chinasoftinc.com".into(),
        kind: AccountKind::Imap,
        incoming: Some(Server { host: "mail.chinasoftinc.com".into(), port: 110, security: Security::None }),
        outgoing: Some(Server { host: "smtp.chinasoftinc.com".into(), port: 25, security: Security::None }),
        ..Default::default()
    };
    let w = AccountSetup::edit(&account);
    assert!(w.pop, "the POP3 protocol is shown");
    let (command, params) = w.edit_command().expect("a command");
    assert_eq!(command, "account.edit");
    assert_eq!(params["kind"], json!("pop3"), "{params}");
}
