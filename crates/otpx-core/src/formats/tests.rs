use super::*;
use crate::model::{Entry, Kind};
use crate::otp::Algorithm;

fn samples() -> Vec<Entry> {
    let mut a = Entry::new(
        "GitHub",
        "me@example.com",
        crate::b32::decode("JBSWY3DPEHPK3PXP").unwrap(),
    );
    a.tags = vec!["work".into()];
    a.note = "2FA for the org".into();
    let mut b = Entry::new("Bank", "alice", b"12345678901234567890".to_vec());
    b.kind = Kind::Hotp;
    b.counter = 4;
    b.digits = 8;
    b.algorithm = Algorithm::Sha256;
    let mut c = Entry::new("Steam", "gamer", vec![9; 20]);
    c.kind = Kind::Steam;
    c.validate().unwrap();
    let mut d = Entry::new("Odd", "x", vec![7; 10]);
    d.period = 60;
    d.algorithm = Algorithm::Sha512;
    vec![a, b, c, d]
}

/// The fields every format must carry.
fn core_fields(e: &Entry) -> (Kind, String, String, Vec<u8>, Algorithm, u8, u32, u64) {
    let period = if e.kind == Kind::Hotp { 0 } else { e.period };
    let counter = if e.kind == Kind::Hotp { e.counter } else { 0 };
    (
        e.kind,
        e.issuer.clone(),
        e.account.clone(),
        e.secret.clone(),
        e.algorithm,
        e.digits,
        period,
        counter,
    )
}

fn round_trip(fmt: ExportFormat, password: Option<&str>) -> Imported {
    let out = export(&samples(), fmt, password, 1_700_000_000_000).unwrap();
    let back = import(out.as_bytes(), Format::Auto, password).unwrap();
    assert!(back.skipped.is_empty(), "{fmt:?}: {:?}", back.skipped);
    back
}

#[test]
fn every_format_round_trips() {
    for (fmt, pw) in [
        (ExportFormat::Uris, None),
        (ExportFormat::Aegis, None),
        (ExportFormat::Aegis, Some("aegis pass")),
        (ExportFormat::TwoFas, None),
        (ExportFormat::AndOtp, None),
        (ExportFormat::Bitwarden, None),
        (ExportFormat::Csv, None),
    ] {
        let back = round_trip(fmt, pw);
        let want: Vec<_> = samples().iter().map(core_fields).collect();
        let got: Vec<_> = back.entries.iter().map(core_fields).collect();
        assert_eq!(got, want, "{fmt:?}");
    }
}

#[test]
fn awkward_names_round_trip_in_every_format() {
    let names = [
        ("ACME:West", "Zoé"),
        ("ACME", "West:Zoé"),
        ("ACME", "ACME:x"),
        ("", "West:Zoé"),
        ("", "a - b"),
        ("", "alone"),
        ("Only issuer", ""),
        ("a - b", "c - d"),
        ("Say \"hi\", you", "semi;colon, comma"),
        ("100% & co?", "x#y/z=1+1"),
    ];
    let entries: Vec<Entry> = names
        .iter()
        .enumerate()
        .flat_map(|(i, (issuer, account))| {
            let e = Entry::new(issuer, account, vec![u8::try_from(i).unwrap() + 1; 20]);
            let mut steam = e.clone();
            steam.secret[0] = 99;
            steam.kind = Kind::Steam;
            steam.validate().unwrap();
            [e, steam]
        })
        .collect();
    for (_, fmt, _) in ExportFormat::ALL {
        let sent: Vec<&Entry> = match fmt {
            ExportFormat::Paper => continue,
            ExportFormat::Google => entries.iter().filter(|e| e.kind == Kind::Totp).collect(),
            _ => entries.iter().collect(),
        };
        let out = export(&entries, *fmt, None, 0).unwrap();
        let back = import(out.as_bytes(), Format::Auto, None).unwrap();
        assert!(back.skipped.is_empty(), "{fmt:?}: {:?}", back.skipped);
        let name = |e: &Entry| (e.kind, e.issuer.clone(), e.account.clone());
        assert_eq!(
            back.entries.iter().map(name).collect::<Vec<_>>(),
            sent.into_iter().map(name).collect::<Vec<_>>(),
            "{fmt:?}"
        );
    }
    // The CSV of an older version, whose URI has no mark for "no issuer".
    let old = "issuer,account,secret,otpauth\n,West:Zoé,JBSWY3DPEHPK3PXP,otpauth://totp/West%3AZo%C3%A9?secret=JBSWY3DPEHPK3PXP\n";
    let got = import(old.as_bytes(), Format::Auto, None).unwrap();
    assert_eq!(
        (
            got.entries[0].issuer.as_str(),
            got.entries[0].account.as_str()
        ),
        ("", "West:Zoé")
    );
}

#[test]
fn csv_tags_with_commas_round_trip() {
    let mut e = samples().remove(0);
    for tags in [vec!["a, b"], vec!["a, b", "c"], vec!["a", "b"], vec!["a"]] {
        e.tags = tags.iter().map(|t| (*t).to_owned()).collect();
        let out = export(std::slice::from_ref(&e), ExportFormat::Csv, None, 0).unwrap();
        let back = import(out.as_bytes(), Format::Auto, None).unwrap();
        assert_eq!(back.entries[0].tags, tags);
    }
    let other = "name,secret,tags\nA,JBSWY3DPEHPK3PXP,\"work, home\"\n";
    let back = import(other.as_bytes(), Format::Auto, None).unwrap();
    assert_eq!(back.entries[0].tags, ["work", "home"]);
}

#[test]
fn csv_types_are_never_guessed() {
    let csv = "issuer,account,secret,type,counter\n\
        A,a,JBSWY3DPEHPK3PXP,htop,11\n\
        B,b,JBSWY3DPEHPK3PXP,,11\n\
        C,c,JBSWY3DPEHPK3PXP,HOTP,11\n\
        D,d,JBSWY3DPEHPK3PXP,Totp,0\n\
        E,e,JBSWY3DPEHPK3PXP,,\n\
        F,f,JBSWY3DPEHPK3PXP,login,\n\
        G,g,JBSWY3DPEHPK3PXP,steam,\n\
        H,h,JBSWY3DPEHPK3PXP,GEZDGNBVGY3TQOJQ,\n";
    let got = import(csv.as_bytes(), Format::Csv, None).unwrap();
    assert_eq!(got.skipped.len(), 3, "{:?}", got.skipped);
    assert!(got.skipped[0].contains("line 2") && got.skipped[0].contains("htop"));
    assert!(got.skipped[1].contains("line 3") && got.skipped[1].contains("counter"));
    // A secret in the wrong column is not shown.
    assert!(!got.skipped[2].contains("GEZDGNBV"), "{:?}", got.skipped);
    let kinds: Vec<_> = got.entries.iter().map(|e| (e.kind, e.counter)).collect();
    assert_eq!(
        kinds,
        [
            (Kind::Hotp, 11),
            (Kind::Totp, 0),
            (Kind::Totp, 0),
            (Kind::Totp, 0),
            (Kind::Steam, 0)
        ]
    );
}

#[test]
fn json_backups_never_guess_code_settings() {
    let skipped = |json: String| {
        let got = import(json.as_bytes(), Format::Auto, None).unwrap();
        assert!(got.entries.is_empty(), "{json}");
        assert_eq!(got.skipped.len(), 1, "{json}");
    };
    let s = "JBSWY3DPEHPK3PXP";
    for bad in [
        r#""digits":300"#,
        r#""digits":"six""#,
        r#""period":-30"#,
        r#""period":4294967296"#,
        r#""counter":1.5"#,
        r#""counter":-1"#,
    ] {
        skipped(format!(
            r#"{{"version":1,"header":{{}},"db":{{"entries":[{{"type":"hotp","name":"a","info":{{"secret":"{s}",{bad}}}}}]}}}}"#
        ));
        skipped(format!(
            r#"[{{"type":"HOTP","label":"a","secret":"{s}",{bad}}}]"#
        ));
        skipped(format!(
            r#"{{"services":[{{"name":"a","secret":"{s}","otp":{{"tokenType":"HOTP",{bad}}}}}]}}"#
        ));
    }
    skipped(format!(r#"[{{"type":7,"label":"a","secret":"{s}"}}]"#));
    skipped(format!(
        r#"[{{"name":"n","accounts":[{{"name":"a","token":"{s}","length":300}}]}}]"#
    ));
    let mut p = google::OtpParameters {
        secret: vec![1; 10],
        name: "a".into(),
        r#type: 1,
        counter: -1,
        ..Default::default()
    };
    assert!(google::to_entry(&p).is_err());
    p.counter = 1;
    assert!(google::to_entry(&p).is_ok());
}

#[test]
fn a_file_with_nothing_readable_says_so() {
    let read = |text: &str| import(text.as_bytes(), Format::Auto, None).unwrap();
    assert!(read("junk").nothing_read().is_some());
    assert!(read("").nothing_read().is_some());
    assert!(read("otpauth://totp/x").nothing_read().is_some());
    assert!(read("name,secret\nA,!!!\n").nothing_read().is_some());
    assert!(read("[]").nothing_read().is_none());
    assert!(read(r#"{"services":[]}"#).nothing_read().is_none());
    assert!(read(r#"{"items":[]}"#).nothing_read().is_none());
    // Not an empty backup: no list at all.
    for text in [
        r#"{"services":7}"#,
        r#"{"items":{}}"#,
        r#"{"header":{},"db":{}}"#,
    ] {
        assert!(
            import(text.as_bytes(), Format::Auto, None).is_err(),
            "{text}"
        );
    }
}

#[test]
fn a_google_export_without_any_account_is_refused() {
    let steam = &samples()[2..3];
    assert!(google::export(steam).unwrap().is_empty());
    let err = export(steam, ExportFormat::Google, None, 0).unwrap_err();
    assert!(err.to_string().contains("Google Authenticator"), "{err}");
    assert!(export(&samples(), ExportFormat::Google, None, 0).is_ok());
}

#[test]
fn tags_and_notes_survive_where_supported() {
    for fmt in [ExportFormat::Aegis, ExportFormat::Csv] {
        let back = round_trip(fmt, None);
        assert_eq!(back.entries[0].tags, vec!["work".to_owned()], "{fmt:?}");
        assert_eq!(back.entries[0].note, "2FA for the org", "{fmt:?}");
    }
}

#[test]
fn encrypted_aegis_needs_the_password() {
    let out = export(&samples(), ExportFormat::Aegis, Some("pw"), 0).unwrap();
    assert!(!out.contains("GitHub"));
    assert!(matches!(
        import(out.as_bytes(), Format::Auto, None),
        Err(Error::NeedsPassword(_))
    ));
    assert!(matches!(
        import(out.as_bytes(), Format::Auto, Some("nope")),
        Err(Error::Decrypt)
    ));
}

#[test]
fn google_transfer_round_trip_and_batches() {
    let mut many = Vec::new();
    for i in 0..(google::PER_CODE + 3) {
        many.push(Entry::new(
            "Svc",
            &format!("user{i}"),
            vec![u8::try_from(i).unwrap(); 10],
        ));
    }
    many.extend(samples());
    let uris = google::export(&many).unwrap();
    assert_eq!(uris.len(), 2);
    // Steam and the 60-second account cannot travel to Google Authenticator.
    assert_eq!(
        google::not_exportable(&many),
        vec!["Steam (gamer)".to_owned(), "Odd (x)".to_owned()]
    );
    let all = import(uris.join("\n").as_bytes(), Format::Auto, None).unwrap();
    assert_eq!(all.entries.len(), many.len() - 2);
    assert!(missing_codes(&all.batches).is_empty());
    let half = import(uris[1].as_bytes(), Format::Auto, None).unwrap();
    assert_eq!(
        missing_codes(&half.batches),
        [MissingCodes {
            codes: vec![1],
            of: 2
        }]
    );
    let hotp = all.entries.iter().find(|e| e.kind == Kind::Hotp).unwrap();
    assert_eq!(
        (hotp.counter, hotp.digits, hotp.algorithm),
        (4, 8, Algorithm::Sha256)
    );
}

#[test]
fn real_google_transfer_uri() {
    // A transfer made by Google Authenticator (account "Example:alice@google.com",
    // secret JBSWY3DPEHPK3PXP), as encoded by the app with the `+` turned into `%2B`.
    let payload = google::MigrationPayload {
        otp_parameters: vec![google::OtpParameters {
            secret: crate::b32::decode("JBSWY3DPEHPK3PXP").unwrap(),
            name: "Example:alice@google.com".into(),
            issuer: "Example".into(),
            algorithm: 1,
            digits: 1,
            r#type: 2,
            counter: 0,
        }],
        version: 1,
        batch_size: 1,
        batch_index: 0,
        batch_id: -1_320_898_453,
    };
    let b64 = crate::crypto::b64(&prost::Message::encode_to_vec(&payload));
    let uri = format!(
        "otpauth-migration://offline?data={}",
        b64.replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D")
    );
    let got = import(uri.as_bytes(), Format::Auto, None).unwrap();
    assert_eq!(got.entries.len(), 1);
    assert_eq!(
        (
            got.entries[0].issuer.as_str(),
            got.entries[0].account.as_str()
        ),
        ("Example", "alice@google.com")
    );
    // Same with the raw `+` turned into a space by a careless copy.
    let spaced = format!("otpauth-migration://offline?data={}", b64.replace('+', " "));
    assert_eq!(google::decode(&spaced).unwrap(), payload);
}

#[test]
fn encrypted_2fas_and_andotp() {
    let plain = export(&samples(), ExportFormat::TwoFas, None, 0).unwrap();
    let v: serde_json::Value = serde_json::from_str(&plain).unwrap();
    let services = serde_json::to_vec(&v["services"]).unwrap();
    let enc = serde_json::json!({
        "services": [],
        "servicesEncrypted": twofas::encrypt_for_tests(&services, "2fas pw"),
        "schemaVersion": 4,
    })
    .to_string();
    assert!(matches!(
        import(enc.as_bytes(), Format::Auto, None),
        Err(Error::NeedsPassword(_))
    ));
    assert_eq!(
        import(enc.as_bytes(), Format::Auto, Some("2fas pw"))
            .unwrap()
            .entries
            .len(),
        4
    );

    let plain = export(&samples(), ExportFormat::AndOtp, None, 0).unwrap();
    let enc = andotp::encrypt_for_tests(plain.as_bytes(), "andotp pw");
    assert_eq!(detect(&enc), Format::AndOtp);
    assert_eq!(
        import(&enc, Format::Auto, Some("andotp pw"))
            .unwrap()
            .entries
            .len(),
        4
    );
    assert!(import(&enc, Format::Auto, Some("bad")).is_err());
}

#[test]
fn totp_cli_file() {
    let json = r#"[{"name":"work","accounts":[{"name":"github","token":"JBSWY3DPEHPK3PXP","prefix":"","algorithm":"","length":0,"timePeriod":0},{"name":"aws","token":"GEZDGNBVGY3TQOJQ","prefix":"x","algorithm":"sha256","length":8,"timePeriod":60}]}]"#;
    let plain = import(json.as_bytes(), Format::Auto, None).unwrap();
    assert_eq!(plain.format, "totp-cli");
    assert_eq!(plain.entries.len(), 2);
    assert_eq!(
        (
            plain.entries[1].digits,
            plain.entries[1].period,
            plain.entries[1].algorithm
        ),
        (8, 60, Algorithm::Sha256)
    );
    // The encrypted file is an age file with a scrypt passphrase stanza, armored or not.
    let encrypt = |armor: age::armor::Format| {
        use std::io::Write;
        // totp-cli writes scrypt work factor 15.
        let mut r =
            age::scrypt::Recipient::new(age::secrecy::SecretString::from("cli pw".to_owned()));
        r.set_work_factor(15);
        let e =
            age::Encryptor::with_recipients(std::iter::once(&r as &dyn age::Recipient)).unwrap();
        let mut out = Vec::new();
        let armor = age::armor::ArmoredWriter::wrap_output(&mut out, armor).unwrap();
        let mut w = e.wrap_output(armor).unwrap();
        w.write_all(json.as_bytes()).unwrap();
        w.finish().unwrap().finish().unwrap();
        out
    };
    for armor in [age::armor::Format::AsciiArmor, age::armor::Format::Binary] {
        let enc = encrypt(armor);
        assert_eq!(detect(&enc), Format::TotpCli);
        let got = import(&enc, Format::Auto, Some("cli pw")).unwrap();
        assert_eq!(got.entries.len(), 2);
    }
}

#[test]
fn bitwarden_variants_and_csv_headers() {
    let bw = r#"{"encrypted":false,"items":[
        {"name":"Site","login":{"username":"u","totp":"JBSWY3DPEHPK3PXP"}},
        {"name":"Game","login":{"username":"g","totp":"steam://JBSWY3DPEHPK3PXP"}},
        {"name":"NoTotp","login":{"username":"n","totp":null}}]}"#;
    let got = import(bw.as_bytes(), Format::Auto, None).unwrap();
    assert_eq!(got.entries.len(), 2);
    assert_eq!(got.entries[1].kind, Kind::Steam);
    let csv = "Title;Username;TOTP Secret\nMail;bob;JBSWY3DPEHPK3PXP\nBroken;x;!!!\n";
    let got = import(csv.as_bytes(), Format::Auto, None).unwrap();
    assert_eq!(got.format, "CSV");
    assert_eq!(
        (
            got.entries[0].issuer.as_str(),
            got.entries[0].account.as_str()
        ),
        ("Mail", "bob")
    );
    assert_eq!(got.skipped.len(), 1);
}

#[test]
fn uris_inside_other_text() {
    let text = "My codes:\n - otpauth://totp/A:a?secret=JBSWY3DPEHPK3PXP.\n<a href=\"otpauth://totp/B:b?secret=GEZDGNBVGY3TQOJQ\">b</a>";
    assert_eq!(
        import(text.as_bytes(), Format::Auto, None)
            .unwrap()
            .entries
            .len(),
        2
    );
}

#[test]
fn otpx_vault_import_and_paper() {
    let mut c = crate::vault::Unlocked::create("pw", 1, "d").unwrap();
    for e in samples() {
        c.vault.data.add(e, 1, "d").unwrap();
    }
    let json = c.vault.seal().unwrap().to_json();
    assert_eq!(detect(json.as_bytes()), Format::Otpx);
    assert_eq!(
        import(json.as_bytes(), Format::Auto, Some("pw"))
            .unwrap()
            .entries
            .len(),
        4
    );
    let html = paper::export(&samples(), Some(&c.recovery_code), 0).unwrap();
    assert!(html.contains("JBSW Y3DP EHPK 3PXP"));
    assert!(html.contains(&c.recovery_code));
    assert!(html.matches("<svg").count() == 4);
}

#[test]
fn format_names() {
    for (name, fmt, _) in ExportFormat::ALL {
        assert_eq!(ExportFormat::parse(name), Some(*fmt));
    }
    assert_eq!(Format::parse("Microsoft"), Some(Format::MsAuth));
}

#[test]
fn raw_separators_in_names_do_not_cut_a_uri() {
    let one = |t: &str| {
        let got = import(t.as_bytes(), Format::Uris, None).unwrap();
        assert_eq!(got.skipped, Vec::<String>::new(), "{t}");
        assert_eq!(got.entries.len(), 1, "{t}");
        let e = &got.entries[0];
        (
            e.issuer.clone(),
            e.account.clone(),
            e.secret_b32(),
            e.digits,
        )
    };
    let s = "JBSWY3DPEHPK3PXP";
    for (uri, issuer, account) in [
        (
            format!("otpauth://totp/My Service:me@x.org?secret={s}"),
            "My Service",
            "me@x.org",
        ),
        (
            format!("otpauth://totp/O'Reilly:me?secret={s}"),
            "O'Reilly",
            "me",
        ),
        (
            format!("otpauth://totp/Smith, Inc:me?secret={s}"),
            "Smith, Inc",
            "me",
        ),
        (
            format!("otpauth://totp/A \"B\" <C>:me?secret={s}"),
            "A \"B\" <C>",
            "me",
        ),
        (
            format!("otpauth://totp/x:me?secret={s}&issuer=Bank (EU)"),
            "Bank (EU)",
            "me",
        ),
        (
            format!("otpauth://totp/x:me?issuer=My Bank&secret={s}"),
            "My Bank",
            "me",
        ),
    ] {
        assert_eq!(one(&uri), (issuer.into(), account.into(), s.into(), 6));
    }
    // A secret in groups of four, as many sites print it.
    assert_eq!(
        one("otpauth://totp/x:me?secret=JBSW Y3DP EHPK 3PXP&digits=8").2,
        s
    );
    // What follows a URI is still not part of it.
    for tail in [
        " for details",
        " # GitHub",
        ", then this",
        ")",
        ".",
        "\"",
        " and more words",
    ] {
        assert_eq!(
            one(&format!("otpauth://totp/x:me?secret={s}{tail}")).2,
            s,
            "{tail}"
        );
        let e = one(&format!("otpauth://totp/x:me?secret={s}&digits=8{tail}"));
        assert_eq!((e.2.as_str(), e.3), (s, 8), "{tail}");
    }
    assert_eq!(
        one(&format!(
            "otpauth://totp/x:me?secret={s}&issuer=Bank # old phone"
        ))
        .0,
        "Bank"
    );
    // Several on one line.
    let two = format!("otpauth://totp/A:a?secret={s}, otpauth://totp/B:b?secret={s}&digits=8");
    assert_eq!(
        import(two.as_bytes(), Format::Uris, None)
            .unwrap()
            .entries
            .len(),
        2
    );
}

#[test]
fn hostile_google_batch_size_is_ignored() {
    // batch_size = i32::MAX used to allocate gigabytes in missing_batches().
    let uri = "otpauth-migration://offline?data=CiIKFDEyMzQ1Njc4OTAxMjM0NTY3ODkwEgFhGgFiIAEoATACEAEY/////wcoAQ==";
    let got = import(uri.as_bytes(), Format::Auto, None).unwrap();
    assert_eq!(got.entries.len(), 1);
    assert!(missing_codes(&got.batches).is_empty());
}

#[test]
fn transfer_links_with_spaces_for_plus_still_import() {
    let uris = google::export(&samples()[..1]).unwrap();
    let raw = percent_encoding::percent_decode_str(&uris[0])
        .decode_utf8_lossy()
        .into_owned();
    assert!(raw.contains('+') || raw.contains('/'), "{raw}");
    let spaced = raw.replace('+', " ");
    assert_eq!(
        import(spaced.as_bytes(), Format::Auto, None)
            .unwrap()
            .entries
            .len(),
        1
    );
}

#[test]
fn password_manager_csv_exports() {
    // LastPass: the website is in `url`, the secret in `totp`.
    let lastpass = "url,username,password,totp,extra,name,grouping,fav\nhttps://github.com,me,pw,JBSWY3DPEHPK3PXP,,GitHub,,0\n";
    let got = import(lastpass.as_bytes(), Format::Csv, None).unwrap();
    assert_eq!(got.entries.len(), 1, "{:?}", got.skipped);
    assert_eq!(got.entries[0].issuer, "GitHub");
    // 1Password: an `OTPAuth` column next to `Url`.
    let op = "Title,Url,Username,Password,OTPAuth\nAWS,https://aws.amazon.com,root,pw,otpauth://totp/AWS:root?secret=GEZDGNBVGY3TQOJQ&issuer=AWS\n";
    assert_eq!(
        import(op.as_bytes(), Format::Csv, None)
            .unwrap()
            .entries
            .len(),
        1
    );
    // Bitwarden CSV: `login_totp`.
    let bw = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,login,Mail,,,0,https://mail.example,bob,pw,JBSWY3DPEHPK3PXP\n";
    assert_eq!(
        import(bw.as_bytes(), Format::Csv, None)
            .unwrap()
            .entries
            .len(),
        1
    );
}

#[test]
fn csv_never_guesses_code_settings() {
    let csv = "issuer,account,secret,algorithm,digits,period,type\n\
        A,a,JBSWY3DPEHPK3PXP,SHA-3,,,\n\
        B,b,JBSWY3DPEHPK3PXP,,six,,\n\
        C,c,JBSWY3DPEHPK3PXP,,,1 minute,\n\
        D,d,JBSWY3DPEHPK3PXP,HMAC-SHA-256,8,60s,TOTP\n";
    let got = import(csv.as_bytes(), Format::Csv, None).unwrap();
    // A wrong algorithm, length or period gives wrong codes: such rows are reported.
    assert_eq!(got.skipped.len(), 3, "{:?}", got.skipped);
    assert_eq!(got.entries.len(), 1);
    let e = &got.entries[0];
    assert_eq!(
        (e.algorithm, e.digits, e.period),
        (Algorithm::Sha256, 8, 60)
    );
}

#[test]
fn password_manager_rows_without_a_code_are_counted_once() {
    let bw = "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
        ,,login,Mail,,,0,https://mail.example,bob,pw,JBSWY3DPEHPK3PXP\n\
        ,,login,Shop,,,0,https://shop.example,bob,pw,\n\
        ,,note,Wifi,hello,,0,,,,\n";
    let got = import(bw.as_bytes(), Format::Csv, None).unwrap();
    assert_eq!(got.entries.len(), 1);
    assert_eq!(got.entries[0].account, "bob");
    assert_eq!(got.skipped, ["2 row(s) without a one-time password"]);
}

/// `plain` in an age file for the passphrase "cli pw".
fn age_encrypt(plain: &[u8], factor: u8) -> Vec<u8> {
    use std::io::Write;
    let mut r = age::scrypt::Recipient::new(age::secrecy::SecretString::from("cli pw".to_owned()));
    r.set_work_factor(factor);
    let e = age::Encryptor::with_recipients(std::iter::once(&r as &dyn age::Recipient)).unwrap();
    let mut out = Vec::new();
    let mut w = e.wrap_output(&mut out).unwrap();
    w.write_all(plain).unwrap();
    w.finish().unwrap();
    out
}

#[test]
fn a_costly_age_file_says_so_and_opens_on_request() {
    let json = r#"[{"name":"work","accounts":[{"name":"github","token":"JBSWY3DPEHPK3PXP"}]}]"#;
    let costly = age_encrypt(json.as_bytes(), 19);
    let err = import(&costly, Format::Auto, Some("cli pw"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("work factor 19"), "{err}");
    let ask = |bytes: &[u8], password| {
        let how = Options {
            password: Some(password),
            allow_costly: true,
        };
        import_with(bytes, Format::Auto, how)
    };
    assert_eq!(ask(&costly, "cli pw").unwrap().entries.len(), 1);
    assert!(matches!(ask(&costly, "wrong"), Err(Error::Decrypt)));
    // The usual cost still says when the password is wrong, or missing.
    let usual = age_encrypt(json.as_bytes(), 15);
    assert!(matches!(
        import(&usual, Format::Auto, Some("wrong")),
        Err(Error::Decrypt)
    ));
    assert!(matches!(
        import(&usual, Format::Auto, None),
        Err(Error::NeedsPassword(_))
    ));
}

#[test]
fn hostile_backup_costs_are_refused() {
    // An Aegis slot asking for scrypt N=2^22 (4 GiB).
    let v: serde_json::Value =
        serde_json::from_str(&export(&samples(), ExportFormat::Aegis, Some("pw"), 0).unwrap())
            .unwrap();
    let mut evil = v.clone();
    evil["header"]["slots"][0]["n"] = serde_json::json!(1u64 << 22);
    assert!(import(evil.to_string().as_bytes(), Format::Auto, Some("pw")).is_err());
    // A huge declared image is refused before decoding.
    let mut png = vec![
        0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, b'I', b'H', b'D', b'R',
    ];
    png.extend_from_slice(&100_000u32.to_be_bytes());
    png.extend_from_slice(&100_000u32.to_be_bytes());
    png.extend_from_slice(&[8, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert!(crate::qr::decode_image(&png).is_err());
}
