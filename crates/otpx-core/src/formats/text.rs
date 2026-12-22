//! Plain text holding `otpauth://` and `otpauth-migration://` URIs.

use super::Imported;
use crate::uri;

/// What ends a URI inside other text.
fn separator(c: char) -> bool {
    c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ',')
}

fn is_uri(t: &str) -> bool {
    let l = t.get(..10).unwrap_or("").to_ascii_lowercase();
    l == "otpauth://" || l == "otpauth-mi"
}

/// Every URI in `text`, wherever it appears (one per line, or inside other text).
pub fn find_uris(text: &str) -> impl Iterator<Item = &str> {
    text.lines().flat_map(|line| match whole_line(line) {
        Some(u) => vec![u],
        None => line
            .split(separator)
            .map(|t| t.trim_end_matches(['.', ';', ')']))
            .filter(|t| is_uri(t))
            .collect(),
    })
}

/// The URI a line starts with, when it is the only one there. Sites and people write names
/// without encoding them, so the label and the issuer keep their spaces, commas, quotes and
/// parentheses; any other parameter ends at the first separator, as inside other text.
fn whole_line(line: &str) -> Option<&str> {
    let line = line.trim();
    let line = line.split(" #").next().unwrap_or(line);
    let head = line.get(..10)?;
    if !head.eq_ignore_ascii_case("otpauth://")
        || line[10..].to_ascii_lowercase().contains("otpauth")
    {
        return None;
    }
    let mut end = line.find('?')? + 1;
    for param in line[end..].split_inclusive('&') {
        let (key, value) = param.split_once('=').unwrap_or((param, ""));
        let value = value.trim_end_matches('&').trim_end();
        let cut = match key.to_ascii_lowercase().as_str() {
            "issuer" => None,
            "secret" if in_groups_of_four(value) => None,
            _ => value.find(separator),
        };
        if let Some(i) = cut {
            end += key.len() + 1 + i;
            break;
        }
        end += param.len();
    }
    let mut uri = &line[..end];
    loop {
        let unbalanced = uri.matches(')').count() > uri.matches('(').count();
        let cut = uri.trim_end_matches(|c| separator(c) || c == '.' || c == ';');
        let cut = cut.strip_suffix(')').filter(|_| unbalanced).unwrap_or(cut);
        if cut.len() == uri.len() {
            return Some(uri);
        }
        uri = cut;
    }
}

/// `JBSW Y3DP EHPK 3PXP`, how sites print secrets.
fn in_groups_of_four(value: &str) -> bool {
    let groups: Vec<&str> = value.split_whitespace().collect();
    groups.split_last().is_some_and(|(last, first)| {
        !first.is_empty() && last.len() <= 4 && first.iter().all(|g| g.len() == 4)
    })
}

/// Transfer links whose `+` became spaces on the way: the spaces are removed again (they
/// never belong in a URI).
fn repair(text: &str) -> String {
    text.lines()
        .map(|l| match l.find("otpauth-migration://") {
            Some(i) => format!("{}{}", &l[..i], l[i..].trim_end().replace(' ', "+")),
            None => l.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Imports every URI of `text`.
pub fn import(text: &str, mut out: Imported) -> Imported {
    let text = repair(text);
    for u in find_uris(&text) {
        if u.to_ascii_lowercase().starts_with("otpauth-migration://") {
            match super::google::decode(u) {
                Ok(payload) => {
                    if (1..=super::MAX_CODES).contains(&payload.batch_size)
                        && (0..payload.batch_size).contains(&payload.batch_index)
                    {
                        out.batches.push(super::Batch {
                            id: payload.batch_id,
                            index: payload.batch_index,
                            size: payload.batch_size,
                        });
                    }
                    for p in payload.otp_parameters {
                        let what = if p.issuer.is_empty() {
                            p.name.clone()
                        } else {
                            format!("{}: {}", p.issuer, p.name)
                        };
                        out.push(&what, super::google::to_entry(&p));
                    }
                }
                Err(e) => out.skipped.push(format!("transfer code: {e}")),
            }
        } else {
            let what: String = u
                .chars()
                .take(40)
                .collect::<String>()
                .replace("secret=", "");
            let what = what.split('?').next().unwrap_or("").to_owned();
            out.push(&what, uri::parse(u));
        }
    }
    out
}
