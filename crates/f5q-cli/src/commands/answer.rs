// Copyright (C) 2026 James Deucker (bitwisecook) <https://github.com/bitwisecook>
// SPDX-License-Identifier: MIT

//! One answer for each configuration that a command reads.
//!
//! One configuration gives the plain output of the command. More than one, or
//! an estate, gives the output of each with its name, and names each device
//! that cannot be read.

use std::path::{Path, PathBuf};

use f5q_source::configuration::{Configuration, configurations};
use serde_json::{Value, json};

use crate::cli::SourceArgs;

/// The output of a command for one configuration, and its exit code.
pub(crate) struct Answer {
    pub text: String,
    pub code: u8,
}

/// How to put the answers together.
#[derive(Clone, Copy)]
pub(crate) enum Form {
    /// One JSON array with `uri` and `answer`, or `uri` and `error`.
    Json,
    /// One after the other, each below a comment that names it. The text is
    /// what starts a comment.
    Text(&'static str),
}

/// Runs a command on each configuration of the inputs. The exit code is the
/// lowest one, so a search succeeds when one device has a match.
pub(crate) fn answer_each(
    inputs: &[PathBuf],
    sources: &SourceArgs,
    form: Form,
    mut run: impl FnMut(&Configuration) -> anyhow::Result<Answer>,
) -> anyhow::Result<Answer> {
    let inputs: Vec<String> = inputs
        .iter()
        .map(|input| {
            let input = input.to_str().map(str::to_owned);
            input.ok_or_else(|| anyhow::anyhow!("input path is not representable as Unicode"))
        })
        .collect::<anyhow::Result<_>>()?;
    let all = configurations(&inputs, &sources.to_options()).map_err(anyhow::Error::msg)?;
    if let ([only], false) = (all.found.as_slice(), all.estate) {
        return run(only);
    }
    let mut faults = all.faults;
    let mut code = u8::MAX;
    let mut answers = Vec::new();
    for configuration in &all.found {
        let answer = match run(configuration) {
            Ok(answer) => answer,
            Err(why) => {
                faults.push((configuration.uri(), why.to_string()));
                continue;
            }
        };
        code = code.min(answer.code);
        answers.push((configuration.uri(), answer.text));
    }
    for (uri, why) in &faults {
        eprintln!("warning: {uri} is not in the answer: {why}");
    }
    if answers.is_empty() {
        anyhow::bail!("no input gives an answer");
    }
    let text = match form {
        Form::Text(comment) => {
            let answers = answers
                .iter()
                .map(|(uri, text)| format!("{comment} {uri}\n{}\n", text.trim_end()));
            let faults = faults.iter().map(|(uri, why)| {
                format!("{comment} {uri}: not read: {}\n", why.replace('\n', " "))
            });
            answers.chain(faults).collect::<Vec<_>>().join("\n")
        }
        Form::Json => {
            let mut array = Vec::new();
            for (uri, text) in answers {
                let answer: Value = serde_json::from_str(&text)?;
                array.push(json!({ "uri": uri, "answer": answer }));
            }
            let faults = faults.iter();
            array.extend(faults.map(|(uri, why)| json!({ "uri": uri, "error": why })));
            let text = serde_json::to_string_pretty(&array)?;
            tcl_cli_support::ensure_ascii(&text) + "\n"
        }
    };
    Ok(Answer { text, code })
}

/// One configuration, and for a device the kinds that it refused.
pub(crate) struct One {
    pub uri: String,
    pub text: String,
    /// See `Configuration::with_supplied`.
    pub with_supplied: Option<String>,
    pub unread: Option<Vec<String>>,
}

/// An input that must be one configuration.
pub(crate) fn read_one_configuration(input: &str, sources: &SourceArgs) -> Result<One, String> {
    if !f5q_source::is_remote(input) {
        let options = sources.passphrase.to_options();
        let read = bigip_conf::input::read_path(input, false, &options);
        let (uri, text) = read.map_err(|error| error.to_string())?;
        return Ok(One {
            uri,
            text,
            with_supplied: None,
            unread: None,
        });
    }
    let mut read = read_remote(input, sources)?;
    if read.len() > 1 {
        return Err(format!(
            "{input}: this command reads one device. Add #NAME to choose it"
        ));
    }
    Ok(read.remove(0))
}

/// The URI and text of an input that must be one configuration.
pub(crate) fn read_one(input: &str, sources: &SourceArgs) -> Result<(String, String), String> {
    read_one_configuration(input, sources).map(|one| (one.uri, one.text))
}

/// The configurations of a device or an estate.
fn read_remote(input: &str, sources: &SourceArgs) -> Result<Vec<One>, String> {
    let all = configurations(&[input.to_owned()], &sources.to_options())?;
    for (uri, why) in &all.faults {
        eprintln!("warning: {uri} is not in the answer: {why}");
    }
    let each = all.found.into_iter().flat_map(|one| {
        // A file in an estate is not a device.
        let unread = one.with_supplied.is_some().then_some(one.unread);
        let with_supplied = one.with_supplied;
        one.loaded.into_iter().map(move |loaded| One {
            uri: loaded.uri,
            text: loaded.source,
            with_supplied: with_supplied.clone(),
            unread: unread.clone(),
        })
    });
    Ok(each.collect())
}

/// The URI and text of each configuration of an input.
pub(crate) fn read_all(input: &str, sources: &SourceArgs) -> Result<Vec<(String, String)>, String> {
    if !f5q_source::is_remote(input) {
        return read_one(input, sources).map(|one| vec![one]);
    }
    let read = read_remote(input, sources)?;
    Ok(read.into_iter().map(|one| (one.uri, one.text)).collect())
}

/// [`read_one`] for a path.
pub(crate) fn read_one_path(input: &Path, sources: &SourceArgs) -> anyhow::Result<String> {
    let read = read_one(&input.to_string_lossy(), sources).map_err(anyhow::Error::msg)?;
    Ok(read.1)
}
