//! Where answers come from: the terminal, or stdin lines with `--password-stdin`.

use std::io::{BufRead, Read as _, StdinLock};

use anyhow::Context;
use dialoguer::{Confirm, Input as TextPrompt};

use crate::commands::Usage;

#[derive(Debug)]
pub(crate) enum Input {
    Terminal,
    /// Lines in prompt order; plain-text prompts are skipped.
    Stdin(StdinLock<'static>),
}

impl Input {
    pub(crate) fn new(password_stdin: bool) -> Self {
        if password_stdin {
            Self::Stdin(std::io::stdin().lock())
        } else {
            Self::Terminal
        }
    }

    pub(crate) const fn is_terminal(&self) -> bool {
        matches!(self, Self::Terminal)
    }

    /// Hidden prompt. `None` on empty input or end of stdin.
    pub(crate) fn secret(&mut self, label: &str) -> anyhow::Result<Option<String>> {
        let mut value = match self {
            Self::Terminal => rpassword::prompt_password(format!("{label}: "))
                .with_context(|| format!("cannot read {label}"))?,
            Self::Stdin(lines) => {
                let mut line = String::new();
                lines
                    .read_line(&mut line)
                    .with_context(|| format!("cannot read {label} from stdin"))?;
                line
            }
        };
        let end = value.trim_end_matches(['\r', '\n']).len();
        value.truncate(end);
        Ok(Some(value).filter(|v| !v.is_empty()))
    }

    /// Remaining stdin bytes (a file argument `-`); with `--password-stdin` what follows the
    /// lines already read.
    pub(crate) fn rest(&mut self) -> anyhow::Result<Vec<u8>> {
        let mut buf = Vec::new();
        match self {
            Self::Terminal => std::io::stdin().read_to_end(&mut buf),
            Self::Stdin(lines) => lines.read_to_end(&mut buf),
        }
        .context("cannot read stdin")?;
        Ok(buf)
    }

    /// Visible prompt; empty input returns `current`. Never asked on stdin.
    pub(crate) fn text(
        &mut self,
        label: &str,
        current: Option<&str>,
    ) -> anyhow::Result<Option<String>> {
        if !self.is_terminal() {
            return Ok(current.map(str::to_owned));
        }
        let mut prompt = TextPrompt::<String>::new()
            .with_prompt(label)
            .allow_empty(true);
        if let Some(current) = current {
            prompt = prompt.default(current.to_owned());
        }
        let value = prompt
            .interact_text()
            .with_context(|| format!("cannot read {label}"))?;
        Ok(Some(value).filter(|v| !v.is_empty()))
    }

    /// Go-ahead for an irreversible step: `--yes`, else asked on a terminal (default no).
    /// Without `--yes`, `--password-stdin` is a usage error naming `command`.
    pub(crate) fn confirm_or_yes(
        &mut self,
        yes: bool,
        command: &str,
        prompt: &str,
    ) -> anyhow::Result<()> {
        if yes {
            return Ok(());
        }
        if !self.is_terminal() {
            return Err(Usage(format!("{command} needs --yes with --password-stdin")).into());
        }
        if !self.confirm(prompt)? {
            anyhow::bail!("aborted");
        }
        Ok(())
    }

    /// Yes/no; `false` on stdin.
    pub(crate) fn confirm(&mut self, label: &str) -> anyhow::Result<bool> {
        if !self.is_terminal() {
            return Ok(false);
        }
        Ok(Confirm::new()
            .with_prompt(label)
            .default(false)
            .interact()?)
    }
}
