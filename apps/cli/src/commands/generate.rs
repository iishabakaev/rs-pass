use clap::Args;
use rs_pass_generator::{PassphraseRules, PasswordRules, passphrase, password, strength};
use secrecy::ExposeSecret;

#[derive(Debug, Args)]
#[expect(clippy::struct_excessive_bools, reason = "CLI flags")]
pub(crate) struct GenerateArgs {
    /// Password length.
    #[arg(long, default_value_t = 20, conflicts_with = "passphrase")]
    length: usize,
    /// No lowercase letters.
    #[arg(long, conflicts_with = "passphrase")]
    no_lowercase: bool,
    /// No uppercase letters.
    #[arg(long, conflicts_with = "passphrase")]
    no_uppercase: bool,
    /// No digits.
    #[arg(long, conflicts_with = "passphrase")]
    no_digits: bool,
    /// No symbols.
    #[arg(long, conflicts_with = "passphrase")]
    no_symbols: bool,
    /// Skip look-alike characters (0/O, 1/l/I).
    #[arg(long, conflicts_with = "passphrase")]
    avoid_ambiguous: bool,
    /// Passphrase from the EFF wordlist instead of random characters.
    #[arg(long)]
    passphrase: bool,
    /// Passphrase word count.
    #[arg(long, default_value_t = 6, requires = "passphrase")]
    words: usize,
    /// Between passphrase words.
    #[arg(long, default_value = "-", requires = "passphrase")]
    separator: String,
    /// Capitalize each passphrase word.
    #[arg(long, requires = "passphrase")]
    capitalize: bool,
}

pub(crate) fn run(args: &GenerateArgs) -> anyhow::Result<()> {
    let (secret, bits) = if args.passphrase {
        let rules = PassphraseRules {
            words: args.words,
            separator: args.separator.clone(),
            capitalize: args.capitalize,
        };
        (passphrase(&rules)?, rules.entropy_bits())
    } else {
        let rules = PasswordRules {
            length: args.length,
            lowercase: !args.no_lowercase,
            uppercase: !args.no_uppercase,
            digits: !args.no_digits,
            symbols: !args.no_symbols,
            avoid_ambiguous: args.avoid_ambiguous,
        };
        (password(&rules)?, rules.entropy_bits())
    };
    outln!("{}", secret.expose_secret())?;
    let estimate = strength(&secret, &[]);
    eprintln!("strength: {}/4, {bits:.0} bits (generated)", estimate.score);
    Ok(())
}
