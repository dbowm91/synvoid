//! Phase 06 of the WAF security audit follow-up corrective (finding C7).
//!
//! Four `[defaults.bot]` keys feed the startup-assembled challenge engine and
//! cannot be applied by a reload, so a change to one of them must appear in the
//! restart-required report instead of being dropped silently. The rest of the
//! table feeds the bot detector, which a reload rebuilds, so it must not appear
//! in that report.
//!
//! The fixtures go through `MainConfig::from_toml_str` rather than struct
//! literals: unknown keys are ignored by design, so a renamed key would
//! silently not bind, the two configurations would compare equal, and the test
//! would assert nothing. Each test therefore binds its override before it
//! diffs.

use std::path::PathBuf;

use synvoid_config::{
    bot_challenge_restart_changes, restart_required_diff, ConfigManager, MainConfig,
};

/// The one line the admin reload response carries for this table.
const BOT_CHALLENGE_RESTART: &str =
    "[defaults.bot] challenge settings changed; restart the worker to apply them";

/// A manager whose `main` is the default configuration parsed back from TOML
/// with `[defaults.bot]` overrides applied by operator-facing key name.
fn manager_with_bot(overrides: &[(&str, toml::Value)]) -> ConfigManager {
    let mut raw = toml::Value::try_from(MainConfig::default_config())
        .expect("the default main config must serialize to TOML");
    for (key, value) in overrides {
        raw["defaults"]["bot"][*key] = value.clone();
    }
    let document = toml::to_string(&raw).expect("the edited main config must render as TOML");
    let main = MainConfig::from_toml_str(&document).unwrap_or_else(|error| {
        panic!("main.toml with the [defaults.bot] override must parse and validate: {error}")
    });
    let mut manager = ConfigManager::new(PathBuf::from("config"));
    manager.main = main;
    manager
}

/// A manager with no `[defaults.bot]` edit, parsed the same way as the edited
/// side so the diff sees only the override.
fn unedited() -> ConfigManager {
    manager_with_bot(&[])
}

#[test]
fn challenge_attempt_limit_change_is_named_in_restart_required() {
    let before = unedited();
    let after = manager_with_bot(&[("challenge_max_attempts", toml::Value::Integer(2))]);
    assert_eq!(
        after.main.defaults.bot.challenge_max_attempts, 2,
        "the override must bind through the loader or this test asserts nothing"
    );

    assert_eq!(
        bot_challenge_restart_changes(&before, &after),
        vec![BOT_CHALLENGE_RESTART],
        "a tightened attempt limit must be named"
    );
    let names = restart_required_diff(&before, &after);
    assert_eq!(
        names,
        vec![BOT_CHALLENGE_RESTART],
        "tightening the attempt limit must reach the reload report: {names:?}"
    );
}

#[test]
fn challenge_cookie_name_change_is_named_in_restart_required() {
    let before = unedited();
    let after = manager_with_bot(&[(
        "challenge_cookie_name",
        toml::Value::String("sv_alt_challenge".to_string()),
    )]);
    assert_eq!(
        after.main.defaults.bot.challenge_cookie_name, "sv_alt_challenge",
        "the override must bind through the loader or this test asserts nothing"
    );

    assert_eq!(
        bot_challenge_restart_changes(&before, &after),
        vec![BOT_CHALLENGE_RESTART],
        "a renamed verification cookie must be named"
    );
    let names = restart_required_diff(&before, &after);
    assert_eq!(
        names,
        vec![BOT_CHALLENGE_RESTART],
        "the cookie rename must reach the reload report: {names:?}"
    );
}

#[test]
fn challenge_rate_window_change_is_named_in_restart_required() {
    let before = unedited();
    let after = manager_with_bot(&[(
        "challenge_rate_limit_window_secs",
        toml::Value::Integer(7200),
    )]);
    assert_eq!(
        after.main.defaults.bot.challenge_rate_limit_window_secs, 7200,
        "the override must bind through the loader or this test asserts nothing"
    );

    assert_eq!(
        bot_challenge_restart_changes(&before, &after),
        vec![BOT_CHALLENGE_RESTART],
        "a changed rate window must be named"
    );
    let names = restart_required_diff(&before, &after);
    assert_eq!(
        names,
        vec![BOT_CHALLENGE_RESTART],
        "the rate-window change must reach the reload report: {names:?}"
    );
}

#[test]
fn css_honeypot_toggle_is_named_in_restart_required() {
    let before = unedited();
    assert!(
        before.main.defaults.bot.enable_css_honeypot,
        "the shipped default is on"
    );
    let after = manager_with_bot(&[("enable_css_honeypot", toml::Value::Boolean(false))]);
    assert!(
        !after.main.defaults.bot.enable_css_honeypot,
        "the override must bind through the loader or this test asserts nothing"
    );

    assert_eq!(
        bot_challenge_restart_changes(&before, &after),
        vec![BOT_CHALLENGE_RESTART],
        "the key the documentation already calls restart-required must be named"
    );
    let names = restart_required_diff(&before, &after);
    assert_eq!(
        names,
        vec![BOT_CHALLENGE_RESTART],
        "the honeypot toggle must reach the reload report: {names:?}"
    );
}

#[test]
fn reloadable_bot_field_change_is_not_named_in_restart_required() {
    // `block_ai_crawlers` is read by the bot detector, which a reload rebuilds
    // from the new configuration. Naming the whole `[defaults.bot]` table would
    // turn this live edit into a false restart-required notice.
    let before = unedited();
    assert!(
        before.main.defaults.bot.block_ai_crawlers,
        "the shipped default is on"
    );
    let after = manager_with_bot(&[("block_ai_crawlers", toml::Value::Boolean(false))]);
    assert!(
        !after.main.defaults.bot.block_ai_crawlers,
        "the override must bind through the loader or this test asserts nothing"
    );

    assert!(
        bot_challenge_restart_changes(&before, &after).is_empty(),
        "a reloadable bot field must not be named"
    );
    let names = restart_required_diff(&before, &after);
    assert!(
        names.is_empty(),
        "a reloadable [defaults.bot] edit must produce no restart-required line: {names:?}"
    );
}

#[test]
fn reload_message_lists_the_bot_table() {
    // `src/server/mod.rs` assigns `restart_required_diff` straight into
    // `ReloadOutcome::restart_required`, which the admin reload response
    // carries, so this is the exact line an operator sees.
    let before = unedited();
    let after = manager_with_bot(&[
        (
            "challenge_cookie_name",
            toml::Value::String("sv_alt_challenge".to_string()),
        ),
        ("enable_css_honeypot", toml::Value::Boolean(false)),
        ("challenge_max_attempts", toml::Value::Integer(2)),
        (
            "challenge_rate_limit_window_secs",
            toml::Value::Integer(7200),
        ),
    ]);

    let names = restart_required_diff(&before, &after);
    assert_eq!(
        names,
        vec![BOT_CHALLENGE_RESTART],
        "four changed keys, one line: {names:?}"
    );
    assert!(
        names[0].starts_with("[defaults.bot]"),
        "the line must name the TOML table: {names:?}"
    );
    assert!(
        names[0].contains("restart the worker"),
        "the line must say what to do: {names:?}"
    );
}
