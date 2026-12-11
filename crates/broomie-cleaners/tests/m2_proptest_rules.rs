use broomie_cleaners::{
    CleanerCategory, RiskLevel, RuleDefinition, RuleTarget, import_cleanerml_xml,
    lint_rule_definition, transpile_winapp2_ini, validate_community_rule_toml,
    validate_winapp2_target_pattern,
};
use proptest::prelude::*;
use proptest::test_runner::Config as ProptestConfig;

fn fast_config() -> ProptestConfig {
    ProptestConfig {
        cases: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(fast_config())]

    #[test]
    fn arbitrary_text_never_panics_cleaners_rule_parsers(raw in ".*") {
        drop(import_cleanerml_xml("proptest.xml", &raw));
        drop(transpile_winapp2_ini("proptest.ini", &raw));
        drop(validate_winapp2_target_pattern(&raw));
        drop(RuleDefinition::from_toml_str(&raw));
        drop(validate_community_rule_toml(&raw));
    }

    #[test]
    fn winapp2_always_skips_regkeys_and_rejects_broad_or_traversal_paths(
        app_name in "[A-Za-z0-9_ -]{1,24}",
        reg_sub in "[A-Za-z0-9_]{1,16}",
        dangerous in prop::sample::select(vec![
            r"%UserProfile%\*|RECURSE",
            r"%UserProfile%\*.*",
            r"%UserProfile%\Documents\*|RECURSE",
            r"%UserProfile%\Desktop\*|RECURSE",
            r"%UserProfile%\Downloads\*|RECURSE",
            r"C:\Users\*|RECURSE",
            r"%SystemDrive%\*|RECURSE",
            r"%WinDir%\*|RECURSE",
            r"%ProgramFiles%\*|RECURSE",
            r"%LocalAppData%\App\..\..\etc|*.tmp",
            r"~/*|RECURSE",
            r"/*|RECURSE",
        ]),
    ) {
        prop_assert!(
            validate_winapp2_target_pattern(dangerous).is_err(),
            "dangerous Winapp2 FileKey `{dangerous}` must be rejected"
        );

        let ini = format!(
            "[{app_name} *]\nLangSecRef=3021\nFileKey1={dangerous}\nRegKey1=HKCU\\Software\\{reg_sub}\\Recent\n"
        );
        let report = transpile_winapp2_ini("Winapp2.ini", &ini);
        prop_assert_eq!(report.skipped_regkeys_count, 1);
        prop_assert!(
            report.imported_rules.is_empty(),
            "unsafe FileKey `{dangerous}` must not import any rule"
        );
        prop_assert!(!report.rejected_entries.is_empty());
    }

    #[test]
    fn lint_rule_definition_rejects_traversal_and_shell_injection(
        rule_id in "[a-z][a-z0-9_-]{1,16}",
        prefix in "[a-z0-9_]{1,12}",
        shell_cmd in prop::sample::select(vec![
            "sh -c rm",
            "bash -c id",
            "cmd /c dir",
            "powershell -c id",
            "$(whoami)",
            "`id`",
        ]),
    ) {
        let traversal_rule = RuleDefinition {
            id: rule_id.clone(),
            name: "Traversal Test".to_string(),
            description: "desc".to_string(),
            category: CleanerCategory::App,
            risk: RiskLevel::Safe,
            os: Vec::new(),
            process_names: Vec::new(),
            disabled: false,
            targets: vec![RuleTarget {
                label: "t1".to_string(),
                paths: vec![format!("~/.cache/{prefix}/../../etc/*.tmp")],
                ..RuleTarget::default()
            }],
            detect_files: Vec::new(),
            detect_os: None,
            detect_registry: Vec::new(),
        };
        prop_assert!(lint_rule_definition(&traversal_rule).is_err());

        let shell_rule = RuleDefinition {
            id: rule_id.clone(),
            name: "Shell Test".to_string(),
            description: format!("runs {shell_cmd}"),
            category: CleanerCategory::App,
            risk: RiskLevel::Safe,
            os: Vec::new(),
            process_names: Vec::new(),
            disabled: false,
            targets: vec![RuleTarget {
                label: "t1".to_string(),
                paths: vec![format!("~/.cache/{prefix}/*.log")],
                ..RuleTarget::default()
            }],
            detect_files: Vec::new(),
            detect_os: None,
            detect_registry: Vec::new(),
        };
        prop_assert!(lint_rule_definition(&shell_rule).is_err());

        // Safe broad-glob rule must pass linting and downgrade to RiskLevel::Caution.
        let safe_glob_toml = format!(
            "id = \"{rule_id}\"\nname = \"Safe Glob\"\ndescription = \"Cache cleanup\"\ncategory = \"App\"\nrisk = \"Safe\"\n[[targets]]\nlabel = \"cache\"\npaths = [\"~/.cache/{prefix}/**/*\"]\n"
        );
        let validated = validate_community_rule_toml(&safe_glob_toml);
        prop_assert!(validated.is_ok(), "safe glob TOML should parse and lint: {validated:?}");
        if let Ok((downgraded, _warnings)) = validated {
            prop_assert_eq!(downgraded.risk, RiskLevel::Caution);
        }
    }

    #[test]
    fn cleanerml_rejects_exec_commands_and_accepts_safe_deletes(
        id in "[a-z][a-z0-9_-]{1,14}",
        sub in "[a-z0-9_-]{1,12}",
    ) {
        let exec_xml = format!(
            "<cleaner id=\"{id}\"><label>Test</label><option id=\"opt\"><label>Opt</label><action command=\"exec\" path=\"/bin/sh\"/></option></cleaner>"
        );
        let exec_report = import_cleanerml_xml("exec.xml", &exec_xml);
        prop_assert!(exec_report.imported_rules.is_empty());
        prop_assert!(!exec_report.rejected_entries.is_empty());

        let delete_xml = format!(
            "<cleaner id=\"{id}\"><label>SafeApp</label><option id=\"cache\"><label>Cache</label><action command=\"delete\" search=\"glob\" path=\"~/.cache/{sub}/*.tmp\"/></option></cleaner>"
        );
        let ok_report = import_cleanerml_xml("safe.xml", &delete_xml);
        prop_assert_eq!(ok_report.imported_rules.len(), 1);
    }
}

#[test]
fn multibyte_utf8_at_prefix_boundaries_never_panics_rule_parsers() {
    for sample in [
        "a\u{feff}",
        "~\u{feff}",
        "a\u{ef1cf}",
        "$HOME\u{feff}",
        "${HOME}\u{feff}",
        "%USERPROFILE%\u{feff}",
    ] {
        drop(import_cleanerml_xml("utf8.xml", sample));
        drop(transpile_winapp2_ini("utf8.ini", sample));
        drop(validate_winapp2_target_pattern(sample));
        drop(RuleDefinition::from_toml_str(sample));
        drop(validate_community_rule_toml(sample));
    }
}
