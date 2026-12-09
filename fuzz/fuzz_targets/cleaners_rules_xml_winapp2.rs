#![no_main]

use broomie_cleaners::{
    RuleDefinition, import_cleanerml_xml, lint_rule_definition, transpile_winapp2_ini,
    validate_community_rule_toml, validate_winapp2_target_pattern,
};
use libfuzzer_sys::fuzz_target;

const MAX_TEXT_BYTES: usize = 512 * 1024;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_TEXT_BYTES {
        return;
    }

    let lossy = String::from_utf8_lossy(data);
    let _ = import_cleanerml_xml("fuzz.xml", &lossy);
    let _ = transpile_winapp2_ini("fuzz.ini", &lossy);
    let _ = validate_winapp2_target_pattern(&lossy);
    let _ = validate_community_rule_toml(&lossy);

    if let Ok(text) = std::str::from_utf8(data) {
        let _ = import_cleanerml_xml("fuzz-utf8.xml", text);
        let _ = transpile_winapp2_ini("fuzz-utf8.ini", text);
        if let Ok(rule) = RuleDefinition::from_toml_str(text) {
            let _ = lint_rule_definition(&rule);
        }
    }
});
