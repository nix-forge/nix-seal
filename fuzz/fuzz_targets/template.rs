//! Rendering replaces exactly the placeholders: if every value is the text of
//! its own placeholder, the result is the template.
#![no_main]

use libfuzzer_sys::fuzz_target;
use seal_core::{Secret, Template};

fuzz_target!(|text: &str| {
    let Ok(template) = Template::parse(text) else {
        return;
    };
    let values = template
        .names()
        .map(|name| {
            (
                name.clone(),
                Secret::new(format!("{{{{nix-seal:{name}}}}}").into_bytes()),
            )
        })
        .collect();
    assert!(template.render(&values).unwrap().matches(text.as_bytes()));
});
