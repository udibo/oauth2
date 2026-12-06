#![no_main]

use libfuzzer_sys::fuzz_target;
use udibo_oauth2::scope::Scope;

fuzz_target!(|text: &str| {
    if let Ok(scope) = text.parse::<Scope>() {
        let again: Scope = scope.to_string().parse().expect("a printed scope parses");
        assert_eq!(again, scope);
        assert!(scope.contains_all(&scope.intersection(&scope)));
    }
});
