/// An argument as an error message may repeat it. Only a short value of plain
/// characters, such as a flag, an algorithm name or a number, is repeated;
/// anything else may be a pasted key and is replaced by a placeholder.
pub(crate) fn shown_argument(value: &str) -> &str {
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '+' | '-');
    if (1..=32).contains(&value.len()) && value.chars().all(plain) {
        value
    } else {
        "(not shown)"
    }
}

/// Whether a command-line value starts like a JSON object or array.
pub(crate) fn looks_like_json(value: &str) -> bool {
    value.trim_start().starts_with(['{', '['])
}

/// `values` joined by spaces, each as [`shown_argument`] shows it.
pub(crate) fn shown_arguments(values: &[String]) -> String {
    values
        .iter()
        .map(|value| shown_argument(value))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeats_only_short_plain_values() {
        assert_eq!(shown_argument("--alg"), "--alg");
        assert_eq!(shown_argument("ML-DSA-44"), "ML-DSA-44");
        assert_eq!(shown_argument("3600"), "3600");
        assert_eq!(shown_argument(""), "(not shown)");
        assert_eq!(shown_argument("{\"kty\":\"EC\"}"), "(not shown)");
        assert_eq!(shown_argument(&"a".repeat(33)), "(not shown)");
        assert_eq!(shown_argument("keys.json/x"), "(not shown)");
        assert_eq!(shown_argument("é"), "(not shown)");
    }

    #[test]
    fn spots_json_objects_and_arrays() {
        assert!(looks_like_json(" {\"kty\":\"EC\"}"));
        assert!(looks_like_json("[]"));
        assert!(!looks_like_json("keys.json"));
    }
}
