use proptest::prelude::*;

proptest! {
    #[test]
    fn url_decode_encode_roundtrip(input in "[a-zA-Z0-9 _.-]{1,50}") {
        let mut encoded = String::new();
        for b in input.bytes() {
            match b {
                b' ' => encoded.push('+'),
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'.' => {
                    encoded.push(b as char);
                }
                _ => {
                    encoded.push_str(&format!("%{:02X}", b));
                }
            }
        }
        let decoded = synvoid_core::url::urlencoding_decode(&encoded);
        prop_assert_eq!(decoded, input);
    }

        #[test]
    fn url_decode_no_encoding_preserved(input in "[a-zA-Z0-9]{1,50}") {
        let decoded = synvoid_core::url::urlencoding_decode(&input);
        prop_assert_eq!(decoded, input);
    }

        #[test]
    fn url_decode_plus_to_space(word1 in "[a-z]{1,5}", word2 in "[a-z]{1,5}") {
        let input = format!("{}+{}", word1, word2);
        let decoded = synvoid_core::url::urlencoding_decode(&input);
        prop_assert_eq!(decoded, format!("{} {}", word1, word2));
    }

        #[test]
    fn normalizer_idempotent(input in "[a-zA-Z0-9/._?=&%-]{1,100}") {
        use synvoid_waf::attack_detection::normalizer::InputNormalizer;
        let normalizer = InputNormalizer::new();
        let first = normalizer.normalize(&input);
        let second = normalizer.normalize(first.as_str());
        prop_assert_eq!(first.as_str(), second.as_str());
    }

        #[test]
    fn normalizer_preserves_nonempty(input in "[a-zA-Z0-9]{1,50}") {
        use synvoid_waf::attack_detection::normalizer::InputNormalizer;
        let normalizer = InputNormalizer::new();
        let result = normalizer.normalize(&input);
        prop_assert!(!result.as_str().is_empty());
    }

        #[test]
    fn normalizer_decodes_percent(
        prefix in "[a-z]{1,5}",
        suffix in "[a-z]{1,5}",
    ) {
        use synvoid_waf::attack_detection::normalizer::InputNormalizer;
        let normalizer = InputNormalizer::new();
        let input = format!("{}%20{}", prefix, suffix);
        let result = normalizer.normalize(&input);
        prop_assert!(result.as_str().contains(' '));
    }
}
