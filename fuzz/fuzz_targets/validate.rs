#![no_main]

use libfuzzer_sys::fuzz_target;
use nextcloud_share_proxy::validate::{
    disposition, encode_path, encode_segment, escape_html, parse_path, percent_decode, valid_range,
    valid_token,
};

fn check_parsed_path(input: &str) {
    if let Some(segments) = parse_path(input) {
        assert!(
            segments.len() <= 32,
            "too many segments ({}) for {input:?}",
            segments.len()
        );
        for seg in &segments {
            assert!(!seg.is_empty(), "empty segment for {input:?}");
            assert_ne!(seg, ".", "dot segment for {input:?}");
            assert_ne!(seg, "..", "dot-dot segment for {input:?}");
            assert!(seg.len() <= 255, "segment too long for {input:?}");
            assert!(
                !seg.chars()
                    .any(|c| c == '\\' || c == '\0' || c.is_control()),
                "forbidden char in segment {seg:?} for {input:?}"
            );
        }
        let _ = encode_path(&segments);
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };

    if valid_token(input) {
        assert!((1..=32).contains(&input.len()));
        assert!(input
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    }

    check_parsed_path(input);
    let _ = encode_segment(input);

    for plus_is_space in [false, true] {
        if let Some(decoded) = percent_decode(input, plus_is_space) {
            check_parsed_path(&decoded);
        }
    }

    if valid_range(input) {
        if let Some(rest) = input.strip_prefix("bytes=") {
            if let Some((start_s, end_s)) = rest.split_once('-') {
                if !start_s.is_empty() && !end_s.is_empty() {
                    if let (Ok(start), Ok(end)) = (start_s.parse::<u64>(), end_s.parse::<u64>()) {
                        assert!(
                            start <= end,
                            "valid_range accepted inverted range: {input:?}"
                        );
                    }
                }
            }
        }
    }

    let disp = disposition(input);
    assert!(
        !disp.contains('\r') && !disp.contains('\n'),
        "CRLF in disposition: {disp:?}"
    );
    let rest = disp
        .strip_prefix("attachment; filename=\"")
        .expect("disposition must start with attachment; filename=\"");
    let end_quote = rest
        .find("\"; filename*=UTF-8''")
        .expect("disposition must contain closing quote before filename*");
    let filename = &rest[..end_quote];
    assert!(
        !filename.contains('"'),
        "embedded quote in disposition filename: {filename:?}"
    );

    let escaped = escape_html(input);
    assert!(
        !escaped.contains('<')
            && !escaped.contains('>')
            && !escaped.contains('"')
            && !escaped.contains('\''),
        "unescaped HTML char in: {escaped:?}"
    );
});
