#![no_main]

use libfuzzer_sys::fuzz_target;
use nextcloud_share_proxy::dav::parse_multistatus;

fuzz_target!(|data: &[u8]| {
    let Ok(input) = std::str::from_utf8(data) else {
        return;
    };
    let (marker, xml) = match input.split_once('\n') {
        Some((m, x)) => (m, x),
        None => ("/public.php/dav/files/abcdefghijklmno", input),
    };

    if let Some(entries) = parse_multistatus(xml, marker) {
        for entry in entries {
            assert_ne!(entry.name, ".", "entry name must not be '.'");
            assert_ne!(entry.name, "..", "entry name must not be '..'");
            assert!(
                !entry
                    .name
                    .chars()
                    .any(|c| c == '\0' || c == '\\' || c.is_control()),
                "entry name contains forbidden char: {:?}",
                entry.name
            );
        }
    }
});
