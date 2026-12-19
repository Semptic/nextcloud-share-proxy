//! Server-rendered HTML UI styled after Nextcloud.
//! Zero JavaScript, zero external requests, zero `data:` URIs, strict CSP compatible.

use nextcloud_share_proxy::dav::Entry;
use nextcloud_share_proxy::validate::{encode_path, escape_html};
use std::fmt::Write as _;

const CSS: &str = r#"
:root{
--nc-primary:#0082c9;
--nc-primary-hover:#006aa3;
--nc-primary-active:#005b8f;
--nc-primary-light:#e6f3fb;
--nc-primary-text:#00679e;
--nc-header-bg:#0082c9;
--nc-header-bg-end:#006ea8;
--nc-header-fg:#ffffff;
--nc-bg:#f5f7f9;
--nc-surface:#ffffff;
--nc-surface-hover:#f5f5f5;
--nc-surface-subtle:#fafafa;
--nc-border:#e6e8eb;
--nc-border-strong:#d0d5dd;
--nc-text:#222222;
--nc-text-muted:#595959;
--nc-danger:#c62828;
--nc-danger-bg:#fdecea;
--nc-danger-border:#f5c2c0;
--nc-info-bg:#eef7fc;
--nc-info-border:#b8dff5;
--nc-info-text:#005585;
--nc-shadow:0 2px 10px rgba(0,0,0,.06),0 1px 2px rgba(0,0,0,.04);
--nc-shadow-lg:0 16px 42px rgba(0,38,66,.22),0 2px 8px rgba(0,38,66,.12);
--nc-auth-bg:radial-gradient(ellipse at 50% 0%,#1c9be0 0%,#0082c9 48%,#005b8f 100%);
--nc-img:#2e8b57;
--nc-vid:#7c4dff;
--nc-aud:#00897b;
--nc-pdf:#d93829;
--nc-arc:#b87300;
--nc-txt:#3b6ea5;
}
@media (prefers-color-scheme:dark){
:root{
--nc-primary:#0082c9;
--nc-primary-hover:#1493d8;
--nc-primary-active:#006aa3;
--nc-primary-light:rgba(0,130,201,.18);
--nc-primary-text:#56b9f0;
--nc-header-bg:#005b8f;
--nc-header-bg-end:#004670;
--nc-bg:#121212;
--nc-surface:#181818;
--nc-surface-hover:#242424;
--nc-surface-subtle:#1f1f1f;
--nc-border:#2c2c2c;
--nc-border-strong:#3d3d3d;
--nc-text:#ebebeb;
--nc-text-muted:#a3a3a3;
--nc-danger:#ff8a8a;
--nc-danger-bg:#351618;
--nc-danger-border:#6b262a;
--nc-info-bg:#112634;
--nc-info-border:#1e4964;
--nc-info-text:#7cc9f5;
--nc-shadow:0 2px 12px rgba(0,0,0,.35);
--nc-shadow-lg:0 18px 48px rgba(0,0,0,.55);
--nc-auth-bg:radial-gradient(ellipse at 50% 0%,#00669e 0%,#00466e 52%,#002a44 100%);
--nc-img:#4cc38a;
--nc-vid:#a384ff;
--nc-aud:#38b8a9;
--nc-pdf:#f26a5e;
--nc-arc:#e39e2b;
--nc-txt:#6ba3df;
}
}
*,*::before,*::after{box-sizing:border-box}
html,body{margin:0;padding:0;min-height:100%}
body{
font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Oxygen-Sans,Cantarell,Ubuntu,"Helvetica Neue",Arial,sans-serif;
font-size:15px;
line-height:1.5;
color:var(--nc-text);
background:var(--nc-bg);
-webkit-font-smoothing:antialiased;
}
a{color:inherit}
:focus-visible{outline:2px solid var(--nc-primary);outline-offset:2px}
.sr-only{
position:absolute;width:1px;height:1px;padding:0;margin:-1px;
overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0;
}
.topbar{
background:linear-gradient(135deg,var(--nc-header-bg) 0%,var(--nc-header-bg-end) 100%);
color:var(--nc-header-fg);
box-shadow:0 1px 4px rgba(0,0,0,.12);
}
.topbar-inner{
max-width:1040px;margin:0 auto;padding:0 1.25rem;min-height:54px;
display:flex;align-items:center;justify-content:space-between;gap:1rem;
}
.brand{
display:inline-flex;align-items:center;gap:.65rem;
color:var(--nc-header-fg);text-decoration:none;font-weight:600;
font-size:1.02rem;min-width:0;padding:.25rem 0;border-radius:6px;
}
.brand:focus-visible{outline-color:#ffffff}
.brand-title{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.nc-logo{width:42px;height:21px;flex-shrink:0}
.topbar-pill{
background:rgba(255,255,255,.16);color:#fff;border-radius:999px;
font-size:.8rem;font-weight:500;padding:.22rem .7rem;white-space:nowrap;flex-shrink:0;
}
.container{max-width:1040px;margin:1.5rem auto 2.5rem;padding:0 1.25rem}
.container-narrow{max-width:560px;margin-top:2.25rem}
.sheet{
background:var(--nc-surface);border:1px solid var(--nc-border);
border-radius:12px;box-shadow:var(--nc-shadow);overflow:hidden;
}
.sheet-head{
padding:.85rem 1rem;border-bottom:1px solid var(--nc-border);
display:flex;flex-direction:column;gap:.65rem;
}
.breadcrumbs{
display:flex;flex-wrap:wrap;align-items:center;gap:.2rem;
font-size:.92rem;color:var(--nc-text-muted);
}
.breadcrumbs-card{margin:0 0 1rem;padding:0 .25rem}
.bc-link,.bc-cur{
display:inline-flex;align-items:center;gap:.4rem;
padding:.25rem .45rem;border-radius:6px;text-decoration:none;
max-width:18rem;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;
}
.bc-link:hover{background:var(--nc-surface-hover);color:var(--nc-primary-text)}
.bc-cur{font-weight:600;color:var(--nc-text)}
.ic-bc{width:16px;height:16px;flex-shrink:0}
.bc-sep{width:15px;height:15px;color:var(--nc-text-muted);opacity:.7;flex-shrink:0}
.notice-bar{
display:flex;align-items:center;gap:.55rem;
background:var(--nc-info-bg);border:1px solid var(--nc-info-border);
color:var(--nc-info-text);border-radius:8px;padding:.55rem .8rem;font-size:.88rem;
}
.notice-center{justify-content:center;margin-top:1.5rem}
.ic-sm{width:16px;height:16px;flex-shrink:0}
.files{width:100%;border-collapse:collapse;table-layout:fixed}
.files thead th{
font-size:.8rem;font-weight:600;color:var(--nc-text-muted);
padding:.65rem 1rem;border-bottom:1px solid var(--nc-border);
background:var(--nc-surface-subtle);text-align:left;
}
.files tbody tr{border-bottom:1px solid var(--nc-border);transition:background .12s ease}
.files tbody tr:last-child{border-bottom:0}
.files tbody tr:hover{background:var(--nc-surface-hover)}
.files th.col-size,.files td.col-size{
width:7.5rem;text-align:right;white-space:nowrap;padding:.5rem 1rem;
}
.files td.col-size{
color:var(--nc-text-muted);font-size:.875rem;font-variant-numeric:tabular-nums;
}
.files th.col-act,.files td.col-act{
width:3.5rem;text-align:center;padding:.4rem .6rem .4rem 0;
}
.files td.col-name{padding:0}
.row-link,.row-static{
display:flex;align-items:center;gap:.75rem;padding:.7rem 1rem;
min-height:46px;color:var(--nc-text);text-decoration:none;width:100%;
}
.row-link:hover .fname{color:var(--nc-primary-text)}
.row-link:hover{text-decoration:none}
.fname{
overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0;
}
.fname-dir{font-weight:500}
.ic{width:22px;height:22px;flex-shrink:0}
.ic-lg{width:38px;height:38px;flex-shrink:0}
.ic-folder{color:var(--nc-primary)}
.ic-muted{color:var(--nc-text-muted)}
.ic-img{color:var(--nc-img)}
.ic-vid{color:var(--nc-vid)}
.ic-aud{color:var(--nc-aud)}
.ic-pdf{color:var(--nc-pdf)}
.ic-arc{color:var(--nc-arc)}
.ic-txt{color:var(--nc-txt)}
.ic-file{color:var(--nc-text-muted)}
.icon-btn{
display:inline-flex;align-items:center;justify-content:center;
width:34px;height:34px;border-radius:999px;color:var(--nc-text-muted);
text-decoration:none;transition:background .15s ease,color .15s ease;
}
.icon-btn:hover{background:var(--nc-primary-light);color:var(--nc-primary-text)}
.ic-act{width:18px;height:18px;flex-shrink:0}
.empty-state{
display:flex;flex-direction:column;align-items:center;justify-content:center;
gap:.6rem;padding:3rem 1.5rem;color:var(--nc-text-muted);text-align:center;
}
.empty-sub{padding:2.25rem 1.5rem;border-top:1px solid var(--nc-border)}
.ic-empty{width:44px;height:44px;color:var(--nc-border-strong)}
.sheet-foot{
display:flex;justify-content:space-between;align-items:center;gap:1rem;
padding:.75rem 1rem;border-top:1px solid var(--nc-border);
background:var(--nc-surface-subtle);font-size:.82rem;color:var(--nc-text-muted);
}
.foot-tag{white-space:nowrap}
.file-card{padding:2.5rem 2rem;text-align:center}
.file-hero{
width:80px;height:80px;border-radius:20px;background:var(--nc-primary-light);
display:inline-flex;align-items:center;justify-content:center;margin:0 auto 1.25rem;
}
.file-title{
font-size:1.35rem;font-weight:600;margin:0 0 .35rem;overflow-wrap:anywhere;line-height:1.3;
}
.file-meta{color:var(--nc-text-muted);margin:0;font-size:.95rem;font-variant-numeric:tabular-nums}
.btn-primary{
display:inline-flex;align-items:center;justify-content:center;gap:.5rem;
background:var(--nc-primary);color:#fff;border:0;border-radius:999px;
padding:.7rem 1.6rem;min-height:44px;font:inherit;font-weight:600;
text-decoration:none;cursor:pointer;transition:background .15s ease;
}
.btn-primary:hover{background:var(--nc-primary-hover)}
.btn-primary:active{background:var(--nc-primary-active)}
.btn-download{margin-top:1.75rem}
.btn-full{width:100%}
.auth-body{
min-height:100vh;display:flex;flex-direction:column;align-items:center;
justify-content:center;padding:2rem 1rem;gap:1.25rem;
background:var(--nc-auth-bg);
}
.auth-brand{color:#fff;display:flex;align-items:center;justify-content:center}
.auth-brand .nc-logo{width:72px;height:35px}
.auth-card{
width:100%;max-width:400px;background:var(--nc-surface);border-radius:16px;
padding:2rem 1.75rem;box-shadow:var(--nc-shadow-lg);text-align:center;
}
.badge-icon{
width:52px;height:52px;border-radius:50%;
background:var(--nc-primary-light);color:var(--nc-primary-text);
display:inline-flex;align-items:center;justify-content:center;margin:0 auto 1rem;
}
.badge-err{background:var(--nc-danger-bg);color:var(--nc-danger)}
.ic-badge{width:24px;height:24px}
.auth-title{font-size:1.3rem;font-weight:600;margin:0 0 .4rem;line-height:1.3}
.subtitle{color:var(--nc-text-muted);font-size:.94rem;margin:0 0 1.4rem}
.auth-card .subtitle:last-child{margin-bottom:0}
.alert-err{
display:flex;align-items:center;justify-content:center;gap:.45rem;
background:var(--nc-danger-bg);border:1px solid var(--nc-danger-border);
color:var(--nc-danger);border-radius:10px;padding:.65rem .85rem;
font-size:.9rem;margin:0 0 1rem;
}
.unlock-form{display:flex;flex-direction:column;gap:.85rem}
.pw-input{
width:100%;border-radius:10px;border:1.5px solid var(--nc-border-strong);
padding:.7rem .9rem;min-height:44px;font:inherit;
background:var(--nc-surface);color:var(--nc-text);
transition:border-color .15s ease,box-shadow .15s ease;
}
.pw-input:focus{
outline:none;border-color:var(--nc-primary);box-shadow:0 0 0 3px var(--nc-primary-light);
}
.auth-foot{color:rgba(255,255,255,.78);font-size:.82rem;margin:0}
@media (max-width:600px){
.topbar-inner{padding:0 .85rem}
.container{margin:1rem auto 2rem;padding:0 .75rem}
.row-link,.row-static{padding:.65rem .75rem;gap:.6rem}
.files thead th{padding:.6rem .75rem}
.files th.col-size,.files td.col-size{width:5.5rem;padding:.5rem .5rem}
.files th.col-act,.files td.col-act{width:2.75rem;padding:.25rem .4rem}
.file-card{padding:2rem 1.25rem}
}
"#;

const ICON_CLOUD: &str = r#"<svg class="nc-logo" viewBox="0 0 62 30" fill="none" stroke="currentColor" aria-hidden="true" focusable="false"><circle cx="14.5" cy="15" r="5.5" stroke-width="3.2"/><circle cx="31" cy="15" r="9.5" stroke-width="3.5"/><circle cx="47.5" cy="15" r="5.5" stroke-width="3.2"/></svg>"#;
const ICON_FOLDER: &str = r#"<svg class="ic ic-folder" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" focusable="false"><path d="M10 4H4a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-8l-2-2Z"/></svg>"#;
const ICON_FOLDER_EMPTY: &str = r#"<svg class="ic-empty" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Z"/></svg>"#;
const ICON_UP: &str = r#"<svg class="ic ic-muted" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><polyline points="9 14 4 9 9 4"/><path d="M20 20v-7a4 4 0 0 0-4-4H4"/></svg>"#;
const ICON_HOME: &str = r#"<svg class="ic-bc" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true" focusable="false"><path d="M12 3 3 10.5V20a1 1 0 0 0 1 1h5v-6h6v6h5a1 1 0 0 0 1-1v-9.5L12 3Z"/></svg>"#;
const ICON_CHEVRON: &str = r#"<svg class="bc-sep" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><polyline points="9 18 15 12 9 6"/></svg>"#;
const ICON_DOWNLOAD: &str = r#"<svg class="ic-act" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>"#;
const ICON_LOCK: &str = r#"<svg class="ic-badge" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>"#;
const ICON_LOCK_SM: &str = r#"<svg class="ic-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>"#;
const ICON_ALERT: &str = r#"<svg class="ic-badge" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="9"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>"#;
const ICON_ALERT_SM: &str = r#"<svg class="ic-sm" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="9"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileKind {
    Image,
    Video,
    Audio,
    Pdf,
    Archive,
    Text,
    Generic,
}

fn file_kind(name: &str) -> FileKind {
    let Some((_, ext)) = name.rsplit_once('.') else {
        return FileKind::Generic;
    };
    match ext.to_ascii_lowercase().as_str() {
        "png" | "jpg" | "jpeg" | "gif" | "webp" | "svg" | "bmp" | "ico" | "heic" | "avif"
        | "tif" | "tiff" => FileKind::Image,
        "mp4" | "mkv" | "mov" | "avi" | "webm" | "m4v" | "ogv" => FileKind::Video,
        "mp3" | "flac" | "wav" | "ogg" | "opus" | "m4a" | "aac" | "wma" => FileKind::Audio,
        "pdf" => FileKind::Pdf,
        "zip" | "tar" | "gz" | "tgz" | "bz2" | "xz" | "7z" | "rar" | "zst" => FileKind::Archive,
        "txt" | "md" | "json" | "yaml" | "yml" | "toml" | "xml" | "csv" | "log" | "rs" | "py"
        | "js" | "ts" | "html" | "css" | "sh" | "c" | "h" | "cpp" | "go" | "java" | "doc"
        | "docx" | "odt" | "rtf" | "xls" | "xlsx" | "ods" | "ppt" | "pptx" | "odp" => {
            FileKind::Text
        }
        _ => FileKind::Generic,
    }
}

fn write_file_icon(out: &mut String, name: &str, large: bool) {
    let size_cls = if large { "ic-lg" } else { "ic" };
    let (kind_cls, inner) = match file_kind(name) {
        FileKind::Image => (
            "ic-img",
            r#"<rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="8.5" cy="9.5" r="1.5"/><path d="m21 15-4.5-4.5L7 20"/>"#,
        ),
        FileKind::Video => (
            "ic-vid",
            r#"<rect x="2" y="5" width="14" height="14" rx="2"/><polygon points="22 7 16 12 22 17 22 7"/>"#,
        ),
        FileKind::Audio => (
            "ic-aud",
            r#"<path d="M9 18V6l11-2v12"/><circle cx="6" cy="18" r="3"/><circle cx="17" cy="16" r="3"/>"#,
        ),
        FileKind::Pdf => (
            "ic-pdf",
            r#"<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8l-6-6Z"/><polyline points="14 2 14 8 20 8"/><line x1="8" y1="13" x2="16" y2="13"/><line x1="8" y1="17" x2="13" y2="17"/>"#,
        ),
        FileKind::Archive => (
            "ic-arc",
            r#"<path d="M21 8v12a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8"/><path d="M23 4H1v4h22V4Z"/><line x1="10" y1="12" x2="14" y2="12"/>"#,
        ),
        FileKind::Text => (
            "ic-txt",
            r#"<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8l-6-6Z"/><polyline points="14 2 14 8 20 8"/><line x1="8" y1="13" x2="16" y2="13"/><line x1="8" y1="17" x2="16" y2="17"/>"#,
        ),
        FileKind::Generic => (
            "ic-file",
            r#"<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8l-6-6Z"/><polyline points="14 2 14 8 20 8"/>"#,
        ),
    };
    let _ = write!(
        out,
        r#"<svg class="{size_cls} {kind_cls}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">{inner}</svg>"#
    );
}

fn escape_q(encoded_path: &str) -> String {
    // the path is already percent-encoded per segment; it goes into the query as one value
    let mut s = String::from("%2F");
    s.push_str(&encoded_path.replace('/', "%2F"));
    if encoded_path.is_empty() {
        s.clear();
    }
    s
}

fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut val = bytes as f64;
    let mut idx = 0usize;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    if val >= 100.0 || (idx == 1 && val >= 10.0) {
        format!("{val:.0} {}", UNITS[idx])
    } else {
        format!("{val:.1} {}", UNITS[idx])
    }
}

fn document<F>(title: &str, body_class: &str, write_body: F) -> String
where
    F: FnOnce(&mut String),
{
    let mut page = String::with_capacity(CSS.len() + 1024);
    let _ = write!(
        page,
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{}</title><style>{CSS}</style></head><body class="{body_class}">"#,
        escape_html(title)
    );
    write_body(&mut page);
    page.push_str("</body></html>");
    page
}

fn write_breadcrumbs(
    out: &mut String,
    token: &str,
    root_label: &str,
    parents: &[String],
    current: Option<&str>,
    extra_class: &str,
) {
    let _ = write!(
        out,
        r#"<nav class="breadcrumbs{extra_class}" aria-label="Breadcrumb">"#
    );
    let esc_root = escape_html(root_label);
    if parents.is_empty() && current.is_none() {
        let _ = write!(
            out,
            r#"<span class="bc-cur" aria-current="page">{ICON_HOME}<span>{esc_root}</span></span>"#
        );
    } else {
        let _ = write!(
            out,
            r#"<a class="bc-link" href="/s/{token}">{ICON_HOME}<span>{esc_root}</span></a>"#
        );
    }
    for (i, seg) in parents.iter().enumerate() {
        let is_last = current.is_none() && i + 1 == parents.len();
        out.push_str(ICON_CHEVRON);
        if is_last {
            let _ = write!(
                out,
                r#"<span class="bc-cur" aria-current="page">{}</span>"#,
                escape_html(seg)
            );
        } else {
            let enc = escape_q(&encode_path(&parents[..=i]));
            let _ = write!(
                out,
                r#"<a class="bc-link" href="/s/{token}?path={enc}">{}</a>"#,
                escape_html(seg)
            );
        }
    }
    if let Some(cur) = current {
        out.push_str(ICON_CHEVRON);
        let _ = write!(
            out,
            r#"<span class="bc-cur" aria-current="page">{}</span>"#,
            escape_html(cur)
        );
    }
    out.push_str("</nav>");
}

fn write_summary(out: &mut String, children: &[Entry]) {
    let mut folders = 0usize;
    let mut files = 0usize;
    let mut total_bytes = 0u64;
    for c in children {
        if c.is_dir {
            folders += 1;
        } else {
            files += 1;
            total_bytes = total_bytes.saturating_add(c.size);
        }
    }
    out.push_str(r#"<footer class="sheet-foot"><span>"#);
    if folders == 0 && files == 0 {
        out.push_str("Empty folder");
    } else {
        if folders > 0 {
            let label = if folders == 1 { "folder" } else { "folders" };
            let _ = write!(out, "{folders} {label}");
        }
        if folders > 0 && files > 0 {
            out.push_str(", ");
        }
        if files > 0 {
            let label = if files == 1 { "file" } else { "files" };
            let _ = write!(out, "{files} {label} &middot; {}", format_size(total_bytes));
        }
    }
    out.push_str(r#"</span><span class="foot-tag">Read-only share</span></footer>"#);
}

pub fn unlock_page(token: &str, wrong: bool) -> String {
    document("Password required", "auth-body", |out| {
        let _ = write!(out, r#"<div class="auth-brand">{ICON_CLOUD}</div>"#);
        out.push_str(r#"<main class="auth-card">"#);
        let _ = write!(out, r#"<div class="badge-icon">{ICON_LOCK}</div>"#);
        out.push_str(r#"<h1 class="auth-title">Password required</h1>"#);
        out.push_str(r#"<p class="subtitle">Enter the password to open this shared link.</p>"#);
        if wrong {
            let _ = write!(
                out,
                r#"<div class="alert-err" role="alert">{ICON_ALERT_SM}<span>That password is not correct.</span></div>"#
            );
        }
        let _ = write!(
            out,
            r#"<form class="unlock-form" method="post" action="/s/{token}/unlock"><label for="ncsp-pw" class="sr-only">Password</label><input id="ncsp-pw" class="pw-input" type="password" name="password" placeholder="Password" autocomplete="current-password" autofocus required><button class="btn-primary btn-full" type="submit">Open</button></form>"#
        );
        out.push_str("</main>");
        out.push_str(r#"<p class="auth-foot">Read-only public share</p>"#);
    })
}

pub fn folder_page(
    token: &str,
    root_name: &str,
    here: &[String],
    children: &[Entry],
    hide_download: bool,
) -> String {
    let title = match here.last() {
        Some(seg) => format!("{seg} — {root_name}"),
        None => root_name.to_string(),
    };
    document(&title, "app-body", |out| {
        let esc_root = escape_html(root_name);
        let _ = write!(
            out,
            r#"<header class="topbar"><div class="topbar-inner"><a class="brand" href="/s/{token}">{ICON_CLOUD}<span class="brand-title">{esc_root}</span></a>"#
        );
        if hide_download {
            out.push_str(r#"<span class="topbar-pill">View only</span>"#);
        }
        out.push_str("</div></header>");
        out.push_str(r#"<main class="container"><section class="sheet">"#);
        out.push_str(r#"<div class="sheet-head">"#);
        write_breadcrumbs(out, token, root_name, here, None, "");
        if hide_download {
            let _ = write!(
                out,
                r#"<div class="notice-bar">{ICON_LOCK_SM}<span>Downloading is disabled for this share.</span></div>"#
            );
        }
        out.push_str("</div>");

        let mut sorted: Vec<&Entry> = children.iter().collect();
        sorted.sort_by(|a, b| {
            (!a.is_dir)
                .cmp(&(!b.is_dir))
                .then_with(|| {
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase())
                })
                .then_with(|| a.name.cmp(&b.name))
        });

        if sorted.is_empty() && here.is_empty() {
            let _ = write!(
                out,
                r#"<div class="empty-state">{ICON_FOLDER_EMPTY}<span>This folder is empty</span></div>"#
            );
        } else {
            out.push_str(r#"<table class="files"><thead><tr><th class="col-name">Name</th><th class="col-size">Size</th>"#);
            if !hide_download {
                out.push_str(r#"<th class="col-act"><span class="sr-only">Actions</span></th>"#);
            }
            out.push_str("</tr></thead><tbody>");

            if !here.is_empty() {
                let parent_href = if here.len() == 1 {
                    format!("/s/{token}")
                } else {
                    let up = escape_q(&encode_path(&here[..here.len() - 1]));
                    format!("/s/{token}?path={up}")
                };
                let _ = write!(
                    out,
                    r#"<tr><td class="col-name"><a class="row-link" href="{parent_href}">{ICON_UP}<span class="fname fname-dir">..</span></a></td><td class="col-size">&mdash;</td>"#
                );
                if !hide_download {
                    out.push_str(r#"<td class="col-act"></td>"#);
                }
                out.push_str("</tr>");
            }

            for c in &sorted {
                let mut p = here.to_vec();
                p.push(c.name.clone());
                let enc = escape_q(&encode_path(&p));
                let esc_name = escape_html(&c.name);
                if c.is_dir {
                    let _ = write!(
                        out,
                        r#"<tr><td class="col-name"><a class="row-link" href="/s/{token}?path={enc}">{ICON_FOLDER}<span class="fname fname-dir">{esc_name}</span></a></td><td class="col-size">&mdash;</td>"#
                    );
                    if !hide_download {
                        out.push_str(r#"<td class="col-act"></td>"#);
                    }
                    out.push_str("</tr>");
                } else if hide_download || c.hide_download {
                    let _ = write!(out, r#"<tr><td class="col-name"><div class="row-static">"#);
                    write_file_icon(out, &c.name, false);
                    let _ = write!(
                        out,
                        r#"<span class="fname">{esc_name}</span></div></td><td class="col-size" title="{} bytes">{}</td>"#,
                        c.size,
                        format_size(c.size)
                    );
                    if !hide_download {
                        out.push_str(r#"<td class="col-act"></td>"#);
                    }
                    out.push_str("</tr>");
                } else {
                    let _ = write!(
                        out,
                        r#"<tr><td class="col-name"><a class="row-link" href="/s/{token}/d?path={enc}">"#
                    );
                    write_file_icon(out, &c.name, false);
                    let _ = write!(
                        out,
                        r#"<span class="fname">{esc_name}</span></a></td><td class="col-size" title="{} bytes">{}</td><td class="col-act"><a class="icon-btn" href="/s/{token}/d?path={enc}" aria-label="Download {esc_name}" title="Download">{ICON_DOWNLOAD}</a></td></tr>"#,
                        c.size,
                        format_size(c.size)
                    );
                }
            }

            out.push_str("</tbody></table>");
            if sorted.is_empty() {
                let _ = write!(
                    out,
                    r#"<div class="empty-state empty-sub">{ICON_FOLDER_EMPTY}<span>This folder is empty</span></div>"#
                );
            }
        }

        write_summary(out, children);
        out.push_str("</section></main>");
    })
}

pub fn file_page(
    token: &str,
    segments: &[String],
    name: &str,
    size: u64,
    hide_download: bool,
) -> String {
    document(name, "app-body", |out| {
        out.push_str(r#"<header class="topbar"><div class="topbar-inner">"#);
        if segments.is_empty() {
            let _ = write!(
                out,
                r#"<div class="brand">{ICON_CLOUD}<span class="brand-title">Shared file</span></div>"#
            );
        } else {
            let _ = write!(
                out,
                r#"<a class="brand" href="/s/{token}">{ICON_CLOUD}<span class="brand-title">Shared folder</span></a>"#
            );
        }
        if hide_download {
            out.push_str(r#"<span class="topbar-pill">View only</span>"#);
        }
        out.push_str("</div></header>");
        out.push_str(r#"<main class="container container-narrow">"#);
        if !segments.is_empty() {
            write_breadcrumbs(
                out,
                token,
                "Shared folder",
                &segments[..segments.len() - 1],
                Some(name),
                " breadcrumbs-card",
            );
        }
        out.push_str(r#"<section class="sheet file-card">"#);
        out.push_str(r#"<div class="file-hero">"#);
        write_file_icon(out, name, true);
        out.push_str("</div>");
        let _ = write!(
            out,
            r#"<h1 class="file-title">{}</h1><p class="file-meta" title="{size} bytes">{}</p>"#,
            escape_html(name),
            format_size(size)
        );
        if hide_download {
            let _ = write!(
                out,
                r#"<div class="notice-bar notice-center">{ICON_LOCK_SM}<span>Downloading is disabled for this share.</span></div>"#
            );
        } else {
            let enc = escape_q(&encode_path(segments));
            let _ = write!(
                out,
                r#"<a class="btn-primary btn-download" href="/s/{token}/d?path={enc}">{ICON_DOWNLOAD}<span>Download</span></a>"#
            );
        }
        out.push_str("</section></main>");
    })
}

pub fn error_page(title: &str, message: &str) -> String {
    document(title, "auth-body", |out| {
        let _ = write!(out, r#"<div class="auth-brand">{ICON_CLOUD}</div>"#);
        out.push_str(r#"<main class="auth-card">"#);
        let _ = write!(
            out,
            r#"<div class="badge-icon badge-err">{ICON_ALERT}</div>"#
        );
        let _ = write!(
            out,
            r#"<h1 class="auth-title">{}</h1><p class="subtitle">{}</p>"#,
            escape_html(title),
            escape_html(message)
        );
        out.push_str("</main>");
        out.push_str(r#"<p class="auth-foot">Read-only public share</p>"#);
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, is_dir: bool, size: u64, hide_download: bool) -> Entry {
        Entry {
            name: name.to_string(),
            is_dir,
            size,
            hide_download,
        }
    }

    #[test]
    fn formats_human_sizes() {
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(5), "5 B");
        assert_eq!(format_size(1023), "1023 B");
        assert_eq!(format_size(1024), "1.0 KB");
        assert_eq!(format_size(1536), "1.5 KB");
        assert_eq!(format_size(40_960), "40 KB");
        assert_eq!(format_size(1_048_576), "1.0 MB");
        assert_eq!(format_size(1_610_612_736), "1.5 GB");
        assert_eq!(format_size(u64::MAX), "16384 PB");
    }

    #[test]
    fn folder_page_sorts_folders_first_escapes_html_and_renders_breadcrumbs() {
        let here = vec!["Docs".to_string(), "2026".to_string()];
        let children = vec![
            entry("zeta.txt", false, 2048, false),
            entry("Alpha", true, 0, false),
            entry("a <script><b>\"'x.pdf", false, u64::MAX, false),
            entry("beta", true, 0, false),
            entry("notes.md", false, 1024, false),
        ];
        let html = folder_page("tok123", "My Share", &here, &children, false);

        let pos_alpha = html.find("Alpha").unwrap();
        let pos_beta = html.find("beta").unwrap();
        let pos_pdf = html
            .find("a &lt;script&gt;&lt;b&gt;&quot;&#39;x.pdf")
            .unwrap();
        let pos_notes = html.find("notes.md").unwrap();
        let pos_zeta = html.find("zeta.txt").unwrap();
        assert!(pos_alpha < pos_beta);
        assert!(pos_beta < pos_pdf);
        assert!(pos_pdf < pos_notes);
        assert!(pos_notes < pos_zeta);

        assert!(!html.contains("<script>"));
        assert!(!html.contains("<b>"));

        assert!(html.contains(r#"href="/s/tok123""#));
        assert!(html.contains(r#"href="/s/tok123?path=%2FDocs""#));
        assert!(html.contains(r#"aria-current="page">2026</span>"#));
        assert!(html.contains("2 folders, 3 files &middot; 16384 PB"));
    }

    #[test]
    fn folder_page_hides_download_links_and_handles_empty() {
        let children = vec![
            entry("secret.pdf", false, 500, false),
            entry("sub", true, 0, false),
        ];
        let hidden_folder = folder_page("tok123", "Shared", &[], &children, true);
        assert!(!hidden_folder.contains("/d?path="));
        assert!(hidden_folder.contains("Downloading is disabled"));
        assert!(hidden_folder.contains("View only"));

        let mixed = vec![
            entry("locked.pdf", false, 500, true),
            entry("open.txt", false, 200, false),
        ];
        let partial = folder_page("tok123", "Shared", &[], &mixed, false);
        assert!(partial.contains("locked.pdf"));
        assert!(!partial.contains("/d?path=%2Flocked.pdf"));
        assert!(partial.contains("/d?path=%2Fopen.txt"));

        let empty_root = folder_page("tok123", "Shared", &[], &[], false);
        assert!(empty_root.contains("This folder is empty"));
        assert!(empty_root.contains("Empty folder"));

        let empty_sub = folder_page("tok123", "Shared", &["sub".to_string()], &[], false);
        assert!(empty_sub.contains("This folder is empty"));
        assert!(empty_sub.contains(r#"href="/s/tok123""#));
        assert!(empty_sub.contains(">..</span>"));
    }

    #[test]
    fn file_page_renders_download_or_disabled_notice() {
        let segs = vec!["dir".to_string(), "report.pdf".to_string()];
        let open = file_page("tok123", &segs, "report.pdf", 1536, false);
        assert!(open.contains(r#"href="/s/tok123/d?path=%2Fdir%2Freport.pdf""#));
        assert!(open.contains("1.5 KB"));
        assert!(open.contains(r#"title="1536 bytes""#));
        assert!(open.contains(r#"href="/s/tok123?path=%2Fdir""#));
        assert!(open.contains(r#"aria-current="page">report.pdf</span>"#));

        let locked = file_page("tok123", &segs, "report.pdf", 1536, true);
        assert!(!locked.contains("/d?path="));
        assert!(locked.contains("Downloading is disabled"));
        assert!(locked.contains("View only"));
    }

    #[test]
    fn unlock_and_error_pages_escape_and_toggle_error_banner() {
        let prompt = unlock_page("tok123", false);
        assert!(prompt.contains(r#"type="password""#));
        assert!(prompt.contains(r#"action="/s/tok123/unlock""#));
        assert!(!prompt.contains("That password is not correct."));

        let retry = unlock_page("tok123", true);
        assert!(retry.contains("That password is not correct."));
        assert!(retry.contains(r#"role="alert""#));

        let err = error_page("Bad <Title>", "Msg with \"quotes\" & 'apos'");
        assert!(err.contains("Bad &lt;Title&gt;"));
        assert!(err.contains("Msg with &quot;quotes&quot; &amp; &#39;apos&#39;"));
        assert!(!err.contains("<Title>"));
    }
}
