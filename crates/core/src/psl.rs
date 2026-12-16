const BLOB: &str = include_str!("../data/public_suffixes.txt");

const RULE: u8 = 1;
const WILDCARD: u8 = 2;
const EXCEPTION: u8 = 4;

fn lower_bound(key: &[u8]) -> usize {
    let blob = BLOB.as_bytes();
    let (mut lo, mut hi) = (0, blob.len());
    while lo < hi {
        let start = blob[..(lo + hi) / 2]
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |n| n + 1);
        if line_key(start) < key {
            lo = start + blob[start..].iter().position(|&b| b == b'\n').unwrap() + 1;
        } else {
            hi = start;
        }
    }
    lo
}

fn line_key(start: usize) -> &'static [u8] {
    let blob = BLOB.as_bytes();
    if start >= blob.len() {
        return &[];
    }
    let end = blob[start..].iter().position(|&b| b == b'\t').unwrap() + start;
    &blob[start..end]
}

fn node(key: &[u8], scratch: &mut Vec<u8>) -> (u8, bool) {
    let blob = BLOB.as_bytes();
    let mut kinds = 0;
    let mut at = lower_bound(key);
    while at < blob.len() && line_key(at) == key {
        kinds |= match blob[at + key.len() + 1] {
            b'=' => RULE,
            b'*' => WILDCARD,
            _ => EXCEPTION,
        };
        at += key.len() + 3;
    }
    scratch.clear();
    scratch.extend_from_slice(key);
    scratch.push(b'.');
    let child = lower_bound(scratch);
    (kinds, line_key(child).starts_with(scratch))
}

fn suffix_labels(labels: &[&[u8]]) -> usize {
    let mut path = Vec::new();
    let mut scratch = Vec::new();
    let mut info = 0;
    let mut node_kinds = 0;
    for (i, label) in labels.iter().enumerate() {
        if i > 0 {
            path.push(b'.');
        }
        path.extend_from_slice(label);
        let (kinds, has_children) = node(&path, &mut scratch);
        if kinds == 0 && !has_children {
            if i == 0 || node_kinds & WILDCARD != 0 {
                return i + 1;
            }
            return info;
        }
        if kinds & EXCEPTION != 0 {
            return i;
        }
        if kinds & RULE != 0 || i == 0 {
            info = i + 1;
        }
        node_kinds = kinds;
    }
    info
}

fn suffix_len(name: &[u8]) -> usize {
    let labels: Vec<&[u8]> = name.rsplit(|&b| b == b'.').collect();
    let count = suffix_labels(&labels);
    labels[..count].iter().map(|l| l.len()).sum::<usize>() + count.saturating_sub(1)
}

pub(crate) fn suffix(name: &str) -> Option<&str> {
    let bytes = name.as_bytes();
    let fqdn = bytes.ends_with(b".");
    let body = if fqdn {
        &bytes[..bytes.len() - 1]
    } else {
        bytes
    };
    let len = suffix_len(body) + usize::from(fqdn);
    (len != 0).then(|| &name[name.len() - len..])
}

pub(crate) fn domain(name: &str) -> Option<&str> {
    let suffix = suffix(name)?;
    let name_len = name.len();
    let suffix_len = suffix.len();
    if name_len < suffix_len + 2 {
        return None;
    }
    let before = &name[..name_len - (1 + suffix_len)];
    let root_label = before.rsplit('.').next()?;
    let domain = &name[name_len - (root_label.len() + 1 + suffix_len)..];
    Some(
        domain
            .strip_suffix('.')
            .filter(|_| name.ends_with('.'))
            .unwrap_or(domain),
    )
}
