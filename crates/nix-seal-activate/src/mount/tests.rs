use super::{MAX_LINE, find_line};

const GOOD: &str = "36 25 0:33 / /run/nix-seal rw,nosuid,nodev,noexec,relatime shared:9 master:1 \
                    - tmpfs nix-seal rw,size=16384k,mode=751,noswap";

fn problem(line: &str) -> Option<String> {
    let table =
        format!("3 1 0:2 / /a rw - proc proc rw\n{line}\n361 1 0:2 / /b rw - proc proc rw\n");
    super::problem(&find_line(table.as_bytes(), 36).unwrap())
}

#[test]
fn accepts_what_mount_makes() {
    assert_eq!(problem(GOOD), None);
    // The tags in the middle are optional.
    assert_eq!(problem(&GOOD.replace(" shared:9 master:1", "")), None);
}

#[test]
fn names_what_is_wrong() {
    for (from, to, expected) in [
        ("rw,nosuid", "ro,nosuid", "option rw is missing"),
        ("nosuid,", "", "option nosuid is missing"),
        ("nodev,", "", "option nodev is missing"),
        ("noexec,", "", "option noexec is missing"),
        (",noswap", "", "option noswap is missing"),
        ("noswap", "noswapped", "option noswap is missing"),
        ("tmpfs", "ext4", "file system ext4 instead of tmpfs"),
        ("36 25", "37 25", "not listed in /proc/self/mountinfo"),
        (" - ", " ", "not listed in /proc/self/mountinfo"),
    ] {
        assert_eq!(problem(&GOOD.replace(from, to)).as_deref(), Some(expected));
    }
    // An option of the file system does not count as one of the mount.
    let swapped = GOOD
        .replace("noexec,", "")
        .replace("noswap", "noswap,noexec");
    assert_eq!(
        problem(&swapped).as_deref(),
        Some("option noexec is missing")
    );
}

#[test]
fn many_and_long_mounts_of_others_change_nothing() {
    let other = "7 1 0:2 / /home/u/m rw - fuse x rw\n".repeat(600_000); // over 16 MiB
    let max = usize::try_from(MAX_LINE).unwrap();
    // A long line that would continue as ours if it were cut.
    let long = format!(
        "8 {}{}\n",
        "x".repeat(max - 2),
        GOOD.replace("noswap", "forged")
    );
    let table = format!("{other}{long}{GOOD}\n");
    assert_eq!(find_line(table.as_bytes(), 36).unwrap().trim_end(), GOOD);
    assert_eq!(find_line(long.as_bytes(), 36).unwrap(), "");
}
