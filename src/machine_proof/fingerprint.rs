//! The fingerprint of a machine with no usable hardware key: what names the
//! machine and not only its disk, hashed (designs/credentials.md, "The
//! machine proof"). It is the host's own word: it shows a moved disk or a
//! restored backup, not a forgery.
use std::path::Path;

use atem_client::encoding::Hash32;

const LABEL: &str = "atem-machine-fingerprint-v1";

/// This machine's fingerprint. A Mac's is of its platform UUID alone, which
/// is the machine id there and belongs to the board.
pub fn value() -> Hash32 {
    let id = crate::machine_key::machine_id();
    if cfg!(target_os = "linux") {
        linux(Path::new("/"), &id)
    } else {
        Hash32::of_enc(&[LABEL.as_bytes(), id.as_bytes()])
    }
}

/// A Linux machine's, `/sys` and `/proc` read under `root`: the machine id,
/// the DMI names an ordinary user can read, the board's serial number in the
/// device tree, each empty where there is none, then the wired cards'
/// permanent addresses, each once.
fn linux(root: &Path, machine_id: &str) -> Hash32 {
    let read = |path: String| {
        let text = std::fs::read_to_string(root.join(path)).unwrap_or_default();
        text.trim_matches(|c: char| c == '\0' || c.is_whitespace())
            .to_string()
    };
    let mut fields = vec![LABEL.to_string(), machine_id.to_string()];
    for name in ["sys_vendor", "product_name", "board_vendor", "board_name"] {
        fields.push(read(format!("sys/class/dmi/id/{name}")));
    }
    fields.push(read("proc/device-tree/serial-number".into()));
    let cards = std::fs::read_dir(root.join("sys/class/net"));
    let mut addresses: Vec<String> = cards
        .into_iter()
        .flatten()
        .flatten()
        .filter(|card| is_wired(&card.path()))
        .map(|card| {
            read(format!(
                "sys/class/net/{}/address",
                card.file_name().display()
            ))
        })
        .collect();
    addresses.sort();
    addresses.dedup();
    fields.extend(addresses);
    let fields: Vec<&[u8]> = fields.iter().map(String::as_bytes).collect();
    Hash32::of_enc(&fields)
}

/// A network card of the machine itself: with a device (a bridge or a tunnel
/// has none), not wireless, and not on USB. Its address is the one it was
/// made with (`NET_ADDR_PERM`): not drawn at each boot, nor given to it, as a
/// bond does.
fn is_wired(card: &Path) -> bool {
    let on_usb = |device: std::path::PathBuf| {
        device.iter().any(|part| {
            let part = part.to_string_lossy();
            let bus = part.strip_prefix("usb");
            bus.is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        })
    };
    let permanent = std::fs::read_to_string(card.join("addr_assign_type"));
    permanent.is_ok_and(|kind| kind.trim() == "0")
        && !card.join("wireless").exists()
        && card
            .join("device")
            .canonicalize()
            .is_ok_and(|device| !on_usb(device))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{create_dir_all, write};
    use std::os::unix::fs::symlink;

    /// A folder that stands for a machine's `/`.
    struct Root(tempfile::TempDir);

    impl Root {
        fn new() -> Root {
            let machine = Root(tempfile::tempdir().unwrap());
            machine.dmi("sys_vendor", "ASUSTeK COMPUTER INC.\n");
            machine.dmi("product_name", "NUC14\n");
            machine
        }

        fn dmi(&self, name: &str, text: &str) {
            let dir = self.0.path().join("sys/class/dmi/id");
            create_dir_all(&dir).unwrap();
            write(dir.join(name), text).unwrap();
        }

        /// A network card at `device` under `/sys/devices`, or one without a
        /// device.
        fn card(&self, name: &str, device: Option<&str>, address: &str) -> std::path::PathBuf {
            let sys = self.0.path().join("sys");
            let card = match device {
                Some(device) => sys.join("devices").join(device).join("net").join(name),
                None => sys.join("devices/virtual/net").join(name),
            };
            create_dir_all(&card).unwrap();
            if device.is_some() {
                symlink("../..", card.join("device")).unwrap();
            }
            write(card.join("address"), format!("{address}\n")).unwrap();
            write(card.join("addr_assign_type"), "0\n").unwrap();
            create_dir_all(sys.join("class/net")).unwrap();
            symlink(&card, sys.join("class/net").join(name)).unwrap();
            card
        }

        fn fingerprint(&self) -> Hash32 {
            linux(self.0.path(), "0123456789abcdef")
        }
    }

    #[test]
    fn it_hashes_exactly_these_fields() {
        let machine = Root::new();
        machine.card("eno2", Some("pci0000:00/0000:00:1f.6"), "aa:00:00:00:00:02");
        machine.card("eno1", Some("pci0000:00/0000:01:00.0"), "aa:00:00:00:00:01");
        let expected = Hash32::of_enc(&[
            b"atem-machine-fingerprint-v1",
            b"0123456789abcdef",
            b"ASUSTeK COMPUTER INC.",
            b"NUC14",
            b"",
            b"",
            b"",
            b"aa:00:00:00:00:01",
            b"aa:00:00:00:00:02",
        ]);
        assert_eq!(machine.fingerprint(), expected);
        assert_eq!(machine.fingerprint(), expected, "the same twice");

        // A board with a device tree has its serial number there.
        let board = tempfile::tempdir().unwrap();
        let tree = board.path().join("proc/device-tree");
        create_dir_all(&tree).unwrap();
        write(tree.join("serial-number"), "1000000012345678\0").unwrap();
        assert_eq!(
            linux(board.path(), "id"),
            Hash32::of_enc(&[
                b"atem-machine-fingerprint-v1",
                b"id",
                b"",
                b"",
                b"",
                b"",
                b"1000000012345678",
            ])
        );
    }

    /// The disk moved: the same machine id, other cards.
    #[test]
    fn a_disk_in_another_machine_has_another() {
        let (here, there) = (Root::new(), Root::new());
        let slot = Some("pci0000:00/0000:00:1f.6");
        here.card("eno2", slot, "aa:00:00:00:00:02");
        there.card("eno2", slot, "bb:00:00:00:00:02");
        assert_ne!(here.fingerprint(), there.fingerprint());
    }

    #[test]
    fn what_comes_and_goes_does_not_change_it() {
        let machine = Root::new();
        machine.card("eno2", Some("pci0000:00/0000:00:1f.6"), "aa:00:00:00:00:02");
        let before = machine.fingerprint();
        let usb = "pci0000:00/0000:00:14.0/usb2/2-1/2-1:1.0";
        machine.card("enx0050", Some(usb), "cc:00:00:00:00:01");
        machine.card("docker0", None, "dd:00:00:00:00:01");
        let wifi = machine.card("wlo1", Some("pci0000:00/0000:00:14.3"), "ee:00:00:00:00:01");
        create_dir_all(wifi.join("wireless")).unwrap();
        // One that draws its address at each boot, one a bond gave its own.
        for (slot, kind) in [("0000:02:00.0", "1\n"), ("0000:03:00.0", "3\n")] {
            let device = format!("pci0000:00/{slot}");
            let card = machine.card(slot, Some(&device), "ff:00:00:00:00:01");
            write(card.join("addr_assign_type"), kind).unwrap();
        }
        // A virtual machine's second card with the first one's address.
        let twin = Some("pci0001:00/0001:00:02.0");
        machine.card("enP1s1", twin, "aa:00:00:00:00:02");
        assert_eq!(machine.fingerprint(), before);
    }

    #[test]
    fn this_machines_is_the_same_twice() {
        assert_eq!(value(), value());
    }
}
