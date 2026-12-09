//! @file mailbox.rs
//! @brief The relay's store-and-forward storage: encrypted blobs waiting for offline people.
//!
//! Layout: `<data-dir>/mailbox/<tag>/<millis>-<random>`, one file per blob, written atomically
//! and readable by the owner only. A mailbox is a directory named by its tag (a hash of the
//! recipient's PeerId, see `mailbox_proto`). Nothing else is stored: no sender, no names, no
//! index. The blob itself is sealed to the recipient, so the relay cannot read it.
//!
//! Everything is bounded: blob size, items and bytes per mailbox, bytes in total, and age.
//! Callers pass the current time so tests do not have to wait.

use std::{
  fs,
  io::Write,
  path::{ Path, PathBuf },
};

use rand::RngCore;

use crate::mailbox_proto::{ is_tag, MailboxItem, MAX_BLOB_BYTES, MAX_FETCH_BYTES };

/// How much the relay is willing to keep (from the dashboard settings).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
  /// Items older than this are deleted.
  pub ttl_ms: u64,
  /// Items per mailbox.
  pub max_items: usize,
  /// Bytes per mailbox.
  pub max_bytes: u64,
  /// Bytes in all mailboxes together.
  pub total_bytes: u64,
}

/// What the dashboard shows.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct Stats {
  pub mailboxes: usize,
  pub items: usize,
  pub bytes: u64,
}

/// Why a deposit was turned away. The text is shown to the sender.
#[derive(Debug, PartialEq, Eq)]
pub struct Refusal(pub &'static str);

pub struct Mailbox {
  root: PathBuf,
  limits: Limits,
  /// Bytes currently stored, kept in step with every change (recounted by `open`).
  total: u64,
}

/// `<13 digits of unix millis>-<16 hex>`: sorts oldest first, and cannot contain a path separator.
fn is_item_id(id: &str) -> bool {
  let b = id.as_bytes();
  b.len() == 30 && b[13] == b'-' && b[..13].iter().all(u8::is_ascii_digit) && b[14..].iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

fn item_time(id: &str) -> u64 {
  id.get(..13).and_then(|t| t.parse().ok()).unwrap_or(0)
}

fn tmp_name(name: &str) -> bool {
  name.ends_with(".tmp")
}

impl Mailbox {
  /// @brief Opens (and creates) the store, counting what is already in it.
  pub fn open(root: &Path, limits: Limits) -> std::io::Result<Self> {
    create_private_dir(root)?;
    let mut store = Self { root: root.to_path_buf(), limits, total: 0 };
    store.total = store.stats().bytes;
    Ok(store)
  }

  pub fn set_limits(&mut self, limits: Limits) {
    self.limits = limits;
  }

  /// @brief Stores `blob` in mailbox `tag`.
  pub fn deposit(&mut self, tag: &str, blob: &[u8], now_ms: u64) -> Result<String, Refusal> {
    if !is_tag(tag) {
      return Err(Refusal("invalid mailbox"));
    }
    if blob.is_empty() || blob.len() > MAX_BLOB_BYTES {
      return Err(Refusal("message too large for this mailbox"));
    }
    let dir = self.root.join(tag);
    let (items, bytes) = Self::measure(&dir);
    if items >= self.limits.max_items || bytes + blob.len() as u64 > self.limits.max_bytes {
      return Err(Refusal("this mailbox is full"));
    }
    if self.total + blob.len() as u64 > self.limits.total_bytes {
      return Err(Refusal("this relay's mailbox storage is full"));
    }

    let mut random = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut random);
    let id = format!("{now_ms:013}-{}", random.iter().map(|b| format!("{b:02x}")).collect::<String>());
    debug_assert!(is_item_id(&id));

    create_private_dir(&dir).map_err(|_| Refusal("the relay could not store the message"))?;
    let tmp = dir.join(format!("{id}.tmp"));
    write_private(&tmp, blob).map_err(|_| Refusal("the relay could not store the message"))?;
    if fs::rename(&tmp, dir.join(&id)).is_err() {
      let _ = fs::remove_file(&tmp);
      return Err(Refusal("the relay could not store the message"));
    }
    self.total += blob.len() as u64;
    Ok(id)
  }

  /// @brief The oldest waiting items of mailbox `tag` (at most `MAX_FETCH_BYTES`) and whether
  ///        more remain. Items past their lifetime are removed instead of returned.
  pub fn fetch(&mut self, tag: &str, now_ms: u64) -> (Vec<MailboxItem>, bool) {
    if !is_tag(tag) {
      return (Vec::new(), false);
    }
    let dir = self.root.join(tag);
    let mut out = Vec::new();
    let mut size = 0usize;
    for id in Self::ids(&dir) {
      if self.expired(&id, now_ms) {
        self.remove(&dir, &id);
        continue;
      }
      let Ok(blob) = fs::read(dir.join(&id)) else { continue };
      if !out.is_empty() && size + blob.len() > MAX_FETCH_BYTES {
        return (out, true);
      }
      size += blob.len();
      out.push(MailboxItem { id, blob });
    }
    (out, false)
  }

  /// @brief Deletes the listed items of mailbox `tag`; returns how many existed.
  pub fn delete(&mut self, tag: &str, ids: &[String]) -> u32 {
    if !is_tag(tag) {
      return 0;
    }
    let dir = self.root.join(tag);
    let mut count = 0;
    for id in ids.iter().filter(|id| is_item_id(id)) {
      count += u32::from(self.remove(&dir, id));
    }
    let _ = fs::remove_dir(&dir); // only succeeds when empty
    count
  }

  /// @brief Removes everything past its lifetime from every mailbox; returns how many items went.
  pub fn sweep(&mut self, now_ms: u64) -> usize {
    let mut removed = 0;
    for dir in Self::mailbox_dirs(&self.root) {
      for id in Self::ids(&dir) {
        if self.expired(&id, now_ms) {
          removed += usize::from(self.remove(&dir, &id));
        }
      }
      let _ = fs::remove_dir(&dir);
    }
    removed
  }

  pub fn stats(&self) -> Stats {
    let mut stats = Stats::default();
    for dir in Self::mailbox_dirs(&self.root) {
      let (items, bytes) = Self::measure(&dir);
      if items > 0 {
        stats.mailboxes += 1;
        stats.items += items;
        stats.bytes += bytes;
      }
    }
    stats
  }

  // ----------------------------------------------------------------------- helpers

  fn expired(&self, id: &str, now_ms: u64) -> bool {
    now_ms.saturating_sub(item_time(id)) > self.limits.ttl_ms
  }

  fn remove(&mut self, dir: &Path, id: &str) -> bool {
    let path = dir.join(id);
    let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    if fs::remove_file(&path).is_ok() {
      self.total = self.total.saturating_sub(size);
      true
    } else {
      false
    }
  }

  /// Item ids of one mailbox, oldest first. Leftovers of interrupted writes are ignored.
  fn ids(dir: &Path) -> Vec<String> {
    let mut ids: Vec<String> = fs::read_dir(dir)
      .map(|rd| rd.filter_map(|e| e.ok()?.file_name().into_string().ok()).filter(|n| !tmp_name(n) && is_item_id(n)).collect())
      .unwrap_or_default();
    ids.sort();
    ids
  }

  fn measure(dir: &Path) -> (usize, u64) {
    Self::ids(dir).iter().fold((0, 0), |(n, b), id| (n + 1, b + fs::metadata(dir.join(id)).map(|m| m.len()).unwrap_or(0)))
  }

  fn mailbox_dirs(root: &Path) -> Vec<PathBuf> {
    fs::read_dir(root)
      .map(|rd| rd.filter_map(|e| e.ok()).filter(|e| e.file_name().to_str().map_or(false, is_tag)).map(|e| e.path()).collect())
      .unwrap_or_default()
  }
}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
  use std::os::unix::fs::{ DirBuilderExt, PermissionsExt };
  fs::DirBuilder::new().recursive(true).mode(0o700).create(path)?;
  fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
  fs::create_dir_all(path)
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
  let mut options = fs::OpenOptions::new();
  options.write(true).create_new(true);
  #[cfg(unix)]
  {
    use std::os::unix::fs::OpenOptionsExt;
    options.mode(0o600);
  }
  let mut file = options.open(path)?;
  file.write_all(bytes)?;
  file.sync_all()
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::mailbox_proto::mailbox_tag;

  const DAY: u64 = 24 * 3600 * 1000;

  fn limits() -> Limits {
    Limits { ttl_ms: 7 * DAY, max_items: 3, max_bytes: 1000, total_bytes: 2500 }
  }

  fn scratch() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("st-mailbox-test-{}", rand::random::<u64>()));
    fs::create_dir_all(&dir).unwrap();
    dir
  }

  fn open(dir: &Path) -> Mailbox {
    Mailbox::open(&dir.join("mailbox"), limits()).unwrap()
  }

  #[test]
  fn what_is_deposited_comes_out_oldest_first_and_goes_away_when_deleted() {
    let dir = scratch();
    let mut store = open(&dir);
    let tag = mailbox_tag("bob");
    let first = store.deposit(&tag, b"one", 1_000_000_000_000).unwrap();
    let second = store.deposit(&tag, b"two", 1_000_000_000_500).unwrap();

    let (items, more) = store.fetch(&tag, 1_000_000_001_000);
    assert!(!more);
    assert_eq!(items.iter().map(|i| i.blob.clone()).collect::<Vec<_>>(), vec![b"one".to_vec(), b"two".to_vec()]);
    assert_eq!(items[0].id, first);
    assert_eq!(store.fetch(&tag, 1_000_000_001_000).0.len(), 2, "fetching does not delete");

    assert_eq!(store.delete(&tag, &[first.clone(), first]), 1, "a second delete finds nothing");
    assert_eq!(store.fetch(&tag, 1_000_000_001_000).0.iter().map(|i| i.id.clone()).collect::<Vec<_>>(), vec![second.clone()]);
    assert_eq!(store.delete(&tag, &[second]), 1);
    assert_eq!(store.stats(), Stats::default());
    assert!(!dir.join("mailbox").join(&tag).exists(), "empty mailboxes leave no trace");
  }

  #[test]
  fn mailboxes_are_separate() {
    let dir = scratch();
    let mut store = open(&dir);
    let (bob, carol) = (mailbox_tag("bob"), mailbox_tag("carol"));
    store.deposit(&bob, b"for bob", 1_000_000_000_000).unwrap();
    assert!(store.fetch(&carol, 1_000_000_000_001).0.is_empty());
    let id = store.fetch(&bob, 1_000_000_000_001).0[0].id.clone();
    assert_eq!(store.delete(&carol, &[id]), 0, "Carol cannot delete Bob's item");
    assert_eq!(store.fetch(&bob, 1_000_000_000_001).0.len(), 1);
  }

  #[test]
  fn limits_are_enforced_with_a_reason() {
    let dir = scratch();
    let mut store = open(&dir);
    let tag = mailbox_tag("bob");
    let t = 1_000_000_000_000;
    assert_eq!(store.deposit(&tag, b"", t), Err(Refusal("message too large for this mailbox")));
    assert_eq!(store.deposit(&tag, &vec![0u8; MAX_BLOB_BYTES + 1], t), Err(Refusal("message too large for this mailbox")));
    assert_eq!(store.deposit("nope", b"x", t), Err(Refusal("invalid mailbox")));

    store.deposit(&tag, &[1u8; 400], t).unwrap();
    store.deposit(&tag, &[1u8; 400], t + 1).unwrap();
    assert_eq!(store.deposit(&tag, &[1u8; 400], t + 2), Err(Refusal("this mailbox is full")), "per-mailbox bytes (1000)");
    store.deposit(&tag, &[1u8; 100], t + 3).unwrap();
    assert_eq!(store.deposit(&tag, b"x", t + 4), Err(Refusal("this mailbox is full")), "per-mailbox items (3)");

    // 900 bytes used; two more mailboxes fill the 2500-byte total.
    store.deposit(&mailbox_tag("carol"), &[1u8; 900], t).unwrap();
    store.deposit(&mailbox_tag("dave"), &[1u8; 700], t).unwrap();
    assert_eq!(store.deposit(&mailbox_tag("erin"), &[1u8; 100], t), Err(Refusal("this relay's mailbox storage is full")));
  }

  #[test]
  fn old_items_expire_on_fetch_and_on_sweep() {
    let dir = scratch();
    let mut store = open(&dir);
    let (bob, carol) = (mailbox_tag("bob"), mailbox_tag("carol"));
    let t = 1_000_000_000_000;
    store.deposit(&bob, b"old", t).unwrap();
    store.deposit(&bob, b"new", t + 6 * DAY).unwrap();
    store.deposit(&carol, b"old", t).unwrap();

    let (items, _) = store.fetch(&bob, t + 8 * DAY);
    assert_eq!(items.len(), 1, "the 8-day-old item is gone");
    assert_eq!(items[0].blob, b"new");

    assert_eq!(store.sweep(t + 8 * DAY), 1, "Carol's expired item");
    assert_eq!(store.stats().items, 1);
    assert_eq!(store.stats().bytes, 3);
  }

  #[test]
  fn a_big_mailbox_is_handed_over_in_parts() {
    let dir = scratch();
    let mut store = Mailbox::open(&dir.join("mailbox"), Limits { max_items: 100, max_bytes: u64::MAX, total_bytes: u64::MAX, ..limits() }).unwrap();
    let tag = mailbox_tag("bob");
    let blob = vec![9u8; MAX_BLOB_BYTES];
    for i in 0..40u64 {
      store.deposit(&tag, &blob, 1_000_000_000_000 + i).unwrap();
    }
    let (first, more) = store.fetch(&tag, 1_000_000_001_000);
    assert!(more);
    assert_eq!(first.len(), MAX_FETCH_BYTES / MAX_BLOB_BYTES);
    let ids: Vec<String> = first.iter().map(|i| i.id.clone()).collect();
    store.delete(&tag, &ids);
    assert_eq!(store.fetch(&tag, 1_000_000_001_000).0.len(), 8, "the rest follows");
  }

  #[test]
  fn nothing_outside_the_store_can_be_reached_and_data_survives_a_restart() {
    let dir = scratch();
    let mut store = open(&dir);
    let tag = mailbox_tag("bob");
    store.deposit(&tag, b"keep me", 1_000_000_000_000).unwrap();
    let outside = dir.join("secret.txt");
    fs::write(&outside, b"do not touch").unwrap();

    assert_eq!(store.delete(&tag, &["../../secret.txt".to_string(), "../secret.txt".into(), "x".into()]), 0);
    assert!(store.fetch("../..", 1).0.is_empty());
    assert!(outside.exists());

    let mut again = open(&dir);
    assert_eq!(again.stats().items, 1);
    assert_eq!(again.fetch(&tag, 1_000_000_000_001).0[0].blob, b"keep me");
    assert_eq!(again.deposit(&tag, &[0u8; 994], 1_000_000_000_002), Err(Refusal("this mailbox is full")), "byte count survives the restart");

    #[cfg(unix)]
    {
      use std::os::unix::fs::PermissionsExt;
      let file = fs::read_dir(dir.join("mailbox").join(&tag)).unwrap().next().unwrap().unwrap().path();
      assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
      assert_eq!(fs::metadata(dir.join("mailbox")).unwrap().permissions().mode() & 0o777, 0o700);
    }
  }

  #[test]
  fn leftovers_of_interrupted_writes_are_ignored() {
    let dir = scratch();
    let mut store = open(&dir);
    let tag = mailbox_tag("bob");
    store.deposit(&tag, b"ok", 1_000_000_000_000).unwrap();
    fs::write(dir.join("mailbox").join(&tag).join("1000000000000-0000000000000000.tmp"), b"half").unwrap();
    assert_eq!(store.fetch(&tag, 1_000_000_000_001).0.len(), 1);
    assert_eq!(store.stats().items, 1);
  }
}
