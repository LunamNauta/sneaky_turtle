//! @file sealed.rs
//! @brief The "sealed sender" envelope: everything about a message is hidden from everyone but
//!        its recipient.
//!
//! On the wire an envelope is one encrypted blob (`SealedEnvelope`). It names neither the
//! sender nor the recipient, and its size reveals only a size bucket, not the message length:
//!
//! ```text
//! envelope.encrypted = seal_box( pad( Inner ), recipient_enc_key )
//! Inner = { s: sender PeerId, t: sent_at ms, p: Payload as JSON text, g: signature }
//! g = Ed25519( sender_key, "..." | s | recipient PeerId | t | p )
//! ```
//!
//! * A relay mailbox, or anybody who captures the blob, learns nothing but its size bucket.
//! * The recipient decrypts first (only it can), then looks the sender up in ITS OWN contact
//!   list and verifies the signature with the stored key - never with a key from the blob.
//! * The recipient is bound inside the signature, so a blob that was decrypted by its rightful
//!   recipient cannot be re-encrypted and passed on to somebody else.
//! * Padding hides the length: plaintexts are grown to the next power of two (at least 1 KiB),
//!   so "ok" and a 600-character paragraph look the same on the wire.

use base64::{ engine::general_purpose::STANDARD as B64, Engine as _ };
use libp2p::{ identity::PublicKey as IdentityPublic, PeerId };
use serde::{ Deserialize, Serialize };
use x25519_dalek::PublicKey as X25519Public;

use super::{ key32, now_ms };
use crate::{
  crypto::{ encryption, identity },
  error::{ AppError, AppResult },
  network::protocol::{ Payload, SealedEnvelope },
  state::Core,
};

/// Smallest padded plaintext. Every message below this size looks identical on the wire.
pub const MIN_BUCKET: usize = 1024;
/// Largest plaintext we are willing to open (a decompression-bomb style guard for strangers).
pub const MAX_PLAINTEXT: usize = 4 * 1024 * 1024;
/// Envelopes older than this are refused when they come out of a mailbox (replay window).
pub const MAX_AGE_MS: i64 = 15 * 24 * 60 * 60 * 1000;

/// What is inside the encrypted blob.
#[derive(Serialize, Deserialize)]
struct Inner {
  /// Sender PeerId.
  s: String,
  /// Time the sender sealed it (ms since epoch).
  t: i64,
  /// The `Payload` as JSON text. Kept as text so the signature covers exactly these bytes.
  p: String,
  /// Base64 Ed25519 signature.
  g: String,
}

/// @brief A successfully opened envelope.
#[derive(Debug)]
pub struct Opened {
  /// Verified sender (the signature matched the key we have stored for this PeerId).
  pub sender: String,
  pub sent_at: i64,
  pub payload: Payload,
}

/// @brief Size of the padded plaintext for `len` bytes of content (4 bytes hold the length).
pub fn padded_len(len: usize) -> usize {
  (len + 4).max(MIN_BUCKET).next_power_of_two()
}

fn pad(data: &[u8]) -> Vec<u8> {
  let mut out = Vec::with_capacity(padded_len(data.len()));
  out.extend_from_slice(&(data.len() as u32).to_be_bytes());
  out.extend_from_slice(data);
  out.resize(padded_len(data.len()), 0);
  out
}

fn unpad(buf: &[u8]) -> AppResult<&[u8]> {
  let bad = || AppError::Invalid("Malformed message".into());
  let head: [u8; 4] = buf.get(..4).and_then(|b| b.try_into().ok()).ok_or_else(bad)?;
  let len = u32::from_be_bytes(head) as usize;
  buf.get(4..4 + len).ok_or_else(bad)
}

fn signing_input(sender: &str, recipient: &str, sent_at: i64, payload: &str) -> Vec<u8> {
  let mut out = b"sneaky_turtle-sealed-sender-v2\0".to_vec();
  out.extend_from_slice(sender.as_bytes());
  out.push(0);
  out.extend_from_slice(recipient.as_bytes());
  out.push(0);
  out.extend_from_slice(&sent_at.to_be_bytes());
  out.extend_from_slice(payload.as_bytes());
  out
}

/// @brief Seals `payload` for one recipient.
/// @param recipient     Recipient PeerId (only used inside the signature, never sent in the clear).
/// @param recipient_enc Recipient's X25519 public key bytes.
pub fn seal(core: &Core, recipient: &PeerId, recipient_enc: &[u8], payload: &Payload) -> AppResult<SealedEnvelope> {
  let key = X25519Public::from(key32(recipient_enc)?);
  let text = serde_json::to_string(payload).map_err(|e| AppError::Internal(e.to_string()))?;

  let sender = core.peer_id.to_string();
  let sent_at = now_ms();
  let signature = identity::sign(&signing_input(&sender, &recipient.to_string(), sent_at, &text), &core.keypair)?;
  let inner = Inner { s: sender, t: sent_at, p: text, g: B64.encode(signature) };

  let plaintext = serde_json::to_vec(&inner).map_err(|e| AppError::Internal(e.to_string()))?;
  Ok(SealedEnvelope { encrypted: encryption::encrypt(&pad(&plaintext), &key)? })
}

/// @brief Decrypts an envelope, then verifies who sent it.
/// @param lookup Finds the stored identity key of a PeerId in OUR database; an error means
///               "we do not know this person" and is returned as is.
/// @note  A blob that does not decrypt was not meant for us (or was damaged): the reason says so
///        without revealing anything else.
pub fn open(
  core: &Core,
  envelope: &SealedEnvelope,
  lookup: impl FnOnce(&str) -> AppResult<IdentityPublic>,
) -> AppResult<Opened> {
  let padded = encryption::decrypt(&envelope.encrypted, &core.enc_secret)
    .map_err(|_| AppError::Invalid("Message could not be decrypted".into()))?;
  if padded.len() > MAX_PLAINTEXT {
    return Err(AppError::Invalid("Message is too large".into()));
  }
  let inner: Inner = serde_json::from_slice(unpad(&padded)?).map_err(|_| AppError::Invalid("Malformed message".into()))?;

  let key = lookup(&inner.s)?;
  let signature = B64.decode(&inner.g).map_err(|_| AppError::Invalid("Message signature is invalid".into()))?;
  let signed = signing_input(&inner.s, &core.peer_id.to_string(), inner.t, &inner.p);
  if !identity::verify(&signed, &signature, &key) {
    return Err(AppError::Invalid("Message signature is invalid".into()));
  }
  // Only now, with the author known, is the payload parsed.
  let payload = serde_json::from_str(&inner.p).map_err(|_| AppError::Invalid("Malformed message".into()))?;
  Ok(Opened { sender: inner.s, sent_at: inner.t, payload })
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::testutil::{ befriend, test_core };

  fn lookup_from(core: &Core) -> impl FnOnce(&str) -> AppResult<IdentityPublic> + '_ {
    move |peer: &str| {
      let contact = core.db.with(|c| crate::storage::contacts::get(c, peer))?.ok_or_else(|| AppError::Invalid("Unknown sender".into()))?;
      Ok(identity::decode_public(&contact.identity_public)?)
    }
  }

  fn direct(body: &str) -> Payload {
    Payload::Direct { id: "m1".into(), body: body.into() }
  }

  #[test]
  fn padding_hides_the_length_inside_a_bucket() {
    assert_eq!(padded_len(0), 1024);
    assert_eq!(padded_len(1020), 1024);
    assert_eq!(padded_len(1021), 2048, "4 bytes of length header must still fit");
    assert_eq!(padded_len(5000), 8192);
    for n in [0usize, 1, 100, 1020, 1021, 3000, 70_000] {
      let padded = pad(&vec![7u8; n]);
      assert_eq!(padded.len(), padded_len(n));
      assert_eq!(unpad(&padded).unwrap().len(), n, "length {n} survives the round trip");
    }
    assert!(unpad(&[0, 0, 0, 9, 1]).is_err(), "length field beyond the buffer");
    assert!(unpad(&[1]).is_err());
  }

  #[test]
  fn envelopes_of_different_lengths_look_alike() {
    let (alice, bob) = (test_core("alice"), test_core("bob"));
    let short = seal(&alice, &bob.peer_id, bob.enc_public.as_bytes(), &direct("ok")).unwrap();
    let longer = seal(&alice, &bob.peer_id, bob.enc_public.as_bytes(), &direct(&"x".repeat(400))).unwrap();
    assert_eq!(short.encrypted.ciphertext.len(), longer.encrypted.ciphertext.len());
  }

  #[test]
  fn the_wire_form_names_nobody() {
    let (alice, bob) = (test_core("alice"), test_core("bob"));
    let envelope = seal(&alice, &bob.peer_id, bob.enc_public.as_bytes(), &direct("hello")).unwrap();
    let wire = serde_json::to_string(&envelope).unwrap();
    for secret in [alice.peer_id.to_string(), bob.peer_id.to_string(), "hello".to_string(), "Direct".to_string()] {
      assert!(!wire.contains(&secret), "{secret} appears in the clear");
    }
    assert!(!wire.contains("sender") && !wire.contains("recipient"));
  }

  #[test]
  fn the_recipient_learns_the_sender_from_inside() {
    let (alice, bob) = (test_core("alice"), test_core("bob"));
    befriend(&alice, &bob);
    let envelope = seal(&alice, &bob.peer_id, bob.enc_public.as_bytes(), &direct("hi")).unwrap();
    let opened = open(&bob, &envelope, lookup_from(&bob)).unwrap();
    assert_eq!(opened.sender, alice.peer_id.to_string());
    assert!((now_ms() - opened.sent_at).abs() < 10_000);
    assert!(matches!(opened.payload, Payload::Direct { ref body, .. } if body == "hi"));
  }

  #[test]
  fn only_the_recipient_can_open_and_it_cannot_be_passed_on() {
    let (alice, bob, carol) = (test_core("alice"), test_core("bob"), test_core("carol"));
    befriend(&alice, &bob);
    befriend(&alice, &carol);
    befriend(&bob, &carol);
    let for_bob = seal(&alice, &bob.peer_id, bob.enc_public.as_bytes(), &direct("secret")).unwrap();

    // Carol cannot read what was sealed for Bob.
    assert!(open(&carol, &for_bob, lookup_from(&carol)).is_err());

    // Bob (malicious) re-seals Alice's exact inner message for Carol: the signature names Bob.
    let padded = encryption::decrypt(&for_bob.encrypted, &bob.enc_secret).unwrap();
    let forwarded = SealedEnvelope {
      encrypted: encryption::encrypt(&padded, &X25519Public::from(key32(carol.enc_public.as_bytes()).unwrap())).unwrap(),
    };
    let err = open(&carol, &forwarded, lookup_from(&carol)).unwrap_err();
    assert!(err.to_string().contains("signature"), "{err}");
  }

  #[test]
  fn damage_unknown_senders_and_forged_inner_fields_are_refused() {
    let (alice, bob, mallory) = (test_core("alice"), test_core("bob"), test_core("mallory"));
    befriend(&alice, &bob);

    let mut damaged = seal(&alice, &bob.peer_id, bob.enc_public.as_bytes(), &direct("hi")).unwrap();
    damaged.encrypted.ciphertext[5] ^= 1;
    assert!(open(&bob, &damaged, lookup_from(&bob)).unwrap_err().to_string().contains("decrypted"));

    // Bob has never heard of Mallory.
    let unknown = seal(&mallory, &bob.peer_id, bob.enc_public.as_bytes(), &direct("hi")).unwrap();
    assert!(open(&bob, &unknown, lookup_from(&bob)).unwrap_err().to_string().contains("Unknown sender"));

    // Mallory claims to be Alice: she can seal to Bob, but cannot sign as Alice.
    let text = serde_json::to_string(&direct("pay me")).unwrap();
    let forged = Inner { s: alice.peer_id.to_string(), t: now_ms(), p: text.clone(), g: B64.encode(identity::sign(&signing_input(&alice.peer_id.to_string(), &bob.peer_id.to_string(), now_ms(), &text), &mallory.keypair).unwrap()) };
    let bytes = pad(&serde_json::to_vec(&forged).unwrap());
    let envelope = SealedEnvelope { encrypted: encryption::encrypt(&bytes, &X25519Public::from(key32(bob.enc_public.as_bytes()).unwrap())).unwrap() };
    assert!(open(&bob, &envelope, lookup_from(&bob)).unwrap_err().to_string().contains("signature"));
  }
}
