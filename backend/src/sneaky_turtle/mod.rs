use libp2p::{ identity::Keypair, Multiaddr, PeerId };

pub struct User {
  id: PeerId,
  addrs: Vec<Multiaddr>,
  name: String
}

impl User {
  pub fn new(keypair: &Keypair, name: String) -> Self {
    Self {
      id: PeerId::from(keypair.public()),
      addrs: Vec::new(),
      name: name,
    }
  }
}

pub mod encryption;
pub mod identity;
