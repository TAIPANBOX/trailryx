//! Which key exchange the federation transport ends up with, on both ends.
//!
//! The rule under test: a TLS endpoint of this crate meets a peer that offers
//! the hybrid X25519MLKEM768 with the hybrid, and still connects to a peer that
//! offers only X25519. The far side in each test is plain rustls on loopback,
//! built with a provider chosen here, so what the peer offers is decided by the
//! test rather than by anything this crate configures.
//!
//! Why the client half is the one that bites: a rustls server takes the first
//! group on the CLIENT's list that it supports, so the side that decides is the
//! one that asks. A client told only "aws-lc-rs" puts X25519 first unless the
//! `prefer-post-quantum` feature happens to be on somewhere in the build, and
//! nothing in this workspace turns it on.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::mpsc;

use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConfig, ServerConnection,
};
use trailryx_federation_grpc::{GrpcPeer, ServedProof, serve};

use crate::across_two_environments::{Federation, PATIENCE, loopback};

fn provider_offering(groups: Vec<&'static dyn SupportedKxGroup>) -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: groups,
        ..aws_lc_rs::default_provider()
    })
}

fn chain(pem: &str) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<_, _>>()
        .expect("a certificate chain")
}

fn key(pem: &str) -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_slice(pem.as_bytes()).expect("a private key")
}

// ---------------------------------------------------------------------------
// The answering side: `serve`, asked by a client that offers `groups`
// ---------------------------------------------------------------------------

/// Complete a mutual-TLS handshake with a running `serve` peer, offering
/// exactly `groups`, and report the group the handshake settled on.
fn group_served_to_a_client_offering(groups: Vec<&'static dyn SupportedKxGroup>) -> NamedGroup {
    let federation = Federation::new();
    let peer = serve(
        loopback(),
        Vec::new(),
        ServedProof::Full,
        federation.server_identity("peer-a.example"),
    )
    .expect("a serving peer");
    let me = federation.client_identity("composer.example");

    let mut roots = RootCertStore::empty();
    for ca in chain(&me.server_ca_pem) {
        roots.add(ca).expect("the federation authority");
    }
    let mut config = ClientConfig::builder_with_provider(provider_offering(groups))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots)
        .with_client_auth_cert(chain(&me.cert_pem), key(&me.key_pem))
        .expect("a client config");
    config.alpn_protocols = vec![b"h2".to_vec()];

    let name = ServerName::try_from("peer-a.example").expect("a name");
    let mut conn = ClientConnection::new(Arc::new(config), name).expect("a client connection");
    let mut socket = TcpStream::connect_timeout(&peer.addr(), PATIENCE).expect("a connection");
    socket
        .set_read_timeout(Some(PATIENCE))
        .expect("a read bound");
    socket
        .set_write_timeout(Some(PATIENCE))
        .expect("a write bound");
    while conn.is_handshaking() {
        conn.complete_io(&mut socket)
            .expect("the handshake completes");
    }
    conn.negotiated_key_exchange_group()
        .expect("a completed handshake has a group")
        .name()
}

#[test]
fn the_federation_server_meets_a_hybrid_client_with_the_hybrid() {
    let group = group_served_to_a_client_offering(vec![
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::X25519,
    ]);
    assert_eq!(group, NamedGroup::X25519MLKEM768);
}

#[test]
fn the_federation_server_still_serves_a_classical_only_client_over_x25519() {
    let group = group_served_to_a_client_offering(vec![aws_lc_rs::kx_group::X25519]);
    assert_eq!(group, NamedGroup::X25519);
}

// ---------------------------------------------------------------------------
// The asking side: `GrpcPeer::connect`, against a server that offers `groups`
// ---------------------------------------------------------------------------

/// An HTTP/2 server's opening: an empty SETTINGS frame, then the ACK of the
/// client's. Enough for the client's connection setup to finish, so that
/// `connect` returning `Ok` means what it says.
const H2_SETTINGS_AND_ACK: [u8; 18] = [
    0, 0, 0, 4, 0, 0, 0, 0, 0, // SETTINGS, no parameters
    0, 0, 0, 4, 1, 0, 0, 0, 0, // SETTINGS with ACK
];

/// Run `GrpcPeer::connect` against a rustls server on loopback that offers
/// exactly `groups`, and report whether it connected and which group the server
/// saw.
fn group_the_client_negotiates_with_a_server_offering(
    groups: Vec<&'static dyn SupportedKxGroup>,
) -> (bool, NamedGroup) {
    let federation = Federation::new();
    let (cert_pem, key_pem) = federation.ca.issue("peer-b.example");
    let mut config = ServerConfig::builder_with_provider(provider_offering(groups))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(chain(&cert_pem), key(&key_pem))
        .expect("a server config");
    config.alpn_protocols = vec![b"h2".to_vec()];
    let config = Arc::new(config);

    let listener = TcpListener::bind(loopback()).expect("a port");
    let addr: SocketAddr = listener.local_addr().expect("an address");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let Ok((mut socket, _)) = listener.accept() else {
            return;
        };
        let _ = socket.set_read_timeout(Some(PATIENCE));
        let _ = socket.set_write_timeout(Some(PATIENCE));
        let mut conn = ServerConnection::new(config).expect("a server connection");
        while conn.is_handshaking() {
            if conn.complete_io(&mut socket).is_err() {
                return;
            }
        }
        let _ = tx.send(conn.negotiated_key_exchange_group().map(|g| g.name()));
        let _ = conn.writer().write_all(&H2_SETTINGS_AND_ACK);
        // Keep the session up until the client is done with it. The read
        // timeout above bounds this.
        let mut sink = [0u8; 4096];
        loop {
            match conn.complete_io(&mut socket) {
                Ok((0, 0)) | Err(_) => return,
                Ok(_) => {
                    let _ = conn.reader().read(&mut sink);
                }
            }
        }
    });

    let connected = GrpcPeer::connect(
        "peer-b.example",
        addr,
        federation.client_identity("composer.example"),
        PATIENCE,
    )
    .is_ok();
    let group = rx
        .recv_timeout(PATIENCE)
        .expect("the server reported its handshake")
        .expect("the server completed its handshake");
    (connected, group)
}

#[test]
fn the_federation_client_negotiates_the_hybrid_when_the_server_offers_it() {
    let (connected, group) = group_the_client_negotiates_with_a_server_offering(vec![
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::X25519,
    ]);
    assert_eq!(group, NamedGroup::X25519MLKEM768);
    assert!(connected, "the client did not finish connecting");
}

#[test]
fn the_federation_client_still_connects_to_a_classical_only_server_over_x25519() {
    let (connected, group) =
        group_the_client_negotiates_with_a_server_offering(vec![aws_lc_rs::kx_group::X25519]);
    assert_eq!(group, NamedGroup::X25519);
    assert!(connected, "the client did not finish connecting");
}
