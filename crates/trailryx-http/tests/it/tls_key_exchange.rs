//! Which key exchange a real handshake through this crate's client ends up with.
//!
//! The far side is a real rustls server on loopback, built with its own provider
//! so that what it offers is chosen by the test and not by whatever this crate
//! configures. `testdata/` holds a throwaway authority and one leaf for
//! `pq.trailryx.test`, valid for a century; the authority's private key was
//! discarded the moment the leaf was signed, so nothing else can be issued under
//! it.

use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{NamedGroup, ServerConfig, ServerConnection};
use trailryx_http::tls::Tls;

const CA_PEM: &[u8] = include_bytes!("../../testdata/ca.pem");
const LEAF_PEM: &[u8] = include_bytes!("../../testdata/leaf.pem");
const LEAF_KEY: &[u8] = include_bytes!("../../testdata/leaf.key");
const SERVER_NAME: &str = "pq.trailryx.test";

/// A bound on every wait below. Invariant 18.
const PATIENCE: Duration = Duration::from_secs(5);

/// Serve one handshake on loopback offering exactly `groups`, and report the
/// group it settled on.
fn server_offering(
    groups: Vec<&'static dyn SupportedKxGroup>,
) -> (std::net::SocketAddr, mpsc::Receiver<Option<NamedGroup>>) {
    let provider = CryptoProvider {
        kx_groups: groups,
        ..aws_lc_rs::default_provider()
    };
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(LEAF_PEM)
        .collect::<Result<_, _>>()
        .expect("the leaf parses");
    let key = PrivateKeyDer::from_pem_slice(LEAF_KEY).expect("the leaf key parses");
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .expect("a server config");
    let config = Arc::new(config);

    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a port");
    let addr = listener.local_addr().expect("an address");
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
                break;
            }
        }
        let _ = tx.send(conn.negotiated_key_exchange_group().map(|g| g.name()));
    });
    (addr, rx)
}

/// Connect through this crate's own client and report what both ends saw.
fn handshake_against(groups: Vec<&'static dyn SupportedKxGroup>) -> (NamedGroup, NamedGroup) {
    let (addr, server_saw) = server_offering(groups);
    let roots: Vec<Vec<u8>> = CertificateDer::pem_slice_iter(CA_PEM)
        .map(|c| c.expect("the authority parses").to_vec())
        .collect();
    let (tls, accepted) = Tls::with_roots(&roots);
    assert_eq!(accepted, 1, "the test authority was not accepted");

    let socket = TcpStream::connect_timeout(&addr, PATIENCE).expect("a connection");
    socket
        .set_read_timeout(Some(PATIENCE))
        .expect("a read bound");
    socket
        .set_write_timeout(Some(PATIENCE))
        .expect("a write bound");
    let mut stream = tls.wrap(SERVER_NAME, socket).expect("a TLS session");
    while stream.conn.is_handshaking() {
        stream
            .conn
            .complete_io(&mut stream.sock)
            .expect("the handshake completes");
    }
    let client_saw = stream
        .conn
        .negotiated_key_exchange_group()
        .expect("a completed handshake has a group")
        .name();
    let server_saw = server_saw
        .recv_timeout(PATIENCE)
        .expect("the server reported")
        .expect("the server completed its handshake");
    (client_saw, server_saw)
}

/// A peer that offers the hybrid gets the hybrid. On a client that is only
/// told "aws-lc-rs" and not which groups to put first, rustls offers X25519
/// first and a server that follows the client's order never gets to choose
/// ML-KEM, which is the failure this test was written red against.
#[test]
fn a_server_offering_the_hybrid_is_met_with_the_hybrid() {
    let (client, server) = handshake_against(vec![
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::X25519,
    ]);
    assert_eq!(client, NamedGroup::X25519MLKEM768);
    assert_eq!(server, NamedGroup::X25519MLKEM768);
}

/// Preferring the hybrid must not cost the connection to a peer that has
/// never heard of it: most object stores on the internet today.
#[test]
fn a_classical_only_server_still_connects_over_x25519() {
    let (client, server) = handshake_against(vec![aws_lc_rs::kx_group::X25519]);
    assert_eq!(client, NamedGroup::X25519);
    assert_eq!(server, NamedGroup::X25519);
}

/// The third group on the list, for a peer that offers neither of the first
/// two. Some hardware-backed and FIPS-mode terminators are P-256 only.
#[test]
fn a_p256_only_server_still_connects_over_secp256r1() {
    let (client, server) = handshake_against(vec![aws_lc_rs::kx_group::SECP256R1]);
    assert_eq!(client, NamedGroup::secp256r1);
    assert_eq!(server, NamedGroup::secp256r1);
}
