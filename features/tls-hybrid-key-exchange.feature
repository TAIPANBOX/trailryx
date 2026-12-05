# How the TLS endpoints choose a key exchange, paraphrased from the estate's post-quantum
# plan: every TLS endpoint offers the hybrid X25519MLKEM768 first, then X25519, then P-256,
# with the order pinned in code rather than left to rustls's feature flags, and a peer that
# offers only a classical group still connects. Each scenario is bound to the test that
# holds it by a `# bound:` line; scripts/feature-bindings.sh requires exactly one binding
# per scenario and a test that exists.

Feature: TLS endpoints prefer the hybrid post-quantum key exchange and still reach classical peers

  Scenario: The HTTP client meets a server that offers the hybrid with the hybrid
    Given an object store whose TLS offers X25519MLKEM768 and X25519
    When the HTTP client connects to it
    Then both ends settle on X25519MLKEM768
    # bound: a_server_offering_the_hybrid_is_met_with_the_hybrid

  Scenario: The HTTP client still reaches a server that offers only X25519
    Given an object store whose TLS offers only X25519
    When the HTTP client connects to it
    Then the handshake completes over X25519
    # bound: a_classical_only_server_still_connects_over_x25519

  Scenario: The HTTP client still reaches a server that offers only P-256
    Given an object store whose TLS offers only P-256
    When the HTTP client connects to it
    Then the handshake completes over P-256
    # bound: a_p256_only_server_still_connects_over_secp256r1

  Scenario: The federation server meets a client that offers the hybrid with the hybrid
    Given a federation peer serving over mutual TLS
    When a client offering X25519MLKEM768 and X25519 connects
    Then the handshake settles on X25519MLKEM768
    # bound: the_federation_server_meets_a_hybrid_client_with_the_hybrid

  Scenario: The federation server still serves a client that offers only X25519
    Given a federation peer serving over mutual TLS
    When a client offering only X25519 connects
    Then the handshake completes over X25519
    # bound: the_federation_server_still_serves_a_classical_only_client_over_x25519

  Scenario: The federation client negotiates the hybrid when the server offers it
    Given a server whose TLS offers X25519MLKEM768 and X25519
    When the federation client connects to it
    Then the handshake settles on X25519MLKEM768 and the client is connected
    # bound: the_federation_client_negotiates_the_hybrid_when_the_server_offers_it

  Scenario: The federation client still reaches a server that offers only X25519
    Given a server whose TLS offers only X25519
    When the federation client connects to it
    Then the handshake completes over X25519 and the client is connected
    # bound: the_federation_client_still_connects_to_a_classical_only_server_over_x25519
