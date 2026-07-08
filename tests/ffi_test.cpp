#include "wow_srp.h"
#include <iostream>
#include <cassert>
#include <cstring>

int main() {
    NormalizedString *username = nullptr;
    NormalizedString *password = nullptr;

    bool res = wow_srp_normalized_string_new("Alice", &username);
    assert(res && username);
    res = wow_srp_normalized_string_new("password123", &password);
    assert(res && password);

    // Server setup
    SrpVerifier *verifier = wow_srp_verifier_from_username_and_password(username, password);
    assert(verifier);

    uint8_t salt[WOW_SRP_SALT_LENGTH];
    wow_srp_verifier_salt(verifier, salt);

    SrpProof *server_proof_step = wow_srp_verifier_into_proof(verifier);
    assert(server_proof_step);

    uint8_t server_public_key[WOW_SRP_PUBLIC_KEY_LENGTH];
    wow_srp_proof_server_public_key(server_proof_step, server_public_key);

    // Client setup
    uint8_t large_safe_prime[32] = {
        0xb7, 0x9b, 0x3e, 0x2a, 0x87, 0x82, 0x3c, 0xab, 0x8f, 0x5e, 0xbf, 0xbf, 0x8e, 0xb1, 0x01, 0x08,
        0x53, 0x50, 0x06, 0x29, 0x8b, 0x5b, 0xad, 0xbd, 0x5b, 0x53, 0xe1, 0x89, 0x5e, 0x64, 0x4b, 0x89
    };
    uint8_t generator = 7;

    SrpClientChallenge *client_challenge = wow_srp_client_challenge_new(
        username, password, generator, large_safe_prime, server_public_key, salt
    );
    assert(client_challenge);

    uint8_t client_public_key[WOW_SRP_PUBLIC_KEY_LENGTH];
    wow_srp_client_challenge_client_public_key(client_challenge, client_public_key);

    uint8_t client_proof[WOW_SRP_PROOF_LENGTH];
    wow_srp_client_challenge_client_proof(client_challenge, client_proof);

    // Server: verify client and get server proof
    SrpServer *server = nullptr;
    uint8_t server_proof[WOW_SRP_PROOF_LENGTH];
    res = wow_srp_proof_into_server(server_proof_step, client_public_key, client_proof, &server, server_proof);
    if (!res) {
        std::cerr << "wow_srp_proof_into_server failed" << std::endl;
        return 1;
    }
    assert(server);

    // Client: verify server proof and get client session
    SrpClient *client = wow_srp_client_challenge_verify_server_proof(client_challenge, server_proof);
    assert(client);

    // Verify session keys match
    uint8_t server_session_key[WOW_SRP_SESSION_KEY_LENGTH];
    uint8_t client_session_key[WOW_SRP_SESSION_KEY_LENGTH];
    wow_srp_server_session_key(server, server_session_key);
    wow_srp_client_session_key(client, client_session_key);

    assert(memcmp(server_session_key, client_session_key, WOW_SRP_SESSION_KEY_LENGTH) == 0);

    std::cout << "FFI SRP6 flow successful!" << std::endl;

    // Cleanup
    wow_srp_normalized_string_free(username);
    wow_srp_normalized_string_free(password);
    wow_srp_verifier_free(verifier);
    wow_srp_proof_free(server_proof_step);
    wow_srp_client_challenge_free(client_challenge);
    wow_srp_server_free(server);
    wow_srp_client_free(client);

    return 0;
}
