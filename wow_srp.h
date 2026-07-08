#ifndef WOW_SRP_H
#define WOW_SRP_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WOW_SRP_SALT_LENGTH 32
#define WOW_SRP_PUBLIC_KEY_LENGTH 32
#define WOW_SRP_PROOF_LENGTH 20
#define WOW_SRP_SESSION_KEY_LENGTH 40

typedef struct NormalizedString NormalizedString;
typedef struct SrpVerifier SrpVerifier;
typedef struct SrpProof SrpProof;
typedef struct SrpServer SrpServer;
typedef struct SrpClientChallenge SrpClientChallenge;
typedef struct SrpClient SrpClient;

// NormalizedString
bool wow_srp_normalized_string_new(const char* s, NormalizedString** out);
void wow_srp_normalized_string_free(NormalizedString* ns);

// Server FFI
SrpVerifier* wow_srp_verifier_from_username_and_password(const NormalizedString* username, const NormalizedString* password);
void wow_srp_verifier_free(SrpVerifier* v);
void wow_srp_verifier_salt(const SrpVerifier* v, uint8_t out_salt[WOW_SRP_SALT_LENGTH]);
void wow_srp_verifier_password_verifier(const SrpVerifier* v, uint8_t out_verifier[WOW_SRP_PUBLIC_KEY_LENGTH]);
SrpProof* wow_srp_verifier_into_proof(const SrpVerifier* v);

void wow_srp_proof_free(SrpProof* p);
void wow_srp_proof_server_public_key(const SrpProof* p, uint8_t out_public_key[WOW_SRP_PUBLIC_KEY_LENGTH]);
bool wow_srp_proof_into_server(const SrpProof* p,
                               const uint8_t client_public_key[WOW_SRP_PUBLIC_KEY_LENGTH],
                               const uint8_t client_proof[WOW_SRP_PROOF_LENGTH],
                               SrpServer** out_server,
                               uint8_t out_server_proof[WOW_SRP_PROOF_LENGTH]);

void wow_srp_server_free(SrpServer* s);
void wow_srp_server_session_key(const SrpServer* s, uint8_t out_session_key[WOW_SRP_SESSION_KEY_LENGTH]);

// Client FFI
SrpClientChallenge* wow_srp_client_challenge_new(const NormalizedString* username,
                                                 const NormalizedString* password,
                                                 uint8_t generator,
                                                 const uint8_t large_safe_prime[WOW_SRP_PUBLIC_KEY_LENGTH],
                                                 const uint8_t server_public_key[WOW_SRP_PUBLIC_KEY_LENGTH],
                                                 const uint8_t salt[WOW_SRP_SALT_LENGTH]);
void wow_srp_client_challenge_free(SrpClientChallenge* c);
void wow_srp_client_challenge_client_public_key(const SrpClientChallenge* c, uint8_t out_public_key[WOW_SRP_PUBLIC_KEY_LENGTH]);
void wow_srp_client_challenge_client_proof(const SrpClientChallenge* c, uint8_t out_proof[WOW_SRP_PROOF_LENGTH]);
SrpClient* wow_srp_client_challenge_verify_server_proof(const SrpClientChallenge* c, const uint8_t server_proof[WOW_SRP_PROOF_LENGTH]);

void wow_srp_client_free(SrpClient* c);
void wow_srp_client_session_key(const SrpClient* c, uint8_t out_session_key[WOW_SRP_SESSION_KEY_LENGTH]);

#ifdef __cplusplus
}
#endif

#endif // WOW_SRP_H
