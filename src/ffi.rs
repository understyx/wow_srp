#![allow(clippy::not_unsafe_ptr_arg_deref)]
#![allow(missing_docs)]

use crate::client::{SrpClient, SrpClientChallenge};
use crate::key::{
    PROOF_LENGTH, PUBLIC_KEY_LENGTH, SALT_LENGTH,
    SESSION_KEY_LENGTH,
};
use crate::normalized_string::NormalizedString;
use crate::server::{SrpProof, SrpServer, SrpVerifier};
use crate::PublicKey;
use std::os::raw::c_char;
use std::ffi::CStr;
use std::ptr;

#[no_mangle]
pub unsafe extern "C" fn wow_srp_normalized_string_new(
    s: *const c_char,
    out: *mut *mut NormalizedString,
) -> bool {
    if s.is_null() || out.is_null() {
        return false;
    }

    let c_str = CStr::from_ptr(s);
    let r_str = match c_str.to_str() {
        Ok(s) => s,
        Err(_) => return false,
    };

    match NormalizedString::new(r_str) {
        Ok(ns) => {
            *out = Box::into_raw(Box::new(ns));
            true
        }
        Err(_) => false,
    }
}

#[no_mangle]
pub unsafe extern "C" fn wow_srp_normalized_string_free(ns: *mut NormalizedString) {
    if !ns.is_null() {
        drop(Box::from_raw(ns));
    }
}

#[no_mangle]
pub unsafe extern "C" fn wow_srp_verifier_from_username_and_password(
    username: *const NormalizedString,
    password: *const NormalizedString,
) -> *mut SrpVerifier {
    if username.is_null() || password.is_null() {
        return ptr::null_mut();
    }

    let username = (*username).clone();
    let password = (*password).clone();

    let verifier = SrpVerifier::from_username_and_password(username, password);
    Box::into_raw(Box::new(verifier))
}

#[no_mangle]
pub unsafe extern "C" fn wow_srp_verifier_free(v: *mut SrpVerifier) {
    if !v.is_null() {
        drop(Box::from_raw(v));
    }
}

#[no_mangle]
pub unsafe extern "C" fn wow_srp_verifier_salt(
    v: *const SrpVerifier,
    out_salt: *mut [u8; SALT_LENGTH as usize],
) {
    if !v.is_null() && !out_salt.is_null() {
        *out_salt = *(*v).salt();
    }
}

#[no_mangle]
pub unsafe extern "C" fn wow_srp_verifier_password_verifier(
    v: *const SrpVerifier,
    out_verifier: *mut [u8; PUBLIC_KEY_LENGTH as usize],
) {
    if !v.is_null() && !out_verifier.is_null() {
        *out_verifier = *(*v).password_verifier();
    }
}

#[no_mangle]
pub unsafe extern "C" fn wow_srp_verifier_into_proof(v: *const SrpVerifier) -> *mut SrpProof {
    if v.is_null() {
        return ptr::null_mut();
    }

    let v = (*v).clone();
    let proof = v.into_proof();
    Box::into_raw(Box::new(proof))
}

#[no_mangle]
pub unsafe extern "C" fn wow_srp_proof_free(p: *mut SrpProof) {
    if !p.is_null() {
        drop(Box::from_raw(p));
    }
}

#[no_mangle]
pub unsafe extern "C" fn wow_srp_proof_server_public_key(
    p: *const SrpProof,
    out_public_key: *mut [u8; PUBLIC_KEY_LENGTH as usize],
) {
    if !p.is_null() && !out_public_key.is_null() {
        *out_public_key = *(*p).server_public_key();
    }
}

#[no_mangle]
pub unsafe extern "C" fn wow_srp_proof_into_server(
    p: *const SrpProof,
    client_public_key: *const [u8; PUBLIC_KEY_LENGTH as usize],
    client_proof: *const [u8; PROOF_LENGTH as usize],
    out_server: *mut *mut SrpServer,
    out_server_proof: *mut [u8; PROOF_LENGTH as usize],
) -> bool {
    if p.is_null() || client_public_key.is_null() || client_proof.is_null() || out_server.is_null() || out_server_proof.is_null() {
        return false;
    }

    let p = (*p).clone();
    let cp_key = match PublicKey::from_le_bytes(*client_public_key) {
        Ok(k) => k,
        Err(_) => return false,
    };

    match p.into_server(cp_key, *client_proof) {
        Ok((server, server_proof)) => {
            *out_server = Box::into_raw(Box::new(server));
            *out_server_proof = server_proof;
            true
        }
        Err(_) => false,
    }
}

#[no_mangle]
pub unsafe extern "C" fn wow_srp_server_free(s: *mut SrpServer) {
    if !s.is_null() {
        drop(Box::from_raw(s));
    }
}

#[no_mangle]
pub unsafe extern "C" fn wow_srp_server_session_key(
    s: *const SrpServer,
    out_session_key: *mut [u8; SESSION_KEY_LENGTH as usize],
) {
    if !s.is_null() && !out_session_key.is_null() {
        *out_session_key = *(*s).session_key();
    }
}

// Client FFI

#[no_mangle]
pub unsafe extern "C" fn wow_srp_client_challenge_new(
    username: *const NormalizedString,
    password: *const NormalizedString,
    generator: u8,
    large_safe_prime: *const [u8; PUBLIC_KEY_LENGTH as usize],
    server_public_key: *const [u8; PUBLIC_KEY_LENGTH as usize],
    salt: *const [u8; SALT_LENGTH as usize],
) -> *mut SrpClientChallenge {
    if username.is_null() || password.is_null() || large_safe_prime.is_null() || server_public_key.is_null() || salt.is_null() {
        return ptr::null_mut();
    }

    let username = (*username).clone();
    let password = (*password).clone();
    let sp_key = match PublicKey::from_le_bytes(*server_public_key) {
        Ok(k) => k,
        Err(_) => return ptr::null_mut(),
    };

    let challenge = SrpClientChallenge::new(
        username,
        password,
        generator,
        *large_safe_prime,
        sp_key,
        *salt,
    );

    Box::into_raw(Box::new(challenge))
}

#[no_mangle]
pub unsafe extern "C" fn wow_srp_client_challenge_free(c: *mut SrpClientChallenge) {
    if !c.is_null() {
        drop(Box::from_raw(c));
    }
}

#[no_mangle]
pub unsafe extern "C" fn wow_srp_client_challenge_client_public_key(
    c: *const SrpClientChallenge,
    out_public_key: *mut [u8; PUBLIC_KEY_LENGTH as usize],
) {
    if !c.is_null() && !out_public_key.is_null() {
        *out_public_key = *(*c).client_public_key();
    }
}

#[no_mangle]
pub unsafe extern "C" fn wow_srp_client_challenge_client_proof(
    c: *const SrpClientChallenge,
    out_proof: *mut [u8; PROOF_LENGTH as usize],
) {
    if !c.is_null() && !out_proof.is_null() {
        *out_proof = *(*c).client_proof();
    }
}

#[no_mangle]
pub unsafe extern "C" fn wow_srp_client_challenge_verify_server_proof(
    c: *const SrpClientChallenge,
    server_proof: *const [u8; PROOF_LENGTH as usize],
) -> *mut SrpClient {
    if c.is_null() || server_proof.is_null() {
        return ptr::null_mut();
    }

    let c = (*c).clone();
    match c.verify_server_proof(*server_proof) {
        Ok(client) => Box::into_raw(Box::new(client)),
        Err(_) => ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn wow_srp_client_free(c: *mut SrpClient) {
    if !c.is_null() {
        drop(Box::from_raw(c));
    }
}

#[no_mangle]
pub unsafe extern "C" fn wow_srp_client_session_key(
    c: *const SrpClient,
    out_session_key: *mut [u8; SESSION_KEY_LENGTH as usize],
) {
    if !c.is_null() && !out_session_key.is_null() {
        *out_session_key = *(*c).session_key();
    }
}
