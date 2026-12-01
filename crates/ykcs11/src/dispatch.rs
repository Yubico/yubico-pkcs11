/*
 * Copyright 2026 Yubico AB
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

use crate::backend::G_ENGINE;
use common::debug;
use common::function_list::{RealFunctions, build_function_list, build_function_list_3_2};
use common::yk_dbg;
use pkcs11_sys::*;

/// Brackets a call into `G_ENGINE` with entry/exit tracing output.
macro_rules! traced {
    ($name:literal, $body:expr) => {{
        yk_dbg!("{}: in", $name);
        let rv: CK_RV = $body;
        yk_dbg!("{}: out, rv={}", $name, rv);
        rv
    }};
}

/// Forwards `yubikit`'s own `log::debug!`/`log::info!` calls containing APDU-level
/// data to stderr, gated by the same `YKCS11_DBG` verbosity switch as `yk_dbg!`
struct ForwardingLogger;

impl log::Log for ForwardingLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        if metadata.level() == log::Level::Trace {
            debug::is_trace_verbose()
        } else {
            debug::is_verbose()
        }
    }

    fn log(&self, record: &log::Record) {
        if self.enabled(record.metadata()) {
            eprintln!(
                "DBG: [{}] {}: {}",
                record.level(),
                record.target(),
                record.args()
            );
        }
    }

    fn flush(&self) {}
}

static LOGGER: ForwardingLogger = ForwardingLogger;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_Initialize(pInitArgs: CK_VOID_PTR) -> CK_RV {
    unsafe {
        let dbg_level: u8 = std::env::var("YKCS11_DBG")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        debug::set_verbose(dbg_level);

        // // Unlike yubikit's own interactive callers (e.g. the ykman CLI),
        // // ykcs11 is a PKCS#11 provider module meant to coexist with other
        // // consumers of the same token, and should connect in shared mode
        // // (SCARD_SHARE_SHARED), no exclusive
        // // attempt. Without this, PcscSmartCardConnection::open() tries
        // // exclusive access first (yubikit/src/platform/pcsc.rs), and on a
        // // reader another process (e.g. GnuPG's scdaemon) already holds,
        // // every one of its 10 retries fails, burning ~900ms of sleep before
        // // falling back to shared -- this is yubikit's own documented escape
        // // hatch for that loop, so set it unless the caller already did.
        // if std::env::var_os("YKMAN_NO_EXLUSIVE").is_none() {
        //     std::env::set_var("YKMAN_NO_EXLUSIVE", "1");
        // }

        // Ignore the error: harmless if a logger is already installed (e.g.
        // a second C_Initialize after C_Finalize).
        let _ = log::set_logger(&LOGGER);
        log::set_max_level(if debug::is_trace_verbose() {
            log::LevelFilter::Trace
        } else {
            log::LevelFilter::Debug
        });
        traced!("C_Initialize", G_ENGINE.initialize(pInitArgs))
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_Finalize(pReserved: CK_VOID_PTR) -> CK_RV {
    unsafe { traced!("C_Finalize", G_ENGINE.finalize(pReserved)) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetInfo(pInfo: CK_INFO_PTR) -> CK_RV {
    unsafe { traced!("C_GetInfo", G_ENGINE.get_info(pInfo)) }
}

unsafe extern "C" fn get_info_3_2(pInfo: CK_INFO_PTR) -> CK_RV {
    unsafe {
        traced!(
            "C_GetInfo",
            G_ENGINE.get_info_with_cryptoki_version(
                pInfo,
                (CRYPTOKI_VERSION_MAJOR as u8, CRYPTOKI_VERSION_MINOR as u8),
            )
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetFunctionList(ppFunctionList: *mut CK_FUNCTION_LIST_PTR) -> CK_RV {
    unsafe {
        traced!(
            "C_GetFunctionList",
            G_ENGINE.get_function_list(ppFunctionList, &G_FUNCTION_LIST)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetInterfaceList(
    pInterfacesList: CK_INTERFACE_PTR,
    pulCount: CK_ULONG_PTR,
) -> CK_RV {
    unsafe {
        traced!(
            "C_GetInterfaceList",
            G_ENGINE.get_interface_list(pInterfacesList, pulCount, &G_INTERFACES.0)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetInterface(
    pInterfaceName: CK_UTF8CHAR_PTR,
    pVersion: CK_VERSION_PTR,
    ppInterface: CK_INTERFACE_PTR_PTR,
    flags: CK_FLAGS,
) -> CK_RV {
    unsafe {
        traced!(
            "C_GetInterface",
            G_ENGINE.get_interface(pInterfaceName, pVersion, ppInterface, &G_INTERFACES.0)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetSlotList(
    tokenPresent: CK_BBOOL,
    pSlotList: CK_SLOT_ID_PTR,
    pulCount: CK_ULONG_PTR,
) -> CK_RV {
    unsafe {
        traced!(
            "C_GetSlotList",
            G_ENGINE.get_slot_list(tokenPresent, pSlotList, pulCount)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetSlotInfo(slotID: CK_SLOT_ID, pInfo: CK_SLOT_INFO_PTR) -> CK_RV {
    unsafe { traced!("C_GetSlotInfo", G_ENGINE.get_slot_info(slotID, pInfo)) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetTokenInfo(slotID: CK_SLOT_ID, pInfo: CK_TOKEN_INFO_PTR) -> CK_RV {
    unsafe { traced!("C_GetTokenInfo", G_ENGINE.get_token_info(slotID, pInfo)) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetMechanismList(
    slotID: CK_SLOT_ID,
    pMechanismList: CK_MECHANISM_TYPE_PTR,
    pulCount: CK_ULONG_PTR,
) -> CK_RV {
    unsafe {
        traced!(
            "C_GetMechanismList",
            G_ENGINE.get_mechanism_list(slotID, pMechanismList, pulCount)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetMechanismInfo(
    slotID: CK_SLOT_ID,
    mechanismType: CK_MECHANISM_TYPE,
    pInfo: CK_MECHANISM_INFO_PTR,
) -> CK_RV {
    unsafe {
        traced!(
            "C_GetMechanismInfo",
            G_ENGINE.get_mechanism_info(slotID, mechanismType, pInfo)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_OpenSession(
    slotID: CK_SLOT_ID,
    flags: CK_FLAGS,
    pApplication: CK_VOID_PTR,
    Notify: CK_NOTIFY,
    phSession: CK_SESSION_HANDLE_PTR,
) -> CK_RV {
    unsafe {
        traced!(
            "C_OpenSession",
            G_ENGINE.open_session(slotID, flags, pApplication, Notify, phSession)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_CloseSession(hSession: CK_SESSION_HANDLE) -> CK_RV {
    unsafe { traced!("C_CloseSession", G_ENGINE.close_session(hSession)) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_CloseAllSessions(slotID: CK_SLOT_ID) -> CK_RV {
    unsafe { traced!("C_CloseAllSessions", G_ENGINE.close_all_sessions(slotID)) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetSessionInfo(
    hSession: CK_SESSION_HANDLE,
    pInfo: CK_SESSION_INFO_PTR,
) -> CK_RV {
    unsafe {
        traced!(
            "C_GetSessionInfo",
            G_ENGINE.get_session_info(hSession, pInfo)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_Login(
    hSession: CK_SESSION_HANDLE,
    userType: CK_USER_TYPE,
    pPin: CK_UTF8CHAR_PTR,
    ulPinLen: CK_ULONG,
) -> CK_RV {
    unsafe {
        traced!(
            "C_Login",
            G_ENGINE.login(hSession, userType, pPin, ulPinLen, std::ptr::null_mut(), 0)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_Logout(hSession: CK_SESSION_HANDLE) -> CK_RV {
    unsafe { traced!("C_Logout", G_ENGINE.logout(hSession)) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GenerateRandom(
    hSession: CK_SESSION_HANDLE,
    pRandomData: CK_BYTE_PTR,
    ulRandomLen: CK_ULONG,
) -> CK_RV {
    unsafe {
        traced!(
            "C_GenerateRandom",
            G_ENGINE.generate_random(hSession, pRandomData, ulRandomLen)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_SeedRandom(
    hSession: CK_SESSION_HANDLE,
    pSeed: CK_BYTE_PTR,
    ulSeedLen: CK_ULONG,
) -> CK_RV {
    unsafe {
        traced!(
            "C_SeedRandom",
            G_ENGINE.seed_random(hSession, pSeed, ulSeedLen)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_FindObjectsInit(
    hSession: CK_SESSION_HANDLE,
    pTemplate: CK_ATTRIBUTE_PTR,
    ulCount: CK_ULONG,
) -> CK_RV {
    unsafe {
        traced!(
            "C_FindObjectsInit",
            G_ENGINE.find_objects_init(hSession, pTemplate, ulCount)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_FindObjects(
    hSession: CK_SESSION_HANDLE,
    phObject: CK_OBJECT_HANDLE_PTR,
    ulMaxObjectCount: CK_ULONG,
    pulObjectCount: CK_ULONG_PTR,
) -> CK_RV {
    unsafe {
        traced!(
            "C_FindObjects",
            G_ENGINE.find_objects(hSession, phObject, ulMaxObjectCount, pulObjectCount)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_FindObjectsFinal(hSession: CK_SESSION_HANDLE) -> CK_RV {
    unsafe { traced!("C_FindObjectsFinal", G_ENGINE.find_objects_final(hSession)) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_DigestInit(
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
) -> CK_RV {
    unsafe { traced!("C_DigestInit", G_ENGINE.digest_init(hSession, pMechanism)) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_Digest(
    hSession: CK_SESSION_HANDLE,
    pData: CK_BYTE_PTR,
    ulDataLen: CK_ULONG,
    pDigest: CK_BYTE_PTR,
    pulDigestLen: CK_ULONG_PTR,
) -> CK_RV {
    unsafe {
        traced!(
            "C_Digest",
            G_ENGINE.digest(hSession, pData, ulDataLen, pDigest, pulDigestLen)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_DigestUpdate(
    hSession: CK_SESSION_HANDLE,
    pPart: CK_BYTE_PTR,
    ulPartLen: CK_ULONG,
) -> CK_RV {
    unsafe {
        traced!(
            "C_DigestUpdate",
            G_ENGINE.digest_update(hSession, pPart, ulPartLen)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_DigestFinal(
    hSession: CK_SESSION_HANDLE,
    pDigest: CK_BYTE_PTR,
    pulDigestLen: CK_ULONG_PTR,
) -> CK_RV {
    unsafe {
        traced!(
            "C_DigestFinal",
            G_ENGINE.digest_final(hSession, pDigest, pulDigestLen)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetAttributeValue(
    hSession: CK_SESSION_HANDLE,
    hObject: CK_OBJECT_HANDLE,
    pTemplate: CK_ATTRIBUTE_PTR,
    ulCount: CK_ULONG,
) -> CK_RV {
    unsafe {
        traced!(
            "C_GetAttributeValue",
            G_ENGINE.get_attribute_value(hSession, hObject, pTemplate, ulCount)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_SignInit(
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
    hKey: CK_OBJECT_HANDLE,
) -> CK_RV {
    unsafe { traced!("C_SignInit", G_ENGINE.sign_init(hSession, pMechanism, hKey)) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_Sign(
    hSession: CK_SESSION_HANDLE,
    pData: CK_BYTE_PTR,
    ulDataLen: CK_ULONG,
    pSignature: CK_BYTE_PTR,
    pulSignatureLen: CK_ULONG_PTR,
) -> CK_RV {
    unsafe {
        traced!(
            "C_Sign",
            G_ENGINE.sign(hSession, pData, ulDataLen, pSignature, pulSignatureLen)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_SignUpdate(
    hSession: CK_SESSION_HANDLE,
    pPart: CK_BYTE_PTR,
    ulPartLen: CK_ULONG,
) -> CK_RV {
    unsafe {
        traced!(
            "C_SignUpdate",
            G_ENGINE.sign_update(hSession, pPart, ulPartLen)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_SignFinal(
    hSession: CK_SESSION_HANDLE,
    pSignature: CK_BYTE_PTR,
    pulSignatureLen: CK_ULONG_PTR,
) -> CK_RV {
    unsafe {
        traced!(
            "C_SignFinal",
            G_ENGINE.sign_final(hSession, pSignature, pulSignatureLen)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_VerifyInit(
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
    hKey: CK_OBJECT_HANDLE,
) -> CK_RV {
    unsafe {
        traced!(
            "C_VerifyInit",
            G_ENGINE.verify_init(hSession, pMechanism, hKey)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_Verify(
    hSession: CK_SESSION_HANDLE,
    pData: CK_BYTE_PTR,
    ulDataLen: CK_ULONG,
    pSignature: CK_BYTE_PTR,
    ulSignatureLen: CK_ULONG,
) -> CK_RV {
    unsafe {
        traced!(
            "C_Verify",
            G_ENGINE.verify(hSession, pData, ulDataLen, pSignature, ulSignatureLen)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_VerifyUpdate(
    hSession: CK_SESSION_HANDLE,
    pPart: CK_BYTE_PTR,
    ulPartLen: CK_ULONG,
) -> CK_RV {
    unsafe {
        traced!(
            "C_VerifyUpdate",
            G_ENGINE.verify_update(hSession, pPart, ulPartLen)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_VerifyFinal(
    hSession: CK_SESSION_HANDLE,
    pSignature: CK_BYTE_PTR,
    ulSignatureLen: CK_ULONG,
) -> CK_RV {
    unsafe {
        traced!(
            "C_VerifyFinal",
            G_ENGINE.verify_final(hSession, pSignature, ulSignatureLen)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_EncryptInit(
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
    hKey: CK_OBJECT_HANDLE,
) -> CK_RV {
    unsafe {
        traced!(
            "C_EncryptInit",
            G_ENGINE.encrypt_init(hSession, pMechanism, hKey)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_Encrypt(
    hSession: CK_SESSION_HANDLE,
    pData: CK_BYTE_PTR,
    ulDataLen: CK_ULONG,
    pEncryptedData: CK_BYTE_PTR,
    pulEncryptedDataLen: CK_ULONG_PTR,
) -> CK_RV {
    unsafe {
        traced!(
            "C_Encrypt",
            G_ENGINE.encrypt(
                hSession,
                pData,
                ulDataLen,
                pEncryptedData,
                pulEncryptedDataLen
            )
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_EncryptUpdate(
    hSession: CK_SESSION_HANDLE,
    pPart: CK_BYTE_PTR,
    ulPartLen: CK_ULONG,
    pEncryptedPart: CK_BYTE_PTR,
    pulEncryptedPartLen: CK_ULONG_PTR,
) -> CK_RV {
    unsafe {
        traced!(
            "C_EncryptUpdate",
            G_ENGINE.encrypt_update(
                hSession,
                pPart,
                ulPartLen,
                pEncryptedPart,
                pulEncryptedPartLen
            )
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_EncryptFinal(
    hSession: CK_SESSION_HANDLE,
    pLastEncryptedPart: CK_BYTE_PTR,
    pulLastEncryptedPartLen: CK_ULONG_PTR,
) -> CK_RV {
    unsafe {
        traced!(
            "C_EncryptFinal",
            G_ENGINE.encrypt_final(hSession, pLastEncryptedPart, pulLastEncryptedPartLen)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_DecryptInit(
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
    hKey: CK_OBJECT_HANDLE,
) -> CK_RV {
    unsafe {
        traced!(
            "C_DecryptInit",
            G_ENGINE.decrypt_init(hSession, pMechanism, hKey)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_Decrypt(
    hSession: CK_SESSION_HANDLE,
    pEncryptedData: CK_BYTE_PTR,
    ulEncryptedDataLen: CK_ULONG,
    pData: CK_BYTE_PTR,
    pulDataLen: CK_ULONG_PTR,
) -> CK_RV {
    unsafe {
        traced!(
            "C_Decrypt",
            G_ENGINE.decrypt(
                hSession,
                pEncryptedData,
                ulEncryptedDataLen,
                pData,
                pulDataLen
            )
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_DecryptUpdate(
    hSession: CK_SESSION_HANDLE,
    pEncryptedPart: CK_BYTE_PTR,
    ulEncryptedPartLen: CK_ULONG,
    pPart: CK_BYTE_PTR,
    pulPartLen: CK_ULONG_PTR,
) -> CK_RV {
    unsafe {
        traced!(
            "C_DecryptUpdate",
            G_ENGINE.decrypt_update(
                hSession,
                pEncryptedPart,
                ulEncryptedPartLen,
                pPart,
                pulPartLen
            )
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_DecryptFinal(
    hSession: CK_SESSION_HANDLE,
    pLastPart: CK_BYTE_PTR,
    pulLastPartLen: CK_ULONG_PTR,
) -> CK_RV {
    unsafe {
        traced!(
            "C_DecryptFinal",
            G_ENGINE.decrypt_final(hSession, pLastPart, pulLastPartLen)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_CreateObject(
    hSession: CK_SESSION_HANDLE,
    pTemplate: CK_ATTRIBUTE_PTR,
    ulCount: CK_ULONG,
    phObject: CK_OBJECT_HANDLE_PTR,
) -> CK_RV {
    unsafe {
        traced!(
            "C_CreateObject",
            G_ENGINE.create_object(hSession, pTemplate, ulCount, phObject)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetObjectSize(
    hSession: CK_SESSION_HANDLE,
    hObject: CK_OBJECT_HANDLE,
    pulSize: CK_ULONG_PTR,
) -> CK_RV {
    unsafe {
        traced!(
            "C_GetObjectSize",
            G_ENGINE.get_object_size(hSession, hObject, pulSize)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_DeriveKey(
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
    hBaseKey: CK_OBJECT_HANDLE,
    pTemplate: CK_ATTRIBUTE_PTR,
    ulAttributeCount: CK_ULONG,
    phKey: CK_OBJECT_HANDLE_PTR,
) -> CK_RV {
    unsafe {
        traced!(
            "C_DeriveKey",
            G_ENGINE.derive_key(
                hSession,
                pMechanism,
                hBaseKey,
                pTemplate,
                ulAttributeCount,
                phKey
            )
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_EncapsulateKey(
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
    hPublicKey: CK_OBJECT_HANDLE,
    pTemplate: CK_ATTRIBUTE_PTR,
    ulAttributeCount: CK_ULONG,
    pCiphertext: CK_BYTE_PTR,
    pulCiphertextLen: CK_ULONG_PTR,
    phKey: CK_OBJECT_HANDLE_PTR,
) -> CK_RV {
    unsafe {
        traced!(
            "C_EncapsulateKey",
            G_ENGINE.encapsulate_key(
                hSession,
                pMechanism,
                hPublicKey,
                pTemplate,
                ulAttributeCount,
                pCiphertext,
                pulCiphertextLen,
                phKey,
            )
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_DecapsulateKey(
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
    hPrivateKey: CK_OBJECT_HANDLE,
    pTemplate: CK_ATTRIBUTE_PTR,
    ulAttributeCount: CK_ULONG,
    pCiphertext: CK_BYTE_PTR,
    ulCiphertextLen: CK_ULONG,
    phKey: CK_OBJECT_HANDLE_PTR,
) -> CK_RV {
    unsafe {
        traced!(
            "C_DecapsulateKey",
            G_ENGINE.decapsulate_key(
                hSession,
                pMechanism,
                hPrivateKey,
                pTemplate,
                ulAttributeCount,
                pCiphertext,
                ulCiphertextLen,
                phKey,
            )
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_DestroyObject(
    hSession: CK_SESSION_HANDLE,
    hObject: CK_OBJECT_HANDLE,
) -> CK_RV {
    unsafe {
        traced!(
            "C_DestroyObject",
            G_ENGINE.destroy_object(hSession, hObject)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_SetPIN(
    hSession: CK_SESSION_HANDLE,
    pOldPin: CK_UTF8CHAR_PTR,
    ulOldLen: CK_ULONG,
    pNewPin: CK_UTF8CHAR_PTR,
    ulNewLen: CK_ULONG,
) -> CK_RV {
    unsafe {
        traced!(
            "C_SetPIN",
            G_ENGINE.set_pin(hSession, pOldPin, ulOldLen, pNewPin, ulNewLen)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_InitToken(
    slotID: CK_SLOT_ID,
    pPin: CK_UTF8CHAR_PTR,
    ulPinLen: CK_ULONG,
    pLabel: CK_UTF8CHAR_PTR,
) -> CK_RV {
    unsafe {
        traced!(
            "C_InitToken",
            G_ENGINE.init_token(slotID, pPin, ulPinLen, pLabel)
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GenerateKeyPair(
    hSession: CK_SESSION_HANDLE,
    pMechanism: CK_MECHANISM_PTR,
    pPublicKeyTemplate: CK_ATTRIBUTE_PTR,
    ulPublicKeyAttributeCount: CK_ULONG,
    pPrivateKeyTemplate: CK_ATTRIBUTE_PTR,
    ulPrivateKeyAttributeCount: CK_ULONG,
    phPublicKey: CK_OBJECT_HANDLE_PTR,
    phPrivateKey: CK_OBJECT_HANDLE_PTR,
) -> CK_RV {
    unsafe {
        traced!(
            "C_GenerateKeyPair",
            G_ENGINE.generate_key_pair(
                hSession,
                pMechanism,
                pPublicKeyTemplate,
                ulPublicKeyAttributeCount,
                pPrivateKeyTemplate,
                ulPrivateKeyAttributeCount,
                phPublicKey,
                phPrivateKey,
            )
        )
    }
}

// ============================================================
// Function List
// ============================================================

const REAL: RealFunctions = RealFunctions {
    // The legacy `CK_FUNCTION_LIST` shape hasn't changed since Cryptoki 2.40
    version: CK_VERSION {
        major: CRYPTOKI_LEGACY_VERSION_MAJOR as u8,
        minor: CRYPTOKI_LEGACY_VERSION_MINOR as u8,
    },
    c_initialize: Some(C_Initialize),
    c_finalize: Some(C_Finalize),
    c_get_info: Some(C_GetInfo),
    c_get_function_list: Some(C_GetFunctionList),
    c_get_slot_list: Some(C_GetSlotList),
    c_get_slot_info: Some(C_GetSlotInfo),
    c_get_token_info: Some(C_GetTokenInfo),
    c_get_mechanism_list: Some(C_GetMechanismList),
    c_get_mechanism_info: Some(C_GetMechanismInfo),
    c_open_session: Some(C_OpenSession),
    c_close_session: Some(C_CloseSession),
    c_close_all_sessions: Some(C_CloseAllSessions),
    c_get_session_info: Some(C_GetSessionInfo),
    c_login: Some(C_Login),
    c_logout: Some(C_Logout),
    c_seed_random: Some(C_SeedRandom),
    c_generate_random: Some(C_GenerateRandom),
    c_find_objects_init: Some(C_FindObjectsInit),
    c_find_objects: Some(C_FindObjects),
    c_find_objects_final: Some(C_FindObjectsFinal),
    c_get_attribute_value: Some(C_GetAttributeValue),
    c_digest_init: Some(C_DigestInit),
    c_digest: Some(C_Digest),
    c_digest_update: Some(C_DigestUpdate),
    c_digest_final: Some(C_DigestFinal),
    c_sign_init: Some(C_SignInit),
    c_sign: Some(C_Sign),
    c_sign_update: Some(C_SignUpdate),
    c_sign_final: Some(C_SignFinal),
    c_verify_init: Some(C_VerifyInit),
    c_verify: Some(C_Verify),
    c_verify_update: Some(C_VerifyUpdate),
    c_verify_final: Some(C_VerifyFinal),
    c_encrypt_init: Some(C_EncryptInit),
    c_encrypt: Some(C_Encrypt),
    c_encrypt_update: Some(C_EncryptUpdate),
    c_encrypt_final: Some(C_EncryptFinal),
    c_decrypt_init: Some(C_DecryptInit),
    c_decrypt: Some(C_Decrypt),
    c_decrypt_update: Some(C_DecryptUpdate),
    c_decrypt_final: Some(C_DecryptFinal),
    c_generate_key_pair: Some(C_GenerateKeyPair),
    c_create_object: Some(C_CreateObject),
    c_derive_key: Some(C_DeriveKey),
    c_get_object_size: Some(C_GetObjectSize),
    c_destroy_object: Some(C_DestroyObject),
    c_set_pin: Some(C_SetPIN),
    c_init_token: Some(C_InitToken),
    c_get_interface_list: Some(C_GetInterfaceList),
    c_get_interface: Some(C_GetInterface),
    c_encapsulate_key: Some(C_EncapsulateKey),
    c_decapsulate_key: Some(C_DecapsulateKey),
};

static G_FUNCTION_LIST: CK_FUNCTION_LIST = build_function_list(REAL);

const REAL_3_2: RealFunctions = RealFunctions {
    c_get_info: Some(get_info_3_2),
    ..REAL
};
static G_FUNCTION_LIST_3_2: CK_FUNCTION_LIST_3_2 = build_function_list_3_2(REAL_3_2);

const PKCS11_INTERFACE_NAME: &[u8] = b"PKCS 11\0";

struct InterfaceTable([CK_INTERFACE; 1]);
unsafe impl Sync for InterfaceTable {}

static G_INTERFACES: InterfaceTable = InterfaceTable([CK_INTERFACE {
    pInterfaceName: PKCS11_INTERFACE_NAME.as_ptr() as CK_UTF8CHAR_PTR,
    pFunctionList: &G_FUNCTION_LIST_3_2 as *const CK_FUNCTION_LIST_3_2 as CK_VOID_PTR,
    flags: 0,
}]);
