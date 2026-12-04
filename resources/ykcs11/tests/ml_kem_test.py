#!/usr/bin/env python3
"""Import an ML-KEM-512 private key into ykcs11 and round-trip
encapsulate/decapsulate against it, using raw ctypes calls against the
compiled library instead of the `python-pkcs11` package.

Why ctypes instead of `python-pkcs11`: `python-pkcs11` has no support for
CKU_SO (management-key) sessions or C_InitToken at all (confirmed against
its own source) -- but ykcs11 requires CKU_SO login before C_CreateObject
will import a private key (ykcs11/src/create_object.rs's
`require_so_login`, mirroring ykcs11.c's identical check). So the import
step genuinely cannot be done through that package. Since ykcs11's
dispatch.rs marks every C_* function `#[unsafe(no_mangle)]` (done
originally so the Rust integration tests in tests/hardware_tests/ can call
them directly too), every function used below -- including
C_EncapsulateKey/C_DecapsulateKey, which are PKCS#11 3.2 additions only
reachable via C_GetInterface in a spec-compliant client -- is also callable
directly by symbol name through ctypes. This isn't something a real-world
PKCS#11 client could assume about an arbitrary module; it's a shortcut that
only works here because we built ykcs11's symbol table this way ourselves.

!!! WARNING !!!
Running this resets the PIV application on the YubiKey matching
YUBIKEY_SERIAL (via C_InitToken) -- every PIV key and certificate on it is
permanently destroyed. Only run this against a dedicated test/development
YubiKey. Set RESET_TOKEN = False below to skip that step if the device is
already in a known-good state (factory default management key + PIN).

Set YUBIKEY_SERIAL to that device's serial number before running (same
convention as the project's other hardware tests/scripts). If it's unset,
or no connected YubiKey has that serial, this script skips itself rather
than running against whichever device happens to be plugged in.

Usage:
    cargo build -p ykcs11
    YUBIKEY_SERIAL=12345678 python3 scripts/ml_kem_test.py [path/to/libykcs11.so]
"""

import ctypes
import os
import sys

LIB_PATH = sys.argv[1] if len(sys.argv) > 1 else "target/debug/libykcs11.so"
RESET_TOKEN = True

DEFAULT_MGMT_KEY_HEX = b"010203040506070801020304050607080102030405060708"
DEFAULT_USER_PIN = b"123456"
ML_KEM_ID = bytes([3])  # CKA_ID -- Key Management (9d), same slot our own Rust tests use

# --- PKCS#11 constants (from crates/pkcs11-sys/include/pkcs11t.h) ---
CKU_SO = 0
CKU_USER = 1
CKO_PRIVATE_KEY = 0x00000003
CKO_PUBLIC_KEY = 0x00000002
CKK_ML_KEM = 0x00000049
CKA_CLASS = 0x00000000
CKA_VALUE = 0x00000011
CKA_KEY_TYPE = 0x00000100
CKA_ID = 0x00000102
CKA_PARAMETER_SET = 0x0000061D
CKA_SEED = 0x00000637
CKP_ML_KEM_512 = 0x00000001
CKM_ML_KEM = 0x00000017
CKF_SERIAL_SESSION = 0x00000004
CKF_RW_SESSION = 0x00000002
CKR_OK = 0

# --- ctypes layer ---
CK_ULONG = ctypes.c_ulong
CK_RV = CK_ULONG
CK_SLOT_ID = CK_ULONG
CK_SESSION_HANDLE = CK_ULONG
CK_OBJECT_HANDLE = CK_ULONG
CK_USER_TYPE = CK_ULONG
CK_FLAGS = CK_ULONG
CK_BBOOL = ctypes.c_ubyte


class CK_ATTRIBUTE(ctypes.Structure):
    _fields_ = [
        ("type", CK_ULONG),
        ("pValue", ctypes.c_void_p),
        ("ulValueLen", CK_ULONG),
    ]


class CK_MECHANISM(ctypes.Structure):
    _fields_ = [
        ("mechanism", CK_ULONG),
        ("pParameter", ctypes.c_void_p),
        ("ulParameterLen", CK_ULONG),
    ]


class CK_VERSION(ctypes.Structure):
    _fields_ = [
        ("major", ctypes.c_ubyte),
        ("minor", ctypes.c_ubyte),
    ]


class CK_TOKEN_INFO(ctypes.Structure):
    """Only `serialNumber` is actually used (to resolve YUBIKEY_SERIAL to a
    slot), but every field must still be declared in the right order --
    C_GetTokenInfo writes into this struct's exact memory layout, so a
    partial/reordered definition would corrupt or misread later fields.
    """

    _fields_ = [
        ("label", ctypes.c_char * 32),
        ("manufacturerID", ctypes.c_char * 32),
        ("model", ctypes.c_char * 16),
        ("serialNumber", ctypes.c_char * 16),
        ("flags", CK_ULONG),
        ("ulMaxSessionCount", CK_ULONG),
        ("ulSessionCount", CK_ULONG),
        ("ulMaxRwSessionCount", CK_ULONG),
        ("ulRwSessionCount", CK_ULONG),
        ("ulMaxPinLen", CK_ULONG),
        ("ulMinPinLen", CK_ULONG),
        ("ulTotalPublicMemory", CK_ULONG),
        ("ulFreePublicMemory", CK_ULONG),
        ("ulTotalPrivateMemory", CK_ULONG),
        ("ulFreePrivateMemory", CK_ULONG),
        ("hardwareVersion", CK_VERSION),
        ("firmwareVersion", CK_VERSION),
        ("utcTime", ctypes.c_char * 16),
    ]


def make_template(entries):
    """`entries`: list of `(type, bytes)` pairs. Returns `(template, buffers)`
    -- the caller must keep `buffers` referenced for as long as `template`
    is in use. Building a `(CK_ATTRIBUTE * N)(...)` array from individually
    constructed `CK_ATTRIBUTE` objects would copy their field *values* into
    the array and drop the original Python objects (and whatever kept their
    backing buffers alive) immediately afterward -- ctypes doesn't keep a
    `pValue` target alive just because a raw pointer references it, so the
    buffers need their own explicit, longer-lived references.
    """
    buffers = [ctypes.create_string_buffer(v, len(v)) for _, v in entries]
    template = (CK_ATTRIBUTE * len(entries))()
    for i, (t, v) in enumerate(entries):
        template[i].type = t
        template[i].pValue = ctypes.cast(buffers[i], ctypes.c_void_p)
        template[i].ulValueLen = len(v)
    return template, buffers


def no_param_mechanism(mechanism: int) -> CK_MECHANISM:
    return CK_MECHANISM(mechanism=mechanism, pParameter=None, ulParameterLen=0)


def check(rv: int, what: str) -> None:
    if rv != CKR_OK:
        raise SystemExit(f"{what} failed: rv=0x{rv:x}")


def main() -> None:
    yubikey_serial = os.environ.get("YUBIKEY_SERIAL")
    if not yubikey_serial:
        print(
            "YUBIKEY_SERIAL is not set -- skipping (point it at a dedicated "
            "test YubiKey's serial number to run this script)."
        )
        return

    lib = ctypes.CDLL(LIB_PATH)

    # Only argtypes matter for correctness here (ctypes defaults restype to
    # c_int, which is wrong-sized on LP64 but happens to still work for a
    # return value that's always small and never negative; set it properly
    # anyway).
    lib.C_Initialize.argtypes = [ctypes.c_void_p]
    lib.C_Initialize.restype = CK_RV
    lib.C_Finalize.argtypes = [ctypes.c_void_p]
    lib.C_Finalize.restype = CK_RV
    lib.C_GetSlotList.argtypes = [CK_BBOOL, ctypes.POINTER(CK_SLOT_ID), ctypes.POINTER(CK_ULONG)]
    lib.C_GetSlotList.restype = CK_RV
    lib.C_GetTokenInfo.argtypes = [CK_SLOT_ID, ctypes.POINTER(CK_TOKEN_INFO)]
    lib.C_GetTokenInfo.restype = CK_RV
    lib.C_InitToken.argtypes = [CK_SLOT_ID, ctypes.c_char_p, CK_ULONG, ctypes.c_void_p]
    lib.C_InitToken.restype = CK_RV
    lib.C_OpenSession.argtypes = [
        CK_SLOT_ID, CK_FLAGS, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(CK_SESSION_HANDLE)
    ]
    lib.C_OpenSession.restype = CK_RV
    lib.C_CloseSession.argtypes = [CK_SESSION_HANDLE]
    lib.C_CloseSession.restype = CK_RV
    lib.C_Login.argtypes = [CK_SESSION_HANDLE, CK_USER_TYPE, ctypes.c_char_p, CK_ULONG]
    lib.C_Login.restype = CK_RV
    lib.C_Logout.argtypes = [CK_SESSION_HANDLE]
    lib.C_Logout.restype = CK_RV
    lib.C_CreateObject.argtypes = [
        CK_SESSION_HANDLE, ctypes.POINTER(CK_ATTRIBUTE), CK_ULONG, ctypes.POINTER(CK_OBJECT_HANDLE)
    ]
    lib.C_CreateObject.restype = CK_RV
    lib.C_GetAttributeValue.argtypes = [
        CK_SESSION_HANDLE, CK_OBJECT_HANDLE, ctypes.POINTER(CK_ATTRIBUTE), CK_ULONG
    ]
    lib.C_GetAttributeValue.restype = CK_RV
    lib.C_FindObjectsInit.argtypes = [CK_SESSION_HANDLE, ctypes.POINTER(CK_ATTRIBUTE), CK_ULONG]
    lib.C_FindObjectsInit.restype = CK_RV
    lib.C_FindObjects.argtypes = [
        CK_SESSION_HANDLE, ctypes.POINTER(CK_OBJECT_HANDLE), CK_ULONG, ctypes.POINTER(CK_ULONG)
    ]
    lib.C_FindObjects.restype = CK_RV
    lib.C_FindObjectsFinal.argtypes = [CK_SESSION_HANDLE]
    lib.C_FindObjectsFinal.restype = CK_RV
    lib.C_EncapsulateKey.argtypes = [
        CK_SESSION_HANDLE,
        ctypes.POINTER(CK_MECHANISM),
        CK_OBJECT_HANDLE,
        ctypes.POINTER(CK_ATTRIBUTE),
        CK_ULONG,
        ctypes.POINTER(ctypes.c_ubyte),
        ctypes.POINTER(CK_ULONG),
        ctypes.POINTER(CK_OBJECT_HANDLE),
    ]
    lib.C_EncapsulateKey.restype = CK_RV
    lib.C_DecapsulateKey.argtypes = [
        CK_SESSION_HANDLE,
        ctypes.POINTER(CK_MECHANISM),
        CK_OBJECT_HANDLE,
        ctypes.POINTER(CK_ATTRIBUTE),
        CK_ULONG,
        ctypes.POINTER(ctypes.c_ubyte),
        CK_ULONG,
        ctypes.POINTER(CK_OBJECT_HANDLE),
    ]
    lib.C_DecapsulateKey.restype = CK_RV

    check(lib.C_Initialize(None), "C_Initialize")

    count = CK_ULONG(0)
    check(lib.C_GetSlotList(1, None, ctypes.byref(count)), "C_GetSlotList (count)")
    slots = (CK_SLOT_ID * count.value)()
    check(lib.C_GetSlotList(1, slots, ctypes.byref(count)), "C_GetSlotList (fill)")

    slot_id = None
    for candidate in slots:
        info = CK_TOKEN_INFO()
        check(lib.C_GetTokenInfo(candidate, ctypes.byref(info)), "C_GetTokenInfo")
        if info.serialNumber.rstrip(b" ").decode("ascii", "replace") == yubikey_serial:
            slot_id = candidate
            break

    if slot_id is None:
        print(f"No YubiKey with serial {yubikey_serial} found -- skipping.")
        check(lib.C_Finalize(None), "C_Finalize")
        return

    if RESET_TOKEN:
        print(
            "\n"
            "********************************************************************\n"
            f"*** WARNING: resetting the PIV application on YubiKey slot {slot_id}.\n"
            "*** ALL PIV KEYS AND CERTIFICATES ON THIS DEVICE WILL BE ERASED.\n"
            "*** Only run this against a dedicated test/development key.\n"
            "********************************************************************\n"
        )
        check(
            lib.C_InitToken(slot_id, DEFAULT_MGMT_KEY_HEX, len(DEFAULT_MGMT_KEY_HEX), None),
            "C_InitToken",
        )

    h_session = CK_SESSION_HANDLE(0)
    check(
        lib.C_OpenSession(slot_id, CKF_SERIAL_SESSION | CKF_RW_SESSION, None, None, ctypes.byref(h_session)),
        "C_OpenSession",
    )
    h_session = h_session.value

    # CKU_SO (management-key) login -- required for C_CreateObject to
    # import a private key; a plain CKU_USER PIN session is rejected with
    # CKR_USER_TYPE_INVALID (see this script's module docstring).
    check(
        lib.C_Login(h_session, CKU_SO, DEFAULT_MGMT_KEY_HEX, len(DEFAULT_MGMT_KEY_HEX)),
        "C_Login(CKU_SO)",
    )

    # Hardcoded, arbitrary 64-byte seed -- FIPS 203 doesn't require anything
    # special of the seed itself, any correctly-sized byte string is valid.
    seed = bytes([0x24]) * 64
    template, _template_bufs = make_template([
        (CKA_CLASS, (CKO_PRIVATE_KEY).to_bytes(8, sys.byteorder)),
        (CKA_KEY_TYPE, (CKK_ML_KEM).to_bytes(8, sys.byteorder)),
        (CKA_ID, ML_KEM_ID),
        (CKA_PARAMETER_SET, (CKP_ML_KEM_512).to_bytes(8, sys.byteorder)),
        (CKA_SEED, seed),
    ])
    h_priv = CK_OBJECT_HANDLE(0)
    check(lib.C_CreateObject(h_session, template, len(template), ctypes.byref(h_priv)), "C_CreateObject")
    h_priv = h_priv.value
    print(f"imported ML-KEM-512 private key, handle={h_priv}")

    # C_CreateObject also populates a paired CKO_PUBLIC_KEY object at the
    # same CKA_ID, at an otherwise unpredictable handle -- find it.
    find_template, _find_bufs = make_template([
        (CKA_CLASS, (CKO_PUBLIC_KEY).to_bytes(8, sys.byteorder)),
        (CKA_ID, ML_KEM_ID),
    ])
    check(lib.C_FindObjectsInit(h_session, find_template, len(find_template)), "C_FindObjectsInit")
    found = (CK_OBJECT_HANDLE * 1)()
    found_count = CK_ULONG(0)
    check(lib.C_FindObjects(h_session, found, 1, ctypes.byref(found_count)), "C_FindObjects")
    check(lib.C_FindObjectsFinal(h_session), "C_FindObjectsFinal")
    if found_count.value != 1:
        raise SystemExit(f"expected exactly one public key, found {found_count.value}")
    h_pub = found[0]
    print(f"found paired ML-KEM-512 public key, handle={h_pub}")

    # Decapsulate is a private-key crypto op (AUTHENTICATE APDU), gated on
    # CKU_USER PIN verification -- distinct from, and mutually exclusive
    # with, the CKU_SO login just used for the import.
    check(lib.C_Logout(h_session), "C_Logout(CKU_SO)")
    check(lib.C_Login(h_session, CKU_USER, DEFAULT_USER_PIN, len(DEFAULT_USER_PIN)), "C_Login(CKU_USER)")

    # FIPS 203's fixed ML-KEM-512 ciphertext/shared-secret lengths.
    encap_mechanism = no_param_mechanism(CKM_ML_KEM)
    ciphertext = (ctypes.c_ubyte * 768)()
    ciphertext_len = CK_ULONG(len(ciphertext))
    h_encap_secret = CK_OBJECT_HANDLE(0)
    check(
        lib.C_EncapsulateKey(
            h_session,
            ctypes.byref(encap_mechanism),
            h_pub,
            None,
            0,
            ciphertext,
            ctypes.byref(ciphertext_len),
            ctypes.byref(h_encap_secret),
        ),
        "C_EncapsulateKey",
    )
    print(f"encapsulated, ciphertext_len={ciphertext_len.value}, secret handle={h_encap_secret.value}")

    def read_secret(handle: int) -> bytes:
        # Output buffer, not a template value -- built directly rather than
        # via make_template, which is for input attributes only.
        buf = ctypes.create_string_buffer(32)
        t = (CK_ATTRIBUTE * 1)()
        t[0].type = CKA_VALUE
        t[0].pValue = ctypes.cast(buf, ctypes.c_void_p)
        t[0].ulValueLen = 32
        check(lib.C_GetAttributeValue(h_session, handle, t, 1), "C_GetAttributeValue")
        return buf.raw

    encapsulated_secret = read_secret(h_encap_secret.value)

    decap_mechanism = no_param_mechanism(CKM_ML_KEM)
    h_decap_secret = CK_OBJECT_HANDLE(0)
    check(
        lib.C_DecapsulateKey(
            h_session,
            ctypes.byref(decap_mechanism),
            h_priv,
            None,
            0,
            ciphertext,
            ciphertext_len.value,
            ctypes.byref(h_decap_secret),
        ),
        "C_DecapsulateKey",
    )
    print(f"decapsulated, secret handle={h_decap_secret.value}")

    decapsulated_secret = read_secret(h_decap_secret.value)

    if encapsulated_secret == decapsulated_secret:
        print(f"MATCH: shared secret = {encapsulated_secret.hex()}")
    else:
        raise SystemExit(
            f"MISMATCH:\n  encapsulated = {encapsulated_secret.hex()}\n"
            f"  decapsulated = {decapsulated_secret.hex()}"
        )

    check(lib.C_Logout(h_session), "C_Logout(CKU_USER)")
    check(lib.C_CloseSession(h_session), "C_CloseSession")
    check(lib.C_Finalize(None), "C_Finalize")


if __name__ == "__main__":
    main()
