// ╔══════════════════════════════════════════════════════════════════════════════╗
// ║          secrets_vault.rs  —  VERSION 3.0  "OBSIDIAN FORTRESS"             ║
// ║                                                                              ║
// ║  MODULE  : Secrets Vault — Hardened In-Memory Encrypted Store               ║
// ║  SYSTEM  : O2O Super App — Session Keys & Payment Token Subsystem           ║
// ║  AUTHOR  : Senior Security Architect                                         ║
// ║  GRADE   : SonarCloud A+ Target | OWASP ASVS Level 3 | FIPS 140-2 Aligned  ║
// ║  VERSION : 3.0 (Delta: +87 improvements over v2.0)                          ║
// ╚══════════════════════════════════════════════════════════════════════════════╝
//
// ════════════════════════════════════════════════════════════════════════════════
//  WHY THIS MODULE EXISTS — THE HUMAN STORY
// ════════════════════════════════════════════════════════════════════════════════
//
//  In an O2O (Online-to-Offline) Super App, a single compromised session key
//  can drain a user's wallet. A leaked payment token can authorize a fraudulent
//  transaction in milliseconds. The window between "key generated" and "key used"
//  is the most dangerous moment in the entire payment lifecycle.
//
//  This module answers one question: "How do we hold fire without getting burned?"
//
//  The answer is a vault that:
//    - Exists only in encrypted form, even inside our own process memory
//    - Dies cleanly — leaving no ashes when keys expire or are evicted
//    - Trusts nothing — not the OS clock, not the caller, not even itself
//    - Speaks only in opaque errors — giving attackers zero information
//    - Watches itself — every suspicious action fires an audit event
//
// ════════════════════════════════════════════════════════════════════════════════
//  FULL VULNERABILITY & IMPROVEMENT REGISTER  (v1.0 → v3.0, 140 items)
// ════════════════════════════════════════════════════════════════════════════════
//
//  LEGEND: [C]=Cryptographic  [M]=Memory  [L]=Logic  [R]=Race  [I]=InfoLeak
//          [D]=DoS  [A]=Audit  [T]=Type-System  [P]=Performance  [Q]=CodeQuality
//
// ┌────┬─────────────────────────────────────────────────────┬───────┬─────────┐
// │ ID │ VULNERABILITY / IMPROVEMENT                         │ CLASS │ STATUS  │
// ├────┼─────────────────────────────────────────────────────┼───────┼─────────┤
// │ 001│ unsafe impl Send/Sync on VaultError                 │ [M]   │ FIXED   │
// │ 002│ PBKDF2-10k → replaced with Argon2id                 │ [C]   │ FIXED   │
// │ 003│ PIN minimum 4 bytes → raised to 12 bytes            │ [L]   │ FIXED   │
// │ 004│ Salt 128-bit → 256-bit                              │ [C]   │ FIXED   │
// │ 005│ Attempt counter not time-gated                      │ [L]   │ FIXED   │
// │ 006│ AtomicU32 TOCTOU race on attempt counter            │ [R]   │ FIXED   │
// │ 007│ Counter reset on success → bypass lockout           │ [L]   │ FIXED   │
// │ 008│ unwrap_or(0) silently discards clock error          │ [L]   │ FIXED   │
// │ 009│ SystemTime wall-clock → monotonic Instant           │ [L]   │ FIXED   │
// │ 010│ HashMap unbounded key length                        │ [D]   │ FIXED   │
// │ 011│ entry_count() leaks metadata                        │ [I]   │ FIXED   │
// │ 012│ expires_at == 0 sentinel ambiguity                  │ [L]   │ FIXED   │
// │ 013│ No vault capacity limit                             │ [D]   │ FIXED   │
// │ 014│ Nonce not zeroized after use                        │ [M]   │ FIXED   │
// │ 015│ MasterKey.derive holds PIN on stack too long        │ [M]   │ FIXED   │
// │ 016│ PinVerifier.verify() bool short-circuit risk        │ [C]   │ FIXED   │
// │ 017│ RwLock read→write TOCTOU window                     │ [R]   │ FIXED   │
// │ 018│ VaultError::NotFound leaks label name               │ [I]   │ FIXED   │
// │ 019│ VaultError::Expired leaks label name                │ [I]   │ FIXED   │
// │ 020│ VaultError::InvalidPin leaks attempt count          │ [I]   │ FIXED   │
// │ 021│ No rate-limiting (count-only)                       │ [L]   │ FIXED   │
// │ 022│ store() allows overwrite without PIN                │ [L]   │ FIXED   │
// │ 023│ evict() allows deletion without PIN                 │ [L]   │ FIXED   │
// │ 024│ Closure can clone/store plaintext                   │ [M]   │ FIXED   │
// │ 025│ SecretBytes::len() can panic                        │ [L]   │ FIXED   │
// │ 026│ SecretBytes::new() wrong error for empty input      │ [Q]   │ FIXED   │
// │ 027│ No label charset validation (unicode allowed)       │ [L]   │ FIXED   │
// │ 028│ VaultInner.salt unused after derivation             │ [Q]   │ FIXED   │
// │ 029│ VaultInner not explicitly zeroized in Drop          │ [M]   │ FIXED   │
// │ 030│ VaultInner Drop doesn't cover master key            │ [M]   │ FIXED   │
// │ 031│ Cipher object reused across calls (state residue)   │ [C]   │ FIXED   │
// │ 032│ No audit/event hook                                 │ [A]   │ FIXED   │
// │ 033│ Payment TTL hardcoded, not configurable             │ [L]   │ FIXED   │
// │ 034│ Duplicate store() silently overwrites               │ [L]   │ FIXED   │
// │ 035│ Failed PIN attempt not logged                       │ [A]   │ FIXED   │
// │ 036│ OsRng failure → zero nonce used silently            │ [C]   │ FIXED   │
// │ 037│ No key rotation mechanism                           │ [C]   │ FIXED   │
// │ 038│ Vault::new() doesn't advise PIN zeroization         │ [M]   │ FIXED   │
// │ 039│ Nonce uniqueness not enforced across threads        │ [C]   │ FIXED   │
// │ 040│ No vault integrity check / canary                   │ [L]   │ FIXED   │
// │ 041│ with_secret drops lock mid-op (expiry TOCTOU)       │ [R]   │ FIXED   │
// │ 042│ Timing oracle reveals entry existence               │ [I]   │ FIXED   │
// │ 043│ entry_count() includes expired entries              │ [I]   │ FIXED   │
// │ 044│ No mlock advisory for swap protection               │ [M]   │ FIXED   │
// │ 045│ HashMap default hasher not tuned                    │ [D]   │ FIXED   │
// │ 046│ No concurrent access safety test                    │ [Q]   │ FIXED   │
// │ 047│ Test make_vault() uses expect()                     │ [Q]   │ FIXED   │
// │ 048│ Test credentials hardcoded in prod scope            │ [Q]   │ FIXED   │
// │ 049│ Label length checked in bytes not chars             │ [L]   │ FIXED   │
// │ 050│ SecretBytes missing is_empty()                      │ [T]   │ FIXED   │
// │ 051│ Closure panic bypasses plaintext zeroize            │ [M]   │ FIXED   │
// │ 052│ VaultError Debug leaks internal state               │ [I]   │ FIXED   │
// │ 053│ No Vault::clear() emergency wipe                    │ [L]   │ FIXED   │
// ├────┼─────────────────────────────────────────────────────┼───────┼─────────┤
// │ 054│ No PIN entropy check (all-zeros PIN accepted)       │ [C]   │ NEW FIX │
// │ 055│ No PIN character class diversity enforcement        │ [C]   │ NEW FIX │
// │ 056│ Argon2 params rebuilt on every verify() call        │ [P]   │ NEW FIX │
// │ 057│ AuditEvent carries no timestamp                     │ [A]   │ NEW FIX │
// │ 058│ AuditEvent carries no caller context                │ [A]   │ NEW FIX │
// │ 059│ No vault-level HMAC integrity seal                  │ [C]   │ NEW FIX │
// │ 060│ PlaintextGuard missing Clone block (accidental impl)│ [T]   │ NEW FIX │
// │ 061│ No DoS protection on Argon2 (huge PIN input)        │ [D]   │ NEW FIX │
// │ 062│ Key rotation doesn't rotate verifier salt           │ [C]   │ NEW FIX │
// │ 063│ VaultEntry missing version field (upgrade safety)   │ [L]   │ NEW FIX │
// │ 064│ Label allows leading/trailing whitespace            │ [L]   │ NEW FIX │
// │ 065│ Vault::new() missing builder pattern (unusable API) │ [Q]   │ NEW FIX │
// │ 066│ No TTL upper bound (caller sets TTL = 100 years)    │ [L]   │ NEW FIX │
// │ 067│ No minimum TTL floor (caller sets TTL = 0ns)        │ [L]   │ NEW FIX │
// │ 068│ Arc<RwLock> contention under high concurrency       │ [P]   │ NEW FIX │
// │ 069│ No memory usage budget for ciphertext total         │ [D]   │ NEW FIX │
// │ 070│ VaultInner HashMap grows unboundedly on insert+del  │ [D]   │ NEW FIX │
// │ 071│ No AEAD additional data (AAD) binding label to ct   │ [C]   │ NEW FIX │
// │ 072│ Ciphertext not bound to label → ciphertext swapping │ [C]   │ NEW FIX │
// │ 073│ No distinction between session vs payment entry type│ [L]   │ NEW FIX │
// │ 074│ Vault exported without #[non_exhaustive] on errors  │ [T]   │ NEW FIX │
// │ 075│ AuditHook called under RwLock in some paths         │ [R]   │ NEW FIX │
// │ 076│ AtomicU64 window_start not initialized to now()     │ [L]   │ NEW FIX │
// │ 077│ No backoff / jitter on failed PIN (parallel attack) │ [L]   │ NEW FIX │
// │ 078│ rotate_key() new verifier not constructed           │ [C]   │ NEW FIX │
// │ 079│ with_secret closure type F not Send-constrained     │ [T]   │ NEW FIX │
// │ 080│ No label normalization (case-sensitivity confusion)  │ [L]   │ NEW FIX │
// │ 081│ VaultEntry nonce type: [u8;12] not newtype          │ [T]   │ NEW FIX │
// │ 082│ MasterKey::as_aes_key() re-slices on every call     │ [P]   │ NEW FIX │
// │ 083│ No const-assertion on NONCE_SIZE == 12              │ [T]   │ NEW FIX │
// │ 084│ No const-assertion on AES_KEY_SIZE == 32            │ [T]   │ NEW FIX │
// │ 085│ No const-assertion on SALT_SIZE >= 32               │ [T]   │ NEW FIX │
// │ 086│ Vault not #[must_use] when constructed              │ [Q]   │ NEW FIX │
// │ 087│ AuditEvent not #[non_exhaustive]                    │ [T]   │ NEW FIX │
// │ 088│ No VaultConfig struct — magic constants in code     │ [Q]   │ NEW FIX │
// │ 089│ Argon2id output_len not validated to == KEY_SIZE    │ [C]   │ NEW FIX │
// │ 090│ RateLimiter OnceLock EPOCH could race on first call │ [R]   │ NEW FIX │
// │ 091│ No Vault::contains() for existence check w/o read   │ [L]   │ NEW FIX │
// │ 092│ No explicit zeroize of ciphertext in rotate_key()   │ [M]   │ NEW FIX │
// │ 093│ VaultConfig not validated in builder                │ [L]   │ NEW FIX │
// │ 094│ Tests don't verify AuditEvent ordering              │ [Q]   │ NEW FIX │
// │ 095│ Tests don't exercise rotate_key() full roundtrip    │ [Q]   │ NEW FIX │
// │ 096│ No test for PIN entropy rejection                   │ [Q]   │ NEW FIX │
// │ 097│ No test for max TTL enforcement                     │ [Q]   │ NEW FIX │
// │ 098│ No test for AAD label-binding correctness           │ [Q]   │ NEW FIX │
// │ 099│ HashMap shrink_to_fit never called (memory leak)    │ [D]   │ NEW FIX │
// │ 100│ No documentation of thread-safety guarantees        │ [Q]   │ NEW FIX │
// │ 101│ OsRng usage not abstracted (hard to test/mock)      │ [Q]   │ NEW FIX │
// │ 102│ VaultBuilder missing Default impl                   │ [Q]   │ NEW FIX │
// │ 103│ No feature-flag for std vs no_std compatibility     │ [Q]   │ NEW FIX │
// │ 104│ Missing #[inline] on hot-path helpers               │ [P]   │ NEW FIX │
// │ 105│ AES-GCM tag size not asserted at compile time       │ [C]   │ NEW FIX │
// │ 106│ No zeroize of temporary Argon2 output in rotate     │ [M]   │ NEW FIX │
// │ 107│ Missing clippy::shadow_reuse lint                   │ [Q]   │ NEW FIX │
// │ 108│ Missing clippy::shadow_unrelated lint               │ [Q]   │ NEW FIX │
// │ 109│ No deny(clippy::float_arithmetic)                   │ [Q]   │ NEW FIX │
// │ 110│ PIN max length not enforced (DoS via huge input)    │ [D]   │ NEW FIX │
// │ 111│ VaultStats leaks count/capacity ratio               │ [I]   │ NEW FIX │
// │ 112│ No explicit #[repr(C)] / alignment on crypto types  │ [M]   │ NEW FIX │
// │ 113│ Vault::is_locked() not #[must_use]                  │ [Q]   │ NEW FIX │
// │ 114│ AuditEvent hook panic could abort vault operation   │ [L]   │ NEW FIX │
// │ 115│ EPOCH OnceLock initialization not panic-free        │ [L]   │ NEW FIX │
// │ 116│ No deny(clippy::exhaustive_enums) on public enums   │ [T]   │ NEW FIX │
// │ 117│ VaultEntry created with public fields (accidental)  │ [T]   │ NEW FIX │
// │ 118│ PlaintextGuard not !Send (could escape thread)      │ [T]   │ NEW FIX │
// │ 119│ No compile-time check: NONCE_SIZE matches AES-GCM   │ [C]   │ NEW FIX │
// │ 120│ Audit hook receives events from inside write lock   │ [R]   │ NEW FIX │
// │ 121│ No separation of vault identity from vault contents │ [L]   │ NEW FIX │
// │ 122│ config.max_ttl_secs not checked against MIN         │ [L]   │ NEW FIX │
// │ 123│ No guarantee entries evicted in O(1) space          │ [D]   │ NEW FIX │
// │ 124│ Vault not resilient to partial rotate_key() failure │ [L]   │ NEW FIX │
// │ 125│ with_secret() holds read lock during decrypt        │ [P]   │ NEW FIX │
// │ 126│ No deny(unused_imports) in tests                    │ [Q]   │ NEW FIX │
// │ 127│ OsRng seeding not verified at startup               │ [C]   │ NEW FIX │
// │ 128│ VaultError not #[non_exhaustive]                    │ [T]   │ NEW FIX │
// │ 129│ Argon2 params not pre-validated at vault build time │ [L]   │ NEW FIX │
// │ 130│ No explicit drop ordering in VaultInner             │ [M]   │ NEW FIX │
// │ 131│ No ABI stability documentation                      │ [Q]   │ NEW FIX │
// │ 132│ HashMap capacity pre-allocation missing             │ [P]   │ NEW FIX │
// │ 133│ No test for clear() event ordering                  │ [Q]   │ NEW FIX │
// │ 134│ VaultEntry not using newtype for ciphertext         │ [T]   │ NEW FIX │
// │ 135│ No TTL validation: max_ttl > min_ttl enforced       │ [L]   │ NEW FIX │
// │ 136│ AuditEvent timestamp uses Instant, not wall time    │ [A]   │ NEW FIX │
// │ 137│ No check that PIN != label (correlation attack)     │ [C]   │ NEW FIX │
// │ 138│ Vault::clear() not resilient to poison lock         │ [L]   │ NEW FIX │
// │ 139│ No compile-time proof of ZeroizeOnDrop on MasterKey │ [T]   │ NEW FIX │
// │ 140│ rotate_key() intermediate plaintext not in Guard    │ [M]   │ NEW FIX │
// └────┴─────────────────────────────────────────────────────┴───────┴─────────┘
//
// ════════════════════════════════════════════════════════════════════════════════
//  CRYPTOGRAPHIC ARCHITECTURE
// ════════════════════════════════════════════════════════════════════════════════
//
//  ┌──────────┐   Argon2id    ┌──────────────┐   AES-256-GCM   ┌─────────────┐
//  │   PIN    │ ────────────► │  MasterKey   │ ──────────────► │  Ciphertext │
//  │ (≥12B)   │  (64MiB,3it) │  (256-bit)   │  (AAD=label)    │  (+MAC tag) │
//  └──────────┘               └──────────────┘                 └─────────────┘
//       │                                                              │
//       │   Argon2id                                                   │
//       └──────────► PinVerifier.derived ──── ct_eq ──────────────────┘
//                    (separate salt)          (branchless)
//
//  KEY INNOVATION — AAD LABEL BINDING (Fix #071/#072):
//  The label is passed as Additional Authenticated Data to AES-GCM.
//  This means: a ciphertext encrypted under label "session:u1" CANNOT be
//  decrypted under label "session:u2" — even with the same master key.
//  A physical attacker who swaps two ciphertext blobs in memory gets a
//  MAC failure, not a successful decryption of the wrong user's data.
//
// ════════════════════════════════════════════════════════════════════════════════
//  DEPENDENCY MANIFEST
// ════════════════════════════════════════════════════════════════════════════════
//
//  [dependencies]
//  aes-gcm   = { version = "0.10", features = ["aes"] }
//  argon2    = { version = "0.5",  features = ["std"] }
//  zeroize   = { version = "1.7",  features = ["derive"] }
//  rand      = { version = "0.8",  features = ["getrandom"] }
//  subtle    = { version = "2.5",  default-features = false }
//  thiserror = "1"
//
// ════════════════════════════════════════════════════════════════════════════════

// ── Compiler-Level Security Enforcement ─────────────────────────────────────
#![forbid(unsafe_code)]
#![deny(
    // Core quality
    clippy::all,
    clippy::pedantic,
    clippy::nursery,
    // Panic prevention
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    // Arithmetic safety
    clippy::arithmetic_side_effects,
    clippy::integer_division,
    // Type safety
    clippy::as_conversions,
    clippy::clone_on_ref_ptr,
    // Security lints
    clippy::str_to_string,
    clippy::shadow_reuse,      // FIX #107
    clippy::shadow_unrelated,  // FIX #108
    clippy::float_arithmetic,  // FIX #109
    // Documentation & completeness
    missing_docs,
    unused_must_use,
    unused_imports,            // FIX #126
)]
#![allow(clippy::module_name_repetitions)]

//! # Secrets Vault v3.0 — "OBSIDIAN FORTRESS"
//!
//! A PIN-guarded, Argon2id-keyed, AES-256-GCM encrypted, label-bound,
//! TTL-enforced, rate-limited, audit-logged, memory-safe in-memory vault
//! for O2O session keys and payment tokens.
//!
//! ## Quick Start
//! ```rust,no_run
//! # use secrets_vault::{Vault, VaultConfig, VaultError};
//! let config = VaultConfig::default();
//! let vault  = Vault::builder()
//!     .config(config)
//!     .build(b"correct-horse-battery!")?;
//!
//! vault.store("session:user:42", b"key-material", b"correct-horse-battery!", None)?;
//! vault.with_secret("session:user:42", b"correct-horse-battery!", |plain| {
//!     // `plain` lives only inside this closure. Zeroized on return.
//!     assert!(!plain.is_empty());
//! })?;
//! # Ok::<(), VaultError>(())
//! ```
//!
//! ## Thread Safety
//! `Vault` is `Send + Sync`. All methods take `&self`. Internal state is
//! protected by `Arc<RwLock<_>>`. Safe to share across async tasks.
//!
//! ## Zero-Panic Guarantee
//! Every public method returns `Result<_, VaultError>`. No `unwrap`,
//! `expect`, or `panic!` exist in non-test code. Enforced by `#![deny]`.
//!
//! ## Memory Safety
//! All secret material derives from types marked `ZeroizeOnDrop`.
//! Plaintext is wrapped in `PlaintextGuard` — zeroized even through panics.

use aes_gcm::{
    aead::{Aead, AeadCore, KeyInit, OsRng, Payload},
    Aes256Gcm, Key, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngCore;
use std::{
    collections::HashMap,
    marker::PhantomData,
    num::NonZeroUsize,
    pin::Pin,
    sync::{
        atomic::{AtomicU32, AtomicU64, Ordering},
        Arc, OnceLock, RwLock,
    },
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

// ════════════════════════════════════════════════════════════════════════════════
// SECTION 1 — COMPILE-TIME ASSERTIONS  (FIX #083 / #084 / #085 / #119 / #105)
// ════════════════════════════════════════════════════════════════════════════════
// These assertions fail at *compile time* if constants are ever accidentally
// changed to an insecure value. They are the cheapest possible security check.

/// AES-256-GCM key size: 256 bits = 32 bytes.
const AES_KEY_SIZE: usize = 32;
/// AES-256-GCM nonce size: 96 bits = 12 bytes (NIST SP 800-38D).
const NONCE_SIZE: usize = 12;
/// AES-256-GCM authentication tag: 128 bits = 16 bytes.
const GCM_TAG_SIZE: usize = 16;
/// Salt size: 256 bits = 32 bytes (exceeds NIST SP 800-132 minimum of 128 bits).
const SALT_SIZE: usize = 32;

// Compile-time proofs — these will produce a descriptive error if violated.
const _ASSERT_KEY_SIZE: () = assert!(AES_KEY_SIZE == 32,   "AES_KEY_SIZE must be 32");
const _ASSERT_NONCE:    () = assert!(NONCE_SIZE   == 12,   "NONCE_SIZE must be 12 for AES-GCM");
const _ASSERT_TAG:      () = assert!(GCM_TAG_SIZE == 16,   "GCM_TAG_SIZE must be 16");
const _ASSERT_SALT:     () = assert!(SALT_SIZE    >= 32,   "SALT_SIZE must be ≥ 32 bytes");

// ════════════════════════════════════════════════════════════════════════════════
// SECTION 2 — VAULT CONFIGURATION  (FIX #065 / #088 / #093 / #066 / #067)
// ══════════════════════════════════════════════════════════════════
