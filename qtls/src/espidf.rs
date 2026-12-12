//! ESP-IDF 5.x with Mbed TLS ECDH, secp256r1 and hardware AES enabled.

use std::{
    ffi::c_void,
    ptr,
    sync::{LazyLock, Mutex},
};

use esp_idf_sys as sys;
use rustls::{
    CipherSuite, Error, NamedGroup, PeerMisbehaved, SupportedCipherSuite, Tls13CipherSuite,
    crypto::{
        ActiveKeyExchange, CipherSuiteCommon, CryptoProvider, SharedSecret, SupportedKxGroup,
        cipher::{AeadKey, Iv, Nonce},
        ring,
    },
    ffdhe_groups::FfdheGroup,
    quic::{Algorithm, HeaderProtectionKey, PacketKey, Tag},
};
use zeroize::{Zeroize, Zeroizing};

/// Prefer ESP-IDF P-256 and QUIC AES-128-GCM, retaining ring for the other algorithms.
///
/// The application must keep a hardware entropy source active during TLS, e.g.
/// Wi-Fi or, in a radio-free test, the SAR source enabled by `bootloader_random_enable`.
pub fn default_provider() -> CryptoProvider {
    let mut provider = ring::default_provider();
    provider.kx_groups.retain(|group| group.name() != NamedGroup::secp256r1);
    provider.kx_groups.insert(0, &P256);
    provider.cipher_suites.retain(|suite| suite.suite() != CipherSuite::TLS13_AES_128_GCM_SHA256);
    provider.cipher_suites.insert(0, SupportedCipherSuite::Tls13(&AES_128_GCM));
    provider
}

#[derive(Debug)]
struct P256;

struct P256Exchange {
    private: Zeroizing<[u8; 32]>,
    public: [u8; 65],
}

// Keep every Mbed TLS allocation local to start or complete. Only the encoded
// keys cross task boundaries, and dropping an unfinished exchange wipes its scalar.
#[derive(Default)]
struct Ecdh {
    group: sys::mbedtls_ecp_group,
    point: sys::mbedtls_ecp_point,
    scalar: sys::mbedtls_mpi,
    secret: sys::mbedtls_mpi,
}

impl Ecdh {
    fn new() -> Result<Self, Error> {
        let mut ctx = Self::default();
        // SAFETY: Initialize all four objects before the first fallible call.
        unsafe {
            sys::mbedtls_ecp_group_init(&mut ctx.group);
            sys::mbedtls_ecp_point_init(&mut ctx.point);
            sys::mbedtls_mpi_init(&mut ctx.scalar);
            sys::mbedtls_mpi_init(&mut ctx.secret);
            check(sys::mbedtls_ecp_group_load(&mut ctx.group, sys::mbedtls_ecp_group_id_MBEDTLS_ECP_DP_SECP256R1))?;
        }
        Ok(ctx)
    }
}

impl Drop for Ecdh {
    fn drop(&mut self) {
        // SAFETY: Each object is initialized once and owned exclusively by this context.
        unsafe {
            sys::mbedtls_mpi_free(&mut self.secret);
            sys::mbedtls_mpi_free(&mut self.scalar);
            sys::mbedtls_ecp_point_free(&mut self.point);
            sys::mbedtls_ecp_group_free(&mut self.group);
        }
    }
}

fn check(result: i32) -> Result<(), Error> {
    match result {
        0 => Ok(()),
        sys::MBEDTLS_ERR_ECP_INVALID_KEY => Err(PeerMisbehaved::InvalidKeyShare.into()),
        _ => Err(Error::General(format!("Mbed TLS ECDH failed ({result})"))),
    }
}

unsafe extern "C" fn random(_: *mut c_void, output: *mut u8, len: usize) -> i32 {
    // SAFETY: Mbed TLS supplies a writable buffer of the requested length.
    unsafe { sys::esp_fill_random(output.cast(), len) };
    0
}

impl SupportedKxGroup for P256 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut ctx = Ecdh::new()?;
        let mut exchange = Box::new(P256Exchange { private: Zeroizing::new([0; 32]), public: [0; 65] });
        let mut len = 0;
        // SAFETY: The initialized context and both output buffers live through these synchronous calls.
        unsafe {
            check(sys::mbedtls_ecdh_gen_public(&mut ctx.group, &mut ctx.scalar, &mut ctx.point, Some(random), ptr::null_mut()))?;
            check(sys::mbedtls_ecp_point_write_binary(
                &ctx.group,
                &ctx.point,
                sys::MBEDTLS_ECP_PF_UNCOMPRESSED as i32,
                &mut len,
                exchange.public.as_mut_ptr(),
                exchange.public.len(),
            ))?;
            check(sys::mbedtls_mpi_write_binary(&ctx.scalar, exchange.private.as_mut_ptr(), exchange.private.len()))?;
        }
        debug_assert_eq!(len, exchange.public.len());
        Ok(exchange)
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }
}

impl ActiveKeyExchange for P256Exchange {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        if peer.len() != self.public.len() || peer[0] != 4 {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let mut ctx = Ecdh::new()?;
        let mut secret = Zeroizing::new([0; 32]);
        // SAFETY: Inputs remain live until the synchronous import completes. The ECDH
        // point multiplication checks the peer key, including on the ESP ECC path.
        unsafe {
            check(sys::mbedtls_mpi_read_binary(&mut ctx.scalar, self.private.as_ptr(), self.private.len()))?;
            check(sys::mbedtls_ecp_point_read_binary(&ctx.group, &mut ctx.point, peer.as_ptr(), peer.len()))?;
            check(sys::mbedtls_ecdh_compute_shared(
                &mut ctx.group,
                &mut ctx.secret,
                &ctx.point,
                &ctx.scalar,
                Some(random),
                ptr::null_mut(),
            ))?;
            check(sys::mbedtls_mpi_write_binary(&ctx.secret, secret.as_mut_ptr(), secret.len()))?;
        }
        Ok(SharedSecret::from(secret.as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.public
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }
}

static AES_128_GCM: LazyLock<Tls13CipherSuite> = LazyLock::new(|| {
    let base = ring::cipher_suite::TLS13_AES_128_GCM_SHA256.tls13().unwrap();
    Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: base.common.suite,
            hash_provider: base.common.hash_provider,
            confidentiality_limit: base.common.confidentiality_limit,
        },
        hkdf_provider: base.hkdf_provider,
        aead_alg: base.aead_alg,
        quic: Some(&Aes128Gcm),
    }
});

struct Aes128Gcm;

impl Algorithm for Aes128Gcm {
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn PacketKey> {
        Box::new(Aes128GcmPacketKey { key, iv, plaintext: Mutex::new(Vec::new()) })
    }

    fn header_protection_key(&self, key: AeadKey) -> Box<dyn HeaderProtectionKey> {
        let suite = ring::cipher_suite::TLS13_AES_128_GCM_SHA256.tls13().unwrap();
        suite.quic.unwrap().header_protection_key(key)
    }

    fn aead_key_len(&self) -> usize {
        16
    }
}

const TAG_LEN: usize = 16;

struct Aes128GcmPacketKey {
    key: AeadKey,
    iv: Iv,
    plaintext: Mutex<Vec<u8>>,
}

impl Aes128GcmPacketKey {
    fn crypt(&self, operation: impl FnOnce(&mut sys::esp_gcm_context) -> i32) -> bool {
        let mut ctx = sys::esp_gcm_context::default();
        // SAFETY: The context is scoped to one operation, including its borrowed IV and AAD.
        // Check the key length before the SDK reads its fixed 128 bits.
        unsafe {
            sys::esp_aes_gcm_init(&mut ctx);
            let key = self.key.as_ref();
            let ok = key.len() == 16
                && sys::esp_aes_gcm_setkey(&mut ctx, sys::mbedtls_cipher_id_t_MBEDTLS_CIPHER_ID_AES, key.as_ptr(), 128) == 0
                && operation(&mut ctx) == 0;
            sys::esp_aes_gcm_free(&mut ctx);
            ok
        }
    }
}

impl PacketKey for Aes128GcmPacketKey {
    fn encrypt_in_place(&self, pn: u64, header: &[u8], payload: &mut [u8]) -> Result<Tag, Error> {
        self.encrypt_in_place_for_path(0, pn, header, payload)
    }

    fn encrypt_in_place_for_path(&self, path: u32, pn: u64, header: &[u8], payload: &mut [u8]) -> Result<Tag, Error> {
        let Nonce(nonce) = Nonce::for_path(path, &self.iv, pn);
        let mut tag = [0; TAG_LEN];
        let data = payload.as_mut_ptr();
        // SAFETY: ESP-IDF allows identical input and output buffers for encryption.
        let ok = self.crypt(|ctx| unsafe {
            sys::esp_aes_gcm_crypt_and_tag(
                ctx,
                sys::MBEDTLS_GCM_ENCRYPT as i32,
                payload.len(),
                nonce.as_ptr(),
                nonce.len(),
                header.as_ptr(),
                header.len(),
                data,
                data,
                tag.len(),
                tag.as_mut_ptr(),
            )
        });
        if !ok {
            return Err(Error::EncryptError);
        }
        Ok(Tag::from(tag.as_slice()))
    }

    fn decrypt_in_place<'a>(&self, pn: u64, header: &[u8], packet: &'a mut [u8]) -> Result<&'a [u8], Error> {
        self.decrypt_in_place_for_path(0, pn, header, packet)
    }

    fn decrypt_in_place_for_path<'a>(&self, path: u32, pn: u64, header: &[u8], packet: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let Nonce(nonce) = Nonce::for_path(path, &self.iv, pn);
        let (data, tag) = packet.split_last_chunk_mut::<TAG_LEN>().ok_or(Error::DecryptError)?;
        // ESP-IDF requires separate output for decryption. Reuse it per receiving key
        // and only overwrite the packet once the tag has been verified.
        let mut plaintext = self.plaintext.lock().unwrap();
        plaintext.try_reserve_exact(data.len()).map_err(|_| Error::DecryptError)?;
        plaintext.resize(data.len(), 0);
        // SAFETY: Output is disjoint, writable and exactly as long as the ciphertext.
        let ok = self.crypt(|ctx| unsafe {
            sys::esp_aes_gcm_auth_decrypt(
                ctx,
                data.len(),
                nonce.as_ptr(),
                nonce.len(),
                header.as_ptr(),
                header.len(),
                tag.as_ptr(),
                tag.len(),
                data.as_ptr(),
                plaintext.as_mut_ptr(),
            )
        });
        if ok {
            data.copy_from_slice(&plaintext);
        }
        plaintext.as_mut_slice().zeroize();
        plaintext.clear();
        if !ok {
            return Err(Error::DecryptError);
        }
        Ok(data)
    }

    fn tag_len(&self) -> usize {
        TAG_LEN
    }

    fn confidentiality_limit(&self) -> u64 {
        1 << 23 // RFC 9001 Appendix B.1.1
    }

    fn integrity_limit(&self) -> u64 {
        1 << 52 // RFC 9001 Appendix B.1.2
    }
}
