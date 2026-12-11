pub mod hy2;
pub mod openvpn;
pub mod outbound;
pub mod reality;
pub mod ss;
pub mod trojan;
pub mod vless;
pub mod vless_enc;

pub use outbound::{
    normalize_speedtest_target, test_node_latency_with_target_and_pref, test_node_target_latency,
    ProxyStream, TargetProbeMode,
};
pub use vless::TargetAddr;

/// Returns `true` when the CPU supports hardware-accelerated AES-GCM
/// (x86/x86_64 AES-NI + PCLMULQDQ, or aarch64 Crypto Extensions AES + PMULL).
/// Routers without AES-CE fall back to ChaCha20-Poly1305 (NEON).
pub fn has_aes_gcm_hardware_support() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        std::is_x86_feature_detected!("aes") && std::is_x86_feature_detected!("pclmulqdq")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}
