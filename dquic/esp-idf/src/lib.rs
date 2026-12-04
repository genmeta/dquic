#[cfg(target_os = "espidf")]
use std::io;

pub type Error = Box<dyn std::error::Error + Send + Sync>;

#[cfg(target_os = "espidf")]
pub const BLOCKING_TASK_STACK_SIZE: usize = 8 * 1024;

#[cfg(feature = "wifi")]
pub mod http3;

/// Initialize networking and Tokio's eventfd integration without a test clock or SAR entropy.
#[cfg(target_os = "espidf")]
pub fn initialize_network() -> Result<(), Error> {
    esp_idf_sys::link_patches();
    let eventfd = esp_idf_sys::esp_vfs_eventfd_config_t { max_fds: 4 };
    unsafe {
        esp_idf_sys::esp!(esp_idf_sys::esp_netif_init())?;
        esp_idf_sys::esp!(esp_idf_sys::esp_vfs_eventfd_register(&eventfd))?;
    }
    Ok(())
}

/// Initialize only the facilities needed by the loopback validation firmware.
/// The build timestamp is a test clock, not a substitute for production SNTP.
#[cfg(target_os = "espidf")]
pub fn initialize() -> Result<(), Error> {
    initialize_network()?;
    let clock = esp_idf_sys::timeval { tv_sec: env!("DQUIC_TEST_UNIX_TIME").parse()?, tv_usec: 0 };
    // These process-wide facilities are initialized once before Tokio or TLS.
    unsafe {
        if esp_idf_sys::settimeofday(&clock, std::ptr::null()) != 0 {
            return Err(io::Error::last_os_error().into());
        }
        // Loopback has no Wi-Fi/BT entropy source. Keep SAR entropy enabled.
        esp_idf_sys::bootloader_random_enable();
    }
    report_heap("initialized");
    Ok(())
}

#[cfg(target_os = "espidf")]
pub fn report_heap(stage: &str) {
    // Use the same capabilities as malloc for every reported value.
    let caps = esp_idf_sys::MALLOC_CAP_DEFAULT;
    unsafe {
        println!(
            "heap {stage}: total={} free={} minimum={} largest={}",
            esp_idf_sys::heap_caps_get_total_size(caps),
            esp_idf_sys::heap_caps_get_free_size(caps),
            esp_idf_sys::heap_caps_get_minimum_free_size(caps),
            esp_idf_sys::heap_caps_get_largest_free_block(caps),
        );
    }
}
