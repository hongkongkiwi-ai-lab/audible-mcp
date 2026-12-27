use serde::{Deserialize, Serialize};

use crate::error::{AudibleError, Result};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Locale {
    pub country_code: String,
    pub domain: String,
    pub market_place_id: String,
}

pub const LOCALE_TEMPLATES: &[(&str, &str, &str)] = &[
    ("us", "com", "AF2M0KC94RCEA"),
    ("uk", "co.uk", "A2I9A3Q2GNFNGQ"),
    ("de", "de", "AN7V1F1VY261K"),
    ("fr", "fr", "A2728XDNODOQ8T"),
    ("ca", "ca", "A2CQZ5RBY40XE"),
    ("it", "it", "A2N7FU2W2BU2ZC"),
    ("au", "com.au", "AN7EY7DTAW63G"),
    ("in", "in", "AJO3FBRUE6J4S"),
    ("jp", "co.jp", "A1QAP3MOU4173J"),
    ("es", "es", "ALMIKO4SZCSAR"),
    ("br", "com.br", "A10J1VAYUDTYRN"),
];

impl Locale {
    pub fn from_country_code(code: &str) -> Result<Self> {
        let lower = match code.trim().to_ascii_lowercase().as_str() {
            "gb" | "uk" => "uk".to_string(),
            other => other.to_string(),
        };
        for &(cc, domain, mp) in LOCALE_TEMPLATES {
            if cc == lower || domain == lower {
                return Ok(Self {
                    country_code: cc.to_string(),
                    domain: domain.to_string(),
                    market_place_id: mp.to_string(),
                });
            }
        }
        if let Ok(by_domain) = Self::from_domain(code) {
            return Ok(by_domain);
        }
        Err(AudibleError::Locale(format!(
            "Unknown country code '{code}'. Supported: us, uk (or gb), de, fr, ca, it, au, in, jp, es, br"
        )))
    }

    pub fn from_domain(domain: &str) -> Result<Self> {
        let mut lower = domain.trim().to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("https://") {
            lower = rest.to_string();
        } else if let Some(rest) = lower.strip_prefix("http://") {
            lower = rest.to_string();
        }
        if let Some((host, _)) = lower.split_once('/') {
            lower = host.to_string();
        }
        for prefix in ["www.", "api.", "audible.", "amazon."] {
            if let Some(rest) = lower.strip_prefix(prefix) {
                lower = rest.to_string();
            }
        }
        let lower = lower.trim_start_matches('.');
        for &(cc, dom, mp) in LOCALE_TEMPLATES {
            if dom == lower {
                return Ok(Self {
                    country_code: cc.to_string(),
                    domain: dom.to_string(),
                    market_place_id: mp.to_string(),
                });
            }
        }
        Err(AudibleError::Locale(format!(
            "Unknown Audible domain '{domain}'."
        )))
    }

    pub fn api_base_url(&self) -> String {
        format!("https://api.audible.{}", self.domain)
    }

    pub fn auth_api_base_url(&self, with_username: bool) -> String {
        let host = if with_username { "audible" } else { "amazon" };
        format!("https://api.{host}.{}", self.domain)
    }
}
