//! Framework independent cookie and antiforgery helpers.

use std::time::Duration;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use subtle::ConstantTimeEq;

use crate::{DataProtectionProvider, DataProtector, Error, Result, TimeLimitedDataProtector};

const CHUNK: usize = 3800;
const MAX_CHUNKS: usize = 16;

/// `SameSite` cookie attribute.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SameSite {
    Strict,
    #[default]
    Lax,
    None,
}

impl SameSite {
    fn as_str(self) -> &'static str {
        match self {
            SameSite::Strict => "Strict",
            SameSite::Lax => "Lax",
            SameSite::None => "None",
        }
    }
}

/// Cookie attributes. Defaults match the historical fixed values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CookieOptions {
    pub path: String,
    pub domain: Option<String>,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: SameSite,
    /// Overrides the `Max-Age` header; the protector expiry still uses the TTL argument.
    pub max_age: Option<Duration>,
}

impl Default for CookieOptions {
    fn default() -> Self {
        Self {
            path: "/".into(),
            domain: None,
            secure: true,
            http_only: true,
            same_site: SameSite::Lax,
            max_age: None,
        }
    }
}

impl CookieOptions {
    fn validate(&self) -> Result<()> {
        if self.path.is_empty()
            || !self.path.starts_with('/')
            || !self
                .path
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b';' && b != b',')
        {
            return Err(Error::Config("invalid cookie path"));
        }
        if let Some(domain) = &self.domain
            && (domain.is_empty()
                || !domain
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
                || !domain.bytes().any(|b| b.is_ascii_alphanumeric()))
        {
            return Err(Error::Config("invalid cookie domain"));
        }
        Ok(())
    }
}

/// Encrypted, expiring cookie. Large values are split into several cookies.
pub struct ProtectedCookie {
    name: String,
    options: CookieOptions,
    protector: TimeLimitedDataProtector,
}

impl ProtectedCookie {
    pub fn new(provider: &DataProtectionProvider, name: &str) -> Result<Self> {
        Self::with_options(provider, name, CookieOptions::default())
    }

    pub fn with_options(
        provider: &DataProtectionProvider,
        name: &str,
        options: CookieOptions,
    ) -> Result<Self> {
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err(Error::Config("invalid cookie name"));
        }
        options.validate()?;
        let protector = provider
            .create_protector("dp.cookie")
            .create_protector(name)
            .to_time_limited();
        Ok(Self {
            name: name.into(),
            options,
            protector,
        })
    }

    fn attributes(&self, max_age: u64) -> String {
        let mut s = format!("; Max-Age={max_age}; Path={}", self.options.path);
        if self.options.http_only {
            s.push_str("; HttpOnly");
        }
        if self.options.secure {
            s.push_str("; Secure");
        }
        s.push_str("; SameSite=");
        s.push_str(self.options.same_site.as_str());
        if let Some(domain) = &self.options.domain {
            s.push_str("; Domain=");
            s.push_str(domain);
        }
        s
    }

    /// Values for one or more `Set-Cookie` headers.
    pub fn set_cookie(&self, value: &str, ttl: Duration) -> Result<Vec<String>> {
        let token = self.protector.protect_str(value, ttl)?;
        let n = &self.name;
        let max_age = self.options.max_age.map_or(ttl.as_secs(), |d| d.as_secs());
        let attrs = self.attributes(max_age);
        let line = |name: String, v: &str| format!("{name}={v}{attrs}");
        if token.len() <= CHUNK {
            return Ok(vec![line(n.clone(), &token)]);
        }
        let parts: Vec<&[u8]> = token.as_bytes().chunks(CHUNK).collect();
        if parts.len() > MAX_CHUNKS {
            return Err(Error::Config("cookie value too large"));
        }
        let mut out = vec![line(n.clone(), &format!("chunks-{}", parts.len()))];
        for (i, p) in parts.iter().enumerate() {
            let p = std::str::from_utf8(p).map_err(|_| Error::Invalid)?; // base64 is ASCII
            out.push(line(format!("{n}C{}", i + 1), p));
        }
        Ok(out)
    }

    /// Reads from a request's `Cookie` header. `Ok(None)` if the cookie is absent.
    pub fn read(&self, cookie_header: &str) -> Result<Option<String>> {
        let get = |name: &str| {
            cookie_header
                .split(';')
                .filter_map(|p| p.trim().split_once('='))
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v)
        };
        let Some(first) = get(&self.name) else {
            return Ok(None);
        };
        let Some(count) = first
            .strip_prefix("chunks-")
            .and_then(|c| c.parse::<usize>().ok())
        else {
            return self.protector.unprotect_str(first).map(Some);
        };
        if count > MAX_CHUNKS {
            return Err(Error::Invalid);
        }
        let mut token = String::new();
        for i in 1..=count {
            token.push_str(get(&format!("{}C{i}", self.name)).ok_or(Error::Invalid)?);
        }
        self.protector.unprotect_str(&token).map(Some)
    }

    /// `Set-Cookie` values that delete the cookie, including chunks named in the request.
    pub fn delete_cookie(&self, cookie_header: &str) -> Vec<String> {
        let chunk = format!("{}C", self.name);
        let mut names = vec![self.name.clone()];
        names.extend(
            cookie_header
                .split(';')
                .filter_map(|p| p.trim().split_once('='))
                .filter(|(k, _)| {
                    k.strip_prefix(&chunk)
                        .is_some_and(|s| s.parse::<usize>().is_ok_and(|i| i <= MAX_CHUNKS))
                })
                .map(|(k, _)| k.to_owned()),
        );
        let attrs = self.attributes(0);
        names.iter().map(|n| format!("{n}={attrs}")).collect()
    }
}

/// Anti-CSRF token pair. Send `cookie` as an HttpOnly cookie and `request` in a form field
/// or header, then require both on unsafe requests.
pub struct Antiforgery {
    cookie: DataProtector,
    request: TimeLimitedDataProtector,
}

pub struct AntiforgeryTokens {
    pub cookie: String,
    pub request: String,
}

impl Antiforgery {
    pub fn new(provider: &DataProtectionProvider) -> Self {
        let root = provider.create_protector("dp.antiforgery");
        Self {
            cookie: root.create_protector("cookie"),
            request: root.create_protector("request").to_time_limited(),
        }
    }

    fn payload(secret: &[u8], user: Option<&str>) -> Vec<u8> {
        let mut p = secret.to_vec();
        p.push(user.is_some() as u8);
        p.extend(user.unwrap_or("").as_bytes());
        p
    }

    /// `user` is a stable id of the signed-in user, or `None` when anonymous.
    pub fn issue(&self, user: Option<&str>, ttl: Duration) -> Result<AntiforgeryTokens> {
        let secret = crate::random::<32>();
        Ok(AntiforgeryTokens {
            cookie: B64.encode(self.cookie.protect(&secret)?),
            request: B64.encode(self.request.protect(&Self::payload(&secret, user), ttl)?),
        })
    }

    pub fn validate(&self, cookie: &str, request: &str, user: Option<&str>) -> Result<()> {
        let decode = |s: &str| B64.decode(s).map_err(|_| Error::Invalid);
        let secret = self.cookie.unprotect(&decode(cookie)?)?;
        let actual = self.request.unprotect(&decode(request)?)?;
        if bool::from(actual.ct_eq(&Self::payload(&secret, user))) {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }
}
