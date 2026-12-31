//! MASQUE user validation and HTTP Basic authentication.

use std::{collections::HashMap, sync::Arc};

use base64::Engine as _;
use http::HeaderMap;
use subtle::ConstantTimeEq;
use xrustcore_transport::masque::{MasqueAccept, MasqueReject, MasqueRequest, MasqueRequestFilter};

use super::MasqueError;

/// One authenticated MASQUE server user.
#[derive(Clone, Eq, PartialEq)]
pub struct MasqueUser {
    pub email: String,
    pub password: String,
    pub level: u32,
}

impl std::fmt::Debug for MasqueUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasqueUser")
            .field("email", &self.email)
            .field("password", &"<redacted>")
            .field("level", &self.level)
            .finish()
    }
}

impl MasqueUser {
    pub fn new(email: String, password: String, level: u32) -> Result<Self, MasqueError> {
        if email.is_empty() {
            return Err(MasqueError::InvalidConfig(
                "MASQUE: \"email\" is empty".into(),
            ));
        }
        if email.contains(':') {
            return Err(MasqueError::InvalidConfig(format!(
                "MASQUE: invalid \"email\" {email}"
            )));
        }
        if password.is_empty() {
            return Err(MasqueError::InvalidConfig(format!(
                "MASQUE: \"pass\" of {email} is empty"
            )));
        }
        Ok(Self {
            email,
            password,
            level,
        })
    }
}

/// Server user table matching Go `proxy/masque.validator`: keys are ASCII
/// lowercased emails and passwords are compared in constant time.
#[derive(Clone, Debug, Default)]
pub struct MasqueUsers {
    users: HashMap<String, Arc<MasqueUser>>,
}

impl MasqueUsers {
    pub fn new(users: Vec<MasqueUser>) -> Result<Self, MasqueError> {
        let mut table = Self {
            users: HashMap::with_capacity(users.len()),
        };
        for user in users {
            table.add(user)?;
        }
        Ok(table)
    }

    pub fn add(&mut self, user: MasqueUser) -> Result<(), MasqueError> {
        // Re-validate users constructed directly through the public fields.
        MasqueUser::new(user.email.clone(), user.password.clone(), user.level)?;
        let key = user.email.to_ascii_lowercase();
        if self.users.contains_key(&key) {
            return Err(MasqueError::InvalidConfig(format!(
                "MASQUE: duplicate \"email\" {}",
                user.email
            )));
        }
        self.users.insert(key, Arc::new(user));
        Ok(())
    }

    pub fn remove(&mut self, email: &str) {
        self.users.remove(&email.to_ascii_lowercase());
    }

    /// Check account identity so removing and re-adding the same credentials
    /// invalidates requests authenticated against the old account.
    pub fn contains_account(&self, user: &Arc<MasqueUser>) -> bool {
        self.users
            .get(&user.email.to_ascii_lowercase())
            .is_some_and(|current| Arc::ptr_eq(current, user))
    }

    pub fn authenticate(&self, email: &str, password: &str) -> Option<MasqueUser> {
        self.authenticate_account(email, password)
            .map(|user| (*user).clone())
    }

    fn authenticate_account(&self, email: &str, password: &str) -> Option<Arc<MasqueUser>> {
        let user = self.users.get(&email.to_ascii_lowercase())?;
        let expected = user.password.as_bytes();
        let actual = password.as_bytes();
        if expected.len() != actual.len() {
            return None;
        }
        bool::from(expected.ct_eq(actual)).then(|| user.clone())
    }

    pub fn authenticate_headers(&self, headers: &HeaderMap) -> Option<MasqueUser> {
        self.authenticate_account_headers(headers)
            .map(|user| (*user).clone())
    }

    pub fn authenticate_account_headers(&self, headers: &HeaderMap) -> Option<Arc<MasqueUser>> {
        let (email, password) = parse_basic_authorization(headers)?;
        self.authenticate_account(&email, &password)
    }

    pub fn get(&self, email: &str) -> Option<&MasqueUser> {
        self.users.get(&email.to_ascii_lowercase()).map(Arc::as_ref)
    }

    pub fn len(&self) -> usize {
        self.users.len()
    }

    pub fn is_empty(&self) -> bool {
        self.users.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &MasqueUser> {
        self.users.values().map(Arc::as_ref)
    }
}

/// Parse an RFC 7617 `Authorization: Basic ...` header the same way Go's
/// `http.Request.BasicAuth` does.
pub fn parse_basic_authorization(headers: &HeaderMap) -> Option<(String, String)> {
    let value = headers.get(http::header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, credentials) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(credentials.trim())
        .ok()?;
    let decoded = String::from_utf8(decoded).ok()?;
    let (email, password) = decoded.split_once(':')?;
    Some((email.to_owned(), password.to_owned()))
}

/// Rejection sent for missing or invalid credentials.
pub fn unauthorized_reject() -> MasqueReject {
    MasqueReject::new(401).with_header(
        "www-authenticate",
        "Basic realm=\"masque\", charset=\"UTF-8\"",
    )
}

/// Authenticates an incoming CONNECT-IP request.
pub trait MasqueAuthenticator: Send + Sync {
    fn authenticate(&self, request: &MasqueRequest) -> Option<Arc<MasqueUser>>;

    /// Re-check that a just-authenticated user is still present after the
    /// tunnel is registered, closing the RemoveUser race like Go's
    /// `validator.contains` check.
    fn contains_user(&self, _user: &Arc<MasqueUser>) -> bool {
        true
    }
}

/// Static authenticator backed by a user table.
#[derive(Clone, Debug, Default)]
pub struct StaticMasqueAuth {
    users: MasqueUsers,
}

impl StaticMasqueAuth {
    pub fn new(users: Vec<MasqueUser>) -> Result<Self, MasqueError> {
        Ok(Self {
            users: MasqueUsers::new(users)?,
        })
    }

    pub fn from_users(users: MasqueUsers) -> Self {
        Self { users }
    }
}

impl MasqueAuthenticator for StaticMasqueAuth {
    fn authenticate(&self, request: &MasqueRequest) -> Option<Arc<MasqueUser>> {
        self.users.authenticate_account_headers(&request.headers)
    }

    fn contains_user(&self, user: &Arc<MasqueUser>) -> bool {
        self.users.contains_account(user)
    }
}

/// Build the transport request filter that rejects unauthenticated requests
/// with HTTP 401 + `WWW-Authenticate`.
pub fn auth_request_filter(auth: Arc<dyn MasqueAuthenticator>) -> MasqueRequestFilter {
    Arc::new(
        move |request: &MasqueRequest| match auth.authenticate(request) {
            Some(_) => Ok(MasqueAccept::default()),
            None => Err(unauthorized_reject()),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(http::header::AUTHORIZATION, value.parse().unwrap());
        headers
    }

    #[test]
    fn basic_auth_matches_go_validator() {
        let users = MasqueUsers::new(vec![
            MasqueUser::new("U@example.com".into(), "p:q".into(), 3).unwrap(),
            MasqueUser::new("bob".into(), "secret".into(), 0).unwrap(),
        ])
        .unwrap();
        assert_eq!(users.len(), 2);
        assert_eq!(users.authenticate("u@example.com", "p:q").unwrap().level, 3);
        assert!(users.authenticate("u@example.com", "p").is_none());
        assert!(users.authenticate("U@EXAMPLE.COM", "p:q").is_some());
        assert!(users.authenticate("bob", "wrong").is_none());
        // Basic dTpzcTp... exercises the colon split inside the password.
        let token = base64::engine::general_purpose::STANDARD.encode("U@example.com:p:q");
        let parsed = parse_basic_authorization(&headers(&format!("Basic {token}"))).unwrap();
        assert_eq!(parsed, ("U@example.com".into(), "p:q".into()));
        assert!(
            users
                .authenticate_headers(&headers(&format!("basic {token}")))
                .is_some()
        );
        assert!(parse_basic_authorization(&headers("Bearer x")).is_none());
        assert!(users.authenticate_headers(&HeaderMap::new()).is_none());
    }

    #[test]
    fn rejects_invalid_and_duplicate_users() {
        assert!(MasqueUser::new(String::new(), "p".into(), 0).is_err());
        assert!(MasqueUser::new("a:b".into(), "p".into(), 0).is_err());
        assert!(MasqueUser::new("a".into(), String::new(), 0).is_err());
        let a = MasqueUser::new("A@example.com".into(), "p".into(), 0).unwrap();
        let b = MasqueUser::new("a@example.com".into(), "q".into(), 0).unwrap();
        assert!(MasqueUsers::new(vec![a, b]).is_err());
    }

    #[test]
    fn replacing_an_account_invalidates_preexisting_authentication() {
        let user = MasqueUser::new("user".into(), "pass".into(), 0).unwrap();
        let mut users = MasqueUsers::new(vec![user.clone()]).unwrap();
        let old = users.authenticate_account("user", "pass").unwrap();
        assert!(users.contains_account(&old));
        users.remove("user");
        users.add(user).unwrap();
        assert!(!users.contains_account(&old));
        assert!(users.contains_account(&users.authenticate_account("user", "pass").unwrap()));
    }

    #[test]
    fn filter_rejects_missing_credentials_with_www_authenticate() {
        let auth: Arc<dyn MasqueAuthenticator> = Arc::new(
            StaticMasqueAuth::new(vec![MasqueUser::new("u".into(), "p".into(), 0).unwrap()])
                .unwrap(),
        );
        let filter = auth_request_filter(auth);
        let request = |headers: HeaderMap| MasqueRequest {
            method: "CONNECT".into(),
            protocol: "connect-ip".into(),
            path: "/connect-ip".into(),
            authority: "example.com".into(),
            headers,
            warp: false,
        };
        let reject = filter(&request(HeaderMap::new())).unwrap_err();
        assert_eq!(reject.status, 401);
        assert_eq!(reject.headers[0].0, "www-authenticate");
        let ok = filter(&request(headers(&format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode("u:p")
        ))));
        assert!(ok.is_ok());
    }
}
