//! SNS login with OAuth 2.0 (authorization code flow with PKCE).
//!
//! Google, Kakao, Naver and GitHub are built in; each one is switched on by
//! giving it a client id and secret from the provider's developer console:
//!
//! ```text
//! TOPOLIO_PUBLIC_URL=https://topolio.example.com      (default http://<TOPOLIO_ADDR>)
//! TOPOLIO_OAUTH_GOOGLE_CLIENT_ID=...
//! TOPOLIO_OAUTH_GOOGLE_CLIENT_SECRET=...
//! ```
//!
//! The redirect URI to register with the provider is
//! `<TOPOLIO_PUBLIC_URL>/api/auth/oauth/<provider>/callback`.
//! `TOPOLIO_OAUTH_<ID>_AUTH_URL`, `_TOKEN_URL`, `_USERINFO_URL` and `_SCOPES`
//! override a provider's endpoints (used by the tests' fake provider).
//!
//! The flow, as wired up in `main.rs`:
//! 1. `/api/auth/oauth/{provider}/start` saves a random `state` and a PKCE
//!    verifier in the database and sends the browser to the provider.
//! 2. The provider sends the browser back to `/callback` with a `code`.
//! 3. [`Provider::fetch_identity`] trades the code for an access token and
//!    reads the user's id, email and name from the provider.
//! 4. The identity is looked up in the `identities` table: a known one logs
//!    its user in, a new one creates an account (or is linked to the user
//!    who is already logged in).
//!
//! Adding another provider is one more entry in [`PRESETS`] plus a
//! [`Profile`] function that reads its user-info JSON.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::Rng;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Who the provider says the user is.
#[derive(Clone, Debug, PartialEq)]
pub struct ExternalIdentity {
    /// Provider id, e.g. `google`.
    pub provider: String,
    /// The provider's stable user id (`sub` in OpenID Connect).
    pub subject: String,
    pub email: Option<String>,
    pub name: Option<String>,
}

/// Reads `(subject, email, name)` from a provider's user-info response.
type Profile = fn(&Value) -> Option<(String, Option<String>, Option<String>)>;

struct Preset {
    id: &'static str,
    name: &'static str,
    auth_url: &'static str,
    token_url: &'static str,
    userinfo_url: &'static str,
    scopes: &'static str,
    profile: Profile,
}

const PRESETS: &[Preset] = &[
    Preset {
        id: "google",
        name: "Google",
        auth_url: "https://accounts.google.com/o/oauth2/v2/auth",
        token_url: "https://oauth2.googleapis.com/token",
        userinfo_url: "https://openidconnect.googleapis.com/v1/userinfo",
        scopes: "openid email profile",
        profile: |v| Some((text(&v["sub"])?, text(&v["email"]), text(&v["name"]))),
    },
    Preset {
        id: "kakao",
        name: "카카오",
        auth_url: "https://kauth.kakao.com/oauth/authorize",
        token_url: "https://kauth.kakao.com/oauth/token",
        userinfo_url: "https://kapi.kakao.com/v2/user/me",
        scopes: "profile_nickname",
        profile: |v| {
            let account = &v["kakao_account"];
            let name = text(&account["profile"]["nickname"]).or_else(|| text(&v["properties"]["nickname"]));
            Some((text(&v["id"])?, text(&account["email"]), name))
        },
    },
    Preset {
        id: "naver",
        name: "네이버",
        auth_url: "https://nid.naver.com/oauth2.0/authorize",
        token_url: "https://nid.naver.com/oauth2.0/token",
        userinfo_url: "https://openapi.naver.com/v1/nid/me",
        scopes: "",
        profile: |v| {
            let r = &v["response"];
            Some((text(&r["id"])?, text(&r["email"]), text(&r["nickname"]).or_else(|| text(&r["name"]))))
        },
    },
    Preset {
        id: "github",
        name: "GitHub",
        auth_url: "https://github.com/login/oauth/authorize",
        token_url: "https://github.com/login/oauth/access_token",
        userinfo_url: "https://api.github.com/user",
        scopes: "read:user user:email",
        profile: |v| Some((text(&v["id"])?, text(&v["email"]), text(&v["name"]).or_else(|| text(&v["login"])))),
    },
];

/// A JSON string or number as text; `None` for null, missing or empty.
fn text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// A configured provider.
pub struct Provider {
    pub id: &'static str,
    pub name: &'static str,
    auth_url: String,
    token_url: String,
    userinfo_url: String,
    scopes: String,
    client_id: String,
    client_secret: String,
    redirect_uri: String,
    profile: Profile,
}

/// What the login page needs to draw a button.
#[derive(Serialize)]
pub struct ProviderInfo {
    pub id: &'static str,
    pub name: &'static str,
}

/// The providers that have a client id configured.
pub struct Providers {
    list: Vec<Provider>,
    http: reqwest::Client,
}

impl Providers {
    /// Reads `TOPOLIO_OAUTH_*`, or the old `NETSIM_OAUTH_*` (see the module docs). `public_url` is where
    /// browsers reach this server; callbacks are built from it.
    pub fn from_env(public_url: &str) -> Providers {
        let public_url = public_url.trim_end_matches('/');
        let list = PRESETS
            .iter()
            .filter_map(|p| {
                let var = |key: &str| crate::env_var(&format!("TOPOLIO_OAUTH_{}_{key}", p.id.to_uppercase())).ok();
                let client_id = var("CLIENT_ID").filter(|s| !s.is_empty())?;
                Some(Provider {
                    id: p.id,
                    name: p.name,
                    auth_url: var("AUTH_URL").unwrap_or_else(|| p.auth_url.into()),
                    token_url: var("TOKEN_URL").unwrap_or_else(|| p.token_url.into()),
                    userinfo_url: var("USERINFO_URL").unwrap_or_else(|| p.userinfo_url.into()),
                    scopes: var("SCOPES").unwrap_or_else(|| p.scopes.into()),
                    client_id,
                    client_secret: var("CLIENT_SECRET").unwrap_or_default(),
                    redirect_uri: format!("{public_url}/api/auth/oauth/{}/callback", p.id),
                    profile: p.profile,
                })
            })
            .collect();
        // GitHub's API refuses requests without a User-Agent.
        let http = reqwest::Client::builder()
            .user_agent("Topolio")
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .expect("HTTP client");
        Providers { list, http }
    }

    pub fn get(&self, id: &str) -> Option<&Provider> {
        self.list.iter().find(|p| p.id == id)
    }

    pub fn list(&self) -> Vec<ProviderInfo> {
        self.list.iter().map(|p| ProviderInfo { id: p.id, name: p.name }).collect()
    }

    pub fn http(&self) -> &reqwest::Client {
        &self.http
    }
}

/// PKCE: the verifier stays on the server, its hash goes to the provider,
/// so a stolen `code` is useless without the verifier.
pub struct Pkce {
    pub verifier: String,
    pub challenge: String,
}

impl Pkce {
    pub fn new() -> Pkce {
        let verifier = random_string();
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        Pkce { verifier, challenge }
    }
}

/// 32 random bytes, URL-safe base64 (used for `state` and the PKCE verifier).
pub fn random_string() -> String {
    let bytes: [u8; 32] = rand::thread_rng().gen();
    URL_SAFE_NO_PAD.encode(bytes)
}

impl Provider {
    /// Where to send the browser to log in.
    pub fn authorize_url(&self, state: &str, pkce: &Pkce) -> String {
        let mut params = vec![
            ("response_type", "code"),
            ("client_id", self.client_id.as_str()),
            ("redirect_uri", self.redirect_uri.as_str()),
            ("state", state),
            ("code_challenge", pkce.challenge.as_str()),
            ("code_challenge_method", "S256"),
        ];
        if !self.scopes.is_empty() {
            params.push(("scope", self.scopes.as_str()));
        }
        match reqwest::Url::parse_with_params(&self.auth_url, &params) {
            Ok(url) => url.into(),
            Err(_) => self.auth_url.clone(),
        }
    }

    /// Trades the callback's `code` for an access token, then asks the
    /// provider who the user is.
    pub async fn fetch_identity(&self, http: &reqwest::Client, code: &str, verifier: &str) -> Result<ExternalIdentity, String> {
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", self.redirect_uri.as_str()),
            ("client_id", self.client_id.as_str()),
            ("client_secret", self.client_secret.as_str()),
            ("code_verifier", verifier),
        ];
        let token: Value = http
            .post(&self.token_url)
            .header(reqwest::header::ACCEPT, "application/json")
            .form(&form)
            .send()
            .await
            .map_err(|e| format!("토큰 요청 실패: {e}"))?
            .json()
            .await
            .map_err(|e| format!("토큰 응답을 읽을 수 없음: {e}"))?;
        let access_token = text(&token["access_token"]).ok_or_else(|| {
            let reason = text(&token["error_description"]).or_else(|| text(&token["error"])).unwrap_or_default();
            format!("토큰을 받지 못했습니다. {reason}")
        })?;

        let response = http
            .get(&self.userinfo_url)
            .bearer_auth(access_token)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| format!("사용자 정보 요청 실패: {e}"))?;
        if !response.status().is_success() {
            return Err(format!("사용자 정보 요청 실패: HTTP {}", response.status()));
        }
        let info: Value = response.json().await.map_err(|e| format!("사용자 정보를 읽을 수 없음: {e}"))?;
        let (subject, email, name) = (self.profile)(&info).ok_or("사용자 id가 없는 응답입니다.")?;
        Ok(ExternalIdentity { provider: self.id.to_string(), subject, email, name })
    }
}

/// Only paths on this site, so a crafted link cannot bounce the user
/// elsewhere after logging in.
pub fn safe_next(next: Option<&str>) -> String {
    match next {
        Some(n) if n.starts_with('/') && !n.starts_with("//") && !n.contains('\\') => n.to_string(),
        _ => "/workspaces".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn preset(id: &str) -> &'static Preset {
        PRESETS.iter().find(|p| p.id == id).unwrap()
    }

    #[test]
    fn reads_each_providers_profile() {
        let google = json!({ "sub": "1098", "email": "a@gmail.com", "name": "Kim" });
        assert_eq!((preset("google").profile)(&google), Some(("1098".into(), Some("a@gmail.com".into()), Some("Kim".into()))));

        let kakao = json!({ "id": 4321, "kakao_account": { "profile": { "nickname": "카카오" } } });
        assert_eq!((preset("kakao").profile)(&kakao), Some(("4321".into(), None, Some("카카오".into()))));

        let naver = json!({ "resultcode": "00", "response": { "id": "nv1", "email": "b@naver.com", "nickname": "네이버" } });
        assert_eq!((preset("naver").profile)(&naver), Some(("nv1".into(), Some("b@naver.com".into()), Some("네이버".into()))));

        let github = json!({ "id": 77, "login": "octo", "name": null, "email": null });
        assert_eq!((preset("github").profile)(&github), Some(("77".into(), None, Some("octo".into()))));

        assert_eq!((preset("google").profile)(&json!({ "error": "invalid_token" })), None);
    }

    #[test]
    fn pkce_challenge_is_the_hashed_verifier() {
        // RFC 7636, appendix B.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        assert_ne!(Pkce::new().verifier, Pkce::new().verifier);
    }

    #[test]
    fn next_stays_on_this_site() {
        assert_eq!(safe_next(Some("/w/default/t/default")), "/w/default/t/default");
        assert_eq!(safe_next(Some("//evil.example")), "/workspaces");
        assert_eq!(safe_next(Some("https://evil.example")), "/workspaces");
        assert_eq!(safe_next(Some("/\\evil.example")), "/workspaces");
        assert_eq!(safe_next(None), "/workspaces");
    }
}
