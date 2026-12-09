// Copyright 2026 OpenObserve Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

use std::{future::Future, io, pin::Pin, time::Duration};

use axum::{
    Json,
    extract::Query,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
};
use axum_extra::extract::{
    CookieJar,
    cookie::{Cookie, SameSite},
};
use config::{get_config, utils::time::now_micros};
use infra::table::oidc::{self, Attempt, Proof, SignIn};
use openidconnect::{
    AccessToken, AccessTokenHash, AsyncHttpClient, AuthType, AuthorizationCode, ClientId,
    ClientSecret, CsrfToken, EndpointMaybeSet, EndpointNotSet, EndpointSet, HttpRequest,
    HttpResponse, IssuerUrl, JwsSigningAlgorithm, Nonce, OAuth2TokenResponse, PkceCodeChallenge,
    PkceCodeVerifier, PrivateSigningKey, RedirectUrl, RequestTokenError, Scope, TokenResponse,
    core::{
        CoreAuthenticationFlow, CoreClient, CoreClientAuthMethod, CoreHmacKey, CoreIdToken,
        CoreIdTokenClaims, CoreIdTokenVerifier, CoreProviderMetadata,
    },
};
use openobserve_api_common::extractors::Headers;
use openobserve_core::{
    auth::{UserEmail, cookie_session_id},
    session::{create_oidc_session, oidc_principal, remove_session},
};
use serde::{Deserialize, Serialize};

use super::session::session_cookie;

const STATE_COOKIE: &str = "__Host-o2_oidc";
const ATTEMPT_TTL_SECONDS: i64 = 600;
const SESSION_TTL_SECONDS: i64 = 3600;
const MAX_PROVIDER_RESPONSE_BYTES: usize = 1024 * 1024;

type Client = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

struct ProviderHttp(reqwest::Client);

impl<'c> AsyncHttpClient<'c> for ProviderHttp {
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, io::Error>> + Send + 'c>>;

    fn call(&'c self, request: HttpRequest) -> Self::Future {
        Box::pin(oidc_http(&self.0, request))
    }
}

#[derive(Deserialize)]
pub struct Callback {
    code: Option<String>,
    state: Option<String>,
}

#[derive(Deserialize)]
pub struct ApprovalQuery {
    email: String,
}

#[derive(Deserialize)]
pub struct Identity {
    subject: String,
}

#[derive(Serialize)]
struct BrowserProfile {
    email: String,
    given_name: String,
    family_name: String,
    auth_time: i64,
    expires_at: i64,
}

#[derive(Clone, Copy)]
enum LoginPage {
    Complete,
    AwaitingOrganization,
    AwaitingApproval,
    Refused,
}

impl LoginPage {
    fn status(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::AwaitingOrganization => "awaiting_organization",
            Self::AwaitingApproval => "awaiting_approval",
            Self::Refused => "refused",
        }
    }
}

pub async fn start(cookies: CookieJar) -> Response {
    let cfg = get_config();
    if !cfg.auth.oidc_enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Ok((client, _)) = discover(&cfg.auth).await else {
        return unavailable(&cfg.auth.oidc_issuer, "provider discovery failed");
    };
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let (url, state, nonce) = client
        .authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        )
        .set_pkce_challenge(challenge)
        .add_scope(Scope::new("email".into()))
        .add_scope(Scope::new("profile".into()))
        .url();
    let browser = CsrfToken::new_random();
    let now = now_micros();
    let attempt = Attempt {
        state_digest: sha256::digest(state.secret()),
        browser_digest: sha256::digest(browser.secret()),
        issuer: cfg.auth.oidc_issuer.clone(),
        nonce: nonce.secret().to_owned(),
        verifier: verifier.secret().to_owned(),
        expires_at: now.saturating_add(ATTEMPT_TTL_SECONDS * 1_000_000),
    };
    if oidc::save_attempt(attempt, now).await.is_err() {
        return unavailable(&cfg.auth.oidc_issuer, "could not store login attempt");
    }
    let jar = cookies.add(state_cookie(
        browser.secret().to_owned(),
        ATTEMPT_TTL_SECONDS,
    ));
    no_store((jar, Redirect::to(url.as_str())).into_response())
}

pub async fn callback(
    cookies: CookieJar,
    headers: HeaderMap,
    Query(query): Query<Callback>,
) -> Response {
    let cfg = get_config();
    if !cfg.auth.oidc_enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    let claims = verify_callback(&cookies, query, &cfg.auth).await;
    let jar = cookies.remove(state_cookie(String::new(), 0));
    let claims = match claims {
        Ok(Some(claims)) => claims,
        Ok(None) => return redirect_to_ui(jar, LoginPage::Refused, &cfg.auth),
        Err(_) => {
            let response = unavailable(&cfg.auth.oidc_issuer, "could not consume login attempt");
            return (jar, response).into_response();
        }
    };
    finish_login(jar, &headers, &claims, &cfg.auth).await
}

pub async fn browser_session(headers: HeaderMap) -> Response {
    let auth = &get_config().auth;
    if !auth.oidc_enabled {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(id) = cookie_session_id(&headers) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let record = match db::session::get_record(&id).await {
        Ok(Some(record)) => record,
        Ok(None) => return StatusCode::UNAUTHORIZED.into_response(),
        Err(_) => return unavailable(&auth.oidc_issuer, "could not load login session"),
    };
    let account = match oidc_principal(&record.access_token).await {
        Ok(Some(account)) => account,
        Ok(None) => return StatusCode::UNAUTHORIZED.into_response(),
        Err(_) => return unavailable(&auth.oidc_issuer, "could not resolve identity binding"),
    };
    match oidc::account_role(&account, &auth.oidc_issuer, None).await {
        Ok(Some(_)) => no_store(
            Json(BrowserProfile {
                email: account.email,
                given_name: account.first_name,
                family_name: account.last_name,
                auth_time: record.created_at / 1_000_000,
                expires_at: record.expires_at / 1_000_000,
            })
            .into_response(),
        ),
        Ok(_) => StatusCode::UNAUTHORIZED.into_response(),
        Err(_) => unavailable(&auth.oidc_issuer, "could not load organization membership"),
    }
}

pub async fn approvals(
    Headers(caller): Headers<UserEmail>,
    Query(query): Query<ApprovalQuery>,
) -> Response {
    let cfg = get_config();
    if let Err(response) = require_root(&cfg.auth, &caller) {
        return response;
    }
    match oidc::pending_approvals(&query.email, &cfg.auth.oidc_issuer, now_micros()).await {
        Ok(approvals) => no_store(Json(approvals).into_response()),
        Err(_) => unavailable(&cfg.auth.oidc_issuer, "could not load pending approvals"),
    }
}

pub async fn approve(
    headers: HeaderMap,
    Headers(caller): Headers<UserEmail>,
    Json(identity): Json<Identity>,
) -> Response {
    let cfg = get_config();
    if let Err(response) = require_root_write(&cfg.auth, &caller, &headers) {
        return response;
    }
    root_result(
        oidc::approve(&cfg.auth.oidc_issuer, &identity.subject, now_micros()).await,
        &cfg.auth.oidc_issuer,
        "could not save identity approval",
    )
}

pub async fn disable(
    headers: HeaderMap,
    Headers(caller): Headers<UserEmail>,
    Json(identity): Json<Identity>,
) -> Response {
    let cfg = get_config();
    if let Err(response) = require_root_write(&cfg.auth, &caller, &headers) {
        return response;
    }
    root_result(
        oidc::disable(&cfg.auth.oidc_issuer, &identity.subject).await,
        &cfg.auth.oidc_issuer,
        "could not disable identity",
    )
}

async fn discover(auth: &config::config::Auth) -> anyhow::Result<(Client, ProviderHttp)> {
    let builder = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10));
    let mut tls = openobserve_tls::InternalTls::from_config(&get_config());
    tls.enabled = true;
    tls.skip_verify = false;
    tls.cert_domain.clear();
    let http = ProviderHttp(openobserve_tls::apply_internal_tls(builder, &tls)?.build()?);
    let client = discover_client(auth, &http).await?;
    Ok((client, http))
}

async fn discover_client<'c, H>(
    auth: &config::config::Auth,
    request: &'c H,
) -> anyhow::Result<Client>
where
    H: AsyncHttpClient<'c>,
    H::Error: Send + Sync,
{
    let metadata =
        CoreProviderMetadata::discover_async(IssuerUrl::new(auth.oidc_issuer.clone())?, request)
            .await?;
    let auth_endpoint = metadata.authorization_endpoint().url();
    if auth_endpoint.scheme() != "https"
        || auth_endpoint.host().is_none()
        || !auth_endpoint.username().is_empty()
        || auth_endpoint.password().is_some()
        || auth_endpoint.fragment().is_some()
        || metadata
            .token_endpoint()
            .is_none_or(|endpoint| endpoint.url().scheme() != "https")
    {
        anyhow::bail!("invalid issuer endpoints");
    }
    let auth_type = if metadata
        .token_endpoint_auth_methods_supported()
        .is_some_and(|supported| {
            !supported.contains(&CoreClientAuthMethod::ClientSecretBasic)
                && supported.contains(&CoreClientAuthMethod::ClientSecretPost)
        }) {
        AuthType::RequestBody
    } else {
        AuthType::BasicAuth
    };
    Ok(Client::from_provider_metadata(
        metadata,
        ClientId::new(auth.oidc_client_id.clone()),
        Some(ClientSecret::new(auth.oidc_client_secret.clone())),
    )
    .set_auth_type(auth_type)
    .set_redirect_uri(RedirectUrl::new(auth.oidc_redirect_uri.clone())?))
}

async fn oidc_http(
    client: &reqwest::Client,
    request: HttpRequest,
) -> Result<HttpResponse, io::Error> {
    let (head, body) = request.into_parts();
    let mut response = client
        .request(head.method, head.uri.to_string())
        .headers(head.headers)
        .body(body)
        .send()
        .await
        .map_err(io::Error::other)?;
    let mut output = HttpResponse::new(Vec::new());
    *output.status_mut() = response.status();
    *output.headers_mut() = std::mem::take(response.headers_mut());
    while let Some(chunk) = response.chunk().await.map_err(io::Error::other)? {
        if output.body().len().saturating_add(chunk.len()) > MAX_PROVIDER_RESPONSE_BYTES {
            return Err(io::Error::other("OIDC provider response is too large"));
        }
        output.body_mut().extend_from_slice(&chunk);
    }
    Ok(output)
}

async fn verify_callback(
    cookies: &CookieJar,
    query: Callback,
    auth: &config::config::Auth,
) -> Result<Option<CoreIdTokenClaims>, sea_orm::DbErr> {
    let (Some(state), Some(browser)) = (query.state, cookies.get(STATE_COOKIE)) else {
        return Ok(None);
    };
    let Some(attempt) = oidc::take_attempt(
        &sha256::digest(state),
        &sha256::digest(browser.value()),
        &auth.oidc_issuer,
        now_micros(),
    )
    .await?
    else {
        return Ok(None);
    };
    let Some(code) = query.code else {
        log_failure(&auth.oidc_issuer, "provider omitted authorization code");
        return Ok(None);
    };
    Ok(redeem(auth, code, attempt).await.ok())
}

async fn redeem(
    auth: &config::config::Auth,
    code: String,
    attempt: Attempt,
) -> anyhow::Result<CoreIdTokenClaims> {
    let (client, http) = discover(auth).await.inspect_err(|_| {
        log_failure(&auth.oidc_issuer, "provider discovery failed");
    })?;
    exchange(&client, &http, code, attempt, &auth.oidc_client_secret).await
}

async fn exchange<'c, H>(
    client: &'c Client,
    request: &'c H,
    code: String,
    attempt: Attempt,
    client_secret: &str,
) -> anyhow::Result<CoreIdTokenClaims>
where
    H: AsyncHttpClient<'c>,
{
    let issuer = &attempt.issuer;
    let tokens = client
        .exchange_code(AuthorizationCode::new(code))
        .inspect_err(|_| log_failure(issuer, "token endpoint unavailable"))?
        .set_pkce_verifier(PkceCodeVerifier::new(attempt.verifier))
        .request_async(request)
        .await
        .map_err(|error| {
            let category = match error {
                RequestTokenError::Request(_) => "token endpoint request failed",
                RequestTokenError::ServerResponse(_) => "provider rejected token exchange",
                RequestTokenError::Parse(..) | RequestTokenError::Other(_) => {
                    "invalid token endpoint response"
                }
            };
            log_failure(issuer, category);
            anyhow::anyhow!("OIDC token exchange was refused")
        })?;
    let id_token = tokens.id_token().ok_or_else(|| {
        log_failure(issuer, "provider omitted ID token");
        anyhow::anyhow!("OIDC provider omitted ID token")
    })?;
    verified_claims(
        id_token,
        &client.id_token_verifier(),
        &Nonce::new(attempt.nonce),
        tokens.access_token(),
        client_secret,
    )
    .inspect_err(|_| log_failure(issuer, "ID token validation failed"))
}

fn verified_claims(
    token: &CoreIdToken,
    verifier: &CoreIdTokenVerifier<'_>,
    nonce: &Nonce,
    access_token: &AccessToken,
    client_secret: &str,
) -> anyhow::Result<CoreIdTokenClaims> {
    let claims = token.claims(verifier, nonce)?;
    if let Some(expected) = claims.access_token_hash() {
        let algorithm = token.signing_alg()?;
        let actual = if algorithm.uses_shared_secret() {
            let key = CoreHmacKey::new(client_secret).as_verification_key();
            AccessTokenHash::from_token(access_token, algorithm, &key)?
        } else {
            AccessTokenHash::from_token(access_token, algorithm, token.signing_key(verifier)?)?
        };
        if expected != &actual {
            anyhow::bail!("OIDC access token does not match ID token");
        }
    }
    Ok(claims.clone())
}

async fn finish_login(
    cookies: CookieJar,
    headers: &HeaderMap,
    claims: &CoreIdTokenClaims,
    auth: &config::config::Auth,
) -> Response {
    let now = now_micros();
    let proof = Proof {
        issuer: claims.issuer().as_str(),
        subject: claims.subject().as_str(),
        verified_email: claims
            .email()
            .filter(|_| claims.email_verified() == Some(true))
            .map(|email| email.as_str()),
        first_name: claims
            .given_name()
            .and_then(|name| name.get(None))
            .map_or("", |name| name.as_str()),
        last_name: claims
            .family_name()
            .and_then(|name| name.get(None))
            .map_or("", |name| name.as_str()),
    };
    match oidc::provision(&proof, now).await {
        Ok(SignIn::Account(account)) => enter_account(cookies, headers, &account, now, auth).await,
        Ok(SignIn::NeedsApproval) => {
            waiting(cookies, headers, LoginPage::AwaitingApproval, auth).await
        }
        Ok(SignIn::Refused) => redirect_to_ui(cookies, LoginPage::Refused, auth),
        Err(_) => unavailable(&auth.oidc_issuer, "could not provision local identity"),
    }
}

async fn enter_account(
    cookies: CookieJar,
    headers: &HeaderMap,
    account: &oidc::Principal,
    now: i64,
    auth: &config::config::Auth,
) -> Response {
    match oidc::account_role(account, &auth.oidc_issuer, None).await {
        Ok(Some(_)) => {}
        Ok(_) => return waiting(cookies, headers, LoginPage::AwaitingOrganization, auth).await,
        Err(_) => return unavailable(&auth.oidc_issuer, "could not load organization membership"),
    }
    if end_previous_session(headers).await.is_err() {
        return unavailable(&auth.oidc_issuer, "could not end previous login session");
    }
    let expires = time::OffsetDateTime::now_utc() + time::Duration::seconds(SESSION_TTL_SECONDS);
    let expiry_micros = expires.unix_timestamp() * 1_000_000;
    let Ok(id) = create_oidc_session(account, now, expiry_micros).await else {
        return unavailable(&auth.oidc_issuer, "could not create login session");
    };
    let mut cookie = session_cookie(&id, expires);
    cookie.set_secure(true);
    cookie.set_same_site(SameSite::Lax);
    redirect_to_ui(cookies.add(cookie), LoginPage::Complete, auth)
}

async fn waiting(
    cookies: CookieJar,
    headers: &HeaderMap,
    page: LoginPage,
    auth: &config::config::Auth,
) -> Response {
    if end_previous_session(headers).await.is_err() {
        return unavailable(&auth.oidc_issuer, "could not end previous login session");
    }
    let cookies = cookies.remove(
        Cookie::build(("auth_tokens", ""))
            .path("/")
            .secure(true)
            .build(),
    );
    redirect_to_ui(cookies, page, auth)
}

async fn end_previous_session(headers: &HeaderMap) -> anyhow::Result<()> {
    if let Some(id) = cookie_session_id(headers) {
        remove_session(&id).await?;
    }
    Ok(())
}

fn state_cookie(value: String, max_age: i64) -> Cookie<'static> {
    Cookie::build((STATE_COOKIE, value))
        .path("/")
        .secure(true)
        .http_only(true)
        .same_site(SameSite::Lax)
        .max_age(time::Duration::seconds(max_age))
        .build()
}

fn redirect_to_ui(cookies: CookieJar, outcome: LoginPage, auth: &config::config::Auth) -> Response {
    let Ok(mut url) = url::Url::parse(&auth.oidc_redirect_uri) else {
        return unavailable(&auth.oidc_issuer, "invalid callback configuration");
    };
    let Some(base) = url.path().strip_suffix("/auth/oidc/callback") else {
        return unavailable(&auth.oidc_issuer, "invalid callback configuration");
    };
    url.set_path(&format!("{base}/web/cb"));
    url.query_pairs_mut().append_pair("oidc", outcome.status());
    no_store((cookies, Redirect::to(url.as_str())).into_response())
}

fn no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        header::HeaderValue::from_static("no-referrer"),
    );
    response
}

fn log_failure(issuer: &str, category: &'static str) {
    log::warn!("[OIDC] {issuer}: {category}");
}

fn unavailable(issuer: &str, category: &'static str) -> Response {
    log_failure(issuer, category);
    no_store(
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "OIDC login is temporarily unavailable",
        )
            .into_response(),
    )
}

fn require_root(auth: &config::config::Auth, caller: &UserEmail) -> Result<(), Response> {
    if !auth.oidc_enabled {
        return Err(StatusCode::NOT_FOUND.into_response());
    }
    if !db::user::is_root_user(&caller.user_id) {
        return Err(StatusCode::FORBIDDEN.into_response());
    }
    Ok(())
}

fn require_root_write(
    auth: &config::config::Auth,
    caller: &UserEmail,
    headers: &HeaderMap,
) -> Result<(), Response> {
    require_root(auth, caller)?;
    let application_origin = url::Url::parse(&auth.oidc_redirect_uri)
        .map_err(|_| unavailable(&auth.oidc_issuer, "invalid callback configuration"))?
        .origin()
        .ascii_serialization();
    let allowed = match headers.get(header::ORIGIN) {
        Some(origin) => origin.as_bytes() == application_origin.as_bytes(),
        None => cookie_session_id(headers).is_none() && headers.contains_key(header::AUTHORIZATION),
    };
    if allowed {
        Ok(())
    } else {
        Err(StatusCode::FORBIDDEN.into_response())
    }
}

fn root_result(
    result: Result<bool, sea_orm::DbErr>,
    issuer: &str,
    category: &'static str,
) -> Response {
    match result {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(_) => unavailable(issuer, category),
    }
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, collections::HashMap, future::ready};

    use chrono::{TimeDelta, Utc};
    use openidconnect::{
        Audience, EmptyAdditionalClaims, EndUserEmail, StandardClaims, SubjectIdentifier,
        core::CoreJwsSigningAlgorithm,
    };
    use serde_json::{Value, json};

    use super::*;

    const ISSUER: &str = "https://provider.example.test";
    const CALLBACK: &str = "https://observe.example.test/o2/auth/oidc/callback";
    const CLIENT: &str = "openobserve";
    const SECRET: &str = "test-only-shared-key";

    static CAPTURE_LOGGER: CaptureLogger = CaptureLogger;

    thread_local! {
        static OIDC_WARNINGS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    struct CaptureLogger;

    impl log::Log for CaptureLogger {
        fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
            metadata.level() == log::Level::Warn
                && Some(metadata.target()) == module_path!().strip_suffix("::tests")
        }

        fn log(&self, record: &log::Record<'_>) {
            if self.enabled(record.metadata()) {
                OIDC_WARNINGS.with(|entries| {
                    entries.borrow_mut().push(record.args().to_string());
                });
            }
        }

        fn flush(&self) {}
    }

    #[tokio::test]
    async fn oidc_validation_diagnostic_contains_only_the_issuer_and_failure_category() {
        log::set_logger(&CAPTURE_LOGGER).unwrap();
        log::set_max_level(log::LevelFilter::Warn);
        assert!(
            fixture_exchange("private-rejected-nonce", CLIENT, SECRET, ISSUER, 300)
                .await
                .is_err()
        );
        assert!(exchange_fixture_token(None).await.is_err());
        let warnings = OIDC_WARNINGS.with(|entries| std::mem::take(&mut *entries.borrow_mut()));
        assert_eq!(
            warnings,
            [
                format!("[OIDC] {ISSUER}: ID token validation failed"),
                format!("[OIDC] {ISSUER}: provider rejected token exchange"),
            ]
        );
    }

    #[tokio::test]
    async fn fixture_exchange_accepts_verified_identity() {
        let claims = fixture_exchange("expected-nonce", CLIENT, SECRET, ISSUER, 300)
            .await
            .unwrap();
        assert_eq!(claims.subject().as_str(), "stable-subject");
        assert_eq!(claims.email().unwrap().as_str(), "user@example.test");
        assert_eq!(claims.email_verified(), Some(true));
    }

    #[tokio::test]
    async fn fixture_exchange_rejects_invalid_token_claims_and_signature() {
        let variants = [
            ("different-nonce", CLIENT, SECRET, ISSUER, 300),
            ("expected-nonce", "different-client", SECRET, ISSUER, 300),
            ("expected-nonce", CLIENT, "different-secret", ISSUER, 300),
            (
                "expected-nonce",
                CLIENT,
                SECRET,
                "https://other-provider.example.test",
                300,
            ),
            ("expected-nonce", CLIENT, SECRET, ISSUER, -300),
        ];
        for (nonce, audience, secret, issuer, expiry_seconds) in variants {
            assert!(
                fixture_exchange(nonce, audience, secret, issuer, expiry_seconds)
                    .await
                    .is_err()
            );
        }
    }

    async fn fixture_exchange(
        nonce: &str,
        audience: &str,
        secret: &str,
        issuer: &str,
        expiry_seconds: i64,
    ) -> anyhow::Result<CoreIdTokenClaims> {
        let now = Utc::now();
        let claims = CoreIdTokenClaims::new(
            IssuerUrl::new(issuer.into()).unwrap(),
            vec![Audience::new(audience.into())],
            now + TimeDelta::seconds(expiry_seconds),
            now - TimeDelta::seconds(600),
            StandardClaims::new(SubjectIdentifier::new("stable-subject".into()))
                .set_email(Some(EndUserEmail::new("user@example.test".into())))
                .set_email_verified(Some(true)),
            EmptyAdditionalClaims {},
        )
        .set_nonce(Some(Nonce::new(nonce.into())));
        let token = CoreIdToken::new(
            claims,
            &CoreHmacKey::new(secret),
            CoreJwsSigningAlgorithm::HmacSha256,
            Some(&AccessToken::new("fixture-access".into())),
            None,
        )
        .unwrap();
        exchange_fixture_token(Some(&token)).await
    }

    async fn exchange_fixture_token(
        token: Option<&CoreIdToken>,
    ) -> anyhow::Result<CoreIdTokenClaims> {
        let request = |request| ready(Ok::<_, io::Error>(fixture_response(request, token)));
        let auth = config::config::Auth {
            oidc_client_id: CLIENT.into(),
            oidc_client_secret: SECRET.into(),
            oidc_issuer: ISSUER.into(),
            oidc_redirect_uri: CALLBACK.into(),
            ..Default::default()
        };
        let client = discover_client(&auth, &request).await.unwrap();
        exchange(
            &client,
            &request,
            "fixture-code".into(),
            Attempt {
                state_digest: "test-state-digest".into(),
                browser_digest: "test-browser-digest".into(),
                issuer: ISSUER.into(),
                nonce: "expected-nonce".into(),
                verifier: "fixture-verifier".into(),
                expires_at: 0,
            },
            SECRET,
        )
        .await
    }

    fn fixture_response(request: HttpRequest, token: Option<&CoreIdToken>) -> HttpResponse {
        let body: Value = match request.uri().path() {
            "/.well-known/openid-configuration" => json!({
                "issuer": ISSUER,
                "authorization_endpoint": format!("{ISSUER}/authorize"),
                "token_endpoint": format!("{ISSUER}/token"),
                "jwks_uri": format!("{ISSUER}/jwks"),
                "response_types_supported": ["code"],
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["HS256"],
            }),
            "/jwks" => json!({"keys": []}),
            "/token" => {
                let params: HashMap<_, _> = url::form_urlencoded::parse(request.body()).collect();
                assert_eq!(params["redirect_uri"], CALLBACK);
                assert_eq!(params["code"], "fixture-code");
                assert_eq!(params["code_verifier"], "fixture-verifier");
                assert!(request.headers().contains_key(header::AUTHORIZATION));
                let Some(token) = token else {
                    return fixture_json_response(
                        StatusCode::UNAUTHORIZED,
                        json!({
                            "error": "invalid_client",
                            "error_description": "private-provider-response",
                        }),
                    );
                };
                json!({
                    "token_type": "Bearer",
                    "access_token": "fixture-access",
                    "id_token": token,
                })
            }
            path => panic!("unexpected fixture request {path}"),
        };
        fixture_json_response(StatusCode::OK, body)
    }

    fn fixture_json_response(status: StatusCode, body: Value) -> HttpResponse {
        axum::http::Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/json")
            .body(serde_json::to_vec(&body).unwrap())
            .unwrap()
    }
}
