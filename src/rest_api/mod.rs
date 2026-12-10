//! API Gateway REST API `TOKEN` authorizer for Mondo Identity.
//!
//! The [`Authorizer`] parses bearer tokens, discovers issuer and JWKS metadata from
//! `/.well-known/openid-configuration`, verifies JWTs, validates issuer, audience, and expiration,
//! then returns `tenantId`, `appId`, and `userId` in the authorizer context. Implement
//! [`AuthorizerHooks`] to add custom validation, context, or policy decisions.

mod claims;
mod config;
mod discovery;
pub(crate) mod error;
mod policy;

use std::future::Future;
use std::sync::Mutex;
use std::time::Instant;

use jsonwebtoken::Validation;
use lambda_runtime::{LambdaEvent, service_fn};
use serde_json::{Value, json};
use tokio::sync::OnceCell;

pub use claims::{
    ClaimExpectation, Claims, Context, ScalarValue, assert_required_claims, build_default_context,
    build_mapped_context, get_claim, get_scopes,
};
pub use config::Config;
pub use error::{BoxError, Error};
pub use policy::{AuthorizerResponse, PolicyStatementOverride, build_all_methods_resource};

/// The `aws_lambda_events` types in this module's API, re-exported so a custom handler doesn't need
/// its own matching version of that crate.
pub use aws_lambda_events::apigw::{
    ApiGatewayCustomAuthorizerPolicy, ApiGatewayCustomAuthorizerRequest,
    ApiGatewayCustomAuthorizerResponse,
};
pub use aws_lambda_events::iam::{IamPolicyEffect, IamPolicyStatement};

use claims::safe_claim_log_context;
use discovery::{DISCOVERY_COOLDOWN, Discovery};
use error::{error_log_context, unauthorized};
use policy::{build_response, forbidden_response};

/// Principal used when a verified token has no `sub` claim.
const DEFAULT_PRINCIPAL_ID: &str = "mondo-user";

/// Bounds how much of a malformed authorization value is logged as its scheme.
const MAX_LOGGED_SCHEME_CHARS: usize = 16;

/// Callbacks that customize an [`Authorizer`]. They run after the token has been verified and the
/// configured required claims have been checked. Every method has a no-op default.
///
/// [`build_context`](Self::build_context) can hand the hooks after it a [`State`](Self::State),
/// such as a record it read, so they don't read it again. Unlike the context, the state isn't sent
/// to the integration. Hooks that keep nothing declare `type State = ();`.
///
/// Any hook may refuse the request with [`Error::Forbidden`] (`Err(Error::Forbidden.into())`): the
/// token is valid, but its bearer may not act, and the answer is an explicit Deny of every method in
/// the stage, without context or usage key, which API Gateway answers with a 403 and caches per token
/// as it would an Allow. Any other error from [`validate_claims`](Self::validate_claims) denies the
/// request as unauthorized (401). Errors from the other hooks fail the request with a 500, except
/// [`Error::Unauthorized`] (`Err(Error::Unauthorized.into())`), which denies it (401).
pub trait AuthorizerHooks: Send + Sync {
    /// What [`build_context`](Self::build_context) hands the hooks after it, for the same request.
    type State: Default + Send + Sync;

    fn validate_claims(
        &self,
        claims: &Claims,
    ) -> impl Future<Output = Result<(), BoxError>> + Send {
        let _ = claims;
        async { Ok(()) }
    }

    /// Returns the context to send to the integration, and the [`State`](Self::State) for the
    /// hooks after it. `context` holds the default `tenantId`, `appId`, and `userId` values and the
    /// `MONDO_CONTEXT_CLAIMS` mappings; the hook can add, replace, or remove entries.
    fn build_context(
        &self,
        claims: &Claims,
        context: Context,
    ) -> impl Future<Output = Result<(Context, Self::State), BoxError>> + Send {
        let _ = claims;
        async move { Ok((context, Self::State::default())) }
    }

    /// Fields merged over the `MONDO_POLICY_STATEMENT` policy statement.
    fn build_policy_statement(
        &self,
        input: PolicyInput<'_>,
    ) -> impl Future<Output = Result<PolicyStatementOverride, BoxError>> + Send {
        let _ = input;
        async { Ok(PolicyStatementOverride::default()) }
    }

    /// The API key whose usage plan meters the request, for an API whose key source is
    /// `AUTHORIZER`. `context` and `state` are the ones [`build_context`](Self::build_context)
    /// returned. API Gateway caches it with the policy, per token. `None`, the default, names no
    /// key, so a method that requires one refuses the request with a 403.
    fn usage_identifier_key(
        &self,
        claims: &Claims,
        context: &Context,
        state: &Self::State,
    ) -> impl Future<Output = Result<Option<String>, BoxError>> + Send {
        let _ = (claims, context, state);
        async { Ok(None) }
    }
}

/// Input to [`AuthorizerHooks::build_policy_statement`].
#[derive(Clone, Copy, Debug)]
pub struct PolicyInput<'a> {
    pub claims: &'a Claims,
    pub method_arn: &'a str,
}

/// The default [`AuthorizerHooks`], which adds nothing.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoHooks;

impl AuthorizerHooks for NoHooks {
    type State = ();
}

/// A REST API token authorizer. Create one per Lambda execution environment so the OIDC discovery
/// document and JWKS are cached across invocations.
pub struct Authorizer<H = NoHooks> {
    config: Config,
    hooks: H,
    client: reqwest::Client,
    discovery: OnceCell<Discovery>,
    discovery_failed_at: Mutex<Option<Instant>>,
}

impl Authorizer {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            hooks: NoHooks,
            client: reqwest::Client::new(),
            discovery: OnceCell::new(),
            discovery_failed_at: Mutex::default(),
        }
    }

    /// Creates an authorizer configured from the `MONDO_*` environment variables.
    pub fn from_env() -> Result<Self, Error> {
        Ok(Self::new(Config::from_env()?))
    }
}

impl<H: AuthorizerHooks> Authorizer<H> {
    pub fn with_hooks<T: AuthorizerHooks>(self, hooks: T) -> Authorizer<T> {
        Authorizer {
            config: self.config,
            hooks,
            client: self.client,
            discovery: self.discovery,
            discovery_failed_at: self.discovery_failed_at,
        }
    }

    pub fn with_http_client(self, client: reqwest::Client) -> Self {
        Self {
            client,
            discovery: OnceCell::new(),
            discovery_failed_at: Mutex::default(),
            ..self
        }
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Authorizes a request. Denied requests return [`Error::Unauthorized`]; a request a hook
    /// refuses with [`Error::Forbidden`] is answered with a Deny policy.
    pub async fn authorize(
        &self,
        event: &ApiGatewayCustomAuthorizerRequest,
    ) -> Result<AuthorizerResponse, Error> {
        let result = self.try_authorize(event).await;

        if let Err(error) = &result
            && !error.is_unauthorized()
        {
            tracing::error!(error = %error, "Authorizer failed");
        }

        result
    }

    async fn try_authorize(
        &self,
        event: &ApiGatewayCustomAuthorizerRequest,
    ) -> Result<AuthorizerResponse, Error> {
        // API Gateway always sends one for a `TOKEN` authorizer.
        let method_arn = event.method_arn.as_deref().ok_or(Error::MissingMethodArn)?;
        let token = get_bearer_token(event.authorization_token.as_deref())?;
        let claims = self.verify_token(token).await?;

        tracing::info!(details = %safe_claim_log_context(&claims), "Token verified");

        assert_required_claims(&claims, &self.config.required_claims)?;
        let principal_id =
            get_claim(&claims, "sub").unwrap_or_else(|| DEFAULT_PRINCIPAL_ID.to_owned());
        let (policy_statement, context, usage_identifier_key) =
            match self.run_hooks(&claims, method_arn).await {
                Ok(answer) => answer,
                Err(Error::Forbidden) => {
                    tracing::debug!(method_arn, "Authorizer forbade the request");
                    return Ok(forbidden_response(principal_id, method_arn));
                }
                Err(error) => return Err(error),
            };
        let mut response = build_response(principal_id, method_arn, policy_statement, context);
        response.usage_identifier_key = usage_identifier_key;

        tracing::debug!(method_arn, "Authorizer success");

        Ok(response)
    }

    /// The hooks' policy statement, context and usage identifier key for the verified `claims`.
    async fn run_hooks(
        &self,
        claims: &Claims,
        method_arn: &str,
    ) -> Result<(PolicyStatementOverride, Context, Option<String>), Error> {
        self.hooks.validate_claims(claims).await.map_err(|error| {
            if error
                .downcast_ref::<Error>()
                .is_some_and(Error::is_forbidden)
            {
                return Error::Forbidden;
            }
            let mut details = safe_claim_log_context(claims);
            if let (Value::Object(details), Value::Object(error_context)) =
                (&mut details, error_log_context(error.as_ref()))
            {
                details.extend(error_context);
            }

            unauthorized("custom_claim_validation_failed", details)
        })?;

        let mut context = build_default_context(claims);
        context.extend(build_mapped_context(claims, &self.config.context_claims));
        let (context, state) = self
            .hooks
            .build_context(claims, context)
            .await
            .map_err(Error::from_hook)?;

        let policy_statement = self.config.policy_statement.clone().merge(
            self.hooks
                .build_policy_statement(PolicyInput { claims, method_arn })
                .await
                .map_err(Error::from_hook)?,
        );
        let usage_identifier_key = self
            .hooks
            .usage_identifier_key(claims, &context, &state)
            .await
            .map_err(Error::from_hook)?;
        Ok((policy_statement, context, usage_identifier_key))
    }

    /// Verifies a JWT's signature against the IdP's JWKS and validates its issuer, audience, and
    /// expiration.
    pub async fn verify_token(&self, token: &str) -> Result<Claims, Error> {
        let discovery = self.discovery().await?;

        tracing::debug!(
            audience = ?self.config.audience,
            issuer = %discovery.issuer,
            "Verifying JWT"
        );

        let header = jsonwebtoken::decode_header(token).map_err(jwt_verification_failed)?;
        let mut validation = Validation::new(header.alg);
        validation.leeway = 0;
        validation.validate_nbf = true;
        validation.set_required_spec_claims(&["exp", "iss", "aud"]);
        validation.set_issuer(&[&discovery.issuer]);
        validation.set_audience(&self.config.audience);

        let candidates = discovery.jwks.candidate_keys(&header).await?;
        let mut last_error = None;

        for key in &candidates {
            match jsonwebtoken::decode::<Claims>(token, &key.decoding_key, &validation) {
                Ok(data) => return Ok(data.claims),
                Err(error) => last_error = Some(error),
            }
        }

        Err(match last_error {
            Some(error) => jwt_verification_failed(error),
            None => unauthorized(
                "jwt_verification_failed",
                json!({
                    "errorMessage": "no applicable key found in the JSON Web Key Set",
                    "errorName": "JWKSNoMatchingKey",
                }),
            ),
        })
    }

    /// The OIDC discovery document, fetched on first use. After a failed fetch, requests fail
    /// without retrying until the cooldown has passed, so an unreachable IdP doesn't stall every
    /// request until it times out.
    async fn discovery(&self) -> Result<&Discovery, Error> {
        self.discovery
            .get_or_try_init(|| async {
                if self
                    .discovery_failed_at
                    .lock()
                    .unwrap()
                    .is_some_and(|failed_at| failed_at.elapsed() < DISCOVERY_COOLDOWN)
                {
                    return Err(Error::DiscoveryCooldown);
                }

                Discovery::fetch(&self.client, &self.config.discovery_url())
                    .await
                    .inspect_err(|_| {
                        *self.discovery_failed_at.lock().unwrap() = Some(Instant::now());
                    })
            })
            .await
    }
}

/// Extracts the token from a `Bearer <token>` authorization value (case-insensitive scheme).
pub fn get_bearer_token(authorization_token: Option<&str>) -> Result<&str, Error> {
    let token = authorization_token
        .and_then(|value| {
            value
                .get(..6)
                .filter(|scheme| scheme.eq_ignore_ascii_case("bearer"))
                .map(|_| &value[6..])
        })
        .filter(|rest| rest.starts_with(char::is_whitespace))
        .map(str::trim_start)
        // Like `^Bearer\s+(.+)$`, the token itself may not span lines.
        .filter(|token| !token.contains(['\n', '\r', '\u{2028}', '\u{2029}']))
        .map(str::trim)
        .filter(|token| !token.is_empty());

    let Some(token) = token else {
        // Only a word followed by whitespace is a scheme; a bare value may be the credential.
        let authorization_scheme = authorization_token
            .and_then(|value| value.split_once(char::is_whitespace))
            .map(|(scheme, _)| scheme)
            .filter(|scheme| !scheme.is_empty())
            .map(|scheme| {
                scheme
                    .chars()
                    .take(MAX_LOGGED_SCHEME_CHARS)
                    .collect::<String>()
            });

        return Err(unauthorized(
            "authorization_header_missing_or_malformed",
            json!({
                "authorizationScheme": authorization_scheme,
                "hasAuthorizationToken": authorization_token.is_some_and(|value| !value.is_empty()),
            }),
        ));
    };

    tracing::debug!(
        token_length = token.len(),
        "Bearer token extracted from authorization header"
    );

    Ok(token)
}

fn jwt_verification_failed(error: jsonwebtoken::errors::Error) -> Error {
    unauthorized("jwt_verification_failed", error_log_context(&error))
}

/// Runs `authorizer` as the Lambda function handler.
pub async fn run<H: AuthorizerHooks>(
    authorizer: Authorizer<H>,
) -> Result<(), lambda_runtime::Error> {
    let authorizer = &authorizer;

    lambda_runtime::run(service_fn(
        move |event: LambdaEvent<ApiGatewayCustomAuthorizerRequest>| async move {
            authorizer.authorize(&event.payload).await
        },
    ))
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_bearer_tokens() {
        assert_eq!(
            get_bearer_token(Some("Bearer abc.def.ghi")).unwrap(),
            "abc.def.ghi"
        );
        assert_eq!(get_bearer_token(Some("bearer token")).unwrap(), "token");
        assert_eq!(get_bearer_token(Some("BEARER\t token ")).unwrap(), "token");
    }

    #[test]
    fn rejects_missing_bearer_tokens_as_unauthorized() {
        for value in [
            None,
            Some(""),
            Some("Token abc"),
            Some("Bearer"),
            Some("Bearer    "),
            Some("Bearerabc"),
            Some("Bearer abc\ndef"),
            Some("Bé"),
        ] {
            assert!(
                get_bearer_token(value).unwrap_err().is_unauthorized(),
                "{value:?}"
            );
        }
    }
}
