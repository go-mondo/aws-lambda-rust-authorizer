//! Tenant-scoped credentials for the integrations behind an authorizer, enabled by the `sts`
//! feature.
//!
//! [`StsScopedCredentials`] assumes a scope role with the session tag `TenantId=<tenant>`, and
//! returns the credentials as authorizer context entries for the integration to reach DynamoDB
//! with. The scope role, built by the `AuthorizerScopeRole` CDK construct, can only be assumed with
//! that tag, and only allows items whose partition key is the tagged tenant's ID or starts with it
//! and `#`, so credentials an integration is handed can't reach another tenant's partitions.
//!
//! The tag and the role's policy have to agree, so [`TENANT_TAG_KEY`] and [`SCOPE_ROLE_ARN_ENV`]
//! match the construct's `TENANT_TAG` and `SCOPE_ROLE_ARN_ENV`.

use std::future::Future;
use std::time::{Duration, SystemTime};

use aws_sdk_sts::error::DisplayErrorContext;
use aws_sdk_sts::primitives::{DateTime, DateTimeFormat};
use aws_sdk_sts::types::Tag;
use indexmap::IndexMap;
use serde_json::json;

use crate::rest_api::error::unauthorized;
use crate::rest_api::{BoxError, Context, ScalarValue};

/// Where the authorizer finds the scope role's ARN, as the `AuthorizerScopeRole` construct sets it.
pub const SCOPE_ROLE_ARN_ENV: &str = "DYNAMODB_AUTHORIZER_SCOPE_ROLE_ARN";

/// The session tag naming the tenant the credentials are scoped to, which the scope role's policy
/// reads as `aws:PrincipalTag/TenantId`.
pub const TENANT_TAG_KEY: &str = "TenantId";

/// The context entry naming the tenant the credentials are scoped to, so an integration can check
/// they're for the tenant its request acts on.
pub const SCOPE_TENANT_KEY: &str = "scopeTenantId";

/// The context entry holding the credentials' access key ID. The credential entries are named as
/// the Node.js authorizer named them.
pub const ACCESS_KEY_ID_KEY: &str = "awsAccessKeyId";

/// The context entry holding the credentials' secret access key.
pub const SECRET_ACCESS_KEY_KEY: &str = "awsSecretAccessKey";

/// The context entry holding the credentials' session token.
pub const SESSION_TOKEN_KEY: &str = "awsSessionToken";

/// The context entry holding when the credentials expire, formatted by [`iso_timestamp`].
pub const EXPIRATION_KEY: &str = "awsCredentialsExpiration";

/// How long before they expire credentials are replaced. API Gateway caches an allowed request's
/// context, these credentials with it, for up to 5 minutes, and the integration then runs with
/// them, so reused credentials must outlast both.
pub const REFRESH_BEFORE_EXPIRY: Duration = Duration::from_secs(15 * 60);

/// How many tenants' credentials stay cached.
pub const MAX_CACHED_TENANTS: usize = 100;

/// The prefix of a tenant ID, which the scope role's trust policy requires of the tag.
const TENANT_PREFIX: &str = "tnt_";

/// The length of a KSUID's base62 encoding.
const KSUID_LENGTH: usize = 27;

const SESSION_NAME: &str = "authorizer-session";

/// An hour, the longest a role chained from the authorizer's own role can be assumed for.
const SESSION_SECONDS: i32 = 3600;

type Clock = Box<dyn Fn() -> SystemTime + Send + Sync>;

/// Context entries holding credentials for the integrations to use.
pub trait ScopedCredentials: Send + Sync {
    /// The credential entries to add to an allowed request's context, scoped to `tenant_id`'s
    /// partitions.
    fn context(&self, tenant_id: &str) -> impl Future<Output = Result<Context, BoxError>> + Send;
}

/// Assumes the scope role with STS, tagged with the request's tenant, and reuses each tenant's
/// credentials until [`REFRESH_BEFORE_EXPIRY`] before they expire. Reusing them saves a round trip
/// to STS, and lets the integrations reuse the clients they build for them. The
/// [`MAX_CACHED_TENANTS`] most recently used tenants' credentials are kept.
///
/// Create one per Lambda execution environment, like the [`Authorizer`](crate::rest_api::Authorizer).
pub struct StsScopedCredentials {
    client: aws_sdk_sts::Client,
    role_arn: Option<String>,
    now: Clock,
    // Lambda runs one request at a time, so holding the lock across the STS call never makes
    // another wait.
    issued: tokio::sync::Mutex<IndexMap<String, (Context, SystemTime)>>,
}

impl StsScopedCredentials {
    /// Credentials for the scope role `role_arn`. Without one, requests get no credentials, as with
    /// the Node.js authorizer, and a warning is logged.
    pub fn new(client: aws_sdk_sts::Client, role_arn: Option<String>) -> Self {
        if role_arn.is_none() {
            tracing::warn!(
                env_name = SCOPE_ROLE_ARN_ENV,
                "Authorizer STS context skipped because the scope role ARN is missing"
            );
        }

        Self {
            client,
            role_arn,
            now: Box::new(SystemTime::now),
            issued: tokio::sync::Mutex::default(),
        }
    }

    /// Credentials for the scope role in [`SCOPE_ROLE_ARN_ENV`], assumed with an STS client built
    /// from `config`.
    pub fn from_env(config: &aws_config::SdkConfig) -> Self {
        let role_arn = std::env::var(SCOPE_ROLE_ARN_ENV)
            .ok()
            .filter(|value| !value.is_empty());

        Self::new(aws_sdk_sts::Client::new(config), role_arn)
    }

    /// Reads the time from `now` instead of the system clock.
    #[must_use]
    pub fn with_clock(mut self, now: impl Fn() -> SystemTime + Send + Sync + 'static) -> Self {
        self.now = Box::new(now);
        self
    }

    async fn assume(
        &self,
        role_arn: &str,
        tenant_id: &str,
    ) -> Result<(Context, SystemTime), BoxError> {
        let response = self
            .client
            .assume_role()
            .role_arn(role_arn)
            .role_session_name(SESSION_NAME)
            .duration_seconds(SESSION_SECONDS)
            .tags(
                Tag::builder()
                    .key(TENANT_TAG_KEY)
                    .value(tenant_id)
                    .build()?,
            )
            .send()
            .await
            .inspect_err(|error| {
                tracing::error!(
                    role_arn,
                    tenant_id,
                    error = %DisplayErrorContext(error),
                    "Failed to assume the scope role for the authorizer context"
                );
            })?;
        let credentials = response
            .credentials()
            .ok_or("STS AssumeRole returned no credentials")?;

        let context = Context::from([
            entry(ACCESS_KEY_ID_KEY, credentials.access_key_id()),
            entry(SECRET_ACCESS_KEY_KEY, credentials.secret_access_key()),
            entry(SESSION_TOKEN_KEY, credentials.session_token()),
            entry(EXPIRATION_KEY, &iso_timestamp(credentials.expiration())?),
            entry(SCOPE_TENANT_KEY, tenant_id),
        ]);

        Ok((context, SystemTime::try_from(*credentials.expiration())?))
    }
}

impl ScopedCredentials for StsScopedCredentials {
    /// # Errors
    ///
    /// [`Error::Unauthorized`](crate::rest_api::Error::Unauthorized), denying the request, when
    /// `tenant_id` isn't a tenant ID (see [`is_scopable`]): credentials are never issued untagged,
    /// or tagged with something the scope role's trust policy refuses. Any error from STS, which
    /// fails the request with a 500 and isn't cached, so the next request tries again.
    async fn context(&self, tenant_id: &str) -> Result<Context, BoxError> {
        let Some(role_arn) = &self.role_arn else {
            return Ok(Context::new());
        };
        if !is_scopable(tenant_id) {
            return Err(unauthorized(
                "tenant_not_scopable",
                json!({ "tenantId": tenant_id.chars().take(64).collect::<String>() }),
            )
            .into());
        }

        let mut issued = self.issued.lock().await;
        if let Some(index) = issued.get_index_of(tenant_id)
            && (self.now)() + REFRESH_BEFORE_EXPIRY < issued[index].1
        {
            let last = issued.len() - 1;
            issued.move_index(index, last);
            return Ok(issued[last].0.clone());
        }

        let (context, expires_at) = self.assume(role_arn, tenant_id).await?;
        // Replaced credentials take the most recently used place, and evict no other tenant's.
        issued.shift_remove(tenant_id);
        if issued.len() >= MAX_CACHED_TENANTS {
            issued.shift_remove_index(0);
        }
        issued.insert(tenant_id.to_owned(), (context.clone(), expires_at));

        Ok(context)
    }
}

fn entry(key: &str, value: &str) -> (String, ScalarValue) {
    (key.to_owned(), value.into())
}

/// Whether credentials can be scoped to `tenant_id`: a Mondo tenant ID, `tnt_` and a 27-character
/// KSUID, as the scope role's trust policy requires of the tag.
pub fn is_scopable(tenant_id: &str) -> bool {
    tenant_id.strip_prefix(TENANT_PREFIX).is_some_and(|ksuid| {
        ksuid.len() == KSUID_LENGTH && ksuid.bytes().all(|byte| byte.is_ascii_alphanumeric())
    })
}

/// Formats a time as JavaScript's `Date.prototype.toISOString` does, with milliseconds, as the
/// Node.js authorizer wrote it.
pub fn iso_timestamp(time: &DateTime) -> Result<String, BoxError> {
    let seconds = DateTime::from_secs(time.secs()).fmt(DateTimeFormat::DateTime)?;
    let seconds = seconds.strip_suffix('Z').unwrap_or(&seconds);

    Ok(format!("{seconds}.{:03}Z", time.subsec_nanos() / 1_000_000))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use wiremock::matchers::{body_string_contains, method};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

    use super::*;
    use crate::rest_api::Error;

    const ROLE_ARN: &str = "arn:aws:iam::123456789012:role/test-authorizer-scope-role";
    const TENANT_A: &str = "tnt_2fYV0mJ3cQ8hX1kLpN5tR7wZ9aB";
    const TENANT_B: &str = "tnt_3gZW1nK4dR9iY2mMqO6uS8xA0bC";

    /// A KSUID-shaped tenant ID for `n`.
    fn tenant(n: usize) -> String {
        format!("tnt_{n:0>27}")
    }

    /// The tenant an AssumeRole request is tagged with, from its form body, if it has only that tag.
    fn tagged_tenant(request: &Request) -> Option<String> {
        let mut tags = Vec::new();
        let mut key = None;
        let mut value = None;
        for (name, field) in url::form_urlencoded::parse(&request.body) {
            if name.starts_with("Tags.member.") {
                tags.push(name.clone().into_owned());
            }
            match &*name {
                "Tags.member.1.Key" => key = Some(field.into_owned()),
                "Tags.member.1.Value" => value = Some(field.into_owned()),
                _ => {}
            }
        }

        (tags.len() == 2 && key.as_deref() == Some(TENANT_TAG_KEY))
            .then_some(value)
            .flatten()
    }

    /// Answers each AssumeRole with keys naming the tenant it's tagged with, expiring at 13:00:00Z.
    struct TenantKeys;

    impl Respond for TenantKeys {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let tenant = tagged_tenant(request).unwrap_or_else(|| "untagged".to_owned());

            ResponseTemplate::new(200).set_body_raw(
                format!(
                    r#"<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleResult>
    <Credentials>
      <AccessKeyId>key-{tenant}</AccessKeyId>
      <SecretAccessKey>secret-{tenant}</SecretAccessKey>
      <SessionToken>token-{tenant}</SessionToken>
      <Expiration>2026-11-20T13:00:00Z</Expiration>
    </Credentials>
  </AssumeRoleResult>
  <ResponseMetadata><RequestId>1</RequestId></ResponseMetadata>
</AssumeRoleResponse>"#
                ),
                "text/xml",
            )
        }
    }

    async fn sts() -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_string_contains("Action=AssumeRole"))
            .respond_with(TenantKeys)
            .mount(&server)
            .await;

        server
    }

    fn client(server: &MockServer) -> aws_sdk_sts::Client {
        use aws_sdk_sts::config::{BehaviorVersion, Credentials, Region, retry::RetryConfig};

        aws_sdk_sts::Client::from_conf(
            aws_sdk_sts::Config::builder()
                .behavior_version(BehaviorVersion::latest())
                .region(Region::new("us-east-1"))
                .credentials_provider(Credentials::new("test", "test", None, None, "test"))
                .retry_config(RetryConfig::disabled())
                .endpoint_url(server.uri())
                .build(),
        )
    }

    /// Credentials from `server`, with a clock reading `minutes` past 12:00Z on the credentials'
    /// day.
    fn credentials(server: &MockServer, minutes: &Arc<AtomicU64>) -> StsScopedCredentials {
        let minutes = Arc::clone(minutes);

        StsScopedCredentials::new(client(server), Some(ROLE_ARN.to_owned())).with_clock(move || {
            SystemTime::UNIX_EPOCH
                + Duration::from_secs(1_795_176_000 + 60 * minutes.load(Ordering::SeqCst))
        })
    }

    /// The tenants STS was asked for, in order.
    async fn assumed(server: &MockServer) -> Vec<String> {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|request| tagged_tenant(request).unwrap_or_else(|| "untagged".to_owned()))
            .collect()
    }

    #[tokio::test]
    async fn assumes_the_scope_role_for_an_hour_tagged_with_the_tenant() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_string_contains("Action=AssumeRole"))
            .and(body_string_contains(format!(
                "RoleArn={}",
                ROLE_ARN.replace(':', "%3A").replace('/', "%2F")
            )))
            .and(body_string_contains("RoleSessionName=authorizer-session"))
            .and(body_string_contains("DurationSeconds=3600"))
            .respond_with(TenantKeys)
            .expect(1)
            .mount(&server)
            .await;

        let context = credentials(&server, &Arc::default())
            .context(TENANT_A)
            .await
            .unwrap();

        assert_eq!(assumed(&server).await, [TENANT_A]);
        assert_eq!(
            context,
            Context::from([
                entry("awsAccessKeyId", &format!("key-{TENANT_A}")),
                entry("awsSecretAccessKey", &format!("secret-{TENANT_A}")),
                entry("awsSessionToken", &format!("token-{TENANT_A}")),
                entry("awsCredentialsExpiration", "2026-11-20T13:00:00.000Z"),
                entry("scopeTenantId", TENANT_A),
            ])
        );
    }

    #[tokio::test]
    async fn keeps_each_tenants_credentials_apart() {
        let server = sts().await;
        let credentials = credentials(&server, &Arc::default());

        let a = credentials.context(TENANT_A).await.unwrap();
        let b = credentials.context(TENANT_B).await.unwrap();

        assert_eq!(a[ACCESS_KEY_ID_KEY], format!("key-{TENANT_A}").into());
        assert_eq!(b[ACCESS_KEY_ID_KEY], format!("key-{TENANT_B}").into());
        assert_eq!(b[SCOPE_TENANT_KEY], TENANT_B.into());
        // Both stay cached.
        assert_eq!(credentials.context(TENANT_A).await.unwrap(), a);
        assert_eq!(credentials.context(TENANT_B).await.unwrap(), b);
        assert_eq!(assumed(&server).await, [TENANT_A, TENANT_B]);
    }

    #[tokio::test]
    async fn reuses_credentials_until_a_quarter_hour_before_they_expire() {
        let server = sts().await;
        let minutes = Arc::new(AtomicU64::new(0));
        let credentials = credentials(&server, &minutes);

        let first = credentials.context(TENANT_A).await.unwrap();
        credentials.context(TENANT_B).await.unwrap();
        // 12:44 is more than a quarter hour before 13:00, 12:45 exactly one.
        minutes.store(44, Ordering::SeqCst);
        assert_eq!(credentials.context(TENANT_A).await.unwrap(), first);
        assert_eq!(assumed(&server).await, [TENANT_A, TENANT_B]);

        minutes.store(45, Ordering::SeqCst);
        credentials.context(TENANT_A).await.unwrap();
        assert_eq!(assumed(&server).await, [TENANT_A, TENANT_B, TENANT_A]);
        // B's are refreshed on their own.
        credentials.context(TENANT_B).await.unwrap();
        assert_eq!(
            assumed(&server).await,
            [TENANT_A, TENANT_B, TENANT_A, TENANT_B]
        );
    }

    #[tokio::test]
    async fn keeps_the_most_recently_used_tenants_credentials() {
        let server = sts().await;
        let credentials = credentials(&server, &Arc::default());
        for n in 0..MAX_CACHED_TENANTS {
            credentials.context(&tenant(n)).await.unwrap();
        }
        // 0 was used more recently than 1, so 1 goes first.
        credentials.context(&tenant(0)).await.unwrap();
        credentials
            .context(&tenant(MAX_CACHED_TENANTS))
            .await
            .unwrap();
        assert_eq!(assumed(&server).await.len(), MAX_CACHED_TENANTS + 1);

        credentials.context(&tenant(0)).await.unwrap();
        credentials.context(&tenant(2)).await.unwrap();
        assert_eq!(assumed(&server).await.len(), MAX_CACHED_TENANTS + 1);
        credentials.context(&tenant(1)).await.unwrap();
        assert_eq!(assumed(&server).await.last(), Some(&tenant(1)));
        assert_eq!(assumed(&server).await.len(), MAX_CACHED_TENANTS + 2);
    }

    #[tokio::test]
    async fn a_refresh_replaces_the_tenants_credentials_and_evicts_no_other() {
        let server = sts().await;
        let minutes = Arc::new(AtomicU64::new(0));
        let credentials = credentials(&server, &minutes);
        for n in 0..MAX_CACHED_TENANTS {
            credentials.context(&tenant(n)).await.unwrap();
        }
        minutes.store(45, Ordering::SeqCst);
        credentials.context(&tenant(1)).await.unwrap();
        minutes.store(0, Ordering::SeqCst);
        // The least recently used, 0, is still cached, and 1 is the most recently used.
        credentials.context(&tenant(0)).await.unwrap();
        assert_eq!(assumed(&server).await.len(), MAX_CACHED_TENANTS + 1);
        credentials
            .context(&tenant(MAX_CACHED_TENANTS))
            .await
            .unwrap();
        credentials.context(&tenant(1)).await.unwrap();
        credentials.context(&tenant(0)).await.unwrap();
        assert_eq!(assumed(&server).await.len(), MAX_CACHED_TENANTS + 2);
    }

    #[tokio::test]
    async fn denies_a_request_without_a_tenant_to_scope_to() {
        let server = sts().await;
        let credentials = credentials(&server, &Arc::default());

        for tenant_id in [
            "",
            "tnt_",
            "tnt_short",
            "org_2fYV0mJ3cQ8hX1kLpN5tR7wZ9aB",
            "tnt_2fYV0mJ3cQ8hX1kLpN5tR7wZ9a*",
            "tnt_2fYV0mJ3cQ8hX1kLpN5tR7wZ9aBc",
            "TNT_2fYV0mJ3cQ8hX1kLpN5tR7wZ9aB",
            "tnt_2fYV0mJ3cQ8hX1kLpN5tR7wZ9é",
        ] {
            let error = credentials.context(tenant_id).await.unwrap_err();

            assert!(
                error
                    .downcast_ref::<Error>()
                    .is_some_and(Error::is_unauthorized),
                "{tenant_id:?}: {error}"
            );
        }
        assert!(assumed(&server).await.is_empty());
    }

    #[tokio::test]
    async fn adds_no_credentials_without_a_scope_role() {
        let server = sts().await;

        let context = StsScopedCredentials::new(client(&server), None)
            .context(TENANT_A)
            .await
            .unwrap();

        assert!(context.is_empty());
        assert!(assumed(&server).await.is_empty());
    }

    #[tokio::test]
    async fn fails_when_sts_does_and_tries_again_next_time() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(500))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(TenantKeys)
            .mount(&server)
            .await;
        let credentials = credentials(&server, &Arc::default());

        let error = credentials.context(TENANT_A).await.unwrap_err();

        assert!(error.downcast_ref::<Error>().is_none(), "{error}");
        assert_eq!(
            credentials.context(TENANT_A).await.unwrap()[ACCESS_KEY_ID_KEY],
            format!("key-{TENANT_A}").into()
        );
    }

    #[test]
    fn scopes_only_to_mondo_tenant_ids() {
        assert!(is_scopable(TENANT_A));
        assert!(is_scopable(&tenant(0)));
        assert!(!is_scopable("tnt_2fYV0mJ3cQ8hX1kLpN5tR7wZ9a"));
        assert!(!is_scopable("tnt_2fYV0mJ3cQ8hX1kLpN5tR7wZ9a_"));
        assert!(!is_scopable("xtnt_2fYV0mJ3cQ8hX1kLpN5tR7wZ9a"));
    }

    #[test]
    fn formats_times_with_milliseconds_like_javascript() {
        let at = |secs, nanos| iso_timestamp(&DateTime::from_secs_and_nanos(secs, nanos)).unwrap();

        assert_eq!(at(1_795_179_600, 0), "2026-11-20T13:00:00.000Z");
        assert_eq!(at(1_795_179_600, 123_456_789), "2026-11-20T13:00:00.123Z");
        assert_eq!(at(1_795_179_601, 5_000_000), "2026-11-20T13:00:01.005Z");
    }
}
