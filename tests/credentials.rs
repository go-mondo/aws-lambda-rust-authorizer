#![cfg(feature = "sts")]

mod common;

use common::{Idp, event};
use mondo_lambda_authorizer::credentials::{ScopedCredentials, StsScopedCredentials};
use mondo_lambda_authorizer::rest_api::{
    Authorizer, AuthorizerHooks, BoxError, Claims, Context, Error, get_claim,
};
use serde_json::json;
use wiremock::matchers::{body_string_contains, method};
use wiremock::{Mock, MockServer, ResponseTemplate};

const TENANT: &str = "tnt_2fYV0mJ3cQ8hX1kLpN5tR7wZ9aB";

/// The hooks from `examples/tenant_scoped_credentials.rs`.
struct Hooks<C> {
    credentials: C,
}

impl<C: ScopedCredentials> AuthorizerHooks for Hooks<C> {
    type State = ();

    async fn build_context(
        &self,
        claims: &Claims,
        mut context: Context,
    ) -> Result<(Context, ()), BoxError> {
        let tenant_id = get_claim(claims, "tnt").ok_or(Error::Unauthorized)?;
        context.extend(self.credentials.context(&tenant_id).await?);

        Ok((context, ()))
    }
}

/// An STS endpoint answering AssumeRole with `status`, or with credentials when it's 200.
async fn sts(status: u16) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(body_string_contains("Action=AssumeRole"))
        .respond_with(ResponseTemplate::new(status).set_body_raw(
            r#"<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleResult>
    <Credentials>
      <AccessKeyId>key</AccessKeyId>
      <SecretAccessKey>secret</SecretAccessKey>
      <SessionToken>token</SessionToken>
      <Expiration>2099-01-01T00:00:00.250Z</Expiration>
    </Credentials>
  </AssumeRoleResult>
  <ResponseMetadata><RequestId>1</RequestId></ResponseMetadata>
</AssumeRoleResponse>"#,
            "text/xml",
        ))
        .mount(&server)
        .await;

    server
}

fn credentials(server: &MockServer) -> StsScopedCredentials {
    use aws_sdk_sts::config::{BehaviorVersion, Credentials, Region, retry::RetryConfig};

    let client = aws_sdk_sts::Client::from_conf(
        aws_sdk_sts::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .region(Region::new("us-east-1"))
            .credentials_provider(Credentials::new("test", "test", None, None, "test"))
            .retry_config(RetryConfig::disabled())
            .endpoint_url(server.uri())
            .build(),
    );

    StsScopedCredentials::new(
        client,
        Some("arn:aws:iam::123456789012:role/scope-role".to_owned()),
    )
}

#[tokio::test]
async fn adds_the_tenants_credentials_to_the_context() {
    let idp = Idp::start().await;
    let sts = sts(200).await;
    let authorizer = Authorizer::new(idp.config()).with_hooks(Hooks {
        credentials: credentials(&sts),
    });

    let response = authorizer
        .authorize(&event(&idp.token(json!({ "tnt": TENANT }))))
        .await
        .unwrap();

    assert_eq!(
        serde_json::to_value(&response).unwrap()["context"],
        json!({
            "appId": "app_123",
            "awsAccessKeyId": "key",
            "awsCredentialsExpiration": "2099-01-01T00:00:00.250Z",
            "awsSecretAccessKey": "secret",
            "awsSessionToken": "token",
            "scopeTenantId": TENANT,
            "tenantId": TENANT,
            "userId": "usr_123",
        })
    );
}

#[tokio::test]
async fn denies_a_token_whose_tenant_cant_be_scoped_to_without_calling_sts() {
    let idp = Idp::start().await;
    let sts = sts(200).await;
    let authorizer = Authorizer::new(idp.config()).with_hooks(Hooks {
        credentials: credentials(&sts),
    });

    for tenant in [json!("tnt_123"), json!("org_2fYV0mJ3cQ8hX1kLpN5tR7wZ9aB")] {
        let error = authorizer
            .authorize(&event(&idp.token(json!({ "tnt": tenant }))))
            .await
            .unwrap_err();

        assert!(error.is_unauthorized(), "{tenant}: {error}");
    }
    assert!(sts.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn fails_the_request_when_sts_does() {
    let idp = Idp::start().await;
    let sts = sts(500).await;
    let authorizer = Authorizer::new(idp.config()).with_hooks(Hooks {
        credentials: credentials(&sts),
    });

    let error = authorizer
        .authorize(&event(&idp.token(json!({ "tnt": TENANT }))))
        .await
        .unwrap_err();

    assert!(matches!(error, Error::Hook(_)), "{error}");
}
