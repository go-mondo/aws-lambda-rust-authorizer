//! The tenant-scoped credentials handler from the README. Keep the two in sync.

use mondo_lambda_authorizer::credentials::{ScopedCredentials, StsScopedCredentials};
use mondo_lambda_authorizer::rest_api::{
    self, Authorizer, AuthorizerHooks, BoxError, Claims, Context, Error, get_claim,
};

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
        // A token without a tenant is denied here, and one whose tenant isn't a tenant ID is
        // denied by `context`, before STS is called.
        let tenant_id = get_claim(claims, "tnt").ok_or(Error::Unauthorized)?;
        context.extend(self.credentials.context(&tenant_id).await?);

        Ok((context, ()))
    }
}

#[tokio::main]
async fn main() -> Result<(), lambda_runtime::Error> {
    mondo_lambda_authorizer::logging::init();

    let config = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
    let authorizer = Authorizer::from_env()?.with_hooks(Hooks {
        credentials: StsScopedCredentials::from_env(&config),
    });

    rest_api::run(authorizer).await
}
