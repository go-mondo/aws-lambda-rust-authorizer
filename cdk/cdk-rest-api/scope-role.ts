import * as iam from "aws-cdk-lib/aws-iam";
import type * as lambda from "aws-cdk-lib/aws-lambda";
import type { Construct } from "constructs";

/**
 * Where the authorizer finds the scope role's ARN, as
 * `mondo_lambda_authorizer::credentials::SCOPE_ROLE_ARN_ENV` reads it.
 */
export const SCOPE_ROLE_ARN_ENV = "DYNAMODB_AUTHORIZER_SCOPE_ROLE_ARN";

/**
 * The session tag naming the tenant a request's credentials are for, as
 * `mondo_lambda_authorizer::credentials::TENANT_TAG_KEY` sets it.
 */
export const TENANT_TAG = "TenantId";

/**
 * A KSUID's 27 characters, as `StringLike` matches them: a partition such as `ses_${KSUID_PATTERN}`
 * matches one ID alone, never a key that only starts as one.
 */
export const KSUID_PATTERN = "?".repeat(27);

/**
 * The tag values the scope role can be assumed with: a tenant ID, `tnt_` and a KSUID, as
 * `mondo_lambda_authorizer::credentials::is_scopable` requires.
 */
export const TENANT_ID_PATTERN = `tnt_${KSUID_PATTERN}`;

/**
 * What the integrations may do with the credentials: items by key, alone or in transactions, and
 * queries, each naming one item's key or one partition. No Scan, batch, PartiQL or stream reads, or
 * `DescribeTable`: `ForAllValues` holds for a request naming no partition key, so
 * `dynamodb:LeadingKeys` doesn't bound a Scan, and the bound shouldn't rest on how a request naming
 * many keys is evaluated.
 */
export const SCOPED_ACTIONS = [
  "dynamodb:GetItem",
  "dynamodb:PutItem",
  "dynamodb:UpdateItem",
  "dynamodb:DeleteItem",
  "dynamodb:ConditionCheckItem",
  "dynamodb:Query",
] as const;

/** One of {@link SCOPED_ACTIONS}. */
export type ScopedAction = (typeof SCOPED_ACTIONS)[number];

/** The tagged tenant's ID, as an IAM policy variable: a condition on it holds for that tenant alone. */
export const TAGGED_TENANT = `\${aws:PrincipalTag/${TENANT_TAG}}`;

/**
 * The partition keys the credentials reach: the tagged tenant's, `<tenant>` and `<tenant>#…`. An
 * index's key is checked by its partition key alone, which must lead with the tenant too.
 */
export const LEADING_KEYS = [TAGGED_TENANT, `${TAGGED_TENANT}#*`] as const;

/**
 * A table the integrations reach: its ARN, or a table construct, such as one from
 * `dynamodb.Table.fromTableName`. Its indexes are reached too.
 */
export type ScopedTable = string | { readonly tableArn: string };

/**
 * A table the integrations reach for less than every scoped action on every one of the tenant's
 * partitions: `actions` alone; only the tenant's `partitions` when they're named
 * (`<tenant>#<partition>`, `StringLike` patterns such as `app_*`); and naming only `attributes`
 * when they're named (`dynamodb:Attributes`: every attribute a request names, sets or tests, its
 * key's among them). Its indexes are reached only by a Query.
 */
export interface LimitedTable {
  readonly table: ScopedTable;
  readonly actions: readonly ScopedAction[];
  readonly partitions?: readonly string[];
  readonly attributes?: readonly string[];
}

/** `table`, only read: items by key, and queries. */
export function scopedReads(table: ScopedTable): LimitedTable {
  return { table, actions: ["dynamodb:GetItem", "dynamodb:Query"] };
}

export interface AuthorizerScopeRoleProps {
  /** The authorizer, which alone may assume the role. */
  readonly handler: lambda.Function;

  /**
   * The tables the authorizer's integrations reach with its credentials: each with every scoped
   * action, or limited. Every partition key of these tables and their indexes must lead with the
   * tenant ID.
   */
  readonly tables: readonly (ScopedTable | LimitedTable)[];

  /** The role's name. Defaults to a generated one. */
  readonly roleName?: string;

  /**
   * What else the integrations may do with the credentials, such as use a KMS key. Hold each to
   * the tagged tenant, with {@link TAGGED_TENANT}.
   */
  readonly statements?: readonly iam.PolicyStatement[];

  /**
   * Whether to grant `handler` `sts:AssumeRole` and `sts:TagSession` on the role and set
   * {@link SCOPE_ROLE_ARN_ENV} to its ARN. Turn it off for an authorizer that assumes more than
   * one scope role, and grant and tell it of each itself.
   *
   * @default true
   */
  readonly grantHandler?: boolean;
}

/**
 * The role an authorizer assumes for its integrations, tagged with the request's tenant
 * (`TenantId=tnt_…`), which it's told of in {@link SCOPE_ROLE_ARN_ENV}. The role reaches only that
 * tenant's partitions of `tables`, and can't be assumed untagged or with other tags, so credentials
 * an integration is handed can't reach another tenant's items.
 *
 * The role is `scope`'s child `id`, as an `iam.Role` would be, so a role it replaces keeps its
 * logical ID.
 */
export class AuthorizerScopeRole extends iam.Role {
  public constructor(scope: Construct, id: string, props: AuthorizerScopeRoleProps) {
    const handlerRole = props.handler.role;
    if (!handlerRole) {
      throw new Error("The authorizer's role is not available");
    }

    super(scope, id, {
      roleName: props.roleName,
      assumedBy: new iam.ArnPrincipal(handlerRole.roleArn).withSessionTags().withConditions({
        StringLike: { [`aws:RequestTag/${TENANT_TAG}`]: TENANT_ID_PATTERN },
        "ForAllValues:StringEquals": { "aws:TagKeys": [TENANT_TAG] },
      }),
    });

    const whole = [
      ...new Set(
        props.tables.filter((table): table is ScopedTable => !isLimited(table)).map(tableArn),
      ),
    ];
    if (whole.length > 0) {
      this.addToPolicy(
        new iam.PolicyStatement({
          actions: [...SCOPED_ACTIONS],
          resources: whole.flatMap((table) => [table, `${table}/index/*`]),
          conditions: { "ForAllValues:StringLike": { "dynamodb:LeadingKeys": [...LEADING_KEYS] } },
        }),
      );
    }
    for (const limited of props.tables.filter(isLimited)) {
      this.addToPolicy(limitedStatement(limited));
    }
    for (const statement of props.statements ?? []) {
      this.addToPolicy(statement);
    }

    if (props.grantHandler ?? true) {
      props.handler.addToRolePolicy(
        new iam.PolicyStatement({
          actions: ["sts:AssumeRole", "sts:TagSession"],
          resources: [this.roleArn],
        }),
      );
      props.handler.addEnvironment(SCOPE_ROLE_ARN_ENV, this.roleArn);
    }
  }
}

function isLimited(table: ScopedTable | LimitedTable): table is LimitedTable {
  return typeof table !== "string" && "actions" in table;
}

function tableArn(table: ScopedTable): string {
  return typeof table === "string" ? table : table.tableArn;
}

function limitedStatement({
  table,
  actions,
  partitions,
  attributes,
}: LimitedTable): iam.PolicyStatement {
  const unscoped = actions.filter(
    (action) => !(SCOPED_ACTIONS as readonly string[]).includes(action),
  );
  if (actions.length === 0 || unscoped.length > 0) {
    throw new Error(
      `A limited table's actions must be some of ${SCOPED_ACTIONS.join(", ")}; got ${JSON.stringify(actions)}`,
    );
  }
  if (partitions?.length === 0 || attributes?.length === 0) {
    throw new Error("A limited table's partitions and attributes must be omitted or non-empty");
  }

  const arn = tableArn(table);
  const leadingKeys = partitions?.map((partition) => `${TAGGED_TENANT}#${partition}`) ?? [
    ...LEADING_KEYS,
  ];

  return new iam.PolicyStatement({
    actions: [...new Set(actions)],
    resources: actions.includes("dynamodb:Query") ? [arn, `${arn}/index/*`] : [arn],
    conditions: {
      "ForAllValues:StringLike": { "dynamodb:LeadingKeys": leadingKeys },
      ...(attributes && {
        "ForAllValues:StringEquals": { "dynamodb:Attributes": [...attributes] },
      }),
    },
  });
}
