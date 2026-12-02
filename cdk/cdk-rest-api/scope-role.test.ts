import { App, Stack } from "aws-cdk-lib";
import { Template } from "aws-cdk-lib/assertions";
import * as dynamodb from "aws-cdk-lib/aws-dynamodb";
import * as iam from "aws-cdk-lib/aws-iam";
import * as lambda from "aws-cdk-lib/aws-lambda";
import { describe, expect, it } from "vitest";
import {
  AuthorizerScopeRole,
  type AuthorizerScopeRoleProps,
  LEADING_KEYS,
  MondoAuthorizerHandler,
  SCOPE_ROLE_ARN_ENV,
  SCOPED_ACTIONS,
  scopedReads,
  TENANT_TAG,
} from "./construct.js";

/** The tagged tenant's partition keys, as IAM policy variables. */
// biome-ignore lint/suspicious/noTemplateCurlyInString: IAM's policy variables, not template placeholders
const TENANT_PARTITIONS = ["${aws:PrincipalTag/TenantId}", "${aws:PrincipalTag/TenantId}#*"];

const TENANT_ID_PATTERN = `tnt_${"?".repeat(27)}`;

type Statement = {
  Action: string | string[];
  Effect: string;
  Resource: unknown;
  Principal?: unknown;
  Condition?: Record<string, Record<string, unknown>>;
};

const arn = (table: string) => `arn:aws:dynamodb:us-east-1:123456789012:table/${table}`;

/** A stack with an authorizer function and a scope role built with `props`. */
function synth(props: Partial<AuthorizerScopeRoleProps> = {}) {
  const stack = new Stack(new App(), "Stack", {
    env: { account: "123456789012", region: "us-east-1" },
  });
  const handler = new lambda.Function(stack, "Authorizer", {
    runtime: lambda.Runtime.NODEJS_24_X,
    handler: "index.handler",
    code: lambda.Code.fromInline("unused"),
  });
  const role = new AuthorizerScopeRole(stack, "ScopeRole", {
    handler,
    roleName: "test-scope-role",
    tables: [arn("Customer"), arn("Workspace")],
    ...props,
  });
  const template = Template.fromStack(stack);
  const scopeRoleId = stack.getLogicalId(role.node.defaultChild as iam.CfnRole);
  const handlerFunction = Object.values(template.findResources("AWS::Lambda::Function"))[0];
  const handlerRoleId: string = handlerFunction?.Properties.Role["Fn::GetAtt"][0];
  const policies = (roleId: string): Statement[] =>
    Object.values(
      template.findResources("AWS::IAM::Policy", { Properties: { Roles: [{ Ref: roleId }] } }),
    ).flatMap((policy) => policy.Properties.PolicyDocument.Statement);

  return {
    role,
    scopeRoleId,
    handlerRoleId,
    scopeRole: template.findResources("AWS::IAM::Role")[scopeRoleId]?.Properties,
    trust: template.findResources("AWS::IAM::Role")[scopeRoleId]?.Properties
      .AssumeRolePolicyDocument.Statement as Statement[],
    scopeStatements: policies(scopeRoleId),
    handlerStatements: policies(handlerRoleId),
    handlerEnvironment: handlerFunction?.Properties.Environment?.Variables,
  };
}

describe("AuthorizerScopeRole", () => {
  it("can be assumed only by the authorizer, tagged with a tenant ID and nothing else", () => {
    const { trust, handlerRoleId } = synth();

    expect(trust).toEqual([
      {
        Action: ["sts:AssumeRole", "sts:TagSession"],
        Effect: "Allow",
        Principal: { AWS: { "Fn::GetAtt": [handlerRoleId, "Arn"] } },
        Condition: {
          StringLike: { "aws:RequestTag/TenantId": TENANT_ID_PATTERN },
          "ForAllValues:StringEquals": { "aws:TagKeys": ["TenantId"] },
        },
      },
    ]);
  });

  it("reaches only the tagged tenant's partitions, of the tables named and their indexes", () => {
    const stack = new Stack();
    const table = dynamodb.Table.fromTableArn(stack, "Imported", arn("Imported"));
    const { scopeStatements } = synth({
      tables: [arn("Customer"), arn("Workspace"), arn("Customer"), table],
    });

    expect(scopeStatements).toEqual([
      {
        Action: [
          "dynamodb:GetItem",
          "dynamodb:PutItem",
          "dynamodb:UpdateItem",
          "dynamodb:DeleteItem",
          "dynamodb:ConditionCheckItem",
          "dynamodb:Query",
        ],
        Effect: "Allow",
        Resource: [
          arn("Customer"),
          `${arn("Customer")}/index/*`,
          arn("Workspace"),
          `${arn("Workspace")}/index/*`,
          arn("Imported"),
          `${arn("Imported")}/index/*`,
        ],
        Condition: {
          "ForAllValues:StringLike": { "dynamodb:LeadingKeys": TENANT_PARTITIONS },
        },
      },
    ]);
  });

  it("holds a limited table to its actions, the tenant's partitions named, and the attributes named", () => {
    const { scopeStatements } = synth({
      tables: [
        arn("Customer"),
        scopedReads(arn("Workspace")),
        {
          table: arn("App"),
          actions: ["dynamodb:PutItem", "dynamodb:DeleteItem"],
          partitions: ["app_*"],
          attributes: ["PK", "SK", "ttl"],
        },
      ],
    });

    expect(scopeStatements.slice(1)).toEqual([
      {
        Action: ["dynamodb:GetItem", "dynamodb:Query"],
        Effect: "Allow",
        Resource: [arn("Workspace"), `${arn("Workspace")}/index/*`],
        Condition: { "ForAllValues:StringLike": { "dynamodb:LeadingKeys": TENANT_PARTITIONS } },
      },
      {
        Action: ["dynamodb:PutItem", "dynamodb:DeleteItem"],
        Effect: "Allow",
        // Only a Query reaches an index.
        Resource: arn("App"),
        Condition: {
          "ForAllValues:StringLike": {
            // biome-ignore lint/suspicious/noTemplateCurlyInString: IAM's policy variables, not template placeholders
            "dynamodb:LeadingKeys": ["${aws:PrincipalTag/TenantId}#app_*"],
          },
          "ForAllValues:StringEquals": { "dynamodb:Attributes": ["PK", "SK", "ttl"] },
        },
      },
    ]);
    expect(scopeStatements[0]?.Resource).toEqual([arn("Customer"), `${arn("Customer")}/index/*`]);
  });

  it("reaches no table every way when every table is limited, and allows the statements given besides", () => {
    const sign = new iam.PolicyStatement({
      actions: ["kms:Sign"],
      resources: ["arn:aws:kms:us-east-1:123456789012:key/k"],
    });
    const { scopeStatements } = synth({
      tables: [scopedReads(arn("Workspace"))],
      statements: [sign],
    });

    expect(scopeStatements.map((statement) => statement.Action)).toEqual([
      ["dynamodb:GetItem", "dynamodb:Query"],
      "kms:Sign",
    ]);
  });

  it("grants nothing that LeadingKeys can't bound", () => {
    const { scopeStatements } = synth({
      tables: [arn("Customer"), scopedReads(arn("Workspace"))],
    });
    const actions = scopeStatements.flatMap((statement) => [statement.Action].flat());

    for (const unbounded of [
      "dynamodb:Scan",
      "dynamodb:BatchGetItem",
      "dynamodb:BatchWriteItem",
      "dynamodb:PartiQLSelect",
      "dynamodb:DescribeTable",
      "dynamodb:GetRecords",
      "dynamodb:GetShardIterator",
      "dynamodb:*",
    ]) {
      expect(actions).not.toContain(unbounded);
    }
    for (const statement of scopeStatements) {
      expect(statement.Effect).toBe("Allow");
      expect(statement.Condition?.["ForAllValues:StringLike"]?.["dynamodb:LeadingKeys"]).toEqual(
        TENANT_PARTITIONS,
      );
    }
  });

  it("refuses a limited table with actions LeadingKeys can't bound, or with nothing to allow", () => {
    for (const table of [
      { table: arn("App"), actions: ["dynamodb:Scan"] },
      { table: arn("App"), actions: ["dynamodb:GetItem", "dynamodb:BatchGetItem"] },
      { table: arn("App"), actions: [] },
      { table: arn("App"), actions: ["dynamodb:GetItem"], partitions: [] },
      { table: arn("App"), actions: ["dynamodb:GetItem"], attributes: [] },
    ]) {
      expect(() => synth({ tables: [table as never] }), JSON.stringify(table)).toThrow(
        /A limited table's/,
      );
    }
  });

  it("lets the authorizer assume the role with tags, and tells it where the role is", () => {
    const { handlerStatements, handlerEnvironment, scopeRoleId } = synth();

    expect(handlerStatements).toContainEqual({
      Action: ["sts:AssumeRole", "sts:TagSession"],
      Effect: "Allow",
      Resource: { "Fn::GetAtt": [scopeRoleId, "Arn"] },
    });
    expect(handlerEnvironment).toEqual({
      DYNAMODB_AUTHORIZER_SCOPE_ROLE_ARN: { "Fn::GetAtt": [scopeRoleId, "Arn"] },
    });
  });

  it("leaves the authorizer's grant and environment alone when told to", () => {
    const { handlerStatements, handlerEnvironment, trust } = synth({ grantHandler: false });

    expect(handlerStatements).toEqual([]);
    expect(handlerEnvironment).toBeUndefined();
    // The authorizer still alone may assume it.
    expect(trust).toHaveLength(1);
  });

  it("works with the packaged authorizer handler", () => {
    const stack = new Stack(new App({ context: { "aws:cdk:bundling-stacks": [] } }), "Stack");
    const handler = new MondoAuthorizerHandler(stack, "Handler", {
      audience: "https://app.mondoidentity.com",
      domainName: "mondo.auth.mondoidentity.com",
    });
    const role = new AuthorizerScopeRole(stack, "ScopeRole", {
      handler,
      tables: [arn("Customer")],
    });

    Template.fromStack(stack).hasResourceProperties("AWS::Lambda::Function", {
      Environment: {
        Variables: {
          DYNAMODB_AUTHORIZER_SCOPE_ROLE_ARN: {
            "Fn::GetAtt": [stack.getLogicalId(role.node.defaultChild as iam.CfnRole), "Arn"],
          },
        },
      },
    });
  });

  it("keeps the logical ID and name the call site names, so a role it replaces isn't replaced", () => {
    const { scopeRoleId, scopeRole } = synth();

    expect(scopeRoleId).toMatch(/^ScopeRole[0-9A-F]{8}$/);
    expect(scopeRole?.RoleName).toBe("test-scope-role");
  });

  it("exports the constants the Rust credentials agree with", () => {
    expect(TENANT_TAG).toBe("TenantId");
    expect(SCOPE_ROLE_ARN_ENV).toBe("DYNAMODB_AUTHORIZER_SCOPE_ROLE_ARN");
    expect([...LEADING_KEYS]).toEqual(TENANT_PARTITIONS);
    expect(SCOPED_ACTIONS).toHaveLength(6);
  });
});
