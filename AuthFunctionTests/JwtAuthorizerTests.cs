using Amazon.Lambda.APIGatewayEvents;
using Amazon.Lambda.Core;
using Amazon.Lambda.Serialization.SystemTextJson;
using Amazon.SecretsManager;
using Amazon.SecretsManager.Model;
using Amazon.SimpleSystemsManagement;
using Amazon.SimpleSystemsManagement.Model;
using GerenciamentoMecanica.Auth.Contracts;
using GerenciamentoMecanica.Autenticacao.Function;
using GerenciamentoMecanica.Autenticacao.Infrastructure.Authentication;
using GerenciamentoMecanica.Autenticacao.Infrastructure.Configuration;
using Microsoft.IdentityModel.Tokens;
using NSubstitute;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using System.Text.Json;

namespace GerenciamentoMecanica.Autenticacao.FunctionTests;

public sealed class JwtAuthorizerTests
{
    private const string Key = "test-only-authorizer-signing-key-for-the-authentication-suite";
    private const string Issuer = "mecanica-hom-auth";
    private const string Audience = "mecanica-hom-api";
    private const string MethodArn = "arn:aws:execute-api:us-east-1:121754142617:resttest/hom/GET/Orders/1/status";
    private const string Prefix = "/mecanica/hom/base/v2/";
    private const string SecretArn = "arn:aws:secretsmanager:us-east-1:121754142617:secret:/mecanica/hom/base/jwt-abc123";
    private static readonly Guid Subject = Guid.Parse("f1269c6e-72d1-4d62-a869-9d20586d68da");

    [TestCase("Admin")]
    [TestCase("Mechanic")]
    [TestCase("Customer")]
    public async Task AuthIssuerTokensReturnTheExpectedRestPolicyAndContext(string role)
    {
        var (handler, parameters, secrets) = CreateHandler();
        var token = new JwtIssuer(Key, Issuer, Audience, TimeProvider.System).Generate("Usuário local", role, Subject);
        var result = await handler.HandleAsync(Request("bearer " + token), LambdaContext());

        using var stream = new MemoryStream();
        new DefaultLambdaJsonSerializer().Serialize(result, stream);
        using var json = JsonDocument.Parse(stream.ToArray());
        var root = json.RootElement;
        var policy = root.GetProperty("policyDocument");
        var statement = policy.GetProperty("Statement")[0];
        var context = root.GetProperty("context");
        Assert.Multiple(() =>
        {
            Assert.That(root.GetProperty("principalId").GetGuid(), Is.EqualTo(Subject));
            Assert.That(context.GetProperty("userId").GetGuid(), Is.EqualTo(Subject));
            Assert.That(context.GetProperty("role").GetString(), Is.EqualTo(role));
            Assert.That(context.EnumerateObject().Count(), Is.EqualTo(2));
            Assert.That(policy.GetProperty("Version").GetString(), Is.EqualTo("2012-10-17"));
            Assert.That(statement.GetProperty("Action")[0].GetString(), Is.EqualTo("execute-api:Invoke"));
            Assert.That(statement.GetProperty("Effect").GetString(), Is.EqualTo("Allow"));
            Assert.That(statement.GetProperty("Resource")[0].GetString(), Is.EqualTo(MethodArn));
        });

        var second = await handler.HandleAsync(Request("Bearer " + token), LambdaContext());
        Assert.That(second.PrincipalID, Is.EqualTo(Subject.ToString("D")));
        await parameters.Received(1).GetParametersAsync(Arg.Is<GetParametersRequest>(value =>
            value.WithDecryption == false && value.Names.SequenceEqual(
                new[] { Prefix + "jwt-secret-arn", Prefix + "jwt-issuer", Prefix + "jwt-audience" })),
            Arg.Any<CancellationToken>());
        await secrets.Received(1).GetSecretValueAsync(Arg.Is<GetSecretValueRequest>(value =>
            value.SecretId == SecretArn && value.VersionStage == "AWSCURRENT"), Arg.Any<CancellationToken>());
    }

    [TestCase("signature")]
    [TestCase("issuer")]
    [TestCase("audience")]
    [TestCase("audience-slash")]
    [TestCase("algorithm")]
    [TestCase("expired")]
    [TestCase("missing-expiry")]
    [TestCase("missing-subject")]
    [TestCase("invalid-subject")]
    [TestCase("empty-subject")]
    [TestCase("missing-role")]
    [TestCase("unknown-role")]
    [TestCase("ambiguous-role")]
    public void InvalidTokensAreUnauthorized(string scenario)
    {
        var (handler, _, _) = CreateHandler();
        var now = DateTime.UtcNow;
        var claims = new List<Claim>();
        if (scenario != "missing-subject")
        {
            var subject = scenario switch
            {
                "invalid-subject" => "invalid-uuid",
                "empty-subject" => Guid.Empty.ToString("D"),
                _ => Subject.ToString("D")
            };
            claims.Add(new(JwtRegisteredClaimNames.Sub, subject));
        }
        if (scenario != "missing-role")
            claims.Add(new(ClaimTypes.Role, scenario == "unknown-role" ? "Guest" : "Mechanic"));
        if (scenario == "ambiguous-role")
            claims.Add(new(ClaimTypes.Role, "Admin"));

        var credentials = new SigningCredentials(
            new SymmetricSecurityKey(Encoding.UTF8.GetBytes(scenario == "signature" ? Key + "other" : Key)),
            scenario == "algorithm" ? SecurityAlgorithms.HmacSha384 : SecurityAlgorithms.HmacSha256);
        var audience = scenario switch
        {
            "audience" => "mecanica-other-api",
            "audience-slash" => Audience + "/",
            _ => Audience
        };
        DateTime? expiry = scenario switch
        {
            "missing-expiry" => null,
            "expired" => now.AddMinutes(-1),
            _ => now.AddMinutes(5)
        };
        var jwt = new JwtSecurityToken(scenario == "issuer" ? "mecanica-other-auth" : Issuer, audience,
            claims, now.AddMinutes(-10), expiry, credentials);
        var token = new JwtSecurityTokenHandler().WriteToken(jwt);

        var error = Assert.ThrowsAsync<UnauthorizedAccessException>(
            async () => await handler.HandleAsync(Request("Bearer " + token), LambdaContext()));
        Assert.That(error!.Message, Is.EqualTo("Unauthorized"));
    }

    [TestCase(null)]
    [TestCase("")]
    [TestCase("Bearer")]
    [TestCase("Basic token")]
    [TestCase("Bearer a b")]
    public async Task MissingBearerIsUnauthorizedWithoutReadingAwsConfiguration(string? authorization)
    {
        var (handler, parameters, secrets) = CreateHandler();
        var error = Assert.ThrowsAsync<UnauthorizedAccessException>(
            async () => await handler.HandleAsync(Request(authorization), LambdaContext()));

        Assert.That(error!.Message, Is.EqualTo("Unauthorized"));
        await parameters.DidNotReceive().GetParametersAsync(Arg.Any<GetParametersRequest>(), Arg.Any<CancellationToken>());
        await secrets.DidNotReceive().GetSecretValueAsync(Arg.Any<GetSecretValueRequest>(), Arg.Any<CancellationToken>());
    }

    [Test]
    public async Task ConfigurationFailureDoesNotGrantAccessOrPoisonTheNextInvocation()
    {
        var (handler, _, secrets) = CreateHandler();
        var call = 0;
        secrets.GetSecretValueAsync(Arg.Any<GetSecretValueRequest>(), Arg.Any<CancellationToken>()).Returns(_ =>
            ++call == 1 ? Task.FromException<GetSecretValueResponse>(new InvalidOperationException("sensitive test detail")) :
                Task.FromResult(SecretResponse()));
        var token = new JwtIssuer(Key, Issuer, Audience, TimeProvider.System).Generate("Usuário local", "Mechanic", Subject);
        var request = Request("Bearer " + token);

        var error = Assert.ThrowsAsync<InvalidOperationException>(
            async () => await handler.HandleAsync(request, LambdaContext()));
        Assert.That(error!.Message, Is.EqualTo("Unable to load JWT configuration. Check runtime configuration and access."));
        Assert.That((await handler.HandleAsync(request, LambdaContext())).PrincipalID, Is.EqualTo(Subject.ToString("D")));
        Assert.That(call, Is.EqualTo(2));
    }

    private static APIGatewayCustomAuthorizerRequest Request(string? authorization) =>
        new() { Type = "TOKEN", MethodArn = MethodArn, AuthorizationToken = authorization };

    private static ILambdaContext LambdaContext()
    {
        var context = Substitute.For<ILambdaContext>();
        context.RemainingTime.Returns(TimeSpan.FromSeconds(10));
        return context;
    }

    private static GetSecretValueResponse SecretResponse() =>
        new() { SecretString = JsonSerializer.Serialize(new { key = Key }) };

    private static (JwtAuthorizerHandler Handler, IAmazonSimpleSystemsManagement Parameters, IAmazonSecretsManager Secrets) CreateHandler()
    {
        var parameters = Substitute.For<IAmazonSimpleSystemsManagement>();
        parameters.GetParametersAsync(Arg.Any<GetParametersRequest>(), Arg.Any<CancellationToken>()).Returns(new GetParametersResponse
        {
            Parameters =
            [
                new() { Type = ParameterType.String, Name = Prefix + "jwt-secret-arn", Value = SecretArn },
                new() { Type = ParameterType.String, Name = Prefix + "jwt-issuer", Value = Issuer },
                new() { Type = ParameterType.String, Name = Prefix + "jwt-audience", Value = Audience }
            ]
        });
        var secrets = Substitute.For<IAmazonSecretsManager>();
        secrets.GetSecretValueAsync(Arg.Any<GetSecretValueRequest>(), Arg.Any<CancellationToken>()).Returns(SecretResponse());
        var loader = new AwsRuntimeConfigurationLoader(parameters, secrets);
        return (new JwtAuthorizerHandler(async cancellationToken => new InternalUserTokenValidator(
            await loader.LoadJwtAsync(RuntimeEnvironment.Parse("hom", "us-east-1"), cancellationToken))), parameters, secrets);
    }
}
