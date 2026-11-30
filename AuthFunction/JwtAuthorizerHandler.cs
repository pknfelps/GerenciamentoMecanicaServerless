using Amazon;
using Amazon.Lambda.APIGatewayEvents;
using Amazon.Lambda.Core;
using Amazon.Lambda.Serialization.SystemTextJson;
using Amazon.SecretsManager;
using Amazon.SimpleSystemsManagement;
using GerenciamentoMecanica.Autenticacao.Infrastructure.Authentication;
using GerenciamentoMecanica.Autenticacao.Infrastructure.Configuration;
using System.Net.Http.Headers;
using System.Security.Claims;

namespace GerenciamentoMecanica.Autenticacao.Function;

public sealed class JwtAuthorizerHandler
{
    private readonly Func<CancellationToken, Task<InternalUserTokenValidator>> loadValidator;
    private readonly SemaphoreSlim gate = new(1, 1);
    private InternalUserTokenValidator? validator;

    public JwtAuthorizerHandler() : this(LoadAsync)
    {
    }

    internal JwtAuthorizerHandler(Func<CancellationToken, Task<InternalUserTokenValidator>> loadValidator)
    {
        this.loadValidator = loadValidator;
    }

    [LambdaSerializer(typeof(DefaultLambdaJsonSerializer))]
    public async Task<APIGatewayCustomAuthorizerResponse> HandleAsync(
        APIGatewayCustomAuthorizerRequest request, ILambdaContext context)
    {
        if (!AuthenticationHeaderValue.TryParse(request?.AuthorizationToken, out var authorization) ||
            !authorization.Scheme.Equals("Bearer", StringComparison.OrdinalIgnoreCase) ||
            authorization.Parameter is not { Length: > 0 } token || token.Any(char.IsWhiteSpace))
            throw Unauthorized();

        var methodArn = request!.MethodArn;
        if (request.Type != "TOKEN" || methodArn is not { Length: > 0 and <= 512 } ||
            !methodArn.StartsWith("arn:aws:execute-api:", StringComparison.Ordinal) ||
            methodArn.IndexOfAny(['*', '?']) >= 0)
            throw new InvalidOperationException("Invalid API Gateway authorization event.");

        var budget = context.RemainingTime - TimeSpan.FromSeconds(1);
        if (budget <= TimeSpan.Zero)
            throw new InvalidOperationException("JWT validation exceeded the invocation deadline.");

        using var deadline = new CancellationTokenSource(budget);
        var current = await GetValidatorAsync(deadline.Token);
        var principal = current.Validate(token);
        var ids = principal?.FindAll(ClaimTypes.NameIdentifier).ToArray();
        var roles = principal?.FindAll(ClaimTypes.Role).ToArray();
        if (ids is not [var id] || !Guid.TryParse(id.Value, out var userId) || userId == Guid.Empty ||
            roles is not [var role] || role.Value is not ("Admin" or "Mechanic" or "Customer"))
            throw Unauthorized();

        var canonicalId = userId.ToString("D");
        return new APIGatewayCustomAuthorizerResponse
        {
            PrincipalID = canonicalId,
            PolicyDocument = new APIGatewayCustomAuthorizerPolicy
            {
                Version = "2012-10-17",
                Statement =
                [
                    new APIGatewayCustomAuthorizerPolicy.IAMPolicyStatement
                    {
                        Action = ["execute-api:Invoke"],
                        Effect = "Allow",
                        Resource = [methodArn]
                    }
                ]
            },
            Context = new APIGatewayCustomAuthorizerContextOutput
            {
                ["userId"] = canonicalId,
                ["role"] = role.Value
            }
        };
    }

    private async Task<InternalUserTokenValidator> GetValidatorAsync(CancellationToken cancellationToken)
    {
        await gate.WaitAsync(cancellationToken);
        try
        {
            return validator ??= await loadValidator(cancellationToken);
        }
        finally
        {
            gate.Release();
        }
    }

    private static async Task<InternalUserTokenValidator> LoadAsync(CancellationToken cancellationToken)
    {
        var environment = RuntimeEnvironment.Parse(
            Environment.GetEnvironmentVariable("Runtime__Environment"), Environment.GetEnvironmentVariable("AWS_REGION"));
        var region = RegionEndpoint.GetBySystemName(environment.Region);
        using var parameters = new AmazonSimpleSystemsManagementClient(new AmazonSimpleSystemsManagementConfig
        {
            RegionEndpoint = region,
            MaxErrorRetry = 1
        });
        using var secrets = new AmazonSecretsManagerClient(new AmazonSecretsManagerConfig
        {
            RegionEndpoint = region,
            MaxErrorRetry = 1
        });
        var settings = await new AwsRuntimeConfigurationLoader(parameters, secrets).LoadJwtAsync(environment, cancellationToken);
        return new InternalUserTokenValidator(settings);
    }

    private static UnauthorizedAccessException Unauthorized() => new("Unauthorized");
}
